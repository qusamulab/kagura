//===-- PointerAuthHardware.cpp - arm64e pointer authentication -----------===//
//
// On arm64e targets, LLVM provides the `llvm.ptrauth.sign` and
// `llvm.ptrauth.auth` intrinsics that lower to the native `pacia`/`autia`
// instructions.  When the module triple is arm64e:
//   1. Initialize each slot once before its first access (and from a ctor):
//        signed = call @llvm.ptrauth.sign(i64 ptrtoint(fn), i32 0, i64 disc)
//      where disc is a 16-bit discriminator derived from the global's name.
//   2. Authenticate every loaded pointer's integer representation, then convert
//      it back to ptr. Sign each subsequent store with the same key/discriminator.
//
// The ptrauth key 0 (IA) is used because we are authenticating instruction
// (code) pointers.  Key 1 (IB) is the alternative for data pointers.
//
//===----------------------------------------------------------------------===//

#include "PointerAuthInternal.h"
#include "kagura/Utils.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"

using namespace llvm;

namespace kagura {

/// Compute a 16-bit discriminator from a global's name via FNV-1a-32.
/// Only the low 16 bits are used (hardware PAC discriminator width).
static uint64_t computeDiscriminator(StringRef Name) {
  return static_cast<uint64_t>(fnv1a32(Name) & 0xFFFFu);
}

static Function *getPtrauthIntrinsic(Module &M, Intrinsic::ID ID) {
#if LLVM_VERSION_MAJOR >= 21
  return Intrinsic::getOrInsertDeclaration(&M, ID);
#else
  return Intrinsic::getDeclaration(&M, ID);
#endif
}

/// Return the @llvm.ptrauth.sign intrinsic with LLVM's canonical signature.
static Function *getPtrauthSignIntrinsic(Module &M) {
  return getPtrauthIntrinsic(M, Intrinsic::ptrauth_sign);
}

/// Return the @llvm.ptrauth.auth intrinsic.
static Function *getPtrauthAuthIntrinsic(Module &M) {
  return getPtrauthIntrinsic(M, Intrinsic::ptrauth_auth);
}

/// Hardware PAC: sign the function pointer initializer in GV using pacia (key 0).
/// Changes the global to hold a signed ptr (still ptr type; no type change needed).
/// Returns the replacement global and sets Initialize to its guarded signer.
static GlobalVariable *hwPACTagGlobal(GlobalVariable *GV, Module &M,
                                      Function *SignIntrinsic,
                                      Function *&Initialize) {
  LLVMContext &Ctx = M.getContext();
  auto *PtrTy = PointerType::getUnqual(Ctx);
  auto *I32Ty = Type::getInt32Ty(Ctx);
  auto *I64Ty = Type::getInt64Ty(Ctx);

  // For hardware PAC, we keep the global as a ptr type but sign it.
  // Keep the unsigned address until the guarded initializer signs it. Every
  // access invokes that initializer, including calls from earlier constructors.
  auto *Tagged =
      new GlobalVariable(M, PtrTy,
                         /*isConstant=*/false, GV->getLinkage(),
                         GV->getInitializer(), GV->getName() + ".hwpac");
  Tagged->setAlignment(GV->getAlign());
  Tagged->setVisibility(GV->getVisibility());
  Tagged->setSection(GV->getSection());

  // Build a constructor that signs the pointer and stores it.
  auto *Ctor = createCtorFunction(M, GV->getName() + ".hwpac.init");
  Ctor->addFnAttr(Attribute::NoInline);
  Ctor->addFnAttr(Attribute::NoUnwind);

  auto *Entry = &Ctor->getEntryBlock();
  IRBuilder<> B(Entry);

  Value *OrigFn = B.CreateLoad(PtrTy, Tagged);
  uint64_t  Disc   = computeDiscriminator(GV->getName());

  Value *Key0    = ConstantInt::get(I32Ty, 0); // IA key
  Value *DiscVal = ConstantInt::get(I64Ty, Disc);
  Value *Signed = B.CreateCall(SignIntrinsic->getFunctionType(), SignIntrinsic,
                               {B.CreatePtrToInt(OrigFn, I64Ty), Key0, DiscVal},
                               "hwpac.signed");
  B.CreateStore(B.CreateIntToPtr(Signed, PtrTy), Tagged);
  B.CreateRetVoid();

  auto *Flag = new GlobalVariable(M, Type::getInt8Ty(Ctx), false,
                                  GlobalValue::PrivateLinkage, B.getInt8(0),
                                  GV->getName() + ".hwpac.ready");
  Initialize = createCtorFunction(M, GV->getName() + ".hwpac.once");
  auto *Ret = IRBuilder<>(&Initialize->getEntryBlock()).CreateRetVoid();
  emitLazyGuard(Ret, Flag, Ctor, "pac");
  appendKaguraCtor(M, Initialize, CtorPriority::HwPAC);
  return Tagged;
}

/// Authenticate at the load so comparisons, arguments and returns observe
/// ordinary pointers too. Sign every store into the replacement slot.
static void hwPACRewriteUses(GlobalVariable *GV, GlobalVariable *Tagged,
                             Function *Sign, Function *Auth,
                             Function *Initialize, uint64_t Disc) {
  LLVMContext &Ctx = GV->getContext();
  auto *I64Ty = Type::getInt64Ty(Ctx);
  auto *I32Ty = Type::getInt32Ty(Ctx);
  auto *PtrTy = PointerType::getUnqual(Ctx);
  SmallVector<User *, 16> Users(GV->users());
  for (User *U : Users) {
    auto *I = cast<Instruction>(U);
    IRBuilder<> B(I);
    B.CreateCall(Initialize);
    invalidateMemoryEffects(*I->getFunction());
    auto *Key = ConstantInt::get(I32Ty, 0);
    auto *Discriminator = ConstantInt::get(I64Ty, Disc);
    if (auto *LI = dyn_cast<LoadInst>(I)) {
      auto *Raw = B.CreateAlignedLoad(PtrTy, Tagged, LI->getAlign(),
                                      LI->isVolatile(), "hwpac.raw");
      Value *Bits = B.CreatePtrToInt(Raw, I64Ty);
      Value *Decoded =
          B.CreateCall(Auth, {Bits, Key, Discriminator}, "hwpac.auth");
      LI->replaceAllUsesWith(B.CreateIntToPtr(Decoded, PtrTy));
      LI->eraseFromParent();
    } else {
      auto *SI = cast<StoreInst>(I);
      Value *Bits = B.CreatePtrToInt(SI->getValueOperand(), I64Ty);
      Value *Signed =
          B.CreateCall(Sign, {Bits, Key, Discriminator}, "hwpac.sign");
      B.CreateAlignedStore(B.CreateIntToPtr(Signed, PtrTy), Tagged,
                           SI->getAlign(), SI->isVolatile());
      SI->eraseFromParent();
    }
  }
}

// ---- Backend entry point ----

bool protectWithHardwarePAC(Module &M, ArrayRef<GlobalVariable *> Targets) {
  Function *Sign = getPtrauthSignIntrinsic(M);
  Function *Auth = getPtrauthAuthIntrinsic(M);
  bool Changed = false;

  for (GlobalVariable *GV : Targets) {
    if (!isa<Function>(GV->getInitializer()))
      continue; // null-initialized
    // Initialization calls inside Windows funclets need operand bundles.
    if (llvm::any_of(GV->users(), [](User *U) {
          return hasExceptionHandling(*cast<Instruction>(U)->getFunction());
        }))
      continue;

    uint64_t Disc = computeDiscriminator(GV->getName());
    Function *Initialize = nullptr;
    GlobalVariable *Tagged = hwPACTagGlobal(GV, M, Sign, Initialize);
    hwPACRewriteUses(GV, Tagged, Sign, Auth, Initialize, Disc);
    GV->eraseFromParent();
    Changed = true;
  }
  return Changed;
}

} // namespace kagura
