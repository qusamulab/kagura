//===-- VMTrampoline.cpp - VMProgram -> encrypted VM-execute trampoline --===//
//
// Replaces a lowered function's body with an encrypted bytecode blob and a call
// into kagura_vm_execute.  Consumes the VMProgram produced by VMLowering.cpp.
//
//===----------------------------------------------------------------------===//

#include "kagura/Passes/VM.h"
#include "kagura/Utils.h"
#include "kagura/VM.h"

#include "VMInternal.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GetElementPtrTypeIterator.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/MathExtras.h"
#include "llvm/Support/ModRef.h"

#include <optional>
#include <vector>

using namespace llvm;

namespace kagura {

namespace {
/// Drop the attributes the original body justified but the trampoline does not.
///
/// `vm_add` is inferred `memory(none) willreturn norecurse`; after
/// virtualisation its body calls into the interpreter, which reads globals, can
/// recurse and — as far as the optimiser can tell — may not return. Leaving the
/// old attributes in place lets later passes fold or delete the call.
static void relaxAttributes(Function &F) {
  F.setMemoryEffects(MemoryEffects::unknown());
  for (Attribute::AttrKind K :
       {Attribute::NoRecurse, Attribute::WillReturn, Attribute::MustProgress,
        Attribute::NoSync, Attribute::NoFree, Attribute::Speculatable,
        Attribute::NoUnwind})
    F.removeFnAttr(K);
  // A `range` return attribute is a promise about the value the *original* body
  // produced; keep the interpreter's result from being folded against it.
  // The attribute was introduced in LLVM 19.
#if LLVM_VERSION_MAJOR >= 19
  F.removeRetAttr(Attribute::Range);
#endif

  for (unsigned I = 0, N = F.arg_size(); I < N; ++I) {
    for (Attribute::AttrKind K :
         {Attribute::ReadNone, Attribute::ReadOnly, Attribute::WriteOnly,
          Attribute::NoFree})
      F.removeParamAttr(I, K);
    // LLVM 21 replaced the `nocapture` attribute with `captures(...)`.
#if LLVM_VERSION_MAJOR >= 21
    F.removeParamAttr(I, Attribute::Captures);
#else
    F.removeParamAttr(I, Attribute::NoCapture);
#endif
  }
}
} // namespace

void buildVMTrampoline(Function &F, const VMProgram &P, PRNG &RNG) {
  Module *M        = F.getParent();
  LLVMContext &Ctx = M->getContext();

  auto *Int8Ty  = Type::getInt8Ty(Ctx);
  auto *Int32Ty = Type::getInt32Ty(Ctx);
  auto *Int64Ty = Type::getInt64Ty(Ctx);
  auto *PtrTy   = PointerType::getUnqual(Ctx);

  const uint64_t BCLen = P.BC.size();
  const uint64_t Key   = RNG.next();

  // The interpreter decrypts each byte as it fetches it, so the blob stays
  // constant and read-only. It used to be a mutable global that the trampoline
  // XORed in place on every call, which meant the second call re-encrypted it.
  std::vector<Constant *> EncBytes;
  EncBytes.reserve(BCLen);
  for (uint64_t I = 0; I < BCLen; ++I)
    EncBytes.push_back(ConstantInt::get(
        Int8Ty, P.BC[I] ^ (uint8_t)((Key >> (8 * (I % 8))) & 0xFF)));

  std::string Suffix = std::to_string(RNG.next32());
  auto *BCArrTy      = ArrayType::get(Int8Ty, BCLen);
  auto *BCGlobal =
      new GlobalVariable(*M, BCArrTy, /*isConstant=*/true,
                         GlobalValue::PrivateLinkage,
                         ConstantArray::get(BCArrTy, EncBytes),
                         "kagura_vm_bc_" + Suffix);

  auto *KeyGV = new GlobalVariable(*M, Int64Ty, /*isConstant=*/true,
                                   GlobalValue::PrivateLinkage,
                                   ConstantInt::get(Int64Ty, Key),
                                   "kagura_vm_key_" + Suffix);

  // Addresses the byte stream cannot hold: the linker fills these in.
  Value *PoolPtr = ConstantPointerNull::get(PtrTy);
  if (!P.Pool.empty()) {
    auto *PoolArrTy = ArrayType::get(Int64Ty, P.Pool.size());
    PoolPtr = new GlobalVariable(*M, PoolArrTy, /*isConstant=*/true,
                                 GlobalValue::PrivateLinkage,
                                 ConstantArray::get(PoolArrTy, P.Pool),
                                 "kagura_vm_pool_" + Suffix);
  }

  auto *ExecFTy = FunctionType::get(
      Int64Ty, {PtrTy, Int32Ty, PtrTy, Int32Ty, PtrTy, Int32Ty, Int64Ty},
      false);
  auto *ExecFn = M->getOrInsertFunction("kagura_vm_execute", ExecFTy).getCallee();

  F.deleteBody();
  relaxAttributes(F);
  IRBuilder<> B(BasicBlock::Create(Ctx, "entry", &F));

  const uint32_t NArgs = F.arg_size();
  Value *ArgsPtr       = ConstantPointerNull::get(PtrTy);
  if (NArgs > 0) {
    auto *ArgArrTy = ArrayType::get(Int64Ty, NArgs);
    auto *ArgAlloc = B.CreateAlloca(ArgArrTy, nullptr, "vmargs");
    unsigned Idx   = 0;
    for (Argument &A : F.args()) {
      // Canonical form: integers zero-extend, pointers keep their address.
      Value *V = A.getType()->isPointerTy()
                     ? B.CreatePtrToInt(&A, Int64Ty)
                     : B.CreateZExt(&A, Int64Ty);
      B.CreateStore(V, B.CreateInBoundsGEP(
                           ArgArrTy, ArgAlloc,
                           {ConstantInt::get(Int32Ty, 0),
                            ConstantInt::get(Int32Ty, Idx++)}));
    }
    ArgsPtr = ArgAlloc;
  }

  auto *Result = B.CreateCall(
      ExecFTy, ExecFn,
      {BCGlobal, ConstantInt::get(Int32Ty, BCLen), ArgsPtr,
       ConstantInt::get(Int32Ty, NArgs), PoolPtr,
       ConstantInt::get(Int32Ty, P.Pool.size()),
       B.CreateLoad(Int64Ty, KeyGV, "key")},
      "vm.result");

  Type *RetTy = F.getReturnType();
  if (RetTy->isVoidTy())
    B.CreateRetVoid();
  else if (RetTy->isPointerTy())
    B.CreateRet(B.CreateIntToPtr(Result, RetTy));
  else
    B.CreateRet(B.CreateTrunc(Result, RetTy));
}

} // namespace kagura
