//===-- PointerAuthSoftware.cpp - XOR-tagged function pointers ------------===//
//
// Simulates hardware PAC in software using XOR-tagging:
//   1. The compile-time initializer becomes a plain i64 ptr_to_int(fn).  It
//      cannot be tagged here: a ConstantExpr cannot reference kagura_pac_key,
//      which does not have its value until run time.
//   2. A constructor draws the key, XORs every slot from (1) with it, and
//      publishes the key.  This is the step that makes the tag real; without
//      it (2) and (3) disagree and every call jumps to fn ^ key.
//   3. Every LoadInst is rewritten to untag at the load:
//        raw_i64  = load i64, @global.pac
//        untagged = raw_i64 ^ kagura_pac_key
//        fn_ptr   = int_to_ptr(untagged)
//      and every StoreInst tags on the way in, so the slot is never observed
//      holding a value in the untagged domain after the constructor has run.
//
//===----------------------------------------------------------------------===//

#include "PointerAuthInternal.h"
#include "kagura/Utils.h"

#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

using namespace llvm;

namespace kagura {

// ---- Build / get kagura_pac_key ----

/// Return (or create) the `@kagura_pac_key = internal global i64 0` global.
static GlobalVariable *getOrCreatePacKey(Module &M) {
  if (auto *Existing = M.getNamedGlobal("kagura_pac_key"))
    return Existing;

  auto *Int64Ty = Type::getInt64Ty(M.getContext());
  auto *GV = new GlobalVariable(M, Int64Ty,
                                /*isConstant=*/false,
                                GlobalValue::InternalLinkage,
                                ConstantInt::get(Int64Ty, 0),
                                "kagura_pac_key");
  GV->setAlignment(Align(8));
  return GV;
}

// ---- Build key-init constructor ----

/// Build `void kagura_init_pac_key(void)`: draw a random 64-bit key, XOR every
/// tagged global with it, and publish the key.
///
/// The XOR loop is what closes the tag/untag contract.  A `.pac` global is
/// emitted holding the *untagged* `ptrtoint(fn)`, because a ConstantExpr
/// initializer cannot reference a value that does not exist until run time.
/// Call sites, meanwhile, always compute `slot ^ kagura_pac_key`.  Those two
/// halves agree only while the key is still zero: publishing a random key
/// without re-tagging the slots leaves every rewritten call jumping to
/// `real_pointer ^ key`, which faults on the first indirect call.  This is not
/// hypothetical — it is what the pass shipped before this loop existed.
///
/// The pre-constructor state is self-consistent by the same argument
/// (`slot ^ 0 == slot`), so a constructor that runs earlier and calls through
/// one of these pointers still reaches the right function.  Between the two
/// stores below there is a window in which the slots and the key disagree;
/// that is unobservable in the single-threaded constructor phase this runs in,
/// and closing it properly would need the whole sequence to be atomic.
static Function *buildPacKeyConstructor(Module &M, GlobalVariable *PacKey,
                                        ArrayRef<GlobalVariable *> Tagged) {
  LLVMContext &Ctx  = M.getContext();
  auto *Int64Ty     = Type::getInt64Ty(Ctx);

  // Declare kagura_random_u64: i64 ().  Held as a FunctionCallee rather than
  // cast<Function>: if the module already declares the name with a different
  // signature, getOrInsertFunction hands back a bitcast ConstantExpr and the
  // cast would abort the compiler instead of the pass declining.
  auto *RngFTy = FunctionType::get(Int64Ty, false);
  FunctionCallee Rng = M.getOrInsertFunction("kagura_random_u64", RngFTy);

  // void kagura_init_pac_key(void)
  auto *Ctor = createCtorFunction(M, "kagura_init_pac_key");
  Ctor->addFnAttr(Attribute::NoInline);
  Ctor->addFnAttr(Attribute::NoUnwind);

  auto *Entry = &Ctor->getEntryBlock();
  IRBuilder<> B(Entry);

  // key = kagura_random_u64()
  Value *Key = B.CreateCall(Rng, {}, "pac_key");

  // for each slot: slot ^= key
  for (GlobalVariable *GV : Tagged) {
    Value *Raw    = B.CreateAlignedLoad(Int64Ty, GV, Align(8),
                                        /*isVolatile=*/false, "pac.init.raw");
    Value *Retag  = B.CreateXor(Raw, Key, "pac.init.tagged");
    B.CreateAlignedStore(Retag, GV, Align(8));
  }

  // kagura_pac_key = key
  B.CreateAlignedStore(Key, PacKey, Align(8));
  B.CreateRetVoid();

  return Ctor;
}

// ---- Tag the initializer of a global ----

/// Replace a function-pointer global's initializer with a tagged i64:
///   tagged = ptr_to_int(fn) ^ 0      (key is 0 at compile time)
/// The global's type is changed from ptr to i64 in-place by creating a new
/// global; rewriteSoftwareUses() then moves the uses over.  Returns the
/// replacement i64 global.
static GlobalVariable *tagGlobal(GlobalVariable *GV, Module &M) {
  LLVMContext &Ctx  = M.getContext();
  auto *Int64Ty     = Type::getInt64Ty(Ctx);

  Constant *Init = GV->getInitializer();

  // The initializer holds the *untagged* value: a ConstantExpr cannot
  // reference the key, which does not exist until kagura_init_pac_key runs.
  // That constructor XORs this slot with the key it draws, which is what makes
  // the `slot ^ kagura_pac_key` sequence at the call sites resolve back to the
  // real pointer.  Neither half is correct without the other.
  Constant *TaggedInit;
  if (isa<ConstantPointerNull>(Init)) {
    TaggedInit = ConstantInt::get(Int64Ty, 0);
  } else {
    // ptr_to_int(fn) as a ConstantExpr
    TaggedInit = ConstantExpr::getPtrToInt(Init, Int64Ty);
  }

  // Create the new i64 global with identical linkage/visibility/alignment.
  auto *Tagged = new GlobalVariable(M, Int64Ty,
                                    /*isConstant=*/false,
                                    GV->getLinkage(),
                                    TaggedInit,
                                    GV->getName() + ".pac");
  Tagged->setAlignment(Align(8));
  Tagged->setVisibility(GV->getVisibility());
  Tagged->setUnnamedAddr(GV->getUnnamedAddr());
  Tagged->setSection(GV->getSection());

  return Tagged;
}

// ---- Rewrite the uses of a software-tagged global ----

/// Move every use of GV onto the tagged i64 global, untagging on the way out
/// and tagging on the way in.
///
/// The untag is placed at the *load*, not at the call.  The previous shape
/// rewrote call sites and replaced the `ptr`-typed load with the `i64` one
/// via replaceAllUsesWith — a type-mismatched RAUW, which aborts any build
/// with assertions enabled and, without them, leaves transiently invalid IR
/// that only becomes valid again because the offending use is erased a few
/// lines later.  It also silently dropped every use that was not a direct
/// call: a comparison against the pointer, or passing it as an argument, kept
/// the raw tagged integer.  Untagging at the load makes all of those correct
/// and removes the need to reconstruct the call at all — which in turn drops
/// the old code's habit of rebuilding it with the *callee's* FunctionType
/// rather than the call site's, an assertion failure whenever the two differ.
static void rewriteSoftwareUses(GlobalVariable *GV, GlobalVariable *Tagged,
                                Module &M, GlobalVariable *PacKey) {
  LLVMContext &Ctx   = M.getContext();
  auto *Int64Ty      = Type::getInt64Ty(Ctx);
  PointerType *PtrTy = PointerType::getUnqual(Ctx);

  // Snapshot: the loop erases as it goes.  isTaggableGlobal already rejected
  // anything that is not a load or a store into the slot, so every user here
  // is an Instruction of one of those two kinds.
  SmallVector<Instruction *, 16> Uses;
  for (User *U : GV->users())
    Uses.push_back(cast<Instruction>(U));

  for (Instruction *I : Uses) {
    IRBuilder<> B(I);
    Value *Key = B.CreateAlignedLoad(Int64Ty, PacKey, Align(8),
                                     /*isVolatile=*/false, "pac.key");

    if (auto *LI = dyn_cast<LoadInst>(I)) {
      auto *Raw = B.CreateAlignedLoad(Int64Ty, Tagged, Align(8),
                                      LI->isVolatile(), "pac.raw");
      Raw->setDebugLoc(LI->getDebugLoc());
      Value *Untagged = B.CreateXor(Raw, Key, "pac.untagged");
      Value *FnPtr    = B.CreateIntToPtr(Untagged, PtrTy, "pac.fn_ptr");
      LI->replaceAllUsesWith(FnPtr); // ptr for ptr — the types agree
      LI->eraseFromParent();
      continue;
    }

    auto *SI  = cast<StoreInst>(I);
    Value *Raw = B.CreatePtrToInt(SI->getValueOperand(), Int64Ty, "pac.raw");
    Value *Tag = B.CreateXor(Raw, Key, "pac.tagged");
    auto *NewSI =
        B.CreateAlignedStore(Tag, Tagged, Align(8), SI->isVolatile());
    NewSI->setDebugLoc(SI->getDebugLoc());
    SI->eraseFromParent();
  }
}

// ---- Backend entry point ----

bool protectWithSoftwarePAC(Module &M, ArrayRef<GlobalVariable *> Targets) {
  // The slots the key-init constructor has to XOR once the key exists.
  SmallVector<GlobalVariable *, 32> Slots;
  GlobalVariable *PacKey = nullptr;

  for (GlobalVariable *GV : Targets) {
    if (!isa<Function>(GV->getInitializer()))
      continue; // null-initialized

    GlobalVariable *Tagged = tagGlobal(GV, M);
    // Created on first use, not up front: every target being null-initialised
    // skips them all, and the pass then reported PreservedAnalyses::all()
    // having already added @kagura_pac_key to the module.
    if (!PacKey)
      PacKey = getOrCreatePacKey(M);
    rewriteSoftwareUses(GV, Tagged, M, PacKey);
    Slots.push_back(Tagged);

    // hasOnlyRewritableUses() guaranteed every use was a load or a store
    // into the slot, and rewriteSoftwareUses erased all of them, so nothing
    // is left pointing at the ptr-typed global.
    assert(GV->use_empty() && "untranslated use survived the rewrite");
    GV->eraseFromParent();
  }

  if (Slots.empty())
    return false;

  // Priority 65534 so it runs just before the thunk table constructor (65535).
  Function *Ctor = buildPacKeyConstructor(M, PacKey, Slots);
  appendKaguraCtor(M, Ctor, CtorPriority::SwPAC);
  return true;
}

} // namespace kagura
