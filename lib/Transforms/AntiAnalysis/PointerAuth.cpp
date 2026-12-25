//===-- PointerAuth.cpp - Pointer authentication for function pointers ----===//
//
// Implements pointer authentication for function pointers stored in
// module-level globals.  This file selects the globals; two backends rewrite
// them:
//
//   PointerAuthSoftware.cpp  simulated PAC using XOR tagging (all targets)
//   PointerAuthHardware.cpp  native pacia/autia (arm64e targets only, 4.1.8)
//
// Globals that are skipped:
//   - Public, thread-local, special-section or unsupported pointer storage
//   - Globals whose initializer is not a Function constant or null
//   - Globals whose name starts with "kagura_" or "llvm."
//   - Globals with no uses (dead)
//   - Globals with a use that is not a load or a store into the slot, since
//     anything else can read or write the slot without going through the
//     tag/untag sequence
//
//===----------------------------------------------------------------------===//

#define DEBUG_TYPE "kagura-pac"

#include "PointerAuthInternal.h"
#include "kagura/Passes/AntiAnalysis.h"
#include "kagura/Utils.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Debug.h"
#include "llvm/Support/raw_ostream.h"

using namespace llvm;

namespace kagura {

// ---- Target selection ----

/// Return true if the constant C is a direct function reference or null.
static bool isFunctionPointerConstant(const Constant *C) {
  if (isa<Function>(C))
    return true;
  if (isa<ConstantPointerNull>(C))
    return true;
  return false;
}

/// Return true if every use of GV is one this pass knows how to rewrite:
/// a load of the pointer, or a store *into* the slot.
///
/// This guard is load-bearing.  The software path replaces the `ptr` global
/// with an `i64` one holding a tagged value, then RAUWs the old global.  Both
/// are plain `ptr` values in opaque-pointer mode, so RAUW succeeds on any use
/// — including ones that read or write the slot without going through the
/// tag/untag sequence.  A `memcpy` from the global, or the address escaping to
/// another TU, would then observe (or install) a value in the wrong domain:
/// the reader untags something that was never tagged, and jumps to
/// `real_pointer ^ key`.  Rejecting the global is the only safe answer, since
/// the pass cannot see through those uses.
static bool hasOnlyRewritableUses(const GlobalVariable &GV) {
  for (const User *U : GV.users()) {
    if (const auto *LI = dyn_cast<LoadInst>(U)) {
      if (LI->getType() != GV.getValueType() || LI->isAtomic())
        return false;
      continue;
    }
    if (const auto *SI = dyn_cast<StoreInst>(U)) {
      // Storing *to* the slot is fine (we tag on the way in); storing the
      // global's address *somewhere else* lets it escape untagged.
      if (SI->getPointerOperand() == &GV &&
          SI->getValueOperand()->getType() == GV.getValueType() &&
          !SI->isAtomic())
        continue;
    }
    return false;
  }
  return true;
}

/// Return true if GV is a function-pointer global we should tag.
static bool isTaggableGlobal(const GlobalVariable &GV) {
  if (!GV.hasLocalLinkage() || GV.isThreadLocal() || GV.hasSection() ||
      GV.isExternallyInitialized() || GV.getAddressSpace() != 0 ||
      GV.getValueType() != PointerType::getUnqual(GV.getContext()))
    return false;
  if (GV.getName().starts_with("kagura_"))
    return false;
  if (GV.getName().starts_with("llvm."))
    return false;
  if (!GV.hasInitializer())
    return false;
  if (GV.use_empty())
    return false;
  // Initializer must be a direct function reference or null pointer
  if (!isFunctionPointerConstant(GV.getInitializer()))
    return false;
  if (!hasOnlyRewritableUses(GV))
    return false;
  return true;
}

// ---- Pass entry point ----

PreservedAnalyses PointerAuthPass::run(Module &M, ModuleAnalysisManager &) {
  // No `if (!opt::PAC) return` here: whether this pass runs is decided when
  // the pipeline is built (Plugin.cpp), and `opt -passes=kagura-pac` never
  // sets the flag — so re-checking it made that entry point a silent no-op.
  // See the note on shouldObfuscate() in Utils.h; the same fix was applied to
  // the function passes and missed the module passes.

  // C.1: Pointer authentication uses hardware PAC (arm64e) or XOR tagging.
  // WebAssembly has neither native PAC nor mutable function-pointer globals
  // that benefit from software tagging — skip to avoid invalid lowering.
  if (isWasmTarget(M))
    return PreservedAnalyses::all();

  // Collect taggable globals first; the backends mutate the module as they go.
  SmallVector<GlobalVariable *, 32> Targets;
  for (auto &GV : M.globals())
    if (isTaggableGlobal(GV))
      Targets.push_back(&GV);

  if (Targets.empty())
    return PreservedAnalyses::all();

  // 4.1.8: On arm64e, prefer hardware PAC (pacia/autia intrinsics).
  const bool UseHardwarePAC = isArm64eTarget(M);
  LLVM_DEBUG(if (UseHardwarePAC) dbgs()
             << "[kagura-pac] arm64e: using hardware PAC (pacia/autia)\n");

  bool Changed = UseHardwarePAC ? protectWithHardwarePAC(M, Targets)
                                : protectWithSoftwarePAC(M, Targets);
  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura

#undef DEBUG_TYPE
