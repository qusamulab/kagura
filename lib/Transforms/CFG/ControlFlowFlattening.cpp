//===-- ControlFlowFlattening.cpp - CFG flattening pass -------------------===//
//
// Converts function control flow into a switch-based state machine.
// Uses New Pass Manager API (PassInfoMixin).
//
//===----------------------------------------------------------------------===//

#include "kagura/Passes/CFG.h"
#include "kagura/Utils.h"

#include "llvm/ADT/SmallSet.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"

#include <map>
#include <vector>

using namespace llvm;

namespace kagura {

/// Eligibility guard for flattening. Returns true only if F's control flow can
/// be safely rewritten into a switch-based state machine.
static bool canFlatten(Function &F) {
  if (F.isDeclaration() || F.size() < 3)
    return false;
  if (hasExceptionHandling(F))
    return false;
  for (auto &BB : F)
    if (isa<IndirectBrInst>(BB.getTerminator()) ||
        isa<InvokeInst>(BB.getTerminator()))
      return false;

  // The entry block's terminator is rebuilt below as "store the initial state,
  // branch to the dispatcher", and only the BranchInst shapes are translated:
  // an unconditional branch keeps its successor's case value, a conditional
  // one selects between two. Any other terminator falls through to an initial
  // state of 0, which is the dispatcher's default case — `unreachable`. A
  // `switch` in the entry block is common at -O2, and this pass erased it
  // along with every edge it carried, silently. Decline instead.
  //
  // Checked before demotePhis() so that declining leaves the function
  // untouched; demotion does not change a terminator's kind.
  if (!isa<BranchInst>(F.getEntryBlock().getTerminator()))
    return false;

  return true;
}

/// Dispatcher case value of each flattened block.
using CaseValues = std::map<BasicBlock *, uint32_t>;

/// Assign every work block a case value.
///
/// Distinct, and never 0 — 0 is the "no case value" sentinel used by
/// nextState() and lands on the dispatcher's unreachable default. Duplicates
/// were previously possible: two blocks drawing the same 32-bit value produced
/// two addCase() calls with the same constant, which is a verifier error, and
/// when it slipped past, one of the two blocks became permanently dead. At
/// ~1e-5 collision probability for a 100-block function it is rare enough to
/// never show up in testing and certain enough to show up in the field.
static CaseValues assignCaseValues(ArrayRef<BasicBlock *> WorkBlocks,
                                   PRNG &RNG) {
  CaseValues Cases;
  SmallSet<uint32_t, 32> Used;
  for (auto *BB : WorkBlocks) {
    uint32_t Val;
    do { Val = RNG.next32(); } while (Val == 0 || !Used.insert(Val).second);
    Cases[BB] = Val;
  }
  return Cases;
}

/// The dispatcher state that continues where Br would have branched. A
/// conditional branch selects between its two successors' case values, so both
/// paths are faithfully represented.
static Value *nextState(IRBuilder<> &B, const BranchInst *Br,
                        const CaseValues &Cases, const Twine &SelectName) {
  auto caseValue = [&](unsigned Succ) {
    auto It = Cases.find(Br->getSuccessor(Succ));
    return B.getInt32(It != Cases.end() ? It->second : 0);
  };
  if (Br->isUnconditional())
    return caseValue(0);
  return B.CreateSelect(Br->getCondition(), caseValue(0), caseValue(1),
                        SelectName);
}

/// Replace Br with "store the next dispatcher state, jump to Dest".
static void rewireBranch(BranchInst *Br, const CaseValues &Cases,
                         Value *SwitchVar, BasicBlock *Dest,
                         const Twine &SelectName) {
  IRBuilder<> B(Br);
  B.CreateStore(nextState(B, Br, Cases, SelectName), SwitchVar);
  B.CreateBr(Dest);
  Br->eraseFromParent();
}

static bool flattenFunction(Function &F, PRNG &RNG) {
  if (!canFlatten(F))
    return false;

  LLVMContext &Ctx = F.getContext();
  auto *Int32Ty    = Type::getInt32Ty(Ctx);

  // Step 1: Demote PHI nodes to memory
  demotePhis(F);

  // Step 2: Collect original blocks (entry + rest)
  // After demotePhis, re-collect since BB list may have changed
  BasicBlock *OrigEntry = &F.getEntryBlock();
  std::vector<BasicBlock *> WorkBlocks;
  for (auto &BB : F)
    if (&BB != OrigEntry)
      WorkBlocks.push_back(&BB);

  if (WorkBlocks.empty())
    return false;

  // Step 3: Assign case values.
  const CaseValues Cases = assignCaseValues(WorkBlocks, RNG);

  // Step 4: Insert alloca for the switch variable AT THE TOP of OrigEntry
  // (must be in entry block for alloca to be valid)
  IRBuilder<> AllocaBuilder(&*OrigEntry->getFirstInsertionPt());
  auto *SwitchVar = AllocaBuilder.CreateAlloca(Int32Ty, nullptr, "kagura.sw");

  // Step 5: Build the dispatcher:
  //   entry -> PreLoop -> LoopHeader (switch) -> work block -> LoopEnd -> ...
  auto *PreLoop    = BasicBlock::Create(Ctx, "kagura.preloop", &F);
  auto *LoopHeader = BasicBlock::Create(Ctx, "kagura.loop", &F);
  auto *LoopEnd    = BasicBlock::Create(Ctx, "kagura.loopend", &F);
  auto *DefaultBB  = BasicBlock::Create(Ctx, "kagura.default", &F);
  IRBuilder<>(DefaultBB).CreateUnreachable();

  // canFlatten() guaranteed the entry block ends in a BranchInst.
  rewireBranch(cast<BranchInst>(OrigEntry->getTerminator()), Cases, SwitchVar,
               PreLoop, "kagura.init");
  IRBuilder<>(PreLoop).CreateBr(LoopHeader);

  IRBuilder<> LB(LoopHeader);
  auto *SW     = LB.CreateLoad(Int32Ty, SwitchVar, "kagura.sw.val");
  auto *Switch = LB.CreateSwitch(SW, DefaultBB, WorkBlocks.size());

  IRBuilder<>(LoopEnd).CreateBr(LoopHeader);

  // Mark the dispatcher so the passes that run after this one can recognise
  // it. They all used to test for the "kagura." name prefix, which is an
  // empty string under -fdiscard-value-names — i.e. in every shipping
  // toolchain. The alloca is marked too: MemoryValueObfuscation keys off it.
  markGenerated(*PreLoop);
  markGenerated(*LoopHeader);
  markGenerated(*LoopEnd);
  markGenerated(*DefaultBB);
  markGenerated(*SwitchVar);

  // Step 6: Wire each work block into the switch. Only BranchInst terminators
  // go through the dispatcher; the others (ret, unreachable, switch) stay as
  // they are.
  for (auto *BB : WorkBlocks) {
    Switch->addCase(ConstantInt::get(Int32Ty, Cases.at(BB)), BB);
    if (auto *Br = dyn_cast<BranchInst>(BB->getTerminator()))
      rewireBranch(Br, Cases, SwitchVar, LoopEnd, "kagura.sel");
  }

  return true;
}

PreservedAnalyses
ControlFlowFlatteningPass::run(Function &F, FunctionAnalysisManager &) {
  // C.1: FLA rewires the entire CFG into a switch dispatch and relies on
  // reg2mem (DemotePHIToStack / DemoteRegToStack).  The Wasm target requires
  // structured control flow and does not support arbitrary CFG reshaping.
  if (kagura::isWasmTarget(*F.getParent()))
    return PreservedAnalyses::all();

  if (!shouldObfuscate(F, "fla"))
    return PreservedAnalyses::all();
  auto RNG = getModulePRNG(*F.getParent(), ("ControlFlowFlattening:" + F.getName()).str());
  bool Changed = flattenFunction(F, RNG);
  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura
