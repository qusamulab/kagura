//===-- CustomGuard.cpp - User-supplied guard call injection ---------------===//
//
// Injects a call to an application-supplied guard function into selected
// functions, generalising the existing weak-symbol hooks (kagura_bb_check,
// kagura_telemetry_event) into a configurable extension point. The integrator
// writes the guard; Kagura decides where it runs and keeps that decision in
// the same policy/selection machinery every other pass uses.
//
// The injected call is:
//   void <symbol>(const char *fn_name);
//
// where <symbol> defaults to kagura_user_guard (a weak no-op in the runtime,
// so an instrumented binary links and runs without an override) and fn_name is
// the instrumented function's name. The guard is free to verify integrity,
// apply a soft response, emit telemetry or abort — that policy lives in the
// application, not here.
//
// Placement is controlled by -kagura-guard-inject:
//   "entry"  (default) — once, at function entry
//   "return"           — before every return
//   "both"             — entry and every return
//
// Selection reuses shouldObfuscate() (so -kagura-protect / -kagura-deny /
// -kagura-allow and the kagura_guard / kagura_noguard annotations all apply)
// and is narrowed further by the optional -kagura-guard-match glob list, which
// lets a build target third-party code that carries no annotations.
//
// Pass key:   "kagura-custom-guard"
// CLI flags:  -kagura-custom-guard -kagura-guard-symbol=<name>
//             -kagura-guard-inject=entry|return|both -kagura-guard-match=<list>
//
//===----------------------------------------------------------------------===//

#include "kagura/Options.h"
#include "kagura/Passes/AntiAnalysis.h"
#include "kagura/Utils.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"

using namespace llvm;

namespace kagura {

namespace {

/// True if Name matches any trailing-'*' glob pattern in the comma list, or if
/// the list is empty (no extra narrowing requested).
bool matchesGuardList(StringRef Name, StringRef List) {
  if (List.empty())
    return true;
  SmallVector<StringRef, 8> Patterns;
  List.split(Patterns, ',', /*MaxSplit=*/-1, /*KeepEmpty=*/false);
  for (StringRef Pat : Patterns) {
    Pat = Pat.trim();
    if (Pat.empty())
      continue;
    if (Pat.ends_with("*")) {
      if (Name.starts_with(Pat.drop_back(1)))
        return true;
    } else if (Name == Pat) {
      return true;
    }
  }
  return false;
}

/// Insert a `call void <Guard>(ptr <NameStr>)` before InsertPt and mark it so
/// later passes leave the synthetic call alone.
void insertGuardCall(IRBuilder<> &B, FunctionCallee Guard, Value *NameStr,
                     Instruction *InsertPt) {
  B.SetInsertPoint(InsertPt);
  CallInst *Call = B.CreateCall(Guard, {NameStr});
  markGenerated(*Call);
}

} // namespace

/// A return in a musttail sequence must immediately follow its call (LangRef),
/// so a guard call inserted before it would fail the verifier. Such returns are
/// skipped in return mode.
bool returnFollowsMustTail(ReturnInst *Ret) {
  for (Instruction &I : *Ret->getParent())
    if (auto *Call = dyn_cast<CallInst>(&I))
      if (Call->isMustTailCall())
        return true;
  return false;
}

PreservedAnalyses CustomGuardPass::run(Function &F, FunctionAnalysisManager &) {
  if (F.isDeclaration())
    return PreservedAnalyses::all();
  // A naked function may contain only inline asm; instrumenting it is invalid.
  if (F.hasFnAttribute(Attribute::Naked))
    return PreservedAnalyses::all();
  if (!shouldObfuscate(F, "guard"))
    return PreservedAnalyses::all();
  if (!matchesGuardList(F.getName(), opt::GuardMatch))
    return PreservedAnalyses::all();

  StringRef Mode = opt::GuardInject;
  bool AtEntry = Mode == "entry" || Mode == "both";
  bool AtReturn = Mode == "return" || Mode == "both";
  if (!AtEntry && !AtReturn) {
    // An unrecognised mode is a configuration mistake, not a silent no-op:
    // fall back to the documented default rather than skipping the function.
    AtEntry = true;
  }

  Module &M = *F.getParent();
  LLVMContext &Ctx = M.getContext();

  StringRef Symbol = opt::GuardSymbol.empty() ? StringRef("kagura_user_guard")
                                              : StringRef(opt::GuardSymbol);
  auto *VoidTy = Type::getVoidTy(Ctx);
  auto *PtrTy = PointerType::getUnqual(Ctx);
  FunctionCallee Guard =
      M.getOrInsertFunction(Symbol, FunctionType::get(VoidTy, {PtrTy}, false));

  // One private, address-insignificant name constant per instrumented
  // function. The kagura_ prefix keeps it out of later obfuscation passes and
  // out of the user-symbol half of the symbol map.
  IRBuilder<> B(Ctx);
  GlobalVariable *NameStr = B.CreateGlobalString(
      F.getName(), "kagura_guard_name", /*AddressSpace=*/0, &M);

  if (AtEntry) {
    Instruction *InsertPt = &*F.getEntryBlock().getFirstInsertionPt();
    insertGuardCall(B, Guard, NameStr, InsertPt);
  }
  if (AtReturn) {
    // Collect returns first: inserting mutates the instruction lists.
    SmallVector<ReturnInst *, 8> Returns;
    for (BasicBlock &BB : F)
      if (auto *Ret = dyn_cast<ReturnInst>(BB.getTerminator()))
        if (!returnFollowsMustTail(Ret))
          Returns.push_back(Ret);
    for (ReturnInst *Ret : Returns)
      insertGuardCall(B, Guard, NameStr, Ret);
  }

  markObfuscated(F, "custom-guard");
  return PreservedAnalyses::none();
}

} // namespace kagura
