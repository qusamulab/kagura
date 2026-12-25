//===-- AntiDebug.cpp - Anti-debug / Anti-Frida injection pass ------------===//
//
// Injects anti-analysis checks into module constructors so they run before
// any user code.  Targets: iOS and Android.
//
// iOS checks:
//   - sysctl PT_DENY_ATTACH (self-ptrace)
//   - Check for Frida dylib names in DYLD_INSERT_LIBRARIES
//   - Scan loaded dylibs via dyld_image_count / _dyld_get_image_name
//
// Android checks:
//   - Read /proc/self/maps for frida-agent / substrate entries
//   - Connect to 127.0.0.1:27042 (Frida default port) and abort if open
//   - Check /proc/self/status for TracerPid != 0
//
// The injected checks call abort() on detection.  Users can customize the
// response by providing a weak symbol: void kagura_on_tamper_detected(void).
//
//===----------------------------------------------------------------------===//

#include "kagura/Passes/AntiAnalysis.h"
#include "kagura/Utils.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

using namespace llvm;

namespace kagura {

/// Declare kagura_on_tamper_detected(), the weak hook applications override,
/// and give it an abort() default when nothing has defined it yet.
///
/// Looked up rather than created outright. Function::Create with a name the
/// module already has does not fail, it *renames*: with -kagura-bbcheck also
/// enabled — which the STRONG profile does — BasicBlockChecksum declares this
/// symbol first, and the definition here landed as
/// @kagura_on_tamper_detected.1. That left the real name an undefined
/// declaration and the default implementation a dead copy nobody calls, so
/// the pass silently stopped providing the abort() default it advertises.
static Function *getOrDefineTamperHook(Module &M) {
  LLVMContext &Ctx = M.getContext();
  auto *VoidFTy = FunctionType::get(Type::getVoidTy(Ctx), false);
  auto *AbortFn = getOrDeclare(M, "abort", VoidFTy);
  auto *HookFn = getOrDeclare(M, "kagura_on_tamper_detected", VoidFTy);
  HookFn->addFnAttr(Attribute::NoUnwind);
  // A body already present belongs to another kagura pass or to the user, and
  // either outranks this default.
  if (HookFn->isDeclaration()) {
    HookFn->setLinkage(Function::WeakAnyLinkage);
    IRBuilder<> B(BasicBlock::Create(Ctx, "entry", HookFn));
    B.CreateCall(AbortFn);
    B.CreateUnreachable();
  }
  return HookFn;
}

/// Append `ptrace(PT_DENY_ATTACH, 0, null, 0)` at B's insertion point.
/// ptrace is also available on Android for self-detection.
static void emitPtraceDenyAttach(Module &M, IRBuilder<> &B) {
  auto *Int32Ty = B.getInt32Ty();
  auto *PtrTy = PointerType::getUnqual(M.getContext());
  // int ptrace(int request, pid_t pid, caddr_t addr, int data)
  auto *PtraceFTy =
      FunctionType::get(Int32Ty, {Int32Ty, Int32Ty, PtrTy, Int32Ty}, false);
  auto *PtraceFn = getOrDeclare(M, "ptrace", PtraceFTy);
  B.CreateCall(PtraceFTy, PtraceFn,
               {B.getInt32(31 /*PT_DENY_ATTACH*/), B.getInt32(0),
                ConstantPointerNull::get(PtrTy), B.getInt32(0)});
}

/// Extend the check chain ending in Prev with `if (CheckName()) HookFn();`.
/// Returns the still unterminated block that continues the chain.
static BasicBlock *appendCheck(BasicBlock *Prev, StringRef CheckName,
                               StringRef BlockName, Function *HookFn) {
  Function *F = Prev->getParent();
  LLVMContext &Ctx = F->getContext();
  auto *CheckFTy = FunctionType::get(Type::getInt32Ty(Ctx), false);
  auto *CheckFn = getOrDeclare(*F->getParent(), CheckName, CheckFTy);
  auto *CheckBlock = BasicBlock::Create(Ctx, BlockName, F);
  auto *DetectBlock = BasicBlock::Create(Ctx, BlockName + ".det", F);
  auto *OkBlock = BasicBlock::Create(Ctx, BlockName + ".ok", F);

  IRBuilder<>(Prev).CreateBr(CheckBlock);

  IRBuilder<> CB(CheckBlock);
  auto *Result = CB.CreateCall(CheckFTy, CheckFn, {}, CheckName + ".r");
  CB.CreateCondBr(CB.CreateICmpNE(Result, CB.getInt32(0)), DetectBlock,
                  OkBlock);

  IRBuilder<> DB(DetectBlock);
  DB.CreateCall(HookFn->getFunctionType(), HookFn);
  DB.CreateBr(OkBlock); // An application override may return after reporting.

  return OkBlock;
}

/// Build void kagura_anti_debug_init() — a module constructor
static Function *buildAntiDebugConstructor(Module &M, bool AntiFramework,
                                            bool AntiPtrace) {
  LLVMContext &Ctx = M.getContext();
  auto *F = createCtorFunction(M, "kagura_anti_debug_init");
  F->addFnAttr(Attribute::NoUnwind);
  auto *End = BasicBlock::Create(Ctx, "end", F);

  Function *HookFn = getOrDefineTamperHook(M);

  IRBuilder<> B(&F->getEntryBlock());
  if (AntiPtrace && !isWindowsTarget(M)) {
    auto *PtraceBlock = BasicBlock::Create(Ctx, "ptrace_check", F, End);
    B.CreateBr(PtraceBlock);
    B.SetInsertPoint(PtraceBlock);
    emitPtraceDenyAttach(M, B);
  }
  B.CreateBr(End);

  BasicBlock *Cur = End;
  if (AntiFramework) {
    static constexpr struct { const char *Check, *Block; } Checks[] = {
        {"kagura_check_tracer_pid",     "check_tracer"},
        {"kagura_check_inline_hooks",   "check_hooks"},
        {"kagura_check_got_hooks",      "check_got"},
        {"kagura_check_sw_breakpoints", "check_sw_bp"},
        {"kagura_check_hw_breakpoints", "check_hw_bp"},
        {"kagura_check_emulator",       "check_emu"},
    };
    for (const auto &C : Checks)
      Cur = appendCheck(Cur, C.Check, C.Block, HookFn);
  }
  IRBuilder<>(Cur).CreateRetVoid();
  return F;
}

PreservedAnalyses AntiDebugPass::run(Module &M, ModuleAnalysisManager &) {
  // C.1: Anti-debug checks rely on platform syscalls (ptrace, /proc, Mach-O
  // dylib introspection) that do not exist in WebAssembly sandboxes.
  if (kagura::isWasmTarget(M))
    return PreservedAnalyses::all();

  auto *Ctor = buildAntiDebugConstructor(M, AntiFramework, AntiPtrace);
  // Register as module constructor (priority 0 = runs first)
  appendKaguraCtor(M, Ctor, CtorPriority::AntiDebug);
  return PreservedAnalyses::none();
}

} // namespace kagura
