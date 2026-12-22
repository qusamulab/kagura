//===-- VMObfuscation.cpp - VM-based code virtualization pass -------------===//
//
// Turns a function into an encrypted bytecode blob executed by kagura's stack
// VM (runtime/core/vm_interpreter.c).  The bytecode contract — opcodes, the
// one-byte width operands, and the canonical value representation — is
// documented in include/kagura/VM.h and must be read alongside this file.
//
// Pipeline per function:
//   1. Lower the function's IR to kagura VM opcodes.  Lowering is all-or-
//      nothing: anything the VM cannot express makes lower() fail and the
//      function is left completely untouched.
//   2. XOR-encrypt the bytecode with a per-function 64-bit key.
//   3. Replace the body with a trampoline that packs the arguments into a
//      uint64_t array and calls kagura_vm_execute(blob, size, args, nargs,
//      pool, npool, key).
//
// Why all-or-nothing matters
// --------------------------
// This pass used to emit OP_NOP for every instruction it did not recognise —
// PHI nodes, calls, GEPs, allocas, selects and switches all fell into that
// bucket — and to silently skip an instruction whose operand it could not
// materialise.  canVirtualize() nevertheless accepted such functions, so the
// bytecode for anything past straight-line arithmetic was semantic garbage.
// For a loop it was worse than garbage: a lowered `br i1 %cmp` whose condition
// had been dropped pushed a literal 0, so the VM took the same edge forever and
// the program hung with no output.  A shape the pass cannot lower must never
// reach the interpreter.
//
// What is supported
// -----------------
//   Types:        iN for N <= 64, pointers, and void as a return type.
//   Instructions: integer binops, icmp, select, freeze, load/store (1/2/4/8
//                 byte, non-atomic), zext/sext/trunc/ptrtoint/inttoptr/bitcast,
//                 getelementptr, static-size alloca, PHI (lowered to
//                 stack-based parallel copies on each edge), br, switch, ret,
//                 unreachable, and direct calls to non-variadic functions whose
//                 parameters and result are integers or pointers.
//   Intrinsics:   llvm.abs/smax/smin/umax/umin on scalar integers, lowered back
//                 to the compare-and-select they replaced.  llvm.lifetime.*,
//                 llvm.assume and llvm.donothing are semantic no-ops for us and
//                 are dropped.  Every other intrinsic is unsupported.
//
// Everything else — floating point, vectors, aggregates held in registers,
// invoke/landingpad, atomics, va_arg, indirect and variadic calls, byval/sret
// arguments, dynamic allocas — makes the function ineligible.
//
//===----------------------------------------------------------------------===//

#include "kagura/Passes/VM.h"
#include "kagura/Utils.h"

#include "VMInternal.h"

#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"

#include <optional>

using namespace llvm;

namespace kagura {

// ── LLVM pass ────────────────────────────────────────────────────────────────

PreservedAnalyses VMObfuscationPass::run(Function &F,
                                         FunctionAnalysisManager &) {
  // C.1: The VM interpreter uses platform-specific indirect dispatch and
  // function pointer manipulation that does not lower correctly on Wasm.
  if (kagura::isWasmTarget(*F.getParent()))
    return PreservedAnalyses::all();

  // A naked function's body *is* its ABI, an available_externally body has to
  // stay identical to the one the linker may pick instead, and a personality
  // function means EH the VM cannot model.
  if (F.isDeclaration() || F.hasPersonalityFn() ||
      F.hasFnAttribute(Attribute::Naked) || F.hasAvailableExternallyLinkage())
    return PreservedAnalyses::all();
  if (!shouldObfuscate(F, "vm"))
    return PreservedAnalyses::all();
  const DataLayout &DL = F.getParent()->getDataLayout();
  if (DL.getPointerSizeInBits() != 64 || DL.getIndexSizeInBits(0) != 64 ||
      DL.isNonIntegralAddressSpace(0))
    return PreservedAnalyses::all();
  for (BasicBlock &BB : F)
    if (BB.hasAddressTaken())
      return PreservedAnalyses::all();

  auto Program = lowerToVM(F);
  if (!Program)
    return PreservedAnalyses::all();

  auto RNG = getModulePRNG(*F.getParent(), ("VMObfuscation:" + F.getName()).str());
  buildVMTrampoline(F, *Program, RNG);
  markObfuscated(F, "vm");
  return PreservedAnalyses::none();
}

} // namespace kagura
