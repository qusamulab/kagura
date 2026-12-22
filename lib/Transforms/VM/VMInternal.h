//===-- VMInternal.h - Shared contract for the VM obfuscation pass -------===//
//
// Private interface shared between the three translation units that make up
// the VM obfuscation pass:
//
//   VMLowering.cpp     IR -> kagura VM bytecode (produces a VMProgram)
//   VMTrampoline.cpp   VMProgram -> encrypted blob + kagura_vm_execute call
//   VMObfuscation.cpp  the LLVM pass that wires the two together
//
// The bytecode contract itself (opcodes, operand widths, value representation)
// lives in include/kagura/VM.h; this header only exposes the boundary types
// and entry points the pass needs, so the lowering and trampoline internals
// stay file-local in their respective .cpp.
//
//===----------------------------------------------------------------------===//

#ifndef KAGURA_LIB_TRANSFORMS_VM_VMINTERNAL_H
#define KAGURA_LIB_TRANSFORMS_VM_VMINTERNAL_H

#include <cstdint>
#include <optional>
#include <vector>

namespace llvm {
class Constant;
class Function;
} // namespace llvm

namespace kagura {

class PRNG;

/// Everything buildVMTrampoline() needs from a successful lowering.
struct VMProgram {
  std::vector<uint8_t> BC;
  /// Constants the bytecode refers to by index: globals and callee addresses,
  /// which only the linker knows and so cannot be baked into the byte stream.
  std::vector<llvm::Constant *> Pool;
  /// Bytes of frame arena the function's allocas need.
  uint32_t FrameSize = 0;
};

/// Lower F's IR to kagura VM bytecode.  Lowering is all-or-nothing: any shape
/// the VM cannot express yields std::nullopt and the caller must leave F
/// untouched.  Nothing here mutates F.
std::optional<VMProgram> lowerToVM(llvm::Function &F);

/// Replace F's body with a trampoline that XOR-encrypts P's bytecode and calls
/// kagura_vm_execute to run it.  Only valid for a program produced by
/// lowerToVM() for the same F.
void buildVMTrampoline(llvm::Function &F, const VMProgram &P, PRNG &RNG);

} // namespace kagura

#endif // KAGURA_LIB_TRANSFORMS_VM_VMINTERNAL_H
