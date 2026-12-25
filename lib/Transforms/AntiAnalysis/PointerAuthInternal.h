//===-- PointerAuthInternal.h - Backends of the pointer-auth pass ---------===//
//
// Private interface between the pass and its two backends:
//
//   PointerAuth.cpp          target selection and backend dispatch
//   PointerAuthSoftware.cpp  XOR tagging, every target except arm64e and Wasm
//   PointerAuthHardware.cpp  llvm.ptrauth.*, arm64e
//
// Both backends replace each target's storage and require what the pass's
// target selection guarantees: every use is a plain load of the pointer or a
// plain store into the slot. Null-initialized targets are left alone. They
// return whether the module changed.
//
//===----------------------------------------------------------------------===//

#ifndef KAGURA_LIB_TRANSFORMS_ANTIANALYSIS_POINTERAUTHINTERNAL_H
#define KAGURA_LIB_TRANSFORMS_ANTIANALYSIS_POINTERAUTHINTERNAL_H

#include "llvm/ADT/ArrayRef.h"

namespace llvm {
class GlobalVariable;
class Module;
} // namespace llvm

namespace kagura {

bool protectWithSoftwarePAC(llvm::Module &M,
                            llvm::ArrayRef<llvm::GlobalVariable *> Targets);

bool protectWithHardwarePAC(llvm::Module &M,
                            llvm::ArrayRef<llvm::GlobalVariable *> Targets);

} // namespace kagura

#endif // KAGURA_LIB_TRANSFORMS_ANTIANALYSIS_POINTERAUTHINTERNAL_H
