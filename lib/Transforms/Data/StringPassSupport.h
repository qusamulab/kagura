//===-- StringPassSupport.h - Pieces shared by the string passes ----------===//
//
// Private helpers for StringEncryption, StringEncryptionAES and
// WideStringEncryption: where a decrypted literal is stored, the cyclic XOR
// key, and the flag behind the lazy-decrypt guard.
//
// Use analysis and guard emission live in Support/StringUtils.cpp.
//
//===----------------------------------------------------------------------===//

#ifndef KAGURA_LIB_TRANSFORMS_DATA_STRINGPASSSUPPORT_H
#define KAGURA_LIB_TRANSFORMS_DATA_STRINGPASSSUPPORT_H

#include "kagura/Options.h"
#include "kagura/Utils.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/Twine.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Module.h"

#include <array>
#include <cstdint>
#include <vector>

namespace kagura {

/// Where a protected byte string lives once decrypted.
enum class StringPlacement {
  Unsupported, ///< No safe rewrite exists; leave the literal alone.
  Scoped,      ///< A per-call stack buffer, wiped after the call.
  Startup,     ///< Persistent storage, decrypted by a module constructor.
  Lazy,        ///< Persistent storage, decrypted on first use.
};

/// Pick the placement for GV from the string options and its uses.
inline StringPlacement selectStringPlacement(const llvm::GlobalVariable *GV) {
  if (opt::StringScoped && hasOnlyScopedStringUses(GV))
    return StringPlacement::Scoped;
  if (opt::StringAggressive)
    return StringPlacement::Startup;
  return hasOnlyGuardableUses(GV) ? StringPlacement::Lazy
                                  : StringPlacement::Unsupported;
}

/// Per-string XOR key, applied cyclically. The decrypt stubs index the key
/// modulo Length, so both sides must agree on it.
class XorStringKey {
public:
  static constexpr unsigned Length = 8;

  /// Draw a fresh key. One PRNG word covers all 8 bytes; keeping this in one
  /// place matters because the draw order determines every key in the module.
  explicit XorStringKey(PRNG &RNG) {
    uint64_t Rand = RNG.next();
    for (unsigned I = 0; I < Length; ++I)
      Bytes[I] = static_cast<uint8_t>((Rand >> (I * 8)) & 0xFF);
  }

  uint8_t byteFor(uint64_t Index) const { return Bytes[Index % Length]; }
  llvm::ArrayRef<uint8_t> bytes() const { return Bytes; }

  std::vector<uint8_t> encrypt(llvm::StringRef Plain) const {
    std::vector<uint8_t> Out(Plain.size());
    for (size_t I = 0; I < Plain.size(); ++I)
      Out[I] = static_cast<uint8_t>(Plain[I]) ^ byteFor(I);
    return Out;
  }

private:
  std::array<uint8_t, Length> Bytes;
};

/// Create the per-string i8 state consumed by emitLazyGuard(), initially 0.
inline llvm::GlobalVariable *createLazyFlag(llvm::Module &M,
                                            const llvm::Twine &Name) {
  auto *Int8Ty = llvm::Type::getInt8Ty(M.getContext());
  auto *Flag = new llvm::GlobalVariable(
      M, Int8Ty, /*isConstant=*/false, llvm::GlobalValue::PrivateLinkage,
      llvm::ConstantInt::get(Int8Ty, 0), Name);
  Flag->setAlignment(llvm::Align(1));
  return Flag;
}

} // namespace kagura

#endif // KAGURA_LIB_TRANSFORMS_DATA_STRINGPASSSUPPORT_H
