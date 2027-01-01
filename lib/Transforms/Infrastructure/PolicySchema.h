//===-- PolicySchema.h - JSON policy keys and validation ------------------===//
//
// Private interface shared by the translation units behind -kagura-config:
//
//   PolicySchema.cpp     which keys exist, and the unknown-key diagnostic
//   PolicyValidator.cpp  strict validation (-kagura-config-strict)
//   ConfigLoader.cpp     reads the file and applies it to the opt:: flags
//
// The accepted keys are derived from PassRegistry.def, so the schema cannot
// drift from the pass list.
//
//===----------------------------------------------------------------------===//

#ifndef KAGURA_LIB_TRANSFORMS_INFRASTRUCTURE_POLICYSCHEMA_H
#define KAGURA_LIB_TRANSFORMS_INFRASTRUCTURE_POLICYSCHEMA_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/JSON.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace kagura {

/// Whether -kagura-config-strict was given.
bool isPolicyStrict();

/// Fold a policy-file key to its canonical spelling by replacing '-' with '_'.
///
/// The registry names passes with hyphens ("kagura-str-aes") and the policy
/// schema derives its keys by swapping in underscores ("str_aes"). Every
/// hand-written example in docs/ used the hyphen form instead, which no lookup
/// matched — and unknown keys used to be dropped without a word, so those
/// policy files silently protected nothing. The worst of them told an SDK
/// vendor to write `"anti-debug": false` for a soft-response build and then
/// shipped one that aborts on detection. Accepting both spellings on read
/// makes that entire class of bug impossible.
std::string canonicalKey(llvm::StringRef Key);

/// Map a registry CLI name to its JSON policy key: "kagura-str-aes" ->
/// "str_aes". Deriving the key means the policy schema cannot drift from the
/// pass list.
std::string jsonKeyFor(llvm::StringRef Cli);

/// Canonical keys the "passes" object accepts, generated from the registry.
std::vector<std::string> validPassKeys();

/// Canonical keys the "tuning" object accepts, generated from the registry.
std::vector<std::string> validTuningKeys();

/// Canonical keys the "string" object accepts.
std::vector<std::string> validStringKeys();

/// Canonical keys the "guard" object accepts.
std::vector<std::string> validGuardKeys();

/// One "passes", "tuning" or "string" object of a policy file, indexed by canonical key.
///
/// Two problems are solved here at once:
///   * hyphen/underscore tolerance (see canonicalKey), and
///   * unknown-key detection. Every lookup this class serves is generated from
///     PassRegistry.def, so any entry that no lookup ever claimed is a key the
///     loader physically cannot act on. applyPassesObject() in
///     ConfigLoader.cpp records four keys that were once lost exactly this
///     way, silently.
class PolicyObject {
  struct Entry {
    std::string Spelling;      ///< as written in the file, to quote back
    const llvm::json::Value *Value = nullptr;
    bool Claimed = false;
  };

  llvm::StringRef ObjectName;
  llvm::StringMap<Entry> Entries;

  const llvm::json::Value *find(llvm::StringRef CanonKey) {
    auto It = Entries.find(CanonKey);
    if (It == Entries.end())
      return nullptr;
    It->second.Claimed = true;
    return It->second.Value;
  }

public:
  PolicyObject(const llvm::json::Object &Obj, llvm::StringRef ObjectName)
      : ObjectName(ObjectName) {
    for (const auto &KV : Obj)
      Entries[canonicalKey(KV.first)] =
          Entry{llvm::StringRef(KV.first).str(), &KV.second, false};
  }

  std::optional<bool> getBoolean(llvm::StringRef Key) {
    const llvm::json::Value *V = find(Key);
    return V ? V->getAsBoolean() : std::nullopt;
  }
  std::optional<int64_t> getInteger(llvm::StringRef Key) {
    const llvm::json::Value *V = find(Key);
    return V ? V->getAsInteger() : std::nullopt;
  }
  std::optional<llvm::StringRef> getString(llvm::StringRef Key) {
    const llvm::json::Value *V = find(Key);
    return V ? V->getAsString() : std::nullopt;
  }

  /// Diagnose every key no registry row claimed. Returns true if there was at
  /// least one, so the caller can fail the build under -kagura-config-strict.
  bool reportUnclaimed(llvm::ArrayRef<std::string> Valid) const;
};

/// Strictly validate a policy, reporting every problem to stderr. Shared by
/// compilation and kagura-opt's check-only mode. Every flavor is validated,
/// even if it is not selected in this process.
bool validatePolicy(const llvm::json::Object &Policy);

} // namespace kagura

#endif // KAGURA_LIB_TRANSFORMS_INFRASTRUCTURE_POLICYSCHEMA_H
