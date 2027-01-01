//===-- PolicyValidator.cpp - Strict JSON policy validation ---------------===//
//
// Backs -kagura-config-strict and `kagura-opt -kagura-config-check`. Each
// top-level policy key has its own checker, and every problem is reported
// before the policy is rejected.
//
//===----------------------------------------------------------------------===//

#include "PolicySchema.h"

#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

using namespace llvm;

namespace kagura {

namespace {

/// Validates one policy layer: the root object or a single flavor.
class PolicyValidator {
public:
  explicit PolicyValidator(bool Root) : Root(Root) {}

  bool validate(const json::Object &Policy) {
    for (const auto &KV : Policy)
      checkEntry(KV.first, KV.second);
    return Valid;
  }

private:
  /// Flavors cannot nest, and output/metadata keys only make sense at the root.
  const bool Root;
  bool Valid = true;

  void error(StringRef Key, StringRef Message) {
    errs() << "[kagura] error: policy key \"" << Key << "\": " << Message
           << "\n";
    Valid = false;
  }

  void checkEntry(StringRef Key, const json::Value &Value) {
    if (Key == "profile")
      checkProfile(Key, Value);
    else if (Key == "passes")
      checkSettings(Key, Value, validPassKeys(),
                    &PolicyValidator::checkPassSetting);
    else if (Key == "tuning")
      checkSettings(Key, Value, validTuningKeys(),
                    &PolicyValidator::checkTuningSetting);
    else if (Key == "string")
      checkSettings(Key, Value, validStringKeys(),
                    &PolicyValidator::checkBoolean);
    else if (Key == "allowlist" || Key == "denylist" || Key == "protect")
      checkSymbolList(Key, Value);
    else if (Key == "guard")
      checkGuard(Key, Value);
    else if (Root && Key == "require")
      checkRequire(Key, Value);
    else if (Root && Key == "flavors")
      checkFlavors(Key, Value);
    else if (Root && Key == "audit_out")
      checkAuditOut(Key, Value);
    else if (Root && Key == "_generated")
      return; // Profile-generator metadata, not an executable policy setting.
    else
      error(Key, "unknown root or policy-layer setting");
  }

  void checkProfile(StringRef Key, const json::Value &Value) {
    auto V = Value.getAsString();
    if (!V || (!V->equals_insensitive("FAST") &&
               !V->equals_insensitive("BALANCED") &&
               !V->equals_insensitive("STRONG") &&
               !V->equals_insensitive("CUSTOM")))
      error(Key, "expected FAST, BALANCED, STRONG or CUSTOM");
  }

  // ---- Settings objects ("passes", "tuning", "string") ---------------------

  /// Checks one setting whose canonical key is already known to be valid.
  /// Spelling is the key as written in the file, to quote back.
  using SettingCheck = void (PolicyValidator::*)(StringRef Spelling,
                                                 StringRef Canon,
                                                 const json::Value &Value);

  void checkSettings(StringRef Key, const json::Value &Value,
                     const std::vector<std::string> &Known,
                     SettingCheck Check) {
    const json::Object *Obj = Value.getAsObject();
    if (!Obj) {
      error(Key, "expected an object");
      return;
    }

    StringMap<bool> Seen;
    for (const auto &Setting : *Obj) {
      std::string Canon = canonicalKey(Setting.first);
      if (!Seen.try_emplace(Canon, true).second)
        error(Setting.first, "duplicate hyphen/underscore aliases");
      if (is_contained(Known, Canon))
        (this->*Check)(Setting.first, Canon, Setting.second);
    }

    PolicyObject Names(*Obj, Key);
    for (const auto &Name : Known)
      (void)Names.getBoolean(Name); // Claim names; values were checked above.
    Valid &= !Names.reportUnclaimed(Known);
  }

  void checkBoolean(StringRef Spelling, StringRef, const json::Value &Value) {
    if (!Value.getAsBoolean())
      error(Spelling, "expected a boolean");
  }

  void checkPassSetting(StringRef Spelling, StringRef Canon,
                        const json::Value &Value) {
    if (Canon != "dwarf") {
      checkBoolean(Spelling, Canon, Value);
      return;
    }
    auto V = Value.getAsString();
    if (!V || (*V != "keep" && *V != "strip" && *V != "obfuscate"))
      error(Spelling, "expected keep, strip or obfuscate");
  }

  void checkTuningSetting(StringRef Spelling, StringRef Canon,
                          const json::Value &Value) {
#define KAGURA_TUNING(Flag, Cli, Type, Default, Desc)                          \
    if (Canon == jsonKeyFor(Cli))                                              \
      checkTuningValue(Spelling, Value, std::numeric_limits<Type>::max(),      \
                       StringRef(Desc).contains("[0-100]"));
#include "kagura/PassRegistry.def"
  }

  void checkTuningValue(StringRef Spelling, const json::Value &Value,
                        uint64_t Max, bool IsProbability) {
    auto V = Value.getAsInteger();
    if (!V || *V < 0 || static_cast<uint64_t>(*V) > Max)
      error(Spelling, "integer outside the supported range");
    else if (IsProbability && *V > 100)
      error(Spelling, "expected a probability in [0, 100]");
  }

  // ---- Other top-level keys ------------------------------------------------

  void checkSymbolList(StringRef Key, const json::Value &Value) {
    const json::Array *Patterns = Value.getAsArray();
    if (!Patterns) {
      error(Key, "expected an array of symbol patterns");
      return;
    }
    for (const auto &Pattern : *Patterns) {
      auto V = Pattern.getAsString();
      if (!V || V->empty() || V->contains(','))
        error(Key, "expected nonempty symbol patterns without commas");
    }
  }

  void checkFlavors(StringRef Key, const json::Value &Value) {
    const json::Object *Flavors = Value.getAsObject();
    if (!Flavors) {
      error(Key, "expected an object of policy layers");
      return;
    }
    for (const auto &Flavor : *Flavors) {
      if (const json::Object *Layer = Flavor.second.getAsObject())
        Valid &= PolicyValidator(/*Root=*/false).validate(*Layer);
      else
        error(Flavor.first, "expected a policy object");
    }
  }

  void checkAuditOut(StringRef Key, const json::Value &Value) {
    auto V = Value.getAsString();
    if (!V || V->empty())
      error(Key, "expected a nonempty output path");
  }

  // ---- Custom-guard object -------------------------------------------------

  void checkGuard(StringRef Key, const json::Value &Value) {
    const json::Object *Obj = Value.getAsObject();
    if (!Obj) {
      error(Key, "expected an object");
      return;
    }
    for (const auto &Setting : *Obj) {
      StringRef K = Setting.first;
      if (K == "symbol") {
        auto V = Setting.second.getAsString();
        if (!V || V->empty())
          error(K, "expected a nonempty guard function name");
      } else if (K == "inject") {
        auto V = Setting.second.getAsString();
        if (!V || (*V != "entry" && *V != "return" && *V != "both"))
          error(K, "expected entry, return or both");
      } else if (K == "match") {
        checkGuardMatch(K, Setting.second);
      } else {
        error(K, "unknown guard setting (expected symbol, inject or match)");
      }
    }
  }

  void checkGuardMatch(StringRef Key, const json::Value &Value) {
    if (auto S = Value.getAsString()) {
      if (S->empty() || S->contains(','))
        error(Key, "expected a nonempty pattern without commas");
      return;
    }
    const json::Array *Patterns = Value.getAsArray();
    if (!Patterns) {
      error(Key, "expected a pattern string or an array of patterns");
      return;
    }
    for (const auto &Pattern : *Patterns) {
      auto V = Pattern.getAsString();
      if (!V || V->empty() || V->contains(','))
        error(Key, "expected nonempty patterns without commas");
    }
  }

  // ---- Coverage requirements (consumed by `kagura audit-check`, not the
  // compiler). Validated for shape here so a malformed gate fails strict
  // checking rather than silently never matching.

  void checkRequire(StringRef Key, const json::Value &Value) {
    const json::Array *Rules = Value.getAsArray();
    if (!Rules) {
      error(Key, "expected an array of { match, passes } rules");
      return;
    }
    for (const auto &Rule : *Rules) {
      const json::Object *Obj = Rule.getAsObject();
      if (!Obj) {
        error(Key, "each require rule must be an object");
        continue;
      }
      auto Match = Obj->getString("match");
      if (!Match || Match->empty() || Match->contains(','))
        error(Key, "each require rule needs a nonempty \"match\" pattern "
                   "without commas");
      const json::Array *Passes = Obj->getArray("passes");
      if (!Passes || Passes->empty()) {
        error(Key, "each require rule needs a nonempty \"passes\" array");
        continue;
      }
      std::vector<std::string> Valid = validPassKeys();
      for (const auto &P : *Passes) {
        auto Name = P.getAsString();
        if (!Name || !is_contained(Valid, canonicalKey(*Name)))
          error(Key, "require rule lists an unknown pass key");
      }
      for (const auto &KV : *Obj)
        if (KV.first != "match" && KV.first != "passes")
          error(Key, "unknown key in a require rule (expected match, passes)");
    }
  }
};

} // namespace

bool validatePolicy(const json::Object &Policy) {
  return PolicyValidator(/*Root=*/true).validate(Policy);
}

} // namespace kagura
