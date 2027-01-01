//===-- ConfigLoader.cpp - JSON policy file loader -------------------------===//
//
// Reads a JSON policy file and applies per-module and per-function settings.
//
// File format (JSON):
//
//   {
//     "profile": "BALANCED",          // FAST | BALANCED | STRONG | CUSTOM
//     "passes": {                      // override individual pass enables
//       "fla": true,
//       "bcf": false,
//       "str": true,
//       "str_aes": false,
//       "wstr": true,
//       "genc": true,
//       "mvo": true,
//       "honey": false,
//       "dwarf": "strip"
//     },
//     "tuning": {
//       "bcf_prob": 30,
//       "bcf_iter": 1,
//       "sub_iter": 2,
//       "dci_prob": 40
//     },
//     "allowlist": ["main", "JNI_OnLoad"],
//     "denylist":  ["test_*", "debug_*"]
//   }
//
// Profile presets are defined in ../Profiles.def.
//
// The loader is NOT a pass. loadConfigFileIfSpecified() is called from
// Plugin.cpp while the pipeline is being constructed, because that is where
// the opt:: flags are read to decide which passes to add. By the time any
// pass executes, the pipeline is already fixed.
// ConfigLoaderPass remains only so `opt -passes=kagura-config` stays valid.
//
// Precedence: explicit command-line flag > flavor block > passes/tuning object
// > profile preset > built-in default.
//
// The one deliberate exception is the symbol filter lists ("allowlist",
// "denylist", "protect"): those *merge* with an explicit command-line list
// rather than losing to it, because every entry in such a list is a symbol the
// user asked to be treated specially and dropping either source silently
// re-obfuscates it. See applyFilterList() below.
//
// Keys may be spelled with hyphens or underscores ("str-aes" == "str_aes");
// see canonicalKey().
//
// Pass key:   "kagura-config"
// CLI flag:   -kagura-config=<path>
//             -kagura-config-strict  (unknown keys become errors)
//
//===----------------------------------------------------------------------===//

#include "PolicySchema.h"
#include "kagura/Options.h"
#include "kagura/Passes/Infrastructure.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <string>

using namespace llvm;

namespace kagura {

// ---- Shared helpers --------------------------------------------------------

/// An option the user named explicitly on the command line outranks the config
/// file. Without this the config would silently clobber
/// `-kagura-config=p.json -kagura-fla=false`.
template <typename T> static bool setByUser(const cl::opt<T> &Flag) {
  return Flag.getNumOccurrences() > 0;
}

/// Assign a profile preset value, unless the user set that flag explicitly.
template <typename T, typename V> static void preset(cl::opt<T> &Flag, V Value) {
  if (!setByUser(Flag))
    Flag = static_cast<T>(Value);
}

// ---- Profile presets -------------------------------------------------------

/// Apply the FAST / BALANCED / STRONG preset named by Profile.
///
/// The table lives in Profiles.def, which is also what generates
/// integration/profiles/*.json, so a hand-written `{"profile": "BALANCED"}`
/// and the shipped balanced.json now describe the same binary. They did not:
/// the JSON enabled sv, anti_debug and tamper and this function did not.
static void applyProfile(StringRef Profile) {
  bool Known = false;

#define KAGURA_PROFILE_PASS(Prof, Flag, Value)                                 \
  if (Profile.equals_insensitive(#Prof)) {                                     \
    preset(opt::Flag, Value);                                                  \
    Known = true;                                                              \
  }
#define KAGURA_PROFILE_TUNING(Prof, Flag, Value)                               \
  KAGURA_PROFILE_PASS(Prof, Flag, Value)
#include "../Profiles.def"

  // "custom" means "I am listing the passes myself" and is not a typo. Any
  // other unrecognised name silently produced an unprotected build.
  if (!Known && !Profile.equals_insensitive("custom"))
    errs() << "[kagura] warning: unknown profile \"" << Profile
           << "\" — expected FAST, BALANCED, STRONG or CUSTOM. No preset "
              "applied; only the \"passes\" and \"tuning\" objects take "
              "effect.\n";
}

// ---- JSON policy loader ----------------------------------------------------

/// Returns true if the object contained a key the loader cannot act on.
static bool applyPassesObject(const json::Object &PassesJson) {
  PolicyObject Passes(PassesJson, "passes");

  // Note the lookup happens even when the flag is set by the user: the key is
  // still a *known* key, and skipping the lookup would make it show up in the
  // unknown-key diagnostic.
  auto getBool = [&](StringRef Cli, cl::opt<bool> &Flag) {
    auto V = Passes.getBoolean(jsonKeyFor(Cli));
    if (V && !setByUser(Flag))
      Flag = *V;
  };

  // Generated from the registry rather than written out by hand. The hand
  // written table this replaces had already lost cse_break, string_split,
  // bbcheck and elt — those keys were simply ignored in policy files, with no
  // diagnostic. reportUnclaimed() below is what makes the next such loss loud.
#define KAGURA_FN_PASS(Flag, Cli, Desc, Ctor)  getBool(Cli, opt::Flag);
#define KAGURA_MOD_PASS(Flag, Cli, Desc, Ctor) getBool(Cli, opt::Flag);
#include "kagura/PassRegistry.def"

  if (auto DwarfVal = Passes.getString("dwarf"))
    if (!setByUser(opt::DWARFMode))
      opt::DWARFMode = DwarfVal->str();

  return Passes.reportUnclaimed(validPassKeys());
}

/// Read one numeric tuning key, keyed off the registry row so the JSON schema
/// stays derived from the flag set. This used to hold its own copy of the
/// key-to-flag mapping.
template <typename T>
static void readTuning(PolicyObject &Tuning, StringRef Cli, cl::opt<T> &Flag) {
  auto V = Tuning.getInteger(jsonKeyFor(Cli));
  if (V && !setByUser(Flag))
    Flag = static_cast<T>(*V);
}

/// Returns true if the object contained a key the loader cannot act on.
static bool applyTuningObject(const json::Object &TuningJson) {
  PolicyObject Tuning(TuningJson, "tuning");
#define KAGURA_TUNING(Flag, Cli, Type, Default, Desc)                          \
  readTuning(Tuning, Cli, opt::Flag);
#include "kagura/PassRegistry.def"
  return Tuning.reportUnclaimed(validTuningKeys());
}

static bool applyStringObject(const json::Object &StringJson) {
  PolicyObject StringPolicy(StringJson, "string");
  if (auto V = StringPolicy.getBoolean("aggressive"))
    if (!setByUser(opt::StringAggressive))
      opt::StringAggressive = *V;
  if (auto V = StringPolicy.getBoolean("scoped"))
    if (!setByUser(opt::StringScoped))
      opt::StringScoped = *V;
  return StringPolicy.reportUnclaimed(validStringKeys());
}

/// Configure the custom-guard pass. This object only tunes the pass; enabling
/// it is still `"passes": { "custom_guard": true }` like every other pass, so
/// the object is inert without that. "match" accepts a single pattern string
/// or an array of patterns, joined into the comma list the flag expects.
static bool applyGuardObject(const json::Object &GuardJson) {
  PolicyObject Guard(GuardJson, "guard");
  if (auto V = Guard.getString("symbol"))
    if (!setByUser(opt::GuardSymbol))
      opt::GuardSymbol = V->str();
  if (auto V = Guard.getString("inject"))
    if (!setByUser(opt::GuardInject))
      opt::GuardInject = V->str();
  // "match" is read directly so it can be either a string or an array; the
  // PolicyObject accessors above are scalar-only.
  if (!setByUser(opt::GuardMatch)) {
    if (const auto *V = GuardJson.get("match")) {
      if (auto S = V->getAsString()) {
        opt::GuardMatch = S->str();
      } else if (const auto *Arr = V->getAsArray()) {
        std::string Combined;
        for (const auto &Elem : *Arr)
          if (auto P = Elem.getAsString()) {
            if (!Combined.empty())
              Combined += ',';
            Combined += P->str();
          }
        opt::GuardMatch = Combined;
      }
    }
  }
  // Claim "match" regardless of its JSON type so it is not flagged as unknown.
  (void)Guard.getString("match");
  return Guard.reportUnclaimed(validGuardKeys());
}

/// Preserve the existing list semantics: retain an explicit CLI list, then
/// append this policy layer. A flavor replaces the base list unless the CLI
/// list was explicitly set; an absent or empty array leaves the flag alone.
static void applyFilterList(const json::Object &Policy, StringRef Key,
                            cl::opt<std::string> &Flag) {
  const auto *Array = Policy.getArray(Key);
  if (!Array)
    return;

  std::string Combined = setByUser(Flag) ? Flag.getValue() : std::string();
  for (const auto &Value : *Array) {
    if (auto Pattern = Value.getAsString()) {
      if (!Combined.empty())
        Combined += ',';
      Combined += Pattern->str();
    }
  }
  if (!Combined.empty())
    Flag = Combined;
}

/// Apply one policy layer in precedence order. Both the base policy and the
/// selected flavor use this path so their supported settings stay in sync.
/// Returns true if any settings object contains an unknown key.
static bool applyPolicySettings(const json::Object &Policy) {
  if (auto Profile = Policy.getString("profile"))
    applyProfile(*Profile);

  bool UnknownKeys = false;
  if (const auto *Passes = Policy.getObject("passes"))
    UnknownKeys |= applyPassesObject(*Passes);
  if (const auto *Tuning = Policy.getObject("tuning"))
    UnknownKeys |= applyTuningObject(*Tuning);
  if (const auto *Strings = Policy.getObject("string"))
    UnknownKeys |= applyStringObject(*Strings);
  if (const auto *Guard = Policy.getObject("guard"))
    UnknownKeys |= applyGuardObject(*Guard);

  applyFilterList(Policy, "allowlist", opt::AllowList);
  applyFilterList(Policy, "denylist", opt::DenyList);
  applyFilterList(Policy, "protect", opt::ProtectList);
  return UnknownKeys;
}

static void configReadError() {
  report_fatal_error("[kagura] cannot read the requested policy file", false);
}

// ---- Entry point ------------------------------------------------------------

void loadConfigFileIfSpecified() {
  // Parse at most once. Plugin.cpp calls this every time it builds a pipeline,
  // and re-applying would undo any flag a later caller had adjusted.
  static bool Loaded = false;
  if (Loaded)
    return;
  Loaded = true;

  StringRef ConfigPath = kagura::opt::ConfigFile;
  if (ConfigPath.empty())
    return;

  // Load file
  auto BufOrErr = MemoryBuffer::getFile(ConfigPath);
  if (!BufOrErr) {
    errs() << "[kagura] ConfigLoader: cannot open " << ConfigPath
           << ": " << BufOrErr.getError().message() << "\n";
    configReadError();
    return;
  }

  // Parse JSON
  auto JsonOrErr = json::parse((*BufOrErr)->getBuffer());
  if (!JsonOrErr) {
    errs() << "[kagura] ConfigLoader: JSON parse error in " << ConfigPath
           << ": " << toString(JsonOrErr.takeError()) << "\n";
    configReadError();
    return;
  }

  auto *Root = JsonOrErr->getAsObject();
  if (!Root) {
    errs() << "[kagura] ConfigLoader: root must be a JSON object\n";
    configReadError();
    return;
  }

  if (isPolicyStrict() && !validatePolicy(*Root))
    report_fatal_error("[kagura] -kagura-config-strict: invalid policy file", false);

  // Select the flavor layer, which is applied after the base policy.
  const char *FlavorEnv = std::getenv("KAGURA_FLAVOR");
  const json::Object *FlavorRoot = nullptr;
  if (FlavorEnv && *FlavorEnv) {
    if (auto *FlavorsObj = Root->getObject("flavors"))
      FlavorRoot = FlavorsObj->getObject(FlavorEnv);
  }

  bool UnknownKeys = applyPolicySettings(*Root);

  // audit_out is a base-policy setting. An explicit CLI value wins.
  if (!setByUser(opt::AuditLogOut))
    if (auto AuditOut = Root->getString("audit_out"))
      opt::AuditLogOut = AuditOut->str();

  if (FlavorRoot)
    UnknownKeys |= applyPolicySettings(*FlavorRoot);

  // A policy file that no longer means what it says is a silent downgrade of
  // the shipped binary, so let a build opt into failing on one.
  if (UnknownKeys && isPolicyStrict())
    report_fatal_error("[kagura] -kagura-config-strict: the policy file "
                       "contains keys the loader does not understand",
                       /*gen_crash_diag=*/false);
}

// ---- Pass entry point -------------------------------------------------------

/// Kept so `opt -passes=kagura-config` stays valid. The real work happens in
/// loadConfigFileIfSpecified(), which Plugin.cpp calls before it builds the
/// pipeline; by the time a pass runs it is far too late to influence which
/// passes were added.
PreservedAnalyses ConfigLoaderPass::run(Module &, ModuleAnalysisManager &) {
  loadConfigFileIfSpecified();
  return PreservedAnalyses::all(); // flags only, no IR modification
}

} // namespace kagura
