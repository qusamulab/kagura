//===-- PolicySchema.cpp - JSON policy keys and unknown-key diagnostic ----===//

#include "PolicySchema.h"

#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>

using namespace llvm;

namespace kagura {

/// Turn the unknown-key diagnostic below into a build failure. Defined here
/// rather than in Options.cpp because only the policy code consults it, through
/// isPolicyStrict(); it exists so a CI job can refuse to ship a policy file
/// that has quietly stopped meaning anything.
static cl::opt<bool> ConfigStrict(
    "kagura-config-strict",
    cl::desc("[Kagura] Treat unknown keys in the -kagura-config policy file as "
             "errors instead of warnings"),
    cl::init(false));

bool isPolicyStrict() { return ConfigStrict; }

// ---- Accepted keys ---------------------------------------------------------

std::string canonicalKey(StringRef Key) {
  std::string Out = Key.str();
  std::replace(Out.begin(), Out.end(), '-', '_');
  return Out;
}

std::string jsonKeyFor(StringRef Cli) {
  return canonicalKey(Cli.drop_front(StringRef("kagura-").size()));
}

std::vector<std::string> validPassKeys() {
  std::vector<std::string> Keys;
#define KAGURA_FN_PASS(Flag, Cli, Desc, Ctor)  Keys.push_back(jsonKeyFor(Cli));
#define KAGURA_MOD_PASS(Flag, Cli, Desc, Ctor) Keys.push_back(jsonKeyFor(Cli));
#include "kagura/PassRegistry.def"
  Keys.push_back("dwarf"); // string-valued, no registry row
  return Keys;
}

std::vector<std::string> validTuningKeys() {
  std::vector<std::string> Keys;
#define KAGURA_TUNING(Flag, Cli, Type, Default, Desc)                          \
  Keys.push_back(jsonKeyFor(Cli));
#include "kagura/PassRegistry.def"
  return Keys;
}

std::vector<std::string> validStringKeys() { return {"aggressive", "scoped"}; }

std::vector<std::string> validGuardKeys() {
  return {"symbol", "inject", "match"};
}

/// Kagura options that exist, but only on the command line: they have no
/// PassRegistry.def row, so the "passes"/"tuning" reader cannot see them however
/// they are spelled. Returns the flag to use instead, or nullptr.
///
/// docs/configuration.md promises you can "control every pass setting in one
/// place", and these are the exceptions; saying so at the point of failure is
/// cheaper than making the reader find the caveat in the docs.
static const char *commandLineOnlyFlagFor(StringRef CanonKey) {
  static const struct { const char *Key, *Flag; } Table[] = {
      {"vtp",        "-kagura-vtp"},
      {"metrics",    "-kagura-metrics"},
      {"autoselect", "-kagura-autoselect"},
      {"lto_safe",   "-kagura-lto-safe"},
      {"o0_protect", "-kagura-o0-protect"},
      {"symmap",     "-kagura-symmap"},
      {"symmap_out", "-kagura-symmap-out"},
      {"build_id",   "-kagura-build-id"},
      {"audit",      "-kagura-audit"},
  };
  for (const auto &Row : Table)
    if (CanonKey == Row.Key)
      return Row.Flag;
  return nullptr;
}

// ---- Unknown-key diagnostic ------------------------------------------------

bool PolicyObject::reportUnclaimed(ArrayRef<std::string> Valid) const {
  bool Any = false;
  for (const auto &KV : Entries) {
    if (KV.second.Claimed)
      continue;
    Any = true;

    StringRef Written(KV.second.Spelling);
    std::string Canon = canonicalKey(Written);

    errs() << "[kagura] " << (isPolicyStrict() ? "error" : "warning")
           << ": unknown key \"" << Written << "\" in the \"" << ObjectName
           << "\" object of the policy file — it is ignored, so this "
              "setting has no effect";

    // A real flag that simply has no policy-file representation is a
    // different mistake from a typo, and telling the two apart is the
    // difference between "fix your spelling" and "this cannot be expressed
    // here at all, move it to the command line".
    if (const char *Flag = commandLineOnlyFlagFor(Canon)) {
      errs() << ". It is a command-line-only option: pass " << Flag
             << " instead.\n";
      continue;
    }

    // Otherwise a typo is by far the likeliest cause, so point at the
    // nearest real key — but only when the match is close enough that the
    // suggestion is more help than noise.
    StringRef Closest;
    unsigned BestDistance = ~0u;
    for (const std::string &Candidate : Valid) {
      unsigned D = StringRef(Canon).edit_distance(Candidate,
                                                  /*AllowReplacements=*/true);
      if (D < BestDistance) {
        BestDistance = D;
        Closest = Candidate;
      }
    }
    unsigned Threshold = std::max<unsigned>(1, Canon.size() / 3);
    if (!Closest.empty() && BestDistance <= Threshold)
      errs() << "; did you mean \"" << Closest << "\"?\n";
    else
      errs() << ".\n";
  }
  return Any;
}

} // namespace kagura
