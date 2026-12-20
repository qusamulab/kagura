# scripts/

Three groups, split by who runs them. They used to sit in one flat directory,
where a tool you ship to customers looked exactly like a research estimator and
a repo self-check.

## `cli/` — tools you run against your own build

They take a binary, a config, or a customer list and produce an artefact.
`kagura-cli.py` and `kagura-diff.py` share their implementation with the Python
package under `mcp/src` (no MCP SDK needed for these scripts). Keep that directory
alongside the scripts, or install `./mcp` when distributing the scripts separately.

| Script | What it does |
|:-------|:-------------|
| `kagura-cli.py` | Initialize, validate and compare policies, generate an editor schema, diagnose LLVM, inspect logs and report build results |
| `kagura-diff.py` | Section / symbol / string diff between two builds of the same target |
| `kagura-strip.py` | Post-build hygiene: strip LC_UUID, build IDs and other residual metadata the IR passes cannot reach |
| `variant_generator.py` | Per-customer / per-app config + key material, so one leaked key does not unlock every build |
| `license_manager.py` | Generate, validate and revoke time-limited license tokens |
| `review-risk-assessment.sh` | Scan a binary for patterns that trip App Store / Google Play automated review |

## `eval/` — measurement and research

Estimators and benchmarks. Their output is a number to reason about, not an
artefact to ship, and none of them gates a build.

| Script | What it does |
|:-------|:-------------|
| `attacker_cost_model.py` | Estimated analyst-hours to understand a function under a given pass set |
| `battery_impact.py` | CPU-time overhead of the runtime's periodic work, translated to battery cost |
| `benchmarks/` | Size / speed / integrity benchmark subjects and `run_eval.sh` |

## `ci/` — checks on this repository

Run these before opening a PR; CI runs them too.

| Script | What it does |
|:-------|:-------------|
| `differential-test.sh` | Compiles each `tests/pass-inputs/` subject plain and obfuscated, runs both, asserts identical stdout |
| `verify-reproducible.sh` | Compares IR, objects and executables from two clean builds with a fixed seed and build ID |
| `gen-profiles.py` | Regenerates `integration/profiles/*.json` and the Python catalog from the registry/profile definitions; `--check` fails if stale |

`differential-test.sh` and `verify-reproducible.sh` need a built plugin
(`bash build.sh` first) and take the plugin path as `$1` if it is not at
`build/lib/Transforms/`.
