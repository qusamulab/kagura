# Testing & Evaluation

## Unit / regression tests

After configuring CMake, build the test prerequisites and run the suite with
`cmake --build build --target check-kagura --parallel`. To rerun the tests
on an existing build, use the following command.

```bash
cd build && ctest --output-on-failure
```

Lit-based FileCheck tests live under `tests/lit/`. See
`tests/regression/README.md` and `tests/pass-inputs/README.md` for the test
matrix.

### Where to add tests

`tests/CMakeLists.txt` selects the pass driver and defines `check-kagura`.
In `tests/cmake/`, the `*Tests.cmake` files register tests with CTest.
The `run_*.cmake` scripts execute individual tests.

| Test | Files |
|:-----|:------|
| Pass pipeline | C inputs in `tests/pass-inputs/`, registrations in `tests/cmake/PassTests.cmake` |
| Static CLI flags | IR inputs in `tests/lit/`, registrations in `tests/cmake/StaticToolTests.cmake` |
| Runtime and compiler helper contracts | `tests/runtime/` and `tests/support/`, respectively |
| Integration and regression | Each suite keeps its own runner in `tests/integration/` or `tests/regression/` and uses `tests/cmake/kagura_driver.cmake` to run passes |

## Reproducible build verification

The script builds a standalone C program in two fresh directories and
compares the original and transformed IR, object files and executables.
It uses fixed source, seed, build ID and toolchain, maps path prefixes and
compares all linker metadata. This checks one pipeline on the current host.
Optional arguments in order are plugin path, C file with `main`, seed and build ID.

```bash
./scripts/ci/verify-reproducible.sh
# [kagura-repro] PASS: identical IR, object files and linked binaries.
```

## Build history and test reports

Set `BUILD_MS` to the measured build time in milliseconds. Use CTest 3.21+
for JUnit output. Run the report command even if tests fail.

```bash
ctest --test-dir build --output-junit results.xml
build/bin/kagura build-report --binary build/bin/kagura-opt \
  --elapsed-ms "$BUILD_MS" --junit build/results.xml \
  --history build/history.jsonl --label "$(git rev-parse --short HEAD)" \
  -o build/report.html
```

The standalone HTML shows the latest test results and compares size and time
with the last snapshot. Use a separate JSONL history per binary and build
configuration, with one writer at a time. Failed tests produce a report and
exit code 1. Empty suites are rejected. The Linux LLVM 19 job uploads
`kagura-linux-llvm19-report` and restores per-ref history when a cache exists.

## Mobile smoke tests

Set `LLVM_PREFIX` and `PLUGIN` to matching host LLVM and plugin paths.
`NDK_BIN` points to the NDK toolchain's host `bin` directory. iOS requires Xcode.

```bash
python3 tests/device/smoke.py android --plugin "$PLUGIN" --ndk-bin "$NDK_BIN" --build-only
python3 tests/device/smoke.py ios --plugin "$PLUGIN" --build-only
```

These commands verify a transformation and cross-link an ARM64 executable.
For a device run, replace `--build-only` with `--device SERIAL` for Android or
`--device UDID --profile PATH --identity NAME` for iOS. See
`tests/device/README.md` for signing requirements and device changes.

## Differential testing

Verify that obfuscated binaries produce the same output as plain binaries:

```bash
./scripts/ci/differential-test.sh
# [diff-test] arithmetic_test ... PASS
# [diff-test] combined_test   ... PASS
# Results: 8 passed, 0 failed, 0 skipped
```

## App Store / Google Play review risk assessment

Scan a compiled binary for patterns that may trigger store-review rejection
(non-PIE, plaintext API keys, debug symbols leaking selectors, …):

```bash
./scripts/cli/review-risk-assessment.sh path/to/MyApp.dylib --platform ios
# [HIGH    ] [SEC-PIE] ...
# [INFO    ] [ENC-DECL] No obvious encryption keyword references found.
# RESULT: No critical or high review risks detected.
```

## Security evaluation harnesses

```bash
# Symbolic execution resistance (angr)
cd tests/symbolic_exec && python3 run_angr_eval.py \
    --binary /tmp/my_binary --timeout 30

# Decompiler resistance (Ghidra)
cd tests/decompiler_eval && python3 run_ghidra_eval.py \
    --binary /tmp/my_binary --ghidra /path/to/ghidra

# Frida instrumentation resistance (probes F1-F8)
cd tests/frida_resistance && for s in probes/F*.js; do
    frida -l "$s" -f /tmp/my_binary
done

# Full red-team report
cd tests/redteam && python3 run_redteam.py \
    --binary /tmp/my_binary --report report.json
```

Each subdirectory has its own README — see
[`tests/symbolic_exec/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/symbolic_exec),
[`tests/decompiler_eval/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/decompiler_eval),
[`tests/frida_resistance/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/frida_resistance),
[`tests/redteam/README.md`](https://github.com/qusamulab/kagura/tree/main/tests/redteam).

## Additional analysis tools

| Script | Purpose |
|:-------|:--------|
| `scripts/cli/kagura-cli.py` | Config generator, audit log viewer, symbol map analyzer |
| `scripts/cli/kagura-diff.py` | Section / symbol / string diff between baseline and obfuscated binary (text or HTML report) |
| `scripts/cli/kagura-strip.py` | Post-build hygiene — zero out `LC_UUID` (Mach-O) / `.note.gnu.build-id` (ELF) so binaries don't leak rebuild fingerprints |
| `scripts/cli/variant_generator.py` | Per-customer / per-app variant generation with custom keys |
| `scripts/eval/attacker_cost_model.py` | Estimate attacker reverse-engineering cost (analyst-hours) |
| `scripts/eval/battery_impact.py` | Model battery / CPU impact of runtime passes |
| `scripts/cli/license_manager.py` | Generate, validate, and revoke time-limited license tokens |

### `kagura-diff` — what passes actually changed

Compare a baseline binary to an obfuscated one and show section growth,
symbol counts, and string-count delta. Useful for validating that a release
build really did strip plaintext API keys, hide non-public symbols, etc.

```bash
scripts/cli/kagura-diff.py baseline.dylib obfuscated.dylib
scripts/cli/kagura-diff.py baseline.dylib obfuscated.dylib --html report.html
```

### `kagura-strip` — scrub residual build metadata

The IR-level passes can't reach metadata the linker writes after them
(`LC_UUID`, `.note.gnu.build-id`, embedded build paths). Run `kagura-strip`
after `strip` to remove those:

```bash
# macOS / iOS
strip MyApp.dylib                       # remove debug symbols first
scripts/cli/kagura-strip.py MyApp.dylib     # zero out LC_UUID

# Linux / Android
llvm-strip MyApp.so
scripts/cli/kagura-strip.py MyApp.so        # remove .note.gnu.build-id + .comment
```
