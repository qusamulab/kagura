# tests/pass-inputs/

C source files used as inputs for **pass-level tests** (`tests/cmake/PassTests.cmake`).

Each file is:

1. Compiled to LLVM IR at both `-O0` and `-O2`
2. Transformed by `opt --load-pass-plugin` or the static `kagura-opt` driver
3. Checked by the LLVM verifier without comparing program output

These files may contain kagura annotation attributes and are **not** expected
to produce stable output as standalone binaries — they exist only to exercise
the pass transforms on realistic IR patterns.

See `tests/integration/subjects/` for executable smoke tests that verify
semantic correctness (obfuscated output must match plain output).
