# Regression corpus

Each `corpus/<name>.ll` is a small IR input. Its companion `<name>.meta`
describes the case and selects the pass pipeline. CTest registers each input
as `regression_<name>`. The runner checks the exit status, verifies the IR and
checks the optional `EXPECT` regular expression against the output.

## Run the corpus

From the repository root, after configuring a loadable plugin build, run

```bash
cmake --build build --parallel
ctest --test-dir build -L regression --output-on-failure
```

Static builds report a skip because the default optimization pipeline in
`kagura-opt` can remove the IR shape under test before the selected pass runs.

## Add a case

Add a descriptive `.ll` and `.meta` pair under `tests/regression/corpus/`.
For a numbered case, the helper creates the pair from an existing IR file.

```bash
tests/regression/scripts/add_crash.sh input.ll "Description of the case" 'function(kagura-sub)'
```

The helper chooses the next number after the highest existing numbered input
or metadata file. If another writer claims the same number, the helper
automatically tries the next one. It uses hard links within the corpus
directory to preserve existing files.

Use one setting per line in the metadata file.

- `PASS` selects the pipeline passed to `opt`.
- `DESCRIPTION` explains the behavior under test.
- `EXPECT` checks for evidence of the expected transformation. Choose a
  pattern that does not match the original input. The runner rejects matches on verifier-only IR. Omit it for cases that
  only require clean handling of the input.

Rebuild after adding files or editing metadata so CMake refreshes the tests.
