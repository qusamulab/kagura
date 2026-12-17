#!/bin/bash
# Run the corpus helper against an isolated, sparsely numbered fixture.
set -euo pipefail

work=$(mktemp -d "${TMPDIR:-/tmp}/kagura-corpus.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/scripts" "$work/corpus"
cp "$(dirname "${BASH_SOURCE[0]}")/add_crash.sh" "$work/scripts/"
cd "$work"
printf 'input\n' > "new case.ll"
add_case() {
  bash scripts/add_crash.sh "new case.ll" "test case" 'function(kagura-sub)'
}

add_case
cmp "new case.ll" corpus/crash_00001.ll
printf 'keep\n' > corpus/crash_00003.ll
add_case
grep -qx keep corpus/crash_00003.ll
cmp "new case.ll" corpus/crash_00004.ll

# A metadata-only case also reserves its ID, including leading zeroes.
printf 'keep\n' > corpus/crash_00008.meta
add_case
grep -qx keep corpus/crash_00008.meta
cmp "new case.ll" corpus/crash_00009.ll
grep -Fxq 'PASS=function(kagura-sub)' corpus/crash_00009.meta
grep -Fxq 'DESCRIPTION=test case' corpus/crash_00009.meta

if bash scripts/add_crash.sh missing.ll; then
  exit 1
fi
[[ ! -e corpus/crash_00010.ll && ! -e corpus/crash_00010.meta ]]

# Concurrent calls must publish distinct input/metadata pairs.
pids=()
for i in 1 2 3 4; do
  printf 'case-%s\n' "$i" > "input-$i.ll"
  bash scripts/add_crash.sh "input-$i.ll" "case-$i" &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid"
done
for id in 10 11 12 13; do
  base="corpus/crash_000$id"
  grep -Fxq "DESCRIPTION=$(cat "$base.ll")" "$base.meta"
done
