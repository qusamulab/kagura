#!/usr/bin/env bash
# Compile and link a standalone C program twice with a fixed seed and build ID.
# Usage: verify-reproducible.sh [plugin_path] [input_c_file] [seed] [build_id]
# Exit 1 on differences, 2 on missing prerequisites. No output bytes are stripped.

set -euo pipefail

# --------------------------------------------------------------------------
# Defaults
# --------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OS="$(uname -s)"
if [[ "${OS}" == "Darwin" ]]; then
    PLUGIN="${1:-${REPO_ROOT}/build/lib/Transforms/KaguraObfuscator.dylib}"
else
    PLUGIN="${1:-${REPO_ROOT}/build/lib/Transforms/KaguraObfuscator.so}"
fi
INPUT="${2:-${REPO_ROOT}/tests/pass-inputs/combined_test.c}"
SEED="${3:-12345}"
BUILD_ID="${4:-repro}"

# --------------------------------------------------------------------------
# Tool resolution
# --------------------------------------------------------------------------
# LLVM_PREFIX is the project's convention — build.sh and CONTRIBUTING both use
# it — and has to be consulted before `brew --prefix llvm`. CI installs a
# versioned formula (llvm@17 … llvm@22) and exports LLVM_PREFIX, while
# `brew --prefix llvm` names whichever one happens to be the unversioned
# default: on a runner with only llvm@17 installed it names nothing at all.
#
# The Darwin branch also used to override an explicitly-set KAGURA_CLANG.
CLANG="${KAGURA_CLANG:-}"
OPT="${KAGURA_OPT:-}"

if [[ -z "${CLANG}" && -n "${LLVM_PREFIX:-}" ]]; then
    CLANG="${LLVM_PREFIX}/bin/clang"
    OPT="${LLVM_PREFIX}/bin/opt"
fi
if [[ -z "${CLANG}" ]] && command -v brew >/dev/null 2>&1; then
    BREW_LLVM="$(brew --prefix llvm 2>/dev/null || true)"
    if [[ -n "${BREW_LLVM}" && -x "${BREW_LLVM}/bin/clang" ]]; then
        CLANG="${BREW_LLVM}/bin/clang"
        OPT="${BREW_LLVM}/bin/opt"
    fi
fi
CLANG="${CLANG:-$(command -v clang 2>/dev/null || true)}"
OPT="${OPT:-$(command -v opt 2>/dev/null || true)}"

if [[ -z "${CLANG}" || ! -x "${CLANG}" ]]; then
    echo "ERROR: clang not found. Set KAGURA_CLANG or install LLVM." >&2
    exit 2
fi
if [[ -z "${OPT}" || ! -x "${OPT}" ]]; then
    echo "ERROR: opt not found. Set KAGURA_OPT or install LLVM." >&2
    exit 2
fi
if [[ ! -f "${PLUGIN}" ]]; then
    echo "ERROR: kagura plugin not found at: ${PLUGIN}" >&2
    echo "       Build the project first: cd build && cmake --build ." >&2
    exit 2
fi
if [[ ! -f "${INPUT}" ]]; then
    echo "ERROR: input file not found: ${INPUT}" >&2
    exit 2
fi

# Resolve relative arguments before changing to each clean build directory.
absolute_path() {
    (cd "$(dirname "$1")" && printf '%s/%s\n' "$PWD" "$(basename "$1")")
}
CLANG="$(absolute_path "$CLANG")"
OPT="$(absolute_path "$OPT")"
PLUGIN="$(absolute_path "$PLUGIN")"
INPUT="$(absolute_path "$INPUT")"
TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_WORK}"' EXIT
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"

build_once() (
    mkdir "$1"
    cd "$1"
    # Relative intermediate names keep the IR module ID and object name stable.
    # Map both source and build paths before code generation, including __FILE__.
    "$CLANG" -O0 -Xclang -disable-O0-optnone -S -emit-llvm -Werror=date-time \
        "-ffile-prefix-map=$(dirname "$INPUT")=src" "-ffile-prefix-map=$PWD=build" \
        -o input.ll "$INPUT"
    "$OPT" -load-pass-plugin="$PLUGIN" -kagura-seed="$SEED" -kagura-build-id="$BUILD_ID" \
        -passes="kagura-str,function(kagura-bbr,kagura-bbs,kagura-dci,kagura-sub,kagura-cse-break),verify" \
        -S -o transformed.ll input.ll
    "$CLANG" -c transformed.ll -o subject.o
    "$CLANG" subject.o -o subject
)

echo "[kagura-repro] Building twice (seed=$SEED, build ID=$BUILD_ID)..."
build_once "$TMPDIR_WORK/first"
build_once "$TMPDIR_WORK/second"
for file in input.ll transformed.ll subject.o subject; do
    first="$TMPDIR_WORK/first/$file"
    second="$TMPDIR_WORK/second/$file"
    if ! cmp "$first" "$second"; then
        echo "[kagura-repro] FAIL: $file differs" >&2
        if [[ "$file" == *.ll ]]; then
            diff -u "$first" "$second" | head -80 || true
        fi
        exit 1
    fi
done
echo "[kagura-repro] PASS: identical IR, object files and linked binaries."
