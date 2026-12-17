#!/bin/bash
# Add a numbered input and its companion metadata without replacing old cases.
set -euo pipefail

if (( $# < 1 || $# > 3 )); then
  echo "Usage: $0 <input.ll> [description] [pass-pipeline]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORPUS_DIR="$SCRIPT_DIR/../corpus"
INPUT="$1"
DESCRIPTION="${2:-}"
PASS="${3:-function(kagura-fla,kagura-sub,kagura-bcf)}"

# IDs can be sparse. Either half of a case reserves the number.
next_id=1
for path in "$CORPUS_DIR"/crash_*.{ll,meta}; do
  if [[ ${path##*/} =~ ^crash_([0-9]+)\.(ll|meta)$ ]]; then
    id=$((10#${BASH_REMATCH[1]}))
    if (( id >= next_id )); then
      next_id=$((id + 1))
    fi
  fi
done

# Publish the .ll last so CMake always finds its metadata.
stage=$(mktemp -d "$CORPUS_DIR/.add-case.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cat < "$INPUT" > "$stage/input"
printf 'PASS=%s\nDESCRIPTION=%s\n' "$PASS" "$DESCRIPTION" > "$stage/metadata"

# Claim the ID with an exclusive hard link. Retry only a name collision.
while true; do
  printf -v base 'crash_%05d' "$next_id"
  next_id=$((next_id + 1))
  if [[ -e "$CORPUS_DIR/$base.ll" || -e "$CORPUS_DIR/$base.meta" ]]; then
    continue
  fi
  if ln "$stage/metadata" "$CORPUS_DIR/$base.meta" 2>"$stage/error"; then
    break
  fi
  if [[ ! -e "$CORPUS_DIR/$base.meta" ]]; then
    cat "$stage/error" >&2
    exit 1
  fi
done
if ! ln "$stage/input" "$CORPUS_DIR/$base.ll"; then
  rm "$CORPUS_DIR/$base.meta"
  exit 1
fi

echo "Added: $base.ll"
echo "  Pass: $PASS"
echo "  Description: $DESCRIPTION"
