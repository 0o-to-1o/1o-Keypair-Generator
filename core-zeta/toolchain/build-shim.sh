#!/usr/bin/env bash
set -eu

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="$HERE/zeta-llvm-missing-targets.c"
OUTPUT="$HERE/zeta-llvm-missing-targets.so"

if [ ! -f "$OUTPUT" ] || [ "$SOURCE" -nt "$OUTPUT" ]; then
    "${CC:-cc}" -O2 -fPIC -shared "$SOURCE" -o "$OUTPUT"
fi

chmod +x "$HERE/zetac-linux-x86_64"
printf '%s\n' "$OUTPUT"
