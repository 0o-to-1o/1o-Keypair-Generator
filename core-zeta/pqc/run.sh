#!/usr/bin/env bash
# run.sh — build and run the PQ verifier against its fixture.
#
# Self-contained on purpose: this folder is *not* part of core-zeta/build.sh and not in any
# order.txt, so nothing here reaches the wasm module the app ships.
#
#   compiler  core-zeta/toolchain/zetac-linux-x86_64
#   shim      core-zeta/toolchain/zeta-llvm-missing-targets.so (LD_PRELOAD for zetac only)
#   runtime   zeta_runtime.c (v1.1.0-beta: defines mem_get/…8) + zenith_runtime.c (malloc, print)
#   llc       /usr/lib/llvm21/bin/llc   (override with LLC=…)
#
# The LLVM shim must not be exported: with it preloaded, llc reports `Registered Targets: (none)`.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${ROOT:-$(cd "$HERE/../.." && pwd)}"
TC="${TC:-$ROOT/core-zeta/toolchain}"
PARTS="${PARTS:-$ROOT/core-zeta/vendor/zeta-crypto}"
OUT="${OUT:-/tmp/0o-pqc}"
SRC="$HERE/src"

ZETAC="${ZETAC:-$TC/zetac-linux-x86_64}"
SHIM="${SHIM:-$TC/zeta-llvm-missing-targets.so}"
LLVM_LIB="${LLVM_LIB:-/usr/lib/llvm21/lib}"

find_tool() {
    local name="$1" c
    for c in "${LLVM_BIN:+$LLVM_BIN/}$name" /usr/lib/llvm21/bin/$name /usr/lib/llvm-21/bin/$name; do
        [ -x "$c" ] && { printf '%s\n' "$c"; return 0; }
    done
    command -v "$name"
}

LLC="${LLC:-$(find_tool llc)}"
KAT="$SRC/kat.z"
if [ "${PQ_DEBUG:-0}" = "1" ]; then
    KAT="$SRC/dbg.z"
fi

for f in "$ZETAC" "$SHIM" "$LLC" "$TC/zeta_runtime.c" "$TC/zenith_runtime.c" \
         "$SRC/slh_dsa.z" "$KAT" "$SRC/vectors.z" \
         "$PARTS/tree.z" "$PARTS/hexout.z" "$PARTS/sha256.z"; do
    [ -f "$f" ] || { echo "missing: $f"; exit 1; }
done

mkdir -p "$OUT"
UNIT="$OUT/pqc.z"
BIN="$OUT/pqc"

{
    echo '// == vendor/zeta-crypto/tree.z';   cat "$PARTS/tree.z";   echo
    echo '// == vendor/zeta-crypto/hexout.z'; cat "$PARTS/hexout.z"; echo
    echo '// == vendor/zeta-crypto/sha256.z'; cat "$PARTS/sha256.z"; echo
    echo '// == src/slh_dsa.z';               cat "$SRC/slh_dsa.z";  echo
    echo '// == src/vectors.z';               cat "$SRC/vectors.z";  echo
    echo '// == kat';                         cat "$KAT";            echo
} > "$UNIT"

cc -O2 -fPIC -c "$TC/zeta_runtime.c" -o "$OUT/zeta_runtime.o" || exit 1
cc -O2 -fPIC -c "$TC/zenith_runtime.c" -o "$OUT/runtime.o" || exit 1

export LD_LIBRARY_PATH="$LLVM_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

LD_PRELOAD="$SHIM" "$ZETAC" "$UNIT" 2> "$OUT/pqc.raw" || true
sed -n '/; ModuleID/,$p' "$OUT/pqc.raw" | grep -v '^Error:' > "$OUT/pqc.ir"
grep -q '^define .*@main' "$OUT/pqc.ir" || {
    echo "compiler produced no usable module ($(wc -l < "$OUT/pqc.raw") diagnostic lines)"
    grep '^Error:' "$OUT/pqc.raw" | head -5
    exit 2
}

"$LLC" -O2 -filetype=obj "$OUT/pqc.ir" -o "$OUT/pqc.o" || exit 3
cc -O2 -no-pie "$OUT/pqc.o" "$OUT/zeta_runtime.o" "$OUT/runtime.o" \
    -Wl,--allow-multiple-definition -Wl,-l:libzstd.so.1 -Wl,-l:libz.so.1 \
    -lpthread -lm -o "$BIN" || exit 4

echo "built $BIN ($(stat -c%s "$BIN") bytes) from $(wc -l < "$UNIT") lines"
"$BIN"
echo "exit=$?"
