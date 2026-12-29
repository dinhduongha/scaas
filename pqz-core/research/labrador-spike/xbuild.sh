#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# wasm32 build of the replay verifier/prover (research only), after build.sh: clang --target=wasm32-wasi -msimd128,
# SIMDe's wasm SIMD128 back-end, run under node's WASI (../agg-sig-spike/xrun_wasi.mjs with a preopen of out/).
# Toolchain parts from Ubuntu 24.04 packages, unpacked (no root) into deps/xroot: wasi-libc and the wasm32
# compiler-rt builtins; clang-18 and lld-18 are the host's. Recipe of ../agg-sig-spike/xbuild.sh.
# Usage: sh xbuild.sh   ->  bin/replay38.wasm32 (git-ignored)
set -eu
X=$(cd "$(dirname "$0")" && pwd)
A=$(cd "$X/../agg-sig-spike" && pwd)
D=$X/deps
L=$X/lazer
XR=$D/xroot
SIMDE=$(cd "$X/../../../vendor/simde-0.8.2" && pwd)
say() { echo "[lab-xbuild] $*"; }

if [ ! -d "$XR/usr/lib/wasm32-wasi" ]; then
    say "wasi packages into deps/xroot"
    mkdir -p "$D/xdeb" "$XR"
    (cd "$D/xdeb" && apt-get download wasi-libc libclang-rt-18-dev-wasm32)
    for f in "$D"/xdeb/*.deb; do dpkg -x "$f" "$XR"; done
fi
RD=$XR/usr/lib/llvm-18/lib/clang/18
[ -e "$RD/include" ] || ln -s /usr/lib/llvm-18/lib/clang/18/include "$RD/include"

LSRC="aesctr.c comkey.c constraints.c dachshund.c data.c fips202.c gaussian.c jlproj.c labradoodle.c
labrador_core.c labrador_tail.c labrador.c lnp.c ntt.c pack.c polx.c poly.c polz.c proofsystem.c rejection.c
labrados_python.c timing.c"
T="--target=wasm32-wasi --sysroot=$XR/usr -resource-dir=$RD -msimd128 -DSIMDE_FLOAT16_API=SIMDE_FLOAT16_API_PORTABLE \
-D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_SIGNAL -Wl,--max-memory=4294967296 -Wl,--stack-first \
-Wl,-z,stack-size=67108864 -lwasi-emulated-process-clocks -lwasi-emulated-signal"
# LaBRADOR assumes LP64: some 64-bit quantities sit in size_t, which is 32 bits on wasm32. Our patches (wasm32.sed,
# no-ops on LP64) go on a private copy of the sources, never on vendor/ or the native build's copy.
W=$D/labrados-wasm32
rm -rf "$W"
cp -r "$L/src/labrados" "$W"
(cd "$W" && sed -i -f "$X/wasm32.sed" dachshund.c)
mkdir -p "$X/bin"
say "bin/replay38.wasm32"
# shellcheck disable=SC2086
(cd "$W" && clang-18 $T -std=gnu2x -w -O3 -fwrapv -ffast-math -DNDEBUG -I"$A/portable-inc" -I"$SIMDE" \
    -include "$A/avx512shim.h" -I. -DLOGQ=38 "$X/replay.c" $LSRC "$A/xrandombytes.c" -o "$X/bin/replay38.wasm32" -lm) \
    >"$X/out-xbuild.log" 2>&1 || {
    say "FAIL: see out-xbuild.log"
    grep -m5 error "$X/out-xbuild.log" || tail -5 "$X/out-xbuild.log"
    exit 1
}
say ok
