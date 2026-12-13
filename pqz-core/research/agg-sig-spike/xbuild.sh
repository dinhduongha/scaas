#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Cross builds of orthus_agg for the portability reference platforms (research only), after build.sh:
#   aarch64: clang --target=aarch64-linux-gnu, SIMDe's NEON back-end; run under qemu-aarch64 (functional only);
#   wasm32:  clang --target=wasm32-wasi -msimd128, SIMDe's wasm SIMD128 back-end; run under node's WASI.
# Toolchain parts come from Ubuntu 24.04 packages, unpacked (no root) into deps/xroot: the arm64 cross libc and
# libgcc, wasi-libc, the wasm32 compiler-rt builtins and qemu-user-static. clang-18 and lld-18 are the host's.
# Usage: sh xbuild.sh [aarch64|wasm32]...   (default: both). Outputs orthus_agg.<arch> (git-ignored).
set -eu
X=$(cd "$(dirname "$0")" && pwd)
D=$X/deps
LB=$X/lazer/src/labrados
XR=$D/xroot
say() { echo "[agg-xbuild] $*"; }

if [ ! -d "$XR/usr/lib/wasm32-wasi" ] || [ ! -x "$XR/usr/bin/qemu-aarch64-static" ]; then
    say "cross packages into deps/xroot"
    mkdir -p "$D/xdeb" "$XR"
    (cd "$D/xdeb" && apt-get download wasi-libc libclang-rt-18-dev-wasm32 libc6-dev-arm64-cross libc6-arm64-cross \
        linux-libc-dev-arm64-cross libgcc-13-dev-arm64-cross libgcc-s1-arm64-cross &&
        apt-get download qemu-user-static=1:8.2.2+ds-0ubuntu1.16)
    for f in "$D"/xdeb/*.deb; do dpkg -x "$f" "$XR"; done
fi
# clang finds the wasm32 builtins under its resource directory: give it one with the host's headers.
RD=$XR/usr/lib/llvm-18/lib/clang/18
[ -e "$RD/include" ] || ln -s /usr/lib/llvm-18/lib/clang/18/include "$RD/include"

SRC="orthus.c orthus_pack.c pack.c labrador_core.c labradoodle.c labrador.c labrador_tail.c timing.c proofsystem.c
constraints.c comkey.c falcon_poly.c jlproj.c gaussian.c data.c polx.c poly.c polz.c ntt.c aesctr.c fips202.c
rejection.c lnp.c"
FAL="codec.c common.c falcon.c fft.c fpr.c keygen.c rng.c shake.c sign.c vrfy.c"
COMMON="-std=gnu2x -w -O3 -fwrapv -ffast-math -DNDEBUG -I$X/portable-inc -I$D/simde -include $X/avx512shim.h -I. \
-IFalcon-impl-20211101"

for arch in ${*:-aarch64 wasm32}; do
    case $arch in
        aarch64)
            T="--target=aarch64-linux-gnu --sysroot=$XR -march=armv8-a+aes -fuse-ld=lld -static"
            RB=randombytes.c
            ;;
        wasm32)
            T="--target=wasm32-wasi --sysroot=$XR/usr -resource-dir=$RD -msimd128 -DSIMDE_FLOAT16_API=SIMDE_FLOAT16_API_PORTABLE -D_WASI_EMULATED_PROCESS_CLOCKS \
-Wl,--max-memory=4294967296 -Wl,--stack-first -Wl,-z,stack-size=67108864 -lwasi-emulated-process-clocks"
            RB=$X/xrandombytes.c
            ;;
        *)
            say "unknown arch $arch"
            exit 1
            ;;
    esac
    say "orthus_agg.$arch"
    F=""
    for f in $FAL; do F="$F Falcon-impl-20211101/$f"; done
    # shellcheck disable=SC2086
    (cd "$LB" && clang-18 $T $COMMON "$X/orthus_agg.c" $SRC $RB $F -o "$X/orthus_agg.$arch" -lm) \
        >"$X/out-xbuild-$arch.log" 2>&1 || {
        say "FAIL: see out-xbuild-$arch.log"
        tail -5 "$X/out-xbuild-$arch.log"
        exit 1
    }
done
say ok
