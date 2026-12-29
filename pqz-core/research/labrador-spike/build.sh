#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# LaBRADOR spike (research only, UNAUDITED; owner 2026-12-21): build LaZer b958e24 with LaBRADOR c1ae0e6 (the
# toolkit paper's LNP-Lite + LaBRADOS + LaBRADOR, ePrint 2026/1289) and its Python module on an x86-64 host without
# AVX-512. Run it through scripts/capped (LAB_REBUILD=1 rebuilds the libraries and the Python module too):
#   scripts/capped sh pqz-core/research/labrador-spike/build.sh
# Inputs (scripts/vendor.sh install research, then check): vendor/lazer-b958e24, vendor/labrador-c1ae0e6,
# vendor/simde-0.8.2. Nothing under vendor/ is edited: lazer/ (git-ignored) is a clone of the LaZer package with the
# LaBRADOR package copied in as its submodule src/labrados. The AVX-512 intrinsics run through SIMDe plus the shim of
# ../agg-sig-spike (avx512shim.h, checked there by test_shim.c). Two LaBRADOR builds:
#   lazer/liblabrador38.so etc.   AVX2 (SIMDe x86 paths, -march=native)
#   portable-lib/liblabrador*.so  SIMDe portable C, -march=x86-64 (select with LD_LIBRARY_PATH)
set -eu
X=$(cd "$(dirname "$0")" && pwd)
R=$(cd "$X/../../.." && pwd)
A=$R/pqz-core/research/agg-sig-spike
L=$X/lazer
D=$X/deps
SIMDE=$R/vendor/simde-0.8.2
say() { echo "[lab-build] $*"; }

sh "$R/scripts/vendor.sh" check research >/dev/null
if [ ! -d "$L" ]; then
    git -c advice.detachedHead=false clone -q "$R/vendor/lazer-b958e24" "$L"
    rm -rf "$L/src/labrados" && mkdir -p "$L/src/labrados"
    (cd "$R/vendor/labrador-c1ae0e6" && tar --exclude=.git -cf - .) | tar -xf - -C "$L/src/labrados"
fi
mkdir -p "$D"
if [ ! -f "$D/root/usr/include/mpfr.h" ]; then
    say "gmp/mpfr headers"
    (cd "$D" && apt-get download libgmp-dev libmpfr-dev >/dev/null && for d in ./*.deb; do dpkg -x "$d" root; done)
fi
mkdir -p "$D/lib"
ln -sf /usr/lib/x86_64-linux-gnu/libgmp.so.10 "$D/lib/libgmp.so"
ln -sf /usr/lib/x86_64-linux-gnu/libmpfr.so.6 "$D/lib/libmpfr.so"
INC="-I$D/root/usr/include -I$D/root/usr/include/x86_64-linux-gnu"

cd "$L/third_party"
if [ ! -f hexl-development/build/hexl/lib64/libhexl.a ]; then
    say "hexl"
    rm -rf hexl-development && unzip -q hexl-development.zip
    (cd hexl-development && cmake -S . -B build -DHEXL_BENCHMARK=OFF -DHEXL_TESTING=OFF \
        -DCpuFeatures_DIR="$R/pqz-core/research/upstream/stub/cpuf" >"$X/out-hexl.log" 2>&1 &&
        cmake --build build -j4 >>"$X/out-hexl.log" 2>&1)
    mkdir -p hexl-development/build/hexl/lib64 && cp hexl-development/build/hexl/lib/libhexl.a hexl-development/build/hexl/lib64/
    touch hexl-development
fi

cd "$L"
LCF="-Wall -O3 -g -march=native -mtune=native -fomit-frame-pointer -DFALCON_FPNATIVE -DFALCON_AVX2 -DFALCON_FMA -DNDEBUG -fno-strict-aliasing -fPIC"
say "liblazer.so"
make lazer.h liblazer.so CPPFLAGS="$INC" CFLAGS="$LCF $INC" >"$X/out-lazer.log" 2>&1
say "libhash.so (the paper's lattice hash; AVX-512 through SIMDe)"
make libhash.so CPPFLAGS="$INC" CFLAGS="$LCF $INC -w -I$SIMDE -include $A/avx512shim.h -L$D/lib" >"$X/out-hash.log" 2>&1
TFLAGS=${LAB_TIMING:+-DTIMING -DTIMING_DEPTH=$LAB_TIMING}
BASE="$TFLAGS -std=gnu2x -w -fmax-errors=1 -flto=auto -fwrapv -ffast-math -O3 -DNDEBUG -fvisibility=hidden -g"
mkdir -p "$X/portable-lib"
for q in 32 36 38; do
    [ -z "${LAB_REBUILD:-}" ] && [ -f "$X/portable-lib/liblabrador$q.so" ] && [ -f "liblabrador$q.so" ] && continue
    say "portable-lib/liblabrador$q.so (SIMDe portable C, x86-64 baseline)"
    rm -f "liblabrador$q.so"
    make "liblabrador$q.so" LABRADOR_CFLAGS="$BASE -march=x86-64 -DSIMDE_NO_NATIVE -I$A/portable-inc -I$SIMDE \
        -include $A/avx512shim.h" >"$X/out-labrador-portable-$q.log" 2>&1
    mv "liblabrador$q.so" "$X/portable-lib/"
    say "liblabrador$q.so (AVX-512 through SIMDe on AVX2) $TFLAGS"
    make "liblabrador$q.so" LABRADOR_CFLAGS="$BASE -march=native -mtune=native -I$SIMDE -include $A/avx512shim.h" \
        >"$X/out-labrador-$q.log" 2>&1
done
n=$(objdump -d "$X/portable-lib/liblabrador38.so" | grep -cE '%[yz]mm|[[:space:]]aes(enc|dec|keygen)|[[:space:]]popcnt') || true
[ "$n" = 0 ] || {
    say "FAIL: portable liblabrador38.so holds $n AVX / AES-NI / POPCNT instructions"
    exit 1
}
LSRC="aesctr.c comkey.c constraints.c cpucycles.c dachshund.c data.c fips202.c gaussian.c jlproj.c labradoodle.c
labrador_core.c labrador_tail.c labrador.c lnp.c ntt.c pack.c polx.c poly.c polz.c proofsystem.c randombytes.c rejection.c
labrados_python.c timing.c"
mkdir -p "$X/bin"
for q in 32 38; do
    say "bin/replay$q (AVX2), bin/replay$q-portable, bin/replay$q-timing (LaBRADOR's phase timings, depth 6)"
    # shellcheck disable=SC2086
    (cd "$L/src/labrados" && gcc $BASE -march=native -mtune=native -I"$SIMDE" -include "$A/avx512shim.h" -I. -DLOGQ=$q \
        "$X/replay.c" $LSRC -o "$X/bin/replay$q" -lmvec -lm &&
        gcc $BASE -march=x86-64 -DSIMDE_NO_NATIVE -I"$A/portable-inc" -I"$SIMDE" -include "$A/avx512shim.h" -I. -DLOGQ=$q \
            "$X/replay.c" $LSRC -o "$X/bin/replay$q-portable" -lmvec -lm &&
        gcc $BASE -DTIMING -DTIMING_DEPTH=6 -march=native -mtune=native -I"$SIMDE" -include "$A/avx512shim.h" -I. \
            -DLOGQ=$q "$X/replay.c" $LSRC -o "$X/bin/replay$q-timing" -lmvec -lm) >"$X/out-replay-$q.log" 2>&1
done
say "bin/replay38-d366: LaBRADOR's rank rule at the PQZ sets' root-Hermite factor 1.00366 (its own is 1.00444)"
# a private copy with data.h's LOGDELTA changed (d366.sed); vendor/ and the copy above stay as they are
P=$D/labrados-d366
rm -rf "$P"
cp -r "$L/src/labrados" "$P"
(cd "$P" && sed -i -f "$X/d366.sed" data.h && grep -q 'log2(1.00366)' data.h)
# shellcheck disable=SC2086
(cd "$P" && gcc $BASE -march=native -mtune=native -I"$SIMDE" -include "$A/avx512shim.h" -I. -DLOGQ=38 \
    "$X/replay.c" $LSRC -o "$X/bin/replay38-d366" -lmvec -lm) >"$X/out-replay-d366.log" 2>&1
say "bin/replay46, bin/replay46-timing: arm B, LaBRADOR at q = 2^46 - 635 (q46.sed, data46.c from data256.py)"
Q=$D/labrados-q46
rm -rf "$Q"
cp -r "$L/src/labrados" "$Q"
(cd "$Q" && python3 data256.py 256 38 | cmp -s - data38.c && python3 data256.py 256 46 >data46.c &&
    sed -i -f "$X/q46.sed" data.h data.c && grep -q 'LOGQ == 46' data.h && grep -q data46.c data.c)
# shellcheck disable=SC2086
(cd "$Q" && gcc $BASE -march=native -mtune=native -I"$SIMDE" -include "$A/avx512shim.h" -I. -DLOGQ=46 \
    "$X/replay.c" $LSRC -o "$X/bin/replay46" -lmvec -lm &&
    gcc $BASE -DTIMING -DTIMING_DEPTH=6 -march=native -mtune=native -I"$SIMDE" -include "$A/avx512shim.h" -I. \
        -DLOGQ=46 "$X/replay.c" $LSRC -o "$X/bin/replay46-timing" -lmvec -lm) >"$X/out-replay-46.log" 2>&1 || {
    say "FAIL: replay46 (out-replay-46.log)"
    grep -m5 error "$X/out-replay-46.log"
    exit 1
}
say "bin/replay38-prof (gprof, no LTO: function-level profile of the AVX2 build)"
# shellcheck disable=SC2086
(cd "$L/src/labrados" && gcc -std=gnu2x -w -O2 -pg -fno-omit-frame-pointer -fwrapv -ffast-math -DNDEBUG -march=native \
    -I"$SIMDE" -include "$A/avx512shim.h" -I. -DLOGQ=38 "$X/replay.c" $LSRC -o "$X/bin/replay38-prof" -lmvec -lm) \
    >"$X/out-replay-prof.log" 2>&1
n=$(objdump -d "$X/bin/replay38-portable" | grep -cE '%[yz]mm|[[:space:]]aes(enc|dec|keygen)|[[:space:]]popcnt') || true
[ "$n" = 0 ] || {
    say "FAIL: bin/replay38-portable holds $n AVX / AES-NI / POPCNT instructions"
    exit 1
}
say "python module"
cd "$L/python"
[ -z "${LAB_REBUILD:-}" ] && ls _lazer_cffi*.so >/dev/null 2>&1 || {
    rm -f _lazer_cffi*.so _lazer_cffi.c _lazer_cffi.o
    CFLAGS="$INC" LDFLAGS="-L$D/lib" python3 lazer_cffi_build.py .. >"$X/out-cffi.log" 2>&1
    ls _lazer_cffi*.so >/dev/null
}
{
    echo "lazer $(git -C "$L" rev-parse HEAD)"
    echo "labrador c1ae0e612d5accd9e7d9d1c264951c1afe949c83 (vendor/labrador-c1ae0e6)"
    echo "simde $(git -C "$SIMDE" rev-parse HEAD)"
    gcc --version | head -1
    python3 --version
    echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
    echo "avx512f: $(grep -qw avx512f /proc/cpuinfo && echo yes || echo no)"
} >"$X/runs/build-info.txt"
cat "$X/runs/build-info.txt"
say ok
