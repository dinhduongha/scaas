#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Aggregate-signature spike (research only): build upstream LaZer 3330e48 with its LaBRADOR submodule and the
# Python module, natively, on an x86-64 host without AVX-512. Run it through scripts/capped (heavy: HEXL + gcc LTO):
#   scripts/capped sh pqz-core/research/agg-sig-spike/build.sh
# Inputs, each pinned by commit and fetched once into git-ignored directories here:
#   lazer/            a clone of vendor/lazer-3330e48 (scripts/vendor.sh install kat), built in place
#   lazer/src/labrados  github.com/lazer-crypto/labrador at the submodule commit 3330e48 records (18b6814)
#   deps/simde        SIMDe v0.8.2 (header-only): LaBRADOR's AVX-512 intrinsics on AVX2, plus avx512shim.h here
#   deps/root         libgmp-dev / libmpfr-dev headers (apt-get download + dpkg -x, no root needed)
#   AGG_TIMING=<depth>: LaBRADOR phase timings (profiling only).
# Nothing under vendor/ is edited. Flags: the upstream Makefile's, plus -include avx512shim.h for LaBRADOR.
set -eu
X=$(cd "$(dirname "$0")" && pwd)
R=$(cd "$X/../../.." && pwd)
LAB=18b6814bc81ebcdf1c6b7e033fe648d35005937d
AERIE=49b6c212c209286c536196f53618823ffdf0e899
SIMDE=71fd833d9666141edcd1d3c109a80e228303d8d7 # tag v0.8.2
L=$X/lazer
D=$X/deps

say() { echo "[agg-build] $*"; }

if [ ! -d "$L" ]; then
    sh "$R/scripts/vendor.sh" check kat >/dev/null
    git -c advice.detachedHead=false clone -q "$R/vendor/lazer-3330e48" "$L"
fi
if [ ! -f "$L/src/labrados/labrador.c" ]; then
    say "fetch labrador $LAB"
    git -C "$L/src/labrados" init -q
    git -C "$L/src/labrados" fetch -q --depth 1 https://github.com/lazer-crypto/labrador.git "$LAB"
    git -C "$L/src/labrados" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[ "$(git -C "$L/src/labrados" rev-parse HEAD)" = "$LAB" ] || {
    echo "labrador is not at $LAB" >&2
    exit 1
}
mkdir -p "$D"
if [ ! -d "$D/simde" ]; then
    say "fetch simde $SIMDE"
    git -c advice.detachedHead=false clone -q --depth 1 --branch v0.8.2 https://github.com/simd-everywhere/simde.git "$D/simde"
fi
[ "$(git -C "$D/simde" rev-parse HEAD)" = "$SIMDE" ] || {
    echo "simde is not at $SIMDE" >&2
    exit 1
}
# Aerie (github.com/a16z/aerie, MIT or Apache-2.0; research release): aerie_run.py, aerie_opcount.py, aerie-xcheck/
if [ ! -d "$D/aerie" ]; then
    say "fetch aerie $AERIE"
    git init -q "$D/aerie"
    git -C "$D/aerie" fetch -q --depth 1 https://github.com/a16z/aerie.git "$AERIE"
    git -C "$D/aerie" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[ "$(git -C "$D/aerie" rev-parse HEAD)" = "$AERIE" ] || {
    echo "aerie is not at $AERIE" >&2
    exit 1
}
if [ ! -f "$D/root/usr/include/mpfr.h" ]; then
    say "gmp/mpfr headers"
    (cd "$D" && apt-get download libgmp-dev libmpfr-dev >/dev/null && for d in ./*.deb; do dpkg -x "$d" root; done)
fi
# link names for the host's runtime libraries (the .deb's own links are relative and dangle here)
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
say "liblazer.so"
make lazer.h liblazer.so CPPFLAGS="$INC" \
    CFLAGS="-Wall -O3 -g -march=native -mtune=native -fomit-frame-pointer -DFALCON_FPNATIVE -DFALCON_AVX2 -DFALCON_FMA -DNDEBUG -fno-strict-aliasing -fPIC" \
    >"$X/out-lazer.log" 2>&1
# AGG_TIMING=<depth> builds LaBRADOR's own phase timing in (TIMING, CPU time); the timed runs use the plain build.
TFLAGS=${AGG_TIMING:+-DTIMING -DTIMING_DEPTH=$AGG_TIMING}
say "portable-lib/liblabrador38.so (SIMDe's portable C, x86-64 baseline; select it with LD_LIBRARY_PATH)"
rm -f liblabrador38.so
make liblabrador38.so LABRADOR_CFLAGS="$TFLAGS -std=gnu2x -w -fmax-errors=1 -flto=auto -fwrapv -ffast-math -march=x86-64 \
    -O3 -DNDEBUG -fvisibility=hidden -DSIMDE_NO_NATIVE -I$X/portable-inc -I$D/simde -include $X/avx512shim.h" \
    >"$X/out-labrador-portable.log" 2>&1
mkdir -p "$X/portable-lib" && mv liblabrador38.so "$X/portable-lib/"
say "liblabrador38.so (AVX-512 through SIMDe) ${TFLAGS}"
rm -f liblabrador38.so
make liblabrador38.so LABRADOR_CFLAGS="$TFLAGS -std=gnu2x -w -fmax-errors=1 -flto=auto -fwrapv -ffast-math -march=native \
    -mtune=native -O3 -DNDEBUG -fvisibility=hidden -I$D/simde -include $X/avx512shim.h" >"$X/out-labrador.log" 2>&1
say "shim check"
T=$(mktemp -d)
gcc -O2 -march=native -w -Wno-psabi -I"$D/simde" -I"$X" "$X/test_shim.c" -o "$T/test_shim" && "$T/test_shim"
rm -rf "$T"
say "orthus_agg (Orthus, LaBRADOR's aggsig.c adapted; AVX-512 through SIMDe)"
LB=$L/src/labrados
make -C "$LB/Falcon-impl-20211101" CC=gcc falcon_static.a >"$X/out-falcon.log" 2>&1
(cd "$LB" && gcc -std=gnu2x -w -Wno-psabi -flto=auto -fwrapv -ffast-math -march=native -mtune=native -O3 -DNDEBUG \
    $TFLAGS -I"$D/simde" -include "$X/avx512shim.h" -I. -IFalcon-impl-20211101 "$X/orthus_agg.c" orthus.c \
    orthus_pack.c pack.c labrador_core.c labradoodle.c labrador.c labrador_tail.c timing.c proofsystem.c \
    constraints.c comkey.c falcon_poly.c jlproj.c gaussian.c data.c polx.c poly.c polz.c ntt.c aesctr.c fips202.c \
    randombytes.c rejection.c lnp.c Falcon-impl-20211101/falcon_static.a -o "$X/orthus_agg" -lm) >"$X/out-orthus.log" 2>&1
say "orthus_agg_portable (no AVX2, no AES-NI: SIMDe's portable C, x86-64 baseline)"
(cd "$LB" && gcc -std=gnu2x -w -Wno-psabi -flto=auto -fwrapv -ffast-math -march=x86-64 -O3 -DNDEBUG -DSIMDE_NO_NATIVE \
    -I"$X/portable-inc" -I"$D/simde" -include "$X/avx512shim.h" -I. -IFalcon-impl-20211101 "$X/orthus_agg.c" orthus.c \
    orthus_pack.c pack.c labrador_core.c labradoodle.c labrador.c labrador_tail.c timing.c proofsystem.c \
    constraints.c comkey.c falcon_poly.c jlproj.c gaussian.c data.c polx.c poly.c polz.c ntt.c aesctr.c fips202.c \
    randombytes.c rejection.c lnp.c Falcon-impl-20211101/falcon_static.a -o "$X/orthus_agg_portable" -lm) \
    >"$X/out-orthus-portable.log" 2>&1
n=$(objdump -d "$X/orthus_agg_portable" | grep -cE '%[yz]mm|[[:space:]]aes(enc|dec|keygen)|[[:space:]]popcnt') || true
[ "$n" = 0 ] || {
    say "FAIL: orthus_agg_portable holds $n AVX / AES-NI / POPCNT instructions"
    exit 1
}
say "python module"
cd "$L/python"
rm -f _lazer_cffi*.so _lazer_cffi.c _lazer_cffi.o
CFLAGS="$INC" LDFLAGS="-L$D/lib" python3 lazer_cffi_build.py .. >"$X/out-cffi.log" 2>&1
ls _lazer_cffi*.so >/dev/null
{
    echo "lazer $(git -C "$L" rev-parse HEAD)"
    echo "labrador $(git -C "$L/src/labrados" rev-parse HEAD)"
    echo "simde $(git -C "$D/simde" rev-parse HEAD)"
    gcc --version | head -1
    python3 --version
    echo "cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
    echo "avx512f: $(grep -qw avx512f /proc/cpuinfo && echo yes || echo no)"
} >"$X/results/build-info.txt"
cat "$X/results/build-info.txt"
say "ok"
