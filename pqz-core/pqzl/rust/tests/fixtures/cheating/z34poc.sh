#!/bin/sh
# Cheating R_REG provers past the final hash for the z3 / z4 norm checks of _lnp_tbox_check_z34 (and of pqz_sv.c's
# verify_body / the Rust verifiers): a patched copy of lazer/lnp-tbox.c (under build/z34poc, never in a production
# build; the core stays untouched) whose prover inflates y3 (<< 2: ||z3||^2 ~ 6 Bz3sqr) or y4 (<< 4: ||z4||_inf ~
# 3 Bz4) and skips that rejection test, so the proof is consistent with its commitments and passes the final hash.
# Only the norm check after the hash can reject it. Mutation testing never reaches these checks (a mutated proof fails
# the hash first). Run from export.sh (under scripts/capped); prints the C core's verdicts (both verifiers reject)
# and writes build/z34poc/out/<case>.{stmt,proof}, case = honest (control), z3_over, z4_over. Since the early audit
# 2026-12-02 (Fable PQL-2) also the removed-check controls: libraries with the z3 check (noz3) or the z4 check (noz4)
# removed from both verifiers (_lnp_tbox_check_z34 in lazer/lnp-tbox.c, pqz_sv.c's verify_body) must accept z3_over /
# z4_over, so their production REJECT is that check's (check_tbox_fixes.sh P6-Z34 requires every verdict).
set -eu
F=$(cd "$(dirname "$0")" && pwd)
cd "$F/../../../.."                       # pqz-core/pqzl
PB=build${PQZ_BUILD_TAG:+/$PQZ_BUILD_TAG} # the C build root; gate.sh sets PQZ_BUILD_TAG = the set (concurrent gates: build/<set>/)
[ -f $PB/native/libpqz.a ] || ./build.sh native >/dev/null
B=$PB/z34poc
rm -rf $B/out # never a previous run's (another parameter set's) proofs
mkdir -p $B/out
CC=${CC:-clang}
FL="-std=gnu11 -O2 -fno-builtin -fno-math-errno -ffp-contract=off -w -I$PB/include -Isrc -Ilazer -Iparams"
sed -e '3a\
int pqz_z34_mode; /* z34poc: 0 honest, 1 y3 << 2 and no z3 rejection, 2 y4 << 4 and no z4 rejection */' \
    -e 's|^          polyvec_grandom (y3, params->log2stdev3, seed_tbox, dom++);$|&\n          if (pqz_z34_mode == 1) polyvec_lshift (y3, y3, 2);|' \
    -e 's|^          polyvec_grandom (y4, params->log2stdev4, seed_tbox, dom++);$|&\n          if (pqz_z34_mode == 2) polyvec_lshift (y4, y4, 4);|' \
    -e 's|if (nex > 0 \&\& params->rej3)$|if (nex > 0 \&\& params->rej3 \&\& pqz_z34_mode != 1)|' \
    -e 's|if (nprime > 0 \&\& params->rej4)$|if (nprime > 0 \&\& params->rej4 \&\& pqz_z34_mode != 2)|' \
    lazer/lnp-tbox.c >$B/lnp-tbox.c
n=$(diff lazer/lnp-tbox.c $B/lnp-tbox.c | grep -c '^>' || true)
[ "$n" = 5 ] || {
    echo "z34poc: prover patch did not apply ($n lines)"
    exit 1
}
$CC -I$B $FL -DPQZ_SV -c src/pqz_lazer.c -o $B/pqz_lazer.o
for f in pqz_ntt pqz_arena pqz_rel pqz_keys pqz_sv; do $CC $FL -DPQZ_SV -c src/$f.c -o $B/$f.o; done
rm -f $B/libpqz.a
ar rcs $B/libpqz.a $B/*.o
$CC -std=gnu11 -O2 -w -DPQZ_Z34_POC -I$PB/include -Isrc -o $B/z34poc_prove "$F/z34poc.c" $B/libpqz.a
$CC -std=gnu11 -O2 -w -I$PB/include -Isrc -o $B/z34poc_verify "$F/z34poc.c" $PB/native/libpqz.a
echo "== cheating prover (patched lnp-tbox.c, $n lines)"
$B/z34poc_prove prove $B/out
echo "== production verifiers ($PB/native/libpqz.a)"
$B/z34poc_verify verify $B/out
# the controls: one check removed from both verifiers, each patch one line
mkdir -p $B/noz3 $B/noz4
sed 's|^      if (int_gt (l2sqr, params->Bz3sqr))$|      if (0) /* z34poc control */|' lazer/lnp-tbox.c >$B/noz3/lnp-tbox.c
sed 's|^  if (!l2_le (z3c, JLR, S->Bz3sqr))$|  if (0) /* z34poc control */|' src/pqz_sv.c >$B/noz3/pqz_sv.c
sed 's|^      if (int_gt (linf, params->Bz4))$|      if (0) /* z34poc control */|' lazer/lnp-tbox.c >$B/noz4/lnp-tbox.c
sed 's|^    if (uabs64 (z4c\[j\]) > S->Bz4)$|    if (0) /* z34poc control */|' src/pqz_sv.c >$B/noz4/pqz_sv.c
for v in noz3 noz4; do
    for f in lnp-tbox.c pqz_sv.c; do
        src=lazer/$f
        [ $f = pqz_sv.c ] && src=src/$f
        [ "$(diff $src $B/$v/$f | grep -c '^>' || true)" = 1 ] || {
            echo "z34poc: control $v: patch of $f did not apply"
            exit 1
        }
    done
    rm -f $B/$v/*.o $B/$v/libpqz.a
    $CC -I$B/$v $FL -DPQZ_SV -c src/pqz_lazer.c -o $B/$v/pqz_lazer.o
    for f in pqz_ntt pqz_arena pqz_rel pqz_keys; do $CC $FL -DPQZ_SV -c src/$f.c -o $B/$v/$f.o; done
    $CC $FL -DPQZ_SV -c $B/$v/pqz_sv.c -o $B/$v/pqz_sv.o
    ar rcs $B/$v/libpqz.a $B/$v/*.o
    $CC -std=gnu11 -O2 -w -I$PB/include -Isrc -o $B/z34poc_verify_$v "$F/z34poc.c" $B/$v/libpqz.a
done
echo "== control: z3 check removed from both verifiers"
$B/z34poc_verify_noz3 verify $B/out
echo "== control: z4 check removed from both verifiers"
$B/z34poc_verify_noz4 verify $B/out
