#!/bin/sh
# Regression checks for the LaZer tbox soundness fixes: the two behind proofSystemId v2 (lazer/lnp-tbox.c), the
# verifier-only z21 norm check (lazer/lnp-quad.c, src/pqz_sv.c) and the Fiat-Shamir transcript binding (v3):
#   P6-SZ (lazer-crypto/lazer issue 24): sz/sz_trace, the lambda = 4 evaluation-step accumulators must get distinct
#          challenge rows (exit 1 otherwise);
#   P6-L2 (issue 25): l2dom/, proofs from the pooled-slack cheating prover (blocks above their own l2 bound, the sum
#          within the pooled budget) must be rejected by the production verifier; control: the same prover on a copy
#          with the fix undone must get every proof accepted there (so a REJECT means the fix, not a broken PoC).
#   P6-Z21 (issue 26): sv/review/review.sh norm, the z21_big proof (||z21||^2 far above Bsq, from a cheating prover)
#          must be rejected by both production verifiers (pqz_verify, pqz_verify_fast) and accepted by both in the
#          control with the z21 term removed; the honest proof must verify, z1_over / w_over must be rejected.
#   P6-FS (issue 28): sz/fs_bind, the Fiat-Shamir binding test: in pqz_verify and pqz_verify_fast the V4 / V3 seeds
#          must change when z3 or z4 changes and the mu seed when h changes (a missing seed record fails); the
#          honest proof must verify. Observation only (which bytes seed which challenge), no cheating prover.
#          Since B-1 (review B) also the tg mutation: the V4 / V3 seeds must change and the proof must be rejected
#          (review A's cheating prover itself is rust/tests/cheat_b1.rs, gate step rust).
#   P6-Z34 (early audit 2026-12-02, Fable PQL-1 / PQL-2): rust/tests/fixtures/cheating/z34poc.sh, z3_over / z4_over
#          rejected by both production verifiers, accepted by both with the z3 / z4 check removed (the controls).
#   A-2 (review A): sv/review/review.sh dom, no two Schwartz-Zippel calls of one R_REG prove share a dom.
# Needs build/native/libpqz.a (./build.sh native). Heavy: run under scripts/capped. Exit 0 = all fixes in place.
set -eu
cd "$(dirname "$0")"
PB=build${PQZ_BUILD_TAG:+/$PQZ_BUILD_TAG} # the C build root; gate.sh sets PQZ_BUILD_TAG = the set (concurrent gates: build/<set>/)
O=$PB/l2dom/out
rm -rf "$O" $PB/sz/fs_bind
mkdir -p build
rc=0
sum=""
res() { [ "$2" = 0 ] && sum="$sum$1 ok; " || {
    sum="$sum$1 FAIL; "
    rc=1
}; }
st=0
sz/build.sh >$PB/sz-trace.txt 2>&1 || st=1
grep VERDICT $PB/sz-trace.txt || echo "sz: no verdict ($PB/sz-trace.txt)"
res P6-SZ $st
st=0
l2dom/build.sh "$O" >$PB/l2dom.txt 2>&1 || st=1
for c in honest s_over_A s_over_B tx_over; do
    ctl=$(sed -n '/^== control/,/^== fixed/p' $PB/l2dom.txt | grep -c "in-process pqz_verify($c): ACCEPT" || true)
    prod=$(grep -c "production-lib pqz_verify($c): REJECT" $PB/l2dom.txt || true)
    echo "l2dom $c: control (fix undone) accepts $ctl/1, production rejects $prod/1"
    [ "$ctl" = 1 ] && [ "$prod" = 1 ] || st=1
done
res P6-L2 $st
st=0
sv/review/review.sh norm >$PB/z21-norm.txt 2>&1 || st=1
blk() { sed -n "/^== $1/,/^==/p" $PB/z21-norm.txt; }
z21=$(grep -c '^z21_big  prove rc=0' $PB/z21-norm.txt || true)
hon=$(blk production | grep -c '^honest   generic ACCEPT  fast ACCEPT$' || true)
prod=$(blk production | grep -c -e '^z21_big  generic REJECT  fast REJECT$' -e '^z1_over  generic REJECT  fast REJECT$' \
    -e '^w_over   generic REJECT  fast REJECT$' || true)
ctl=$(blk 'control: z21 term' | grep -c '^z21_big  generic ACCEPT  fast ACCEPT$' || true)
# early audit 2026-12-02 Fable PQL-2: the removed-check controls are required too, so a z1_over / w_over that fails for
# another reason (the hash) cannot leave its norm check untested
cz1=$(blk 'control: z1 norm' | grep -c '^z1_over  generic ACCEPT  fast ACCEPT$' || true)
cw=$(blk 'control: ||(z21, w' | grep -c '^w_over   generic ACCEPT  fast ACCEPT$' || true)
echo "z21 z21_big: proved $z21/1; production: honest accepted $hon/1, z21_big / z1_over / w_over rejected by both $prod/3;" \
    "control (z21 term removed) accepts z21_big $ctl/1; controls (z1 / z2 check removed) accept z1_over $cz1/1, w_over $cw/1"
grep '||z21||' $PB/z21-norm.txt || true
[ "$z21" = 1 ] && [ "$hon" = 1 ] && [ "$prod" = 3 ] && [ "$ctl" = 1 ] && [ "$cz1" = 1 ] && [ "$cw" = 1 ] || st=1
res P6-Z21 $st
# P6-Z34 (early audit 2026-12-02, Fable PQL-1 / PQL-2): rust/tests/fixtures/cheating/z34poc.sh, the z3_over / z4_over
# proofs (past the final hash, one norm broken) rejected by both production verifiers, the honest control accepted, and
# each accepted by both verifiers of the control with that one check removed (noz3, noz4)
st=0
rust/tests/fixtures/cheating/z34poc.sh >$PB/z34poc.txt 2>&1 || st=1
zb() { sed -n "/^== $1/,/^==/p" $PB/z34poc.txt; }
zp=$(grep -c -e '^z3_over  prove rc=0' -e '^z4_over  prove rc=0' -e '^honest   prove rc=0' $PB/z34poc.txt || true)
zh=$(zb production | grep -c '^honest   generic ACCEPT  fast ACCEPT$' || true)
zr=$(zb production | grep -c -e '^z3_over  generic REJECT  fast REJECT$' -e '^z4_over  generic REJECT  fast REJECT$' || true)
c3=$(zb 'control: z3 check' | grep -c '^z3_over  generic ACCEPT  fast ACCEPT$' || true)
c4=$(zb 'control: z4 check' | grep -c '^z4_over  generic ACCEPT  fast ACCEPT$' || true)
echo "z34 z3_over / z4_over / honest proved $zp/3; production: honest accepted $zh/1, z3_over / z4_over rejected by both" \
    "$zr/2; controls (z3 / z4 check removed) accept z3_over $c3/1, z4_over $c4/1"
[ "$zp" = 3 ] && [ "$zh" = 1 ] && [ "$zr" = 2 ] && [ "$c3" = 1 ] && [ "$c4" = 1 ] || st=1
res P6-Z34 $st
st=0
if [ -x $PB/sz/fs_bind ]; then
    $PB/sz/fs_bind >$PB/fs-bind.txt 2>&1 || st=1
    grep '^P6-FS' $PB/fs-bind.txt || true
    grep VERDICT $PB/fs-bind.txt || {
        echo "fs_bind: no verdict ($PB/fs-bind.txt)"
        st=1
    }
else
    echo "fs_bind: not built ($PB/sz-trace.txt)"
    st=1
fi
res "P6-FS lazer#28" $st
st=0
sv/review/review.sh dom >$PB/dom-trace.txt 2>&1 || st=1
grep 'shared dom(s)$' $PB/dom-trace.txt || st=1
grep -q '^0 shared dom(s)$' $PB/dom-trace.txt || st=1
# control (8a review m2): with A-2 undone the same harness must report the shared dom
sv/review/review.sh domctl >$PB/dom-trace-control.txt 2>&1 || st=1
grep -e '^control:' -e 'shared dom(s)$' $PB/dom-trace-control.txt | sed 's/^/A-2 control: /' || true
grep -q '^control: A-2 undone on 2 line(s)' $PB/dom-trace-control.txt || st=1
grep -q '^[1-9][0-9]* shared dom(s)$' $PB/dom-trace-control.txt || st=1
res A-2 $st
echo "checks: $sum"
[ $rc = 0 ] && echo "check_tbox_fixes: ok" || echo "check_tbox_fixes: FAIL"
exit $rc
