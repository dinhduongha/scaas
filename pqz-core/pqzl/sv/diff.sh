#!/bin/sh
# P6-SV differential test runs (pqz_verify against pqz_verify_fast, test/pqz_sv_diff.c), under scripts/capped:
# the portable build and the optional x86-64-v3 build, deterministic seeds; JSON lines into sv/runs/<label>-*.jsonl.
#   sv/diff.sh <label> [n_reg n_tx muts fuzz]        (defaults 40 20 3 20; the x86-64-v3 run uses half)
# Plus the P6-Z21 differential (sv/review/review.sh zdiff, ZN seeds, default 1): z21-inflated proofs from the cheating
# prover, which mutation cannot produce (they pass the final hash and reach the z2 norm check).
# Exit 1 if any of the three runs exits non-zero (a mismatch, a disagreement, an expectation mismatch against the set's
# own Bsq, or a relation without both verdicts); every run still runs and its lines are printed.
set -eu
cd "$(dirname "$0")/.."
PB=build${PQZ_BUILD_TAG:+/$PQZ_BUILD_TAG} # the C build root; gate.sh sets PQZ_BUILD_TAG = the set (concurrent gates: build/<set>/)
. ../resume.sh                            # under gate.sh: a run that passed at this tree is skipped (owner 2026-10-23)
CAPPED=${CAPPED:-$(git rev-parse --show-toplevel)/scripts/capped}
L=$1 NR=${2:-40} NT=${3:-20} MU=${4:-3} FZ=${5:-20}
./build.sh native >/dev/null 2>&1
./build.sh native-x86v3 >/dev/null 2>&1
rc=0
# both parts with a 6 GiB arena (capacity; the pages used are the forms' own): R_TXM2 M = 8, A = 1 at n2048-kmax1024 needs up to
# 4.0 GB; 3 GiB before the second auditor: R_TAX111 at n2816-kmax65536 with every relation loaded needs over 2 GiB (pqz-gate run
# 51457025413); before the tax forms 2 GiB, as the R_TXS cases at n2560-kmax16384 need more than the default 768 MiB (the
# final gate's n2560 diff/portable trapped in pqz_arena at 20 10 2 10); 3w S7 gave ct and fnv the same arena
part diff/portable sh -c "PQZ_ARENA_MB=6144 $CAPPED $PB/native/pqz_sv_diff $NR $NT $MU 1 $FZ > sv/runs/$L-portable.jsonl" || {
    echo "portable rc=$?"
    rc=1
}
part diff/x86v3 sh -c "PQZ_ARENA_MB=6144 $CAPPED $PB/native-x86v3/pqz_sv_diff $((NR / 2)) $((NT / 2)) $MU 2 $FZ > sv/runs/$L-x86v3.jsonl" || {
    echo "x86v3 rc=$?"
    rc=1
}
part diff/z21diff sh -c "$CAPPED sv/review/review.sh zdiff ${ZN:-1} > sv/runs/$L-z21diff.jsonl" || {
    echo "z21diff rc=$?"
    rc=1
}
grep -h -e z21diff -e '"accepted"' "sv/runs/$L-z21diff.jsonl" || rc=1
grep -h -e '"seed"' -e '"mismatch"' -e prg -e arena "sv/runs/$L-portable.jsonl" "sv/runs/$L-x86v3.jsonl" || rc=1
exit $rc
