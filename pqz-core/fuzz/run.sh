#!/bin/sh
# One fuzz campaign (P6e plan Task 10, D12), under scripts/capped, after build.sh:
#   scripts/capped pqz-core/fuzz/run.sh <target> <seconds> [label]
#     (target: precompile | mutate | codec | offchain | pool_op8 … pool_op12, pool_op14, pool_op15, pool_op17,
#     pool_op20 … pool_op22, one per pool op:
#     pqz-pool L1 Task 25; pool_op15 the pool self-test, op 13 until the owner's numbering of 2026-12-08 | tax_op16, op 16,
#     the taxed payment R_TX_TAX | aud2_op18, aud2_op19, the payments with the second auditor | pool_merkle,
#     op 13 OP_POOL_MERKLE_HASH through the counted entry, the Merkle hash plan's Task 7 | fndsa, the Falcon export
#     pqz_fndsa_verify, the Merkle hash plan's Task 7c | fndsa_multi, the fndsa512-multi verifier, plan
#     2026-12-13-fndsa-multi-l01 Task 10)
#   PQZ_FUZZ_MODE=pqzl-diff ...: the mode's binaries (build.sh with the same variable): Rust core = C core
# Fuzzes pqz-core/build/fuzz/<target> on a work corpus plus the committed corpus/<target>/, the regression inputs
# regress/<target>/ and the run-time seeds (seeds.py, from the frozen vectors smartcontracts/vectors/pqz/), then
# merges the work corpus into a minimal set and commits its inputs of <= 512 B to corpus/<target>/.
# Log: runs/<label>-<target>.txt (label: the date).
# A crash input lands in pqz-core/build/fuzz/crash-<target>-*: copy it to regress/<target>/ with the fix.
# Exit 1 if the fuzz run or the merge exits non-zero or the log has a pqz-fuzz FINDING (review 3w u3-1).
# pool_op15 at a set with a pool first replays seeds.py's four-zero-byte seed once through the compiled callback
# (pool_op15_seed_digest, pqz-pool Merkle hash plan Task 0): the callback reports through PQZ_FUZZ_OBSERVE what it saw,
# which must be the input 0f00000000, two PQZ_FFI_OK statuses and two copies of selftest.json's non-zero digest; a
# missing observation, another line or a binary that exits non-zero fails the run before the campaign.
set -u
cd "$(dirname "$0")"
T=$1 S=$2 L=${3:-$(date +%F)}
case ${PQZ_FUZZ_MODE:-} in
    "") X=$T ;;
    pqzl-diff) X=$T-pqzl-diff ;;
    *)
        echo "PQZ_FUZZ_MODE=$PQZ_FUZZ_MODE: unset or pqzl-diff" >&2
        exit 2
        ;;
esac
B=$(cd .. && pwd)/build/fuzz${PQZ_BUILD_TAG:+-$PQZ_BUILD_TAG} # as build.sh
W=$B/work/$T SEEDS=$B/seeds/$T M=$B/merged/$T LOG=runs/$L-$T.txt
# the merged set goes to the committed corpus/<target>/, or under gate.sh (PQZ_BUILD_TAG set: a smoke run, concurrent
# gates) to $B/corpus/<target>/ so corpus/ is only read
C=corpus/$T
[ -z "${PQZ_BUILD_TAG:-}" ] || C=$B/corpus/$T
mkdir -p "$W" "$SEEDS" runs "corpus/$T" "regress/$T" "$C"
# precompile: above the set's MAX_INPUT (set.json max_input: 524,288 at every set since the R0 review fix 2026-10-25, n2048-kmax1024 was 393,216; plan
# 5h Task 8c part 2) so the revert path is reached and no honest seed is truncated; the others edit inputs in memory
export PQZ_SET=${PQZ_SET:-n2304-kmax4096} # build.sh's default; seeds.py (pqz_kat.py) reads the same set
MI=$(python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['max_input'])" "../params/sets/$PQZ_SET/set.json")
[ -n "$MI" ] || {
    echo "fuzz/run.sh: no max_input in set.json of $PQZ_SET" >&2
    exit 2
} # 8c2 re-review N1
# fndsa (fndsa-precompile FP-8, revision 10): 68,610 = the selector byte and the longest full frame, 1,280 + 1,793 +
# 65,536 bytes (the long timed row)
# fndsa_multi (CTR-PQZ-0052): MAX_INPUT 1,028,154 (hi(1,024); was 548,244) and 4,096 more, so the PROOF_TOO_LONG path is
# reached
case $T in precompile | offchain | pool_op* | tax_op16 | aud2_op* | pool_merkle) ML=$((MI + 4096)) ;; fndsa) ML=68610 ;; fndsa_multi) ML=1032250 ;; *) ML=512 ;; esac
# memory: the C core's arenas are one malloc each (mode pqzl-diff: ARENA_SMALL 2 GiB; the C generic verifier's ARENA_BIG, set.toml
# prove_arena_mib = 3,192 MiB), so the malloc limit is above both; the pages used are the forms' own, which the rss limit bounds
LIM="-rss_limit_mb=3072 -malloc_limit_mb=3584"
export PQZ_FUZZ_HONEST=$B/honest.bin PQZ_FUZZ_SPLIT=$B/honest_split.bin PQZ_FUZZ_POOL=$B/pool_honest.bin PQZ_FUZZ_TAX=$B/tax_honest.bin PQZ_FUZZ_FNDSA_MULTI=$B/fndsa_multi_honest.bin ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1
# seeds.py also checks what it wrote, read back from disk (op 13's seeds against merkle-op.json, the Merkle hash plan's
# Task 7): a failed check fails the run
python3 -I seeds.py "$B" >"$LOG" 2>&1 || {
    cat "$LOG"
    exit 1
}
if [ "$T" = pool_op15 ]; then
    SJ=../../smartcontracts/vectors/pqz-pool/$PQZ_SET/selftest.json
    # the set's generated metadata says whether it has a pool; a missing selftest.json at a pool set fails (review B-4)
    if grep -q 'const HAS_POOL: bool = true;' "../params/sets/$PQZ_SET/rust/set.rs"; then
        D=$(python3 -I -c "import json, sys; print(json.load(open(sys.argv[1]))['digest'][2:])" "$SJ")
        S0=
        for f in "$SEEDS"/*; do
            [ -f "$f" ] && [ "$(od -An -v -tx1 "$f" | tr -d ' \n')" = 00000000 ] && S0=$f && break
        done
        OBS=$B/observe-$T.txt want="0f00000000 0 0 $D $D" ok=0
        rm -f "$OBS"
        case $D in "" | *[!0]*) ;; *) D= ;; esac # the zero word is no digest
        if [ -n "$S0" ] && [ -n "$D" ] && PQZ_FUZZ_OBSERVE=$OBS "$B/$X" $LIM "$S0" >>"$LOG" 2>&1; then
            [ -s "$OBS" ] && ! grep -qvxF "$want" "$OBS" && ok=1
        fi
        if [ $ok = 1 ]; then
            echo "pool_op15_seed_digest: ok, 0f00000000 -> $D ($(wc -l <"$OBS") observation)" | tee -a "$LOG"
        else
            echo "pool_op15_seed_digest: FAILED (seed ${S0:-none}; observed: $(head -c 300 "$OBS" 2>/dev/null || echo none); want: $want)" | tee -a "$LOG"
            exit 1
        fi
    else echo "pool_op15_seed_digest: no pool at $PQZ_SET" | tee -a "$LOG"; fi
fi
# a work corpus from other honest inputs holds valid proofs the oracle does not know (a false "wrong accept"): drop it
H=$(cat "$B/honest.bin" "$B/pool_honest.bin" "$B/tax_honest.bin" | sha256sum | cut -c1-64)
[ "$(cat "$W.honest" 2>/dev/null)" = "$H" ] || { rm -rf "$W" && mkdir -p "$W" && echo "$H" >"$W.honest"; }
# fndsa (FP-8): an input longer than -max_len would be truncated, never replayed whole: refused, in every directory the
# campaign reads (the seeds, the work corpus, corpus/ and regress/)
if [ "$T" = fndsa ] || [ "$T" = fndsa_multi ]; then
    # -L: a link counts by its target's size (libFuzzer reads it); a find error refuses the run
    big=$(find -L "$W" "corpus/$T" "regress/$T" "$SEEDS" -type f -size +"$ML"c -print -quit) || {
        echo "fuzz/run.sh $T: the length check could not read its input directories" | tee -a "$LOG"
        exit 1
    }
    [ -z "$big" ] || {
        echo "fuzz/run.sh $T: seed $(basename "$big") is $(wc -c <"$big") B, longer than -max_len=$ML" | tee -a "$LOG"
        exit 1
    }
fi
{
    echo "# fuzz $T (binary $X), $S s, $(date -Is), commit $(git rev-parse --short HEAD), $(clang-18 --version | head -1), $(rustc --version)"
    "$B/$X" -max_total_time="$S" -max_len=$ML $LIM -timeout=120 -print_final_stats=1 \
        -artifact_prefix="$B/crash-$T-" "$W" "corpus/$T" "regress/$T" "$SEEDS"
    frc=$?
    echo "[fuzz rc=$frc]"
    rm -rf "$M" && mkdir -p "$M"
    # -artifact_prefix: without it a crash in the merge step lands in this directory (P6e smoke3: the stray crash file)
    "$B/$X" -merge=1 -artifact_prefix="$B/crash-$T-merge-" -max_len=$ML $LIM -timeout=120 "$M" "$W" "corpus/$T"
    mrc=$?
    echo "[merge rc=$mrc]"
    rm -f "$C"/*
    find "$M" -type f -size -513c -exec cp {} "$C/" \;
    echo "corpus/$T: $(ls "$C" | wc -l) inputs ($C), $(du -sb "$C" | cut -f1) B (merged set $(ls "$M" | wc -l) inputs, $(du -sb "$M" | cut -f1) B)"
} >>"$LOG" 2>&1
sed -i "s|'[^']*/libFuzzerTemp\.|'<tmp>/libFuzzerTemp.|" "$LOG" # libFuzzer's merge file is in $TMPDIR: no temp path in a log
grep -E "pqz-fuzz (init|summary|FINDING)|^stat::|Done [0-9]+ runs|\[(fuzz|merge) rc|^corpus/|ERROR|SUMMARY" "$LOG"
[ "$frc" = 0 ] && [ "$mrc" = 0 ] && ! grep -q "pqz-fuzz FINDING" "$LOG" || {
    echo "fuzz/run.sh $T: FAILED (fuzz rc=$frc, merge rc=$mrc)"
    exit 1
}
