#!/bin/sh
# P6e Task 11, the vectors (plan R4, D9, D13), pqz-ffi's pqz-vectors binary: one job under scripts/capped:
#   scripts/capped pqz-core/ffi/vectors/run.sh <label> [write]     -> ffi/vectors/runs/<label>-*.txt
#   PQZL=rust|c ...: the PQZL backend (CTR-PQZ-0009) explicitly, alone (as ../run.sh); default: Cargo.toml's
# write: regenerate smartcontracts/vectors/pqz/*.json, then rebuild (the self-test compiles in the REGISTER proofs).
# Then: pqz-vectors --check (a second generation, byte for byte; every proof and negative input through
# pqz_precompile, the generic PQZL verifier agreeing), pqz_kat.py --check (independent Python), tamper.py (each
# checker catches changed leaves), pqz-ffi's tests (selftest_vectors: the compiled-in proofs), pqz-offchain's tests
# (offchain/), the wasm32 replay (same proof bytes, valid). At a set with a pool (gen_set.has_pool; pqz-pool L1 Task 26,
# PQP-0111) also the pool's rows of smartcontracts/vectors/pqz-pool/<set>/: pqz-pool-vectors --check (every stage
# regenerated, byte for byte), pqz_kat.py --check --pool (independent Python), the offchain test pool and the wasm32
# replay's pool section, op 13's merkle-op.json among them (the Merkle hash plan's Task 8: every row through the wasm32
# counted entry); each one's result line must be present. At every set the Falcon vector file (fndsa-precompile FP-7):
# fndsa-vectors --check and smartcontracts/vectors/fndsa/check.py, each one's result line present. Exit 1 if any step
# fails.
set -u
cd "$(dirname "$0")/.."
. ../resume.sh # under gate.sh: a check that passed at this tree is skipped; builds always run (owner 2026-10-23)
# PQZ_BUILD_TAG (gate.sh: the set): cargo target, wasm target and work files under target/<tag>/ so concurrent gates of
# different sets never share them; unset: the crate's default target/ (as before)
if [ -n "${PQZ_BUILD_TAG:-}" ]; then
    export CARGO_TARGET_DIR=$(pwd)/target/$PQZ_BUILD_TAG
    WT=$CARGO_TARGET_DIR-wasm
else WT=$(pwd)/wasm/target; fi
TD=${CARGO_TARGET_DIR:-target}
R=vectors/runs/$1
mkdir -p vectors/runs
fail=0
# PQZ_SET: the parameter set (pqz-core/params/sets/<set>, one per build; default n2304-kmax4096, pqz-ffi's default
# feature since plan 5h Task 8d); another set or an explicit backend: --no-default-features --features pqzl-<backend>,set-<set>
S=${PQZ_SET:-n2304-kmax4096}
[ -f "../params/sets/$S/pqz_set.h" ] || {
    echo "PQZ_SET=$S: no pqz-core/params/sets/$S" >&2
    exit 2
}
case ${PQZL:-} in
    rust | c) BF="--no-default-features --features pqzl-$PQZL,set-$S" ;;
    "") if [ "$S" = n2304-kmax4096 ]; then BF=; else BF="--no-default-features --features pqzl-rust,set-$S"; fi ;;
    *)
        echo "PQZL=$PQZL: rust or c" >&2
        exit 2
        ;;
esac
# the set's vectors: n2048-kmax1024 at the canonical path (the contracts' until plan 5h Task 8d part 2), another set below it
V=../../smartcontracts/vectors/pqz
[ "$S" = n2048-kmax1024 ] || V=$V/$S
export PQZ_SET=$S
POOL=$(python3 -I -c "import sys; sys.path.insert(0, sys.argv[1]); import gen_set; print(gen_set.has_pool(sys.argv[2]))" ../params/sets "$S")
# anything but True / False (a failed import, a traceback) is refused, not read as "no pool" (L0+L1 review cx V-7)
case $POOL in True | False) ;; *)
    echo "run.sh: gen_set.has_pool($S) answered '$POOL'"
    exit 2
    ;;
esac
echo "set $S, vectors $V; PQZL backend: ${PQZL:-the default feature} (cargo flags: ${BF:-none})" >"$R-build.txt"
step() {
    name=$1
    shift
    case $name in build | rebuild | wasm-build | pool-build | fndsa-build) "$@" ;; *) part "vectors/$name" "$@" ;; esac || {
        echo "FAILED: $name (rc=$?)"
        fail=1
    }
}
B="cargo build --release --offline $BF --features prove,hazmat --bin pqz-vectors"
# write: the first build may precede the set's first vectors (ffi/build.rs then compiles an empty self-test proof only
# with PQZ_VECTORS_BOOTSTRAP=1); the rebuild after pqz-vectors has them
if [ "${2:-}" = write ]; then step build sh -c "PQZ_VECTORS_BOOTSTRAP=1 $B >> $R-build.txt 2>&1"; else step build sh -c "$B >> $R-build.txt 2>&1"; fi
if [ "${2:-}" = write ]; then
    step write sh -c "/usr/bin/time -v $TD/release/pqz-vectors > $R-generate.txt 2>&1"
    step rebuild sh -c "$B >> $R-build.txt 2>&1"
fi
had=$fail
step check sh -c "/usr/bin/time -v $TD/release/pqz-vectors --check > $R-check.txt 2>&1"
# files that differ from the committed ones are written beside them (CTR-GOV-0037, plan 2026-12-24-auditor-by-sender.md Task 1):
# this set's files, to commit after their diff is read; at a set with a pool also pqz-pool/, the pool's files that moved
# (typed-signer.json's PqzAuth digests, step1.json's and seeds.json's inputs; written in a copy, never the committed file).
# The step stays red. pqz-gate.yml uploads the directory.
if [ "$fail" != "$had" ]; then
    G=vectors/runs/gate-$S-generated
    rm -rf "$G" && mkdir -p "$G"
    $TD/release/pqz-vectors "$G" >"$R-generated.txt" 2>&1 || echo "FAILED: the generated files (rc=$?)"
    if [ "$POOL" = True ]; then
        P=$G/pool/vectors PQ=$G/pool/vectors/pqz
        [ "$S" = n2048-kmax1024 ] || PQ=$PQ/$S
        mkdir -p "$P/pqz-pool" "$P/ua" "$PQ"
        # step1.json (the proofs stage) and seeds.json name the sha256 of the statement file, so they follow it
        cp -r "../../smartcontracts/vectors/pqz-pool/$S" "$P/pqz-pool/" &&
            cp ../../smartcontracts/vectors/ua/keys.json "$P/ua/" && cp $V/*.json "$PQ/" && cp "$G"/*.json "$PQ/" &&
            cargo build --release --offline $BF --features prove,test-hooks,pqzh --bin pqz-pool-vectors >>"$R-build.txt" 2>&1 &&
            $TD/release/pqz-pool-vectors proofs --dir "$P/pqz-pool" >>"$R-generated.txt" 2>&1 &&
            node ../../clients/clientkeys/scripts/pqz-pool-vectors.mjs seeds --dir "$(pwd)/$P/pqz-pool" >>"$R-generated.txt" 2>&1 &&
            node ../../clients/clientkeys/scripts/pqz-pool-vectors.mjs signed --set "$S" --dir "$(pwd)/$P/pqz-pool" \
                >>"$R-generated.txt" 2>&1 && mkdir -p "$G/pqz-pool" &&
            for f in "$P/pqz-pool/$S"/*.json; do
                cmp -s "$f" "../../smartcontracts/vectors/pqz-pool/$S/${f##*/}" || cp "$f" "$G/pqz-pool/"
            done || echo "FAILED: the generated pool files (rc=$?)"
        rm -rf "$G/pool"
    fi
    echo "generated: pqz-core/ffi/$G (differs from the committed files)"
fi
step pqz_kat sh -c "/usr/bin/time -f '%M KB' python3 -I ../../smartcontracts/vectors/pqz/pqz_kat.py --check > $R-pqz-kat.txt 2>&1"
step tamper sh -c "python3 -I vectors/tamper.py > $R-tamper.txt 2>&1"
step ffi-test sh -c "cargo test --release --offline $BF --features prove,test-hooks -- --test-threads 4 > $R-ffi-test.txt 2>&1"
# the pool's rows (PQP-0111): the stage binary at ffi-test's features (no second pqz-ffi build), its --check, pqz_kat.py's
if [ "$POOL" = True ]; then
    step pool-build sh -c "cargo build --release --offline $BF --features prove,test-hooks,pqzh --bin pqz-pool-vectors >> $R-build.txt 2>&1"
    step pool-check sh -c "/usr/bin/time -v $TD/release/pqz-pool-vectors --check > $R-pool-check.txt 2>&1"
    step pool-kat sh -c "python3 -I ../../smartcontracts/vectors/pqz/pqz_kat.py --check --pool $S > $R-pool-kat.txt 2>&1"
fi
# the Falcon vector file (fndsa-precompile FP-7), the same at every set: its generator at ffi-test's features (no second
# pqz-ffi build), its --check (a second generation, byte for byte; the inputs' digests) and the independent Python check
step fndsa-build sh -c "cargo build --release --offline $BF --features prove,test-hooks --bin fndsa-vectors >> $R-build.txt 2>&1"
step fndsa-check sh -c "$TD/release/fndsa-vectors --check > $R-fndsa-check.txt 2>&1"
step fndsa-py sh -c "python3 -I ../../smartcontracts/vectors/fndsa/check.py > $R-fndsa-py.txt 2>&1"
# pqz-offchain (three-key spec K3-0004): the off-chain verifier's entry, its own crate (the plugin's library stays pqz-ffi's);
# its tests read the set's vectors (split inputs, cross-id re-labelling)
if [ -z "$BF" ]; then OBF=; else OBF="--no-default-features --features pqz-ffi/pqzl-${PQZL:-rust},pqz-ffi/set-$S"; fi
# its own cargo target (<target>-offchain): pqz-ffi is a path crate with a cdylib, so cargo names its rlib
# deps/libpqz_ffi.rlib without a hash; built here with this workspace's features it overwrote the file that ffi/run.sh's
# fresh build of pqz-ffi (prove, test-hooks) still pointed at (the final gate's ffi/test E0425 / E0277)
OT=${CARGO_TARGET_DIR:+$CARGO_TARGET_DIR-offchain}
step offchain-test sh -c "(cd offchain && env ${OT:+CARGO_TARGET_DIR=$OT} cargo test --release --offline $OBF -- --test-threads 4 --nocapture) > $R-offchain-test.txt 2>&1"
step wasm-build sh -c "(cd wasm && CARGO_TARGET_DIR=$WT cargo build --release --offline $BF --features cache-off --target wasm32-unknown-unknown) >> $R-build.txt 2>&1"
step wasm-replay sh -c "node vectors/replay_wasm.mjs $WT/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm $V > $R-wasm.txt 2>&1"
# the pool verifier's cached path in wasm32 (review B-2 / F-1): the module again with the on-demand provider (its own
# target), the pool's positives valid and its forced and cheat rows refused through it
if [ "$POOL" = True ]; then
    step wasm-build sh -c "(cd wasm && CARGO_TARGET_DIR=$WT/cached cargo build --release --offline --no-default-features --features pqzl-${PQZL:-rust},set-$S,cache-on-demand --target wasm32-unknown-unknown) >> $R-build.txt 2>&1"
    step wasm-replay-cached sh -c "node vectors/replay_wasm_cached.mjs $WT/cached/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm > $R-wasm-cached.txt 2>&1"
fi
(cd $V && wc -c *.json README.md) >"$R-sizes.txt"
head -1 "$R-build.txt"
grep -h -e "pqz-vectors" -e "DIFF" -e "EXTRA" -e "self-test proofs" "$R-check.txt"
grep -h -e "^pqz_kat" -e "^FAIL" -e " KB" "$R-pqz-kat.txt"
tail -1 "$R-tamper.txt"
grep -h -e "^test result" -e FAILED "$R-ffi-test.txt"
grep -h -e "^test result" -e FAILED -e "cross_id" "$R-offchain-test.txt"
tail -1 "$R-wasm.txt"
# the pool's result lines (pqz-pool L1 Task 26, PQP-0111): at a set with a pool each is present, so a step that silently
# ran nothing fails here (Fable FP-5)
if [ "$POOL" = True ]; then
    for x in "pool-check:pqz-pool-vectors --check: $S: " "pool-kat:pqz_kat: " \
        "offchain-test:test same_answers_as_precompile ... "; do
        f=$R-${x%%:*}.txt l=${x#*:}
        grep -hF -- "$l" "$f" 2>/dev/null || {
            echo "MISSING in $f: $l"
            fail=1
        }
    done
    # op 13's rows (the Merkle hash plan, Task 8; PQP-0111): merkle-op.json byte-identical in the generator's --check and
    # recomputed by pqz_kat.py, and the wasm32 replay's line: every row completed (status, count written and bytes
    # compared), as many as the file holds, at least one, the inputs replayed in the file's order
    for x in "pool-check:^pqz-pool-vectors --check: $S: .*merkle-op\.json.* byte-identical" \
        "pool-kat:^ok   pool $S merkle-op\.json: recomputed [^n]" \
        'wasm:^\{"merkle":\{"rows":([1-9][0-9]*),"expected":\1,"inputs_equal":true,"fails":0\}\}$'; do
        f=$R-${x%%:*}.txt l=${x#*:}
        grep -hE -- "$l" "$f" 2>/dev/null || {
            printf "MISSING in %s: %s\n" "$f" "$l"
            fail=1
        }
    done
    # the cached wasm32 replay's line: the on-demand provider, positives, forced rows and (n2304-kmax4096) cheat rows,
    # each fixture counted apart (code review round 2 B-4), both matrices, no failure
    grep -hE -- '^\{"pool_cached":\{"set":"[^"]*","mode":1,"positives":[1-9][0-9]*,"forced":[1-9][0-9]*,"cheats":[0-9]+,"matrices":\["mds","p2"\],"fails":0\}\}$' "$R-wasm-cached.txt" 2>/dev/null || {
        echo "MISSING in $R-wasm-cached.txt: {\"pool_cached\": mode 1, positives, forced and cheat rows, both matrices, fails 0}"
        fail=1
    }
    # the wasm32 replay's pool line with at least one row (cx V-7: rows 0 ran nothing)
    grep -hE -- '^\{"pool":\{"rows":[1-9]' "$R-wasm.txt" 2>/dev/null || {
        echo "MISSING in $R-wasm.txt: {\"pool\":{\"rows\":<at least 1>"
        fail=1
    }
else echo "pool rows: none at $S (gen_set.has_pool); merkle-op.json: none (no op 13 rows without a pool)"; fi
# the Falcon vector file (fndsa-precompile FP-7; the Merkle hash plan, Task 8), at every set: the generator's --check
# and the independent Python check, each one's result line present
for x in "fndsa-check:^fndsa-vectors --check: fndsa/verify\.json OK$" \
    "fndsa-py:^fndsa check\.py: [1-9][0-9]* rows, 0 failed$"; do
    f=$R-${x%%:*}.txt l=${x#*:}
    grep -hE -- "$l" "$f" 2>/dev/null || {
        printf "MISSING in %s: %s\n" "$f" "$l"
        fail=1
    }
done
echo "run.sh $1: $([ $fail = 0 ] && echo ok || echo FAILED)"
exit $fail
