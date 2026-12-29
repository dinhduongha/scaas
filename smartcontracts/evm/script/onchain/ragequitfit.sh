#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# pqz-pool L2 Task 30: the ragequit's fit per depositor kind on local Nethermind copies (ragequitfit_chain.py), from
# smartcontracts/evm. UNAUDITED.
#   script/onchain/ragequitfit.sh build <set>              the release contracts and the two provers at the set
#   script/onchain/ragequitfit.sh run <set> [config ...]   the configurations, default soft precompile offchain
#   script/onchain/ragequitfit.sh report <set>             the record's table from the three configurations' state files
#   script/onchain/ragequitfit.sh partial <set> [config ...]  the table of the named ones so far; certifies nothing (rc 3)
#   script/onchain/ragequitfit.sh plan <set> [config ...]  the steps `run` would take, nothing started
# soft and precompile run on one copy of the pool image at the set, its engine.Pqz from block 0 (ragequitfit.py engine);
# offchain on a copy of the stock Nethermind image with no engine.Pqz. One copy runs at a time, in its own containers
# (Docker with memory limits, pqz-core/nethermind/chain/copy.sh), stopped when this script ends, also after a failure or a
# signal; its data stays, so a second run resumes from the state files. Never the live SCaaS testnet.
# Env: FIT_DIR (default <repo>/scratchpad/ragequitfit, git-ignored: copies, states, logs), FIT_IMAGE (default
# scaas/nethermind-pqz:2.2.0-taxcal-<set>; refused at the start when its PQZ library is not this tree's, copy.sh image),
# FIT_PLAIN_IMAGE (nethermind/nethermind:2.2.0), COPY_PORT (18546), COPY_SUBNET (10.76.23), FIT_ONLY (part of a row's name),
# FIT_DRIVER (another script run over the same copies in place of the rows, with the same arguments:
# clients/scaas-sdk/runs/2026-12-09-pqz-pool-l4-landing.py).
set -eu
cd "$(dirname "$0")/../.."
EVM=$PWD ROOT=$(cd ../.. && pwd)
[ $# -ge 2 ] || { awk 'NR > 2 && /^set -eu/ { exit } NR > 2' script/onchain/ragequitfit.sh && exit 2; }
CMD=$1 SET=$2
shift 2
case $SET in
    n2048-kmax1024 | n2304-kmax4096) ;;
    *) echo "FIT_SET_REFUSED $SET: no ragequit figure at this set" >&2 && exit 2 ;;
esac
CONFIGS=${*:-soft precompile offchain}
for c in $CONFIGS; do
    case $c in soft | precompile | offchain) ;; *) echo "FIT_CONFIG_REFUSED $c" >&2 && exit 2 ;; esac
done
DIR=${FIT_DIR:-$ROOT/scratchpad/ragequitfit}
IMAGE=${FIT_IMAGE:-scaas/nethermind-pqz:2.2.0-taxcal-$SET}
PLAIN=${FIT_PLAIN_IMAGE:-nethermind/nethermind:2.2.0}
export COPY_PROJECT=pqzfit COPY_PORT="${COPY_PORT:-18546}" COPY_SUBNET="${COPY_SUBNET:-10.76.23}"
COPYSH=$ROOT/pqz-core/nethermind/chain/copy.sh
RPC=http://$COPY_SUBNET.10:8545
COMMITTED=$(sed -n 's/.*string internal constant NAME = "\(.*\)";/\1/p' src/pqz/PqzSet.sol)
LANE=$ROOT/scratchpad/lanes/$SET/smartcontracts/evm
[ "$SET" = "$COMMITTED" ] && OUT=$EVM/out/release || OUT=$LANE/out/release
T=$ROOT/pqz-core/ffi/target/$SET
export PQZ_SET="$SET" EVM_OUT="$OUT" POOL_VECTORS="$T/release/pqz-pool-vectors" PQZ_PROVE="$T/release/examples/pqz_prove"
export DEPLOY_NAME=local-pqzfit-testnet PATH="$HOME/.foundry/bin:$HOME/.cargo/bin:$PATH"
say() { echo "[fit] $*"; }

build() {
    F="--no-default-features --features pqzl-rust,set-$SET,prove,test-hooks,pqzh"
    if [ "$SET" = "$COMMITTED" ]; then
        F="--features prove,test-hooks,pqzh"
    else
        script/pqz/lanes.sh "$SET" config >/dev/null # the lane's copy of this tree, at the set
    fi
    # F is a list of flags
    # shellcheck disable=SC2086
    (cd "$ROOT/pqz-core/ffi" && CARGO_TARGET_DIR=$T "$ROOT/scripts/capped" cargo build --release --locked -j 2 $F \
        --bin pqz-pool-vectors --example pqz_prove)
    (cd "${OUT%/out/release}" && "$ROOT/scripts/capped" script/release.sh forge build src test/helpers/Mocks.sol)
    say "built at $SET: $(cd "$ROOT" && git rev-parse --short HEAD)"
}

# checks: every input `run` needs, by name, before a container starts
checks() {
    # both provers present and newer than every source they were built from (pqzpool.py's check)
    python3 -I -c 'import sys
sys.path.insert(0, "script/onchain")
import pqzpool as p
try:
    p.builds()
except p.Refused as e:
    sys.exit(f"FIT_BUILD {e}")'
    at=$(sed -n 's/.*string internal constant NAME = "\(.*\)";/\1/p' "${OUT%/out/release}/src/pqz/PqzSet.sol" 2>/dev/null || true)
    [ -f "$OUT/NormalPqzToken.sol/NormalPqzToken.json" ] && [ "$at" = "$SET" ] ||
        { echo "FIT_BUILD_MISSING the release contracts at $SET: run ragequitfit.sh build $SET" >&2 && exit 1; }
    for i in $IMAGES; do
        if [ "$i" = "$PLAIN" ]; then
            docker image inspect "$i" >/dev/null 2>&1 || { echo "FIT_IMAGE_MISSING $i" >&2 && exit 1; }
            continue
        fi
        sh "$COPYSH" image "$i" "$SET"
        # a copy kept from an earlier tree has that tree's ids in its genesis
        e=$DIR/pool-$SET/engine.json
        [ ! -f "$e" ] || python3 -I script/onchain/ragequitfit.py engine --set "$SET" | cmp -s - "$e" ||
            { echo "FIT_COPY_STALE $DIR/pool-$SET: its engine.Pqz is not this tree's; another FIT_DIR, or move the copy away" >&2 && exit 1; }
    done
}

# copy <plain|pool>: the copy's directory made once, its genesis written; COPY and GEN set
copy() {
    export COPY="$DIR/$1-$SET"
    GEN=genesis.pqz0.json
    if [ ! -d "$COPY/data-signer" ]; then
        mkdir -p "$COPY"
        sh "$COPYSH" init
        python3 -I script/onchain/ragequitfit.py engine --set "$SET" >"$COPY/engine.json"
        sh "$COPYSH" genesis0 "$COPY/engine.json"
        # the Amsterdam rules from timestamp 1, keys 1-3 funded, the CREATE2 deployer (as matrix.sh's copy)
        python3 -I script/onchain/copygen.py "$COPY"
        # the stock node's: the same chain without engine.Pqz
        python3 -I -c 'import json, sys
g = json.load(open(sys.argv[1]))
del g["engine"]["Pqz"]
json.dump(g, open(sys.argv[2], "w"), indent=1)' "$COPY/genesis.pqz0.json" "$COPY/genesis.plain0.json"
    fi
    [ "$1" = pool ] || GEN=genesis.plain0.json
}

down() { [ -z "${COPY:-}" ] || sh "$COPYSH" down >/dev/null 2>&1 || true; }

up() {
    say "$1 copy up: $2 ($(docker image inspect --format '{{.Id}} {{index .Config.Labels "scaas.pqz.ffi.sha256"}}' "$2"))"
    IMAGE=$2 sh "$COPYSH" up "$2" "$GEN"
    i=0
    # block 2: past the genesis block, whose timestamp 0 is before the Amsterdam rules (matrix.sh's wait)
    while [ "$(cast block-number --rpc-url "$RPC" 2>/dev/null || echo 0)" -lt 2 ]; do
        i=$((i + 1))
        [ $i -lt 60 ] || { echo "FIT_COPY_DOWN the signer produced no block 2" >&2 && exit 1; }
        sleep 2
    done
}

IMAGES=
for c in $CONFIGS; do [ "$c" = offchain ] && IMAGES="$IMAGES $PLAIN" || IMAGES="$IMAGES $IMAGE"; done

case $CMD in
    build) build ;;
    plan)
        for c in $CONFIGS; do
            [ "$c" = offchain ] && k=plain i=$PLAIN || k=pool i=$IMAGE
            n=$(python3 -I -c 'import sys; sys.path.insert(0, "script/onchain"); import ragequitfit_chain as C; print(len(C.plan(*sys.argv[1:])))' "$SET" "$c")
            echo "$c | $SET | copy $k-$SET | $i | $n rows"
        done
        ;;
    run)
        checks
        mkdir -p "$DIR"
        trap down EXIT
        trap 'exit 130' INT TERM HUP
        rc=0
        on=
        for c in $CONFIGS; do
            [ "$c" = offchain ] && k=plain i=$PLAIN || k=pool i=$IMAGE
            if [ "$on" != "$k" ]; then
                down
                copy "$k"
                up "$k" "$i"
                on=$k
            fi
            unset PQ_TEST_PROFILE_JSON
            if [ "$c" = precompile ]; then
                sh "$COPYSH" profile "$COPY/$GEN" "$RPC" "$COPY/profile.json"
                PQ_TEST_PROFILE_JSON=$(cat "$COPY/profile.json")
                export PQ_TEST_PROFILE_JSON
            fi
            DEPLOY_SALT=$(cast keccak "scaas.ragequitfit.$c.$SET.$(date +%s)")
            export DEPLOY_SALT
            say "$c at $SET: rows (full log $c-$SET.log)"
            # the rows' progress lines here, everything in the log; python's own exit code kept
            { "$ROOT/scripts/capped" python3 -I "${FIT_DRIVER:-script/onchain/ragequitfit_chain.py}" run --config "$c" --set "$SET" --rpc "$RPC" \
                --state "$DIR/$c-$SET.jsonl" ${FIT_ONLY:+--only "$FIT_ONLY"} 2>&1 && echo 0 >"$DIR/rc" || echo 1 >"$DIR/rc"; } |
                tee -a "$DIR/$c-$SET.log" | grep --line-buffered '^\[fit\]\|^FAIL\|^\[capped\]' || true
            [ "$(cat "$DIR/rc")" = 0 ] || rc=1
        done
        exit $rc
        ;;
    report | partial)
        S=
        [ "$CMD" = partial ] || CONFIGS="soft precompile offchain"
        for c in $CONFIGS; do
            [ -f "$DIR/$c-$SET.jsonl" ] || { echo "FIT_STATE_MISSING $c-$SET.jsonl" >&2 && exit 1; }
            S="$S $DIR/$c-$SET.jsonl"
        done
        [ "$CMD" = report ] || S="$S --partial"
        # S is a list of paths, then the flag
        # shellcheck disable=SC2086
        python3 -I script/onchain/ragequitfit_chain.py report --set "$SET" --state $S
        ;;
    *) echo "FIT_COMMAND_REFUSED $CMD" >&2 && exit 2 ;;
esac
