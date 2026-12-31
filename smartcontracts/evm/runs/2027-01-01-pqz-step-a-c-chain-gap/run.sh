#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The retention `REST` needs for step A with C (CTR-PQZ-0028, `verifier_retention_gas`), measured on a throwaway Nethermind copy at
# GAP_SET (default n2304-kmax4096) as 2026-12-20-pqz-pool-l2-chain-gap measured the entry without C, which is the control here. A gas calibration:
# it starts only with the owner's word (given 2027-01-01, for local copies). UNAUDITED research tooling.
#   sh run.sh check          the image is this tree's, the names, ports and memory are free; starts nothing
#   sh run.sh probe          the forge half alone (block 1000, no container): the probe builds, its calls land, the dumps are written
#   GAP_GO=yes sh run.sh     all of it: the copy up, the dumps at its block, the bisections of gap.py, the table, the copy down
# The copy is its own project (pqzgapc: 1,700 + 1,700 + 64 MiB, 2 CPUs a node), taken down, its data emptied, on every exit; its signer stops once the
# chain has the Amsterdam rules, so the block the replay stands on does not move. Env: GAP_SET, GAP_DIR (default <repo>/scratchpad/
# pqzgapc/<set>, git-ignored: copy, lane, logs), GAP_IMAGE, COPY_PORT (18547), COPY_SUBNET (10.76.41).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
EVM=$(cd "$HERE/../.." && pwd) ROOT=$(cd "$HERE/../../../.." && pwd)
SET=${GAP_SET:-n2304-kmax4096}
DIR=${GAP_DIR:-$ROOT/scratchpad/pqzgapc/$SET}
IMAGE=${GAP_IMAGE:-scaas/nethermind-pqz:2.2.0-aud2cal-$SET}
COPYSH=$ROOT/pqz-core/nethermind/chain/copy.sh
export COPY_PROJECT=pqzgapc COPY_PORT="${COPY_PORT:-18547}" COPY_SUBNET="${COPY_SUBNET:-10.76.41}" COPY="$DIR/copy"
export LANES_DIR="$DIR/lanes" PATH="$HOME/.foundry/bin:$PATH"
LANE=$LANES_DIR/$SET/smartcontracts/evm
RPC=http://$COPY_SUBNET.11:8545 # the follower itself: the bodies pass the proxy's limit
say() { echo "[gap] $*"; }

check() {
    sh "$COPYSH" image "$IMAGE" "$SET"
    [ -z "$(docker ps -aq --filter "name=$COPY_PROJECT-")" ] || { echo "GAP_COPY_THERE: containers of $COPY_PROJECT exist" >&2 && exit 1; }
    ! docker network ls -q | xargs docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' |
        grep -qF "$COPY_SUBNET." || { echo "GAP_SUBNET_TAKEN $COPY_SUBNET" >&2 && exit 1; }
    ! ss -ltn | grep -q ":$COPY_PORT " || { echo "GAP_PORT_TAKEN $COPY_PORT" >&2 && exit 1; }
    m=$(awk '/MemAvailable/ { print int($2 / 1024) }' /proc/meminfo)
    [ "$m" -ge 7000 ] || { echo "GAP_MEMORY $m MiB available, 7,000 wanted (the copy and one forge)" >&2 && exit 1; }
    say "check ok: $IMAGE, $m MiB available"
}

# dump <name> <C: true|false> <signature bytes>: one entry's state, calldata and environment
dump() {
    (cd "$LANE" && mkdir -p cache/test-fixtures && GAP_NAME=$1 GAP_C=$2 GAP_SIG=$3 FOUNDRY_ASSERTIONS_REVERT=false \
        FOUNDRY_TEST=test/pqz FOUNDRY_SCRIPT=test/pqz FOUNDRY_OUT=out/t-pqz FOUNDRY_CACHE_PATH=cache/t-pqz \
        "$ROOT/scripts/capped" forge test --match-path test/pqz/pool/PqzPoolRestGapC.t.sol --match-test '^test_dump\(' -vv) \
        >"$DIR/dump-$1.log" 2>&1 || { tail -n 15 "$DIR/dump-$1.log" >&2 && exit 1; }
    grep -o 'GAP forge standard.*' "$DIR/dump-$1.log" || { echo "GAP_NO_DUMP $1" >&2 && exit 1; }
}

lane() {
    mkdir -p "$DIR"
    "$EVM/script/pqz/lanes.sh" "$SET" config >"$DIR/lane.log" 2>&1
    cp "$HERE/PqzPoolRestGapC.t.sol.txt" "$LANE/test/pqz/pool/PqzPoolRestGapC.t.sol"
}

dumps() {
    dump gapc-control false 1024
    dump gapc-1024 true 1024
    dump gapc-16000 true 16000
}

case ${1:-run} in
    check) check ;;
    probe)
        lane
        export GAP_BLOCK=1000 GAP_TIME=1800000000
        dumps
        ;;
    run)
        [ "${GAP_GO:-}" = yes ] || { echo "GAP_WORD: a gas calibration waits for the owner's word; then GAP_GO=yes sh run.sh" >&2 && exit 2; }
        check
        [ ! -d "$COPY/data-signer" ] || { echo "GAP_COPY_THERE: $COPY is an earlier run's; another GAP_DIR" >&2 && exit 1; }
        lane
        trap 'sh "$COPYSH" down >/dev/null 2>&1; sh "$COPYSH" wipe >/dev/null 2>&1 || true' EXIT
        trap 'exit 130' INT TERM HUP
        cd "$EVM"
        mkdir -p "$COPY"
        sh "$COPYSH" init >"$DIR/copy.log"
        python3 -I script/onchain/ragequitfit.py engine --set "$SET" >"$COPY/engine.json"
        sh "$COPYSH" genesis0 "$COPY/engine.json" >>"$DIR/copy.log"
        python3 -I script/onchain/copygen.py "$COPY" >>"$DIR/copy.log"
        say "the copy up"
        sh "$COPYSH" up "$IMAGE" genesis.pqz0.json >>"$DIR/copy.log" 2>&1
        i=0
        while [ "$(cast block-number --rpc-url "$RPC" 2>/dev/null || echo 0)" -lt 3 ]; do
            i=$((i + 1))
            [ $i -lt 60 ] || { echo "GAP_COPY_DOWN the follower has no block 3" >&2 && exit 1; }
            sleep 2
        done
        docker stop "$COPY_PROJECT-signer" >/dev/null
        sleep 5
        [ "$(cast chain-id --rpc-url "$RPC")" = 22779 ] || { echo "GAP_CHAIN the copy is not chain 22779" >&2 && exit 1; }
        GAP_BLOCK=$(($(cast block-number --rpc-url "$RPC") + 1))
        GAP_TIME=$(($(cast block latest -f timestamp --rpc-url "$RPC") + 12))
        export GAP_BLOCK GAP_TIME
        say "at block $GAP_BLOCK"
        dumps
        for n in gapc-control gapc-1024 gapc-16000; do
            say "$n: the bisection"
            GAP_RPC=$RPC GAP_FIXTURES="$LANE/cache/test-fixtures" \
                python3 -I "$EVM/runs/2026-12-20-pqz-pool-l2-chain-gap/gap.py" "$n" >"$DIR/$n.log" 2>&1 || { tail -n 5 "$DIR/$n.log" >&2 && exit 1; }
            python3 -I "$HERE/retention.py" "$n" "$DIR/$n.log" "$LANE/cache/test-fixtures/$n-env.json"
        done
        ;;
    *) echo "GAP_COMMAND_REFUSED $1" >&2 && exit 2 ;;
esac
