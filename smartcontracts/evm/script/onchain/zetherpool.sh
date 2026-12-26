#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# zether-pool L2 Task 36, group `zetherpool`: the pool entries on the four Zether kinds (script/onchain/ZetherPool.s.sol,
# every proof under the release keys), then the records for coverage.py (forge, trace on a local node, neg). RPC: the
# node; NET: local | scaas-testnet; PRIVATE_KEY: the sender (a test key); the books by the chain's key (NET-EVM-0013).
# The provers are refused by name when missing, stale or built without their feature: zether-cli (`hazmat`, its
# `decrypt`) and zether-pool-vectors (`test-hooks`, its `release <entry>`).
# From smartcontracts/evm, in the foreground (matrix.sh puts a local target under scripts/capped):
#   env NET=local RPC=http://127.0.0.1:8545 PRIVATE_KEY=… sh script/onchain/zetherpool.sh [publicwraps]
# The taxed pool payment (ZetherTax.s.sol, records `zetherpooltax`) runs after the group's own script. With
# `zethertaxbalance` (zether.sh's part `tax`): the taxed balance payment alone, without the pool's prover.
# With `publicwraps`: the group `publicwraps` instead (script/onchain/PublicWraps.s.sol, on PublicWrapsE2E: the kind 3 public
# wraps, CTR-TOK-0032), the same provers, records and negatives.
set -eu
G=${1:-zetherpool}
case $G in
    zetherpool) S=ZetherPool TC=ZetherPoolGroup SIG='pool()' ;;
    zetherpooltax) S=ZetherTax TC=ZetherTaxPool SIG='taxed()' ;;
    zethertaxbalance) S=ZetherTax TC=ZetherTaxBalance SIG='balance()' ;;
    publicwraps) S=PublicWraps TC=PublicWrapsGroup SIG='group()' ;;
    *)
        echo "GROUP_UNKNOWN: $G"
        exit 2
        ;;
esac
SLOW="--slow --start-fresh" # a local chain is new each run: an unfinished record of a former one never blocks it
[ "${ONCHAIN_REMOTE:-0}" != 1 ] || SLOW=
. script/onchain/fee.sh
command -v anvil >/dev/null || PATH=$HOME/.foundry/bin:$PATH
: "${RPC:?}" "${NET:?}" "${PRIVATE_KEY:?}"
export FOUNDRY_OUT=out/onchain-zether FOUNDRY_CACHE_PATH=cache/onchain-zether
OUTD=${MATRIX_OUT:-runs/$(date +%Y-%m-%d)-matrix}
mkdir -p "$OUTD"
CHAIN=$(cast chain-id --rpc-url "$RPC")
GENESIS=$(cast block 0 --field hash --rpc-url "$RPC")
python3 -I script/deploybook.py path "$CHAIN" "$GENESIS" >/dev/null
SENDER=$(cast wallet address --private-key "$PRIVATE_KEY")
# KP-23 (spec 2026-12-21-pq-kind-path): the live fork gate before the first transaction, the probe built into its out
python3 -I script/fork_live_gate.py "$RPC" --from "$SENDER" --out out/onchain-zether || exit 1
ZP=../../clients/zether-prover
# the sources cargo compiled into binary $1 (the first line of its dep-info `$1.d`), else the directories given: a file of
# another binary of the crate (a mutant run rewrites it) never marks this one stale
srcs() {
    b=$1
    shift
    if [ -f "$b.d" ]; then sed -n '1s/^[^:]*: //p' "$b.d"; else echo "$@"; fi
}
ZCLI=${ZETHER_CLI:-$ZP/target/release/zether-cli}
ZB="cargo build --release --features hazmat --bin zether-cli (clients/zether-prover)"
[ -x "$ZCLI" ] || {
    echo "ZETHER_CLI_MISSING: $ZCLI; $ZB"
    exit 2
}
[ -z "$(find $(srcs "$ZCLI" $ZP/src ../../clients/scaas-ct/src) $ZP/Cargo.toml $ZP/Cargo.lock \
    ../../clients/scaas-ct/Cargo.toml -newer "$ZCLI" | head -1)" ] || {
    echo "ZETHER_CLI_STALE: $ZCLI is older than its sources; $ZB"
    exit 2
}
case $(printf '{}' | "$ZCLI" decrypt 2>&1) in *hazmat*)
    echo "ZETHER_CLI_NO_HAZMAT: $ZCLI; $ZB"
    exit 2
    ;;
esac
ZPV=${ZETHER_POOL_VECTORS:-$ZP/pool/target/release/zether-pool-vectors}
PB="cargo build --release --locked --features test-hooks --bin zether-pool-vectors (clients/zether-prover/pool)"
[ "$G" = zethertaxbalance ] || [ -x "$ZPV" ] || {
    echo "ZETHER_POOL_VECTORS_MISSING: $ZPV; $PB"
    exit 2
}
[ "$G" = zethertaxbalance ] || [ -z "$(find $(srcs "$ZPV" $ZP/pool/src) $ZP/pool/Cargo.toml $ZP/pool/Cargo.lock -newer "$ZPV" | head -1)" ] || {
    echo "ZETHER_POOL_VECTORS_STALE: $ZPV is older than its sources; $PB"
    exit 2
}
[ "$G" = zethertaxbalance ] || case $("$ZPV" release 2>&1) in *"release <entry>"*) ;; *)
    echo "ZETHER_POOL_VECTORS_NO_RELEASE: $ZPV has no \`release <entry>\`; $PB"
    exit 2
    ;;
esac
rc=0
L=$OUTD/$G-$NET.log
B=broadcast/$S.s.sol/$CHAIN/${SIG%%(*}-latest.json
rm -f "$B"
: >"$L"
remote_fee "$RPC"
NET=$NET ZETHER_CLI=$ZCLI ZETHER_POOL_VECTORS=$ZPV forge script script/onchain/$S.s.sol --tc $TC \
    --sig "$SIG" --rpc-url "$RPC" --ffi --disable-code-size-limit --broadcast $SLOW --sender "$SENDER" >>"$L" 2>&1 || rc=1
[ "${ONCHAIN_REMOTE:-0}" != 1 ] || grep -q 'No files changed, compilation skipped' "$L" || {
    echo "FAIL forge did not skip compilation: a remote run compiles under scripts/capped first"
    rc=1
}
grep -E '^ok |FAIL|Error' "$L" | tail -12 || true
if [ -f "$B" ]; then
    python3 -I script/onchain/coverage.py forge "$NET" "deployments/onchain-$NET-$G.json" "$B" --script "$G" || rc=1
    [ "$NET" != local ] || python3 -I script/onchain/coverage.py trace "$NET" "$G" "$RPC" || rc=1
    python3 -I script/onchain/coverage.py neg "$NET" "$G" "$RPC" >"$OUTD/$G-neg-$NET.log" 2>&1 || rc=1
    grep -E '^BAD|^negatives' "$OUTD/$G-neg-$NET.log" || true
else
    echo "FAIL no broadcast record $B"
    rc=1
fi
[ "$G" != zetherpool ] || sh "$0" zetherpooltax || rc=1
exit $rc
