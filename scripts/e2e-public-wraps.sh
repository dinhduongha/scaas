#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Public wraps plan B6 on a local chain, kind 3 (script/PublicWrapsE2E.s.sol through --ffi, the real provers):
#   wraps() (broadcast) test 13's reference creation (a 0-decimal "USDC", one place); on the d = 2 public wrap of a
#           6-decimal ERC-20: wrap, shield, a hidden pool deposit, a stranger's rescue(U) moving 0 (PW-B6-1), the note
#           withdrawn, the rest unshielded, unwrap paying K * 10^4 in full;
#   then the regular / EIP-8037 state split of each call (gasSplit, ZetherE2E's): test 13's `measured` is the
#           reference createPublicWraps row's regular + state.
# usage: scripts/e2e-public-wraps.sh     a fresh anvil (PORT default 18546) and `deploy.sh evm` with DEPLOY_ZETHER=1;
#                                        the anvil is stopped on exit
# Needs what scripts/e2e-zether.sh needs (zether-cli with hazmat, zether-pool-vectors with test-hooks, clientkeys).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export ZETHER_CLI="${ZETHER_CLI:-$ROOT/clients/zether-prover/target/release/zether-cli}"
export ZETHER_POOL_VECTORS="${ZETHER_POOL_VECTORS:-$ROOT/clients/zether-prover/pool/target/release/zether-pool-vectors}"
for b in "$ZETHER_CLI" "$ZETHER_POOL_VECTORS"; do
    [ -x "$b" ] || { echo "no $b (scripts/e2e-zether.sh names the builds)" >&2 && exit 2; }
done
PORT="${PORT:-18546}"
RPC="http://127.0.0.1:$PORT"
anvil --chain-id 31337 --hardfork amsterdam --gas-limit 200000000 --code-size-limit 131072 --port "$PORT" --silent &
ANVIL=$!
trap 'kill "$ANVIL" 2>/dev/null || true; wait "$ANVIL" 2>/dev/null || true' EXIT
for _ in $(seq 50); do
    cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
    sleep 0.2
done
export PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil's dev account 0
export DEPLOY_NAME=local-31337-testnet
export TX_GAS_CAP="${TX_GAS_CAP:-16777216}"
echo "## deploy (DEPLOY_ZETHER=1)"
DEPLOY_ZETHER=1 "$ROOT/smartcontracts/scripts/deploy.sh" evm "$RPC" --silent >/dev/null
cd "$ROOT/smartcontracts/evm"
SENDER="$(cast wallet address --private-key "$PRIVATE_KEY")"
forge_logs() {
    local out
    if ! out="$(forge script script/PublicWrapsE2E.s.sol --rpc-url "$RPC" --ffi --disable-code-size-limit "$@" 2>&1)"; then
        echo "$out" >&2
        exit 1
    fi
    sed -n '/^== Logs ==/,/^$/{/^== Logs ==/d;/^$/d;s/^  //;p}' <<<"$out"
}
echo "## wraps (broadcast, sender $SENDER)"
forge_logs --sig 'wraps()' --broadcast --slow --sender "$SENDER"
B="broadcast/PublicWrapsE2E.s.sol/31337/wraps-latest.json"
echo "## receipts ($B)"
jq -r '(.receipts | map({key: .transactionHash, value: .}) | from_entries) as $r
  | .transactions[] | $r[.hash] as $x
  | "\(if $x.status == "0x1" then "ok  " else "FAIL" end)  \(.function // .transactionType) \(.hash) gasUsed \($x.gasUsed) gasLimit \(.transaction.gas)"' "$B"
jq -e '[.receipts[].status] | all(. == "0x1")' "$B" >/dev/null
echo "## regular / state gas per call (re-run isolated on a fork just before it)"
RPC="$RPC" forge_logs --sig 'gasSplit(string)' "$B" --isolate
echo "e2e-public-wraps: passed"
