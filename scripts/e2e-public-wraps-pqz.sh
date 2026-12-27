#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Public wraps plan B6 on a local chain, kind 5 (smartcontracts/evm/script/pqz/public_wraps_e2e.py, the real provers): a
# fresh local Nethermind copy (pqz-core/nethermind/chain/copy.sh: init, genesis0, copygen.py, up) whose pool schedule
# starts PW_POOL_DELAY seconds after the genesis is written (default 900; 0: engine-pqz.json as it is, in force from
# block 0, the schedule row skipped), then the driver: B6's publish cases of the kind 5 release, test 13's reserve rule,
# the value path with the stranger's rescue (PW-B6-1). The copy is taken down on exit (copy.sh down; its data stays under
# COPY). Docker's own limits are the compose file's (1700m per node).
# usage: scripts/e2e-public-wraps-pqz.sh      (under scripts/capped; forge on PATH)
# Env: COPY (default scratchpad/pwb7-copy), COPY_PROJECT (pwb7), COPY_PORT (18548), COPY_SUBNET (10.76.25; never the live
# testnet's 10.76.24), COPY_IMAGE (scaas/nethermind-pqz:2.2.0-taxcal-n2304-kmax4096; refused when its PQZ library
# is not this tree's, copy.sh image), EVM_OUT (out/pwb7: the release build,
# FOUNDRY_OUT=out/pwb7 FOUNDRY_CACHE_PATH=cache/pwb7 script/release.sh forge build src test/helpers/Mocks.sol), POOL_VECTORS and
# PQZ_PROVE (as script/onchain/pqzpool.py), PW_LOG (the driver's log, default scratchpad/pwb7/e2e.log).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CS="$ROOT/pqz-core/nethermind/chain"
export COPY="${COPY:-$ROOT/scratchpad/pwb7-copy}" COPY_PROJECT="${COPY_PROJECT:-pwb7}" COPY_PORT="${COPY_PORT:-18548}"
export COPY_SUBNET="${COPY_SUBNET:-10.76.25}"
[ "$COPY_SUBNET" != 10.76.24 ] || { echo "COPY_SUBNET 10.76.24 is the live testnet's network: refused" >&2 && exit 2; }
IMAGE="${COPY_IMAGE:-scaas/nethermind-pqz:2.2.0-taxcal-n2304-kmax4096}"
sh "$CS/copy.sh" image "$IMAGE" n2304-kmax4096
DELAY="${PW_POOL_DELAY:-900}"
LOG="${PW_LOG:-$ROOT/scratchpad/pwb7/e2e.log}"
T="$(mktemp -d)"
trap 'sh "$CS/copy.sh" down >/dev/null 2>&1 || true; rm -rf "$T"; echo "## copy down"' EXIT
ENGINE="$CS/engine-pqz.json"
AT=0
if [ "$DELAY" != 0 ]; then
    AT=$(($(date +%s) + DELAY))
    # schedule 1 split: its non-pool part at its own timestamp, the whole of it at AT, schedule 2 a minute after
    python3 -I - "$ENGINE" "$T/engine.json" "$AT" <<'PY'
import copy, json, sys
e = json.load(open(sys.argv[1]))
s0, s1, s2 = e["schedules"]
at = int(sys.argv[3])
early = {k: v for k, v in copy.deepcopy(s1).items() if not k.startswith("pool")}
early["pqz"] = [r for r in s1["pqz"] if r["op"] < 8]
late, last = dict(copy.deepcopy(s1), timestamp=hex(at)), dict(copy.deepcopy(s2), timestamp=hex(at + 60))
e["schedules"] = [s0, early, late, last]
json.dump(e, open(sys.argv[2], "w"), indent=1)
print(f"engine: the pool rows from timestamp {at} ({len(s1['pqz']) - len(early['pqz'])} rows)")
PY
    ENGINE="$T/engine.json"
fi
echo "## copy (project $COPY_PROJECT, subnet $COPY_SUBNET.0/24, image $IMAGE, pool schedule at ${AT:-genesis})"
sh "$CS/copy.sh" init >/dev/null
sh "$CS/copy.sh" genesis0 "$ENGINE" >/dev/null
python3 -I "$ROOT/smartcontracts/evm/script/onchain/copygen.py" "$COPY" >/dev/null
sh "$CS/copy.sh" up "$IMAGE" genesis.pqz0.json >/dev/null
RPC="http://$COPY_SUBNET.10:8545"
for i in $(seq 120); do
    [ "$(cast block-number --rpc-url "$RPC" 2>/dev/null || echo 0)" -ge 2 ] && break
    [ "$i" -lt 120 ] || { echo "the copy produced no block" >&2 && exit 1; }
    sleep 1
done
echo "## copy up: chain $(cast chain-id --rpc-url "$RPC"), $RPC"
cd "$ROOT/smartcontracts/evm"
PQ_TEST_PROFILE_JSON="$(python3 -I -c 'import sys; sys.path.insert(0, "script/onchain"); import pqzpool; print(pqzpool.profile(sys.argv[1]))' "$RPC")"
export PQ_TEST_PROFILE_JSON EVM_OUT="${EVM_OUT:-out/pwb7}" DEPLOY_NAME="${DEPLOY_NAME:-local-pq-testnet}" PW_POOL_AT="$AT"
python3 -I script/pqz/public_wraps_e2e.py --rpc "$RPC" --log "$LOG"
echo "e2e-public-wraps-pqz: passed"
