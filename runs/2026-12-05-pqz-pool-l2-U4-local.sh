#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pool L2 plan's Task U4 `deploy.sh evm` cases on a local anvil (fndsa-precompile FP-9 "The chain step is a sender",
# re-review R2-1; ARCH-POS-0032: the machine's run). Each case starts a fresh anvil (as script/onchain/mldsa_on_local.sh:
# amsterdam, a 200 M block, 128 KiB code) and stops it on every exit, a failure too; no anvil is left. Run the whole runner
# through scripts/capped, foreground (anvil and the deploy in its one scope), from the repository root:
#   scripts/capped bash runs/2026-12-05-pqz-pool-l2-U4-local.sh [case ...]      (default: every case in order)
# Cases:
#   revert   chain id 31337; a run-time profile keyed to this anvil (chain id, block 0) lists the five kinds' own addresses
#            as active; a reverting stand-in at each (anvil_setCode), a stand-in PQZ precompile answering the set's
#            self-test, so the 0x0142 verifier is still to create: PQ_PROBE_FAILED mldsa44, the deploy stops, nonce +0
#   mainnet  chain id 4242424242 (outside DeployBase._isTestChain's list), the same profile content keyed to it, the same
#            reverting stand-ins, no PQZ stand-in: the sender simulates and sends nothing, the deploy completes with the five
#            kinds on their Solidity verifiers (the deploy JSON's <kind>_path), every send the plan's; its book name is a
#            local `-testnet` one (forkcheck: a local anvil is amsterdam without a chain profile), the chain id decides
# Env: U4_DIR (default scratchpad/pool-l2-u4-local, git-ignored: logs and the record), U4_PORT (18640). Progress lines only;
# the key is anvil's dev key 0, never printed. UNAUDITED tooling.
set -u
command -v cast >/dev/null || PATH=$HOME/.foundry/bin:$PATH
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EVM=$ROOT/smartcontracts/evm
DIR=${U4_DIR:-$ROOT/scratchpad/pool-l2-u4-local}
REC=$DIR/passed.txt
PORT=${U4_PORT:-18640}
RPC=http://127.0.0.1:$PORT
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil's dev key 0
say() { echo "[u4-local] $*"; }
mkdir -p "$DIR"
touch "$REC"
cd "$EVM" || exit 1
TMP=$(mktemp -d)
A=
stop() {
    [ -z "$A" ] || {
        kill -INT "$A" 2>/dev/null
        wait "$A" 2>/dev/null
    }
    A=
}
trap 'stop; rm -rf "$TMP"' EXIT INT TERM
ME=$(cast wallet address --private-key "$KEY")
nonce() { cast nonce --rpc-url "$RPC" "$ME"; }
up() { # up <chain id> <log>
    anvil --chain-id "$1" --hardfork amsterdam --gas-limit 200000000 --code-size-limit 131072 --port "$PORT" >"$2" 2>&1 &
    A=$!
    for i in $(seq 60); do
        cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && return 0
        [ "$i" -lt 60 ] || break
        sleep 1
    done
    say "FAIL anvil did not start ($2)"
    exit 1
}
own() { printf '0x%040x' $(($1 < 3 ? 0x5caa0012 + $1 : 0x5caa0015 + $1 - 3)); }
standins() { # a reverting stand-in (PUSH0 PUSH0 REVERT) at each kind's own address; [pqz]: the PQZ self-test stand-in
    for j in 0 1 2 3 4; do cast rpc --rpc-url "$RPC" anvil_setCode "$(own $j)" 0x5f5ffd >/dev/null; done
    if [ "${1:-}" = pqz ]; then
        h=$(python3 -I -c 'import sys; sys.path[:0] = ["script/pqz", "script"]; import json, e2e; print(json.load(open(e2e.K.VEC_DIR + "/selftest.json"))["hash"])')
        cast rpc --rpc-url "$RPC" anvil_setCode 0x000000000000000000000000000000005caa0f01 "0x7f${h}5f5260205ff3" >/dev/null
    fi
}
profile() { # profile <file>: this anvil's chain id and block 0, the five own addresses active
    python3 -I - "$(cast chain-id --rpc-url "$RPC")" "$(cast block 0 --field hash --rpc-url "$RPC")" "$1" <<'EOF'
import json, sys
names = ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")
own = [f"0x{(0x5CAA0012 + j if j < 3 else 0x5CAA0015 + j - 3):040x}" for j in range(5)]
p = {"chainId": int(sys.argv[1]), "genesisHash": sys.argv[2], "keepsOwnPrecompiles": True,
     "ownPrecompiles": {n: {"address": a, "activation": 0} for n, a in zip(names, own)}}
json.dump(p, open(sys.argv[3], "w"))
EOF
}
dep() { # dep <case> [env...]: TX_GAS_CAP the owner-set 2^24 (anvil caps no transaction below its block limit, tx_gas_cap.py)
    local c=$1
    shift
    env PRIVATE_KEY="$KEY" FOUNDRY_OUT=out/u2-deploy FOUNDRY_CACHE_PATH=cache/u2-deploy NOTICE_PERIOD=0 TX_GAS_CAP=16777216 \
        VERIFY=none VERIFY_REASON="a local throwaway anvil" PQ_TEST_PROFILE="$TMP/p.json" DEPLOY_LOG="$DIR/$c-forge.log" "$@" \
        bash ../scripts/deploy.sh evm "$RPC" >"$DIR/$c.log" 2>&1
}
pass() {
    say "PASS $1: $2"
    echo "$1 | $2" >>"$REC"
}
fail() {
    say "FAIL $1: $2 (log $DIR/$1.log)"
    exit 1
}
has() { grep -q -- "$2" "$DIR/$1.log" "$DIR/$1-forge.log" 2>/dev/null; }

run_case() {
    local c=$1 n0 n1 rc
    say "start $c"
    case $c in
        revert)
            up 31337 "$DIR/revert-anvil.log"
            standins pqz
            profile "$TMP/p.json"
            n0=$(nonce)
            dep revert DEPLOY_NAME=local-u4-testnet
            rc=$? n1=$(nonce)
            [ "$rc" != 0 ] && has revert 'PQ_PROBE_FAILED mldsa44' || fail revert "rc $rc, PQ_PROBE_FAILED mldsa44 not named"
            [ "$n1" = "$n0" ] || fail revert "nonce +$((n1 - n0)), want 0"
            ! has revert 'skip PqzKeyVerifier' || fail revert "the 0x0142 verifier was not still to create"
            ! has revert 'simulate start' || fail revert "the deploy went on to its simulation"
            pass revert "rc $rc PQ_PROBE_FAILED mldsa44 with the 0x0142 verifier still to create, nonce +0, no simulation"
            ;;
        mainnet)
            up 4242424242 "$DIR/mainnet-anvil.log"
            standins
            profile "$TMP/p.json"
            n0=$(nonce)
            rm -f deployments/local-u4-other-testnet.json
            dep mainnet DEPLOY_NAME=local-u4-other-testnet RELEASE_GAS_GATE=public CHAIN_CODE_LIMIT=131072 NOTICE_PERIOD=259200
            rc=$? n1=$(nonce)
            [ "$rc" = 0 ] || fail mainnet "rc $rc"
            ! has mainnet 'PQ_PROBE_FAILED' && ! has mainnet 'pq-verifiers .* wrapper' || fail mainnet "the sender used the profile"
            sent=$(grep -o '\[deploy\] ok [0-9]* txs' "$DIR/mainnet.log" | grep -o '[0-9]*' | head -1)
            [ "$((n1 - n0))" = "${sent:-x}" ] || fail mainnet "nonce +$((n1 - n0)), the plan's receipts ${sent:-none}: a send outside the plan"
            paths=$(python3 -I -c 'import json, sys; b = json.load(open(sys.argv[1])); print(" ".join(k + "=" + str(b.get(k + "_path")) for k in sys.argv[2:]))' \
                deployments/local-u4-other-testnet.json mldsa44 mldsa65 mldsa87 fndsa512 fndsa1024)
            case "$paths" in *precompile* | *None* | '') fail mainnet "the five kinds' paths: ${paths:-none}" ;; esac
            rm -f deployments/local-u4-other-testnet.json deployments/local-u4-other-testnet.json.prev
            pass mainnet "rc 0, no wrapper simulated or sent, nonce +$((n1 - n0)) = the plan's $sent receipts; $paths"
            ;;
        *) fail "$c" "no such case" ;;
    esac
    stop
}

[ $# -gt 0 ] || set -- revert mainnet
for c in "$@"; do run_case "$c"; done
say "done: $*"
