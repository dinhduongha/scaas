#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# pq-kind-path review R1-2: does anvil's eth_estimateGas of a plain creation hold the EIP-8037 code deposit as state
# gas? From smartcontracts/evm:
#   ../../scripts/capped sh runs/2026-12-21-eip8037-estimate-probe.sh
# The creation is the 5-byte init code PUSH2 R, PUSH0, RETURN: R zero bytes of runtime, the same calldata for every R.
# Per regime (hardfork, with or without --enable-tx-gas-limit) one anvil on localhost, stopped by its PID. Test only.
#   RPC_URL=<node> SIGNER_JSON=<key file> ../../scripts/capped sh runs/2026-12-21-eip8037-estimate-probe.sh   (RPC mode)
# RPC mode (pq-kind-path plan Task 1): RPC_URL=<node> [SIGNER_JSON=<cast wallet new --json file>] runs against that node
# instead of starting anvil, sizes 1,000 and 4,000 only. Per size: the estimate with from and data; the same with the
# head's block number as the block parameter; the same from UNFUNDED (no balance, no nonce; its balance is printed).
# With SIGNER_JSON the creation is sent from its key (never printed) with the first estimate as gas limit; without it
# the receipt column says so. A refused call prints its error in its column and the run goes on.
set -eu
export PATH="$HOME/.foundry/bin:$PATH"
if [ -n "${RPC_URL:-}" ]; then
    UNFUNDED=${UNFUNDED:-0x000000000000000000000000000000000000c0de}
    KEY=""
    if [ -n "${SIGNER_JSON:-}" ]; then
        KEY=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d["data"] if "data" in d else d)[0]["private_key"])' "$SIGNER_JSON")
        FROM=$(cast wallet address --private-key "$KEY")
    else
        FROM=${FROM:?FROM or SIGNER_JSON}
    fi
    est() { # est <from> <data> [block]: the decimal estimate, or REFUSED and the node's error
        if [ $# -eq 3 ]; then
            P="{\"from\":\"$1\",\"data\":\"$2\"}" B=$3
            R=$(cast rpc --rpc-url "$RPC_URL" eth_estimateGas "$P" "$B" 2>&1) || {
                echo "REFUSED $(echo "$R" | tr '\n' ' ')"
                return
            }
        else
            R=$(cast rpc --rpc-url "$RPC_URL" eth_estimateGas "{\"from\":\"$1\",\"data\":\"$2\"}" 2>&1) || {
                echo "REFUSED $(echo "$R" | tr '\n' ' ')"
                return
            }
        fi
        printf '%d' "$(echo "$R" | tr -d '"')"
    }
    echo "client $(cast rpc --rpc-url "$RPC_URL" web3_clientVersion | tr -d '"'), chain $(cast chain-id --rpc-url "$RPC_URL")"
    echo "block 0 $(cast block 0 --field hash --rpc-url "$RPC_URL"), head gas limit $(cast block latest --field gasLimit --rpc-url "$RPC_URL")"
    echo "from $FROM balance $(cast balance --rpc-url "$RPC_URL" "$FROM"); unfunded $UNFUNDED balance $(cast balance --rpc-url "$RPC_URL" "$UNFUNDED") nonce $(cast nonce --rpc-url "$RPC_URL" "$UNFUNDED")"
    echo "R | estimate (from, data) | estimate at head <n> | estimate from unfunded | receipt gasUsed | runtime bytes on chain"
    for R in 1000 4000; do
        INIT=$(printf '0x61%04x5ff3' "$R")
        E=$(est "$FROM" "$INIT")
        HEAD=$(cast block-number --rpc-url "$RPC_URL")
        EH=$(est "$FROM" "$INIT" "$(printf '0x%x' "$HEAD")")
        EU=$(est "$UNFUNDED" "$INIT")
        if [ -z "$KEY" ]; then
            USED="no key: not sent" LEN="-"
        else
            OUT=$(cast send --rpc-url "$RPC_URL" --private-key "$KEY" --gas-limit "$E" --json --create "$INIT")
            USED=$(printf '%s' "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(int(d["gasUsed"],16), "status", int(d["status"],16), "block", int(d["blockNumber"],16))')
            ADDR=$(printf '%s' "$OUT" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])')
            LEN=$(($(cast code --rpc-url "$RPC_URL" "$ADDR" | wc -c) / 2 - 1))
        fi
        echo "$R | $E | $EH at $HEAD | $EU | $USED | $LEN"
    done
    exit 0
fi
PORT=${PORT:-18611}
RPC=http://127.0.0.1:$PORT
FROM=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266                        # anvil's first dev account
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # its published dev key
anvil --version | head -1
echo "regime | R | eth_estimateGas | receipt gasUsed | runtime bytes on chain"
regime() {
    name=$1
    shift
    anvil "$@" --port "$PORT" --silent &
    PID=$!
    trap 'kill $PID 2>/dev/null || true' EXIT
    for i in $(seq 60); do
        cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
        [ "$i" -lt 60 ] || {
            echo "FAIL anvil not up: $name"
            exit 1
        }
        sleep 1
    done
    for R in 1000 4000 16000; do
        INIT=$(printf '0x61%04x5ff3' "$R")
        EST=$(cast rpc --rpc-url "$RPC" eth_estimateGas "{\"from\":\"$FROM\",\"data\":\"$INIT\"}" | tr -d '"')
        OUT=$(cast send --rpc-url "$RPC" --private-key "$KEY" --gas-limit "$(printf "%d" "$EST")" --json --create "$INIT")
        USED=$(printf '%s' "$OUT" | python3 -I -c 'import json,sys; print(int(json.load(sys.stdin)["gasUsed"],16))')
        ADDR=$(printf '%s' "$OUT" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])')
        LEN=$(($(cast code --rpc-url "$RPC" "$ADDR" | wc -c) / 2 - 1))
        echo "$name | $R | $(printf '%d' "$EST") | $USED | $LEN"
    done
    kill "$PID"
    wait "$PID" 2>/dev/null || true
    trap - EXIT
}
regime "amsterdam" --hardfork amsterdam
regime "amsterdam --enable-tx-gas-limit" --hardfork amsterdam --enable-tx-gas-limit
regime "amsterdam --gas-limit 200000000" --hardfork amsterdam --gas-limit 200000000
regime "osaka" --hardfork osaka
regime "osaka --enable-tx-gas-limit" --hardfork osaka --enable-tx-gas-limit
