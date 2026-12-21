#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# pq-kind-path review R1-2: does anvil's eth_estimateGas of a plain creation hold the EIP-8037 code deposit as state
# gas? From smartcontracts/evm:
#   ../../scripts/capped sh runs/2026-12-21-eip8037-estimate-probe.sh
# The creation is the 5-byte init code PUSH2 R, PUSH0, RETURN: R zero bytes of runtime, the same calldata for every R.
# Per regime (hardfork, with or without --enable-tx-gas-limit) one anvil on localhost, stopped by its PID. Test only.
set -eu
export PATH="$HOME/.foundry/bin:$PATH"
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
