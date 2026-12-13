#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# gas-8037 T1 (ARCH-POS-33 "Checked first"): the gasleft() / forwarded-gas site probes under EIP-8037. From smartcontracts/evm:
#   ../../scripts/capped sh runs/2026-11-30-gas8037-sites.sh forge        Gas8037Sites.t.sol (forge's default regime: no
#                                                                         EIP-7825 budget, no reservoir)
#   ../../scripts/capped sh runs/2026-11-30-gas8037-sites.sh anvil        anvil 1.9.0 --hardfork amsterdam
#                                                                         --enable-tx-gas-limit, the probes as transactions
#   sh runs/2026-11-30-gas8037-sites.sh nethermind                        an own single-node Nethermind copy (docker
#                                                                         --memory 1g, script/onchain/mldsa_on_copy.sh),
#                                                                         removed after
# Progress on stdout; full output appended to runs/2026-11-30-gas8037-sites.log (git-ignored). Test only.
set -eu
export PATH="$HOME/.foundry/bin:$PATH"
LOG=runs/2026-11-30-gas8037-sites.log
ART=out/Gas8037Probe.sol/Gas8037Probe.json
KEY=$(printf '0x%064x' 1) # the copy's funded test key (copygen.py); funded on anvil by anvil_setBalance
probes() { python3 -I runs/2026-11-30-gas8037-sites.py "$1" "$ART" "$KEY" "$2" | tee -a "$LOG"; }
case ${1:?forge, anvil or nethermind} in
    forge)
        echo "[sites forge] $(forge --version | head -1), default regime" | tee -a "$LOG"
        rc=0
        forge test --match-path test/gas8037/Gas8037Sites.t.sol -vv >>"$LOG" 2>&1 || rc=$?
        grep -E '^\[(PASS|FAIL|SKIP)|^Suite result' "$LOG" | tail -14
        exit $rc
        ;;
    anvil)
        PORT=18591
        RPC=http://127.0.0.1:$PORT
        forge build test/gas8037/Gas8037Probe.sol >>"$LOG" 2>&1
        anvil --hardfork amsterdam --enable-tx-gas-limit --port "$PORT" --silent >>"$LOG" 2>&1 &
        PID=$!
        trap 'kill $PID 2>/dev/null || true' EXIT
        for i in $(seq 60); do
            cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
            [ "$i" -lt 60 ] || {
                echo "[sites anvil] FAIL anvil not up"
                exit 1
            }
            sleep 1
        done
        cast rpc --rpc-url "$RPC" anvil_setBalance "$(cast wallet address --private-key "$KEY")" 0xffffffffffffffffffffffff >/dev/null
        echo "[sites anvil] $(anvil --version | head -1), --hardfork amsterdam --enable-tx-gas-limit" | tee -a "$LOG"
        probes "$RPC" anvil
        ;;
    nethermind)
        C=$(mktemp -d)
        export MO_COPY="$C" MO_NAME=gas8037-signer MO_PORT=18592 MO_MEM=1g MO_IMAGE=scaas/nethermind-pqz:2.2.0-pqz11
        export MO_ENGINE=../../pqz-core/nethermind/runs/2026-11-16-testnet-reset5-engine-pqz.json
        trap 'sh script/onchain/mldsa_on_copy.sh down; docker run --rm --memory 256m -v "$C:/c" alpine:3 sh -c "rm -rf /c/*"; rm -rf "$C"' EXIT
        forge build test/gas8037/Gas8037Probe.sol >>"$LOG" 2>&1
        sh script/onchain/mldsa_on_copy.sh init >>"$LOG" 2>&1
        sh script/onchain/mldsa_on_copy.sh up | tee -a "$LOG"
        echo "[sites nethermind] image $MO_IMAGE, client $(cast rpc --rpc-url "http://127.0.0.1:$MO_PORT" web3_clientVersion)" | tee -a "$LOG"
        probes "http://127.0.0.1:$MO_PORT" nethermind
        ;;
esac
