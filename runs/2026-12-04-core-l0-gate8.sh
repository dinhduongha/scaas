#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# core-l0 round, gate 8 (FIXPLAN §5): the deploy e2e with the round's UARegistry (CTR-UA-43, CPZ-5: the 0x0142 verifier
# must answer the set's PQZL id) and the local PQZ Nethermind copy with the re-pinned library (CPZ-1). From the worktree
# root, one step at a time:
#   scripts/capped bash runs/2026-12-04-core-l0-gate8.sh anvil   deploy.sh evm, the full deploy, on a throwaway anvil
#                                                                (31337, amsterdam, port 18661); no PQZ precompile: the
#                                                                pqz-mlwe kind is skipped by name
#   scripts/capped sh pqz-core/nethermind/build-image.sh corel0 the image scaas/nethermind-pqz:2.2.0-corel0 (local, never
#                                                                pushed; BuildKit capped by the script)
#   bash runs/2026-12-04-core-l0-gate8.sh copy                   the copy (compose project pqzcopy, own network, port
#                                                                127.0.0.1:18545, data from mktemp, removed on exit) at
#                                                                chain/engine-pqz.json from block 0 with that image: on the
#                                                                path B replica (chain 22779, + copygen) probe.sh, e2e.py e2e;
#                                                                then a fresh copy (chain 31990, copygen.py) deploy.sh evm
#                                                                with DEPLOY_PQZ=1 (the pqz-mlwe kind on the copy's
#                                                                precompile), under scripts/capped. GATE8_PARTS=e2e|deploy
# The live SCaaS testnet stack, its containers, volumes and port are never touched. Short lines on stdout; the full
# output in runs/2026-12-04-core-l0-gate8-<step>.log (git-ignored).
set -u
W=$(git rev-parse --show-toplevel)
cd "$W"
command -v anvil >/dev/null || PATH=$HOME/.foundry/bin:$PATH
STEP=${1:?anvil | copy}
LOG=$W/runs/2026-12-04-core-l0-gate8-$STEP.log
: >"$LOG"
say() { echo "[gate8 $STEP] $*" | tee -a "$LOG"; }
addr() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$@"; }

case $STEP in
    anvil)
        PORT=18661 RPC=http://127.0.0.1:18661
        D0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil's well-known dev key 0
        K=local-gate8-testnet
        anvil --chain-id 31337 --hardfork amsterdam --gas-limit 200000000 --code-size-limit 131072 --port $PORT >/dev/null 2>&1 &
        A=$!
        trap 'kill "$A" 2>/dev/null; wait "$A" 2>/dev/null' EXIT
        for _ in $(seq 60); do
            cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
            sleep 1
        done
        cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 || {
            say "FAIL anvil did not start"
            exit 1
        }
        rm -f smartcontracts/evm/deployments/$K*.json
        say "anvil up; deploy.sh evm (wrapped, regulated, zether, pqchat, pqvault; minutes)"
        (cd smartcontracts/evm && env PRIVATE_KEY=$D0 DEPLOY_NAME=$K TX_GAS_CAP=16777216 CHAIN_CODE_LIMIT=131072 \
            RELEASE_GAS_GATE=public RELEASES_WRITE=true RELEASES_JSON=deployments/$K-releases.json NOTICE_PERIOD=0 \
            DEPLOY_WRAPPED=1 DEPLOY_REGULATED=1 DEPLOY_ZETHER=1 DEPLOY_PQCHAT=1 DEPLOY_PQVAULT=1 DEMO_SUPPLY=1000000000000 \
            VERIFY_TARGET=local DEPLOY_SALT="$(cast keccak scaas.deploy.gate8)" \
            COMPLIANCE_ADMIN=0x0000000000000000000000004e59b44847b379578588920ca78fbf26c0b4956c \
            DEPLOY_LOG="$W/runs/2026-12-04-core-l0-gate8-anvil-forge.log" ../scripts/deploy.sh evm "$RPC") >>"$LOG" 2>&1
        rc=$?
        B=smartcontracts/evm/deployments/$K.json
        t=$(sed -n 's/^\[deploy\] ok \([0-9]*\) txs.*/\1/p' "$LOG")
        if [ -f "$B" ]; then
            R=$(addr "$B" ua_registry)
            {
                echo "--- book $B"
                cat "$B"
            } >>"$LOG"
            code=$(($(cast codesize "$R" --rpc-url "$RPC") + 0))
            u=$(cast call "$R" 'chainUid()(bytes32)' --rpc-url "$RPC")
            want=$(python3 -I smartcontracts/evm/script/deploybook.py chain-uid "$(cast block 0 --field hash --rpc-url "$RPC")" 31337)
            pqz=$(cast call "$R" 'kindEnabled(uint16)(bool)' 0x0142 --rpc-url "$RPC")
            ml=$(cast call "$R" 'kindEnabled(uint16)(bool)' 0x0105 --rpc-url "$RPC" 2>/dev/null)
        fi
        rm -f smartcontracts/evm/deployments/$K*.json
        ok=$([ "$rc" = 0 ] && [ -n "$t" ] && [ "${code:-0}" -gt 0 ] && [ "${u:-}" = "${want:-x}" ] && [ "${pqz:-}" = false ] && echo ok || echo FAIL)
        say "$ok: rc $rc, ${t:-?} txs, registry ${R:-?} code ${code:-?} B, chainUid() = derived word: $([ "${u:-}" = "${want:-x}" ] && echo yes || echo "no (${u:-?})"), kindEnabled(0x0142) ${pqz:-?} (no precompile on anvil), kindEnabled(0x0105) ${ml:-?}"
        [ "$ok" = ok ]
        ;;
    copy)
        CH=$W/pqz-core/nethermind/chain
        IMAGE=scaas/nethermind-pqz:2.2.0-corel0
        ENGINE=$CH/engine-pqz.json
        RPC=http://127.0.0.1:18545
        K=local-gate8copy-testnet
        COPY=$(mktemp -d)
        export COPY
        DC=(docker compose -p pqzcopy -f "$CH/docker-compose.copy.yml" -f "$COPY/caps.yml")
        done_() {
            say "stopping the copy"
            docker logs pqzcopy-signer >"$W/runs/2026-12-04-core-l0-gate8-copy-signer.log" 2>&1 || true
            IMAGE=x GENESIS=x "${DC[@]}" down --timeout 60 >>"$LOG" 2>&1 || true
            docker run --rm --memory 256m -v "$COPY:/c" alpine:3 sh -c 'rm -rf /c/*' >>"$LOG" 2>&1 || true
            rm -rf "$COPY"
            rm -f "$W"/smartcontracts/evm/deployments/$K*.json
        }
        trap done_ EXIT
        [ -z "$(docker ps -aq --filter name=pqzcopy-)" ] || {
            say "FAIL pqzcopy containers exist: another copy is up"
            exit 1
        }
        docker image inspect "$IMAGE" >/dev/null 2>&1 || {
            say "FAIL no image $IMAGE (build-image.sh corel0 first)"
            exit 1
        }
        say "image $IMAGE, ffi sha256 $(docker image inspect "$IMAGE" --format '{{index .Config.Labels "scaas.pqz.ffi.sha256"}}'), commit label $(docker image inspect "$IMAGE" --format '{{index .Config.Labels "scaas.pqz.commit"}}')"
        # start <chain id> <copygen 0|1>: a fresh copy with copygen.py (Amsterdam from timestamp 1, as the SCaaS testnet;
        # without it the copy is pre-Amsterdam and e2e.py's rows fail on the EIP-7623 floor). 22779 for probe.sh / e2e.py
        # (they pin it); 31990 for deploy.sh, a local test id chain-uids.json does not list (deploy.sh refuses 22779 under
        # another genesis: NET-ALL-22), as the M20 run
        start() {
            [ -z "$(docker ps -aq --filter name=pqzcopy-)" ] || IMAGE=x GENESIS=x "${DC[@]}" down --timeout 60 >>"$LOG" 2>&1
            [ ! -d "$COPY/data-signer" ] || docker run --rm --memory 256m -v "$COPY:/c" alpine:3 sh -c 'rm -rf /c/*' >>"$LOG" 2>&1
            sh "$CH/copy.sh" init >>"$LOG" 2>&1 && sh "$CH/copy.sh" genesis0 "$ENGINE" >>"$LOG" 2>&1 &&
                { [ "$2" = 0 ] || python3 -I smartcontracts/evm/script/onchain/copygen.py "$COPY" >>"$LOG" 2>&1; } || {
                say "FAIL copy init / genesis0 / copygen"
                exit 1
            }
            # the block gas limit held at 200 M (the SCaaS testnet's); the signer alone behind an unthrottled proxy (the copy's
            # 10 r/s limit loses sends of a deploy batch: runs of 2026-11-20 M20)
            python3 -I - "$COPY/config.signer.json" "$COPY/genesis.pqz0.json" "$1" <<'PY' >>"$LOG" 2>&1
import json, sys
c = json.load(open(sys.argv[1]))
c.setdefault("Blocks", {})["TargetBlockGasLimit"] = 200_000_000
json.dump(c, open(sys.argv[1], "w"), indent=1)
g = json.load(open(sys.argv[2]))
g["params"]["chainId"] = g["params"]["networkID"] = hex(int(sys.argv[3]))
json.dump(g, open(sys.argv[2], "w"), indent=1)
PY
            cat >"$COPY/nginx.conf" <<'EOF'
server {
    listen 8545;
    client_max_body_size 2m;
    location / {
        proxy_pass http://10.76.22.10:8545;
        proxy_http_version 1.1;
        proxy_read_timeout 120s;
    }
}
EOF
            cat >"$COPY/caps.yml" <<EOF
services:
  signer:
    mem_limit: 2500m
    cpus: 2
  rpc:
    volumes: !override
      - $COPY/nginx.conf:/etc/nginx/conf.d/default.conf:ro
EOF
            say "starting the copy: chain $1, copygen $2 (signer + proxy, engine-pqz.json from block 0)"
            IMAGE=$IMAGE GENESIS=genesis.pqz0.json "${DC[@]}" up -d signer rpc >>"$LOG" 2>&1
            up=
            for _ in $(seq 60); do
                if n=$(cast block-number --rpc-url "$RPC" 2>/dev/null) && [ "$n" -ge 2 ]; then
                    up=1
                    break
                fi
                sleep 5
            done
            st=$(docker logs pqzcopy-signer 2>&1 | grep -E 'PQZ-START|PQZ-REFUSE' | head -3)
            echo "$st" >>"$LOG"
            [ -n "$up" ] || {
                say "FAIL the copy never answered; $st"
                exit 1
            }
            say "copy up: chain $(cast chain-id --rpc-url "$RPC"), block $(cast block-number --rpc-url "$RPC"); $(echo "$st" | head -1 | cut -c1-160)"
            PK=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d["data"] if "data" in d else d)[0]["private_key"])' "$COPY/signer.json")
        }
        bad=0
        PARTS=${GATE8_PARTS:-e2e,deploy}
        if [[ ,$PARTS, == *,e2e,* ]]; then
            start 22779 1
            P=$W/runs/2026-12-04-core-l0-gate8-copy-probe.log E2=$W/runs/2026-12-04-core-l0-gate8-copy-e2e.log
            sh "$CH/probe.sh" "$ENGINE" "$RPC" >"$P" 2>&1
            rc=$?
            say "probe (OP_SELFTEST, every vector, gas formula): rc $rc, $(grep -c '^ok' "$P") ok, $(grep -c '^FAIL' "$P") FAIL; $(head -1 "$P" | cut -c1-80)"
            [ $rc = 0 ] || bad=1
            python3 -I "$CH/e2e.py" e2e --engine "$ENGINE" --rpc "$RPC" --key "$PK" >"$E2" 2>&1
            rc=$?
            say "e2e.py e2e (probe contract, check() per row, > 128 KiB inputs, MldsaVerifier both levels): rc $rc, $(grep -c '^ok' "$E2") ok, $(grep -c '^FAIL' "$E2") FAIL; $(head -1 "$E2" | cut -c1-80)"
            grep '^FAIL' "$E2" | cut -c1-200 | sed 's/^/[gate8 copy]   /'
            [ $rc = 0 ] || bad=1
        fi
        [[ ,$PARTS, == *,deploy,* ]] || {
            say "done: $([ $bad = 0 ] && echo ok || echo FAIL)"
            exit $bad
        }
        start 31990 1
        say "deploy.sh evm with DEPLOY_PQZ=1 (minutes)"
        (cd smartcontracts && PRIVATE_KEY=$PK TX_GAS_CAP=16777216 FOUNDRY_PROFILE=scaas-testnet DEPLOY_NAME=$K CHAIN_CODE_LIMIT=131072 DEPLOY_PQZ=1 \
            VERIFY=none VERIFY_REASON="a throwaway local copy" DEPLOY_LOG="$W/runs/2026-12-04-core-l0-gate8-copy-forge.log" \
            "$W/scripts/capped" bash scripts/deploy.sh evm "$RPC") >>"$LOG" 2>&1
        rc=$?
        B=smartcontracts/evm/deployments/$K.json
        t=$(sed -n 's/^\[deploy\] ok \([0-9]*\) txs.*/\1/p' "$LOG")
        if [ -f "$B" ]; then
            {
                echo "--- book $B"
                cat "$B"
            } >>"$LOG"
            R=$(addr "$B" ua_registry)
            pqz=$(cast call "$R" 'kindEnabled(uint16)(bool)' 0x0142 --rpc-url "$RPC")
            V=$(addr "$B" pqz_key_verifier 2>/dev/null)
            vid=$([ -n "$V" ] && cast call "$V" 'PROOF_SYSTEM_ID()(bytes32)' --rpc-url "$RPC")
            sid=$(sed -n 's/.*PQZL_ID = \(0x[0-9a-f]\{64\}\).*/\1/p' smartcontracts/evm/src/pqz/PqzSet.sol | head -1)
        fi
        ok=$([ "$rc" = 0 ] && [ -n "$t" ] && [ "${pqz:-}" = true ] && [ -n "${vid:-}" ] && [ "${vid:-}" = "${sid:-x}" ] && echo ok || echo FAIL)
        say "deploy $ok: rc $rc, ${t:-?} txs, registry ${R:-?}, kindEnabled(0x0142) ${pqz:-?}, PqzKeyVerifier ${V:-?} PROOF_SYSTEM_ID ${vid:-?} = PqzSet.PQZL_ID ${sid:-?}"
        [ "$ok" = ok ] || bad=1
        say "done: $([ $bad = 0 ] && echo ok || echo FAIL)"
        exit $bad
        ;;
    *)
        echo "unknown step $STEP" >&2
        exit 2
        ;;
esac
