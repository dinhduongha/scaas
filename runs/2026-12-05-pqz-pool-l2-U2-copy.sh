#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pool L2 plan's Task U2 `deploy.sh evm` cases on a local Nethermind copy (fndsa-precompile FP-9, FP-16; ARCH-POS-0032:
# the machine's run). The copy: script/onchain/mldsa_on_copy.sh init and up (its own container, chain id 1337, Docker under
# its --memory), down at the end, also after a failure. Each case runs deploy.sh evm through scripts/capped, foreground, with
# its own env, and writes its own log; a case whose pass the record holds is skipped on a resume.
#   bash runs/2026-12-05-pqz-pool-l2-U2-copy.sh [case ...]      (from the repository root; default: every case in order)
# Cases (each needs the ones before it):
#   draft  a run-time profile keyed to the copy (its chain id and block 0) with probe_draft_precompiles: DRAFT_PROBE_UNAVAILABLE,
#          no registry transaction (the sends are the pq-verifiers step's wrappers only, valid ones)
#   other  the same profile keyed to another block 0: not used, the generation-1 deploy completes (the gen-1 book)
#   vo     UA_GEN_BOOK, the gen-1 book with a gen_verify_only entry: VERIFY_ONLY_UNAVAILABLE, zero sends, no pq-verifiers step
#   gen2   UA_GEN_BOOK, the gen-1 book: no pq-verifiers step, generation 2 forwards every Falcon and ML-DSA kind generation 1
#          holds (kindHome = generation 1, no verifier of its own), msig in full; every send is the plan's
#   stale  UA_GEN_BOOK, the gen-1 book again (generation 2's book exists): GEN_NOT_LATEST, zero sends, no pq-verifiers step
# Env: U2_DIR (default scratchpad/pool-l2-u2-copy, git-ignored: the copy, the logs, the record), U2_REC (the record; a
# mutant run names a fresh one so its cases run again on the copy as left), U2_IMAGE (the node image), U2_PORT (18577).
# Progress lines only; keys are the copy's throwaway test keys, never printed. UNAUDITED tooling.
set -u
command -v cast >/dev/null || PATH=$HOME/.foundry/bin:$PATH
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EVM=$ROOT/smartcontracts/evm
DIR=${U2_DIR:-$ROOT/scratchpad/pool-l2-u2-copy}
REC=${U2_REC:-$DIR/passed.txt}
PORT=${U2_PORT:-18577}
RPC=http://127.0.0.1:$PORT
export MO_NAME=u2copy-signer MO_PORT=$PORT MO_COPY=$DIR/copy MO_IMAGE=${U2_IMAGE:-scaas/nethermind-pqz:2.2.0-l1p95-n2304-kmax4096}
K() { printf '0x%064x' "$1"; }
say() { echo "[u2-copy] $*"; }
mkdir -p "$DIR"
touch "$REC"
cd "$EVM" || exit 1
TMP=$(mktemp -d)
VOB=deployments/local-u2copy-vo-book.json # forge reads a book only under foundry.toml's fs_permissions (deployments/)
down() {
    sh script/onchain/mldsa_on_copy.sh down
    rm -rf "$TMP" "$VOB"
}
trap down EXIT

if [ ! -d "$MO_COPY" ]; then
    sh script/onchain/mldsa_on_copy.sh init >"$DIR/init.log" 2>&1 || {
        say "FAIL init ($DIR/init.log)"
        exit 1
    }
fi
sh script/onchain/mldsa_on_copy.sh up || exit 1
say "image $(docker image inspect --format '{{.Id}}' "$MO_IMAGE")"
G0=$(cast block 0 --field hash --rpc-url "$RPC")
CID=$(cast chain-id --rpc-url "$RPC")
ME=$(cast wallet address --private-key "$(K 1)")
BOOK=deployments/local-u2copy-testnet.json
SALT=${U2_SALT:-$(cast keccak "scaas.pool-l2.u2-copy.$G0")}
nonce() { cast nonce --rpc-url "$RPC" "$ME"; }
profile() { # profile <genesis hash> <file>
    printf '{"chainId":%s,"genesisHash":"%s","probe_draft_precompiles":true}\n' "$CID" "$1" >"$2"
}
# dep <case> [env...]: deploy.sh evm on the copy (TX_GAS_CAP: the book's owner-set 2^24, the copy's node caps no
# transaction below its block limit, tx_gas_cap.py); its log in $DIR/<case>.log (forge's in $DIR/<case>-forge.log)
dep() {
    local c=$1
    shift
    env PRIVATE_KEY="$(K 1)" DEPLOY_NAME=local-u2copy-testnet FOUNDRY_OUT=out/u2-deploy FOUNDRY_CACHE_PATH=cache/u2-deploy \
        RELEASE_GAS_GATE=public CHAIN_CODE_LIMIT=131072 NOTICE_PERIOD=0 MLDSA_PRECOMPILE=on DEPLOY_SALT="$SALT" TX_GAS_CAP=16777216 VERIFY=none VERIFY_REASON="a local throwaway copy" \
        DEPLOY_LOG="$DIR/$c-forge.log" "$@" "$ROOT/scripts/capped" bash ../scripts/deploy.sh evm "$RPC" >"$DIR/$c.log" 2>&1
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
call() { cast call --rpc-url "$RPC" "$@"; }

run_case() {
    local c=$1 n0 n1 rc
    if grep -q "^$c |" "$REC"; then
        say "skip $c (passed: $(grep "^$c |" "$REC" | tail -1 | cut -d'|' -f2-))"
        return
    fi
    say "start $c"
    n0=$(nonce)
    case $c in
        draft)
            profile "$G0" "$TMP/p.json"
            dep draft PQ_TEST_PROFILE="$TMP/p.json"
            rc=$? n1=$(nonce)
            [ "$rc" != 0 ] && has draft DRAFT_PROBE_UNAVAILABLE || fail draft "rc $rc, DRAFT_PROBE_UNAVAILABLE not named"
            ! has draft 'batch 1/' || fail draft "a DeploySend batch ran"
            w=$(grep -c 'pq-verifiers MldsaVerifier(0x01[0-9a-f]*) ok' "$DIR/draft.log")
            p=$(grep -c 'pq-verifiers PqzKeyVerifier ok' "$DIR/draft.log")
            pass draft "rc $rc DRAFT_PROBE_UNAVAILABLE, no batch, nonce +$((n1 - n0)) (the pq-verifiers step: $w MldsaVerifier, $p PqzKeyVerifier lines)"
            ;;
        other)
            profile "$(cast keccak scaas.pool-l2.u2-copy.other-genesis)" "$TMP/p.json"
            dep other PQ_TEST_PROFILE="$TMP/p.json"
            rc=$? n1=$(nonce)
            [ "$rc" = 0 ] && [ -f "$BOOK" ] || fail other "rc $rc: the profile of another block 0 was used or the deploy failed"
            pass other "rc 0, gen-1 deployed (registry $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ua_registry"])' "$BOOK")), nonce +$((n1 - n0))"
            ;;
        vo)
            python3 -I -c 'import json,sys; b=json.load(open(sys.argv[1])); b["gen_verify_only"]=[{"kind":305,"verifier":"0x00000000000000000000000000000000000000aa","cap":250000,"keyForm":0,"differential":"ok 0x00000000000000000000000000000000000000aa"}]; json.dump(b,open(sys.argv[2],"w"))' "$BOOK" "$VOB"
            dep vo UA_GEN_BOOK="$VOB" SMART_KEY_ACCOUNT_IMPL="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["smart_key_account_implementation"])' "$BOOK")"
            rc=$? n1=$(nonce)
            [ "$rc" != 0 ] && has vo VERIFY_ONLY_UNAVAILABLE || fail vo "rc $rc, VERIFY_ONLY_UNAVAILABLE not named"
            [ "$n1" = "$n0" ] || fail vo "nonce +$((n1 - n0)), want 0"
            has vo 'pq-verifiers skipped' && ! has vo 'pq-verifiers start' || fail vo "the pq-verifiers step ran"
            pass vo "rc $rc VERIFY_ONLY_UNAVAILABLE, nonce +0, pq-verifiers skipped"
            ;;
        gen2)
            dep gen2 UA_GEN_BOOK="$BOOK" SMART_KEY_ACCOUNT_IMPL="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["smart_key_account_implementation"])' "$BOOK")"
            rc=$? n1=$(nonce)
            [ "$rc" = 0 ] || fail gen2 "rc $rc"
            has gen2 'pq-verifiers skipped' && ! has gen2 'pq-verifiers start' || fail gen2 "the pq-verifiers step ran"
            sent=$(grep -o '\[deploy\] ok [0-9]* txs' "$DIR/gen2.log" | grep -o '[0-9]*' | head -1)
            [ "$((n1 - n0))" = "${sent:-x}" ] || fail gen2 "nonce +$((n1 - n0)), the plan's receipts ${sent:-none}: a send outside the plan"
            r1=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ua_registry"])' "$BOOK")
            r2=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ua_registry"])' deployments/local-u2copy-testnet-ua-gen2.json)
            fw=""
            for k in 0x0130 0x0131 0x0134 0x0132 0x0135; do
                [ "$(call "$r1" 'kindEnabled(uint16)(bool)' "$k")" = true ] || continue
                [ "$(call "$r2" 'kindEnabled(uint16)(bool)' "$k")" = false ] || fail gen2 "$k: a verifier in generation 2"
                [ "$(call "$r2" 'verifierOf(uint16)(address)' "$k")" = 0x0000000000000000000000000000000000000000 ] || fail gen2 "$k: verifierOf"
                h=$(call "$r2" 'kindHome(uint16)(address)' "$k")
                [ "$(echo "$h" | tr A-F a-f)" = "$(echo "$r1" | tr A-F a-f)" ] || fail gen2 "$k: kindHome $h, not generation 1"
                fw="$fw $k"
            done
            [ -n "$fw" ] || fail gen2 "generation 1 holds no Falcon or ML-DSA kind"
            h=$(call "$r2" 'kindHome(uint16)(address)' 0x0120)
            [ "$(echo "$h" | tr A-F a-f)" = "$(echo "$r2" | tr A-F a-f)" ] || fail gen2 "msig not carried in full"
            pass gen2 "rc 0, pq-verifiers skipped, nonce +$((n1 - n0)) = the plan's $sent receipts, forwarded to gen 1:$fw; msig in full"
            ;;
        stale)
            dep stale UA_GEN_BOOK="$BOOK" SMART_KEY_ACCOUNT_IMPL="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["smart_key_account_implementation"])' "$BOOK")"
            rc=$? n1=$(nonce)
            [ "$rc" != 0 ] && has stale GEN_NOT_LATEST || fail stale "rc $rc, GEN_NOT_LATEST not named"
            [ "$n1" = "$n0" ] || fail stale "nonce +$((n1 - n0)), want 0"
            has stale 'pq-verifiers skipped' && ! has stale 'pq-verifiers start' || fail stale "the pq-verifiers step ran"
            pass stale "rc $rc GEN_NOT_LATEST, nonce +0, pq-verifiers skipped"
            ;;
        *) fail "$c" "unknown case" ;;
    esac
}

for c in ${@:-draft other vo gen2 stale}; do run_case "$c"; done
say "done: $(wc -l <"$REC") case(s) passed"
