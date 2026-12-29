#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pool L2 plan's Task U5 Step 4 on local Nethermind copies (fndsa-precompile FP-9, FP-11, FP-13; ARCH-POS-0032: the
# machine's run). Each copy: script/onchain/mldsa_on_copy.sh init and up (its own container, Docker under its --memory),
# down after its cases, also after a failure. Deploys and e2e runs go through scripts/capped, foreground; each case writes its
# own log; a case whose pass the record holds is skipped on a resume.
#   bash runs/2026-12-05-pqz-pool-l2-U5-copy.sh [case ...]      (from the repository root; default: every case in order)
# Cases:
#   on       chain 1337, the run-time chain profile (copy.sh chain-profile: keyed to the copy, the five addresses and their activation),
#            deploy.sh evm with both flags on: every kind on its precompile; chain/e2e.py pqkinds (register, requireAuthorized,
#            verify.json's ua / typed rows on the Falcon wrappers)
#   alt      the opposite-mode run of on's deploy (mldsaalt.sh: both flags off, a throwaway registry, the five kinds)
#   off      chain 1337, the listing left out (no profile), both flags on: ML-DSA on the cache, Falcon on Solidity; pqkinds
#   pqz-on   chain 22779 (a second copy), script/pqz/e2e.py with the run-time profile: ML-DSA 44 / 65 on the wrappers
#   pqz-off  the same copy, script/pqz/e2e.py without a listing: the cache path at its caps
# Env: U5_DIR (default scratchpad/pool-l2-u5-copy, git-ignored: the copies, the logs, the record), U5_IMAGE (the node image,
# default the Merkle plan's Task 11 Step 6 image), U5_PORT (18579). Progress lines only; keys are the copies' throwaway test
# keys, never printed. UNAUDITED tooling.
set -u
command -v cast >/dev/null || PATH=$HOME/.foundry/bin:$PATH
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EVM=$ROOT/smartcontracts/evm
CS=$ROOT/pqz-core/nethermind/chain
DIR=${U5_DIR:-$ROOT/scratchpad/pool-l2-u5-copy}
REC=${U5_REC:-$DIR/passed.txt}
TAB=$DIR/table.txt
PORT=${U5_PORT:-18579}
RPC=http://127.0.0.1:$PORT
export MO_PORT=$PORT MO_IMAGE=${U5_IMAGE:-scaas/nethermind-pqz:2.2.0-merkle2-n2304-kmax4096}
K() { printf '0x%064x' "$1"; }
say() { echo "[u5-copy] $*"; }
mkdir -p "$DIR"
touch "$REC" "$TAB"
cd "$EVM" || exit 1
TMP=$(mktemp -d)
UP=
down() {
    [ -z "$UP" ] || MO_NAME=$UP sh script/onchain/mldsa_on_copy.sh down
    UP=
}
trap 'down; rm -rf "$TMP"' EXIT
IMG=$(docker image inspect --format '{{.Id}}' "$MO_IMAGE" | cut -c8-19) || exit 1

copy() { # copy <chain id>: init once, then up
    local c=$1
    [ "$UP" = "u5copy-$c" ] && return 0
    down
    export MO_COPY=$DIR/copy-$c MO_CHAIN=$c MO_NAME=u5copy-$c
    if [ ! -d "$MO_COPY" ]; then
        sh script/onchain/mldsa_on_copy.sh init >"$DIR/init-$c.log" 2>&1 || {
            say "FAIL init $c ($DIR/init-$c.log)"
            exit 1
        }
    fi
    UP=u5copy-$c
    sh script/onchain/mldsa_on_copy.sh up || exit 1
    say "copy $c up, image $MO_IMAGE ($IMG)"
}
pass() {
    say "PASS $1: $2"
    echo "$1 | $2" >>"$REC"
}
fail() {
    say "FAIL $1: $2 (log $DIR/$1.log)"
    exit 1
}
dep() { # dep <case> <deploy name> [env...]: a fresh salt and book per run (a rerun on the same copy)
    local c=$1 n=$2
    shift 2
    rm -f "deployments/$n.json" "deployments/$n-"*.json
    env PRIVATE_KEY="$(K 1)" DEPLOY_NAME="$n" FOUNDRY_OUT=out/u2-deploy FOUNDRY_CACHE_PATH=cache/u2-deploy \
        RELEASE_GAS_GATE=public CHAIN_CODE_LIMIT=131072 NOTICE_PERIOD=0 MLDSA_PRECOMPILE=on FNDSA_PRECOMPILE=on \
        DEPLOY_SALT="$(cast keccak "scaas.pool-l2.u5-copy.$n.$(date +%s).$$")" TX_GAS_CAP=16777216 \
        VERIFY=none VERIFY_REASON="a local throwaway copy" DEPLOY_LOG="$DIR/$c-forge.log" "$@" \
        "$ROOT/scripts/capped" bash ../scripts/deploy.sh evm "$RPC" >"$DIR/$c.log" 2>&1
}
paths() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(" ".join(f"{k}={d.get(k + "_path", "-")}" for k in ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")))' "$1"; }
pqkinds() { # pqkinds <case> <deploy json> <mode>: chain/e2e.py pqkinds, then one table row per kind
    local c=$1 j=$2 m=$3 rc
    "$ROOT/scripts/capped" python3 -I "$CS/e2e.py" pqkinds --rpc "$RPC" --key "$(K 2)" --deploy "$j" >"$DIR/$c-pqkinds.log" 2>&1
    rc=$?
    python3 -I - "$DIR/$c-pqkinds.log" "$j" "$m" "$IMG" "$rc" >>"$TAB" <<'PY'
import json, sys
log, dep, mode, img, rc = open(sys.argv[1]).read().splitlines(), json.load(open(sys.argv[2])), *sys.argv[3:]
for k in ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024"):
    st = lambda w: "ok" if any(l.startswith("ok") and l.split()[1] == k and w in l for l in log) and not any(
        l.startswith("FAIL") and l.split()[1] == k and w in l for l in log) else "FAIL"
    rows = [l for l in log if l.split()[1:2] == [k] and "wrapper verify(" in l]
    n = f"{sum(l.startswith('ok') for l in rows)}/{len(rows)}" if rows else "-"
    print(f"{k} | {dep.get(k + '_path', '-')} | {mode} | {st(': register')} | {st(': requireAuthorized')} | {n} | {img} | {rc}")
PY
    return $rc
}

run_case() {
    local c=$1 rc j
    if grep -q "^$c |" "$REC"; then
        say "skip $c (passed: $(grep "^$c |" "$REC" | tail -1 | cut -d'|' -f2-))"
        return
    fi
    say "start $c"
    case $c in
        on)
            copy 1337
            sh "$CS/copy.sh" chain-profile "$MO_COPY/genesis.pqz0.json" "$RPC" "$TMP/p.json" | sed 's/^/[u5-copy] /'
            dep on local-u5on-testnet PQ_TEST_PROFILE="$TMP/p.json" || fail on "deploy rc $?"
            j=deployments/local-u5on-testnet.json
            p=$(paths "$j")
            [ "$(echo "$p" | grep -o 'precompile' | wc -l)" = 5 ] || fail on "not every kind on its precompile: $p"
            pqkinds on "$j" "on (profile)" || fail on "pqkinds ($DIR/on-pqkinds.log)"
            rows=$(grep -o 'Falcon wrappers: [0-9]*' "$DIR/on-pqkinds.log" | grep -o '[0-9]*$')
            pass on "five kinds on their precompile ($p); pqkinds ok, $rows verify.json rows"
            ;;
        alt)
            copy 1337
            j=deployments/local-u5on-testnet.json
            [ -f "$j" ] || fail alt "no book $j: case on first"
            env NET=local-u5on RPC="$RPC" ONCHAIN_RPC="$RPC" DEPLOY_JSON="$j" PRIVATE_KEY="$(K 1)" ONCHAIN_K1="$(K 1)" ONCHAIN_K2="$(K 2)" \
                ONCHAIN_K3="$(K 3)" MATRIX_OUT="$DIR/alt" "$ROOT/scripts/capped" sh script/onchain/mldsaalt.sh >"$DIR/alt.log" 2>&1 ||
                fail alt "mldsaalt rc $? ($DIR/alt.log, $DIR/alt/)"
            a=$(grep -cE 'mldsaalt: (mldsa44|mldsa65|mldsa87|fndsa512|fndsa1024) on (the cache|Solidity)' "$DIR/alt/mldsaalt-local-u5on.log")
            [ "$a" = 5 ] || fail alt "the opposite-mode run covered $a of 5 kinds ($DIR/alt/mldsaalt-local-u5on.log)"
            grep -oE 'mldsaalt: (mldsa44|mldsa65|mldsa87|fndsa512|fndsa1024) on (the cache|Solidity)' "$DIR/alt/mldsaalt-local-u5on.log" |
                sort -u | while read -r _ k _ p; do echo "$k | ${p/the /} | opposite (both off) | ok | ok | - | $IMG | 0"; done >>"$TAB"
            pass alt "the opposite-mode run of the on deploy (both flags off): 5 kinds registered and authorized"
            ;;
        off)
            copy 1337
            dep off local-u5off-testnet || fail off "deploy rc $?"
            j=deployments/local-u5off-testnet.json
            p=$(paths "$j")
            [ "$p" = "mldsa44=cache mldsa65=cache mldsa87=cache fndsa512=solidity fndsa1024=solidity" ] || fail off "paths: $p"
            pqkinds off "$j" "on (listing left out)" || fail off "pqkinds ($DIR/off-pqkinds.log)"
            pass off "listing left out: $p; pqkinds ok"
            ;;
        pqz-on | pqz-off)
            copy 22779
            if [ "$c" = pqz-on ]; then
                sh "$CS/copy.sh" chain-profile "$MO_COPY/genesis.pqz0.json" "$RPC" "$TMP/p22779.json" | sed 's/^/[u5-copy] /'
                export PQ_TEST_PROFILE_JSON="$(cat "$TMP/p22779.json")"
            else
                unset PQ_TEST_PROFILE_JSON
            fi
            # the e2e's artifacts (src and test/helpers, as CI's e2e self-test builds them) and its prover
            FOUNDRY_OUT=out/u5-e2e FOUNDRY_CACHE_PATH=cache/u5-e2e "$ROOT/scripts/capped" forge build src test/helpers >"$DIR/$c-build.log" 2>&1 ||
                fail "$c" "forge build ($DIR/$c-build.log)"
            [ -x "$ROOT/pqz-core/ffi/target/release/examples/pqz_prove" ] ||
                fail "$c" "no pqz_prove: (cd pqz-core/ffi && scripts/capped cargo build --release --offline --features prove --example pqz_prove)"
            env DEPLOY_NAME=local-u5$c-testnet EVM_OUT=out/u5-e2e FOUNDRY_OUT=out/u5-e2e \
                DEPLOY_SALT="$(cast keccak "scaas.pool-l2.u5-copy.$c.$(date +%s).$$")" \
                "$ROOT/scripts/capped" python3 -I script/pqz/e2e.py --rpc "$RPC" --log "$DIR/$c-e2e.txt" >"$DIR/$c.log" 2>&1
            rc=$?
            for k in mldsa44 mldsa65; do
                p=$(grep -oE "^ *$k: (the cache|the precompile wrapper) 0x[0-9a-fA-F]{40}" "$DIR/$c.log" | head -1 | sed 's/^ *//')
                echo "$k | ${p:-none} | $c | $(grep -q "register .*($k" "$DIR/$c.log" && echo ok || echo FAIL) | $(grep -q "requireAuthorized($k)" "$DIR/$c.log" && echo ok || echo -) | - | $IMG | $rc" >>"$TAB"
            done
            [ "$rc" = 0 ] || fail "$c" "script/pqz/e2e.py rc $rc ($(grep -E '^FAIL' "$DIR/$c.log" | head -1 | cut -c1-140))"
            if [ "$c" = pqz-on ]; then
                grep -q 'mldsa44: the precompile wrapper' "$DIR/$c.log" && grep -q 'mldsa65: the precompile wrapper' "$DIR/$c.log" ||
                    fail "$c" "the listed wrappers were not taken"
            else
                grep -q 'mldsa44: the cache' "$DIR/$c.log" && grep -q 'mldsa65: the cache' "$DIR/$c.log" || fail "$c" "not the cache path"
            fi
            pass "$c" "script/pqz/e2e.py rc 0 ($(grep -oE 'mldsa(44|65): the [a-z ]*' "$DIR/$c.log" | head -2 | paste -sd, -))"
            ;;
        *) fail "$c" "unknown case" ;;
    esac
}

for c in ${@:-on alt off pqz-on pqz-off}; do run_case "$c"; done
say "done: $(wc -l <"$REC") case(s) passed; table $TAB"
