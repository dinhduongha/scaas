#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# T66b Step 5b: the whole on-chain matrix, target by target; each target self-contained (nothing read from another
# target's run). From smartcontracts/evm, in the foreground, outside scripts/capped: a local target runs wholly under it;
# a remote one compiles under it, then broadcasts under a MATRIX_REMOTE_MEM scope (1G; the two local chains 3G; README.md):
#   matrix.sh <target> [<target> …]   each target in turn in its own process (its env, temp dir, anvil / copy, teardown);
#                                     one that fails does not stop the next; a summary table (target | group | result)
#                                     at the end, non-zero if any target failed
#   matrix.sh local           a fresh anvil (chain 31337, Amsterdam, 200 M gas, 128 KiB code) on $PORT, deploy.sh on it
#                             (DEPLOY_NAME=local-31337-testnet: its books deployments/local-31337-testnet*.json),
#                             every group, stopped after; the PQ groups on a fresh local Nethermind copy with the PQZ and
#                             ML-DSA precompiles: COPY=<git-ignored dir> (copy.sh init, genesis0, copygen.py, up; down
#                             after), or one already up at LOCAL_PQ_RPC; neither: listed as not run. Needs no other chain.
#   matrix.sh scaas-testnet   the SCaaS testnet RPC (RPC_SCAAS_TESTNET), its Step 5 deploy deployments/scaas-testnet.json and
#                             scaas-testnet-t66b-releases.json
#   matrix.sh scaas-testnet-pre, scaas-testnet-noprecompile   the two long-lived local chains, already up
#                             (pqz-core/nethermind/chain/local-chain.sh <name> up; `stop` after): the signer's RPC, the
#                             genesis test keys, one group after the other, no explorer; deploy.sh first when the book
#                             deployments/<name>.json is missing. -pre: ONCHAIN_PQZ=precompile, its deploy the set
#                             mldsa-off (forge simulates without the precompiles); -noprecompile: offchain only
#   matrix.sh <name>          another testnet ([a-z0-9-]): ONCHAIN_RPC_<NAME> (upper case, - as _; ONCHAIN_RPC when it
#                             is the only named target); PRIVATE_KEY_<NAME> (its deployer) and ONCHAIN_K1_<NAME>..K3 (the
#                             plain names when it is the only named target), or else indices 0-3 of
#                             SCAAS_TESTNET_MNEMONIC_FILE; deploy.sh first if deployments/<key>.json is missing and
#                             MATRIX_DEPLOY=1
# RPC_NODES: the node list the group verifiers reads through (comma-separated, failover; ARCH-POS-0015), default the RPC.
# DEPLOY_SET: the deploy set of a book with sets (owner 2026-11-16: one chain, two deploy sets), default the book's default
# set mldsa-off; DEPLOY_SET_UNKNOWN / DEPLOY_SET_MISSING stop the target.
# Books by the chain's key (NET-EVM-0013, script/deploybook.py: chain-uids.json by the chain_uid derived from block 0 and the
# chain id, NET-ALL-0022; a chain not in
# it needs DEPLOY_NAME), DEPLOY_JSON = deployments/<key>.json, RELEASES_JSON = deployments/<key>-releases.json; a book
# still named by chain id stops the target (BOOK_OLD_NAME: rename it).
# ONCHAIN_PQZ: precompile (the node answers OP_SELFTEST), offchain (only the OFFCHAIN group), off (no PQ group).
# MATRIX_GROUPS: the groups to run (default all); a remote target runs them in parallel waves (sched.py; MATRIX_PARALLEL=0:
# one after the other). Outputs are named by target: records-<target>-<group>.jsonl,
# deployments/onchain-<target>-<group>.json. Stdout: one short line per event ([target] / [target/group] start, ok, FAIL,
# a heartbeat every 30 s; public ids only: chain id, addresses, tx hashes); every step's full output goes to the
# git-ignored runs/…/matrix-<target>.log. Never a key or a mnemonic.
set -eu
python3 -I script/deploybook.py both-max-payees >/dev/null # SAU-0022: the PQZ releases' payee cap, refused before any send
command -v anvil >/dev/null || PATH=$HOME/.foundry/bin:$PATH
if [ "${1:-}" != --one ]; then
    [ $# -ge 1 ] || {
        echo "usage: matrix.sh <local | scaas-testnet | scaas-testnet-pre | scaas-testnet-noprecompile | name> [...]"
        exit 2
    }
    n=0
    for t; do case $t in local | scaas-testnet | scaas-testnet-pre | scaas-testnet-noprecompile) ;; *) n=$((n + 1)) ;; esac done
    MATRIX_SUMMARY=$(mktemp)
    export MATRIX_SUMMARY MATRIX_NAMED=$n
    trap 'rm -f "$MATRIX_SUMMARY"' EXIT INT TERM
    # local targets run wholly under scripts/capped; a remote one outside it (its compile under capped, its broadcasts
    # under a 1 G scope: owner 2026-11-10), so the driver itself runs outside capped (inside it, local targets still run)
    cg=$(cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max" 2>/dev/null || echo max)
    rc=0
    for t; do
        if [ "$t" = local ]; then
            if [ "$cg" = max ]; then ../../scripts/capped sh "$0" --one "$t" || rc=1; else sh "$0" --one "$t" || rc=1; fi
        elif [ "$cg" != max ]; then
            echo "[$t] FAIL setup: a remote target runs outside scripts/capped (compile under capped, broadcasts under a 1 G scope): call matrix.sh directly"
            printf '%s | setup | fail\n' "$t" >>"$MATRIX_SUMMARY"
            rc=1
        else
            sh "$0" --one "$t" || rc=1
        fi
    done
    echo "## summary (exit $rc)"
    echo "target | group | result"
    cat "$MATRIX_SUMMARY"
    exit $rc
fi
tgt=${2:?target}
# this run's dir (MATRIX_OUT, default runs/<today>-matrix), never an earlier round's committed run note; every step
# writes there (run.sh, zether.sh, wraplimits.sh, pq.py, verifiers.py, coverage.py); the committed coverage list (coverage.py
# gen at the build) seeds it, and the run's table updates that copy
OUTD=${MATRIX_OUT:-runs/$(date +%Y-%m-%d)-matrix}
export MATRIX_OUT=$OUTD
mkdir -p "$OUTD"
# the entry list (coverage.py gen at the matrix-coverage audit 2026-12-21: public wraps' entries, the contracts groups.json
# gained then; was pqz-pool L2 Task 29's over zether-pool L2 Task 36's: the pool's entries and views of the
# four Zether and the four PQZ kinds (group O of entries.json), the Zether pool verifier set, both pools' libraries; was
# zether-pool L2's, burner-wrap-caps' before it (round 3zb + 3zc)), never an earlier list
[ -f "$OUTD/coverage.json" ] || cp runs/2026-12-26-onchain-tax/entries/coverage.json "$OUTD/coverage.json"
LOG=$OUTD/matrix-$tgt.log
ALL_GROUPS="tokens gov dex liquidity misc zether zetherpool publicwraps pq pqoff pqzpool pqzpublicwraps verifiers mldsaalt pqchat rescue pqzkeys pqzwallet views wraplimits"
GROUPS=${MATRIX_GROUPS:-$ALL_GROUPS}
T=$(mktemp -d)
A= CP= P= NEWSET= STAGE=setup
CS=$(cd ../../pqz-core/nethermind/chain && pwd)
: >"$LOG"
say() { echo "[$tgt$1] $2"; }
row() { printf '%s | %s | %s\n' "$tgt" "$1" "$2" >>"${MATRIX_SUMMARY:-/dev/null}"; }
fail() {
    say "" "FAIL $STAGE: $1"
    exit 1
}
trap 'r=$?; [ "$STAGE" = done ] || [ $r = 0 ] || row "$STAGE" fail; [ -z "$P" ] || kill "$P" 2> /dev/null
  if [ -n "$A" ]; then kill "$A" 2> /dev/null; say "" "anvil down"; fi
  if [ -n "$CP" ]; then sh "$CS/copy.sh" down >> "$LOG" 2>&1; say "" "copy down"; fi; rm -rf "$T"' EXIT
trap 'exit 1' INT TERM
# the transactions sent so far by the given accounts (their nonces): the heartbeat's count
ADDRS= PQ_ADDRS=
txs() {
    s=0
    for a in $2; do s=$((s + $(cast nonce --rpc-url "$1" "$a" 2>/dev/null || echo 0))); done
    echo $s
}
# step <label> <rpc> <accounts> <cmd…>: the command in the background, its output in $LOG, a heartbeat every 30 s;
# sets SECS and NTX (the accounts' transactions during the step); wraplimits: its latest own line too (a remote run
# waits for the chain's clock between its runs)
# peak <pid>: pk = the peak memory in bytes of the step's own scope so far (page cache included), read each second from outside
peak() {
    cg=$(cut -d: -f3 "/proc/$1/cgroup" 2>/dev/null) || return 0
    [ "$cg" = "$(cut -d: -f3 /proc/self/cgroup)" ] || pk=$(cat "/sys/fs/cgroup$cg/memory.peak" 2>/dev/null || echo "$pk")
}
step() {
    l=$1 sr=$2 sa=$3 wl0= pk=
    shift 3
    [ -z "${MATRIX_TEST_FAIL:-}" ] || [ "$l" != "/$MATRIX_TEST_FAIL" ] || set -- false
    t0=$(date +%s) n0=$(txs "$sr" "$sa") i=0
    $SCOPE "$@" >>"$LOG" 2>&1 &
    P=$!
    while kill -0 "$P" 2>/dev/null; do
        sleep 1
        i=$((i + 1))
        [ -z "$SCOPE" ] || peak "$P"
        [ $((i % 30)) != 0 ] || say "$l" "… ${sa:+$(($(txs "$sr" "$sa") - n0)) txs, }$(($(date +%s) - t0))s"
        if [ $((i % 30)) = 0 ] && [ "$l" = /wraplimits ]; then
            w=$(grep "^\[$tgt/wraplimits\] " "$LOG" | tail -1)
            [ -z "$w" ] || [ "$w" = "$wl0" ] || {
                echo "$w"
                wl0=$w
            }
        fi
    done
    e=0
    wait "$P" || e=$?
    P=
    SECS=$(($(date +%s) - t0)) NTX=$(($(txs "$sr" "$sa") - n0))
    [ -z "$SCOPE" ] || say "$l" "peak memory $([ -n "$pk" ] && echo "$((pk / 1048576)) MiB" || echo "not read") of ${MATRIX_REMOTE_MEM:-1G}"
    return $e
}
# a group's result from its records (txs status 1 / all, negatives refused as expected / all); on a failure the first
# failed entry and the last named error of the log
result() {
    python3 -I - "$OUTD" "$tgt" "$1" "$LOG" <<'PY'
import glob, json, os, re, sys
out, tgt, g, log = sys.argv[1:]
pat = f"records-{tgt}-{g}{'*' if g in ('zether', 'zetherpool', 'pqzpool') else ''}.jsonl"  # zether, zetherpool: their scripts'; pqzpool: its phases
# wraplimits writes under its own subdirectory
ps = glob.glob(os.path.join(out, pat)) + glob.glob(os.path.join(out, g, pat))
# zether: never the zetherpool group's records (zether-pool L2 Task 36: its own line)
ps = [p for p in ps if g != "zether" or not os.path.basename(p).startswith(f"records-{tgt}-zetherpool")]
r = [json.loads(x) for p in ps for x in open(p)]
t = [x for x in r if x.get("tx")]
n = [x for x in r if str(x.get("what", "")).startswith("negative")]
bad = [x for x in r if x.get("status") == 0]
c = [x for x in r if not x.get("tx") and x not in n]  # eth_calls (verifiers, views)
s = ", ".join(f"{k} {a}/{b}" for k, a, b in (("txs", sum(x["status"] == 1 for x in t), len(t)),
              ("calls", sum(x["status"] == 1 for x in c), len(c)), ("negatives", sum(x["status"] == 2 for x in n), len(n))) if b)
if bad or os.environ.get("MATRIX_FAILED"):
    err = [x.strip() for x in open(log, errors="replace") if re.search(r"Error|FAIL|BAD|revert", x)]
    s += f" | {bad[0].get('what', '')[:70] if bad else 'the step'}: {err[-1][:140] if err else 'no named error in the log'}"
print(s)
PY
}
# verify <after>: the verification step (verify.sh: every contract of the chain on its explorer, the completeness check)
# after a group of the SCaaS testnet, or as the group `verify`; one line per contract
verify() {
    if [ "$tgt" = local ]; then
        say "/verify" "local, not verified (no explorer)"
        row "verify-$1" "local, not verified"
        return 0
    fi
    if [ "${VERIFY:-}" = none ]; then # only an explicit VERIFY=none with its reason passes a remote target unverified
        say "/verify" "not verified: VERIFY=none (${VERIFY_REASON:?VERIFY=none needs VERIFY_REASON})"
        row "verify-$1" "not verified: VERIFY=none ($VERIFY_REASON)"
        return 0
    fi
    sc=$SCOPE SCOPE= n0=$(wc -l <"$LOG") ve=0
    step "/verify" "" "" env VERIFY_RPC="$RPC" sh script/onchain/verify.sh "$tgt" || ve=1
    SCOPE=$sc
    tail -n +$((n0 + 1)) "$LOG" | grep -E "^\[$tgt/verify\] " || true
    say "/verify" "after $1: $([ $ve = 0 ] && echo ok || echo FAIL) (${SECS}s)"
    row "verify-$1" "$([ $ve = 0 ] && echo ok || echo fail)"
    [ $ve = 0 ] || rc=1
}
# anvil's well-known dev keys (local only): 0 deploys, 1-3 sign
D0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
D1=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
D2=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
D3=0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6
case $tgt in
    local)
        PORT=${PORT:-18620}
        anvil --chain-id 31337 --hardfork amsterdam --gas-limit 200000000 --code-size-limit 131072 --port "$PORT" \
            >"$T/anvil.log" 2>&1 &
        A=$!
        for i in $(seq 90); do
            cast chain-id --rpc-url "http://127.0.0.1:$PORT" >/dev/null 2>&1 && break
            [ "$i" -lt 90 ] || {
                cat "$T/anvil.log" >>"$LOG"
                fail "anvil did not start"
            }
            sleep 1
        done
        say "" "anvil up (chain 31337, port $PORT)"
        RPC=http://127.0.0.1:$PORT
        export ONCHAIN_K1=$D1 ONCHAIN_K2=$D2 ONCHAIN_K3=$D3 PRIVATE_KEY=$D0 DEPLOY_NAME=local-31337-testnet
        # owner X1: anvil takes any gas up to the block limit (deploy.sh's probe: GEN_TX_CAP_UNKNOWN); the book's owner-set
        # cap, EIP-7825's 2^24, as scripts/e2e-zether.sh and scaas-node's e2e
        export TX_GAS_CAP="${TX_GAS_CAP:-16777216}"
        PQZ=${ONCHAIN_PQZ:-precompile}
        PQ_RPC=${LOCAL_PQ_RPC:-}
        if [ -z "$PQ_RPC" ] && [ -n "${COPY:-}" ] && [ "$PQZ" != off ]; then
            export COPY
            COPY_IMAGE=${COPY_IMAGE:-scaas/nethermind-pqz:2.2.0-taxcal-n2304-kmax4096}
            E=$(sh "$CS/copy.sh" image "$COPY_IMAGE" "${PQZ_SET:-n2304-kmax4096}" 2>&1) || fail "$E"
            say "" "copy (Nethermind, PQZ and ML-DSA precompiles) …"
            { sh "$CS/copy.sh" init && sh "$CS/copy.sh" genesis0 "${COPY_ENGINE:-$CS/engine-pqz.json}" && python3 -I script/onchain/copygen.py "$COPY" &&
                CP=1 && sh "$CS/copy.sh" up "$COPY_IMAGE" genesis.pqz0.json; } \
                >>"$LOG" 2>&1 || fail "the copy did not start (copy.sh, see the log)"
            # the signer (no rate limit): its address read from docker-compose.copy.yml, the one copy (Fable D P3-6)
            # (its subnet's default there, or COPY_SUBNET when set: copy.sh's second-copy variable)
            SIGNER_IP=$(awk '/^  signer:/{s=1} s && /ipv4_address:/{print $2; exit}' "$CS/docker-compose.copy.yml" |
                sed "s/\${COPY_SUBNET:-\([0-9.]*\)}/${COPY_SUBNET:-\\1}/")
            [ -n "$SIGNER_IP" ] || fail "no signer ipv4_address in docker-compose.copy.yml"
            PQ_RPC=http://$SIGNER_IP:8545
            for i in $(seq 120); do
                [ "$(cast block-number --rpc-url "$PQ_RPC" 2>/dev/null || echo 0)" -ge 2 ] && break
                [ "$i" -lt 120 ] || fail "the copy produced no block"
                sleep 1
            done
            say "" "copy up (chain $(cast chain-id --rpc-url "$PQ_RPC"), $PQ_RPC)"
        fi
        MATRIX_DEPLOY=1
        ;;
    scaas-testnet)
        RPC=${RPC_SCAAS_TESTNET:?the scaas-testnet target needs RPC_SCAAS_TESTNET, named explicitly (no default)}
        # the genesis-funded test keys 0x…01-0x…03 (the PQ group's e2e takes them by number)
        ONCHAIN_K1=$(printf '0x%064x' 1) ONCHAIN_K2=$(printf '0x%064x' 2) ONCHAIN_K3=$(printf '0x%064x' 3)
        export ONCHAIN_K1 ONCHAIN_K2 ONCHAIN_K3 PRIVATE_KEY=$ONCHAIN_K1
        PQZ=${ONCHAIN_PQZ:-precompile}
        PQ_RPC=$RPC
        ;;
    scaas-testnet-pre | scaas-testnet-noprecompile) # owner 2026-12-17: the two long-lived local chains
        # the chain is this run's until it ends: local-chain.sh changes nothing meanwhile
        exec 9>>"$(sh "$CS/local-chain.sh" "$tgt" dir).lock"
        flock -n 9 || fail "CHAIN_BUSY: another run or local-chain.sh command holds $tgt"
        say "" "state: $(sh "$CS/local-chain.sh" "$tgt" status | tail -1)"
        RPC=$(sh "$CS/local-chain.sh" "$tgt" url)
        ONCHAIN_K1=$(printf '0x%064x' 1) ONCHAIN_K2=$(printf '0x%064x' 2) ONCHAIN_K3=$(printf '0x%064x' 3)
        # DEPLOY_NAME: a chain that is not this name's row in chain-uids.json stops at its book (DEPLOY_NAME_MISMATCH)
        export ONCHAIN_K1 ONCHAIN_K2 ONCHAIN_K3 PRIVATE_KEY=$ONCHAIN_K1 DEPLOY_NAME=$tgt
        # owner X1: the node takes any gas up to the block limit (Amsterdam: EIP-7825 caps the regular part alone, EIP-8037;
        # deploy.sh's probe: GEN_TX_CAP_UNKNOWN); the book's owner-set cap, as `local`
        export TX_GAS_CAP="${TX_GAS_CAP:-16777216}"
        MATRIX_REMOTE_MEM=${MATRIX_REMOTE_MEM:-3G} # the pool's provers run in the scope; keep the build slot empty meanwhile
        PQ_RPC=$RPC MATRIX_DEPLOY=1 MATRIX_PARALLEL=0
        export VERIFY=none VERIFY_REASON="a local chain, no explorer" # deploy.sh's verify step reads them too
        if [ "$tgt" = scaas-testnet-pre ]; then
            PQZ=${ONCHAIN_PQZ:-precompile} NEWSET=mldsa-off
        else
            PQZ=${ONCHAIN_PQZ:-offchain}
            [ "$PQZ" != precompile ] || fail "ONCHAIN_PQZ=precompile: $tgt has no PQZ precompile"
        fi
        ;;
    *)
        case $tgt in *[!a-z0-9-]* | '') fail "a target name is [a-z0-9-]" ;; esac
        N=$(echo "$tgt" | tr 'a-z-' 'A-Z_')
        only=$([ "${MATRIX_NAMED:-1}" = 1 ] && echo 1 || echo 0)
        eval "RPC=\${ONCHAIN_RPC_$N:-}"
        [ -n "$RPC" ] || [ "$only" = 0 ] || RPC=${ONCHAIN_RPC:-}
        [ -n "$RPC" ] || fail "no RPC (ONCHAIN_RPC_$N)"
        for v in PRIVATE_KEY ONCHAIN_K1 ONCHAIN_K2 ONCHAIN_K3; do # the target's own keys; the plain ones only when alone
            eval "x=\${${v}_$N:-}"
            if [ -n "$x" ]; then
                eval "$v=\$x"
                export "$v"
            elif [ "$only" = 0 ]; then unset "$v"; fi
        done
        x=
        # keys not given: indices 0 (deployer) and 1-3 of the testnet-only mnemonic file (its `mnemonic:` line, or the whole
        # file), copied into the run's private temp dir for cast (the phrase never on a command line, never printed), each key
        # only in this process's environment
        if [ -z "${PRIVATE_KEY:-}" ] && [ -n "${SCAAS_TESTNET_MNEMONIC_FILE:-}" ]; then
            (
                umask 077
                sed -n 's/^mnemonic:[[:space:]]*//p' "$SCAAS_TESTNET_MNEMONIC_FILE" >"$T/m"
            )
            [ -s "$T/m" ] || (
                umask 077
                grep -v '^#' "$SCAAS_TESTNET_MNEMONIC_FILE" >"$T/m"
            )
            mk() { cast wallet private-key --mnemonic "$T/m" --mnemonic-index "$1"; }
            PRIVATE_KEY=$(mk 0) ONCHAIN_K1=$(mk 1) ONCHAIN_K2=$(mk 2) ONCHAIN_K3=$(mk 3)
            export PRIVATE_KEY ONCHAIN_K1 ONCHAIN_K2 ONCHAIN_K3
            rm -f "$T/m"
        fi
        [ -n "${PRIVATE_KEY:-}" ] && [ -n "${ONCHAIN_K1:-}" ] && [ -n "${ONCHAIN_K2:-}" ] && [ -n "${ONCHAIN_K3:-}" ] ||
            fail "no keys (PRIVATE_KEY_$N, ONCHAIN_K1_$N..K3, or SCAAS_TESTNET_MNEMONIC_FILE)"
        PQZ=${ONCHAIN_PQZ:-off}
        PQ_RPC=$RPC
        ;;
esac
CHAIN=$(cast chain-id --rpc-url "$RPC" 2>>"$LOG") || fail "the RPC does not answer"
G=$(cast block 0 --field hash --rpc-url "$RPC" 2>>"$LOG") || fail "the RPC gives no block 0"
# the target's books by its key (NET-EVM-0013): DEPLOY_NAME_REQUIRED, BOOK_OLD_NAME, … stop it here
rs=-releases.json
[ "$tgt" != scaas-testnet ] || rs=-t66b-releases.json
DEPLOY_JSON=$(python3 -I script/deploybook.py path "$CHAIN" "$G" 2>&1) || fail "$DEPLOY_JSON"
RELEASES_JSON=$(python3 -I script/deploybook.py path "$CHAIN" "$G" "$rs" 2>&1) || fail "$RELEASES_JSON"
# deploy sets (owner 2026-11-16: option 2, one chain, two deploy sets): a book with sets is read as the set DEPLOY_SET
# names, default its default set (mldsa-off, the forge matrix's): another set's entries and releases book from the book
# (deploybook.py set-book); an unknown label, or a label the book lacks, stops the target by name
MSET=
if [ -f "$DEPLOY_JSON" ] && python3 -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1])).get("sets") else 1)' "$DEPLOY_JSON"; then
    dset=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["default_set"])' "$DEPLOY_JSON")
    MSET=${DEPLOY_SET:-$dset}
    if [ "$MSET" != "$dset" ]; then
        python3 -I script/deploybook.py set-book "$DEPLOY_JSON" "$MSET" "$T/book-$MSET.json" 2>>"$LOG" || fail "$(tail -1 "$LOG")"
        RELEASES_JSON=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1])).get("releases_json") or "")' "$T/book-$MSET.json")
        DEPLOY_JSON=$T/book-$MSET.json
    fi
    export DEPLOY_SET=$MSET
elif [ -n "${DEPLOY_SET:-}" ]; then
    python3 -I script/deploybook.py set-check "$DEPLOY_SET" >>"$LOG" 2>&1 || fail "$(tail -1 "$LOG")"
    fail "DEPLOY_SET_MISSING: the book ${DEPLOY_JSON} has no deploy sets (DEPLOY_SET=$DEPLOY_SET)"
fi
# a remote target: compile under scripts/capped first; then every broadcast step under a memory scope without a slot
# (MATRIX_REMOTE_MEM, default 1G, no swap), forge refusing any recompile there (run.sh, zether.sh: ONCHAIN_REMOTE)
SCOPE=
if [ "$tgt" != local ]; then
    SCOPE="systemd-run --user --scope --quiet -p MemoryMax=${MATRIX_REMOTE_MEM:-1G} -p MemorySwapMax=0 --"
    export ONCHAIN_REMOTE=1
fi
for k in "$PRIVATE_KEY" "$ONCHAIN_K1" "$ONCHAIN_K2" "$ONCHAIN_K3"; do ADDRS="$ADDRS $(cast wallet address --private-key "$k")"; done
ADDRS=$(printf '%s\n' $ADDRS | sort -u | tr '\n' ' ') # the deployer may be a signer (the SCaaS testnet: key 1)
for k in 1 2 3; do PQ_ADDRS="$PQ_ADDRS $(cast wallet address --private-key "$(printf '0x%064x' "$k")")"; done
say "" "start (chain $CHAIN, PQZ $PQZ${PQ_RPC:+ on chain $(cast chain-id --rpc-url "$PQ_RPC" 2>/dev/null || echo '?')}${MSET:+, deploy set $MSET})"
say "" "deployer and signers:$ADDRS"
export ONCHAIN_RPC=$RPC DEPLOY_JSON RELEASES_JSON
if [ "${MATRIX_DEPLOY:-0}" = 1 ] && { [ "$tgt" = local ] || [ ! -f "$DEPLOY_JSON" ]; }; then
    STAGE=deploy
    if [ -n "$SCOPE" ]; then
        say "" "deploy: compile (scripts/capped) …"
        sc=$SCOPE SCOPE=
        step "" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-deploy FOUNDRY_CACHE_PATH=cache/onchain-deploy script/release.sh forge build \
            script/Deploy.s.sol script/DeploySend.s.sol || fail "forge build of the deploy scripts"
        SCOPE=$sc
    fi
    say "" "deploy …"
    rm -f "$RELEASES_JSON"
    step "" "$RPC" "$ADDRS" env FOUNDRY_OUT=out/onchain-deploy FOUNDRY_CACHE_PATH=cache/onchain-deploy RELEASE_GAS_GATE=public \
        CHAIN_CODE_LIMIT="${CHAIN_CODE_LIMIT:-131072}" RELEASES_WRITE=true \
        DEPLOY_WRAPPED=1 DEPLOY_REGULATED=1 DEPLOY_ZETHER=1 NOTICE_PERIOD=0 DEMO_SUPPLY=1000000000000 VERIFY_TARGET="$tgt" \
        ${NEWSET:+DEPLOY_SET=$NEWSET MLDSA_PRECOMPILE=off FNDSA_PRECOMPILE=off} \
        DEPLOY_SALT="$(cast keccak "scaas.deploy.onchain.$tgt")" COMPLIANCE_ADMIN=0x0000000000000000000000004e59b44847b379578588920ca78fbf26c0b4956c \
        ../scripts/deploy.sh evm "$RPC" || fail "deploy.sh: $(grep -E 'Error|refus' "$LOG" | tail -1 | cut -c1-140)"
    say "" "deploy ok $NTX txs (${SECS}s): $DEPLOY_JSON"
    [ -z "$NEWSET" ] || export DEPLOY_SET=$NEWSET # the new book's one set, as a run that finds the book exports it (mldsaalt.sh)
fi
# the SCaaS testnet's base book: its deploy's own plan (deploy.sh's dry-run file) when this checkout made the deploy (a
# reset), else the Step 5 deploy rows of its runs note
if [ "$tgt" = scaas-testnet ] && [ ! -f "broadcast/Deploy.s.sol/$CHAIN/dry-run/run-latest.json" ]; then
    NOTE=runs/2026-11-10-ua-mtx-merge-t66b-step5-7622.txt
    export NOTE
fi
ZPV_BUILD="cd ../../clients/zether-prover/pool && cargo build --release --offline --locked -j 2 --features test-hooks --bin zether-pool-vectors"
# pqz-pool L2 Task 29: the PQZ pool group's provers, at the copy's set (PQZ_SET, default n2304-kmax4096: the copy image's):
# Task 9's stage pqz-pool-vectors (test-hooks) and pqz_prove (op 1); pqzpool.py refuses a missing or stale one by name
PS=${PQZ_SET:-n2304-kmax4096}
PF="--features prove,test-hooks,pqzh"
[ "$PS" = n2304-kmax4096 ] || PF="--no-default-features --features pqzl-rust,set-$PS,prove,test-hooks,pqzh"
# pqz_prove at the same set (Fable G-4): its own features and target directory off the default set, --locked on both builds;
# PQZ_PROVE names the one built (pqzpool.py refuses a pqz_prove of another set's directory by name)
PPD=target PPF="--features prove"
[ "$PS" = n2304-kmax4096 ] || { PPD=target/$PS PPF="--no-default-features --features pqzl-rust,set-$PS,prove"; }
PPV_BUILD="cd ../../pqz-core/ffi && CARGO_TARGET_DIR=target/$PS cargo build --release --offline --locked -j 2 $PF --bin pqz-pool-vectors &&
    CARGO_TARGET_DIR=$PPD cargo build --release --offline --locked -j 2 $PPF --example pqz_prove"
PQZ_PROVE="$PWD/../../pqz-core/ffi/$PPD/release/examples/pqz_prove"
export PQZ_PROVE
# the zether group's prover (zether.sh, e2e-zether.sh, the forge scripts' ffi): zether-cli of this checkout with `hazmat`
# (`decrypt`); a local target runs wholly under scripts/capped and builds it here, a remote one in the compile stage below
# (cargo does nothing when it is current); zether.sh refuses a missing, stale or non-hazmat binary by name
if [ -z "$SCOPE" ]; then
    case " $GROUPS " in *" zether "* | *" zetherpool "* | *" publicwraps "*)
        step "/zether" "" "" sh -c "cd ../../clients/zether-prover && cargo build --release --offline -j 2 --features hazmat --bin zether-cli" ||
            fail "cargo build zether-cli"
        ;;
    esac
    # zether-pool L2 Task 36: the pool prover's release form (zetherpool.sh refuses a missing or stale one by name); the
    # zether group's e2e proves pool entries with it (zether-pool L2 Task 31)
    case " $GROUPS " in *" zether "* | *" zetherpool "* | *" publicwraps "*)
        step "/zetherpool" "" "" sh -c "$ZPV_BUILD" || fail "cargo build zether-pool-vectors"
        ;;
    esac
    case " $GROUPS " in *" pqzpool "* | *" pqzpublicwraps "*)
        step "/pqzpool" "" "" sh -c "$PPV_BUILD" || fail "cargo build pqz-pool-vectors / pqz_prove"
        # e2e.py's artifacts with the wallet pqzpool grants bit 5 (OnchainWallet; forge does nothing when they are current)
        step "/pqzpool" "" "" env FOUNDRY_OUT="${EVM_OUT:-out/t66b-e2e}" FOUNDRY_CACHE_PATH=cache/t66b-e2e script/release.sh \
            forge build src test/helpers/Mocks.sol script/onchain/OnchainForwarder.sol script/onchain/OnchainWallet.sol ||
            fail "forge build of e2e.py's artifacts"
        ;;
    esac
fi
if [ -n "$SCOPE" ]; then
    STAGE=compile
    say "" "compile (scripts/capped) …"
    python3 -I script/onchain/zether_reg.py gen >>"$LOG" 2>&1
    sc=$SCOPE SCOPE= # the compile steps run under capped, not under the scope
    # `src` beside each script: forge script compiles every source under src/ with the script (forge build of the script
    # alone compiled 120 files, forge script then 220 and was refused in the scope, reset 4b; reset 3's smoke3.sh saw 40 / 172)
    for g in $GROUPS; do
        case $g in
            tokens | gov | dex | liquidity | misc)
                G=$(echo "$g" | sed 's/^./\U&/')
                step "/$g" "" "" ../../scripts/capped forge build src "script/onchain/$G.s.sol" --out "out/onchain-$g" \
                    --cache-path "cache/onchain-$g" || fail "forge build $G.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            pqzkeys)
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-pqzkeys FOUNDRY_CACHE_PATH=cache/onchain-pqzkeys \
                    script/release.sh forge build src script/onchain/PqzKeys.s.sol || fail "forge build PqzKeys.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            pqzwallet) # the wallet tool (ua-rs's key handle over pqz-ffi) and the script
                step "/$g" "" "" ../../scripts/capped sh -c "cd script/pqz/wallet && cargo build --release -j 2" ||
                    fail "cargo build script/pqz/wallet"
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-pqzkeys FOUNDRY_CACHE_PATH=cache/onchain-pqzkeys \
                    script/release.sh forge build src script/onchain/PqzWallet.s.sol || fail "forge build PqzWallet.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            pq | pqoff) # e2e.py's prover, pqz-ffi's example pqz_prove (feature prove; cargo does nothing when it is current)
                step "/$g" "" "" ../../scripts/capped sh -c "cd ../../pqz-core/ffi && cargo build --release --offline -j 2 --features prove --example pqz_prove" ||
                    fail "cargo build pqz_prove"
                # e2e.py's artifacts at the default set in EVM_OUT (README "Before any target"; the forwarder is pqoff's kind-13 issuer)
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT="${EVM_OUT:-out/t66b-e2e}" FOUNDRY_CACHE_PATH=cache/t66b-e2e \
                    script/release.sh forge build src test/helpers/Mocks.sol script/onchain/OnchainForwarder.sol || fail "forge build of e2e.py's artifacts"
                say "/$g" "compiled (${SECS}s)"
                ;;
            mldsaalt) # round 3zh (MD-8): the throwaway registry of the opposite MLDSA_PRECOMPILE mode (MldsaVerifier for pq_verifiers.py too)
                step "/$g" "" "" ../../scripts/capped forge build src script/onchain/MldsaAlt.s.sol --out out/onchain-mldsaalt \
                    --cache-path cache/onchain-mldsaalt || fail "forge build MldsaAlt.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            rescue)
                step "/$g" "" "" ../../scripts/capped forge build src script/onchain/Rescue.s.sol --out out/onchain-rescue \
                    --cache-path cache/onchain-rescue || fail "forge build Rescue.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            wraplimits)
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-wraplimits FOUNDRY_CACHE_PATH=cache/onchain-wraplimits \
                    script/release.sh forge build src script/onchain/WrapLimits.s.sol || fail "forge build WrapLimits.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            pqchat)
                step "/$g" "" "" ../../scripts/capped forge build src script/onchain/PqChat.s.sol --out out/onchain-pqchat \
                    --cache-path cache/onchain-pqchat || fail "forge build PqChat.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
            zether) # zether.sh's prover, clients/zether-prover's zether-cli (cargo does nothing when it is current)
                step "/$g" "" "" ../../scripts/capped sh -c "cd ../../clients/zether-prover && cargo build --release --offline -j 2 --features hazmat --bin zether-cli" ||
                    fail "cargo build zether-cli"
                step "/$g" "" "" ../../scripts/capped sh -c "$ZPV_BUILD" || fail "cargo build zether-pool-vectors"
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-zether FOUNDRY_CACHE_PATH=cache/onchain-zether \
                    forge build src script/ZetherE2E.s.sol script/onchain/ZetherMore.s.sol script/onchain/build/ZetherRegE2E.s.sol \
                    script/onchain/build/ZetherRegMore.s.sol script/onchain/ZetherTax.s.sol || fail "forge build of the Zether scripts"
                say "/$g" "compiled (${SECS}s)"
                ;;
            pqzpool | pqzpublicwraps) # pqz-pool L2 Task 29: the stage (pqz-pool-vectors at the copy's set) and pqz_prove; e2e.py's artifacts
                step "/$g" "" "" ../../scripts/capped sh -c "$PPV_BUILD" || fail "cargo build pqz-pool-vectors / pqz_prove"
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT="${EVM_OUT:-out/t66b-e2e}" FOUNDRY_CACHE_PATH=cache/t66b-e2e \
                    script/release.sh forge build src test/helpers/Mocks.sol script/onchain/OnchainForwarder.sol \
                    script/onchain/OnchainWallet.sol || fail "forge build of e2e.py's artifacts"
                say "/$g" "compiled (${SECS}s)"
                ;;
            zetherpool | publicwraps) # zetherpool.sh's provers (zether-cli, zether-pool-vectors) and ZetherPool.s.sol (on ZetherE2E)
                step "/$g" "" "" ../../scripts/capped sh -c "cd ../../clients/zether-prover && cargo build --release --offline -j 2 --features hazmat --bin zether-cli" ||
                    fail "cargo build zether-cli"
                step "/$g" "" "" ../../scripts/capped sh -c "$ZPV_BUILD" || fail "cargo build zether-pool-vectors"
                step "/$g" "" "" ../../scripts/capped env FOUNDRY_OUT=out/onchain-zether FOUNDRY_CACHE_PATH=cache/onchain-zether \
                    forge build src script/ZetherE2E.s.sol script/onchain/ZetherPool.s.sol script/onchain/ZetherTax.s.sol \
                    script/onchain/PublicWraps.s.sol || fail "forge build ZetherPool.s.sol / ZetherTax.s.sol / PublicWraps.s.sol"
                say "/$g" "compiled (${SECS}s)"
                ;;
        esac
    done
    SCOPE=$sc
    say "" "compile ok"
fi
python3 -I script/onchain/basebook.py "$tgt" >>"$LOG"
rc=0
PQZK_WHY="local only: forge's EVM has no PQZ precompile, so this chain's PqzKeyVerifier (0x0142) cannot be simulated; the rows run by mldsa_on.py on set mldsa-on (README-mldsa-on.md)"
STAGE=groups
# group <g>: one group, its result line, summary row and (remote) verify step; its result also in $T/res-<g> (a parallel
# group runs in a subshell)
group() {
    g=$1
    r=0 res=ok SECS=0 why=
    say "/$g" "start"
    case $g in
        tokens | gov | dex | liquidity | misc)
            G=$(echo "$g" | sed 's/^./\U&/')
            # forge's limit = its simulated gasUsed x m / 100 (README); tokens: x 2.00 (anvil undershot a CREATE by 19 % and a
            # kind-2 relay at x 1.30); misc: its SCaaSDex release and refund-heavy calls carry their own gas
            m=130 f=
            [ "$g" != tokens ] || {
                m=200
                f=--ffi
            } # tokens: the ML-DSA-65 keys and signatures by node (vm.ffi)
            step "/$g" "$RPC" "$ADDRS" env ONCHAIN_GAS_MULTIPLIER="${ONCHAIN_GAS_MULTIPLIER:-$m}" \
                sh script/onchain/run.sh "$tgt" "$G" --tc "$G" $f || r=1
            ;;
        # PqChat (plan 3c T95): its release from the deploy (DEPLOY_PQCHAT) or made by the script with the deployer key; the
        # ML-DSA-65 members' keys and signatures by node (vm.ffi)
        pqchat)
            step "/$g" "$RPC" "$ADDRS" env ONCHAIN_GAS_MULTIPLIER="${ONCHAIN_GAS_MULTIPLIER:-130}" \
                sh script/onchain/run.sh "$tgt" PqChat --tc PqChatOnchain --ffi || r=1
            ;;
        zether)
            step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" PRIVATE_KEY="$ONCHAIN_K1" sh script/onchain/zether.sh || r=1
            ;;
        zetherpool) # zether-pool L2 Task 36: the pool entries on the four Zether kinds, release-key proofs
            step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" PRIVATE_KEY="$ONCHAIN_K1" sh script/onchain/zetherpool.sh || r=1
            ;;
        # public wraps (CTR-TOK-0032), kind 3 on the deploy's factory (PublicWraps.s.sol on PublicWrapsE2E, zetherpool.sh's
        # provers and records)
        publicwraps)
            step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" PRIVATE_KEY="$ONCHAIN_K1" sh script/onchain/zetherpool.sh publicwraps || r=1
            ;;
        pq | pqoff)
            o=
            [ $g = pq ] || o=--offchain
            if [ "$PQZ" = off ] || { [ "$PQZ" = offchain ] && [ $g = pq ]; } || [ -z "$PQ_RPC" ]; then
                res="not run"
            else
                # e2e.py's own book on the PQ node (NET-EVM-0013): the local copy is its own chain, not the anvil
                dn=${DEPLOY_NAME:-}
                [ "$tgt" != local ] || dn=local-pq-testnet
                step "/$g" "$PQ_RPC" "$PQ_ADDRS" env EVM_OUT="${EVM_OUT:-out/t66b-e2e}" ${dn:+DEPLOY_NAME=$dn} \
                    python3 -I script/onchain/pq.py --net "$tgt" --rpc "$PQ_RPC" $o || r=1
            fi
            ;;
        # pqz-pool L2 Task 29: the PQZ pool entries on the copy (pqzpool.py: two e2e.py deploys, the precompile and the
        # cache path); where ONCHAIN_PQZ=offchain only its OFFCHAIN tokens
        pqzpool)
            if [ "$PQZ" = off ] || [ -z "$PQ_RPC" ]; then
                res="not run"
            else
                dn=${DEPLOY_NAME:-}
                [ "$tgt" != local ] || dn=local-pq-testnet
                o=
                [ "$PQZ" != offchain ] || o=--offchain-only
                step "/$g" "$PQ_RPC" "$PQ_ADDRS" env EVM_OUT="${EVM_OUT:-out/t66b-e2e}" ${dn:+DEPLOY_NAME=$dn} \
                    python3 -I script/onchain/pqzpool.py --net "$tgt" --rpc "$PQ_RPC" $o || r=1
            fi
            ;;
        # public wraps, kind 5 on the copy (pqzpublicwraps.py on script/pqz/public_wraps_e2e.py: its own e2e deploy)
        pqzpublicwraps)
            if [ "$PQZ" != precompile ] || [ -z "$PQ_RPC" ]; then
                res="not run"
            else
                dn=${DEPLOY_NAME:-}
                [ "$tgt" != local ] || dn=local-pq-testnet
                step "/$g" "$PQ_RPC" "$PQ_ADDRS" env EVM_OUT="${EVM_OUT:-out/t66b-e2e}" ${dn:+DEPLOY_NAME=$dn} \
                    python3 -I script/onchain/pqzpublicwraps.py --net "$tgt" --rpc "$PQ_RPC" || r=1
            fi
            ;;
        verify)
            verify verify
            echo ok >"$T/res-$g"
            return 0
            ;;
        # FP-11: the node list (RPC_NODES, comma-separated, default the RPC; ARCH-POS-0015)
        verifiers) step "/$g" "$RPC" "" python3 -I script/onchain/verifiers.py "$tgt" "${RPC_NODES:-$RPC}" || r=1 ;;
        # round 3zh (MD-8): precompile against cache on this chain, a throwaway registry in the opposite MLDSA_PRECOMPILE mode
        mldsaalt)
            step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" ONCHAIN_GAS_MULTIPLIER="${ONCHAIN_GAS_MULTIPLIER:-130}" \
                sh script/onchain/mldsaalt.sh || r=1
            ;;
        # the RescueVault (CTR-GOV-0025): its admin and rescuer test keys, by anvil_setStorageAt (local) or the genesis alloc
        # (scaas-testnet and the two local chains, NET-EVM-0014); elsewhere its admin is the real dev admin (rescue.sh)
        rescue)
            case $tgt in local | scaas-testnet | scaas-testnet-pre | scaas-testnet-noprecompile) ;; *) res="not run" ;; esac
            if [ "$res" = "not run" ]; then
                why="local, scaas-testnet and the two local chains only: elsewhere the vault's admin is the real dev admin (NET-EVM-0014)"
            else
                step "/$g" "$RPC" "$ADDRS" env ONCHAIN_GAS_MULTIPLIER="${ONCHAIN_GAS_MULTIPLIER:-130}" sh script/onchain/rescue.sh "$tgt" || r=1
            fi
            ;;
        # every book on the node that holds it: the target's, then the PQ copy's (its groups' books)
        views) step "/$g" "$RPC" "" python3 -I script/onchain/coverage.py views "$tgt" "$RPC" $([ "$PQ_RPC" = "$RPC" ] || echo "$PQ_RPC") || r=1 ;;
        # the PQZ three-key model (spec 2026-11-13-pqz-three-keys §15.2): two forge runs, ROLL_AGE + 1 blocks between them (mined
        # on anvil; pqzkeys.sh waits for them on a remote chain). Local only for now: a forge script simulates every call in
        # forge's EVM first, which has no PQZ precompile, so a chain whose registry verifies 0x0142 on its precompile (the SCaaS
        # testnet: PqzKeyVerifier from pq_verifiers.py) refuses in the simulation (UAPoP), nothing sent (reset 4b, 2026-11-15).
        # The precompile path runs on such a chain in group pq (e2e.py, no simulation); pqzkeys / pqzwallet move to e2e.py after
        # 3zh-core's group 2 (TODO 3zh, owner 2026-11-15).
        pqzkeys)
            # owner 2026-11-16 (D1): a remote target runs PqzKeysPublic alone (no ML-DSA signer, no R_REG proof); the ML-DSA and
            # 0x0142 rows are mldsa_on.py's on set mldsa-on (README-mldsa-on.md)
            ph=
            [ "$tgt" = local ] || ph=public
            step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" ${ph:+PQZK_PHASES=$ph} sh script/onchain/pqzkeys.sh || r=1
            ;;
        # the wallet-side rows of the three-key model (after pqzkeys: its factory and holders), two forge runs
        pqzwallet)
            if [ "$tgt" != local ]; then
                res="not run" why="$PQZK_WHY"
            else
                # the wallet simulator first (a remote target's compile stage builds it; a local --one runs inside scripts/capped
                # already, else through it)
                cgw=$(cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max" 2>/dev/null || echo max)
                capw=
                [ "$cgw" != max ] || capw=../../scripts/capped
                step "/$g" "" "" $capw sh -c "cd script/pqz/wallet && cargo build --release -j 2" || r=1
                [ "$r" != 0 ] || step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" PQZW=1 sh script/onchain/pqzkeys.sh || r=1
            fi
            ;;
        # last: local, it moves the chain's clock by two days (the full profile; its own outputs, wraplimits.sh); a remote
        # target runs the short profile (owner 2026-11-15) in real time, setup and p1-p4 (~1 h) unless WRAPLIMITS_PHASES says
        # otherwise: p5 and p6 (the decay at H/2 and H, 12 h and 24 h after p2) by a later call with WRAPLIMITS_PHASES and the
        # same MATRIX_OUT, the earliest start in the summary row
        wraplimits)
            if [ "$tgt" = local ]; then
                step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" sh script/onchain/wraplimits.sh || r=1
            else
                step "/$g" "$RPC" "$ADDRS" env NET="$tgt" RPC="$RPC" WRAPLIMITS_PROFILE="${WRAPLIMITS_PROFILE:-short}" \
                    WRAPLIMITS_PHASES="${WRAPLIMITS_PHASES:-setup p1 p2 p3 p4}" sh script/onchain/wraplimits.sh || r=1
            fi
            ;;
        *)
            r=1
            echo "unknown group $g" >>"$LOG"
            ;;
    esac
    if [ "$res" = "not run" ]; then
        say "/$g" "not run (${why:-ONCHAIN_PQZ=$PQZ$([ -n "$PQ_RPC" ] || echo ', no PQZ node for this target')})"
    elif [ $r = 0 ]; then
        say "/$g" "ok $(result "$g") (${SECS}s)"
    else
        res=fail rc=1
        say "/$g" "FAIL $(MATRIX_FAILED=1 result "$g") (${SECS}s)"
    fi
    pf=$OUTD/wraplimits/pending.txt
    if [ "$g" = wraplimits ] && [ "$res" != "not run" ] && [ -s "$pf" ]; then
        res="$res, $(cat "$pf")"
        say "/$g" "$(cat "$pf")"
    fi
    row "$g" "$res"
    [ "$res" = "not run" ] || [ "$tgt" = local ] || [ "$g" = verify ] || verify "$g"
    echo "$res" >"$T/res-$g"
}
# owner 2026-11-16 (many transactions per block, groups in parallel): a remote target runs the groups in waves
# (script/onchain/sched.py plan: a group after the groups it needs, views alone after the others), the groups of a wave at
# the same time, each with its OWN key set (ONCHAIN_K1..K3, PRIVATE_KEY = K1: indexes of SCAAS_TESTNET_MNEMONIC_FILE fixed by
# the group's name, topped up to its group's budget (sched.py FUND) from its index 0 in one batch; rescue and wraplimits keep the target's
# own keys, never two of them at once), its own log ($OUTD/matrix-<target>-<group>.log), its result line and heartbeat; a
# failing group stops no other, the run's rc is non-zero. MATRIX_PARALLEL=0: one group after the other, as before (local:
# the default, one anvil). MATRIX_TEST_FAIL=<group>: that group's command is `false` (the scheduler's own test).
PAR=${MATRIX_PARALLEL:-}
[ -n "$PAR" ] || { [ "$tgt" = local ] && PAR=0 || PAR=1; }
if [ "$PAR" = 1 ]; then
    STAGE=plan
    PLAN=$(python3 -I script/onchain/sched.py plan $GROUPS 2>&1) || fail "$PLAN"
    if printf '%s\n' "$PLAN" | grep -q ' mnemonic:'; then
        [ -n "${SCAAS_TESTNET_MNEMONIC_FILE:-}" ] ||
            fail "PARALLEL_KEYS: the groups' own key sets need SCAAS_TESTNET_MNEMONIC_FILE (or MATRIX_PARALLEL=0)"
        (
            umask 077
            sed -n 's/^mnemonic:[[:space:]]*//p' "$SCAAS_TESTNET_MNEMONIC_FILE" >"$T/m"
        )
        [ -s "$T/m" ] || (
            umask 077
            grep -v '^#' "$SCAAS_TESTNET_MNEMONIC_FILE" >"$T/m"
        )
        mk() { cast wallet private-key --mnemonic "$T/m" --mnemonic-index "$1"; }
        FA=
        for x in $(printf '%s\n' "$PLAN" | awk '$3 ~ /^mnemonic:/ {print $2 "=" substr($3, 10)}'); do
            gn=${x%%=*} ks=
            for i in $(echo "${x#*=}" | tr ',' ' '); do ks="$ks $(mk "$i")"; done
            eval "KS_$gn=\"\$ks\""
            for k in $ks; do FA="$FA $gn=$(cast wallet address --private-key "$k")"; done
        done
        FUND_KEY=$(mk 0) && rm -f "$T/m"
        say "" "fund the groups' key sets from index 0 (sched.py's budget per group) …"
        FUND_KEY=$FUND_KEY python3 -I script/onchain/sched.py fund "$RPC" $FA >>"$LOG" 2>&1 ||
            fail "fund: $(tail -1 "$LOG")"
        FUND_KEY=
        say "" "$(tail -1 "$LOG" | sed 's/^\[fund\] //')"
    fi
    for w in $(printf '%s\n' "$PLAN" | awk '{print $1}' | sort -un); do
        wg=$(printf '%s\n' "$PLAN" | awk -v w="$w" '$1 == w {print $2}' | tr '\n' ' ')
        say "" "wave $w: $wg"
        pids=
        for g in $wg; do
            (
                eval "ks=\${KS_$g:-}"
                if [ -n "$ks" ]; then
                    set -- $ks
                    ONCHAIN_K1=$1 ONCHAIN_K2=$2 ONCHAIN_K3=$3 PRIVATE_KEY=$1 ONCHAIN_PQ_KEYS="$1,$2,$3"
                    export ONCHAIN_K1 ONCHAIN_K2 ONCHAIN_K3 PRIVATE_KEY ONCHAIN_PQ_KEYS
                    ADDRS=$(for k in $ks; do cast wallet address --private-key "$k"; done | tr '\n' ' ') PQ_ADDRS=$ADDRS
                fi
                LOG=$OUTD/matrix-$tgt-$g.log
                : >"$LOG"
                trap - EXIT
                group "$g"
            ) &
            pids="$pids $!"
        done
        for p in $pids; do wait "$p" || true; done
    done
else
    for g in $GROUPS; do group "$g"; done
fi
for f in "$T"/res-*; do [ ! -f "$f" ] || case $(cat "$f") in fail*) rc=1 ;; esac done
STAGE=table
# coverage.py refuses a target with no book and leaves coverage.json as it was; the table file is replaced only on success
if python3 -I script/onchain/coverage.py table --net "$tgt" >"$T/table.txt" 2>>"$LOG"; then
    mv "$T/table.txt" "$OUTD/table-$tgt.txt"
else
    rc=1
    say "" "FAIL table: $(tail -1 "$LOG")"
    row table fail
fi
# every state-changing entry called, or its reason recorded (coverage.py note, notrun.json): a whole run fails without; a
# run of some groups only says how many are left (the caller runs the note over all its calls)
STAGE=coverage
whole=1 nopqz=
for g in $ALL_GROUPS; do case " $GROUPS " in *" $g "*) ;; *) whole=0 ;; esac done
[ "$PQZ" != off ] && [ -n "$PQ_RPC" ] || nopqz="ONCHAIN_PQZ=$PQZ$([ -n "$PQ_RPC" ] || echo ', no PQZ node for this target')"
nrc=0
python3 -I script/onchain/coverage.py note --net "$tgt" --no-pqz "$nopqz" >"$OUTD/note-$tgt.txt" 2>"$T/note.err" || nrc=$?
cat "$T/note.err" >>"$LOG"
left=$(sed -n 's/^(\([0-9]*\) without a reason)$/\1/p' "$OUTD/note-$tgt.txt")
if [ $nrc != 0 ] && { [ $whole = 1 ] || [ -z "$left" ]; }; then
    rc=1
    say "" "FAIL coverage: $(tail -1 "$T/note.err") (NO REASON RECORDED in $OUTD/note-$tgt.txt)"
    row coverage fail
else
    say "" "coverage: ${left:-0} entries not called without a reason$([ $whole = 1 ] || echo ' (some groups only: not judged)')"
fi
STAGE=done
say "" "done: rc $rc (table $OUTD/table-$tgt.txt, log $LOG)"
exit $rc
