#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The bundle beside a stock Nethermind copy (plan 2026-12-16-node-verifier-docker, Part C; ARCH-POS-0045). From the
# repository root, after docker/build.sh node and PQZ_SET=<set> docker/build.sh verifier:
#   docker/e2e.sh            every stage: copy, deploy, chain, files, bundle (the modes, P4 ... P7, P10, P17, P19, P20),
#                            verdict (Task 7: the debits, Negatives 1-3, the gas rows)
#   E2E_STOP=<stage> docker/e2e.sh    stop after that stage (copy, deploy, chain, files, bundle), then tear down
#   PQZ_SET=<set> E2E_EVM=<lane>/smartcontracts/evm PQZ_PROVE=<pqz_prove of the set> docker/e2e.sh    at another set
# Never the live testnet: a fresh copy of its own (project pqzcopy, network 10.76.22.0/24, the proxy on 127.0.0.1:18545),
# refused when a pqzcopy container exists; the bundle under its own compose project. Every secret is made at run time in a
# `mktemp -d` directory under the git-ignored scratchpad/ (or E2E_TMPDIR); teardown on every exit removes only what this
# run started. Heavy steps
# (forge, the prover) go through scripts/capped; the containers carry their own memory limits. Full output in a git-ignored
# docker/runs/<date>-e2e.log. UNAUDITED.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
command -v cast >/dev/null 2>&1 || PATH=$HOME/.foundry/bin:$PATH
export PATH
SET=${PQZ_SET:-n2304-kmax4096}
export PQZ_SET="$SET"
STOP=${E2E_STOP:-}
CS=pqz-core/nethermind/chain
STOCK=nethermind/nethermind:2.2.0@sha256:5cc0061e6a317e9249e1e1f537a0a40a2036525c62f1cb250943432f4c000a38
# the throwaway helper container: the node image's runtime base, by its digest (review B-12; docker/e2e.py's HELPER)
HELPER=$(sed -n 's/^ARG BASE=//p' docker/scaas-node/Dockerfile)
mkdir -p docker/runs
LOG=docker/runs/$(date +%F)-e2e.log
say() { echo "[e2e] $*" | tee -a "$LOG"; }
fail() {
    say "FAIL $*"
    exit 1
}
[ -z "$(docker ps -aq --filter name=pqzcopy-)" ] || fail "a pqzcopy container exists: never a copy this run did not start"
for i in scaas/scaas-node:local "scaas/scaas-pqz-verifier:$SET"; do
    docker image inspect "$i" >/dev/null 2>&1 || fail "no image $i: docker/build.sh first"
done
# the run's directory: Nethermind refuses to start with less than 6.68 GB free under its data dir, so on the repository's
# own file system (git-ignored scratchpad/) unless E2E_TMPDIR names another (the system temp dir is often small)
mkdir -p "${E2E_TMPDIR:=$ROOT/scratchpad}"
T=$(mktemp -d -p "$E2E_TMPDIR" e2e.XXXXXX)
export E2E_DIR="$T" COPY="$T/copy"
COPY_UP=0 STANDIN=
teardown() {
    rc=$?
    trap - EXIT INT TERM
    say "teardown (rc $rc): only what this run started"
    [ -z "$STANDIN" ] || kill "$STANDIN" 2>/dev/null || true
    for p in scaasbundle-e2e scaasbundle-e2e-neg scaasbundle-e2e-second scaasbundle-e2e-seed scaasbundle-e2e-fee; do
        docker compose -p "$p" --env-file /dev/null -f docker/docker-compose.yml --profile node --profile verifier \
            down -v --timeout 20 >>"$LOG" 2>&1 || true
    done
    if [ "$COPY_UP" = 1 ]; then
        sh $CS/copy.sh down >>"$LOG" 2>&1 || true
        sh $CS/copy.sh wipe >>"$LOG" 2>&1 || true
    fi
    # this run's deploy book (git-ignored; keyed by DEPLOY_NAME in docker/e2e.py): the next copy has another block 0
    rm -f "${E2E_EVM:-smartcontracts/evm}"/deployments/local-dockerbundle-testnet.json \
        "${E2E_EVM:-smartcontracts/evm}"/deployments/local-dockerbundle-testnet.json.prev
    # the run's files belong to the containers' users: removed through a throwaway container
    docker run --rm --memory 64m --network none -v "$T:/t" "$HELPER" sh -c 'rm -rf /t/* /t/.[!.]* 2>/dev/null; true' \
        >>"$LOG" 2>&1 || true
    rmdir "$T" 2>/dev/null || say "left $T (not empty)"
    say "teardown done"
    exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM
py() { python3 -I docker/e2e.py "$@" 2>&1 | tee -a "$LOG"; }
capped_py() { scripts/capped python3 -I docker/e2e.py "$@" 2>&1 | tee -a "$LOG"; }
# a stage fails the run when its last line is not "<stage>: ok"
stage() {
    s=$1
    shift
    say "stage $s"
    "$@" >"$T/stage.out" 2>&1 || true
    cat "$T/stage.out"
    tail -n 1 "$T/stage.out" | grep -q "^\[e2e\] $s: ok$" || fail "stage $s"
}
say "start: set $SET, images $(docker image inspect -f '{{.Id}}' scaas/scaas-node:local | cut -c8-19) (node), $(docker image inspect -f '{{.Id}}' "scaas/scaas-pqz-verifier:$SET" | cut -c8-19) (verifier)"
# 1. the copy: copy.sh's own init (throwaway signer key), the stock genesis of controller call 5, the stock image
say "stage copy: copy.sh init in the run's directory"
sh $CS/copy.sh init >>"$LOG" 2>&1 || fail "copy.sh init"
stage genesis py genesis
COPY_UP=1
say "copy.sh up $STOCK genesis.e2e.json (signer, follower, proxy)"
sh $CS/copy.sh up "$STOCK" genesis.e2e.json >>"$LOG" 2>&1 || fail "copy.sh up"
stage wait-chain py wait-chain
[ "$STOP" != copy ] || exit 0
# 2. the deploy (forge, capped inside) and the run's chain state (the prover: capped)
stage deploy py deploy
[ "$STOP" != deploy ] || exit 0
stage chain capped_py chain
[ "$STOP" != chain ] || exit 0
# 3. the run-time files, the stand-in pull endpoint
stage files py files
[ "$STOP" != files ] || exit 0
python3 -I docker/e2e.py standin >>"$T/standin.out" 2>&1 &
STANDIN=$!
# 4-6. the modes and the run-time checks
stage bundle py bundle
[ "$STOP" != bundle ] || exit 0
# Task 7. the verdicts
stage verdict capped_py verdict
# the run's record lines (addresses, transaction hashes, image ids, gas rows, memory peaks; no key)
stage summary py summary
say "ok: every stage"
