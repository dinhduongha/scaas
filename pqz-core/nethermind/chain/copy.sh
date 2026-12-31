#!/bin/sh
# P6f D10 (as adapted, see README §Copy): the throwaway copy of the SCaaS testnet under $COPY (default <repo>/scratchpad/
# p6f-copy, git-ignored). The live directory ~dockers/mba-chain-nethermind is never read here: the copy is a
# replica — the live chainspec's parameters (Nethermind.Pqz.Test/chainspecs/genesis-scaas-testnet.json, the live params,
# engine and genesis header) with a throwaway signer key, whose history the stock image produces first.
#   copy.sh init                       fresh key, password, genesis.stock.json, configs; empty data dirs
#   copy.sh image <image> <set>        refuse an image that is missing or whose PQZ library (its label) is not this tree's
#                                      reviewed one of the set (SelfTest.cs): its proofSystemIds may differ, and the node then
#                                      refuses the genesis. Read only, no container: what a script runs before it builds a copy
#   copy.sh up <image> <genesis file>  start signer + follower + rpc (detached)
#   copy.sh stop                       stop the containers, kept as they are (local-chain.sh)
#   copy.sh down                       stop and remove the containers (data kept)
#   copy.sh patch <engine.json> <ts>   genesis.pqz.json = genesis.stock.json + engine.Pqz (first timestamp ts); refuses an
#                                      engine file with a row marked provisional (PQ_PROVISIONAL_ROW): genesis0 takes one
#   copy.sh genesis0 <engine.json>     genesis.pqz0.json: engine.Pqz from block 0 + --testnet-reset, from the faithful
#                                      replica (the SCaaS testnet reset of Task 10, owner 2026-10-15)
#   copy.sh backup <label> | restore <label>   data dirs + chainspecs + configs, through alpine:3 (cp -a)
#   copy.sh wipe                       empty both data dirs (through alpine:3: the files belong to the container user)
#   copy.sh rpc <method> [params-json] JSON-RPC to the follower through nginx
#   copy.sh signer-rpc <method> [params-json]  JSON-RPC to the signer inside the network (curl container)
#   copy.sh chain-profile <genesis file> <rpc> <out>   the run-time test chain profile (fndsa-precompile FP-9; pool L2 plan U5): keyed to
#                                      the node's chain id and block-zero hash, the five PQ addresses each with the timestamp of
#                                      the first engine.Pqz schedule that prices it (its activation); written outside the repo
# Env (pool L2 plan Task 28, 2026-12-17: two copies side by side): COPY the data directory, COPY_PROJECT the compose project
# and container prefix (pqzcopy), COPY_PORT the RPC port on 127.0.0.1 (18545), COPY_SUBNET the network's first three
# octets (10.76.22: signer .10, follower .11, rpc .12). A second copy takes its own four values. COPY_SIGNER_KEY: init takes
# this test key in place of a fresh one (local-chain.sh, whose genesis is fixed); never a key with value.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
COPY=${COPY:-$ROOT/scratchpad/p6f-copy}
COPY_PROJECT=${COPY_PROJECT:-pqzcopy}
COPY_PORT=${COPY_PORT:-18545}
COPY_SUBNET=${COPY_SUBNET:-10.76.22}
export COPY COPY_PROJECT COPY_PORT COPY_SUBNET
DC="docker compose -p $COPY_PROJECT -f $HERE/docker-compose.copy.yml"
A="docker run --rm --memory 256m -v $COPY:/c alpine:3"
cmd=${1:?command}
shift
case $cmd in
    init)
        [ -z "$(docker ps -q --filter "name=$COPY_PROJECT-")" ] || {
            echo "copy containers running: copy.sh down first"
            exit 1
        }
        mkdir -p "$COPY"
        [ -d "$COPY/data-signer" ] && $A sh -c 'rm -rf /c/data-signer /c/data-follower /c/keystore'
        mkdir -p "$COPY/data-signer" "$COPY/data-follower" "$COPY/keystore"
        PW=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
        printf '%s' "$PW" >"$COPY/password.txt"
        PK=${COPY_SIGNER_KEY:-}
        [ -n "$PK" ] || cast wallet new --json >"$COPY/signer.json"
        [ -n "$PK" ] || PK=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d["data"] if "data" in d else d)[0]["private_key"])' "$COPY/signer.json")
        ADDR=$(cast wallet address --private-key "$PK")
        cast wallet import signer --private-key "$PK" --keystore-dir "$COPY/keystore" --unsafe-password "$PW" >/dev/null
        LOW=$(echo "$ADDR" | tr 'A-F' 'a-f' | sed 's/^0x//')
        python3 -I - "$COPY/keystore/signer" "$COPY/keystore/UTC--2026-10-15T00-00-00.000000000Z--$LOW" "$LOW" <<'PY'
import json, sys, os
k = json.load(open(sys.argv[1])); k["address"] = sys.argv[3]
json.dump(k, open(sys.argv[2], "w")); os.remove(sys.argv[1])
PY
        PUB=$(cast wallet public-key --private-key "$PK" | sed 's/^0x//')
        # the genesis step (copy-genesis.py: tested alone; refuses a source holding the fndsaMulti placeholder, spec §9 item 21)
        python3 -I "$HERE/copy-genesis.py" "$HERE/../Nethermind.Pqz.Test/chainspecs/genesis-scaas-testnet.json" "$COPY/genesis.stock.json" "$LOW" "$COPY/genesis.faithful.json"
        sed "s/@SIGNER@/$ADDR/g" "$HERE/config.signer.json" >"$COPY/config.signer.json"
        sed "s/@ENODE@/$PUB/g; s/10\.76\.22\./$COPY_SUBNET./g" "$HERE/config.follower.json" >"$COPY/config.follower.json"
        echo "copy at $COPY: signer $ADDR (a throwaway or test key), enode $PUB"
        ;;
    image)
        WANT=$(sed -n 's/.*Set = "'"$2"'",.*ExpectedLibrarySha256 = "\([0-9a-f]\{64\}\)";.*/\1/p' "$HERE/../Nethermind.Pqz/SelfTest.cs")
        [ ${#WANT} = 64 ] || { echo "COPY_SET_UNKNOWN $2: no ExpectedLibrarySha256 in SelfTest.cs" >&2 && exit 1; }
        HINT="build one: PQZ_SET=$2 scripts/capped pqz-core/nethermind/build-image.sh <label>"
        GOT=$(docker image inspect "$1" --format '{{index .Config.Labels "scaas.pqz.ffi.sha256"}}' 2>/dev/null) ||
            { echo "COPY_IMAGE_MISSING $1; $HINT" >&2 && exit 1; }
        [ "$GOT" = "$WANT" ] ||
            { echo "COPY_IMAGE_STALE $1: PQZ library ${GOT:-none}, this tree's of $2 is $WANT; $HINT" >&2 && exit 1; }
        ;;
    up)
        sed "s/10\.76\.22\./$COPY_SUBNET./g" "$HERE/nginx-rpc.conf" >"$COPY/nginx-rpc.conf"
        export COPY_NGINX="$COPY/nginx-rpc.conf"
        # signer first, then the follower (configs set Network.FilterPeersByRecentIp false: with the default the signer
        # dropped a restarted follower's reconnects from the same IP for minutes, seen on the copy 2026-10-15)
        IMAGE=$1 GENESIS=$2 $DC up -d signer && sleep 20 && IMAGE=$1 GENESIS=$2 $DC up -d
        ;;
    stop)
        IMAGE=x GENESIS=x $DC stop --timeout 60
        ;;
    down)
        IMAGE=x GENESIS=x $DC down --timeout 60
        ;;
    patch)
        python3 -I "$HERE/patch-chainspec.py" "$COPY/genesis.stock.json" "$1" "$2" "$COPY/genesis.pqz.json"
        ;;
    genesis0)
        python3 -I "$HERE/patch-chainspec.py" "$COPY/genesis.faithful.json" "$1" 0 "$COPY/genesis.pqz0.json" --testnet-reset
        ;;
    backup)
        # under the label only when complete
        $A sh -c "rm -rf /c/bak-$1.partial && mkdir /c/bak-$1.partial &&
            cp -a /c/data-signer /c/data-follower /c/genesis.*.json /c/config.*.json /c/bak-$1.partial/ &&
            rm -rf /c/bak-$1 && mv /c/bak-$1.partial /c/bak-$1 && du -s /c/data-signer /c/bak-$1/data-signer"
        ;;
    restore)
        # the current data stays until the copy is complete (room for both); both directories go before one comes in, so a
        # cut between the renames leaves one missing, never a mix
        $A sh -c "test -d /c/bak-$1 && rm -rf /c/new.partial /c/old.partial && mkdir /c/new.partial /c/old.partial &&
            cp -a /c/bak-$1/data-signer /c/bak-$1/data-follower /c/new.partial/ &&
            for d in data-signer data-follower; do [ ! -e /c/\$d ] || mv /c/\$d /c/old.partial/ || exit 1; done &&
            mv /c/new.partial/data-signer /c/new.partial/data-follower /c/ && rm -rf /c/new.partial /c/old.partial && du -s /c/data-signer"
        ;;
    wipe)
        $A sh -c 'rm -rf /c/data-signer/* /c/data-follower/*'
        ;;
    rpc)
        curl -s -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" http://127.0.0.1:$COPY_PORT
        echo
        ;;
    signer-rpc)
        docker run --rm --memory 64m --network "${COPY_PROJECT}_net" curlimages/curl:8.21.0 -s -H 'content-type: application/json' \
            --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "http://$COPY_SUBNET.10:8545"
        echo
        ;;
    chain-profile)
        G0=$(curl -s -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x0",false]}' "$2")
        python3 -I - "$1" "$G0" "$3" <<'PY'
import json, sys
g, b0, out = json.load(open(sys.argv[1])), json.loads(sys.argv[2])["result"], sys.argv[3]
own = {"mldsa44": 0x5CAA0012, "mldsa65": 0x5CAA0013, "mldsa87": 0x5CAA0014, "fndsa512": 0x5CAA0015, "fndsa1024": 0x5CAA0016}
listed = {}
for s in sorted(g["engine"]["Pqz"]["schedules"], key=lambda s: int(str(s["timestamp"]), 0)):
    for name, a in own.items():
        if name + "Gas" in s and name not in listed:
            listed[name] = {"address": f"0x{a:040x}", "activation": int(str(s["timestamp"]), 0)}
p = {"chainId": int(g["params"]["chainId"], 0), "genesisHash": b0["hash"], "keepsOwnPrecompiles": True, "ownPrecompiles": listed}
json.dump(p, open(out, "w"))
print(f"profile {out}: chain {p['chainId']}, block 0 {b0['hash'][:18]}..., {', '.join(sorted(listed)) or 'none'}")
PY
        ;;
    *)
        echo "unknown command $cmd"
        exit 2
        ;;
esac
