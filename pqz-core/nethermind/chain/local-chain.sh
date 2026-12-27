#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The two long-lived local chains (owner 2026-12-17), over copy.sh and docker-compose.copy.yml (signer + follower + nginx).
# Their data stays between runs: a run ends with `stop`; nothing here wipes a chain or removes a volume.
#   scaas-testnet-pre            22780: the PQZ plugin's image and the SCaaS testnet's reset genesis: the dry run before a
#                                reset, the PRECOMPILE runs
#   scaas-testnet-noprecompile   22781: the stock pinned Nethermind, no engine.Pqz: the software path (ARCH-POS-0018),
#                                OFFCHAIN tokens, the service bundle
#   local-chain.sh <name> init              data directory, test-key signer, genesis (copy-genesis.py --chain), configs; once
#   local-chain.sh <name> up                start, then wait for a block; chain id and block 0 must be chain-uids.json's
#   local-chain.sh <name> stop              stop the containers (kept, data kept)
#   local-chain.sh <name> status            the containers and the head; read only
#   local-chain.sh <name> backup <label>    a stopped chain's data under a new label
#   local-chain.sh <name> restore <label>   a stopped chain back to that label (what a run added since is lost); same genesis:
#                                           test signatures of earlier runs may replay (no value stands on these chains)
#   local-chain.sh <name> url | port        the signer's RPC (no rate limit); the follower's through nginx on 127.0.0.1
#   local-chain.sh <name> dir               the data directory
# Env: SCAAS_CHAINS_DIR the parent of the data directories (default $HOME/scaas-chains; never inside a git work tree);
# LOCAL_CHAIN_IMAGE another plugin image for scaas-testnet-pre (its PQZ library must be this tree's: copy.sh image).
# Everything else (project, containers, network, port) is fixed below. A container, network, port or data directory that is
# not the chain's own stops the command by name before anything changes (test_local_chain.py). Memory: 2 x 1700 MB + 64 MB
# a chain; one chain at a time beside builds. The signer keys are public test keys: never expose these chains. Test only.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
die() {
    echo "[local-chain] FAIL $*" >&2
    exit 1
}
[ $# -ge 2 ] || die "usage: local-chain.sh <scaas-testnet-pre | scaas-testnet-noprecompile> <command> [label]"
NAME=$1 cmd=$2 label=${3:-}
case $NAME in
    scaas-testnet-pre)
        ID=22780 COPY_SUBNET=10.76.26 COPY_PORT=18780
        IMAGE=${LOCAL_CHAIN_IMAGE:-scaas/nethermind-pqz:2.2.0-taxcal-n2304-kmax4096}
        ;;
    scaas-testnet-noprecompile)
        ID=22781 COPY_SUBNET=10.76.27 COPY_PORT=18781
        IMAGE=$(sed -n 's/^ARG BASE=//p' "$HERE/../Dockerfile") # the pin the plugin's image is built on
        ;;
    *) die "CHAIN_UNKNOWN $NAME: scaas-testnet-pre or scaas-testnet-noprecompile only" ;;
esac
CHAINS=${SCAAS_CHAINS_DIR:-$HOME/scaas-chains}
case $CHAINS in
    /*) ;;
    *) die "CHAIN_DIR_RELATIVE $CHAINS" ;;
esac
CHAINS=$(realpath -m "$CHAINS") # as Docker reports a mount: no double or trailing slash
case $CHAINS in *[[:space:]]*) die "CHAIN_DIR_SPACE $CHAINS" ;; esac
COPY=$CHAINS/$NAME COPY_PROJECT=$NAME
export COPY COPY_PROJECT COPY_PORT COPY_SUBNET
URL=http://$COPY_SUBNET.10:8545
GENESIS=genesis.chain.json
copy() { sh "$HERE/copy.sh" "$@"; }

p=$CHAINS
while [ ! -d "$p" ]; do p=$(dirname "$p"); done
! git -C "$p" rev-parse --git-dir >/dev/null 2>&1 || die "CHAIN_DIR_IN_REPO $CHAINS: outside every git work tree"

# ours: every container of the project, or under one of its three names, or mounting its data, is the chain's own; its
# image's anonymous volumes (Nethermind's keystore, logs, nethermind_db) are no bind mount and not judged
ours() {
    for c in $(docker ps -aq --filter "label=com.docker.compose.project=$NAME") "$NAME-signer" "$NAME-follower" "$NAME-rpc" \
        $(docker ps -aq --filter "volume=$COPY/data-signer") $(docker ps -aq --filter "volume=$COPY/data-follower"); do
        x=$(docker container inspect -f '{{.Name}} {{index .Config.Labels "com.docker.compose.project"}} {{range .Mounts}}{{if eq .Type "bind"}}{{.Source}} {{end}}{{end}}' \
            "$c" 2>/dev/null) || continue
        set -- $x
        case $1 in "/$NAME-signer" | "/$NAME-follower" | "/$NAME-rpc") ;; *) die "CHAIN_CONTAINER_FOREIGN ${1#/}: not $NAME's" ;; esac
        [ "${2:-}" = "$NAME" ] || die "CHAIN_CONTAINER_FOREIGN ${1#/}: compose project ${2:-none}, not $NAME"
        n=${1#/}
        shift 2
        for m; do
            case $m in "$COPY"/*) ;; *) die "CHAIN_CONTAINER_FOREIGN $n: mounts a path outside $NAME's data directory" ;; esac
        done
    done
}
running() { [ -n "$(docker ps -q --filter "label=com.docker.compose.project=$NAME")" ]; }
# the subnet in no other docker network, the port free (or already this chain's)
free() {
    nets=$(docker network ls -q | while read -r n; do
        docker network inspect -f '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n"
    done)
    printf '%s\n' "$nets" | python3 -I -c '
import ipaddress, sys
own, net = ipaddress.ip_network(sys.argv[1] + ".0/24"), sys.argv[2] + "_net"
for name, *subs in (x.split() for x in sys.stdin if x.strip()):
    for s in map(ipaddress.ip_network, subs):
        if name == net and s != own or name != net and s.version == 4 and s.overlaps(own):
            sys.exit(f"[local-chain] FAIL CHAIN_SUBNET_TAKEN {own}: docker network {name} is {s}")' "$COPY_SUBNET" "$NAME" || exit 1
    running || python3 -I -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(f"[local-chain] FAIL CHAIN_PORT_TAKEN 127.0.0.1:{sys.argv[1]}: another process listens there")' "$COPY_PORT" || exit 1
}
made() { [ -f "$COPY/$GENESIS" ] || die "CHAIN_MISSING $COPY: local-chain.sh $NAME init first"; }
# the genesis hash of chain-uids.json's row, which the stored genesis and the running node must have
want() {
    python3 -I -c '
import json, sys
print(next(r["genesisHash"] for r in json.load(open(sys.argv[1]))["chains"] if r["key"] == sys.argv[2]))' \
        "$HERE/../../../smartcontracts/evm/chain-uids.json" "$NAME"
}
stopped() { ! running || die "CHAIN_RUNNING $NAME: stop it first"; }
rpc() {
    curl -s --max-time 5 -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$URL" |
        python3 -I -c '
import json, sys
r = json.load(sys.stdin)["result"]
print(r["hash"] if isinstance(r, dict) else int(r, 16))' 2>/dev/null
}
case $cmd in backup | restore) case $label in '' | *[!a-z0-9-]*) die "CHAIN_LABEL a label is [a-z0-9-]" ;; esac ;; esac
# one owner at a time: a command that changes the chain, or matrix.sh for its whole run, holds this lock
case $cmd in
    init | up | stop | backup | restore)
        mkdir -p "$CHAINS"
        exec 9>>"$COPY.lock"
        flock -n 9 || die "CHAIN_BUSY $NAME: a run (matrix.sh) or another command holds $COPY.lock"
        ;;
esac

case $cmd in
    init)
        [ ! -e "$COPY" ] || die "CHAIN_EXISTS $COPY: never overwritten; move it away by hand for a new chain"
        ours
        N=$COPY.partial # what a stopped init left holds no chain data
        rm -rf "$N"
        COPY=$N COPY_SIGNER_KEY=$(printf '0x%064x' "$ID") copy init >/dev/null
        rm -f "$N/genesis.stock.json" "$N/genesis.faithful.json" # copies of chain id 22779, not this chain's
        python3 -I "$HERE/copy-genesis.py" --chain "$NAME" "$N/$GENESIS"
        # the SCaaS testnet's own limits (block gas target, transaction size, RPC gas cap and timeout) in place of the copy's
        python3 -I - "$HERE/scaas-testnet/config.json" "$N/config.signer.json" "$N/config.follower.json" <<'PY'
import json, sys
live = json.load(open(sys.argv[1]))
for f in sys.argv[2:]:
    c = json.load(open(f))
    c["Blocks"]["TargetBlockGasLimit"] = live["Blocks"]["TargetBlockGasLimit"]
    c["TxPool"]["MaxTxSize"] = live["TxPool"]["MaxTxSize"]
    c["JsonRpc"] |= {k: live["JsonRpc"][k] for k in ("GasCap", "Timeout", "MaxRequestBodySize")}
    json.dump(c, open(f, "w"), indent=2)
PY
        mv "$N" "$COPY"
        echo "[local-chain] $NAME: chain id $ID, data $COPY, genesis $(want)"
        ;;
    up)
        made
        [ -d "$COPY/data-signer" ] && [ -d "$COPY/data-follower" ] || die "CHAIN_DATA_MISSING $COPY: a restore was cut; restore again"
        ours
        free
        docker image inspect "$IMAGE" >/dev/null 2>&1 || die "CHAIN_IMAGE_MISSING $IMAGE"
        [ "$ID" != 22780 ] || copy image "$IMAGE" n2304-kmax4096
        W=$(want)
        python3 -I "$HERE/genesis-hash.py" "$COPY/$GENESIS" | grep -qx "genesisHash $W" ||
            die "CHAIN_GENESIS_CHANGED $COPY/$GENESIS is not chain-uids.json's $W (a new genesis is a new chain: NET-ALL-0025)"
        copy up "$IMAGE" "$GENESIS"
        for i in $(seq 120); do
            [ "$(rpc eth_blockNumber '[]' || echo 0)" -ge 1 ] && break
            [ "$i" -lt 120 ] || die "no block in 120 s"
            sleep 1
        done
        c=$(rpc eth_chainId '[]') g=$(rpc eth_getBlockByNumber '["0x0",false]')
        [ "$c $g" = "$ID $W" ] || die "CHAIN_OTHER the node answers chain $c, block 0 $g; expected $ID, $W"
        echo "[local-chain] $NAME up: chain $c, $URL, follower on 127.0.0.1:$COPY_PORT, image $IMAGE"
        ;;
    stop)
        ours
        copy stop
        ;;
    status)
        docker ps -a --filter "label=com.docker.compose.project=$NAME" --format '{{.Names}} {{.Image}} {{.Status}}'
        echo "[local-chain] $NAME: head $(rpc eth_blockNumber '[]' || echo 'no answer'), last restored $(cat "$COPY/restored" 2>/dev/null || echo none)"
        ;;
    backup)
        made
        ours
        stopped
        [ ! -e "$COPY/bak-$label" ] || die "CHAIN_BACKUP_EXISTS $label: never overwritten"
        copy backup "$label"
        ;;
    restore)
        made
        ours
        stopped
        [ -d "$COPY/bak-$label/data-signer" ] || die "CHAIN_BACKUP_MISSING $label"
        copy restore "$label"
        echo "$label" >"$COPY/restored"
        ;;
    url) echo "$URL" ;;
    port) echo "$COPY_PORT" ;;
    dir) echo "$COPY" ;;
    *) die "CHAIN_COMMAND $cmd: init, up, stop, status, backup, restore, url, port or dir (no wipe, no down)" ;;
esac
