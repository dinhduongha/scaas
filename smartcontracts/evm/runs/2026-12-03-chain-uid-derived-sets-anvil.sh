#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# chain-uid-derived code review 2026-12-03, rows A-1 and A-5: deploy.sh evm's previous-book rule (deploybook.py set-prev) and
# the two deploy sets under the derived chain_uid, on one throwaway anvil:
#   (old)   the book under the chain's key carries the raw block 0 hash as chainUid (the word before NET-ALL-22): a set
#           deploy is refused BOOK_SET_CHAIN before anything is sent (deployer nonce 0), the book untouched
#   (prev)  no book, that raw-word book already set aside as <book>.prev (the file the set merge reads after the
#           broadcast; re-review R1-1): refused the same way, nothing sent
#   (other) the book is another chain's: mldsa-off deploys, one line says its sets are not merged, the file stays in .prev
#   (sets)  mldsa-on on the same chain: the book holds both sets, mldsa-off on top, chainUid the derived word
# From smartcontracts/evm, under scripts/capped:
#   ../../scripts/capped bash runs/2026-12-03-chain-uid-derived-sets-anvil.sh
# Output: short lines; deploy.sh's output in 2026-12-03-chain-uid-derived-sets-anvil-<case>.log beside this file (git-ignored).
set -u
command -v anvil >/dev/null || PATH=$HOME/.foundry/bin:$PATH
HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-18657} RPC=http://127.0.0.1:${PORT:-18657}
D0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil's well-known dev key 0
S=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
K=local-cuidsets-testnet J=deployments/local-cuidsets-testnet.json
say() { echo "[sets-anvil] $*"; }
anvil --chain-id 31337 --hardfork amsterdam --gas-limit 200000000 --code-size-limit 131072 --port "$PORT" >/dev/null 2>&1 &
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
G0=$(cast block 0 --field hash --rpc-url "$RPC")
UID0=$(python3 -I script/deploybook.py chain-uid "$G0" 31337)
say "anvil up: block 0 $G0, chain_uid $UID0"
dep() { # dep <case> [VAR=value ...]: one deploy.sh run, its lines into the case's log
    env PRIVATE_KEY=$D0 DEPLOY_NAME=$K TX_GAS_CAP=16777216 CHAIN_CODE_LIMIT=131072 RELEASES_WRITE=true NOTICE_PERIOD=0 VERIFY_TARGET=local \
        RELEASES_JSON=deployments/$K-releases.json DEPLOY_LOG="$HERE/2026-12-03-chain-uid-derived-sets-anvil-$1-forge.log" \
        "${@:2}" ../scripts/deploy.sh evm "$RPC" >"$HERE/2026-12-03-chain-uid-derived-sets-anvil-$1.log" 2>&1
}
book() { # book <chainUid>: a previous book under the chain's key with one set
    python3 -I -c 'import json, sys
json.dump({"key": sys.argv[1], "name": "x", "chainId": 31337, "chainUid": sys.argv[2], "network": "testnet",
           "sets": {"mldsa-on": {"set": "mldsa-on"}}}, open(sys.argv[3], "w"), indent=2)' "$K" "$1" "$J"
}
bad=0
rm -f "$J" "$J.prev" deployments/$K-releases.json deployments/$K-mldsa-on-releases.json

book "$G0"
before=$(sha256sum <"$J")
say "old: start (a set deploy beside this chain's book under the raw block 0 hash)"
dep old DEPLOY_SET=mldsa-off MLDSA_PRECOMPILE=off DEPLOY_SALT="$(cast keccak scaas.deploy.cuidsets.off)"
rc=$?
L=$HERE/2026-12-03-chain-uid-derived-sets-anvil-old.log
n=$(cast nonce --rpc-url "$RPC" $S)
ok=$([ "$rc" != 0 ] && grep -q 'BOOK_SET_CHAIN' "$L" && grep -q 'refused, nothing sent' "$L" && [ "$n" = 0 ] &&
    [ "$(sha256sum <"$J")" = "$before" ] && [ ! -e "$J.prev" ] && echo ok || echo FAIL)
say "old $ok: rc $rc, deployer nonce $n, $(grep -m1 BOOK_SET_CHAIN "$L" | cut -c1-150)"
[ "$ok" = ok ] || bad=1

rm -f "$J"
book "$G0"
mv "$J" "$J.prev"
say "prev: start (a set deploy with no book, the raw-word book already set aside as .prev: the file the merge reads)"
dep prev DEPLOY_SET=mldsa-off MLDSA_PRECOMPILE=off DEPLOY_SALT="$(cast keccak scaas.deploy.cuidsets.off)"
rc=$?
L=$HERE/2026-12-03-chain-uid-derived-sets-anvil-prev.log
n=$(cast nonce --rpc-url "$RPC" $S)
ok=$([ "$rc" != 0 ] && grep -q 'BOOK_SET_CHAIN' "$L" && grep -q 'refused, nothing sent' "$L" && [ "$n" = 0 ] &&
    [ ! -e "$J" ] && [ "$(sha256sum <"$J.prev")" = "$before" ] && echo ok || echo FAIL)
say "prev $ok: rc $rc, deployer nonce $n, $(grep -m1 'refused, nothing sent' "$L" | cut -c1-150)"
[ "$ok" = ok ] || bad=1
rm -f "$J" "$J.prev"

book "0x$(printf '01%.0s' $(seq 32))"
say "other: start (mldsa-off beside another chain's book; a full deploy, minutes)"
dep other DEPLOY_SET=mldsa-off MLDSA_PRECOMPILE=off DEPLOY_SALT="$(cast keccak scaas.deploy.cuidsets.off)"
rc=$?
L=$HERE/2026-12-03-chain-uid-derived-sets-anvil-other.log
b=$(python3 -I -c 'import json, sys
b, p = json.load(open(sys.argv[1])), json.load(open(sys.argv[1] + ".prev"))
ok = sorted(b["sets"]) == ["mldsa-off"] and b["chainUid"] == sys.argv[2] and p["chainUid"] == "0x" + "01" * 32
print("book ok" if ok else "book BAD", sorted(b["sets"]), b["chainUid"][:10])' "$J" "$UID0" 2>&1)
t=$(sed -n 's/^\[deploy\] ok \([0-9]*\) txs.*/\1/p' "$L")
ok=$([ "$rc" = 0 ] && grep -q "another chain's" "$L" && case $b in "book ok"*) true ;; *) false ;; esac && echo ok || echo FAIL)
say "other $ok: rc $rc, ${t:-?} txs, $b, $(grep -m1 "another chain's" "$L" | cut -c1-150)"
[ "$ok" = ok ] || bad=1

say "sets: start (mldsa-on on the same chain; a full deploy, minutes)"
dep sets DEPLOY_SET=mldsa-on MLDSA_PRECOMPILE=on DEPLOY_SALT="$(cast keccak scaas.deploy.cuidsets.on)" \
    RELEASES_JSON=deployments/$K-mldsa-on-releases.json
rc=$?
L=$HERE/2026-12-03-chain-uid-derived-sets-anvil-sets.log
b=$(python3 -I -c 'import json, sys
b = json.load(open(sys.argv[1])); s = b["sets"]
ok = (sorted(s) == ["mldsa-off", "mldsa-on"] and b["default_set"] == "mldsa-off" and b["chainUid"] == sys.argv[2]
      and b["ua_registry"] == s["mldsa-off"]["ua_registry"] and s["mldsa-on"]["ua_registry"] != s["mldsa-off"]["ua_registry"]
      and s["mldsa-on"]["releases_json"].endswith("mldsa-on-releases.json") and s["mldsa-off"]["mldsa_precompile"] == "off")
print("book ok" if ok else "book BAD", sorted(s), "default", b["default_set"], b["chainUid"][:10])' "$J" "$UID0" 2>&1)
t=$(sed -n 's/^\[deploy\] ok \([0-9]*\) txs.*/\1/p' "$L")
u=$(cast call --rpc-url "$RPC" "$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["sets"]["mldsa-on"]["ua_registry"])' "$J" 2>/dev/null)" 'chainUid()(bytes32)' 2>/dev/null)
ok=$([ "$rc" = 0 ] && [ ! -e "$J.prev" ] && [ "$u" = "$UID0" ] && case $b in "book ok"*) true ;; *) false ;; esac && echo ok || echo FAIL)
say "sets $ok: rc $rc, ${t:-?} txs, $b, the mldsa-on registry's chainUid() ${u:0:10}"
[ "$ok" = ok ] || bad=1
say "done: $([ $bad = 0 ] && echo ok || echo FAIL)"
exit $bad
