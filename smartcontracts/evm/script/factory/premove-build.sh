#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pre-move factory for test/v2/FactoryPreMove.t.sol (public wraps plan, Task A1, controller call 7; PWR-0018
# obligation 1): OpenFactory as it was before the creation engine and the release checks moved into OpenFactoryLib.
#   smartcontracts/evm/script/factory/premove-build.sh [<evm project root>]   (default: this work tree's smartcontracts/evm)
# Three sources are taken at the commit PRE, read with `git show` from the repository this script sits in (a lane of
# script/pqz/lanes.sh is no checkout): OpenFactory.sol, OpenFactoryLib.sol, IOpenFactory.sol. Every other source is the
# project root's own, so a later change elsewhere moves both factories alike. Built in a temporary directory with the
# project's foundry.toml and lib/, the library linked at the fixed address LIB (the test etches it there), outside
# `forge build src` and the size gate. Written to <project root>/cache/test-fixtures/premove/premove.json (git-ignored,
# inside fs_permissions): the commit, LIB, the library's init code, the linked factory's init code. The test fails by
# name when the file is missing or names another commit. Re-anchoring PRE is the controller's (controller call 7).
# PRE is a commit of branch public-wraps-build: the branch merges by a merge commit only, never a squash or a rebase, or
# PRE becomes unreachable and every run that reaches test/v2 stops (review D-6).
# UNAUDITED tooling.
set -eu
PRE=de29418f10ae2a47d35cbbd2c48d8ca28dda7dd9
LIB=0xb8Da8Ec5665a6bF18f021583A73f0f9A03366DaE # address(uint160(uint256(keccak256("scaas.premove.OpenFactoryLib"))))
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
P=$(cd "${1:-$HERE/../..}" && pwd)
OUT=$P/cache/test-fixtures/premove
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/src"
cp -R "$P/src/." "$T/src/"
for f in OpenFactory OpenFactoryLib IOpenFactory; do
    git -C "$HERE" show "$PRE:smartcontracts/evm/src/factory/$f.sol" >"$T/src/factory/$f.sol"
done
cp "$P/foundry.toml" "$T/foundry.toml"
ln -s "$P/lib" "$T/lib"
echo "[premove] building OpenFactory at $(echo "$PRE" | cut -c1-9) (the factory's three sources; the rest the project's)"
(
    cd "$T"
    unset FOUNDRY_OUT FOUNDRY_CACHE_PATH FOUNDRY_TEST FOUNDRY_SCRIPT FOUNDRY_SRC
    if [ -n "${CAPPED_SCOPE:-}" ]; then
        forge build src/factory/OpenFactory.sol --libraries "src/factory/OpenFactoryLib.sol:OpenFactoryLib:$LIB" </dev/null
    else
        "$ROOT/scripts/capped" forge build src/factory/OpenFactory.sol \
            --libraries "src/factory/OpenFactoryLib.sol:OpenFactoryLib:$LIB" </dev/null
    fi
) >"$T/build.log" 2>&1 || {
    tail -n 20 "$T/build.log" >&2
    echo "[premove] FAIL: the pre-move factory does not build against this tree (re-anchor: controller call 7)" >&2
    exit 1
}
mkdir -p "$OUT"
python3 -I - "$T/out" "$OUT/premove.json" "$PRE" "$LIB" <<'EOF'
import json, sys
out, dst, pre, lib = sys.argv[1:]
art = lambda n: json.load(open(f"{out}/{n}.sol/{n}.json"))
f, l = art("OpenFactory"), art("OpenFactoryLib")
code = f["bytecode"]["object"]
if f["bytecode"].get("linkReferences") or "__$" in code:
    sys.exit("[premove] FAIL: the factory's init code is not linked")
json.dump({"commit": pre, "lib": lib, "libInit": l["bytecode"]["object"], "factoryInit": code}, open(dst, "w"))
EOF
echo "[premove] ok: ${OUT#"$P"/}/premove.json"
