#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The contract toolchain round (ARCH-POS-30 Change (2): solc 0.8.38, Foundry 1.9.0, OpenZeppelin v5.7.0, forge-std
# v1.17.0): every forge directory at one PQZ set, from smartcontracts/evm:
#   runs/2026-11-29-evm-toolchain-matrix.sh <set> [dir ...]     (default: top, every test/<dir>, modules)
# Each directory is its own compile set (FOUNDRY_TEST / FOUNDRY_SCRIPT = test/<dir>, out/m-<dir>, cache/m-<dir>), in the
# set's lane (script/pqz/at-set.sh <set>: the work tree's src/pqz/PqzSet.sol is never written; one lane per set, so the
# four sets run side by side). `top` is test/*.t.sol, `modules` is at-set.sh <set> modules. forge must be 1.9.0 on PATH
# (FOUNDRY_SOLC may name a local solc 0.8.38). Logs: <worktree>/scratchpad/evm-toolchain/<set>/<dir>.log (git-ignored),
# last line rc=<n>; a directory whose log ends rc=0 at the same tree is skipped (FORCE=1 reruns). Progress on stdout.
set -uo pipefail
S=${1:?set}
shift
EVM=$(cd "$(dirname "$0")/.." && pwd)
W=$(cd "$EVM/../.." && pwd)
cd "$EVM" || exit 2
forge --version | head -n 1 | grep -q 'Version: 1\.9\.0' || {
    echo "matrix: forge 1.9.0 not first on PATH" >&2
    exit 2
}
DIRS=${*:-top account as confidential factory fork gas governance hedera liquidity merge metatx p6f pqchat pqvault pqz pqzh
    research ua v2 wallet wrap zether modules}
L=$W/scratchpad/evm-toolchain/$S
mkdir -p "$L"
TREE=$(git rev-parse HEAD)+$(git diff HEAD -- . ../vectors ../../pqz-core/params/sets ../../scripts/vendor.sh | sha256sum | cut -c1-12)
bad=
for d in $DIRS; do
    f=$L/$d.log
    if [ -z "${FORCE:-}" ] && [ -f "$f" ] && head -n 1 "$f" | grep -qF "$TREE" && tail -n 1 "$f" | grep -qx 'rc=0'; then
        echo "skip $S $d (done at $TREE)"
        continue
    fi
    echo "start $S $d $(date +%T)"
    {
        echo "# $S $d at $TREE"
        case $d in
            modules) sh script/pqz/at-set.sh "$S" modules -j 1 ;;
            top)
                # the lane copies the work tree, so the top-level tests go into a temporary test directory first
                rm -rf "test-m-top-$S" && mkdir "test-m-top-$S" && cp test/*.t.sol "test-m-top-$S"/ &&
                    FOUNDRY_TEST="test-m-top-$S" FOUNDRY_SCRIPT="test-m-top-$S" FOUNDRY_OUT=out/m-top FOUNDRY_CACHE_PATH=cache/m-top \
                        sh script/pqz/at-set.sh "$S" test -j 1
                ;;
            *)
                FOUNDRY_TEST=test/$d FOUNDRY_SCRIPT=test/$d FOUNDRY_OUT=out/m-$d FOUNDRY_CACHE_PATH=cache/m-$d \
                    sh script/pqz/at-set.sh "$S" test -j 1
                ;;
        esac
        echo "rc=$?"
    } >"$f" 2>&1
    [ "$d" != top ] || rm -rf "test-m-top-$S"
    r=$(tail -n 1 "$f")
    c=$(grep -E '^Ran [0-9]+ test suites' "$f" | tail -n 1)
    echo "done $S $d $r $(date +%T) ${c:-}"
    [ "$r" = rc=0 ] || bad="$bad $d"
done
[ -z "$bad" ] || {
    echo "FAIL $S:$bad"
    exit 1
}
echo "ok $S"
