#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# public-wraps-build's gates after merging dev (0a3fbe9b2) and the PQZ L2 head (66e53bdaa) into the branch for Part B (owner
# ruling 2026-12-20; plan item 3 (d): what this tree adds to the pool branches is Part A, a non-PQZ contract change:
# OpenFactory / OpenFactoryLib, so AGENTS.md "Smart contracts" for such a change): every forge directory at the
# default set (one directory per capped call; test/research has its own runner; test/v2 after premove-build.sh writes
# FactoryPreMove's fixture), the top-level tests, `test/modules` with its pre-split side, the UA gas pins (--isolate), the
# other three sets (`at-set.sh others sensitive`, then `at-set.sh others modules`, no outer capped) and the size gate.
# The full matrix (--clean, every directory at every set) runs on CI. Copied from runs/2026-12-07-public-wraps-merge-dev-gates.sh;
# the size step reads the release build (script/release.sh, controller call 21 of the PQZ L2 plan), as CI's gate does.
# From the worktree root:
#   runs/2026-12-20-public-wraps-merge-pools-gates.sh --list
#   runs/2026-12-20-public-wraps-merge-pools-gates.sh [--force] <step>...
# Each step writes runs/2026-12-20-public-wraps-merge-pools-gates-<step>.log (git-ignored; first line `# <step> at commit <sha>`,
# last `rc=<n>`) and, on a clean tree, one row `step | commit | rc | counts` of 2026-12-20-public-wraps-merge-pools-summary.txt.
# A step done (rc=0) at the same commit on a clean tree is skipped unless --force. Heavy steps through scripts/capped, in
# the foreground, one at a time, at capped's default settings.
set -uo pipefail
W=$(git rev-parse --show-toplevel)
cd "$W" || exit 2
R=runs
SUMMARY=$R/2026-12-20-public-wraps-merge-pools-summary.txt
TOOLS="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)/scratchpad/tools"
export PATH="$TOOLS/bin:$HOME/.foundry/bin:$PATH"
cap="$W/scripts/capped"
# one fixed capped slot for this work tree in this round (the controller's brief); CAPPED_SLOT from the caller wins
export CAPPED_SLOT=${CAPPED_SLOT:-1}
DIRS="account as common confidential factory fork gas gas8037 governance hedera liquidity merge metatx p6f pqchat pqvault pqz
  pqzh ua v2 wallet wrap zether"
fdir() { echo "FOUNDRY_TEST=test/$1 FOUNDRY_SCRIPT=test/$1 $cap forge test -j 1"; }
STEPS=(
    "forge-top|smartcontracts/evm|rm -rf test-s-top && mkdir test-s-top && cp test/*.t.sol test-s-top/ && FOUNDRY_TEST=test-s-top FOUNDRY_SCRIPT=test-s-top $cap forge test -j 1; r=\$?; rm -rf test-s-top; exit \$r"
    "forge-modules|smartcontracts/evm|PYTHONPATH=$W/pqz-core/nethermind/chain python3 script/modules/legacy_artifacts.py build && $(fdir modules)"
    "sets-sensitive|smartcontracts/evm|sh script/pqz/at-set.sh others sensitive"
    "sets-modules|smartcontracts/evm|sh script/pqz/at-set.sh others modules"
    "uagas|smartcontracts/evm|FOUNDRY_TEST=test/ua FOUNDRY_SCRIPT=test/ua $cap forge test -j 1 --isolate --match-path 'test/ua/{UAGas,UARegistryGroups}.t.sol'"
    "size|smartcontracts/evm|python3 ../../scripts/size_gate.py --self-test && T=\$(mktemp -d); $cap script/release.sh forge build src --sizes --json >\"\$T\"/sizes.json && FOUNDRY_OUT=out/release python3 ../../scripts/size_gate.py \"\$T\"/sizes.json size-baseline; r=\$?; rm -rf \"\$T\"; exit \$r"
)
# `others` starts a lane only with LANES_LANE_GB + LANES_RESERVE_GB (10 GB) available; with less (other jobs on the
# machine) the three sets run one at a time, each its own step, the same scope
for s in n2048-kmax1024 n2560-kmax16384 n2816-kmax65536; do
    STEPS+=("sets-sensitive-$s|smartcontracts/evm|sh script/pqz/at-set.sh $s sensitive")
    STEPS+=("sets-modules-$s|smartcontracts/evm|sh script/pqz/at-set.sh $s modules")
done
for d in $DIRS; do
    pre=
    [[ $d == v2 ]] && pre="sh script/factory/premove-build.sh && "
    STEPS+=("forge-$d|smartcontracts/evm|$pre$(fdir "$d")")
done
cmd_of() {
    local s
    for s in "${STEPS[@]}"; do [[ ${s%%|*} == "$1" ]] && {
        echo "$s"
        return 0
    }; done
    return 1
}
[[ ${1:-} == --list ]] && {
    for s in "${STEPS[@]}"; do echo "${s%%|*}"; done
    exit 0
}
FORCE=
[[ ${1:-} == --force ]] && {
    FORCE=1
    shift
}
[[ $# -ge 1 ]] || {
    echo "usage: $0 [--list] [--force] <step>..."
    exit 2
}
for s in "$@"; do cmd_of "$s" >/dev/null || {
    echo "[G] no such step: $s (--list)" >&2
    exit 2
}; done
sha=$(git rev-parse --short=9 HEAD)
X=":!$SUMMARY"
clean() { git diff --quiet HEAD -- . "$X" && git diff --quiet --cached HEAD -- . "$X"; }

counts() { # the test counts of a log, by runner (the pqchat-core plan's runner's)
    awk '/^test result:/ { for (i = 1; i <= NF; i++) { if ($(i+1) ~ /^passed/) p += $i; if ($(i+1) ~ /^failed/) f += $i; if ($(i+1) ~ /^ignored/) g += $i }; n++ }
       /^Ran [0-9]+ test suites?/ { for (i = 1; i <= NF; i++) { if ($(i+1) == "tests" && $(i+2) == "passed,") fp += $i; if ($(i+1) == "failed,") ff += $i }; fn++ }
       /^(# |ℹ )pass / { np += $3; nn++ } /^(# |ℹ )fail / { nf += $3 }
       /size gate: / || /^check: / || /mutants, .* killed/ || /^ok [0-9]+\/[0-9]+$/ || /^Ran [0-9]+ tests? in/ || /^(OK|FAILED)( |$)/ ||
       /^(ok|FAIL) *\t/ || /(Passed|Failed)!  - / || /tests passed, [0-9]+ tests? failed out of/ || /All tests passed!|Some tests failed/ || /^(C smoke|asan smoke|format check) ok$/ || /^paths: / || /^ok smartcontracts\// {
           l = $0; gsub(/\t/, " ", l); r = r (r ? "; " : "") l }
       END { o = "";
             if (n) o = sprintf("%d passed, %d failed, %d ignored (%d binaries)", p, f, g, n);
             if (fn) o = o (o ? "; " : "") sprintf("forge: %d passed, %d failed", fp, ff);
             if (nn) o = o (o ? "; " : "") sprintf("node: %d pass, %d fail", np, nf);
             if (r) o = o (o ? "; " : "") r;
             printf "%s", (o ? o : "-") }' "$1"
}

worst=0
for s in "$@"; do
    IFS='|' read -r name dir cmd <<<"$(cmd_of "$s")"
    log=$R/2026-12-20-public-wraps-merge-pools-gates-$name.log
    if [[ -z $FORCE && -f $log ]] && clean && [[ $(head -1 "$log") == "# $name at commit $sha" ]] && [[ $(tail -1 "$log") == rc=0 ]]; then
        echo "[G] $name: done at $sha (clean tree), skipped"
        continue
    fi
    state=clean
    clean || state=dirty
    {
        echo "# $name at commit $sha"
        echo "# tree $state; $dir: $cmd"
    } >"$log"
    echo "[G] $name start ($dir, tree $state)"
    t0=$SECONDS
    (while sleep 30; do echo "[G] $name running $((SECONDS - t0)) s"; done) &
    hb=$!
    trap 'kill "$hb" 2>/dev/null' EXIT # the heartbeat dies with the runner (review C-6), on an interrupt too
    trap 'exit 130' INT TERM
    (cd "$dir" && bash -c "$cmd") >>"$log" 2>&1
    rc=$?
    kill "$hb" 2>/dev/null
    wait "$hb" 2>/dev/null
    trap - EXIT INT TERM
    echo "rc=$rc" >>"$log"
    n=$(counts "$log")
    if [[ $state == clean ]]; then
        touch "$SUMMARY"
        grep -v "^$name | " "$SUMMARY" >"$SUMMARY.new" || true
        echo "$name | $sha | $rc | $n" >>"$SUMMARY.new"
        sort -o "$SUMMARY" "$SUMMARY.new" && rm -f "$SUMMARY.new"
    else
        n="$n; tree dirty, no summary row"
    fi
    if ((rc == 0)); then echo "[G] $name ok in $((SECONDS - t0)) s: $n"; else
        echo "[G] $name FAIL rc=$rc in $((SECONDS - t0)) s: $n ($log)"
        worst=1
    fi
done
exit $worst
