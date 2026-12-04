#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ICP T1's gates (spec 2026-12-03-ua-icp-design §12 row T1; AGENTS.md "Smart contracts": a non-PQZ contract change): every
# forge directory at the default set (one directory per capped call; test/research has its own runner), the top-level
# tests, `test/modules` with its pre-split side, the UA gas pins (--isolate), the other three sets (`at-set.sh <set>
# sensitive`, then `<set> modules`, one set after another), the Soroban workspace, and the ua-* readers of kinds.json not
# run in the task (ua-c with its C smoke and its AddressSanitizer smoke, ua-py with its wallet, ua-go, ua-cs, ua-cxx, ua-qt,
# ua-dart, ua-dart-frb; ua-cs ends with `dotnet build-server shutdown`), and (review round 1, C-5 / V-4 / X-7 / A-2 / A-3)
# ua-rs with feature vectors, clientkeys, zether-prover, the EVM Python checks (the deploybook tests, set_ctx, genesis-hash
# and chain_uid.json against their generators), the size gate, the docs checks and `format.sh --check`, as CI runs them,
# and kinds.json's other readers: NEAR common and Algorand's vectors against their generator.
# From the worktree root:
#   runs/2026-12-03-icp-t1-gates.sh --list
#   runs/2026-12-03-icp-t1-gates.sh [--force] <step>...
# Each step writes runs/2026-12-03-icp-t1-gates-<step>.log (git-ignored; first line `# <step> at commit <sha>`, last
# `rc=<n>`) and, on a clean tree, one row `step | commit | rc | counts` of 2026-12-03-icp-t1-gates-summary.txt. A step done
# (rc=0) at the same commit on a clean tree is skipped unless --force. Heavy steps through scripts/capped, in the
# foreground, one at a time, at capped's default settings.
set -uo pipefail
W=$(git rev-parse --show-toplevel)
cd "$W" || exit 2
R=runs
SUMMARY=$R/2026-12-03-icp-t1-gates-summary.txt
TOOLS="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)/scratchpad/tools"
DART="$(cd "$(git rev-parse --git-common-dir)/.." && pwd)/scratchpad/deps-bump-20261129/langs-tools/dart-3.14.1/bin"
export PATH="$DART:$TOOLS/bin:$HOME/.foundry/bin:$PATH" CARGO_INCREMENTAL=0
C="--locked -j2"
cap="$W/scripts/capped"
QT=${QT_ROOT_DIR:-$HOME/usr/Qt/6.12.0/gcc_64}
DIRS="account as common confidential factory fork gas gas8037 governance hedera liquidity merge metatx p6f pqchat pqvault pqz
  pqzh ua v2 wallet wrap zether"
fdir() { echo "FOUNDRY_TEST=test/$1 FOUNDRY_SCRIPT=test/$1 $cap forge test -j 1"; }
UAC="(cd ../ua-c && $cap cargo build $C --release)"
STEPS=(
    "forge-top|smartcontracts/evm|rm -rf test-s-top && mkdir test-s-top && cp test/*.t.sol test-s-top/ && FOUNDRY_TEST=test-s-top FOUNDRY_SCRIPT=test-s-top $cap forge test -j 1; r=\$?; rm -rf test-s-top; exit \$r"
    "forge-modules|smartcontracts/evm|PYTHONPATH=$W/pqz-core/nethermind/chain python3 script/modules/legacy_artifacts.py build && $(fdir modules)"
    "uagas|smartcontracts/evm|FOUNDRY_TEST=test/ua FOUNDRY_SCRIPT=test/ua $cap forge test -j 1 --isolate --match-path 'test/ua/{UAGas,UARegistryGroups}.t.sol'"
    "sets-sensitive|smartcontracts/evm|r=0; for x in n2048-kmax1024 n2560-kmax16384 n2816-kmax65536; do sh script/pqz/at-set.sh \$x sensitive || r=1; done; exit \$r"
    "sets-modules|smartcontracts/evm|r=0; for x in n2048-kmax1024 n2560-kmax16384 n2816-kmax65536; do sh script/pqz/at-set.sh \$x modules || r=1; done; exit \$r"
    "soroban|smartcontracts/soroban|$cap cargo test $C"
    "ua-c|clients/ua-c|$cap cargo build $C --release && $cap cargo build $C && $cap cargo test $C && cc -std=c99 -Wall -Wextra -Werror -Iinclude tests/smoke.c target/debug/libscaas_ua_c.a -lpthread -ldl -lm -o target/smoke && target/smoke && c++ -fsyntax-only -x c++ include/scaas_ua.h && echo 'C smoke ok' && SCAAS_UA_C_LIB=target/release/libscaas_ua_c.so python3 -m unittest tests.test_vectors && $cap tests/asan-smoke.sh && echo 'asan smoke ok'"
    "ua-py|clients/ua-py|$UAC && python3 -m unittest tests.test_vectors tests.test_wallet"
    "ua-go|clients/ua-go|$UAC && go vet ./... && LD_LIBRARY_PATH=$W/clients/ua-c/target/release $cap go test -count=1 ./..."
    "ua-cs|clients/ua-cs|$UAC && $cap dotnet test Scaas.Ua.Tests; r=\$?; dotnet build-server shutdown; exit \$r"
    "ua-cxx|clients/ua-cxx|$cap sh -c 'cmake -S . -B build -G Ninja && cmake --build build -j 2 && ctest --test-dir build --output-on-failure'"
    "ua-qt|clients/ua-qt|QMAKE=$QT/bin/qmake6 QT_QPA_PLATFORM=offscreen $cap sh -c 'cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=$QT && cmake --build build -j 2 && ctest --test-dir build --output-on-failure'"
    "ua-rs|clients/ua-rs|$cap cargo test $C --features vectors"
    "clientkeys|clients/clientkeys|$cap npm test"
    "zether-prover|clients/zether-prover|$cap cargo test $C"
    "deploybook|smartcontracts/evm|for t in script/test_*.py; do echo \"## \$t\"; python3 \"\$t\" || exit 1; done && python3 -I script/pqz/test_set_ctx.py && python3 -I ../../pqz-core/nethermind/chain/genesis-hash.py --check && python3 -I ../vectors/chainuid/gen_chain_uid.py --check"
    "size|smartcontracts/evm|T=\$(mktemp -d); $cap forge build src --sizes --json >\"\$T\"/sizes.json && python3 ../../scripts/size_gate.py \"\$T\"/sizes.json size-baseline.json; r=\$?; rm -rf \"\$T\"; exit \$r"
    "docs|.|python3 scripts/test_docs_check.py && python3 scripts/docs_check.py check && python3 scripts/docs_check.py paths"
    "format|.|$cap scripts/format.sh --check; r=\$?; dotnet build-server shutdown >/dev/null 2>&1; ((r == 0)) && echo 'format check ok'; exit \$r"
    "near-common|smartcontracts/near/common|$cap cargo test $C"
    "algorand-vectors|.|python3 -I smartcontracts/algorand/scripts/gen_vectors.py --check"
    "ua-dart|clients/ua-dart|dart pub get --enforce-lockfile && $cap dart test"
    "ua-dart-frb|clients/ua-dart-frb|dart pub get --enforce-lockfile && $cap cargo build $C --manifest-path rust/Cargo.toml && $cap cargo test $C --manifest-path rust/Cargo.toml && $cap dart test"
)
for d in $DIRS; do STEPS+=("forge-$d|smartcontracts/evm|$(fdir "$d")"); done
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
    log=$R/2026-12-03-icp-t1-gates-$name.log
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
