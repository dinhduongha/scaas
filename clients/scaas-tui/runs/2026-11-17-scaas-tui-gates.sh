#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The scaas-tui build plan's gate runner (docs/superpowers/plans/2026-11-17-scaas-tui.md, T0), from the worktree root:
#   clients/scaas-tui/runs/2026-11-17-scaas-tui-gates.sh --list
#   clients/scaas-tui/runs/2026-11-17-scaas-tui-gates.sh --only <step>[,<step>…] [--force]
# Each step writes clients/scaas-tui/runs/2026-11-17-scaas-tui-<step>.log (git-ignored; first line `# <step> at commit <sha>`,
# last `rc=<n>`) and, on a clean tree only, one row `step | commit | rc | counts` of 2026-11-17-scaas-tui-summary.txt. A step
# done (rc=0) at the same commit on a clean tree is skipped unless --force. Heavy steps run through scripts/capped, in the
# foreground, at capped's defaults (the e2e too: no CAPPED_MEM). Counts: cargo's `test result:` lines and the tests'
# `NOT RUN <step>: <reason>` lines. An unknown step exits 2 and writes nothing.
set -uo pipefail
W=$(git rev-parse --show-toplevel)
cd "$W" || exit 2
R=clients/scaas-tui/runs
SUMMARY=$R/2026-11-17-scaas-tui-summary.txt
export PATH="$HOME/.foundry/bin:$PATH"
# the machine's build settings: with debug info a test binary is 1.9 GB and its link needs more than capped's 3 GB
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}" CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
export CARGO_PROFILE_DEV_CODEGEN_UNITS="${CARGO_PROFILE_DEV_CODEGEN_UNITS:-256}"
C="--locked --offline ${J:--j2}"
cap="$W/scripts/capped"
# the SDK plan's `sdk-test` feature set (regression only)
F="vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records,near,algorand,cosmos,aptos,solana,soroban,sui,ton,substrate,arweave"
MCHECK='bad=0; for f in clients/scaas-tui/runs/*-mutants.py; do [[ -e $f ]] || continue; python3 "$f" check || bad=1; done; exit $bad'

# step | directory | command (run with bash -c from the directory)
STEPS=(
    "tui-test|clients/scaas-tui|$cap cargo test $C && $cap cargo test $C --features admin"
    "tui-min|clients/scaas-tui|$cap cargo test $C --no-default-features"
    "tui-clippy|clients/scaas-tui|$cap cargo clippy $C --all-targets -- -D warnings && $cap cargo clippy $C --all-targets --no-default-features -- -D warnings && $cap cargo clippy $C --all-targets --features pqvault,pqchat,dev-chain-profiles,test-hooks -- -D warnings && $cap cargo clippy $C --all-targets --features admin -- -D warnings"
    "tui-features|clients/scaas-tui|$cap cargo test $C --test feature_tree"
    "tui-deny|clients/scaas-tui|$cap cargo deny --all-features check && $cap cargo audit"
    "tui-pty|clients/scaas-tui|$cap cargo test $C --features test-hooks --test pty"
    "tui-vault|clients/scaas-tui|$cap cargo test $C --features pqvault && $cap cargo test $C --features pqvault,test-hooks --test pty secret_scan_vault"
    "tui-chat|clients/scaas-tui|$cap cargo test $C --features pqchat && $cap cargo test $C --features pqchat,test-hooks --test pty topics_pty && $cap cargo test $C --features pqchat,test-hooks --test chat && $cap cargo test $C --features pqchat,test-hooks --test sessions && $cap cargo test $C --features pqchat,test-hooks --test user_profile"
    "tui-e2e|clients/scaas-tui|$cap cargo test $C --features dev-chain-profiles,test-hooks --test e2e -- --ignored --nocapture"
    "tui-group|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group two_ptys -- --ignored --nocapture"
    "tui-tree-chain|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group tree_session -- --ignored --nocapture"
    "tui-b3-chain|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group -- --ignored --nocapture --test-threads 1 b3_node_list b3_register"
    "tui-b3-activity|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_activity -- --ignored --nocapture"
    "tui-b3-user-profiles|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_profiles -- --ignored --nocapture"
    "tui-b3-tokens|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks,admin --test group b3_tokens -- --ignored --nocapture --test-threads 1"
    "tui-b3-vault|clients/scaas-tui|$cap cargo test $C --features pqchat,pqvault,dev-chain-profiles,test-hooks --test group b3_vault -- --ignored --nocapture --test-threads 1"
    "tui-b3-zether|clients/scaas-tui|$cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_zether -- --ignored --nocapture"
    "tui-b3-relay|clients/scaas-tui|(cd ../../scaas-node && $cap cargo build $C) && SCAAS_NODE_BIN=$W/scaas-node/target/debug/scaas-node $cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_relay -- --ignored --nocapture"
    "tui-b3-topics|clients/scaas-tui|(cd ../../scaas-node && $cap cargo build $C) && SCAAS_NODE_BIN=$W/scaas-node/target/debug/scaas-node $cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_topics -- --ignored --nocapture"
    "tui-b3-dex|clients/scaas-tui|(cd ../../scaas-node && $cap cargo build $C) && SCAAS_NODE_BIN=$W/scaas-node/target/debug/scaas-node $cap cargo test $C --features pqchat,dev-chain-profiles,test-hooks --test group b3_dex -- --ignored --nocapture"
    "tui-e2e-vault|clients/scaas-tui|$cap cargo test $C --features pqvault,dev-chain-profiles,test-hooks --test e2e_vault -- --ignored --nocapture"
    "sdk-test|clients/scaas-sdk|$cap cargo test $C --features $F"
    "docs|.|python3 scripts/docs_check.py check && python3 scripts/test_docs_check.py"
    "mutants-check|.|$MCHECK"
)

cmd_of() {
    local s
    for s in "${STEPS[@]}"; do [[ ${s%%|*} == "$1" ]] && {
        echo "$s"
        return 0
    }; done
    return 1
}

case "${1:-}" in
    --list)
        for s in "${STEPS[@]}"; do
            IFS='|' read -r n d c <<<"$s"
            printf '%-14s %s: %s\n' "$n" "$d" "$c"
        done
        exit 0
        ;;
    --only) [[ -n "${2:-}" ]] || {
        echo "[G] --only needs a step (--list)" >&2
        exit 2
    } ;;
    *)
        echo "usage: $0 --list | --only <step>[,<step>…] [--force]" >&2
        exit 2
        ;;
esac
IFS=',' read -ra WANT <<<"$2"
FORCE=${3:-}
for s in "${WANT[@]}"; do cmd_of "$s" >/dev/null || {
    echo "[G] no such step: $s (--list)" >&2
    exit 2
}; done

sha=$(git rev-parse --short=9 HEAD)
X=":!$SUMMARY"
clean() { git diff --quiet HEAD -- . "$X" && git diff --quiet --cached HEAD -- . "$X"; }

counts() { # cargo's `test result:` lines of a log
    awk '/^test result:/ { for (i = 1; i <= NF; i++) { if ($(i+1) ~ /^passed/) p += $i; if ($(i+1) ~ /^failed/) f += $i; if ($(i+1) ~ /^ignored/) g += $i }; n++ }
       /^NOT RUN / { sub(/^NOT RUN /, ""); r = r (r ? "; " : "") "not run: " $0 }
       END { o = ""; if (n) o = sprintf("%d passed, %d failed, %d ignored (%d binaries)", p, f, g, n);
             if (r) o = o (o ? "; " : "") r; printf "%s", (o ? o : "-") }' "$1"
}

row() { # replace the step's summary row
    touch "$SUMMARY"
    grep -v "^$1 |" "$SUMMARY" >"$SUMMARY.new" || true
    echo "$1 | $2 | $3 | $4" >>"$SUMMARY.new"
    mv "$SUMMARY.new" "$SUMMARY"
}

worst=0
for s in "${WANT[@]}"; do
    IFS='|' read -r name dir cmd <<<"$(cmd_of "$s")"
    log=$R/2026-11-17-scaas-tui-$name.log
    if [[ $FORCE != --force && -f $log ]] && clean && [[ $(head -1 "$log") == "# $name at commit $sha" ]] && [[ $(tail -1 "$log") == rc=0 ]]; then
        echo "[G] $name: done at $sha (clean tree), skipped"
        continue
    fi
    state=clean
    clean || state=dirty
    if [[ ! -d $dir ]]; then
        echo "[G] $name: not run ($dir absent)"
        [[ $state == clean ]] && row "$name" "$sha" "-" "not run ($dir absent)"
        continue
    fi
    echo "# $name at commit $sha" >"$log"
    echo "# tree $state; $dir: $cmd" >>"$log"
    echo "[G] $name start ($dir, tree $state)"
    t0=$SECONDS
    (while sleep 30; do echo "[G] $name running $((SECONDS - t0)) s"; done) &
    hb=$!
    (cd "$dir" && bash -c "$cmd") >>"$log" 2>&1
    rc=$?
    kill "$hb" 2>/dev/null
    wait "$hb" 2>/dev/null
    echo "rc=$rc" >>"$log"
    n=$(counts "$log")
    if [[ $state == clean ]]; then row "$name" "$sha" "$rc" "$n"; else n="$n; tree dirty, no summary row"; fi
    if ((rc == 0)); then echo "[G] $name ok in $((SECONDS - t0)) s: $n"; else
        echo "[G] $name FAIL rc=$rc in $((SECONDS - t0)) s: $n (see $log)"
        worst=$rc
    fi
done
exit "$worst"
