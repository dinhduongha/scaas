#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The taxed step B's size run (src/bin/note_out_tax.rs), one set and one form per step, resumable: a step whose log ends
# with "rc 0" is skipped. Logs: runs/note-out-tax/<set>-<step>.log (git-ignored). Run through scripts/capped, foreground.
#   note_out_tax.sh <set> [step...]     steps: counts fit test, or a form (`base`, `2legs-1group`, ...)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
set_=$1
shift
feat=tax
[ "$set_" = n2048-kmax1024 ] || feat="set-$set_,tax" # the crate's default set has no feature here
[ $# -gt 0 ] || set -- counts fit base 2legs-1group 3legs-1group 3legs-2groups test
out="$here/runs/note-out-tax"
mkdir -p "$out"
red=0
for step in "$@"; do
    log="$out/$set_-$step.log"
    if [ -f "$log" ] && [ "$(tail -1 "$log")" = "rc 0" ]; then
        echo "$set_ $step: done before"
        continue
    fi
    c=(cargo run --release --offline -j2 --manifest-path "$here/Cargo.toml" --features "$feat" --bin note_out_tax --)
    case $step in
        counts | fit) c+=("$step") ;;
        test) c=(cargo test --release --offline -j2 --manifest-path "$here/Cargo.toml" --features "$feat" --test tax -- --test-threads=1) ;;
        *) c+=(prove "$step") ;;
    esac
    rc=0
    CARGO_INCREMENTAL=0 "$root/scripts/capped" "${c[@]}" >"$log" 2>&1 || rc=$?
    echo "rc $rc" >>"$log"
    echo "$set_ $step: rc $rc"
    grep -E '^test |^n2.*(proof|panicked)' "$log" || true
    [ "$rc" = 0 ] || red=1
done
exit "$red"
