#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# LaBRADOR spike runner (research only): record a statement once (Python, LaZer's frontend), then replay it natively.
#   sh run.sh <name> <replay binary> <reps> -- <recorder command...>
# e.g. sh run.sh a-h37-zk1 replay38 3 -- python3 withdraw_a.py @ 37 1 0     (@ = the log path out/<name>.log)
# Appends the replay's JSON line (with the load average and the binary) to out/results.jsonl; full output in
# out/<name>.<binary>.out. Run the whole script through scripts/capped (one slot, foreground).
set -eu
X=$(cd "$(dirname "$0")" && pwd)
name=$1 bin=$2 reps=$3
shift 4
mkdir -p "$X/out"
log=$X/out/$name.log
if [ ! -s "$log" ]; then
    echo "[run] record $name"
    cmd=""
    for a in "$@"; do
        [ "$a" = @ ] && a=$log
        cmd="$cmd '$a'"
    done
    (cd "$X" && eval "$cmd") >"$X/out/$name.rec.out" 2>&1 || {
        echo "[run] FAIL record $name (out/$name.rec.out)"
        tail -3 "$X/out/$name.rec.out"
        exit 1
    }
    grep -E 'Estimated proof size|gen_params error' "$X/out/$name.rec.out" | sed 's/^/[run] /'
fi
l0=$(cut -d' ' -f1 /proc/loadavg)
echo "[run] replay $name with $bin x$reps (load $l0)"
"$X/bin/$bin" "$log" "$reps" >"$X/out/$name.$bin.out" 2>&1 || echo "[run] $bin exit $? (see out/$name.$bin.out)"
grep -E '^replay: rep' "$X/out/$name.$bin.out" | sed 's/^/[run] /' || true
l1=$(cut -d' ' -f1 /proc/loadavg)
j=$(grep '^{' "$X/out/$name.$bin.out" | tail -1)
[ -n "$j" ] && echo "${j%\}},\"bin\":\"$bin\",\"load_before\":$l0,\"load_after\":$l1,\"date\":\"$(date -u +%FT%TZ)\"}" >>"$X/out/results.jsonl"
echo "[run] $j"
