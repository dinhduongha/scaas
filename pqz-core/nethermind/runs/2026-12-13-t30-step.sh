#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# T30 calibration 2026-12-13: one calibrate.sh pass after the quiet-host check (CTR-PQZ-0011 #calibration-passes).
#   2026-12-13-t30-step.sh <PASS> <set> <calibrate args...>      e.g. step.sh 1 n2304-kmax4096 --ops 8,9,10,11,12,13,14,15
#   2026-12-13-t30-step.sh --self-test                           the quiet check on a temporary lock dir and load file
# Appends to 2026-12-13-t30-steps.log beside this file (git-ignored): uptime, the top of ps, the checks, calibrate.sh's last line.
# Quiet (owner 2026-12-13, final): no scripts/capped slot held by any session at the pass start and at the pass end
# (capped holds slot i by flock on r3-locks/heavy (i = 1) or heavy.<i>, i up to CAPPED_SLOTS, default 4: a slot is held
# when a non-blocking shared flock on its file fails), and the 1-minute load under 3.0 at the pass start. Not quiet at
# the start: one wait of QUIET_WAIT s (default 300), one more check, then refused (rc 3), nothing run. A slot held at the
# end: the pass is discarded (a "# DISCARDED:" line in its output, which 2026-12-13-t30-noisy.py honours). The start
# load and the slot state at the start and the end are appended to the pass output. A done pass is skipped.
set -u
LOCKS=${R3_LOCKS:-$HOME/.cache/r3-locks}
LOADAVG=${LOADAVG_FILE:-/proc/loadavg}
held() { # the held capped slot files, by name; empty when none
    local i f n=${CAPPED_SLOTS:-4}
    for ((i = 1; i <= n; i++)); do
        f=$LOCKS/heavy
        ((i > 1)) && f=$LOCKS/heavy.$i
        [ -e "$f" ] || continue
        flock -n -s "$f" true || printf '%s ' "${f##*/}"
    done
}
quiet() { # rc 0 when quiet; prints the reason when not
    local h
    h=$(held)
    if [ -n "$h" ]; then
        echo "capped slot held: ${h% }"
        return 1
    fi
    awk '{ exit !($1 < 3.0) }' "$LOADAVG" || {
        echo "1-minute load $(cut -d' ' -f1 "$LOADAVG") not under 3.0"
        return 1
    }
}
if [ "${1:-}" = --self-test ]; then
    t=$(mktemp -d) && trap 'rm -rf "$t"' EXIT
    export R3_LOCKS=$t LOADAVG_FILE=$t/loadavg && LOCKS=$t LOADAVG=$t/loadavg
    me=$(readlink -f "$0")
    touch "$t/heavy" "$t/heavy.2"
    ok=0
    expect() { # <want rc> <want text> <command...>
        local want=$1 text=$2 out rc
        shift 2
        out=$("$@")
        rc=$?
        if [ "$rc" = "$want" ] && [[ "$out" == *"$text"* ]]; then echo "ok: rc $rc ${out:-quiet}"; else
            echo "FAIL: rc $rc '$out', want rc $want '$text'"
            ok=1
        fi
    }
    echo "0.40 0.50 0.60 1/100 1" >"$t/loadavg"
    expect 0 "" quiet
    echo "2.99 0.50 0.60 1/100 1" >"$t/loadavg"
    expect 0 "" quiet
    echo "3.00 0.50 0.60 1/100 1" >"$t/loadavg"
    expect 1 "1-minute load 3.00 not under 3.0" quiet
    echo "0.40 0.50 0.60 1/100 1" >"$t/loadavg"
    expect 1 "capped slot held: heavy.2" flock "$t/heavy.2" "$me" --probe
    expect 1 "capped slot held: heavy" flock "$t/heavy" "$me" --probe
    expect 0 "" "$me" --probe # the locks released: quiet again
    [ $ok = 0 ] && echo "self-test: ok" || echo "self-test: FAILED"
    exit $ok
fi
if [ "${1:-}" = --probe ]; then
    quiet
    exit
fi
H=$(cd "$(dirname "$0")" && pwd)
W=$(cd "$H/../../.." && pwd)
LOG=$H/2026-12-13-t30-steps.log
P=${1:?PASS}
S=${2:?set}
shift 2
L=${CAL_LABEL:-l1final}-$S
cd "$W" || exit 2
D=$(date +%F)-calib-$L-pass$P${1:+-ops$(echo "$*" | tr -cd 0-9)}
if [ -e "pqz-core/nethermind/runs/$D.txt" ]; then
    echo "skip $D (done)" | tee -a "$LOG"
    exit 0
fi
{
    echo "== $D: check $(date -u +%T)Z"
    uptime
    ps -eo pid,etime,pcpu,args --sort=-pcpu | head -8 | cut -c1-160
} >>"$LOG"
if ! q=$(quiet); then
    echo "not quiet ($q): one wait of ${QUIET_WAIT:-300} s" | tee -a "$LOG"
    sleep "${QUIET_WAIT:-300}"
    if ! q=$(quiet); then
        echo "REFUSED, not quiet after the wait: $q" | tee -a "$LOG"
        exit 3
    fi
fi
load=$(cut -d' ' -f1 "$LOADAVG")
echo "start $(date -u +%T)Z 1-minute load $load, capped slots held: none" | tee -a "$LOG"
PASS=$P scripts/capped pqz-core/nethermind/calibrate.sh "$L" "$@" >"$H/$D.out.log" 2>&1
rc=$?
last=$(tail -1 "$H/$D.out.log")
h=$(held)
rec="# quiet (CTR-PQZ-0011 #calibration-passes): start 1-minute load $load; capped slots held at the start: none; at the end: ${h:-none}"
[ -z "$h" ] || rec="$rec"$'\n'"# DISCARDED: capped slot held at the pass end: ${h% }"
echo "$rec" | tee -a "$LOG" "$H/$D.out.log"
[ -e "$H/$D.txt" ] && echo "$rec" >>"$H/$D.txt"
echo "end $(date -u +%T)Z rc $rc: $last" | tee -a "$LOG"
exit $rc
