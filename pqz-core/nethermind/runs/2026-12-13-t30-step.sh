#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# T30 calibration 2026-12-13: one calibrate.sh pass after the quiet-host check (the controller's brief, item 1).
#   2026-12-13-t30-step.sh <PASS> <set> <calibrate args...>      e.g. step.sh 1 n2304-kmax4096 --ops 8,9,10,11,12,13,14,15
# Appends to 2026-12-13-t30-steps.log beside this file (git-ignored): uptime, the top of ps, the heavy-process check, then calibrate.sh's last line.
# Quiet (owner 2026-12-13): no cargo/rustc/forge/anvil/dotnet/buildkitd process, no docker build, gate.sh or capped job;
# the 1- and 5-minute loads both under 1.5; else one wait of QUIET_WAIT s, then refused (rc 3). A done pass is skipped.
set -u
H=$(cd "$(dirname "$0")" && pwd)
W=$(cd "$H/../../.." && pwd)
LOG=$H/2026-12-13-t30-steps.log
P=${1:?PASS}; S=${2:?set}; shift 2
L=${CAL_LABEL:-l1final}-$S
cd "$W" || exit 2
D=$(date +%F)-calib-$L-pass$P${1:+-ops$(echo "$*" | tr -cd 0-9)}
if [ -e "pqz-core/nethermind/runs/$D.txt" ]; then echo "skip $D (done)" | tee -a "$LOG"; exit 0; fi
heavy() {
    ps -eo pid=,comm=,args= | awk -v me=$$ '$1 != me && $2 !~ /^(awk|ps|grep)$/ &&
        ($2 ~ /^(cargo|rustc|forge|anvil|dotnet|buildkitd|dockerd-build)$/ || $0 ~ /docker (build|buildx)|gate\.sh|scripts\/capped|r3-locks/)'
}
{
    echo "== $D: check $(date -u +%T)Z"
    uptime
    ps -eo pid,etime,pcpu,args --sort=-pcpu | head -8 | cut -c1-160
} >>"$LOG"
# quiet (owner 2026-12-13): the 1- and 5-minute loads both under 1.5 and no heavy process; else one bounded wait of
# QUIET_WAIT s (default 300) and one more check; still not quiet: refused (rc 3), nothing run
quiet() {
    h=$(heavy)
    if [ -n "$h" ]; then echo "heavy process: $h"; return 1; fi
    awk '{ exit !($1 < 1.5 && $2 < 1.5) }' /proc/loadavg || { echo "load $(cut -d' ' -f1-3 /proc/loadavg): not both under 1.5"; return 1; }
}
if ! q=$(quiet); then
    echo "not quiet ($q): one wait of ${QUIET_WAIT:-300} s" | tee -a "$LOG"
    sleep "${QUIET_WAIT:-300}"
    if ! q=$(quiet); then echo "REFUSED, not quiet after the wait: $q" | tee -a "$LOG"; exit 3; fi
fi
echo "start $(date -u +%T)Z load $(cut -d' ' -f1-3 /proc/loadavg)" | tee -a "$LOG"
PASS=$P scripts/capped pqz-core/nethermind/calibrate.sh "$L" "$@" >"$H/$D.out.log" 2>&1
rc=$?
echo "end $(date -u +%T)Z rc $rc: $(tail -1 "$H/$D.out.log")" | tee -a "$LOG"
exit $rc
