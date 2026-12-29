#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# bash .github/mem.sh <script>: the `shell:` of contract-evm's jobs. Runs <script> as the runner's default shell does
# (bash -e) and keeps its exit code; prints a `[mem]` line every 2 minutes (a lost runner uploads no log after the
# loss: the lines before it are what remains) and, at the end, also after a failure, the step's peak of swap and
# `free -m`. Sampled every 5 s: a shorter spike is missed.
set -u
sampler() {
    peak=-1 low=999999999 n=0 top=
    trap '[ "$peak" -lt 0 ] || echo "[mem] step: peak of swap ${peak} MB, least available ${low} MB; largest then: ${top}"; exit 0' TERM
    while :; do
        read -r avail swap < <(awk '/^MemAvailable:/ { a = $2 } /^SwapTotal:/ { t = $2 } /^SwapFree:/ { f = $2 }
            END { printf "%d %d\n", a / 1024, (t - f) / 1024 }' /proc/meminfo)
        if [ "$swap" -gt "$peak" ] || [ "$avail" -lt "$low" ]; then
            top=$(ps -eo rss=,comm= --sort=-rss | awk 'NR <= 3 { printf "%s %d MB  ", $2, $1 / 1024 }')
        fi
        [ "$swap" -le "$peak" ] || peak=$swap
        [ "$avail" -ge "$low" ] || low=$avail
        n=$((n + 1))
        [ $((n % 24)) != 0 ] || echo "[mem] $((n / 12))m: swap ${swap} MB (peak ${peak}), available ${avail} MB (least ${low}); largest: ${top}"
        sleep 5 >/dev/null 2>&1 &
        wait $!
    done
}
sampler &
s=$!
bash -e "$1"
rc=$?
kill -TERM "$s" 2>/dev/null
wait "$s"
free -m
exit "$rc"
