#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research A/B: configs x rows, interleaved rounds; prints whole p50/p99 per run (bench `time`, n calls after 3 warm)
cd "$(dirname "$0")"
n=${N:-200}
rounds=${ROUNDS:-3}
for r in $(seq 1 "$rounds"); do
    for cfg in BASE P1 P1P2 P1BP2; do
        case $cfg in BASE) env="BASE=1" ;; P1) env="NOILP=1" ;; P1P2) env="" ;; P1BP2) env="P1B=1" ;; esac
        for f in op9-mds op9-p2; do
            line=$(env $env ./bench/target/release/p2-bench time $f.jsonl "$n" 2>/dev/null | tail -1)
            echo "round $r | $cfg | $f | $(echo "$line" | awk -F'|' '{print $3" | consts "$5" | vc "$7" | whole "$(NF-1)}')"
        done
    done
done
