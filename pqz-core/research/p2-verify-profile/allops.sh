#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research: every honest pool row of the calibration corpus at n2304, whole verify p50 / p99 per config
cd "$(dirname "$0")"
for cfg in BASE P1P2 P1BP2; do
    e=X=1
    [ "$cfg" = BASE ] && e=BASE=1
    [ "$cfg" = P1BP2 ] && e=P1B=1
    env $e ./bench/target/release/p2-bench time pool-honest.jsonl "${N:-100}" 2>/dev/null | awk -F'|' -v c=$cfg 'NR>1{print c "\t" $2 "\t" $(NF-1)}'
done
