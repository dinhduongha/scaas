#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research: the verdict of every row (pool vectors, pool corpus, PQZH corpus) per config; compared to BASE
cd "$(dirname "$0")"
B=${CORPUS:-../../nethermind/bin/calib-n2304-kmax4096}
for cfg in ${CFGS:-BASE P1P2 P1BP2}; do
    e=X=1
    [ "$cfg" = BASE ] && e=BASE=1
    [ "$cfg" = P1BP2 ] && e=P1B=1
    env $e ./bench/target/release/p2-bench verdicts vectors-n2304.jsonl $B/corpus-pool.jsonl $B/corpus.jsonl >verdicts-$cfg.txt 2>verdicts-$cfg.err
    echo "$cfg: $(tail -1 verdicts-$cfg.err)"
    [ "$cfg" = BASE ] || { cmp -s verdicts-BASE.txt verdicts-$cfg.txt && echo "$cfg: verdicts identical to BASE" || echo "$cfg: VERDICTS DIFFER ($(diff verdicts-BASE.txt verdicts-$cfg.txt | grep -c '^>') rows)"; }
done
cut -f2 verdicts-BASE.txt | sort | uniq -c
