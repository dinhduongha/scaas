#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research positive controls: each mutant of a prototype must change verdicts (or the consts-pass diff); the scratch
# tree is restored from its own git after each (never the branch)
python3 -I "$(dirname "$0")/../../../scripts/mutant_guard.py" takes '' '' -- "$@" || exit 2
cd "$(dirname "$0")"
T=tree/pqz-core/pqzh/ligero/src
run() { # name file python-old python-new env
    python3 - "$T/$2" "$3" "$4" <<'PY'
import sys
p, old, new = sys.argv[1:4]
s = open(p).read(); assert s.count(old) == 1, (p, old); open(p, 'w').write(s.replace(old, new))
PY
    (cd bench && cargo build --release -q 2>/dev/null) || {
        echo "$1: BUILD FAILED"
        (cd tree && git checkout -q -- .)
        return
    }
    env $5 ./bench/target/release/p2-bench verdicts vectors-n2304.jsonl pqzh-honest.jsonl >mut-$1.txt 2>/dev/null
    env $5 ./bench/target/release/p2-bench diff 0 vectors-n2304.jsonl 2>/dev/null | tail -1 >mut-$1.diff
    env $5 ./bench/target/release/p2-bench verdicts vectors-n2304.jsonl pqzh-honest.jsonl >/dev/null 2>&1
    echo "$1: valid $(grep -c "	valid	" mut-$1.txt), rows $(wc -l <mut-$1.txt); $(cat mut-$1.diff)"
    (cd tree && git checkout -q -- .)
}
run control pool/cs.rs "PROTOTYPE: [\`B::cube\`]" "PROTOTYPE:  [\`B::cube\`]" "X=1"
run M1-p1-rhs pool/cs.rs "self.lin.push((vec![], k));
        self.put(r + 1, c, v * v);" "self.lin.push((vec![], k + Fq::ONE));
        self.put(r + 1, c, v * v);" "X=1"
run M2-p1-partial pool/cs.rs "k[i] = tk + Fq(c.mu[i]) * k[i];
                        v[i] = tv" "k[i] = tk + k[i];
                        v[i] = tv" "X=1"
run M3-p1b-partial pool/cs.rs "                    for i in 0..16 {
                        k[i] = tk + Fq(c.mu[i]) * k[i];
                    }" "                    for i in 1..16 {
                        k[i] = tk + Fq(c.mu[i]) * k[i];
                    }" "P1B=1"
run M4-p2-lanes fq.rs "t * a01 * acc[3], t * a01 * acc[2]]" "t * a01 * acc[2], t * a01 * acc[3]]" "X=1"
run M5-p2-xp ligero.rs "let e4 = e2 * e2;" "let e4 = e2 * eta;" "X=1"
cd tree && git status --short
