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
run M2b-p1-partial-rc pool/cs.rs "let x = (k[0] + Fq(rc), v[0] + Fq(rc));" "let x = (k[0], v[0] + Fq(rc));" "X=1"
run M2c-p1-partial-values pool/cs.rs "v[i] = tv + Fq(c.mu[i]) * v[i];" "v[i] = tv + v[i];" "X=1"
run M3b-p1b-partial-rc pool/cs.rs "cube(self, k[0] + Fq(rc));" "cube(self, k[0]);" "P1B=1"
run M3c-p1b-first-layer pool/cs.rs "(0..16).fold(Fq::ZERO, |a, j| a + Fq(c.me[i][j]) * s[j].k)" "(0..16).fold(Fq::ZERO, |a, j| a + Fq(c.me[j][i]) * s[j].k)" "P1B=1"
cd tree && git status --short
