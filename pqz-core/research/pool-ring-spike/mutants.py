# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The spike's differential test can fail: one mutation at a time in src/lib.rs, `cargo test --release --lib` must go red
for each (ARCH-POS-23: through scripts/mutant_guard.py). Research, UNAUDITED.
  python3 -I mutants.py      (from this directory)"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g

LIB = HERE / "src" / "lib.rs"
MUTANTS = [
    (
        "recurrence drops the (X^m a)_63 term",
        "f = rho * f - rp[kk] * xa(mm, kk - 1) - xa(mm, D - 1);",
        "f = rho * f - rp[kk] * xa(mm, kk - 1);",
    ),
    ("a_j with the wrong row weight", "let wo = ws[o][0];", "let wo = ws[o][ws[o].len() - 1];"),
    ("hoisted table: wrap sign lost", "-Fq::from_i64(p[i + 1])", "Fq::from_i64(p[i + 1])"),
    ("RecSkip skips nonzero sums", "if skip && a.is_zero() {", "if skip && !a.is_zero() {"),
    (
        "direct Lin sum one term short",
        "for k in 0..kk {\n                    s += rp[k]",
        "for k in 1..kk {\n                    s += rp[k]",
    ),
]
CMD = [str(ROOT / "scripts" / "capped"), "cargo", "test", "--release", "--offline", "-j", "2", "--lib"]
# the verify options are checked by the corpus run (every copied verdict equal to the crate's), here on the op 8 / op 9
# rows of n2304-kmax4096 that are honest, cheat, forced or bit-flipped (`awk` over the flattened corpus, see RESULTS.md)
SUBSET = ROOT / "scratchpad" / "pool-ring-spike" / "subset-op8-op9-n2304.tsv"
VMUTANTS = [
    (
        "wino forgets the b-pairs",
        "F4(std::array::from_fn(|q| Fq(red(t[q] - aa[q] - bb))))",
        "F4(std::array::from_fn(|q| Fq(red(t[q] - aa[q]))))",
    ),
    ("fold_s forgets s", "            lin = lin * s;\n", "            lin = lin * Fq::ONE;\n"),
    ("eta_pow one index off", "GEN * om.pow(j as u64)", "GEN * om.pow(j as u64 + 1)"),
    ("sparse_own keeps the zeros only", "filter(|x| x.1 != F4::ZERO)", "filter(|x| x.1 == F4::ZERO)"),
    (
        "Csr drops each slot's last term",
        "for &(e, c) in &csr.e[lo..hi] {",
        "for &(e, c) in &csr.e[lo..hi.max(lo + 1) - 1] {",
    ),
]
VCMD = [
    str(ROOT / "scripts" / "capped"),
    "cargo",
    "run",
    "--release",
    "--offline",
    "-j",
    "2",
    "--",
    "corpus",
    str(SUBSET),
]
ENV = {"CARGO_INCREMENTAL": "0"}


def main():
    g.takes()
    import os

    env = {**os.environ, **ENV}
    g.refuse_dirty([LIB], ROOT)
    dl = g.limit(CMD, cwd=HERE, env=env)
    saved = {str(LIB): LIB.read_bytes()}
    vdl = g.limit(VCMD, cwd=HERE, env=env)
    killed = 0
    try:
        for name, a, b, cmd, d in [m + (CMD, dl) for m in MUTANTS] + [m + (VCMD, vdl) for m in VMUTANTS]:
            src = saved[str(LIB)].decode()
            assert src.count(a) == 1, f"mutant site not unique: {name}"
            LIB.write_text(src.replace(a, b))
            r = g.run(cmd, d, cwd=HERE, env=env, capture_output=True)
            out = g.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
            killed += g.counted(out) == "killed"
            print(f"[mutants] {name}: {out}", flush=True)
            g.restore(saved)
    finally:
        g.restore(saved)
    total = len(MUTANTS) + len(VMUTANTS)
    print(f"[mutants] {killed}/{total} killed")
    return 0 if killed == total else 1


if __name__ == "__main__":
    sys.exit(main())
