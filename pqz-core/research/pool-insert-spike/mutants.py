# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The differential test can fail: one mutation at a time, then the vectors (src/main.rs, its pqzh-ligero Tree check off)
and the forge differential test (sol/InsertSpike.t.sol) must go red for each (ARCH-POS-23: scripts/mutant_guard.py).
Afterwards rerun `vectors` on the restored tree (the mutants overwrite target/vectors). Research, UNAUDITED.
  python3 -I mutants.py      (from this directory)"""

import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g

RS = HERE / "src" / "main.rs"
SOL = HERE / "sol" / "InsertSpike.t.sol"
MUTANTS = [
    (
        "op: wrong index bit (level i reads bit i xor 1)",
        RS,
        "        if (idx >> i) & 1 == 1 {\n            cur = c(m, &front[i], &cur);",
        "        if (idx >> (i ^ 1)) & 1 == 1 {\n            cur = c(m, &front[i], &cur);",
    ),
    (
        "contract: the returned frontier node not written",
        SOL,
        "                filled[i][0] = a;\n                filled[i][1] = b;\n",
        "",
    ),
    (
        "op: hashMatrix swapped",
        RS,
        "        0 => PoolMatrix::Mds,\n        1 => PoolMatrix::P2,",
        "        0 => PoolMatrix::P2,\n        1 => PoolMatrix::Mds,",
    ),
]
FORGE = shutil.which("forge") or os.path.expanduser("~/.foundry/bin/forge")  # foundryup's default place
CMD = [
    str(ROOT / "scripts" / "capped"),
    "bash",
    "-c",
    "cargo run --release --offline -j 2 -- vectors target/vectors"
    f" && {FORGE} test --match-path 'sol/*' --match-test test_differential",
]
ENV = {"CARGO_TARGET_DIR": "target/n2304-kmax4096", "NO_TREE_CHECK": "1", "CARGO_INCREMENTAL": "0"}


def main():
    g.takes()
    env = {**os.environ, **ENV}
    g.refuse_dirty([RS, SOL], ROOT)
    dl = g.limit(CMD, cwd=HERE, env=env)
    saved = {str(RS): RS.read_bytes(), str(SOL): SOL.read_bytes()}
    killed = 0
    try:
        for name, f, a, b in MUTANTS:
            src = saved[str(f)].decode()
            assert src.count(a) == 1, f"mutant site not unique: {name}"
            f.write_text(src.replace(a, b))
            r = g.run(CMD, dl, cwd=HERE, env=env, capture_output=True)
            out = g.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
            killed += g.counted(out) == "killed"
            why = [ln for ln in r.stdout.decode(errors="replace").splitlines() if "[FAIL" in ln or "panicked" in ln]
            print(f"[mutants] {name}: {out} {why[:2]}", flush=True)
            g.restore(saved)
    finally:
        g.restore(saved)
    print(f"[mutants] {killed}/{len(MUTANTS)} killed")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
