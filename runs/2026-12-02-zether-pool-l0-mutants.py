# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether pool L0 (plan 2026-12-02-zether-anonymity-l0, Global Constraints): one mutant list per task, selected by
ZPOOL_TASK=<n>; each mutant names its killing test, whose failure text the output must hold. runs/mutants_lib.py on
scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused):
ZPOOL_TASK=<n> python3 runs/2026-12-02-zether-pool-l0-mutants.py check | run [name ...]
Record: runs/2026-12-02-zether-pool-<n>-mutants.txt (full output in the git-ignored .log beside it)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

POOL = "clients/zether-prover/pool"
R_POOL = (
    f"cd {POOL} && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked --offline --release -j2"
    " --features test-hooks"
)
GEN = f"{POOL}/gen_poseidon.py"
POS = f"{POOL}/src/poseidon.rs"

TASKS = {
    "2": [
        (
            "pos-rc-skip-one",
            # one accepted output dropped (a rejected draw skipped would be an equivalent mutant), 195 constants kept
            [
                (
                    GEN,
                    "    for _ in range((R_F + R_P) * T):\n",
                    "    skipped = []\n    while len(rc) < (R_F + R_P) * T:\n",
                ),
                (
                    GEN,
                    "        rc.append(v)\n",
                    "        if len(rc) == 7 and not skipped:\n            skipped.append(v)\n            continue\n        rc.append(v)\n",
                ),
            ],
            f"python3 -I {POOL}/test_gen_poseidon.py GenPoseidon.test_grain_regenerates_committed",
            "FAIL: test_grain_regenerates_committed",
        ),
        (
            "pos-out-index-0",
            [(POS, "    perm([Fr::from(tag), x, y])[1]\n", "    perm([Fr::from(tag), x, y])[0]\n")],
            f"{R_POOL} --test poseidon kat_reference",
            "kat_reference",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("ZPOOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPOOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-zether-pool")
