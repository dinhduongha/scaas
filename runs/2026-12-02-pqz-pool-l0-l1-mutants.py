# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L0 / L1 plan's mutants (docs/superpowers/plans/2026-12-02-pqz-anonymity-l0-l1.md, Global Constraints):
one list per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: deadline, restore, a
dirty target refused); each mutant names the test that must kill it (`expect`: that test's failure text), so `killed
elsewhere` counts as a survivor. Record: runs/2026-12-02-pqz-pool-<n>-mutants.txt.
  POOL_TASK=<n> python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

GEN = "pqz-core/params/sets/gen_pool_hash.py"
T1 = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py"

TASKS = {
    "1": [
        (
            "gen-rc-index",
            [
                (
                    GEN,
                    '    o.append("    " + row(c["RC_FULL"][k]) + ",\\n")',
                    '    o.append("    " + row(c["RC_FULL"][(k + 1) % c["RF"]]) + ",\\n")',
                )
            ],
            T1,
            "FAIL: test_rows_cross_checked",
        ),
        (
            "gen-skip-irreducible",
            [
                (
                    GEN,
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if True:",
                ),
                (
                    GEN,
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if True:",
                ),
            ],
            T1,
            "FAIL: test_design_set_rounds",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-pqz-pool")
