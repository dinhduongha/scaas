# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L0 / L1 plan's mutants (docs/superpowers/plans/2026-12-02-pqz-anonymity-l0-l1.md, Global Constraints):
one list per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: deadline, restore, a
dirty target refused); each mutant names the test that must kill it (`expect`: that test's failure text), so `killed
elsewhere` counts as a survivor. Record: runs/2026-12-02-pqz-pool-<n>-mutants.txt.
Each task's list is its own file, runs/mutants/pqz-pool-l0-l1/<n>.py (`MUTANTS`; the shared paths and commands in
_common.py there); this runner loads the directory (owner 2026-12-06: one definition file per task).
  POOL_TASK=<n> python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check | run [name...]"""

import importlib.util
import os
import sys
from pathlib import Path

HERE = Path(__file__).parent
DEFS = HERE / "mutants" / "pqz-pool-l0-l1"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DEFS))
from mutants_lib import main  # noqa: E402


def load(task):
    """task `task`'s mutants, from its definition file"""
    spec = importlib.util.spec_from_file_location(f"pool_mutants_{task}", DEFS / f"{task}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MUTANTS


TASKS = {t: load(t) for t in sorted(p.stem for p in DEFS.glob("*.py") if not p.stem.startswith("_"))}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-pqz-pool")
