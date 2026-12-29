# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L3 plan's mutants (docs/superpowers/plans/2026-12-09-pqz-anonymity-l3.md, Global Constraints): one list
per task, chosen by POOL_TASK=<n>, each defined in runs/mutants/pqz-pool-l3/<n>.py (run in this module's namespace, in
ORDER); record runs/2026-12-09-pqz-pool-l3-<n>-mutants.txt (full output in the git-ignored .log beside it).
runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing
from HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: POOL_TASK=<n> python3 runs/2026-12-09-pqz-pool-l3-mutants.py check | run [name ...]
Heavy commands run through scripts/capped (CAPPED_SLOT from the caller's environment). UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

UA = "clients/ua-rs"


def ua_test(args):
    """A `ua-rs` test command, from the worktree root, through scripts/capped."""
    return f"cd {UA} && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline {args}"


TASKS = {}
ORDER = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "12b", "13", "lease", "store", "amount", "unserved", "kemkeep", "chain", "b0", "b1", "b2", "b3", "b6", "m1", "14", "15", "15b", "16", "17", "18", "19", "19b", "20", "21", "22", "23", "23b", "24", "25", "m2", "f1", "p3", "seal"]
DEFS = Path(__file__).parent / "mutants" / "pqz-pool-l3"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-09-pqz-pool-l3")
