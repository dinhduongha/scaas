# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Zether pool L3 plan's mutants (docs/superpowers/plans/2026-12-09-zether-anonymity-l3.md, Global Constraints):
one list per task, chosen by ZPL3_TASK=<n>, each defined in runs/mutants/zether-pool-l3/<n>.py (run in this module's
namespace, in ORDER); record runs/2026-12-09-zether-pool-l3-<n>-mutants.txt (full output in the git-ignored .log beside
it). runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target
differing from HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: ZPL3_TASK=<n> python3 runs/2026-12-09-zether-pool-l3-mutants.py check | run [name ...]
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
ORDER = [
    "1",
    "2",
    "3",
    "4",
    "5",
    "6",
    "7",
    "8",
    "9",
    "10",
    "11",
    "11b",
    "12",
    "12s",
    "13",
    "14",
    "15",
    "16",
    "17",
    "18",
    "19",
    "21",
    "22",
    "22c",
    "23",
    "24",
    "25",
    "25b",
    "26",
    "rv",
]
DEFS = Path(__file__).parent / "mutants" / "zether-pool-l3"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("ZPL3_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZPL3_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-09-zether-pool-l3")
