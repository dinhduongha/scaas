# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L4 plan's mutants (docs/superpowers/plans/2026-12-09-pqz-anonymity-l4.md, Global Constraints, with the
edits of 2026-12-23-pqz-pool-key-refresh.md): one list per task, chosen by POOL_TASK=<n>, each defined in
runs/mutants/pqz-pool-l4/<n>.py (run in this module's namespace, in task order); record
runs/2026-12-09-pqz-pool-l4-<n>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: POOL_TASK=<n> python3 runs/2026-12-09-pqz-pool-l4-mutants.py check | run [name ...]
Heavy commands run through scripts/capped (CAPPED_SLOT from the caller's environment). UNAUDITED tooling."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SDK_FEATURES = "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin"


def sdk_test(args, features=SDK_FEATURES):
    """A `scaas-sdk` test command (the plan's G-sdk cell), from the worktree root, through scripts/capped."""
    return f"cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --features {features} {args}"


def rpc_test(args):
    """A `scaas-rpc` test command (G-rpc), from the worktree root, through scripts/capped."""
    return f"cd clients/scaas-rpc && ../../scripts/capped cargo test --locked --all-features {args}"


TASKS = {}
DEFS = Path(__file__).parent / "mutants" / "pqz-pool-l4"
ORDER = sorted((p.stem for p in DEFS.glob("*.py")), key=lambda t: (int(re.match(r"\d*", t).group() or 0), t))
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(TASKS) == sorted(ORDER), "a definition file that defines no task of its name"

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-09-pqz-pool-l4")
