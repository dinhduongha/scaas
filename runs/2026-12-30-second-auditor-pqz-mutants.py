# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The second auditor plan's PQZ contract mutants (docs/superpowers/plans/2026-12-27-second-auditor.md, P8 to P14): one list per
part of a task, chosen by SAP_TASK=<id>, each defined in runs/mutants/second-auditor-pqz/<file>.py (run in this module's
namespace, in ORDER); record runs/2026-12-30-second-auditor-pqz-<id>-mutants.txt (full output in the git-ignored .log beside
it). runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from
HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: SAP_TASK=<id> python3 runs/2026-12-30-second-auditor-pqz-mutants.py check | run [name ...]
Heavy commands run through scripts/capped, one scope a command; inside a scope they run directly. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "../../scripts/capped "


def forge(path, name):
    """One forge test at the default set, by its name in one file."""
    return f"cd smartcontracts/evm && {CAPPED}forge test --match-path '{path}' --match-test '^{name}\\('"


TASKS = {}
ORDER = ["P8", "P9", "P10", "P11", "P11t", "P12", "P13", "P14"]
DEFS = Path(__file__).parent / "mutants" / "second-auditor-pqz"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("SAP_TASK", "")
    if task not in TASKS:
        sys.exit(f"SAP_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-30-second-auditor-pqz")
