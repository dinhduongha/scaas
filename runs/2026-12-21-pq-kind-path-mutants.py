# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pq-kind-path plan's mutants (docs/superpowers/plans/2026-12-21-pq-kind-path.md, Global constraints): one list per
task, chosen by PKP_TASK=<n>, each defined in runs/mutants/pq-kind-path/<n>.py (run in this module's namespace, in ORDER);
record runs/2026-12-21-pq-kind-path-<n>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py
on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused). Each
mutant names its killing test and that test's failure text.
Usage: PKP_TASK=<n> python3 runs/2026-12-21-pq-kind-path-mutants.py check | run [name ...]
Heavy commands run through scripts/capped (CAPPED_SLOT from the caller's environment). UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"
S = f"{EVM}/script"


def py(test, *cases):
    """A script test of smartcontracts/evm, from the worktree root (light: no capped)."""
    return f"cd {EVM} && python3 -I script/{test} {' '.join(cases)}".rstrip()


TASKS = {}
LOCAL_ONLY = ()
ORDER = ["2", "3", "4", "5", "6", "8", "9", "10", "11", "12", "13", "14", "16", "17", "19", "21"]
DEFS = Path(__file__).parent / "mutants" / "pq-kind-path"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"
# script/test_pq_verifiers.py reads the verifiers' artifacts from forge's out/, which a fresh runner has not built: without
# them the baseline is red and the cell stops (CI run 52460673592, task 21)
PREP_OUT = f"cd {EVM} && forge build src/pqz/PqzKeyVerifier.sol src/ua/MlDsa.sol src/ua/FnDsa.sol"
PREPARE = {t: PREP_OUT for t, ms in TASKS.items() if any("test_pq_verifiers.py" in m[2] for m in ms)}

if __name__ == "__main__":
    task = os.environ.get("PKP_TASK", "")
    if task not in TASKS:
        sys.exit(f"PKP_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-21-pq-kind-path", local_only=LOCAL_ONLY)
