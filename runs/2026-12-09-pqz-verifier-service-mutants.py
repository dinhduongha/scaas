# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ verifier service plan's mutants (docs/superpowers/plans/2026-12-09-pqz-verifier-service.md, Global
Constraints): one list per task, chosen by VS_TASK=<id>, each defined in runs/mutants/pqz-verifier-service/<id>.py (run in
this module's namespace, in ORDER); record runs/2026-12-09-pqz-verifier-service-<id>-mutants.txt (full output in the
git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for
byte, a target differing from HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: VS_TASK=<id> python3 runs/2026-12-09-pqz-verifier-service-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SVC = "scaas-pqz-verifier"
PC = "pqz-core"


def cargo(crate, args):
    return f"CARGO_INCREMENTAL=0 scripts/capped cargo test --locked --manifest-path {crate}/Cargo.toml {args}"


def svc(target, test):
    """One test of the service crate: `target` is `--lib` or a test file's name."""
    where = target if target == "--lib" else f"--test {target}"
    return cargo(SVC, f"{where} {test}")


TASKS = {}
ORDER = ["13b", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "16", "review", "21", "22"]
DEFS = Path(__file__).parent / "mutants" / "pqz-verifier-service"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("VS_TASK", "")
    if task not in TASKS:
        sys.exit(f"VS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-09-pqz-verifier-service")
