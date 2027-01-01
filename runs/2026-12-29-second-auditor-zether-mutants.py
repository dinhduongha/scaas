# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The second auditor plan's Zether mutants (docs/superpowers/plans/2026-12-27-second-auditor.md): one list per task, chosen by
SAZ_TASK=<id>, each defined in runs/mutants/second-auditor-zether/<id>.py (run in this module's namespace, in ORDER); record
runs/2026-12-29-second-auditor-zether-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from HEAD refused). Each mutant
names its killing test and that test's failure text.
Usage: SAZ_TASK=<id> python3 runs/2026-12-29-second-auditor-zether-mutants.py check | run [name ...]
Heavy commands run through scripts/capped, one scope a command; inside a scope they run directly. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

ZP = "clients/zether-prover"
SRC = f"{ZP}/src"
POOL = f"{ZP}/pool/src"
CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "scripts/capped "


def zp(file, name):
    """One test of zether-prover, by its name in one file."""
    return f"cd {ZP} && {CAPPED and '../../' + CAPPED}cargo test --locked -j 2 --features hazmat,test-hooks --test {file} -- --exact {name}"


def pool(file, name):
    """One test of the pool crate, by its name in one file."""
    return f"cd {ZP}/pool && {CAPPED and '../../../' + CAPPED}cargo test --locked --release --features test-hooks --test {file} -- --exact {name}"


def forge(path, name):
    """One forge test at the default set, by its name in one file."""
    return f"cd smartcontracts/evm && {CAPPED and '../../' + CAPPED}forge test --match-path '{path}' --match-test '^{name}\\('"


TASKS = {}
ORDER = ["Z1", "Z2", "Z3", "Z3t", "Z4", "Z5", "Z6", "Z7", "Z8", "Z8t", "Z9", "Z10", "Z11"]
DEFS = Path(__file__).parent / "mutants" / "second-auditor-zether"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("SAZ_TASK", "")
    if task not in TASKS:
        sys.exit(f"SAZ_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-29-second-auditor-zether")
