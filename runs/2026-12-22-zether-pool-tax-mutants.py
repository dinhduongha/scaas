# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Zether taxed payment plan's mutants, Part 2 (docs/superpowers/plans/2026-12-22-zether-taxed-payment.md, Global
Constraints): one list per task, chosen by ZTAX_TASK=<id>, each defined in runs/mutants/zether-pool-tax/<id>.py (run in this
module's namespace, in ORDER); record runs/2026-12-22-zether-pool-tax-<id>-mutants.txt (full output in the git-ignored .log
beside it). runs/mutants_lib.py on scripts/mutant_guard.py, as Part 1's runner (2026-12-22-zether-tax-mutants.py).
Usage: ZTAX_TASK=<id> python3 runs/2026-12-22-zether-pool-tax-mutants.py check | run [name ...]
UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

PL = "clients/zether-prover/pool"
EVM = "smartcontracts/evm"
CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "../../../scripts/capped "


def pool(file, name):
    """One test of the pool crate, by its name in one file."""
    return f"cd {PL} && {CAPPED}cargo test --locked --release --features test-hooks --test {file} -- {name}"


def ua(target, name):
    """One test of ua-rs, by its name in one file."""
    return f"cd clients/ua-rs && {CAPPED.replace('../../../', '../../')}cargo test --locked --features vectors --test {target} -- --exact {name}"


def forge(path, name):
    """One forge test at the default set, by its name in one file."""
    return (
        f"cd {EVM} && {CAPPED.replace('../../../', '../../')}forge test --match-path '{path}' --match-test '^{name}\\('"
    )


TASKS = {}
ORDER = ["P1", "P2", "P3", "P5", "PC", "MR", "PD", "P12", "P13", "P14"]
DEFS = Path(__file__).parent / "mutants" / "zether-pool-tax"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("ZTAX_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZTAX_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-22-zether-pool-tax")
