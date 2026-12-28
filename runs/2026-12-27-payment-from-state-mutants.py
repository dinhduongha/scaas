# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of docs/superpowers/plans/2026-12-27-payment-from-state.md: one list per task, chosen by PFS_TASK=<id>, each
defined in runs/mutants/payment-from-state/<id>.py (run in this module's namespace, in ORDER); record
runs/2026-12-27-payment-from-state-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py. Each mutant names its killing test and that test's failure text.
Usage: PFS_TASK=<id> python3 runs/2026-12-27-payment-from-state-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"
CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "../../scripts/capped "


def forge(path, name):
    """One forge test at the default set, by its name in one file."""
    return f"cd {EVM} && {CAPPED}forge test --match-path '{path}' --match-test '^{name}\\('"


def cargo(crate, features, target, name):
    """The tests `name` of one target of a client crate."""
    crate = f"cd clients/{crate} && CARGO_INCREMENTAL=0 {CAPPED}cargo test --locked"
    return f"{crate} --features {features} {target} -- {name}"


def ua(target, name):
    return cargo("ua-rs", "vectors", target, name)


def zp(target, name):
    return cargo("zether-prover", "hazmat,test-hooks", f"--test {target}", name)


def sdk(features, name):
    return cargo("scaas-sdk", features, "--lib", name)


def node(path):
    return f"cd clients/clientkeys && {CAPPED}node --test {path}"


TASKS = {}
ORDER = ["C1", "B1", "A1", "A2", "A1p", "A1s", "A2s", "B2", "B4", "C3", "E1", "A3", "B3", "A4", "C2", "C4", "E2", "E3"]
DEFS = Path(__file__).parent / "mutants" / "payment-from-state"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("PFS_TASK", "")
    if task not in TASKS:
        sys.exit(f"PFS_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-27-payment-from-state")
