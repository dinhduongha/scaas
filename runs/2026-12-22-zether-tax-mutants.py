# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Zether taxed payment plan's mutants, Part 1 (docs/superpowers/plans/2026-12-22-zether-taxed-payment.md, Global
Constraints): one list per task, chosen by ZTAX_TASK=<id>, each defined in runs/mutants/zether-tax/<id>.py (run in this
module's namespace, in ORDER); record runs/2026-12-22-zether-tax-<id>-mutants.txt (full output in the git-ignored .log beside
it). runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing
from HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: ZTAX_TASK=<id> python3 runs/2026-12-22-zether-tax-mutants.py check | run [name ...]
Heavy commands run through scripts/capped, one scope a command; inside a scope (`scripts/capped python3 ... run`, the whole
batch in one slot) they run directly. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

ZP = "clients/zether-prover"
CK = "clients/clientkeys"
EVM = "smartcontracts/evm"
SDK = "clients/scaas-sdk"
CAPPED = "" if os.environ.get("CAPPED_SCOPE") else "../../scripts/capped "


def zp(target, name, features="hazmat,test-hooks"):
    """One test of zether-prover, by its name in one target (`--lib` or `--test <file>`)."""
    return f"cd {ZP} && {CAPPED}cargo test --locked -j 2 --features {features} {target} -- {name}"


def ua(target, name):
    """One test of ua-rs, by its name in one file."""
    return f"cd clients/ua-rs && {CAPPED}cargo test --locked --features vectors --test {target} -- --exact {name}"


def sdk(name, target="--test confidential"):
    """One test of the SDK, by its name in one target."""
    return f"cd {SDK} && {CAPPED}cargo test --locked --features zether,admin {target} -- --exact {name}"


def ck(file, name):
    """One test of clientkeys, by its name (light: no capped)."""
    return f"cd {CK} && node --test --test-name-pattern='{name}' test/{file}"


def forge(path, name):
    """One forge test at the default set, by its name in one file."""
    return f"cd {EVM} && {CAPPED}forge test --match-path '{path}' --match-test '^{name}\\('"


TASKS = {}
ORDER = ["Z1", "Z2", "Z3", "Z4", "Z5", "Z6", "ZR", "Z7", "ZF", "Z8", "Z9", "ZC1", "ZC2", "ABS", "ABSP", "FRZ", "Z23", "T5", "ZD", "T6", "ZE", "C1", "C2", "S4", "S5"]
DEFS = Path(__file__).parent / "mutants" / "zether-tax"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("ZTAX_TASK", "")
    if task not in TASKS:
        sys.exit(f"ZTAX_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-22-zether-tax")
