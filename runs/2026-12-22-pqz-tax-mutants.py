# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ taxed payment plan's mutants (docs/superpowers/plans/2026-12-22-pqz-taxed-payment.md, Global Constraints): one
list per task, chosen by TAX_TASK=<id>, each defined in runs/mutants/pqz-tax/<id>.py (run in this module's namespace, in
ORDER); record runs/2026-12-22-pqz-tax-<id>-mutants.txt (full output in the git-ignored .log beside it).
runs/mutants_lib.py on scripts/mutant_guard.py (baseline first, every file restored byte for byte, a target differing from
HEAD refused). Each mutant names its killing test and that test's failure text.
Usage: TAX_TASK=<id> python3 runs/2026-12-22-pqz-tax-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SET = "n2304-kmax4096"
CK = "clients/clientkeys"
PC = "pqz-core"
EVM = "smartcontracts/evm"


def ck(file, name):
    """One test of clientkeys, by its name (light: no capped)."""
    return f"cd {CK} && node --test --test-name-pattern='{name}' test/{file}"


def forge(path, test):
    """One forge test at the default set, in the lane of the mutants (script/pqz/lanes.sh)."""
    return (
        f"{EVM}/script/pqz/at-set.sh mutants ../../../../../scripts/capped forge test"
        f" --match-path '{path}' --match-test '{test}'"
    )


def ua(args):
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked {args}"


def sdk(args):
    return (
        "cd clients/scaas-sdk && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked"
        f" --features vault,account,wallet,zether,pqz,pqz-set-{SET},admin {args}"
    )


TASKS = {}
ORDER = [
    "A1",
    "A2",
    "A4",
    "A5",
    "A6",
    "A7",
    "A8",
    "A9",
    "A10",
    "A11",
    "A11b",
    "F1",
    "R4",
    "M1",
    "A12",
    "S6",
    "B1",
    "B2",
    "PA1",
    "PA2",
    "PA3",
    "PA4",
    "PA5",
    "PA6",
    "PA7",
]
ORDER += ["C1", "C2", "C3", "C4", "C6", "C7", "C16", "C17"]  # Part C
ORDER += ["D1", "D2", "D8"]  # Part D; D1.py holds D7's list too, D2.py that of D2 to D5, D8.py that of D9
ORDER += ["M4", "M5", "M6", "M8"]  # the msig plan: M2 to M4, M5, M6, M7 and M8
ORDER += ["PD0", "PD1"]  # Part PD
ORDER += ["RV"]  # the fixes of the pre-merge review of pqz-opening-debits
ORDER += ["PC6", "PC6b", "PC6c"]  # Tasks PC1 to PC6
ORDER += ["RH1"]  # the role-holder level (plan 2026-12-24-role-holder-level)
ORDER += ["ABS1"]  # the auditor the sender names, PQZ (plan 2026-12-24-auditor-by-sender Task 1)
ORDER += ["RV2"]  # the fixes of the pre-merge review of pqz-tax-contract
ORDER += ["RL4"]  # the fixes of the pre-merge review of PQZ pool L4 PR 1
ORDER += ["E1", "E3", "E4"]  # Part E: E1.py holds E2's list too, E3.py that of E5 and E6, E4.py that of E7
ORDER += ["PE1", "PE2"]  # Part PE: PE1.py the rules, PE2.py the operation and PE3's scan
ORDER += ["ACV"]  # the key version in the list consent (ABS-0006, review row A-1)
ORDER += ["NF", "ABN"]  # the node: Tasks F1 to F3; the auditor plan's Task 3 and the role-holder level plan's RH4
ORDER += ["ABV"]  # the verifier service: the auditor the sender names (the auditor plan's Task 3, 3P)
ORDER += ["NR1"]  # the fixes of the review of the node round's part 1
DEFS = Path(__file__).parent / "mutants" / "pqz-tax"
for _task in ORDER:
    _path = DEFS / f"{_task}.py"
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)
assert sorted(p.stem for p in DEFS.glob("*.py")) == sorted(ORDER), "a definition file outside ORDER"

if __name__ == "__main__":
    task = os.environ.get("TAX_TASK", "")
    if task not in TASKS:
        sys.exit(f"TAX_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-22-pqz-tax")
