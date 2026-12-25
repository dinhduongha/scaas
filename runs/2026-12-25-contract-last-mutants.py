# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the last contract PR before the freeze (branch contract-last): `RH2` (docs/superpowers/plans/
2026-12-24-role-holder-level.md, CTR-GOV-0038: RH1's first mutant against RH2's tests), one list per task, chosen by
LAST_TASK=<id>; record runs/2026-12-25-contract-last-<id>-mutants.txt (full output in the git-ignored .log beside it).
runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test.
Usage: LAST_TASK=<id> python3 runs/2026-12-25-contract-last-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

EVM = "smartcontracts/evm"


def forge(path, test):
    return f"cd {EVM} && ../../scripts/capped forge test --match-path '{path}' --match-test '{test}'"


_GOV = f"{EVM}/src/governance/GovernanceLib.sol"
_NO_LEVEL = [(_GOV, "uint8 level = levelOf(s);", "uint8 level = 0;")]


def _level_dropped(name, path, test):
    return (name, _NO_LEVEL, forge(path, test), test)


TASKS = {
    "RH2": [
        _level_dropped(
            "level-clause-dropped-bit5",
            "test/zether/pool/PoolExclude.t.sol",
            "test_poolToken_bit5_everyLevelAndGrantee",
        ),
        _level_dropped(
            "level-clause-dropped-bit34",
            "test/as/confidential/ZetherTaxConfig.t.sol",
            "test_bit34_msigHolder_kinds10_11",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("LAST_TASK", "")
    if task not in TASKS:
        sys.exit(f"LAST_TASK must be one of {' '.join(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-25-contract-last")
