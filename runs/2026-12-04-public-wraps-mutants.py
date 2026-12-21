#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The public wraps plan's mutant runner (docs/superpowers/plans/2026-12-04-public-wraps.md, Global constraints): one list per
task in runs/mutants/public-wraps/<task>.py (its `MUTANTS`, this file's helpers in scope), selected by PW_TASK=<id>, on
runs/mutants_lib.py (scripts/mutant_guard.py: a deadline per mutant, the restore on every exit, a dirty target refused;
ARCH-POS-23). Each mutant names the test that must kill it and that test's name as the text its failing output must hold,
so `killed elsewhere` counts as a survivor. A forge mutant runs in the mutants lane (smartcontracts/evm/script/pqz/at-set.sh
mutants; a command naming test/v2 builds the pre-move factory there first), its forge through scripts/capped (`$CAPPED`, set
here from the work tree, so no machine path is written into the record).

  PW_TASK=A1 python3 runs/2026-12-04-public-wraps-mutants.py check | run [name...]

Record: runs/2026-12-04-public-wraps-<task>-mutants.txt; the full output in the git-ignored .log beside it. UNAUDITED tooling."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutants_lib as L  # noqa: E402

os.environ.setdefault("CAPPED", str(L.ROOT / "scripts" / "capped"))
os.environ.setdefault("CARGO_INCREMENTAL", "0")

FAC = "smartcontracts/evm/src/factory/OpenFactory.sol"
LIB = "smartcontracts/evm/src/factory/OpenFactoryLib.sol"


def forge(path, test, d):
    """One forge test in the mutants lane, its compile set the test's directory."""
    return (
        f"smartcontracts/evm/script/pqz/at-set.sh mutants env FOUNDRY_TEST=test/{d} FOUNDRY_OUT=out/t-{d} "
        f'FOUNDRY_CACHE_PATH=cache/t-{d} "$CAPPED" forge test --match-path {path} --match-test {test}'
    )


DIR = Path(__file__).resolve().parent / "mutants" / "public-wraps"


def load():
    """Each task's list from DIR/<task>.py (its `MUTANTS`), run with this file's helpers in scope."""
    tasks = {}
    for f in sorted(DIR.glob("*.py")):
        ns = {"L": L, "forge": forge, "FAC": FAC, "LIB": LIB}
        exec(compile(f.read_text(), str(f), "exec"), ns)
        tasks[f.stem] = ns["MUTANTS"]
    return tasks


TASKS = load()
# a fresh anvil or a local Nethermind copy and the real provers (scripts/e2e-public-wraps.sh, scripts/e2e-public-wraps-pqz.sh):
# CI's sweep names the committed record
LOCAL_ONLY = {"B6anvil", "B6copy"}

if __name__ == "__main__":
    task = os.environ.get("PW_TASK", "")
    if task not in TASKS:
        raise SystemExit(f"PW_TASK: one of {sorted(TASKS)}")
    L.main(task, TASKS[task], prefix="2026-12-04-public-wraps", local_only=LOCAL_ONLY)
