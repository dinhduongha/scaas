# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the landing of OFFCHAIN PQZ pool tokens (docs/superpowers/plans/2026-12-29-offchain-pool-landing.md): one list per
task, chosen by OPL_TASK=<id>, each defined in runs/mutants/offchain-pool-landing/<id>.py (run in this module's namespace); record
runs/2026-12-29-offchain-pool-landing-<id>-mutants.txt (full output in the git-ignored .log beside it). runs/mutants_lib.py on
scripts/mutant_guard.py: the baseline first, every file restored byte for byte, a target that differs from HEAD refused. Each mutant
names its killing test and that test's failure text.
Usage: OPL_TASK=<id> python3 runs/2026-12-29-offchain-pool-landing-mutants.py check | run [name ...]
Heavy commands run through scripts/capped. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SVC = "scaas-pqz-verifier"


def svc(target, test):
    """One test of the service crate, in its test file `target`."""
    return f"CARGO_INCREMENTAL=0 scripts/capped cargo test --locked --manifest-path {SVC}/Cargo.toml --test {target} {test}"


TASKS = {}
DEFS = Path(__file__).parent / "mutants" / "offchain-pool-landing"
for _path in sorted(DEFS.glob("*.py")):
    exec(compile(_path.read_text(), str(_path), "exec"), globals())  # noqa: S102 (our own definition files)

if __name__ == "__main__":
    task = os.environ.get("OPL_TASK", "")
    if task not in TASKS:
        sys.exit(f"OPL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-29-offchain-pool-landing")
