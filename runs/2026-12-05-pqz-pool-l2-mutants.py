#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L2 plan's mutant runner (docs/superpowers/plans/2026-12-05-pqz-anonymity-l2.md, Global Constraints): one list
per task in runs/mutants/pqz-pool-l2/<task>.py (its `MUTANTS`, this file's helpers in scope), selected by POOL_TASK=<n>, on
runs/mutants_lib.py (scripts/mutant_guard.py: a deadline per mutant, the restore on
every exit, a dirty target refused; ARCH-POS-23). Each mutant names the test that must kill it and that test's name as the
text its failing output must hold, so `killed elsewhere` counts as a survivor. A forge mutant runs in the mutants lane
(smartcontracts/evm/script/pqz/at-set.sh mutants), its forge through scripts/capped (`$CAPPED`, set here from the work tree,
so no machine path is written into the record); a node mutant runs its one test through scripts/capped.

  POOL_TASK=2 [MUTANT_JOBS=2] python3 runs/2026-12-05-pqz-pool-l2-mutants.py check | run [name...]

Forge mutants run MUTANT_JOBS (default 2, at most 4; owner 2026-12-16) at a time, each worker in its own lane
scratchpad/lanes/mutants-<k>/ (runs/mutants_lib.py `Lanes`); a list with a node mutant runs serially as before.

Record: runs/2026-12-05-pqz-pool-l2-<task>-mutants.txt; the full output in the git-ignored .log beside it. UNAUDITED tooling."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutants_lib as L  # noqa: E402

os.environ.setdefault("CAPPED", str(L.ROOT / "scripts" / "capped"))
os.environ.setdefault("CARGO_INCREMENTAL", "0")

RTR = "smartcontracts/evm/src/governance/GovernanceRouter.sol"
PIPE = "smartcontracts/evm/src/metatx/MtxPipelineLib.sol"
TYPED = "scaas-node/src/typed.rs"


def forge(path, test, d):
    """One forge test in the mutants lane, its compile set the test's directory."""
    return (
        f"smartcontracts/evm/script/pqz/at-set.sh mutants env FOUNDRY_TEST=test/{d} FOUNDRY_OUT=out/t-{d} "
        f'FOUNDRY_CACHE_PATH=cache/t-{d} "$CAPPED" forge test --match-path {path} --match-test {test}'
    )


def node(test):
    return f'cd scaas-node && "$CAPPED" cargo test -j 2 --lib -- {test} --exact'


DIR = Path(__file__).resolve().parent / "mutants" / "pqz-pool-l2"


def load():
    """Each task's list from DIR/<task>.py (its `MUTANTS`), run with this file's helpers in scope."""
    tasks = {}
    for f in sorted(DIR.glob("*.py")):
        ns = {"L": L, "forge": forge, "node": node, "RTR": RTR, "PIPE": PIPE, "TYPED": TYPED}
        exec(compile(f.read_text(), str(f), "exec"), ns)
        tasks[f.stem] = ns["MUTANTS"]
    return tasks


TASKS = load()

# the inputs a fresh CI runner lacks (runs/mutants_lib.py --prepare, .github/workflows/mutants.yml), by the commands that
# read them: the default build of src and test/helpers (e2e.py's self-test, test_pq_verifiers.py), the release build beside
# it (test_e2e_linked.py), e2e.py's prover (ragequitfit_chain.py's self-test)
BUILD = "cd smartcontracts/evm && forge build src test/helpers"
RELEASE = "cd smartcontracts/evm && script/release.sh forge build src"
PROVER = "cd pqz-core/ffi && cargo build --release --locked -j 2 --features prove --example pqz_prove"


def prepare(mutants):
    cmds = " ".join(m[2] for m in mutants)
    parts = [
        BUILD if any(s in cmds for s in ("e2e.py --self-test", "test_pq_verifiers.py", "test_e2e_linked.py")) else None,
        RELEASE if "test_e2e_linked.py" in cmds else None,
        PROVER if "ragequitfit_chain.py self-test" in cmds else None,
    ]
    return " && ".join(f"({p})" for p in parts if p) or None


PREPARE = {t: prepare(m) for t, m in TASKS.items()}
# U2's ds-chain-step-with-gen runs the local PQZ Nethermind copy (a scaas/nethermind-pqz image, never pushed): CI names
# the committed record runs/2026-12-05-pqz-pool-l2-U2-mutants.txt
LOCAL_ONLY = {"U2"}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        raise SystemExit(f"POOL_TASK: one of {sorted(TASKS)}")
    L.main(task, TASKS[task], prefix="2026-12-05-pqz-pool-l2", lanes=L.Lanes(), local_only=LOCAL_ONLY)
