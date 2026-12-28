# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The older SDK mutants anchored again after the pool rounds (2b57483fd), as tasks CI's sweep can run
(.github/workflows/mutants.yml takes runs/<name>-mutants.py only, and mutant names of letters, digits, `.`, `_` and `-`).
Each row stays in its list under clients/scaas-sdk/runs/ (its tests in clients/scaas-sdk and clients/scaas-profile); here it gets a plain name, and the test its command names as the
expected text. A task is one of those lists, chosen by AL4M_TASK=<id>.
Usage: AL4M_TASK=<id> python3 runs/2026-12-26-after-l4-moved-mutants.py check | run [name ...]. UNAUDITED tooling."""

import importlib.util
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mutants_lib import main

LISTS = {
    "2026-11-17-scaas-sdk-gasR": [
        "F2: the row's lane state misread",
    ],
    "2026-11-17-scaas-sdk-r1120": [
        "M5, F24: a KEM record not compared with its own encoding",
    ],
    "2026-11-17-scaas-sdk-r20reg": [
        "a registration step not held to half the block at its quote",
        "an acceptance's slot kind not read",
        "an update not counted by its members",
    ],
    "2026-11-17-scaas-sdk-t10": [
        "report a terminal state on GivenUpByEveryNode",
    ],
    "2026-11-17-scaas-sdk-t13": [
        "a registered UA written again",
        "a registered UA written again from its blob",
        "the KEM repair ignores a stored key",
    ],
    "2026-11-17-scaas-sdk-t13cache": [
        "the cache written on a registry with the precompile (no probe)",
        "a stored part written again",
    ],
    "2026-11-17-scaas-sdk-t13d": [
        "P3: a discovered first endpoint is decisive",
        "P3: resend ignores a bound relayer",
    ],
    "2026-11-17-scaas-sdk-t13e": [
        "2: terminal rows never pruned",
        "2: a non-terminal row pruned too",
    ],
    "2026-11-17-scaas-sdk-t13msig": [
        "landed from the receipt",
    ],
    "2026-11-17-scaas-sdk-t13s123": [
        "S2: storePqzPop landed when proven (pqzKeyAt.proven), not when stored",
    ],
    "2026-11-17-scaas-sdk-t15b": [
        "decoys may be the holder or a real recipient",
    ],
    "2026-11-17-scaas-sdk-t16c": [
        "the proof on the async worker",
    ],
    "2026-11-17-scaas-sdk-t20b": [
        "the Zether consent over another epoch",
    ],
    "2026-11-17-scaas-sdk-t26": [
        "A-7: a write target falls back on a failed read",
        "B2-1: Linea's fees not taken",
        "B-13: every poll scans from the row's start",
    ],
    "2026-11-17-scaas-sdk-t38": [
        "the read made without the profile field",
        "an answer of any length read",
        "the L1 fee over the calldata only",
    ],
    "2026-11-17-scaas-sdk-t41evm": [
        "an imported operation signed again",
    ],
    "2026-11-28-user-profiles-r1": [
        "C-3 accept_rollback does nothing",
    ],
    "2026-11-28-user-profiles-w4": [
        "Op::state reading an imported row",
        "Op::state reading an imported row (an attacker's import)",
        "follow_imported sending instead of following",
        "resend accepting an imported row",
    ],
    "2026-11-30-user-profiles-w2fix": [
        "R2-B-4: a registration's quote not held to half the block at submit",
    ],
    "2026-12-03-core-l0-t5": [
        "CZT-7 a burn takes the auditor key again",
        "CZT-8 the auditor's exclusion dropped",
    ],
}


def _load(path):
    spec = importlib.util.spec_from_file_location(re.sub(r"\W", "_", path.stem), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rows():
    """The named rows of each list. The lists import the SDK's own `mutants_lib`, not the one above."""
    runs = HERE.parent / "clients/scaas-sdk/runs"
    ours, path = sys.modules.pop("mutants_lib", None), sys.path[:]
    try:
        sys.path.insert(0, str(runs))
        sdk = _load(runs / "mutants_lib.py")
        tasks = {}
        for stem, names in LISTS.items():
            module = _load(runs / f"{stem}-mutants.py")
            lists = getattr(module, "TASKS", None) or {"": module.MUTANTS}
            rows = {m[0]: m for rows in lists.values() for m in rows}
            tasks[re.sub(r"^[\d-]+(scaas-sdk-)?", "", stem)] = [
                (
                    re.sub(r"[^A-Za-z0-9._]+", "-", n).strip("-"),
                    *rows[n][1:3],
                    *filter(None, [sdk.intended(*rows[n][2:4])]),
                )
                for n in names
            ]
        return tasks
    finally:
        sys.path[:] = path
        if ours is not None:
            sys.modules["mutants_lib"] = ours


TASKS = _rows()

if __name__ == "__main__":
    task = os.environ.get("AL4M_TASK", "")
    if task not in TASKS:
        sys.exit(f"AL4M_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-26-after-l4-moved")
