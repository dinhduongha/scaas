# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutant lists of `scaas-tui` for the CI sweep (.github/workflows/mutants.yml, ARCH-POS-0032): one task per list
`clients/scaas-tui/runs/<date>-scaas-tui-<task>-mutants.py`, read where it is (no row is copied), judged and recorded by
runs/mutants_lib.py. A row without a text of its own expects the test its command names, as the TUI's own runner does
(`intended`, clients/scaas-sdk/runs/mutants_lib.py). `TUI_TASK` selects a task; without it `check` reads every list.
  gh workflow run mutants.yml --ref <branch> -f runner=runs/2026-12-30-scaas-tui-mutants.py -f selector=TUI_TASK -f tasks=all
The commands build offline in clients/scaas-tui, clients/pqchat-core, clients/scaas-sdk, clients/scaas-cli and scaas-node (named here so that
the sweep fetches their lockfiles).
What a cell needs beyond cargo: `b2c`, `b3`, `b3t`, `s9-activity`, `s9-relay`, `s9-topics` and `s9b` (they build scaas-node too), `s9-vault`, `s9-zether`, `t11` and `gaps` hold rows whose test starts anvil and
deploys the contracts (the cell's Foundry and vendor/ are enough). `b3a` and `s9-user-profiles` start Synapse in Docker:
`LOCAL_ONLY` (ARCH-POS-0032), the sweep names their record and is red without one. `HELD` names a test that is red without a mutant: its rows stay out of the
verdict and each run prints them; empty since `b3_tokens` is green (79bc152cf)."""

import importlib.util
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runs"))
import mutants_lib as L  # noqa: E402  (first: each list's own `import mutants_lib` then finds this one)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SDK = load("sdk_mutants_lib", ROOT / "clients/scaas-sdk/runs/mutants_lib.py")


def rows(path):
    out = []
    for m in load("tui_list", path).MUTANTS:
        want = SDK.intended(m[2], m[3] if len(m) > 3 else None)
        out.append((*m[:3], want) if want else m[:3])
    return out


NAME = re.compile(r"\d{4}-\d\d-\d\d-scaas-tui-(.+)-mutants\.py$")
LISTS = {NAME.search(p.name)[1]: rows(p) for p in sorted((ROOT / "clients/scaas-tui/runs").glob("*-mutants.py"))}

LOCAL_ONLY = {"b3a", "s9-user-profiles"}

# A test red without a mutant judges nothing: its rows are left out, by name and reason, until it is green.
HELD = {}


def held(row):
    return next((why for test, why in HELD.items() if f" {test} " in f" {row[2]} "), None)


# what the sweep plans (`--plan`) and what a run judges: the same rows
TASKS = {t: [m for m in ms if not held(m)] for t, ms in LISTS.items()}

if __name__ == "__main__":
    task = os.environ.get("TUI_TASK", "all")
    for m in [m for t, ms in LISTS.items() if task in ("all", t) for m in ms if held(m)]:
        print(f"not judged: {m[0]}: {held(m)}")
    rows_of = [m for ms in TASKS.values() for m in ms] if task == "all" else TASKS[task]
    L.main(task, rows_of, prefix="2026-12-30-scaas-tui", local_only=LOCAL_ONLY)
