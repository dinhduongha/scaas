# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B2: pqchat-core's listing of a tree session found from state (controller call 2026-11-30), one
mutant per new check (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py). The tree branch never taken; a
tree record naming another home listed. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/pqchat-core && ../../scripts/capped cargo test --locked --offline -j2 --test recovery a_tree_session_is_listed_as_one"
MUTANTS = [
    ("the tree branch never taken",
     [("clients/pqchat-core/src/recovery.rs", "        if matches!(num(at(rec, \"groupMode\")), Ok(1)) {\n",
       "        if matches!(num(at(rec, \"groupMode\")), Ok(7)) {\n")],
     T),
    ("a tree record naming another home listed",
     [("clients/pqchat-core/src/recovery.rs",
       "        if num(at(r, \"groupMode\"))? != 1 || h(at(r, \"homeChatContract\"))? != s.home {\n",
       "        if num(at(r, \"groupMode\"))? != 1 {\n")],
     T),
]

if __name__ == "__main__":
    L.main("tree-listing", MUTANTS)
