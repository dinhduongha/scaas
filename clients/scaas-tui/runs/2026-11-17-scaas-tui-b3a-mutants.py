# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan B3a (the multi-PTY harness), one mutant per check of its smoke `two_ptys` (the SDK plan's runner form:
clients/scaas-sdk/runs/mutants_lib.py): the Matrix password drawn (the byte scan); the login typed into the form never sent
(the sign-in never shown). Each run starts one anvil and one Synapse (Docker, --memory 1g). Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = ("cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
     "--features pqchat,dev-chain-profiles,test-hooks --test group two_ptys -- --ignored ")
MUTANTS = [
    ("the Matrix password drawn",
     [("clients/scaas-tui/src/vm/chat.rs", "(USER, false), (PASSWORD, true)]", "(USER, false), (PASSWORD, false)]")],
     T),
    ("the login typed never sent",
     [("clients/scaas-tui/src/runner.rs", "let login = login.map(|l| (l.homeserver, l.user, l.password));",
       "let login = login.filter(|_| false).map(|l| (l.homeserver, l.user, l.password));")],
     T),
]

if __name__ == "__main__":
    L.main("b3a", MUTANTS)
