# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B2, second slice (the changes of a groupMode 0 session), one mutant per new check (the SDK plan's
runner form: clients/scaas-sdk/runs/mutants_lib.py). A pending session offered a leave; a removal built without the members
typed; a creation's epoch with a wrap left not kept; an epoch kept after its last wrap went. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqchat,test-hooks --test sessions "
MUTANTS = [
    ("a pending session offered a leave",
     [("clients/scaas-tui/src/vm/chat.rs", "            ChatOp::SessionDecline,\n        ],\n",
       "            ChatOp::SessionDecline,\n            ChatOp::SessionLeave,\n        ],\n")],
     T + "session_exits_reviewed_signed_on_confirm"),
    ("a removal built without the members typed",
     [("clients/scaas-tui/src/topics.rs", "                pq.remove(s, &ep.epoch, me, nonce()?, m, &payer)\n",
       "                pq.remove(s, &ep.epoch, me, nonce()?, &m[..0], &payer)\n")],
     T + "session_exits_reviewed_signed_on_confirm"),
    ("a creation's epoch with a wrap left not kept",
     [("clients/scaas-tui/src/topics.rs", "                if k.out.sent < k.out.wraps.len() {\n",
       "                if false && k.out.sent < k.out.wraps.len() {\n")],
     T + "session_wraps_left_after_creation"),
    ("an epoch kept after its last wrap went",
     [("clients/scaas-tui/src/topics.rs", "            if !matches!(r, Ok(None)) {\n",
       "            if true || !matches!(r, Ok(None)) {\n")],
     T + "session_wraps_left_after_creation"),
    ("a creation's answer on the gas of a message not kept",
     [("clients/scaas-tui/src/topics.rs", "                if let Some(yes) = spend {\n",
       "                if let Some(yes) = spend.filter(|_| false) {\n")],
     T + "session_wraps_left_after_creation"),
    ("a creation's review says nothing of the cost of a message",
     [("clients/scaas-tui/src/topics.rs", "                crate::vm::chat::NO_GAS_FIGURE,\n", "                \"\",\n")],
     T + "session_created_reviewed_signed_on_confirm"),
    ("a creation's form says nothing of the cost of a message",
     [("clients/scaas-tui/src/ui/backup.rs", "Nothing is signed before Ctrl-Y. A message goes to the chain; its cost:\",\n            crate::vm::chat::NO_GAS_FIGURE,\n",
       "Nothing is signed before Ctrl-Y. A message goes to the chain; its cost:\",\n")],
     T + "session_created_reviewed_signed_on_confirm"),
    ("an acceptance's form says nothing of the cost of a message",
     [("clients/scaas-tui/src/ui/backup.rs", "Kept on this device, nothing signed. A message goes to the chain; its cost:\",\n            crate::vm::chat::NO_GAS_FIGURE,\n",
       "Kept on this device, nothing signed. A message goes to the chain; its cost:\",\n")],
     T + "session_found_previewed_accepted_opened"),
    ("a signed creation stopped by its answer's store",
     [("clients/scaas-tui/src/topics.rs", "                    self.spend_signed(&k.out.session_id, yes).await;\n",
       "                    self.spend(&k.out.session_id, yes).await?;\n")],
     T + "a_signed_creation_outlives_its_answer"),
    ("an open session never asks for its gas",
     [("clients/scaas-tui/src/app/chat.rs", "r.as_ref().is_ok_and(|t| t.asks_spend)", "r.as_ref().is_ok_and(|_| false)")],
     T + "an_open_session_asks_for_its_gas"),
    ("a yes with no figure shown kept as one with a figure",
     [("clients/scaas-tui/src/topics.rs", "        ChainSpend::YesWithoutFigure\n", "        ChainSpend::YesWithFigure\n")],
     T + "an_open_session_asks_for_its_gas"),
]

if __name__ == "__main__":
    L.main("b2b", MUTANTS)
