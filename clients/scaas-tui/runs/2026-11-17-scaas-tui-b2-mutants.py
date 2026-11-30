# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B2, first slice (PqChat sessions of groupMode 0), one mutant per new check (the SDK plan's
runner form: clients/scaas-sdk/runs/mutants_lib.py). A pending session opened (its stores read) instead of previewed; a
declined session still listed; a session's message drawn raw; a session's creation sent although within_review() is
false. Modes `run` and `check`."""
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
    ("a pending session opened instead of previewed",
     [("clients/scaas-tui/src/app/chat.rs", "                        _ => vec![Cmd::ChatPreview { s: x, key, ua }],\n",
       "                        _ => vec![Cmd::ChatOpen { s: x, key, ua }],\n")],
     T + "session_found_previewed_accepted_opened"),
    ("a declined session still listed",
     [("clients/scaas-tui/src/matrix.rs",
       "            .filter(|f| f.consent != pqchat_core::consent::Consent::Declined)\n",
       "            .filter(|_| true)\n")],
     T + "session_declined_not_listed"),
    ("a session's message drawn raw",
     [("clients/scaas-tui/src/ui/chat.rs", "                            put(doc, lead.into(), l, look, w);\n",
       "                            doc.push(Line::from(format!(\"{lead}{l}\")));\n")],
     T + "session_found_previewed_accepted_opened"),
    ("a session's creation sent although within_review() is false",
     [("clients/scaas-tui/src/topics.rs", "                let next = if k.within_review(&call) {\n",
       "                let next = if true || k.within_review(&call) {\n")],
     T + "session_created_reviewed_signed_on_confirm"),
]

if __name__ == "__main__":
    L.main("b2", MUTANTS)
