# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui's gaps round (after plan T14 parts A and C): one mutant per new check (the SDK plan's runner form:
clients/scaas-sdk/runs/mutants_lib.py). The page key that never moved a view down (the scroll's empty `keep`); a topic body
drawn raw (the topics' PTY test's escape and OSC scan); a vault row without its UAs' kinds; no overwrite when a revealed
field is hidden (the vault e2e on anvil: needs anvil, forge, cast). Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
MUTANTS = [
    ("an empty keep pins the view to the top (a page key down moves nothing)",
     [("clients/scaas-tui/src/ui/layout.rs", "    if keep.is_empty() {\n    } else if keep.start < top {\n",
       "    if keep.start < top {\n")],
     T + "--features pqchat --test topics page_down_moves_the_view"),
    ("a topic body drawn raw",
     [("clients/scaas-tui/src/ui/topics.rs", "        put(doc, \" \".repeat(ind), l, look, w);\n",
       "        doc.push(Line::from(format!(\"{}{l}\", \" \".repeat(ind))));\n")],
     T + "--features pqchat,test-hooks --test pty topics_pty"),
    ("no kind under a vault row's UA",
     [("clients/scaas-tui/src/ui/vault.rs", "        doc.push(kind_line(kinds, &r.creator));\n", ""),
      ("clients/scaas-tui/src/ui/vault.rs", "            doc.push(kind_line(kinds, a));\n", ""),
      ("clients/scaas-tui/src/ui/vault.rs", "            doc.push(kind_line(kinds, m));\n", "")],
     T + "--features pqvault --test vault member_kinds_drawn"),
    ("no overwrite when a revealed field is hidden (the vault e2e's byte scan)",
     [("clients/scaas-tui/src/app/vault.rs",
       "        if self.vault_mut().is_some_and(|v| v.hide()) {\n            vec![Cmd::Overwrite]\n",
       "        if self.vault_mut().is_some_and(|v| v.hide()) {\n            vec![]\n")],
     T + "--features pqvault,dev-chain-profiles,test-hooks --test e2e_vault -- --ignored --nocapture tui_vault_on_anvil",
     "no overwrite when the item was left"),
]

if __name__ == "__main__":
    L.main("gaps", MUTANTS)
