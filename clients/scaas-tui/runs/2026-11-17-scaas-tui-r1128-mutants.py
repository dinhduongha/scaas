# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui's round of 2026-11-28 (dev 048131710 merged; the TUI follows pqvault-core's sign-after-confirm and redacting
item layer, and pqchat-core's entry times): one mutant per new check (the SDK plan's runner form:
clients/scaas-sdk/runs/mutants_lib.py). A vault write sent although `Confirmed::within_review()` is false (CLI-PQV-18); a
`Secret` field drawn as plain text; an `Opaque` field decoded and drawn as text; an edited entry without its `edited` mark.
Modes `run` and `check`."""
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
    ("a vault write sent although within_review() is false",
     [("clients/scaas-tui/src/vault.rs", "            Ok(call) if within => Next::Send(call),\n",
       "            Ok(call) if within || !within => Next::Send(call),\n")],
     T + "--features pqvault --test vault sent_only_within_review"),
    ("a Secret field drawn as plain text",
     [("clients/scaas-tui/src/vm/vault.rs", "            PvField::Secret(b) => Val::Secret(b.clone()),\n",
       "            PvField::Secret(b) => b.with(|x| {\n"
       "                let t = String::from_utf8_lossy(x).to_string();\n"
       "                Val::Plain(inert_value(&t), t)\n"
       "            }),\n")],
     T + "--features pqvault --test vault field_kinds_drawn"),
    ("an Opaque field decoded and drawn as text",
     [("clients/scaas-tui/src/vm/vault.rs", "            PvField::Custom(_) | PvField::Opaque(_) => Val::Opaque,\n",
       "            PvField::Custom(_) => Val::Opaque,\n"
       "            PvField::Opaque(b) => {\n"
       "                let t = String::from_utf8_lossy(b).to_string();\n"
       "                Val::Plain(inert_value(&t), t)\n"
       "            }\n")],
     T + "--features pqvault --test vault field_kinds_drawn"),
    ("an edited entry without its edited mark",
     [("clients/scaas-tui/src/ui/topics.rs", "                if e.edited_at == 0 { \"\" } else { \", edited\" },\n",
       "                \"\",\n")],
     T + "--features pqchat --test topics times_and_edited_marks"),
]

if __name__ == "__main__":
    L.main("r1128", MUTANTS)
