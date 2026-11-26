# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T8's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's five: a read
again when a decrypted balance changed, the decrypted amount in a log line, the decrypted balance kept after the seed's lock,
the review drawn without its `request` rows, the confidential view's token built by a weaker builder (the label one, which
lets a look-alike letter through); each must turn the named test red. Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
C = T + "--test confidential "
AP = "clients/scaas-tui/src/app.rs"
RV = "clients/scaas-tui/src/ui/review.rs"
MUTANTS = [
    ("refresh on a balance change (a read again when the decrypted value moved)",
     [(AP, "                            held.retain(|x| {\n",
       "                            if held.iter().any(|x| x.token == d.token && x.amount != d.amount) {\n"
       "                                return vec![Cmd::VaultSeeds];\n"
       "                            }\n"
       "                            held.retain(|x| {\n")],
     C + "no_action_from_a_decrypted_value"),
    ("log the decrypted amount (the result's Debug prints it)",
     [(AP, "            None if matches!(self, Msg::Decrypted { .. }) => f.write_str(\"Decrypted(Ok)\"),\n",
       "            None if matches!(self, Msg::Decrypted { .. }) => match self {\n"
       "                Msg::Decrypted { r: Ok((a, _)), .. } => write!(f, \"Decrypted({a})\"),\n"
       "                _ => Ok(()),\n"
       "            },\n")],
     C + "decrypted_balance_not_logged"),
    ("keep the decrypted balance after lock",
     [(AP, "        self.held.remove(seed);\n",
       "        if let Some(h) = self.held.get_mut(seed) {\n            h.review = None;\n        }\n")],
     C + "decrypted_forgotten_at_lock"),
    ("draw the review without request rows",
     [(RV, "    for f in &p.fields {\n",
       "    for f in p.fields.iter().filter(|f| f.source != Source::Request) {\n")],
     C + "request_fields_shown"),
    ("remove the filter from this screen (the token by the label builder)",
     [(AP, "            token: crate::ui::text::inert_name(token),\n",
       "            token: crate::ui::text::inert_label(token),\n")],
     C + "confidential_view_inert"),
]

if __name__ == "__main__":
    L.main("t8", MUTANTS)
