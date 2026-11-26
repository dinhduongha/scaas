# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part A's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py), the ones the
built slices can carry: a secret field drawn before its reveal; a revealed field kept after 30 s; a pending vault offered
the unlock (its items); a login's password not secret. Each must turn the named test red. The plan's other four (offer copy
of a password, skip the overwrite after a reveal, keep a decrypted item after lock, log a title) wait for the App wiring;
"drop the inert filter from the item view" has no form here (render functions take `Inert` only). Modes `run` and
`check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqvault --test vault "
VM = "clients/scaas-tui/src/vm/vault.rs"
MUTANTS = [
    ("draw a secret field before its reveal",
     [(VM, "            Val::Secret(_) => inert_label(crate::input::secret::PLACEHOLDER),\n",
       "            Val::Secret(s) => inert_value(s),\n")],
     T + "item_secret_fields_hidden"),
    ("keep a revealed field after 30 s",
     [(VM, "            Some((_, at)) if now.saturating_sub(at) >= REVEAL => self.hide(),\n",
       "            Some((_, at)) if now.saturating_sub(at) >= REVEAL * 1000 => self.hide(),\n")],
     T + "reveal_one_field_30s"),
    ("show a pending vault's items (the unlock offered)",
     [(VM, "    if r.pending {\n", "    if false && r.pending {\n")],
     T + "pending_vault_shown_only"),
    ("a login's password not secret",
     [(VM, "        \"login\" => matches!(name, \"password\" | \"totp\"),\n", "        \"login\" => matches!(name, \"totp\"),\n")],
     T + "item_secret_fields_hidden"),
]

if __name__ == "__main__":
    L.main("t14a", MUTANTS)
