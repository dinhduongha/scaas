# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part A's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's eight
(draw a secret field before its reveal; keep it after 30 s; offer copy of a password; show a pending vault's items; skip the
overwrite after a reveal; keep a decrypted item after lock; drop the inert filter from the item view; log a title) and a
login's password not secret. Each must turn the named test red. "Offer copy" is the copy key offered on an item (a field is
never a `Public`: no builder takes one); "drop the inert filter" lets every ASCII-mode character through the filter the
item view draws with; "log a title" puts the title in an item's `Debug` (the `--log` line's and the `Msg`'s source).
Modes `run` and `check`."""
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
APP = "clients/scaas-tui/src/app/vault.rs"
RUN = "clients/scaas-tui/src/vault.rs"
TEXT = "clients/scaas-tui/src/ui/text.rs"
MUTANTS = [
    ("draw a secret field before its reveal",
     [(VM, "            Val::Secret(_) => inert_label(crate::input::secret::PLACEHOLDER),\n",
       "            Val::Secret(s) => s.with(|b| inert_value(&String::from_utf8_lossy(b))),\n")],
     T + "item_secret_fields_hidden"),
    ("keep a revealed field after 30 s",
     [(VM, "            Some((_, Some(at))) if now.saturating_sub(*at) >= REVEAL => self.hide(),\n",
       "            Some((_, Some(at))) if now.saturating_sub(*at) >= REVEAL * 1000 => self.hide(),\n")],
     T + "reveal_one_field_30s"),
    ("offer copy on an item (of a password)",
     [(APP, "        if v.open.is_some() {\n            return None;\n        }\n        v.row().map(Public::vault)\n",
       "        v.row().map(Public::vault)\n")],
     T + "no_copy_of_a_secret"),
    ("show a pending vault's items (the unlock offered)",
     [(VM, "    if r.pending {\n", "    if false && r.pending {\n")],
     T + "pending_vault_shown_only"),
    ("skip the overwrite after a reveal",
     [(APP, "        if self.vault_mut().is_some_and(|v| v.hide()) {\n",
       "        if self.vault_mut().is_some_and(|v| v.hide()) && false {\n")],
     T + "reveal_hidden_by_the_app"),
    ("keep a decrypted item after lock",
     [(RUN, "        self.items.lock().await.clear();\n", "")],
     T + "vault_locks_with_seed"),
    ("drop the inert filter from the item view",
     [(TEXT, "                Allow::Ascii => printable_ascii(c),\n", "                Allow::Ascii => true,\n")],
     T + "item_text_is_inert"),
    ("log a title",
     [(VM, "        write!(f, \"Item(v{}, {} fields)\", self.version, self.fields.len())\n",
       "        write!(f, \"Item({})\", self.title.text(false))\n")],
     T + "vault_item_not_logged"),
    # re-anchored in the round of 2026-11-28: the secret table is pqvault-core's; the TUI's forms read it (`typed`)
    ("a login's password not secret",
     [(VM, "        pqvault_core::item::class(ty, name, false) == Class::Secret,\n", "        false,\n")],
     T + "vault_records_reviewed"),
]

if __name__ == "__main__":
    L.main("t14a", MUTANTS)
