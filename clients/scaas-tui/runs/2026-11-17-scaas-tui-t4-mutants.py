# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T4's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): each must turn the named
test red. Modes `run` and `check`. "Remove the filter from one screen" is a mutant that compiles: the token name's `Inert`
built by the label filter instead of the name filter, which lets Hebrew letters through."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j1 "
A = T + "--test accounts "
VB = "clients/scaas-tui/src/vm/balances.rs"
UB = "clients/scaas-tui/src/ui/balances.rs"
VA = "clients/scaas-tui/src/vm/accounts.rs"
VR = "clients/scaas-tui/src/vm/receive.rs"
UR = "clients/scaas-tui/src/ui/receive.rs"
MUTANTS = [
    ("shorten an address with an ellipsis",
     [(VR, "    let chars: Vec<char> = rest.chars().collect();\n",
       "    let chars: Vec<char> = rest.chars().take(8).chain(\"…\".chars()).collect();\n")],
     A + "receive_shows_whole_values"),
    ("drop the unlisted mark",
     [(UB, "                let mark = if t.unlisted {\n", "                let mark = if false {\n")],
     A + "unlisted_token_marked_and_inert"),
    ("draw the mark after the name",
     [(UB, "                doc.extend(wrapped(vec![Span::raw(\"  \"), mark], ind, &label, room));\n",
       "                let label = format!(\"{label}  {}\", mark.content);\n"
       "                doc.extend(wrapped(vec![Span::raw(\" \".repeat(ind))], ind, &label, room));\n")],
     A + "unlisted_token_marked_and_inert"),
    ("remove the filter from the balances screen (the label filter for a token name)",
     [(VB, "        (inert_name(shown), inert_name(&t.name))\n",
       "        (inert_name(shown), crate::ui::text::inert_label(&t.name))\n")],
     A + "unlisted_token_marked_and_inert"),
    ("parse a balance as f64",
     [(VB, "    let padded = format!(\"{amount:0>w$}\", w = d + 1);\n",
       "    let padded = format!(\"{:0>w$.0}\", amount.parse::<f64>().unwrap_or(0.0), w = d + 1);\n")],
     A + "balances_are_the_sdks_strings"),
    ("offer receive on an unverified row",
     [(UR, "            if !r.info.verified {\n", "            if false {\n")],
     A + "unverified_rows_marked"),
    ("select a row by index after a re-read",
     [(VA, "        if !v.iter().any(|r| Some(&r.info.id) == self.selected.as_ref()) {\n"
           "            if let Some(r) = v.first() {\n",
       "        if true {\n            if let Some(r) = v.get(1) {\n")],
     A + "account_selection_by_id"),
]

if __name__ == "__main__":
    L.main("t4", MUTANTS)
