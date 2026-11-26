# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T9's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py): the plan's (hide `minFill`
on the order's review), a pair token marked `listed` once any list came (the mark not checked against it), a venue read's
values drawn by a weaker builder (the label one, which lets a look-alike letter through); each must turn the named test red.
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
C = T + "--test dex "
RN = "clients/scaas-tui/src/runner.rs"
DX = "clients/scaas-tui/src/vm/dex.rs"
MUTANTS = [
    ("hide minFill (the order's review without it)",
     [(RN, "        fields: o.review(),\n",
       "        fields: o.review().into_iter().filter(|f| f.name != \"minFill\").collect(),\n")],
     C + "min_fill_as_signed"),
    ("the pair's mark: listed once any list came",
     [(DX, "            .is_some_and(|l| l.iter().any(|a| a.eq_ignore_ascii_case(token)));\n",
       "            .is_some();\n")],
     C + "pair_marked_in_view"),
    ("a venue read without the value filter (the label builder)",
     [(DX, "        .map(|(k, v)| (inert_name(&k), inert_value(&v)))\n",
       "        .map(|(k, v)| (inert_name(&k), crate::ui::text::inert_label(&v)))\n")],
     C + "dex_read_text_inert"),
]

if __name__ == "__main__":
    L.main("t9", MUTANTS)
