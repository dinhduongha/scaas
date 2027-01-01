# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T14 part B1: the payer picker (owner 2026-11-28, CLI-TUI-13), one mutant per new check (the SDK plan's
runner form: clients/scaas-sdk/runs/mutants_lib.py). The default ignoring the balance (the first payer read, whatever it
holds); the mark of a balance below the last quote's max cost missing; the re-review skipped (`Review::void` doing nothing).
Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --test review "
MUTANTS = [
    ("the default ignores the balance",
     [("clients/scaas-tui/src/vm/send.rs",
       "        .find(|a| matches!(c.balances.get(a.as_str()), Some(Ok(b)) if below(\"0\", b)));\n",
       "        .find(|a| matches!(c.balances.get(a.as_str()), Some(Ok(_))));\n")],
     T + "payer_picker_default"),
    ("the below-max-cost mark missing",
     [("clients/scaas-tui/src/ui/backup.rs",
       "                if send::below(n, m) {\n",
       "                if false && send::below(n, m) {\n")],
     T + "payer_below_max_cost"),
    ("the re-review skipped (Review::void does nothing)",
     [("clients/scaas-tui/src/vm/review.rs",
       "    pub fn void(&mut self) {\n        self.serial += 1;\n        self.since = None;\n        self.ready = None;\n    }\n",
       "    pub fn void(&mut self) {}\n")],
     T + "payer_change_rereview"),
]

if __name__ == "__main__":
    L.main("payer", MUTANTS)
