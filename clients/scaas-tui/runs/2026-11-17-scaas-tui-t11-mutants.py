# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-tui plan T11's mutants (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py), each against the e2e on
anvil (needs anvil, forge, cast): the plan's two. "Skip the review rows check" as a review that draws one `ReviewField` less
(the e2e's own completeness assertion must catch it); "confirm on open" as a confirm gate that opens without every line seen
and the settle interval (the e2e's confirm before the end must stay refused). Modes `run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
E = ("cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features dev-chain-profiles,test-hooks "
     "--test e2e -- --ignored --nocapture tui_pay_on_anvil")
MUTANTS = [
    ("the review draws one field less (its first)",
     [("clients/scaas-tui/src/ui/review.rs", "    for f in fields {\n", "    for f in fields.iter().skip(1) {\n")],
     E, "not drawn"),
    ("confirm on open (the gate open before every line was seen)",
     [("clients/scaas-tui/src/vm/review.rs", "        self.ready.is_some_and(|t| at >= t + SETTLE)\n", "        true\n")],
     E, "a confirm before the end ran"),
]

if __name__ == "__main__":
    L.main("t11", MUTANTS)
