# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The payer picked on a form outlives a refused gateway (found by `b3_relay`, scaas-tui plan S9), and a node's refusal without a code says so. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

APP = "clients/scaas-tui/src/app.rs"
T = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --test "

MUTANTS = [
    (
        "the payer of a form by the gateway lost",
        [
            (
                APP,
                "        Some((f, ctx)) => send::payer(f, ctx),\n",
                "        Some((_, ctx)) if ctx.path == SubmitPath::Gateway => Ok(None),\n        Some((f, ctx)) => send::payer(f, ctx),\n",
            )
        ],
        T + "review refused_gateway_keeps_the_payer",
    ),
    (
        "the payer not kept on the row for its resend",
        [(APP, "rv.path.clone(), payer(rv))", "rv.path.clone(), Ok(None))")],
        T + "activity resend_by_gateway_keeps_the_payer",
    ),
    (
        "no code drawn as an invalid one",
        [(APP, "code: if code.is_empty() {", "code: if false {")],
        T + "errors node_detail_on_request",
    ),
]

if __name__ == "__main__":
    L.main("payer-kept", MUTANTS)
