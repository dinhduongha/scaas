# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""`b3_relay` (scaas-tui plan S9; tests/group.rs, anvil and the scaas-node binary named by SCAAS_NODE_BIN): a gateway's refusal of a quote and of a signed record each said, never taken for a send. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

T = (
    "cd scaas-node && ../scripts/capped cargo build --locked --offline -j2 && cd ../clients/scaas-tui && "
    "SCAAS_NODE_BIN=$(realpath ../../scaas-node/target/debug/scaas-node) PATH=$HOME/.foundry/bin:$PATH "
    "../../scripts/capped cargo test --locked --offline -j2 --features pqchat,dev-chain-profiles,test-hooks "
    "--test group b3_relay -- --ignored"
)

MUTANTS = [
    (
        "a refused quote not said",
        [
            (
                "clients/scaas-tui/src/app.rs",
                "                    Err(code) => rv.note = Some(Said::Quote(code)),\n",
                "                    Err(_) => {}\n",
            )
        ],
        T,
        'never "no quote: "',
    ),
    (
        "a record no gateway took said queued",
        [
            (
                "clients/scaas-tui/src/topics.rs",
                "            Err(e) => Next::NotSent(c(e)),\n        })\n    }\n\n    /// The user's answer on chain-store gas",
                "            Err(_) => Next::Relayed(scaas_sdk::app_core::AppRelay {\n                queued: true,\n                refused: vec![],\n                unreachable: 0,\n            }),\n        })\n    }\n\n    /// The user's answer on chain-store gas",
            )
        ],
        T,
        '[u0] never shown: "nothing was sent:"',
    ),
]

if __name__ == "__main__":
    L.main("s9-relay", MUTANTS)
