# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""`b3_activity` (scaas-tui plan S9; tests/group.rs, anvil): each end of an operation drawn as another. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

S = "clients/scaas-tui/src/"
T = (
    "cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
    "--features pqchat,dev-chain-profiles,test-hooks --test group b3_activity -- --ignored"
)

MUTANTS = [
    (
        "a reverted operation drawn as landed",
        [
            (
                S + "vm/activity.rs",
                'InFlight::TxFinalFailed => "in flight: its transaction reverted, it may still land",',
                'InFlight::TxFinalFailed => "landed",',
            )
        ],
        T,
        'never "> in flight: its transaction reverted, it may still land  mtxPay  "',
    ),
    (
        "an expired operation drawn as in flight",
        [(S + "vm/activity.rs", 'OpState::Expired { .. } => "expired",', 'OpState::Expired { .. } => "in flight: sent",')],
        T,
        'never "> expired  mtxPay  "',
    ),
]

if __name__ == "__main__":
    L.main("s9-activity", MUTANTS)
