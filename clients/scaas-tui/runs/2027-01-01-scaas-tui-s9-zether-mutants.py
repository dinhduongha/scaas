# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""`b3_zether` (scaas-tui plan S9; tests/group.rs, anvil): which balance a read asks for, whose Zether key reads it, and the amount a transfer carries. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

OPS = "clients/scaas-tui/src/vm/ops.rs"
T = (
    "cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
    "--features pqchat,dev-chain-profiles,test-hooks --test group b3_zether -- --ignored"
)

MUTANTS = [
    (
        "the spendable balance read for the received one",
        [(OPS, "pending: yes_no(f, PENDING)?,", "pending: !yes_no(f, PENDING)?,")],
        T,
        "[u0] not read: of     received, not rolled over, amount 765432",
    ),
    (
        "the balance read with the seed's first account",
        [
            (
                OPS,
                "                    Req::ZetherBalance(c::ZetherBalanceRequest {\n                        seed,\n                        account,\n",
                "                    Req::ZetherBalance(c::ZetherBalanceRequest {\n                        seed,\n                        account: account & 0,\n",
            )
        ],
        T,
        "[u1] not read: of     received, not rolled over, amount 234567",
    ),
]

if __name__ == "__main__":
    L.main("s9-zether", MUTANTS)
