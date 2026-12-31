# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""`b3_profiles` (scaas-tui plan S9; tests/group.rs, anvil and Synapse in Docker): what a switch leaves, and the hidden name. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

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
    "--features pqchat,dev-chain-profiles,test-hooks --test group b3_profiles -- --ignored"
)

MUTANTS = [
    (
        "the accounts of the user profile before kept at a switch",
        [
            (
                S + "lib.rs",
                "                    app = fresh.clone();\n",
                "                    let kept = app.accounts.clone();\n                    app = fresh.clone();\n"
                "                    app.accounts = kept;\n",
            )
        ],
        T,
        "part 1: ua0",
    ),
    (
        "the hidden user profile's name drawn",
        [
            (S + "vm/user_profile.rs", "    name: Option<Inert>,\n", "    pub name: Option<Inert>,\n"),
            (
                S + "user_profile.rs",
                "            let p = all.open_hidden(name.0, passphrase.0).await.map_err(c)?;\n            (p, Open::hidden())\n",
                '            let said = name.0.with(|b| format!("Hidden profile {}", String::from_utf8_lossy(b)));\n'
                "            let p = all.open_hidden(name.0, passphrase.0).await.map_err(c)?;\n"
                "            let mut o = Open::hidden();\n"
                "            o.name = Some(crate::ui::text::inert_label(&said));\n            (p, o)\n",
            ),
        ],
        T,
        "the hidden name drawn",
    ),
]

if __name__ == "__main__":
    L.main("s9-user-profiles", MUTANTS)
