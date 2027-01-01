# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The vault's re-keys after an exit (scaas-tui plan S9; tests/vault.rs, offline). `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L

L.OUT = Path(__file__).parent
L.PREFIX = "2027-01-01-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]

V = "clients/scaas-tui/src/vault.rs"
T = (
    "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --features pqvault --test vault "
    "a_rekey_keeps_nobody_who_went"
)

MUTANTS = [
    (
        "a passphrase change keeps the epoch's lists",
        [
            (
                V,
                "pv.kept(u, None).await.map_err(c)?",
                'u.state.newest().map(|e| (e.members.clone(), e.admins.clone())).ok_or("ChainUnverified")?',
            )
        ],
        T,
        'Passphrase Some("leftIn"): the member kept',
    ),
    (
        "a share adds the UA just removed",
        [
            (
                V,
                "let (m, admins) = pv.kept(u, Some(member)).await.map_err(c)?;",
                "let (mut m, admins) = pv.kept(u, None).await.map_err(c)?;\n"
                "                m.push(pv.member_key(&u.state.at, member).await.map_err(c)?);",
            )
        ],
        T,
        'Some("MemberRemoved")',
    ),
]

if __name__ == "__main__":
    L.main("s9-vault", MUTANTS)
