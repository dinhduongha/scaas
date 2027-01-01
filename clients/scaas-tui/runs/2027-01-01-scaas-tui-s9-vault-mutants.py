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
                "let k = pv.kept(u, None).await.map_err(c)?;",
                'let e = u.state.newest().ok_or("ChainUnverified")?;\n'
                "                let (members, admins) = (e.members.clone(), e.admins.clone());\n"
                "                let k = pqvault_core::Kept { members, admins, left: Default::default() };",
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
                "let k = pv.kept(u, Some(member)).await.map_err(c)?;",
                "let mut k = pv.kept(u, None).await.map_err(c)?;\n"
                "                k.members.push(pv.member_key(&u.state.at, member).await.map_err(c)?);",
            )
        ],
        T,
        'Some("MemberRemoved")',
    ),
    (
        "a share with one that left not said",
        [(V, "                if k.left.contains(&member) {\n", "                if k.left.len() > 99 {\n")],
        T,
        'Share Some("leftIn"): the review says it had left',
    ),
    (
        "an unlocked vault kept in its old state",
        [(V, "open.get(&vault).filter(|u| u.state == s)", "open.get(&vault)")],
        T.replace("a_rekey_keeps_nobody_who_went", "a_vault_listed_anew_is_unlocked_anew"),
        "the write names the new epoch",
    ),
    (
        "one that left wrapped the new key, on a chain",
        [("clients/pqvault-core/src/vault.rs", "!removed.contains(ua) && !left.contains(ua)", "!removed.contains(ua)")],
        "cd clients/scaas-tui && PATH=$HOME/.foundry/bin:$PATH ../../scripts/capped cargo test --locked --offline -j2 "
        "--features pqchat,pqvault,dev-chain-profiles,test-hooks --test group b3_vault_left -- --ignored",
        'never shown: "the vault passphrase is wrong"',
    ),
]

if __name__ == "__main__":
    L.main("s9-vault", MUTANTS)
