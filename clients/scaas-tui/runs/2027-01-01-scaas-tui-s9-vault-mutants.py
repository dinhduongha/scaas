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

COPY = T.replace("a_rekey_keeps_nobody_who_went", "a_copy_names_its_home")
S = "clients/scaas-tui/src/"

MUTANTS = [
    # a re-key by lists of the caller's own is no mutant: `Kept` has no public field and no constructor, it does not compile
    (
        "a share that adds nobody",
        [(V, "pv.kept(u, &[Add::Member(member)])", "pv.kept(u, &[])")],
        T,
        'Share Some("leftIn"): the member kept',
    ),
    (
        "a share with one that left not said",
        [(V, "                extra.extend(left_rows(&k, Some(member)));\n", "")],
        T,
        'Share Some("leftIn"): who had left',
    ),
    (
        "one that left dropped by a passphrase change, not said",
        [(V, "                extra.extend(left_rows(&k, None));\n", "")],
        T,
        'Passphrase Some("leftIn"): who had left',
    ),
    (
        "another that left said to be added again",
        [(V, "match Some(*ua) == back {", "match back.is_some() {")],
        T,
        "a share with another UA",
    ),
    (
        "a write's form opened at a copy",
        [(S + "app/vault.rs", "writes && v.row_shown()", "writes && false && v.row_shown()")],
        COPY,
        "Vault(NewLogin)",
    ),
    (
        "a copy's refusal without its home",
        [(S + "ui/vault.rs", "filter(|_| n == NOT_HOME)", "filter(|_| false)")],
        COPY,
        "Vault(NewLogin)",
    ),
    (
        "an open vault's note not drawn",
        [(S + "ui/vault.rs", "pinned(f, area, label, note, doc, top, keep)", "pinned(f, area, label, vec![], doc, top, keep)")],
        COPY,
        "Vault(NewLogin)",
    ),
    (
        "a copy listed as the home",
        [(S + "ui/vault.rs", "        if let Some(h) = &r.home {\n", "        if let Some(h) = r.home.as_ref().filter(|_| false) {\n")],
        COPY,
        "left == right",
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
