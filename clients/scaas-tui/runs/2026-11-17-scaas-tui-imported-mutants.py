# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The payer list's imported keys (owner 2026-11-30, CLI-TUI-13): `Vault::imported_keys` in the SDK and its use by the TUI's
payer picker, one mutant per new check (the SDK plan's runner form: clients/scaas-sdk/runs/mutants_lib.py). A key-locked
import not marked; the imports never asked; another network's import made a payer; the key-locked line not drawn. Modes
`run` and `check`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scaas-sdk" / "runs"))
import mutants_lib as L  # noqa: E402

L.OUT = Path(__file__).parent
L.PREFIX = "2026-11-17-scaas-tui-"
L.RUNS = "clients/scaas-tui/runs"
L.NOT_CODE = [":!clients/scaas-tui/runs/*-mutants.txt", ":!clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt"]
SDK = ("cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --offline -j2 --lib --features vault,account,wallet,evm "
       "imported_keys_lists_the_locked_and_the_open")
TUI = "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 --test review payer_imported_keys"
MUTANTS = [
    ("a key-locked import not marked",
     [("clients/scaas-sdk/src/vault/seeds.rs", "                    locked: locked && key.is_none(),\n",
       "                    locked: false && key.is_none(),\n")],
     SDK),
    ("the imports never asked",
     [("clients/scaas-tui/src/app.rs", "            .chain(seed.map(|seed| Cmd::WalletImported { seed }))\n",
       "            .chain(seed.map(|seed| Cmd::WalletImported { seed }).filter(|_| false))\n")],
     TUI),
    ("another network's import made a payer",
     [("clients/scaas-tui/src/vm/send.rs", "    for r in rows.iter().filter(|r| r.network == \"evm\") {\n",
       "    for r in rows.iter() {\n")],
     TUI),
    ("the key-locked line not drawn",
     [("clients/scaas-tui/src/ui/backup.rs", "            c.locked\n                .iter()\n",
       "            c.locked\n                .iter()\n                .take(0)\n")],
     TUI),
]

if __name__ == "__main__":
    L.main("imported", MUTANTS)
