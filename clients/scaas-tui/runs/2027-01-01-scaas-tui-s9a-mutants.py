# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan S9a (scaas-tui; tests/user_profile.rs, local): a user profile's create, export and import. `check` | `run [name...]`: clients/scaas-sdk/runs/mutants_lib.py."""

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
    "cd clients/scaas-tui && ../../scripts/capped cargo test --locked --offline -j2 "
    "--features test-hooks --test user_profile "
)

MUTANTS = [
    (
        "a setting kept without its confirm",
        [
            (
                S + "app/user_profile.rs",
                '            let yes = yes.filter(|(_, x)| x.text_value() == "yes");\n',
                '            let yes = yes.filter(|(_, x)| x.text_value() != "no");\n',
            )
        ],
        T + "an_import_keeps_what_is_confirmed",
        "a setting kept without its confirm",
    ),
    (
        "the hidden name drawn",
        [
            (
                S + "vm/seeds.rs",
                '    pub fn profile_create_hidden() -> Form {\n        let f = vec![\n            Field::secret("profile name"),\n',
                '    pub fn profile_create_hidden() -> Form {\n        let f = vec![\n            Field::text("profile name", 256),\n',
            )
        ],
        T + "a_create_and_an_export_are_reviewed",
        "a hidden name or a passphrase drawn",
    ),
]

if __name__ == "__main__":
    L.main("s9a", MUTANTS)
