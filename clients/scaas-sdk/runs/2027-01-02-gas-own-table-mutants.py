# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-sdk mutants of the two readings of a gas table: one from outside is held to the bounds on its size and its rows, the one
compiled into the SDK to every other check:
python3 clients/scaas-sdk/runs/2027-01-02-gas-own-table-mutants.py check | run"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import mutants_lib

mutants_lib.PREFIX = "2027-01-02-"
C = "clients/scaas-sdk/src/config.rs"
TEST = (
    "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --offline -j1 --lib "
    "the_compiled_table_is_not_held_to_the_bounds_of_one_from_outside"
)
MUTANTS = [
    (
        "the compiled table's figures unchecked",
        [
            (
                C,
                "            rounded(gas, measured).then_some(gas)\n        };\n        let (base, verify)",
                "            (!bounded || rounded(gas, measured)).then_some(gas)\n        };\n        let (base, verify)",
            )
        ],
        TEST,
    ),
    (
        "the compiled table's keys unchecked",
        [
            (C, "if unknown_key(&v, GAS_TOP_KEYS)", "if bounded && (unknown_key(&v, GAS_TOP_KEYS)"),
            (
                C,
                "|| verify.iter().any(|r| unknown_key(r, GAS_VERIFY_KEYS))",
                "|| verify.iter().any(|r| unknown_key(r, GAS_VERIFY_KEYS)))",
            ),
        ],
        TEST,
    ),
    ("a table from outside unbounded", [(C, "Self::parse_by(text, true)", "Self::parse_by(text, false)")], TEST),
    ("the compiled table bounded", [(C, "Self::parse_by(text, false)", "Self::parse_by(text, true)")], TEST),
]

if __name__ == "__main__":
    mutants_lib.main("gas-own-table", MUTANTS)
