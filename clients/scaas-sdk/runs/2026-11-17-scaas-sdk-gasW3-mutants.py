# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""scaas-sdk gas-table mutants of the owner's ruling W3 of 2026-11-19 ("approved") with the values of 2027-01-02: the parse bounds of a gas
table from outside are 4 MiB and 4,096 rows, still a bounded decode: a table of exactly that parses, one byte or row more is refused:
python3 clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gasW3-mutants.py check | run"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

C = "clients/scaas-sdk/src/config.rs"
PARSE = "cd clients/scaas-sdk && ../../scripts/capped cargo test --locked --offline -j2 --lib gas_table_parse_checks"
B = "const GAS_TABLE_MAX_BYTES: usize = 4 * 1024 * 1024;"
R = "const GAS_TABLE_MAX_ROWS: usize = 4_096;"
MUTANTS = [
    ("the old 1 MiB bound", [(C, B, "const GAS_TABLE_MAX_BYTES: usize = 1024 * 1024;")], PARSE),
    (
        "the bound off by one",
        [
            (
                C,
                "        if bounded && text.len() > GAS_TABLE_MAX_BYTES {",
                "        if bounded && text.len() >= GAS_TABLE_MAX_BYTES {",
            )
        ],
        PARSE,
    ),
    (
        "no bound",
        [
            (
                C,
                "        if bounded && text.len() > GAS_TABLE_MAX_BYTES {",
                "        if false && bounded && text.len() > GAS_TABLE_MAX_BYTES {",
            )
        ],
        PARSE,
    ),
    ("one byte more allowed", [(C, B, "const GAS_TABLE_MAX_BYTES: usize = 4 * 1024 * 1024 + 1;")], PARSE),
    ("the old 1,024 rows", [(C, R, "const GAS_TABLE_MAX_ROWS: usize = 1_024;")], PARSE),
    ("one row more allowed", [(C, R, "const GAS_TABLE_MAX_ROWS: usize = 4_097;")], PARSE),
]

if __name__ == "__main__":
    main("gasW3", MUTANTS)
