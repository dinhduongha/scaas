# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The L0+L1 review fix round's mutant of cx E-5 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T21

SRC = "pqz-core/ffi/pool_selftest_src.rs"

MUTANTS = [
    (
        # cx E-5: the containment check dropped (a linked `proofs` directory read again)
        "rx-e5-no-containment",
        [
            (
                SRC,
                "        if !canon(&dir.join(&pf))?.starts_with(canon(dir)?) {",
                "        if false && canon(dir).is_err() {",
            )
        ],
        T21.replace(" pool_selftest", " pool_selftest_paths_and_hex_refused"),
        "pool_selftest_paths_and_hex_refused",
    ),
]
