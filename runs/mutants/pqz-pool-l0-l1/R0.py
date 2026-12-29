# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task R0 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS, TR0

MUTANTS = [
    (
        "gs-skip-pool-check-on-check",
        [(GS, "    if check and not pool_check():", "    if False and not pool_check():")],
        TR0,
        "BAD  pool: a hash output edited: gen_set.py --all --check refuses",
    ),
    (
        "gs-skip-pool-check-on-write",
        [
            (
                GS,
                "    if not check and pool_rows and not pool_check():",
                "    if False and pool_rows and not pool_check():",
            )
        ],
        TR0,
        "BAD  pool: a hash output edited and a pool row absent from id-digests.json: the write refuses",
    ),
    (
        "gs-pool-check-every-write",
        [
            (
                GS,
                "    if not check and pool_rows and not pool_check():",
                "    if not check and not pool_check():",
            )
        ],
        TR0,
        "BAD  pool: a write that touches no pool row runs no hash check",
    ),
    (
        "gs-pool-check-all-sets",
        [
            (
                GS,
                '        if all(gen_pool_hash.main(["--check", "--set", s]) == 0 for s in names):',
                '        if gen_pool_hash.main(["--check"]) == 0:',
            )
        ],
        TR0,
        "BAD  pool: a single-set --check covers no set it was not asked for",
    ),
]
