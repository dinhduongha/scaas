# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 5 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import POOL, T5

MUTANTS = [
    (
        "stmt-c1-ragequit",
        [
            (
                POOL,
                "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8,",
                "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8 + memo,",
            )
        ],
        T5,
        "shared_lengths",
    ),
    (
        "stmt-letter-not-varying",
        [
            (
                POOL,
                "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u && v.u)",
                "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u)",
            )
        ],
        T5,
        "thirty_one_tags",
    ),
]
