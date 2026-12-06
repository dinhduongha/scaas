# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 21 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import SELF, T21

MUTANTS = [
    (
        "st-order-p2-first",
        [(SELF, "    for m in [PoolMatrix::Mds, PoolMatrix::P2] {", "    for m in [PoolMatrix::P2, PoolMatrix::Mds] {")],
        T21,
        "pool_selftest_vector",
    ),
    (
        "st-drop-ids",
        [(SELF, "    [&pool_kat[..], ids[0], ids[1], &results.map(u8::from)].concat()", "    [&pool_kat[..], &results.map(u8::from)].concat()")],
        T21,
        "pool_selftest_binds_ids",
    ),
]
