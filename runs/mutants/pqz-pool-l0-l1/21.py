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
        # the Merkle hash plan's Task 5: the preimage's array is one element per line (merkle_kat after pool_kat)
        [(SELF, "        merkle_kat,\n        ids[0],\n        ids[1],\n", "        merkle_kat,\n")],
        T21,
        "pool_selftest_binds_ids",
    ),
]
