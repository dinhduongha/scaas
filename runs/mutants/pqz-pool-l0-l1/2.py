# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 2 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import HASH, T2

MUTANTS = [
    (
        "hash-capacity-len",
        [(HASH, "        1 => Fq(len as u64),", "        1 => Fq(0),")],
        T2,
        "rows_match_mds",
    ),
    (
        "hash-tcompress-shift-x",
        [
            (
                HASH,
                "    compress(m, x, &std::array::from_fn(|i| y[i] + kappa[i]))",
                "    compress(m, &std::array::from_fn(|i| x[i] + kappa[i]), y)",
            )
        ],
        T2,
        "nf_lineage_shift",
    ),
    (
        "hash-tree-full",
        [(HASH, "        let fits = self.next < 1u64 << DEPTH;", "        let fits = self.next <= 1u64 << DEPTH;")],
        T2,
        "tree_full_at_2_pow_32",
    ),
]
