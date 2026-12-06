# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 15 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import MODF, T15

MUTANTS = [
    ("b-max-off-by-matrix", [(MODF, "    let s = rel::zero_stmt(n, f, m);\n", "    let s = rel::zero_stmt(n, f, PoolMatrix::Mds);\n")], T15, "max_len_exact_per_matrix"),
    (
        "b-max-outer-cap",
        [(MODF, "    rel::build(&s, None, p.ell).map_or(0, |b| p.max_len_rows(b.m()))\n", "    let _ = (s, p);\n    pqz_stmt::MAX_PROOF_PQZH\n")],
        T15,
        "max_len_exact_per_matrix",
    ),
]
