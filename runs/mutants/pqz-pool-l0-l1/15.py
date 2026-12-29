# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 15 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import MODF, T15

MUTANTS = [
    # re-anchored at the fix round's tree: max_proof_len reads rel::rows (was rel::build of a zero statement)
    (
        "b-max-off-by-matrix",
        [
            (
                MODF,
                "    rel::rows(n, f, m, p.ell).map_or(",
                "    let _ = m;\n    rel::rows(n, f, PoolMatrix::Mds, p.ell).map_or(",
            )
        ],
        T15,
        "max_len_exact_per_matrix",
    ),
    (
        "b-max-outer-cap",
        [
            (
                MODF,
                "    rel::rows(n, f, m, p.ell).map_or(0, |r| p.max_len_rows(r))\n",
                "    let _ = (n, f, m, p);\n    pqz_stmt::MAX_PROOF_PQZH\n",
            )
        ],
        T15,
        "max_len_exact_per_matrix",
    ),
]
