# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 7 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import LIGF, T7, TRF

MUTANTS = [
    (
        "lig-seed-op",
        [(TRF, "        v.push(op);\n", "        if self == Seed::Pqzh {\n            v.push(op);\n        }\n")],
        T7,
        "pool_seed_pinned",
    ),
    (
        "lig-len-check-late",
        [
            (
                LIGF,
                "    if !(1..=p.max_len_rows(c.m)).contains(&proof.len()) {\n        return Ok(Some(Why::Malformed));\n    }\n    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);",
                "    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);",
            ),
            (
                LIGF,
                "    // linear test: sum over H_k of q = k (q_0 + q_k) = r^T b\n",
                "    if !(1..=p.max_len_rows(c.m)).contains(&proof.len()) {\n        return Ok(Some(Why::Malformed));\n    }\n    // linear test: sum over H_k of q = k (q_0 + q_k) = r^T b\n",
            ),
        ],
        T7,
        "max_len_is_first_check",
    ),
]
