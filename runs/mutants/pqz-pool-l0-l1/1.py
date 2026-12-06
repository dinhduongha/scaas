# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GEN, T1

MUTANTS = [
    (
        "gen-rc-index",
        [
            (
                GEN,
                '    o.append("    " + row(c["RC_FULL"][k]) + ",\\n")',
                '    o.append("    " + row(c["RC_FULL"][(k + 1) % c["RF"]]) + ",\\n")',
            )
        ],
        T1,
        "FAIL: test_rows_cross_checked",
    ),
    (
        "gen-skip-irreducible",
        [
            (
                GEN,
                "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if minpoly_ok(m, upto)[0]:",
                "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if True:",
            ),
            (
                GEN,
                "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if minpoly_ok(m, upto)[0]:",
                "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if True:",
            ),
        ],
        T1,
        "FAIL: test_design_set_rounds",
    ),
]
