# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 1 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-1):
the optimised pool compression beside the reference, and the compile-time empty-subtree table. runs/2026-12-02-pqz-pool-
l0-l1-mutants.py loads this directory."""

from _common import HASH, T2

MUTANTS = [
    # a 64-bit accumulator in the external layer: the Cauchy rows' all-(q - 1) sums need 88 to 104 bits
    (
        "h-merkle-acc-u64",
        [
            (HASH, "        let mut acc: u128 = 0;", "        let mut acc: u64 = 0;"),
            (
                HASH,
                "            acc += me[i][j] as u128 * s[j] as u128;",
                "            acc = acc.wrapping_add((me[i][j] as u128 * s[j] as u128) as u64);",
            ),
            (HASH, "        o[i] = redx(acc);", "        o[i] = redx(acc as u128);"),
        ],
        T2 + " opt_equals_reference_all_q_minus_1",
        "opt_equals_reference_all_q_minus_1",
    ),
    # the optimised path takes the other matrix's constants
    (
        "h-merkle-matrix-swapped",
        [
            (
                HASH,
                "    let c = k(m);\n    let mut s = [0u64; 16];",
                "    let c = k(match m {\n        PoolMatrix::Mds => PoolMatrix::P2,\n        PoolMatrix::P2 => PoolMatrix::Mds,\n"
                "    });\n    let mut s = [0u64; 16];",
            )
        ],
        T2 + " opt_equals_reference_kat",
        "opt_equals_reference_kat",
    ),
    # the table one level off: z_(i+1) stored at level i + 2 (the last level dropped)
    (
        "h-merkle-z-level-shift",
        [
            (
                HASH,
                "    while h < DEPTH {\n        z[h + 1] = compress_c(m, &z[h], &z[h]);",
                "    while h + 1 < DEPTH {\n        z[h + 2] = compress_c(m, &z[h + 1], &z[h + 1]);",
            )
        ],
        T2 + " z_table_matches_recurrence",
        "z_table_matches_recurrence",
    ),
]
