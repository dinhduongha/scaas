# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 5 mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-5):
merkle_kat in op 15's preimage. st-merkle-zeros-per-call is not defined: the z_i tables are compile-time constants since
Task 1 (no table is built at run time), so the plan's "for tables built at run time" case does not arise.
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import SELF, T18, T21

MK = "pqz-core/ffi/src/merkle.rs"
TV = T21 + "_vector"
TB = T21 + "_binds_merkle_kat"
TP = T18.replace("--test pool_vectors", "--test pool_precompile") + " selftest_moved_to_op15"
PRE = "        &pool_kat[..],\n        merkle_kat,\n        ids[0],\n"
KAT = "    keccak(&[&a[0], &a[1], &a[2], &a[3]])\n"
PATH_BIT = "            cur = if (idx >> i) & 1 == 1 {"

MUTANTS = [
    # the preimage without merkle_kat (100 bytes again)
    (
        "st-merkle-drop-merkle-kat",
        [(SELF, PRE, "        &pool_kat[..],\n        ids[0],\n")],
        TV,
        "op 15's preimage: 132 bytes",
    ),
    # merkle_kat appended last, after the results
    (
        "st-merkle-merkle-after-ids",
        [
            (SELF, PRE, "        &pool_kat[..],\n        ids[0],\n"),
            (SELF, "        &results.map(u8::from),\n    ]", "        &results.map(u8::from),\n        merkle_kat,\n    ]"),
        ],
        TV,
        "merkle_kat at bytes 32 to 63",
    ),
    # the two PATH answers hashed before the two APPEND answers
    (
        "st-merkle-path-before-append",
        [(SELF, KAT, "    keccak(&[&a[2], &a[3], &a[0], &a[1]])\n")],
        TB,
        "the recorded answers' hash is op 15's merkle_kat",
    ),
    # Task 2's m-merkle-path-swap-one-level in the production mode: op 15's word moves off the unchanged POOL_SELFTEST
    (
        "st-merkle-mode-regressed",
        [(MK, PATH_BIT, "            cur = if ((idx >> i) & 1 == 1) != (i == 7) {")],
        TP,
        "op 15 answers the digest",
    ),
]
