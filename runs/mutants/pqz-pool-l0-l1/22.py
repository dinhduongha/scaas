# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 22 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18

STMT = "pqz-core/stmt/src/lib.rs"
FFI = "pqz-core/ffi/src/lib.rs"
T22 = T18.replace("--test pool_vectors", "--test pool_precompile")

# L1 Task 22 (PQP-50, PQP-51): the precompile's pool path
MUTANTS = [
    (
        "pc-skip-outer-max",
        [(STMT, "            if proof.is_empty() || proof.len() > max {", "            if proof.is_empty() {")],
        T22 + " proof_over_max_pqzh",
        "proof_over_max_pqzh",
    ),
    (
        # controller call 33: both guards that refuse a pool id under ops 1-7 dropped (known() and forms())
        "pc-op1-accepts-pool-id",
        [
            (
                STMT,
                "    id == PQZL_ID || id == PQZL_SPLIT_ID || id == aud2::PQZL_AUD2_ID || is_pqzh(id)\n",
                "    id == PQZL_ID || id == PQZL_SPLIT_ID || id == aud2::PQZL_AUD2_ID || is_pqzh(id) || id.try_into().is_ok_and(pool::is_pool_id)\n",
            ),
            (
                STMT,
                "    } else if *id == PQZL_ID || is_pqzh(id) {\n        &FORMS",
                "    } else if *id == PQZL_ID || is_pqzh(id) || pool::is_pool_id(id) {\n        &FORMS",
            ),
        ],
        T22 + " op3_under_each_pool_id",
        "op3_under_each_pool_id",
    ),
    (
        # the op-7 guards (parse_multi's id check and built_legs) dropped for a pool id
        "pc-op7-accepts-pool-id",
        [
            (
                STMT,
                "    if id != PQZL_ID && !is_pqzh(id) {\n        return Err(Reject::ProofSystemId);",
                "    if id != PQZL_ID && !is_pqzh(id) && !id.try_into().is_ok_and(pool::is_pool_id) {\n"
                "        return Err(Reject::ProofSystemId);",
            ),
            (
                STMT,
                "    } else if is_pqzh(id) {\n        SETS[1]",
                "    } else if is_pqzh(id) || pool::is_pool_id(id) {\n        SETS[1]",
            ),
        ],
        T22 + " op7_under_each_pool_id",
        "op7_under_each_pool_id",
    ),
    (
        # the pool self-test's exact input matched as a prefix (op 15 since the owner's numbering of 2026-12-08; the run
        # records of earlier commits keep the name pc-op13-prefix-only)
        "pc-op15-prefix-only",
        [
            (
                FFI,
                "        } else if input == [15, 0, 0, 0, 0] {",
                "        } else if input.starts_with(&[15, 0, 0, 0, 0]) {",
            )
        ],
        T22 + " selftest_moved_to_op15",
        "selftest_moved_to_op15",
    ),
]
