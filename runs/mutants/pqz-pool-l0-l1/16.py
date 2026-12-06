# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 16 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import BY_LEN, FFIP, T16, TRF

MUTANTS = [
    (
        "ffi-dispatch-by-length",
        [(FFIP, "    let Ok(s) = pqz_stmt::pool::decode_pool(op, stmt) else {", BY_LEN)],
        T16,
        "dispatch_by_tag_not_length",
    ),
    (
        "ffi-matrix-default-mds",
        [
            (
                FFIP,
                "    let m = pqzh_ligero::pool::rel::matrix(psid)?;",
                "    let _ = pqzh_ligero::pool::rel::matrix(psid)?;\n    let m = pqzh_ligero::pool::PoolMatrix::Mds;",
            )
        ],
        T16,
        "p2_proof_verifies",
    ),
    (
        "ffi-seed-no-stmt",
        [(TRF, "        v.extend_from_slice(stmt);\n", "        if !matches!(self, Seed::Pool) {\n            v.extend_from_slice(stmt);\n        }\n")],
        T16,
        "retarget_refused",
    ),
    (
        "b-seed-fixed-in-release",
        [(FFIP, '    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh("OS randomness"))?;', "    let _ = &mut rnd;")],
        T16,
        "fresh_differs",
    ),
]
