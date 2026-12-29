# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 16 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import BY_LEN, FFIP, RF, T16, T18, TRF

# re-anchored at the fix round's tree: pool::verify calls rel::try_verify, which owns the one decode and the matrix
# (L0 group 8); the transcript seed hashes its slices in place (L0+L1 review cx R-2), Seed::preimage feeds no transcript

MUTANTS = [
    (
        "ffi-dispatch-by-length",
        [(RF, "    let Ok(s) = decode_pool(op, stmt) else {", BY_LEN)],
        T16,
        "dispatch_by_tag_not_length",
    ),
    (
        # re-anchored at the pool circuit cache (6748bcac7: try_verify_with's one matrix read, formatted on one line)
        "ffi-matrix-default-mds",
        [
            (
                RF,
                "from_op_tag(op, &s.header.op_tag).zip(matrix(&s.header.psid)) else {",
                "from_op_tag(op, &s.header.op_tag).zip(matrix(&s.header.psid).map(|_| PoolMatrix::Mds)) else {",
            )
        ],
        T16,
        "p2_proof_verifies",
    ),
    (
        "ffi-seed-no-stmt",
        [
            (
                TRF,
                "                stmt,\n            ]),",
                "                &stmt[..if matches!(seed, Seed::Pool) { 0 } else { stmt.len() }],\n            ]),",
            )
        ],
        T16,
        "retarget_refused",
    ),
    # the exported bound's matrix (pqz-ffi's own lookup, read by the vector readers)
    (
        "ffi-bound-matrix-mds",
        [
            (
                FFIP,
                "    let m = pqzh_ligero::pool::rel::matrix(psid)?;",
                "    let _ = pqzh_ligero::pool::rel::matrix(psid)?;\n    let m = pqzh_ligero::pool::PoolMatrix::Mds;",
            )
        ],
        T18,
        "forced_rows",
    ),
    (
        "b-seed-fixed-in-release",
        [
            (
                FFIP,
                '    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh("OS randomness"))?;',
                "    let _ = &mut rnd;",
            )
        ],
        T16,
        "fresh_differs",
    ),
]
