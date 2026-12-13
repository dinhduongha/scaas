# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 19 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import CKE, CKP, T19

MUTANTS = [
    ("ck-type-sort", [(CKE, "  return [...deps].sort();", "  return [...deps];")], T19, "typehashes pinned"),
    (
        "ck-fold-tag",
        [
            (
                CKP,
                '        ["bytes32", "bytes32", "(uint256,uint256)", "bytes32"],\n        [m1, POOL_DEPOSIT_TAG, [commitment.w0, commitment.w1], d],',
                '        ["bytes32", "(uint256,uint256)", "bytes32"],\n        [m1, [commitment.w0, commitment.w1], d],',
            )
        ],
        T19,
        "fold pinned",
    ),
]
