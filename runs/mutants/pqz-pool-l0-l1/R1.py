# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task R1 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GEN, HASH, T1, T2

MUTANTS = [
    (
        "gen-tag3-sponge",
        [(GEN, "SPONGE_CASES = [(1, 19), (2, 8), (4, 10),", "SPONGE_CASES = [(1, 19), (2, 8), (3, 8), (4, 10),")],
        T1,
        "test_rows_cross_checked",
    ),
    (
        "gen-keychain-dom-pi",
        [
            (
                GEN,
                """        14: ("incoming viewing key o = C_14(ak, nk), no domain (PQP-11's key chain)", [0] * 6, None),""",
                """        14: ("incoming viewing key o = C_14(ak, nk), no domain (PQP-11's key chain)", pool, None),""",
            )
        ],
        T1,
        "test_key_chain_rows_dom_zero",
    ),
    (
        "gen-lineage-old-order",
        [(GEN, '        "nf": tcompress(10, nf, rho, nk, h),', '        "nf": tcompress(10, nf, nk, rho, h),')],
        T1,
        "test_lineage_rows_restated",
    ),
    ("hash-tag-ivk-13", [(HASH, "pub const TAG_IVK: u64 = 14;", "pub const TAG_IVK: u64 = 13;")], T2, "key_chain_tags_have_rows"),
]
