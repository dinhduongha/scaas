# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 29's mutants of pool_ceilings.py (controller call 14 as amended 2026-12-07; revised for the per-shape figures by
the Merkle hash plan's Task 11: 29-missing-row, 29-key-highest and 29-insert-mds retargeted, the others rechecked;
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

PC = "pqz-core/nethermind/pool_ceilings.py"
T = "python3 -I pqz-core/nethermind/test_pool_ceilings.py PoolCeilings"
ROW = '            if r is None or r["op"] != m["op"] or r["maxProofLen"] != m["maxProofLen"]:'

MUTANTS = [
    # calldata at max_proof_len without the 32-byte padding
    (
        "29-no-pad",
        [(PC, "cd = (mpl + 31) // 32 * 32 + ABI[rel]", "cd = mpl + ABI[rel]")],
        T,
        "FAIL: test_pinned_figures",
    ),
    # the floor-bound kind dropped: a floor inside the margin reported over-cap
    (
        "29-no-floor-bound",
        [(PC, '"floor-bound" if floor <= CAP else "over-cap"', '"over-cap"')],
        T,
        "FAIL: test_merged_per_shape",
    ),
    # over-cap dropped: a floor over 2^24 given a floor-binding figure
    (
        "29-no-over-cap",
        [(PC, '"floor-bound" if floor <= CAP else "over-cap"', '"floor-bound"')],
        T,
        "FAIL: test_merged_per_shape",
    ),
    # the Cauchy APPEND (and PATH) price used for the Poseidon2 matrix too
    (
        "29-insert-mds",
        [(PC, "prices[MERKLE_FIELD[(m, matrix)]]", 'prices[MERKLE_FIELD[(m, "mds")]]')],
        T,
        "FAIL: test_regeneration_controls",
    ),
    # a max-proof-len.json row without its stmts.json row silently skipped
    (
        "29-missing-row",
        [
            (
                PC,
                ROW,
                '            if r is None:\n                continue\n            if r["op"] != m["op"] or r["maxProofLen"] != m["maxProofLen"]:',
            )
        ],
        T,
        'P.InputError, "LINK A0C0L0U0 p2: no equal stmts.json row"',
    ),
    # a max-proof-len.json row not checked against stmts.json
    (
        "29-no-join-check",
        [(PC, ROW, "            if r is None:")],
        T,
        'self.assertRaisesRegex(P.InputError, "no equal stmts.json row")',
    ),
    # the eligible CREATOR U1 pass shape dropped from its shared key (one figure kept for the key)
    (
        "29-key-highest",
        [
            (
                PC,
                '                keys.setdefault((r["op"], r["psid"], r["stmtLen"]), []).append(x)',
                (
                    '                if not (sh == "pass" and fl.endswith("U1")):\n'
                    '                    keys.setdefault((r["op"], r["psid"], r["stmtLen"]), []).append(x)'
                ),
            )
        ],
        T,
        "FAIL: test_keys_keep_every_shape",
    ),
]
