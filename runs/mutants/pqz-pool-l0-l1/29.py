# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 29's mutants of pool_ceilings.py (controller call 14 as amended 2026-12-07; runs/2026-12-02-pqz-pool-l0-l1-mutants.py
loads this directory)."""

PC = "pqz-core/nethermind/pool_ceilings.py"
T = "python3 -I pqz-core/nethermind/test_pool_ceilings.py"

MUTANTS = [
    # calldata at max_proof_len without the 32-byte padding
    (
        "29-no-pad",
        [(PC, "    cd = (max_proof_len + 31) // 32 * 32 + args", "    cd = max_proof_len + args")],
        T,
        "FAIL: test_pinned_figures",
    ),
    # the floor-bound kind dropped: a floor inside the margin reported over-cap
    (
        "29-no-floor-bound",
        [(PC, "    if BASE + 64 * cd <= CAP:", "    if False:")],
        T,
        "FAIL: test_floor_bound_has_no_ceiling",
    ),
    # over-cap dropped: a floor over 2^24 given a floor-binding figure
    (
        "29-no-over-cap",
        [(PC, "    if BASE + 64 * cd <= CAP:", "    if True:")],
        T,
        "FAIL: test_floor_bound_has_no_ceiling",
    ),
    # the matrix's own forge insert not used: the p2 rows at the mds execution (the spike's p2 section refuses it)
    (
        "29-insert-mds",
        [(PC, "        ex = forge[(set_, matrix)] + 100_000", "        pass")],
        T,
        "spike args / execution",
    ),
    # a missing spike row not an error
    (
        "29-missing-row",
        [(PC, '    if sec is None or name not in sec["rows"]:', "    if sec is None:")],
        T,
        "test_missing_input_is_error",
    ),
    # a max-proof-len.json row not checked against stmts.json
    (
        "29-no-join-check",
        [
            (
                PC,
                '            if r is None or r["op"] != m["op"] or r["maxProofLen"] != m["maxProofLen"]:',
                "            if r is None:",
            )
        ],
        T,
        "no equal stmts.json row",
    ),
    # a shared key at its highest variant, not its lowest
    (
        "29-key-highest",
        [
            (
                PC,
                "            if k not in keys or below((kind, price), keys[k][:2]):",
                "            if k not in keys or below(keys[k][:2], (kind, price)):",
            )
        ],
        T,
        "FAIL: test_keys_take_the_lowest_variant",
    ),
]
