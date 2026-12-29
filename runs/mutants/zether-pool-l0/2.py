# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 2: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["2"] = [
    (
        "pos-rc-skip-one",
        # one accepted output dropped (a rejected draw skipped would be an equivalent mutant), 195 constants kept
        [
            (
                GEN,
                "    for _ in range((R_F + R_P) * T):\n",
                "    skipped = []\n    while len(rc) < (R_F + R_P) * T:\n",
            ),
            (
                GEN,
                "        rc.append(v)\n",
                "        if len(rc) == 7 and not skipped:\n            skipped.append(v)\n            continue\n        rc.append(v)\n",
            ),
        ],
        f"python3 -I {POOL}/test_gen_poseidon.py GenPoseidon.test_grain_regenerates_committed",
        "FAIL: test_grain_regenerates_committed",
    ),
    (
        "pos-out-index-0",
        [(POS, "    perm([Fr::from(tag), x, y])[1]\n", "    perm([Fr::from(tag), x, y])[0]\n")],
        f"{R_POOL} --test poseidon kat_reference",
        "kat_reference",
    ),
    (
        "pos-tag-ivk-eq-ak",
        [(POS, "    pub const IVK: u64 = 11;\n", "    pub const IVK: u64 = 10;\n")],
        f"{R_POOL} --test poseidon hash2_tags_distinct",
        "hash2_tags_distinct",
    ),
]
