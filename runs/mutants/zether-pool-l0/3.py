# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 3: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

TASKS["3"] = [
    (
        "note-owner-no-d",
        [(NOTE, "    hash2(tag::OWNER, o, d)\n", "    hash2(tag::OWNER, o, Fr::zero())\n")],
        f"{R_POOL} --test note key_chain_two_addresses",
        "key_chain_two_addresses",
    ),
    (
        "note-nf-no-poolid",
        [(NOTE, "    Fr::from(index) + pool_id * Fr::from(1u64 << 32)\n", "    Fr::from(index)\n")],
        f"{R_POOL} --test note pool_id_separates",
        "pool_id_separates",
    ),
    (
        # the mask keyed per note (as a mask from nf would be), not by the attempt's changeLeaf
        "note-wmemo-from-nf",
        [
            (
                NOTE,
                "    Fr::from(w) + hash2(tag::WMEMO, nsec, change_leaf)\n",
                "    Fr::from(w) + hash2(tag::WMEMO, nsec, Fr::zero())\n",
            )
        ],
        f"{R_POOL} --test note wmemo_equal_change_differs_by_fee",
        "wmemo_equal_change_differs_by_fee",
    ),
]
