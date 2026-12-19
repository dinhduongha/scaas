# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 4a (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import GS, T4

MUTANTS = [
    (
        "gen-merged-in-digest",
        [
            (
                GS,
                '"kmlwe_min": t.get("kmlwe_min"), "max_input": mi}',
                '"kmlwe_min": t.get("kmlwe_min"), "max_input": mi, "mw": t.get("pool_merged_withdraw")}',
            )
        ],
        T4,
        "pool_merged_withdraw_contract_only",
    ),
    (
        "gen-merged-not-written",
        [
            (
                GS,
                '        f"    bool internal constant POOL_MERGED_WITHDRAW = {\'true\' if mw else \'false\'};"',
                '        f"    // POOL_MERGED_WITHDRAW not written ({mw})"',
            )
        ],
        T4,
        "pool_merged_withdraw_contract_only",
    ),
]
