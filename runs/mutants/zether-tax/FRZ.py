# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Bit 5 `FREEZE` takes any holder, so a native holder's `poolExclude` lands (ZAP-0077, owner 2026-12-24): the exclusion
without its holder check. Its four mutants of the contract-only mask went with the mask (CTR-GOV-0038): pqz-tax/RH1.py holds
the level's."""

EXCL = "test/zether/pool/PoolExclude.t.sol"

TASKS["FRZ"] = [
    (
        "exclusion-by-anybody",
        [
            (
                f"{EVM}/src/zether/pool/ZetherPoolLayer.sol",
                "GovernanceUse.use(GovernanceBits.FREEZE, _zpHolderOnChain(GovernanceBits.FREEZE, chainUid_), 0);\n        ZetherPoolLib.exclude(",
                "ZetherPoolLib.exclude(",
            )
        ],
        forge(EXCL, "test_nativeHolder_excludes"),
        "[FAIL",
    ),
]
