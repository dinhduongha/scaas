# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Bit 5 `FREEZE` takes any holder, so a native holder's `poolExclude` lands (ZAP-0077, owner 2026-12-24): the bit back in the
contract-only mask, another bit out of it, no mask, and the exclusion without its holder check."""

REG = f"{EVM}/src/regulated/RegulatedBase.sol"
MASK = "GovernanceBits.REGULATED_ROLES & ~(uint256(1) << GovernanceBits.FREEZE);"
EXCL = "test/zether/pool/PoolExclude.t.sol"

TASKS["FRZ"] = [
    (
        "freeze-contract-only-again",
        [(REG, MASK, "GovernanceBits.REGULATED_ROLES;")],
        forge(EXCL, "test_nativeHolder_excludes"),
        "[FAIL",
    ),
    (
        "freeze-contract-only-again-single-key",
        [(REG, MASK, "GovernanceBits.REGULATED_ROLES;")],
        forge(EXCL, "test_singleKeyHolder_excludesRelayed"),
        "[FAIL",
    ),
    (
        "force-out-of-the-mask-too",
        [
            (
                REG,
                MASK,
                "GovernanceBits.REGULATED_ROLES & ~((uint256(1) << GovernanceBits.FREEZE) | (uint256(1) << GovernanceBits.FORCE));",
            )
        ],
        forge(EXCL, "test_holderForms"),
        "[FAIL",
    ),
    (
        "no-contract-only-bit",
        [(REG, MASK, "0;")],
        forge(EXCL, "test_holderForms"),
        "[FAIL",
    ),
    (
        "exclusion-by-anybody",
        [
            (
                f"{EVM}/src/zether/ZetherLayer.sol",
                "GovernanceUse.use(GovernanceBits.FREEZE, _holderOnChain(GovernanceBits.FREEZE, chainUid_), 0);\n        ZetherPoolLib.exclude(",
                "ZetherPoolLib.exclude(",
            )
        ],
        forge(EXCL, "test_nativeHolder_excludes"),
        "[FAIL",
    ),
]
