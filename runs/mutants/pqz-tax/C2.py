# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C2: bits 33 and 34: the `msig` clause, the shared constant, the contract-only mask of kind 12."""

_CFG = "test/as/confidential/PqzTaxConfig.t.sol"
_BITS = f"{EVM}/src/governance/GovernanceBits.sol"
_K12 = f"{EVM}/src/regulated/NormalPqzRegulatedTokenCore.sol"
_ONLY = "return REG_CONTRACT_ONLY | (uint256(1) << GovernanceBits.TAX_ACCOUNT);"

TASKS["C2"] = [
    (
        "msig-clause-reads-regulated-roles",
        [
            (
                f"{EVM}/src/governance/GovernanceLib.sol",
                "(GovernanceBits.MSIG_HOLDER_BITS & _bit(bit) == 0",
                "(GovernanceBits.REGULATED_ROLES & _bit(bit) == 0",
            )
        ],
        forge(_CFG, "test_bit34_msigGrant"),
        "RoleNotContract(34",
    ),
    (
        "bit34-in-regulated-roles",
        [(_BITS, "| (1 << RECORD) | (1 << MODERATE);", "| (1 << RECORD) | (1 << MODERATE) | (1 << TAX_ACCOUNT);")],
        forge(_CFG, "test_masks_unchanged_otherKinds"),
        "test_masks_unchanged_otherKinds",
    ),
    (
        "bit34-not-contract-only",
        [(_K12, _ONLY, "return REG_CONTRACT_ONLY;")],
        forge(_CFG, "test_bit34_msigGrant"),
        "test_bit34_msigGrant",
    ),
    (
        "bit33-contract-only",
        [(_K12, _ONLY, "return REG_CONTRACT_ONLY | GovernanceBits.CONF_TAX_BITS;")],
        forge(_CFG, "test_bit34_msigGrant"),
        "RoleNotContract(33",
    ),
]
