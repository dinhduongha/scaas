# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C2: bits 33 and 34: the shared constant. Its three mutants of the contract-only masks went with the masks
(CTR-GOV-0038): RH1.py holds the level's."""

_CFG = "test/as/confidential/PqzTaxConfig.t.sol"
_BITS = f"{EVM}/src/governance/GovernanceBits.sol"

TASKS["C2"] = [
    (
        "bit34-in-regulated-roles",
        [(_BITS, "| (1 << RECORD) | (1 << MODERATE);", "| (1 << RECORD) | (1 << MODERATE) | (1 << TAX_ACCOUNT);")],
        forge(_CFG, "test_masks_unchanged_otherKinds"),
        "test_masks_unchanged_otherKinds",
    ),
]
