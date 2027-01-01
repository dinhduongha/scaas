# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C1: `proofStore`'s bound in the token's library, at its creation and at its setter: 2 is no value (PFS-0015)."""

_STATE = f"{EVM}/src/pqz/PqzStateLib.sol"

TASKS["C1"] = [
    (
        "init-admits-value-2",
        [(_STATE, "if (c.proofStore > PqzCore.LOG)", "if (c.proofStore > 2)")],
        forge("test/pqz/PqzProofStore.t.sol", "test_proofStore_invalid"),
        "next call did not revert as expected",
    ),
    (
        "setter-admits-value-2",
        [(_STATE, "if (next > PqzCore.LOG)", "if (next > 2)")],
        forge("test/governance/GovProofBit.t.sol", "test_setProofStore_gated"),
        "next call did not revert as expected",
    ),
]
