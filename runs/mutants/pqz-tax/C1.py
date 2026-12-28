# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C1: `proofStore` value 2 in every built reader: the built bound kept, one reader at a time."""

_STATE = f"{EVM}/src/pqz/PqzStateLib.sol"

# the readers refuse `proofStore` 2 again (PFS-0015): B3's `proof-store-2-admitted` and t16a's `proofStore not checked` hold it
TASKS["C1"] = [
    (
        "init-keeps-the-built-bound",
        [(_STATE, "if (c.proofStore > PqzCore.NONE_FEE)", "if (c.proofStore > PqzCore.LOG)")],
        forge("test/pqz/PqzProofStore.t.sol", "test_proofStore_noneFee_op1"),
        "ProofStoreInvalid(2)",
    ),
    (
        "setter-keeps-the-built-bound",
        [(_STATE, "if (next > PqzCore.NONE_FEE)", "if (next > PqzCore.LOG)")],
        forge("test/governance/GovProofBit.t.sol", "test_proofStore_change_appliesNextDebit"),
        "ProofStoreInvalid(2)",
    ),
]
