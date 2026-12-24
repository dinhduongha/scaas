# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C1: `proofStore` value 2 in every built reader: the built bound kept, one reader at a time."""

_STATE = f"{EVM}/src/pqz/PqzStateLib.sol"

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
    (
        "ua-rs-record-keeps-the-built-bound",
        [("clients/ua-rs/src/facade/pqz_path.rs", "|| proof_store > 2", "|| proof_store > 1")],
        ua("--lib -- record_refusals"),
        "record_refusals",
    ),
    (
        "sdk-token-check-keeps-the-built-bound",
        [("clients/scaas-sdk/src/confidential/pqz.rs", '"proofStore") > 2 {', '"proofStore") > 1 {')],
        sdk("--test confidential_pqz -- pqz_token_checks"),
        "pqz_token_checks",
    ),
]
