# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task B4 (PFS-0015): the verifier fee's versions, the fee of a landing, `NONE_FEE` removed."""

STATE_LIB = f"{EVM}/src/pqz/PqzStateLib.sol"
VERSIONS = ("test/pqz/PqzVerifierFee.t.sol", "test_feeVersions")

TASKS["B4"] = [
    (
        "no-version-for-a-confirmed-fee",
        [
            (
                STATE_LIB,
                "revert IPqzToken.VerifierFeeNotReady(s.verifierFeeEta);\n            _setFee(s, cur, next);",
                "revert IPqzToken.VerifierFeeNotReady(s.verifierFeeEta);\n            s.verifierFee = next;",
            )
        ],
        forge(*VERSIONS),
        "the version in force",
    ),
    (
        "the-flag-without-a-beneficiary",
        [(f"{EVM}/src/pqz/PqzTaxLib.sol", "e.publicFee = t.beneficiaryUA != 0;", "e.publicFee = true;")],
        forge("test/as/confidential/PqzTax.t.sol", "test_feeOfLanding_fromState"),
        "the statement's fee word",
    ),
    (
        "an-earlier-row-rewritten",
        [(STATE_LIB, "s.verifierFeeRows[row] = ", "s.verifierFeeRows[1] = ")],
        forge(*VERSIONS),
        "a version's row",
    ),
    (
        "value-2-in-the-setter",
        [(STATE_LIB, "if (next > PqzCore.LOG) revert", "if (next > 2) revert")],
        forge("test/governance/GovProofBit.t.sol", "test_setProofStore_gated"),
        "next call did not revert as expected",
    ),
    (
        "value-2-at-creation",
        [(STATE_LIB, "if (c.proofStore > PqzCore.LOG) revert", "if (c.proofStore > 2) revert")],
        forge("test/pqz/PqzProofStore.t.sol", "test_proofStore_invalid"),
        "next call did not revert as expected",
    ),
    (
        "a-fourteenth-word",
        [
            (
                f"{EVM}/src/pqz/IPqzToken.sol",
                # behind the two words the UA registry reads by position: before them the fixture's own keys are refused
                "        bool pqzOpening; // word 12, read by the UA registry for a class `offchain-token` record (CTR-UA-0043)\n",
                (
                    "        bool pqzOpening; // word 12, read by the UA registry for a class `offchain-token` record (CTR-UA-0043)\n"
                    "        uint16 more;\n"
                ),
            )
        ],
        forge("test/pqz/PqzVerifierFee.t.sol", "test_verifyConfig_thirteenWords"),
        "13 words",
    ),
]
