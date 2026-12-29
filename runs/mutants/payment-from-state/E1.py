# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task E1 (PFS-0031): the proof hash and the verifier epoch in a pool link's record, the verifier of every epoch."""

POOL_LAYER = f"{EVM}/src/pqz/pool/PqzPoolLayer.sol"
POOL_WITHDRAW = f"{EVM}/src/pqz/pool/PqzPoolWithdrawLib.sol"
PQZ_STATE = f"{EVM}/src/pqz/PqzStateLib.sol"
HASH = "test/pqz/pool/PoolLinkProofHash.t.sol"

TASKS["E1"] = [
    (
        "the-hash-on-a-precompile-token",
        [
            (
                POOL_WITHDRAW,
                "if (c.pqzVerifyMode == PqzCore.OFFCHAIN) (r.proofHash,",
                "(r.proofHash,",
            )
        ],
        forge("test/pqz/pool/PqzPoolLink.t.sol", "test_statement_rows"),
        "nothing on PRECOMPILE",
    ),
    (
        "the-statements-hash",
        [(POOL_LAYER, "pqzVerdict.pqzVerdict.proofHash", "pqzVerdict.pqzVerdict.statementHash")],
        forge(HASH, "test_link_keepsProofHash_noOtherOpDoes"),
        "the record keeps the proof's hash",
    ),
    (
        "the-hash-at-a-withdraw",
        [
            (
                POOL_WITHDRAW,
                "(r.feeL, r.auditorEpoch) = (feeL, PqzCore.$().auditorEpoch);",
                "(r.feeL, r.auditorEpoch, r.proofHash) = (feeL, PqzCore.$().auditorEpoch, bytes32(linkCommit.w0));",
            )
        ],
        forge(HASH, "test_link_keepsProofHash_noOtherOpDoes"),
        "a withdraw writes neither",
    ),
    (
        "the-view-without-the-hash",
        [
            (
                f"{EVM}/src/pqz/pool/PqzPoolViewLib.sol",
                "(r.proofHash, r.pqzVerifierEpoch) = (s.proofHash, s.pqzVerifierEpoch);",
                "r.pqzVerifierEpoch = s.pqzVerifierEpoch;",
            )
        ],
        forge(HASH, "test_link_keepsProofHash_noOtherOpDoes"),
        "the record keeps the proof's hash",
    ),
    (
        "no-row-at-a-transfer",
        [(PQZ_STATE, "        s.verifierUAs[e] = next;\n", "")],
        forge(HASH, "test_verifierAt_everyEpoch"),
        "the epoch's row is the verifier that signed",
    ),
    (
        "the-epoch-in-force-for-an-earlier-one",
        [
            (
                f"{EVM}/src/pqz/PqzLayer.sol",
                "return PqzCore.$().verifierUAs[epoch];",
                "return epoch <= PqzCore.$().pqzVerifierEpoch ? PqzCore.$().pqzVerifierUA : bytes32(0);",
            )
        ],
        forge(HASH, "test_verifierAt_everyEpoch"),
        "each epoch's verifier stays",
    ),
]
