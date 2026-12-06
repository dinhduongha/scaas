# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25b's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

SDKGAS = "smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json"  # as in 25a.py
SDKREG = "test/gas/SdkGasRegistry.t.sol"  # as in 25a.py
UAPK = "smartcontracts/evm/src/ua/UAPayKem.sol"  # as in 25a.py

KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PR = "test/ua/PaymentRequest.t.sol"
PRH = "                UA_PAYMENT_REQUEST_RECORD_TYPEHASH, ua, family, chainUid, token, seq, kemVersion, k, keccak256(aK)\n"

MUTANTS = [
    (
        "pr-seq-unchecked",
        [(UAPK, "        if (seq != s.payReq[ua][f][token].length) revert IUARegistry.UAPaymentRequestSeq(seq);\n", "")],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-chain-unchecked",
        [
            (
                UAPK,
                "        if (chainUid != IUARegistry(address(this)).chainUid()) revert IUARegistry.UAPaymentRequestChain(chainUid);\n",
                "",
            )
        ],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-length-any",
        [(UAPK, "if (aK.length != (f == 1 ? 32 : 64))", "if (aK.length != 32 && aK.length != 64)")],
        forge(PR, "test_aK_32BytesFamily1_64BytesFamily2", "ua"),
        "test_aK_32BytesFamily1_64BytesFamily2",
    ),
    (
        "pr-digest-field-swapped",
        [(KINDS, PRH, PRH.replace("token, seq, kemVersion, k,", "token, k, kemVersion, seq,"))],
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "pr-digest-omits-family",
        [(KINDS, PRH, PRH.replace("ua, family, chainUid", "ua, chainUid"))],
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "gas-row-request-family1-missing",
        # review E-3: the row's key renamed, so the mutant loads whatever its figure (was the row's text with 7815058)
        [(SDKGAS, '  "payment-request-family1_setPaymentRequest_fresh_mldsa87": ', '  "payment-request-family1_setPaymentRequest_fresh_mldsa87_gone": ')],
        forge(SDKREG, "test_gas_setPaymentRequest_family1", "gas"),
        "test_gas_setPaymentRequest_family1",
    ),
]
