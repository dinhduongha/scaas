# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25b's mutants (plan 2026-12-05-pqz-anonymity-l2), loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with
its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). UNAUDITED tooling."""

SDKGAS = "smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json"  # as in 25a.py
SDKREG = "test/gas/SdkGasRegistry.t.sol"  # as in 25a.py
UAPK = "smartcontracts/evm/src/ua/UAPayKem.sol"  # as in 25a.py

KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PR = "test/ua/PaymentRequest.t.sol"
# Task 25d (review X-1): `abi.encode` holds one field a line since `kemPkHash` joined it; the two digest mutants anchor on
# the typehash line and on the block that holds `kemPkHash` (both unique in UAKinds.sol)
PRH = "                UA_PAYMENT_REQUEST_RECORD_TYPEHASH,\n                ua,\n                family,\n                chainUid,\n"
PRF = "                token,\n                seq,\n                kemVersion,\n                kemPkHash,\n                k,\n"

MUTANTS = [
    (
        "pr-seq-unchecked",
        [(UAPK, "        if (q.seq != s.payReq[q.ua][q.f][q.token].length) revert IUARegistry.UAPaymentRequestSeq(q.seq);\n", "")],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-chain-unchecked",
        [
            (
                UAPK,
                "        if (q.chainUid != IUARegistry(address(this)).chainUid()) revert IUARegistry.UAPaymentRequestChain(q.chainUid);\n",
                "",
            )
        ],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-length-any",
        [(UAPK, "if (aK.length != (q.f == 1 ? 32 : 64))", "if (aK.length != 32 && aK.length != 64)")],
        forge(PR, "test_aK_32BytesFamily1_64BytesFamily2", "ua"),
        "test_aK_32BytesFamily1_64BytesFamily2",
    ),
    (
        "pr-digest-field-swapped",
        [(KINDS, PRF, "                token,\n                k,\n                kemVersion,\n                kemPkHash,\n                seq,\n")],
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "pr-digest-omits-family",
        [(KINDS, PRH, PRH.replace("                family,\n", ""))],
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
