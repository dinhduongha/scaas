# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 25d's mutants (plan 2026-12-05-pqz-anonymity-l2, Step 5: the payment request's optional `kemPkHash`), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`).
UNAUDITED tooling."""

UAPK = "smartcontracts/evm/src/ua/UAPayKem.sol"
KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PR = "test/ua/PaymentRequest.t.sol"
CHECK = "        if (q.kemPkHash != 0 && q.kemPkHash != h) revert IUARegistry.UAPaymentRequestKey(q.kemPkHash);\n"
STORE = "        if (r.kemPkHash != 0) q.kemPkHash = r.kemPkHash;\n"
DIGEST = "                kemVersion,\n                kemPkHash,\n                k,\n"
OMIT = [(KINDS, DIGEST, "                kemVersion,\n                k,\n")]

MUTANTS = [
    (
        "pr-keyhash-unchecked",
        [(UAPK, CHECK, "")],
        forge(PR, "test_kemPkHash_ofAnotherVersion_refused", "ua"),
        "test_kemPkHash_ofAnotherVersion_refused",
    ),
    (
        "pr-keyhash-zero-refused",
        [(UAPK, "if (q.kemPkHash != 0 && q.kemPkHash != h)", "if (q.kemPkHash != h)")],
        forge(PR, "test_kemPkHash_zero_accepted_everyKind", "ua"),
        "test_kemPkHash_zero_accepted_everyKind",
    ),
    (
        "pr-digest-omits-keyhash",
        OMIT,
        forge(PR, "test_kemPkHash_signed", "ua"),
        "test_kemPkHash_signed",
    ),
    (
        "pr-digest-omits-keyhash-rows",
        OMIT,
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "pr-keyhash-not-stored",
        [(UAPK, STORE, "")],
        forge(PR, "test_views_returnKemPkHash", "ua"),
        "test_views_returnKemPkHash",
    ),
]
