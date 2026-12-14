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
    # review B-1: ua-rs refuses an `aK` not of the family's length, as clientkeys and the registry do
    (
        "uars-request-length-unchecked",
        [
            (
                "clients/ua-rs/src/ua_portable.rs",
                "        if self.a_k.len() != len {\n            return Err(UAError::PaymentRequestLength(self.a_k.len()));\n        }\n",
                "",
            )
        ],
        'cd clients/ua-rs && "$CAPPED" cargo test -j 2 --test ua_portable -- payment_request_record_refusals --exact',
        "payment_request_record_refusals",
    ),
    # review B-2: clientkeys names an absent `kemPkHash` (not fromHex's hex error)
    (
        "ck-kempkhash-absent-unnamed",
        [("clients/clientkeys/src/payment-request.js", '  if (typeof v !== "string") throw new Error(`${what} must be 32 bytes`);', "")],
        "cd clients/clientkeys && node --test test/payment-request.test.js",
        "/kemPkHash must be 32 bytes/",
    ),
]
