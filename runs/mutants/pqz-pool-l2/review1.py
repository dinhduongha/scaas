# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Part S review round 1's fixes' mutants (plan 2026-12-05-pqz-anonymity-l2, S-end Step 3), loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope (`L`, `forge`, `node`, `RTR`, `PIPE`, `TYPED`). One or
more per new check, named by the finding. UNAUDITED tooling."""

KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PRQ = "test/ua/PaymentRequest.t.sol"
CK_PR = "clients/clientkeys/src/payment-request.js"
UAP = "clients/ua-rs/src/ua_portable.rs"


def ck(test_file):
    """One clientkeys test file (node:test; no build)."""
    return f"cd clients/clientkeys && node --test {test_file}"


def uars(test, name):
    return f'cd clients/ua-rs && "$CAPPED" cargo test -j 2 --test {test} -- {name} --exact'


MUTANTS = [
    # C-1: the payment KEM record's digest has a second implementation and vector rows; drift on either side is caught
    (
        "c1-contract-kem-record-family-version-swapped",
        [
            (
                KINDS,
                "abi.encode(UA_PAYMENT_KEM_RECORD_TYPEHASH, ua, family, version, uint8(kemPk[0]), keccak256(kemPk))",
                "abi.encode(UA_PAYMENT_KEM_RECORD_TYPEHASH, ua, version, family, uint8(kemPk[0]), keccak256(kemPk))",
            )
        ],
        forge(PRQ, "test_kemRecordDigest_rows", "ua"),
        "test_kemRecordDigest_rows",
    ),
    (
        "c1-clientkeys-kem-record-scheme-dropped",
        [(CK_PR, "      word(pk[0]),\n      keccak_256(pk),\n", "      word(0),\n      keccak_256(pk),\n")],
        ck("test/payment-request.test.js"),
        "the file is the generator's",
    ),
    (
        "c1-ua-rs-kem-record-version-at-family-width",
        [(UAP, "        &word(family as u64),\n        &word(version),\n", "        &word(family as u64),\n        &word(version as u8 as u64),\n")],
        uars("ua_portable", "payment_kem_record_rows"),
        "payment_kem_record_rows",
    ),
]
