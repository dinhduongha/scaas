# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11, second commit (ZAP-0076's published request, ZAP-0054's payer rule): each killed by its row of
# tests/zether_pool_published.rs (Task 7's storage-word rows, ua/payment_request.json).
# the check moved to wallet/pool/published.rs, one for both families (pqz-pool L3 Task 7, controller call 6)
_P = f"{UA}/src/wallet/pool/published.rs"
_T11B = ua_test("--test zether_pool_published")
TASKS["11b"] = [
    (
        "pub-kemsig-unchecked",
        [
            (
                _P,
                "    .map_err(unverified)?;\n    check_payment_request_record(",
                "    .ok();\n    check_payment_request_record(",
            )
        ],
        _T11B,
        "the KEM record's signature unchecked",
    ),
    (
        "pub-reqsig-unchecked",
        [
            (
                _P,
                "        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,\n    )\n    .map_err(unverified)?;",
                "        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,\n    )\n    .ok();",
            )
        ],
        _T11B,
        "secp256k1/substituted-aK",
    ),
    (
        "pub-msig-without-agreement-accepted",
        [
            (
                _P,
                "    let accepted = agreed.then_some(&acc as &Accepted);",
                "    let accepted = Some(&acc as &Accepted);",
            )
        ],
        _T11B,
        "msig/never-updated/one-node",
    ),
    (
        # the stored key alone taken as the key data when the blob is withheld, and the key data not hashed against the
        # id (the blob's refusal alone is equivalent: Q alone never hashes to the id, so the id check is the guard)
        "pub-stored-key-alone-accepted",
        [
            (
                _P,
                # re-anchored in part B's B1 (the registration read is `registered`, for the members too)
                "    let rest = first_bytes(&blob)?.to_vec();",
                "    let rest = first_bytes(&blob).unwrap_or(&[]).to_vec();",
            ),
            (
                f"{UA}/src/ua_portable.rs",
                "    if !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
                "    if *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
            ),
        ],
        _T11B,
        "another key's data signing for the payee accepted",
    ),
    (
        "pub-request-kemhash-unchecked",
        [(_P, "        if self.request_hash != [0; 32] && self.request_hash != crate::keccak256(&self.kem_pk) {", "        if false {")],
        _T11B,
        "kemPkHash/A-request/B-record",
    ),
    (
        "pub-request-kemhash-zero-refused",
        [
            (
                _P,
                "        if self.request_hash != [0; 32] && self.request_hash != crate::keccak256(&self.kem_pk) {",
                "        if self.request_hash != crate::keccak256(&self.kem_pk) {",
            )
        ],
        _T11B,
        "secp256k1/older-request",
    ),
    (
        "pub-digest-without-kemhash",
        [(_P, "        kem_pk_hash: request_hash,", "        kem_pk_hash: [0; 32],")],
        _T11B,
        "secp256k1/honest",
    ),
    (
        "pub-seq-not-the-index",
        [(_P, "        seq,\n        kem_version,", "        seq: 0,\n        kem_version,")],
        _T11B,
        "secp256k1/honest",
    ),
]
