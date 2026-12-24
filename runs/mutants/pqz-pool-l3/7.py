# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (PQP-0115's published request, ZAP-0054's payer rule; controller calls 79, 93, 94, 102, 105, 106): each mutant
# killed by its named test of tests/pqz_pool_published.rs, run alone (feature vectors: the KEM record's piece counter),
# with that test's own failure text. The check is wallet/pool/published.rs, one for both families (controller call 6);
# the id check is ua_portable's.
_PUB = f"{UA}/src/wallet/pool/published.rs"
_PORTABLE = f"{UA}/src/ua_portable.rs"


def _t7(path):
    return ua_test(f"--features vectors --test pqz_pool_published -- --exact {path}")


TASKS["7"] = [
    (
        "published-skips-request-sig",
        [
            (
                _PUB,
                "        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,\n    )\n    .map_err(unverified)?;",
                "        kind, &key_data, &record, &req_sig, &members, &msig_at, accepted,\n    )\n    .ok();",
            )
        ],
        _t7("substituted_ak_refused"),
        "a substituted aK built",
    ),
    (
        "published-skips-kem-sig",
        [
            (
                _PUB,
                "    .map_err(unverified)?;\n    check_payment_request_record(",
                "    .ok();\n    check_payment_request_record(",
            )
        ],
        _t7("substituted_kempk_with_matching_hash_refused"),
        "another KEM key with its hash built",
    ),
    (
        "published-id-unchecked",
        [
            (
                _PORTABLE,
                "    if !is_record_of(kind, key_data, ua)? || *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
                "    if *purpose == pop_v2_tag() || !sig.key_data.is_empty() {",
            )
        ],
        _t7("key_data_of_other_ua_refused"),
        "another key's data accepted for the payee",
    ),
    (
        "published-msig-ignores-agreement",
        [
            (
                _PUB,
                "    let accepted = agreed.then_some(&acc as &Accepted);",
                "    let accepted = Some(&acc as &Accepted);",
            )
        ],
        _t7("msig_never_updated_refused_without_agreement_verified_with"),
        "an msig read from one node built",
    ),
    (
        # the stored key Q alone taken as a stored kind's key data (the blob's keyRest dropped): the whole key data's
        # row no longer verifies (with the blob withheld, the id check alone refuses Q: the fallback is equivalent)
        "published-accepts-q-alone",
        # re-anchored in part B's B1 (`registered`)
        [(_PUB, "        _ => [reads.data(&key_ptr)?, &rest].concat(),", "        _ => reads.data(&key_ptr)?.to_vec(),")],
        _t7("musig2_verified_from_key_data_refused_with_only_q"),
        "musig2 not verified from the whole key data",
    ),
    (
        "published-skips-request-kemhash",
        [
            (
                _PUB,
                "        if self.request_hash != [0; 32] && self.request_hash != crate::keccak256(&self.kem_pk) {",
                "        if false {",
            )
        ],
        _t7("request_naming_key_a_read_with_record_b_refused"),
        "the request naming key A read with record B",
    ),
    (
        "published-kemhash-mismatch-as-unverified",
        [(_PUB, "            return Err(Error::KemHashMismatch);", "            return Err(Error::AnonRequestUnverified);")],
        _t7("request_naming_key_a_read_with_record_b_refused"),
        "the request naming key A read with record B",
    ),
    (
        "published-piece-count-unbounded",
        [(_PUB, "        if n > max {", "        if n > CODE_MAX as u64 {")],
        _t7("kem_record_piece_count_at_its_bound_read_one_over_refused"),
        "secp256k1/honest at 2 pieces",
    ),
    (
        "published-piece-count-after-read",
        [
            (_PUB, "        if n > max {\n            return Err(Error::AnonRequestUnverified);\n        }\n", ""),
            (
                _PUB,
                "            out.extend_from_slice(self.data(&addr(&p[12..])?)?);\n",
                "            out.extend_from_slice(self.data(&addr(&p[12..])?)?);\n"
                "            if n > max {\n                return Err(Error::AnonRequestUnverified);\n            }\n",
            ),
        ],
        _t7("kem_record_piece_count_at_its_bound_read_one_over_refused"),
        "secp256k1/honest at 2 pieces",
    ),
]
