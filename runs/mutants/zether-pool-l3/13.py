# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (ZAP-0053's custody attestation; Codex L3L4 E-2, E-3; controller call 298): each killed by its test of
# tests/zether_pool_custody.rs (rows typed.json custody).
# re-anchored at pqz-pool L3 Task 9: the statement, the check and roles 2 and 3 moved to custody_rule.rs (both families)
_C = f"{UA}/src/wallet/pool/custody.rs"
_R = f"{UA}/src/wallet/pool/custody_rule.rs"
_T13 = ua_test("--test zether_pool_custody")
_VER = "        return Ok(CustodyVerdict::Verified { member: m.id });\n"
_NONE = "        return Ok(CustodyVerdict::NotVerified);\n    };\n"

TASKS["13"] = [
    (
        "cus-digest-unbound",
        [(_R, "a.role != role || a.record_digest != want {", "a.role != role {")],
        _T13,
        "cosigner_check_rows",
    ),
    (
        "cus-member-from-proposal",
        [(_R, _VER, "        return Ok(CustodyVerdict::Verified { member: of.members[0].id });\n")],
        _T13,
        "member_shown_from_attestation",
    ),
    (
        "cus-role3-any-role2-accepted",
        [(_R, "    if k.member != m.id {\n        return Err(Error::Argument);\n    }\n", "")],
        _T13,
        "cosigner_check_rows",
    ),
    (
        "cus-none-kept-approves",
        [(_R, _NONE, "        return Ok(CustodyVerdict::Verified { member: m.id });\n    };\n")],
        _T13,
        "role3_kept_attestation_counts_only_while_landed",
    ),
    (
        "cus-kept-digest-not-landed",
        [(_R, "        || k.record_digest != *landed\n", "")],
        _T13,
        "role3_kept_attestation_counts_only_while_landed",
    ),
    (
        "cus-role1-foreign-seed-signed",
        [
            (
                _C,
                # re-anchored (controller call 2026-12-16 1): the tag is PAIR or PASSED since cx-F-3; again at re-review 1
                # FR1-1: the pair is hashed under the guard, `right` compared after it
                '        if right != w("rightPair")? {\n            return Err(Error::Argument);\n        }\n',
                "        let _ = right;\n",
            )
        ],
        _T13,
        "attesting_rows",
    ),
    (
        "cus-role2-foreign-seed-signed",
        [
            (
                _R,
                "    if (k.ua, k.family) != (*ua, family)\n"
                + "        || crate::keccak256(&k.kem_pk) != own\n"
                + "        || k.kem_pk_hash != own\n",
                "    if (k.ua, k.family) != (*ua, family) && own == [1; 32]\n",
            )
        ],
        _T13,
        "attesting_rows",
    ),
    (
        "cus-role3-foreign-seed-signed",
        [
            (
                _R,
                "    if q.a_k != a_k || (q.kem_pk_hash",
                "    let _ = a_k;\n    if (q.kem_pk_hash",
            ),
            (
                _R,
                "i\n        .checked(q.kem_version, q.k, registered)",
                "Ok::<_, Error>(((), [0u8; 32]))",
            ),
        ],
        _T13,
        "role3_foreign_seed_refused_whatever_its_word",
    ),
    (
        "cus-role1-payee-unbound",
        [(_C, "deposit_record_of_digest(digest, *payee)?", "deposit_record_of_digest(digest, None)?")],
        _T13,
        "role1_payee_swapped_in_the_proposal_refused",
    ),
    (
        "cus-native-member-any-signer",
        [
            (
                _R,
                "&& crate::verify::native_ecdsa(&addr, &digest, &a.signature)",
                "&& !addr.is_empty() && !digest.is_empty()",
            )
        ],
        _T13,
        "native_member_attestation_verified_by_address",
    ),
    (
        "cus-ua-key-unbound",
        [(_R, "crate::derive_ua(m.kind, &m.key_data, false).ok() != Some(m.id)", "m.key_data.is_empty()")],
        _T13,
        "ua_member_key_data_bound_to_its_id",
    ),
    (
        "cus-role1-delivery-unbound",
        [(_C, 'if w("deliveryHash")? != word_of("bytes32", &delivery_hash(delivery)?)? {', "if delivery.is_null() {")],
        _T13,
        "attesting_call_takes_no_digest",
    ),
]
