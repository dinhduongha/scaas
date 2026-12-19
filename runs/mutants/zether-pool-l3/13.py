# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (ZAP-0053's custody attestation; Codex L3L4 E-2, E-3; controller call 298): each killed by its test of
# tests/zether_pool_custody.rs (rows typed.json custody).
_C = f"{UA}/src/wallet/pool/custody.rs"
_T13 = ua_test("--test zether_pool_custody")
_VER = "        return Ok(CustodyVerdict::Verified { member: m.id });\n"
_NONE = "        return Ok(CustodyVerdict::NotVerified);\n    };\n    let landed"

TASKS["13"] = [
    (
        "cus-digest-unbound",
        [(_C, "a.role != role || a.record_digest != want {", "a.role != role {")],
        _T13,
        "cosigner_check_rows",
    ),
    (
        "cus-member-from-proposal",
        [(_C, _VER, "        return Ok(CustodyVerdict::Verified { member: members[0].id });\n")],
        _T13,
        "member_shown_from_attestation",
    ),
    (
        "cus-role3-any-role2-accepted",
        [(_C, "    if k.member != m.id {\n        return Err(Error::Argument);\n    }\n", "")],
        _T13,
        "cosigner_check_rows",
    ),
    (
        "cus-none-kept-approves",
        [(_C, _NONE, "        return Ok(CustodyVerdict::Verified { member: m.id });\n    };\n    let landed")],
        _T13,
        "role3_kept_attestation_counts_only_while_landed",
    ),
    (
        "cus-kept-digest-not-landed",
        [(_C, "k.role != 2 || k.record_digest != landed ||", "k.role != 2 ||")],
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
                _C,
                "                if (k.ua, k.family) != (self.ua, 1)\n"
                + "                    || crate::keccak256(&k.kem_pk) != own\n"
                + "                    || k.kem_pk_hash != own\n",
                "                if (k.ua, k.family) != (self.ua, 1) && own == [1; 32]\n",
            )
        ],
        _T13,
        "attesting_rows",
    ),
    (
        "cus-role3-foreign-seed-signed",
        [
            (
                _C,
                "                if q.a_k != a_k || (q.kem_pk_hash",
                "                let _ = a_k;\n                if (q.kem_pk_hash",
            ),
            (
                _C,
                "                    self.checked(q.kem_version, q.k, registered)",
                "                    Ok::<_, Error>(((), [0u8; 32]))",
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
                _C,
                "&& crate::verify::native_ecdsa(&addr, &digest, &a.signature)",
                "&& !addr.is_empty() && !digest.is_empty()",
            )
        ],
        _T13,
        "native_member_attestation_verified_by_address",
    ),
    (
        "cus-ua-key-unbound",
        [(_C, "crate::derive_ua(m.kind, &m.key_data, false).ok() != Some(m.id)", "m.key_data.is_empty()")],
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
