# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (the payment KEM key of each family, its record's signature, the registration entries): each mutant killed by
# its row of tests/zether_pool_payment_kem.rs or tests/registration_entries.rs (feature vectors; the re-proving mutant in the
# default cell, which has feature pqz).
_KEM = f"{UA}/src/wallet/kem.rs"
_T9 = ua_test("--features vectors --test zether_pool_payment_kem")
_T9Z = ua_test("--features zether,vectors --test zether_pool_payment_kem zether_key")
_T9R = ua_test("--features vectors --test registration_entries")
_T9P = ua_test("--test registration_entries")
TASKS["9"] = [
    (
        "pkem-family-byte-dropped",
        [(_KEM, "&[PAY_LABEL, &[family], ua].concat()", "&[PAY_LABEL, ua].concat()")],
        _T9,
        "payment_kem_rows",
    ),
    (
        "pkem-chat-salt",
        [(_KEM, "super::aead::hkdf_sha256(seed, PAY_SALT,", "super::aead::hkdf_sha256(seed, SALT,")],
        _T9,
        "payment_kem_rows",
    ),
    (
        "pkem-holder-lift-for-chat",
        [(_KEM, "Some(ua) if is_kem_holder(self.kind) => ua,", "Some(ua) => ua,")],
        _T9,
        "payment_kem_holder_lift_for_payment_only",
    ),
    (
        "reg-group-entry-by-default",
        [(_KEM, "None if group => vec![],", "None if group => vec![1, 2],")],
        _T9R,
        "group_kinds_carry_no_entry_by_default",
    ),
    (
        "reg-split-resigned",
        [
            (
                _KEM,
                "let f = self.registration_build(o)?;\n",
                "let f = self.registration_build(o)?;\n        let f2 = f.clone();\n",
            ),
            (
                _KEM,
                "        .map_err(Error::Ua)\n    }",
                (
                    "        .map_err(Error::Ua)\n        .and_then(|mut r| {\n"
                    "            let again = self.registration_sign(&f2, &f2.payment_kems, &shown)?;\n"
                    "            for (a, s) in r.payment_kem_keys.iter_mut().zip(again.payment_kems) {\n"
                    "                a.sig = s.sig;\n"
                    "            }\n"
                    "            Ok(r)\n"
                    "        })\n    }"
                ),
            ),
        ],
        _T9R,
        "split_is_the_entry_byte_for_byte",
    ),
    (
        "registration-build-signs",
        [
            (
                _KEM,
                "let kem_pk = if o.kem {",
                "let _ = self.sign_ua(&crate::ua_portable::pop_v2_tag(), &[0; 32])?;\n        let kem_pk = if o.kem {",
            )
        ],
        _T9R,
        "build_signs_nothing_and_sign_signs_the_list",
    ),
    (
        "registration-sign-reproves",
        [
            (
                _KEM,
                "Some(&f.pqz_pop),",
                "Some(&if f.pqz_key.is_empty() { vec![] } else { self.pqz_registration(&ua, &f.kem_pk)?.1 }),",
            )
        ],
        _T9P,
        "two_builds_two_proofs_first_signed",
    ),
    (
        "registration-sign-unchecked",
        [(_KEM, "if r.ua != ua || r.kem_pk != k.kem_pk() || r.kem_pk_hash != k.kem_pk_hash() {", "if false {")],
        _T9R,
        "sign_refuses_altered_fields",
    ),
    # a Zether UA's own record, signed by its Zether key (ZAP-0074's payment-KEM row)
    (
        "pkem-zether-terms-unchecked",
        [(_KEM, "    kem_shown(shown, key.family, key.version, &key.kem_pk_hash())?;\n    key.record_digest()", "    let _ = shown;\n    key.record_digest()")],
        _T9Z,
        "zether_key_signs_its_own_payment_kem_record",
    ),
    (
        "pkem-zether-foreign-key",
        [(_KEM, "    if payment_kem_of(secret, ua, key.family, key.version)?.kem_pk_hash() != key.kem_pk_hash() {\n", "    if payment_kem_of(secret, key.ua, key.family, key.version)?.kem_pk_hash() != key.kem_pk_hash() {\n")],
        _T9Z,
        "another UA's key",
    ),
    (
        "pkem-zether-purpose",
        [(f"{UA}/src/facade/zether.rs", "&crate::ua_portable::purpose_payment_kem(),", '&zether_prover::schnorr::purpose_tag("zether-pool"),')],
        _T9Z,
        "family 1",
    ),
]
