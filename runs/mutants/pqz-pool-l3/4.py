# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the family-2 payment KEM key per tier, PQP-0126's KEM column; the entry at registration, PQP-0115): each mutant
# killed by its named test of tests/pqz_pool_payment_kem.rs, run alone, with that test's own failure text (feature
# vectors; the re-proving mutant in the default cell, which has feature pqz and hedged proofs). The three
# registration-* mutants are the Zether round's Task 9 texts, here killed by family 2's tests.
_KEM = f"{UA}/src/wallet/kem.rs"
_KEYS = f"{UA}/src/facade/pqz_pool/keys.rs"


def _t4(path, features="--features vectors "):
    return ua_test(f"{features}--test pqz_pool_payment_kem -- --exact {path}")


TASKS["4"] = [
    (
        "entry-signed-inside-pop",
        [
            (
                _KEM,
                "let pop = self.sign_ua(&crate::ua_portable::pop_v2_tag(), &hp.registration_digest)?;",
                "let mut d = hp.registration_digest.to_vec();\n"
                "        for r in records {\n"
                "            d.extend(r.kem_pk_hash);\n"
                "        }\n"
                "        let pop = self.sign_ua(&crate::ua_portable::pop_v2_tag(), &crate::keccak256(&d))?;",
            )
        ],
        _t4("registration_digest_equal_with_and_without_entries"),
        "registration_digest_equal_with_and_without_entries",
    ),
    (
        "group-kind-builds-entry",
        [(_KEM, "None if group => vec![],", "None if group => vec![1, 2],")],
        _t4("frost_registration_default_carries_no_entry"),
        "frost_registration_default_carries_no_entry: 0x0110",
    ),
    (
        "split-resigns",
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
        _t4("split_arguments_byte_equal_entry"),
        "split_arguments_byte_equal_entry: the PoP and one record",
    ),
    (
        "kem-version-ignored",
        [(_KEYS, "_ => payment_kem_seed(kem, version),", "_ => payment_kem_seed(kem, 1),")],
        _t4("payment_kem_key_from_rows"),
        "payment_kem_key_from_rows: spend version 258",
    ),
    (
        "one-version-slot-keeps-root",
        [
            (
                _KEYS,
                "Branch::IvkV(v) => out.extend(payment_kem_seed(&root, v)?.iter()),",
                "Branch::IvkV(v) => {\n"
                "                    out.extend(payment_kem_seed(&root, v)?.iter());\n"
                "                    out.extend(root.iter())\n"
                "                }",
            )
        ],
        _t4("v::each_tier_holds_its_kem_part"),
        "each_tier_holds_its_kem_part: one version 1 holds the root",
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
        _t4("family_2_built_then_signed"),
        "family_2_built_then_signed: the build signs nothing",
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
        _t4("family_2_two_builds_two_proofs", features=""),
        "family_2_two_builds_two_proofs: the first build's fields",
    ),
    (
        "registration-sign-unchecked",
        [(_KEM, "if r.ua != ua || r.kem_pk != k.kem_pk() || r.kem_pk_hash != k.kem_pk_hash() {", "if false {")],
        _t4("family_2_built_then_signed"),
        "family_2_built_then_signed: another kemPkHash",
    ),
]
