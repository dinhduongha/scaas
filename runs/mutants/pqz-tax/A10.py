# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A10: the payment envelope and the sealed reference, in clientkeys and in pqz-ffi, and their fields of the guard's
fingerprint."""

TJS = f"{CK}/src/tax.js"
TRS = f"{PC}/ffi/src/tax.rs"
_ENV = "tax.envelope.test.js"
_REFK = 'concatBytes(utf8ToBytes("SCAAS-PQZ-TAX-PAYREF-V1"), payRefContext(r))'
_CMP = "pt.length === 64 && committed(salt, payNo) === hex(payId)"

TASKS["A10"] = [
    (
        "js-commitment-not-compared-envelope",
        [(TJS, _CMP, "pt.length === 64")],
        ck(_ENV, "envelope: one change of a row"),
        "another commitment",
    ),
    (
        "js-commitment-not-compared-reference",
        [(TJS, _CMP, "pt.length === 64")],
        ck(_ENV, "groupRef: every row"),
        "another commitment",
    ),
    (
        "js-role-out-of-the-info",
        [(TJS, "family(r.family), role(r.role)), 32)", "family(r.family)), 32)")],
        ck(_ENV, "envelope: every row"),
        "zether-pool, the payee",
    ),
    (
        "js-payid-out-of-the-reference-key",
        [(TJS, _REFK, _REFK.replace("payRefContext(r)", "payRefContext(r).subarray(0, -32)"))],
        ck(_ENV, "groupRef: every row"),
        "the auditor on",
    ),
    (
        "js-envhash-in-the-order-given",
        [(TJS, "[...envelopes].sort((a, b) => a.role - b.role)", "[...envelopes]")],
        ck(_ENV, "envHash: none"),
        "the order given does not matter",
    ),
    (
        "commitment-not-compared-envelope",
        [(TRS, "        r.filter(|r| r.commits_to(pay_id))", "        let _ = pay_id;\n        r")],
        ffi("tax_envelope", "envelope_rows"),
        "another commitment",
    ),
    (
        "commitment-not-compared-reference",
        [(TRS, "        r.filter(|r| r.commits_to(pay_id))", "        let _ = pay_id;\n        r")],
        ffi("tax_envelope", "sealed_ref_rows"),
        "another commitment",
    ),
    (
        "reference-key-from-encs-stream",
        [
            (
                TRS,
                "    fn key(&self, seed_grp1: &[u8; 32]) -> [u8; 32] {\n        let mut k = [0; 32];\n",
                "    fn key(&self, seed_grp1: &[u8; 32]) -> [u8; 32] {\n        let mut k = [0; 32];\n"
                "        let mut h = Shake256::default();\n"
                '        h.update(b"SCAAS-PQZ-ENC-V1");\n        h.update(seed_grp1);\n        h.update(&[0; 4]);\n'
                "        h.finalize_xof().read(&mut k);\n        if k != [0; 32] {\n            return k;\n        }\n",
            )
        ],
        ffi("tax_envelope", "sealedref_key_apart_from_seed_streams"),
        "Enc's stream",
    ),
    (
        "reference-key-from-the-fee-group",
        [(TRS, "grp_seed(seed_enc, 1, &raw_legs(p, false)[..2])", "grp_seed(seed_enc, 2, &raw_legs(p, false)[2..])")],
        ffi("tax_envelope", "fee_seed_does_not_open_sealedref"),
        "the fee payee's seed",
    ),
    (
        "role-out-of-the-info",
        [(TRS, "&[self.family, self.role]", "&[self.family]")],
        ffi("tax_envelope", "envelope_rows"),
        "the bytes",
    ),
    (
        "payid-out-of-the-reference-key",
        [(TRS, "&self.bytes()], &mut k)", "&self.bytes()[..148]], &mut k)")],
        ffi("tax_envelope", "sealedref_key_per_pay_id_and_per_context"),
        "another payId",
    ),
    (
        "field-reference",
        [(TRS, "    if p.split {\n        plain.iter().for_each(|x| _ = h.put(x));\n    }\n", "")],
        ffi("tax_envelope", "guard_refuses_another_reference"),
        "samePayId_otherPlaintext",
    ),
    *[
        (
            f"field-envelope-{slug}",
            [(TRS, old, new)],
            ffi("tax_envelope", "guard_refuses_another_reference"),
            f"an envelope's {name}",
        )
        for slug, name, old, new in [
            ("role", "role", "h.put(&[e.role]).put(e.ua)", "h.put(e.ua)"),
            ("recipient", "recipient", ".put(&[e.role]).put(e.ua).put(&e.kem", ".put(&[e.role]).put(&e.kem"),
            ("version", "kemVersion", ".put(e.ua).put(&e.kem_version.to_be_bytes());", ".put(e.ua);"),
            ("key", "kemPk", "        h.put(&keccak(&[e.kem_pk]));\n        plain", "        plain"),
            (
                "plaintext",
                "plaintext",
                "        plain.iter().for_each(|x| _ = h.put(x));\n    }\n    h.done()",
                "    }\n    h.done()",
            ),
        ]
    ],
    (
        "any-payid-sealed",
        [
            (
                TRS,
                "p.reference.as_ref().is_none_or(|r| r.commits_to(p.pay_id))",
                "p.reference.as_ref().is_none_or(|_| true)",
            )
        ],
        ffi("tax_envelope", "a_reference_its_form_does_not_take_is_refused"),
        "a zero salt, in the group's reference",
    ),
    # the envelope's length check has no mutant: another length fails the tag or `Reference::of` as well (Codex X1-7)
    *[
        (f"zero-salt-{slug}", [(TRS, "self.salt != [0; 32] && ", "")], ffi("tax_envelope", test), "a zero salt")
        for slug, test in [
            ("sealed", "a_reference_its_form_does_not_take_is_refused"),
            ("read-in-an-envelope", "envelope_rows"),
            ("read-in-a-reference", "sealed_ref_rows"),
        ]
    ],
    (
        "roles-in-any-order",
        [(TRS, ".all(|(a, b)| a < b)", ".all(|(a, b)| a != b)")],
        ffi("tax_envelope", "a_reference_its_form_does_not_take_is_refused"),
        "the roles out of order",
    ),
    *[
        (name, [(TRS, old, new)], ffi("tax_envelope", "guard_seals_whole_payment_with_its_reference"), text)
        for name, old, new, text in [
            ("two-envelopes-always", "vec![p.envelopes.len() as u8]", "vec![2]", "1 envelopes"),
            ("role-by-its-place", "        h.push(e.role);\n", "        h.push(out.len() as u8);\n", "1 envelopes"),
            (
                "version-of-one-byte",
                "        h.extend_from_slice(&e.kem_version.to_be_bytes());\n",
                "        h.extend_from_slice(&(e.kem_version as u8 as u64).to_be_bytes());\n",
                "2 envelopes",
            ),
            (
                "envelope-from-no-seed",
                "seal_envelope(&at, r, e.kem_pk, seed_enc)?",
                "seal_envelope(&at, r, e.kem_pk, &[0; 32])?",
                "from seed_enc",
            ),
            (
                "another-word-without-an-auditor",
                "p.auditor.map_or(&[0; 32],",
                "p.auditor.map_or(&[1; 32],",
                "no auditor",
            ),
        ]
    ],
    (
        "aad-version-of-one-byte",
        [
            (
                TRS,
                "            &self.kem_version.to_be_bytes(),\n",
                "            &(self.kem_version as u8 as u64).to_be_bytes(),\n",
            )
        ],
        ffi("tax_envelope", "envelope_rows"),
        "the bytes",
    ),
    (
        "any-family-or-role",
        [(TRS, "matches!((self.family, self.role), (1 | 2, 0 | 1))", "true")],
        ffi("tax_envelope", "an_envelope_of_no_family_or_role_does_not_open"),
        "family 0, role 0",
    ),
    (
        "reference-prints-itself",
        [(TRS, 'f.write_str("Reference(..)")', 'write!(f, "{:?}", self.salt)')],
        ffi("tax_envelope", "a_reference_does_not_print_itself"),
        "Reference(..)",
    ),
    (
        "opened-plaintext-not-cleared",
        [(TRS, "        pl::clear(&mut plain);\n        r.filter", "        r.filter")],
        ffi("tax_fault", "tax_faults_and_freed_secrets"),
        "the reference",
    ),
    # fourth review OC-1: an envelope of role 1 to another UA than the tax account's
    (
        "role-1-envelope-to-any-ua",
        [
            (
                TRS,
                "            .all(|e| e.ua == p.legs[e.role as usize].0.ua)",
                "            .all(|e| e.role == 1 || e.ua == p.legs[e.role as usize].0.ua)",
            )
        ],
        ffi("tax_envelope", "a_reference_its_form_does_not_take_is_refused"),
        "a role 1 envelope to the fee payee",
    ),
]
