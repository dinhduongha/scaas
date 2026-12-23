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
        [(TRS, "        (r.pay_id() == *pay_id).then_some(r)", "        let _ = pay_id;\n        Some(r)")],
        ffi("tax_envelope", "envelope_rows"),
        "another commitment",
    ),
    (
        "commitment-not-compared-reference",
        [(TRS, "        (r.pay_id() == *pay_id).then_some(r)", "        let _ = pay_id;\n        Some(r)")],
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
        [(TRS, "grp_seed(seed_enc, 1, &legs[..2])", "grp_seed(seed_enc, 2, &legs[2..])")],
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
        [(TRS, "    if p.split {\n        b.extend(plain.iter().flatten());\n    }\n", "")],
        ffi("tax_envelope", "guard_refuses_another_reference"),
        "samePayId_otherPlaintext",
    ),
    *[
        (
            f"field-envelope-{slug}",
            [(TRS, old, "    }\n    keccak" if slug == "plaintext" else "")],
            ffi("tax_envelope", "guard_refuses_another_reference"),
            f"an envelope's {name}",
        )
        for slug, name, old in [
            ("role", "role", "        b.push(e.role);\n"),
            ("recipient", "recipient", "        b.extend_from_slice(e.ua);\n"),
            ("version", "kemVersion", "        b.extend_from_slice(&e.kem_version.to_be_bytes());\n"),
            ("key", "kemPk", "        b.extend(keccak(&[e.kem_pk]));\n"),
            ("plaintext", "plaintext", "        b.extend(plain.iter().flatten());\n    }\n    keccak"),
        ]
    ],
    (
        "any-payid-sealed",
        [(TRS, "p.reference.is_none_or(|r| r.pay_id() == *p.pay_id)", "p.reference.is_none_or(|_| true)")],
        ffi("tax_envelope", "a_reference_its_form_does_not_take_is_refused"),
        "a payId of another reference",
    ),
    (
        "envelope-length-not-checked",
        [(TRS, "    if envelope.len() != ENVELOPE {", "    if false && envelope.len() != ENVELOPE {")],
        ffi("tax_envelope", "readers_take_the_exact_length"),
        "readers_take_the_exact_length",
    ),
]
