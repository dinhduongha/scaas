# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The requests' ABI forms: a payment's auditor (VS-0001, VS-0007), a store's row (VS-0032), an entry's direct call, in each reader.
_U = "clients/ua-rs/src/facade/pqz_pool/verdict.rs"
_S = "scaas-pqz-verifier/src/lean.rs"
_J = "clients/clientkeys/src/pqz-pool.js"


def _u(name, old, new, test):
    cmd = "cd clients/ua-rs && ../../scripts/capped cargo test --locked --features zether,pqz,vectors,signers"
    return (name, [(_U, old, new)], f"{cmd} --test pqz_pool_verify_request {test}", test)


def _s(name, old, new, test):
    return (name, [(_S, old, new)], f"cd scaas-pqz-verifier && ../scripts/capped cargo test --locked --lib {test}", test)


def _j(name, old, new, test):
    return (name, [(_J, old, new)], "cd clients/clientkeys && node --test test/pqz-pool-signed.test.js", test)


TASKS["W"] = [
    _u(
        'request-id-drops-the-auditor-ua',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n            if k == "auditorUA" {\n                v[k] = format!("0x{}", "00".repeat(32)).into();\n            }\n',
        'request_id_moves_with_each_auditor_field',
    ),
    _u(
        'request-id-drops-the-auditor-key-version',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n            if k == "auditorKeyVersion" {\n                v[k] = "0".into();\n            }\n',
        'request_id_moves_with_each_auditor_field',
    ),
    _u(
        'request-id-drops-the-auditor-check',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n',
        '            v[k] = self.op.get(k).ok_or(Error::Argument)?.clone();\n            if k == "auditorCheck" {\n                v[k] = 0.into();\n            }\n',
        'request_id_moves_with_each_auditor_field',
    ),
    _u(
        'payment-args-without-the-auditor',
        '    e("mtxConfidentialPayWithTax", Auth::Pqz, "PqzVerifyTax", PAYMENT),',
        '    e("mtxConfidentialPayWithTax", Auth::Pqz, "PqzVerifyTax", &["binding"]),',
        'payment_request_rows_agree',
    ),
    _u(
        'auditor-check-unbounded',
        '        if encode_atom("uint8", v.get(AUDITOR[2]))? > u64_word(2) {',
        '        if encode_atom("uint8", v.get(AUDITOR[2]))? > u64_word(3) {',
        'payment_without_an_auditor_field_is_bad_request',
    ),
    _u(
        'store-row-copy-unchecked',
        '        (w == encode_atom(ty, r.get(k))?)\n',
        '        (w.len() == encode_atom(ty, r.get(k))?.len())\n',
        'a_store_row_has_an_abi_form',
    ),
    _u(
        'store-row-signed-form-on-any-entry',
        '        Some(f) if p.of.auth.field() == "pqzAuth" && p.signed()? => {',
        '        Some(f) if !p.of.auth.field().is_empty() && p.signed()? => {',
        'a_store_row_has_an_abi_form',
    ),
    _u(
        'signed-form-sent-directly',
        '    if p.signed()? || p.of.name == "verifyTransferAmount" {',
        '    if p.of.name == "verifyTransferAmount" {',
        'a_request_has_its_direct_call',
    ),
    _s(
        'service-auditor-on-any-entry',
        '    if named != [PAYMENTS.contains(&&*op.entry); 3] || op.auditor_check > Some(2) {',
        '    if (named == [false; 3] && PAYMENTS.contains(&&*op.entry)) || op.auditor_check > Some(2) {',
        'auditor_field_on_another_entry_is_bad_request',
    ),
    _s(
        'service-auditor-check-unbounded',
        '|| op.auditor_check > Some(2) {',
        '|| op.auditor_check > Some(3) {',
        'payment_without_an_auditor_field_is_bad_request',
    ),
    _s(
        'service-request-id-drops-the-auditor',
        '    let args = tuple(&[t, Part::Static(ua.to_vec()), word(version), word(check)]);',
        '    let args = tuple(&[t, Part::Static(vec![0; ua.len()]), word(version), word(check)]);',
        'request_id_moves_with_each_auditor_field',
    ),
    _j(
        'clientkeys-auditor-check-unbounded',
        '    if (wireUint(8, auditorCheck) > 2n) refuse(',
        '    if (wireUint(8, auditorCheck) > 3n) refuse(',
        'payment_without_an_auditor_field_is_bad_request',
    ),
    _j(
        'clientkeys-payment-args-without-the-auditor',
        '    args = { t: args, auditorUA, auditorKeyVersion, auditorCheck };',
        '    args = { t: args, auditorUA, auditorKeyVersion: "0", auditorCheck };',
        'payment_request_rows_agree',
    ),
    _s(
        'service-field-of-another-entry-is-dropped',
        'if r.v != 1 || beside || ',
        'if r.v != 1 || ',
        'payment_with_another_field_or_signature_is_bad_request',
    ),
    _s(
        'service-another-signature-is-taken',
        '(None, None, Some(s)) => !debit && single(s),',
        '(None, None, Some(s)) => single(s),',
        'payment_with_another_field_or_signature_is_bad_request',
    ),
    _j(
        'clientkeys-direct-call-of-part-of-a-request',
        '  wireEncode(types, "Request", value);\n',
        '',
        'the direct calls and store rows that are refused',
    ),
    _j(
        'clientkeys-store-form-beside-an-empty-binding',
        ' || BigInt(value.op.binding) === 0n',
        '',
        'the direct calls and store rows that are refused',
    ),
    _j(
        'clientkeys-store-form-null-is-none',
        'if (signedForm !== undefined) {',
        'if (signedForm) {',
        'the direct calls and store rows that are refused',
    ),
    _j(
        'clientkeys-auditor-integers-in-any-form',
        'if (typeof auditorKeyVersion !== "string" || typeof auditorCheck !== "number")',
        'if (typeof auditorKeyVersion !== "string" && typeof auditorCheck !== "number")',
        'payment_without_an_auditor_field_is_bad_request',
    ),
]
