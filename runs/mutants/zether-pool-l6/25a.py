# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25a (the read-only reader of an entry's auditor copies: ABS-0016, ZTX-0032, ARCH-POS-0013): what the command is held to
# below the SDK. The key's use is counted in `ua-rs`; the multiplications by the key in the prover's own ladder test.
_S = "clients/zether-prover/src/state.rs"
_ZP = "cd clients/zether-prover && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline"
_ROWS = f"{_ZP} --test state auditor_read_answers_or_refuses_its_rows"
_KEY = "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors --test facade_zether_state auditor_read_answers_or_refuses_its_rows"
_SINK = "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors --test zether_pool_link_read auditor_read_of_a_hidden_deposit_names_no_recipient"
_CHECK = '        if (t.from_ua, t.send_counter) != (e.from, e.send_counter) {\n            return Err("the tax record is another payment\'s".into());\n        }\n        Some(t)'
TASKS["25a"] = [
    # the third-party opening made with the key beside the amount, and returned
    ("auditor-read-makes-the-opening", [(_S, '        leg["toUA"] = json!(ua);\n', '        leg["toUA"] = json!(ua);\n        leg["opening"] = json!(hx(&crate::schnorr::sign(k, &[0; 32], &mut rand_core::OsRng).map_err(|e| e.to_string())?));\n')], _ROWS, "alice->bob"),
    ("auditor-read-tax-record-of-another-entry", [(_S, _CHECK, "        Some(t)")], _ROWS, "a tax record of another"),
    # the same refusal, after every leg was decrypted
    ("auditor-read-after-the-key", [
        (_S, _CHECK, "        Some(t)"),
        (_S, "    let tax = by.tax.as_ref().map(|t| {\n        json!({", '    if by.tax.as_ref().is_some_and(|t| (t.from_ua, t.send_counter) != (e.from, e.send_counter)) {\n        return Err("the tax record is another payment\'s".into());\n    }\n    let tax = by.tax.as_ref().map(|t| {\n        json!({'),
    ], _KEY, "the key unused"),
    ("auditor-read-above-bound-as-zero", [(_S, 'Err(e) if e == crate::ZError::DecryptBound.to_string() => Ok(json!({"aboveBound": true})),', 'Err(e) if e == crate::ZError::DecryptBound.to_string() => Ok(json!({"amount": "0"})),')], f"{_ZP} --test state auditor_read_reports_a_leg_above_the_bound", "aboveBound"),
    ("auditor-read-hashes-the-sinks-key", [(_S, "let ua = (y_t != sink).then(|| hx(&ua_of::<B>(&y_t)));", "let ua = (y_t != sink || e.m == 1).then(|| hx(&ua_of::<B>(&y_t)));")], _SINK, "the pool is no recipient"),
]
