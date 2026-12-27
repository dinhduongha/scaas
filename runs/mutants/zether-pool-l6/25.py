# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 25 (an auditor's read of one balance entry: ABS-0016, ZTX-0032, ARCH-POS-0013): what the call reads, when, and what it
# tells of a leg that did not open.
_A = "clients/scaas-sdk/src/confidential/zether_audit.rs"
_W = "clients/scaas-sdk/src/confidential/zether_tax_sent.rs"
_ZP = "clients/zether-prover/src/state.rs"
_T = "--lib confidential::zether_tax::tests::audit::zether_audit_read"
_OPENS = sdk_test(f"{_T}_opens_the_named_entry", POOL)
_REFUSES = sdk_test(f"{_T}_refuses_before_the_key", POOL)
_FOREIGN = sdk_test(f"{_T}_refuses_foreign_records_and_tokens", POOL)
_NONE_MADE = sdk_test(f"{_T}_returns_no_opening", POOL)
_UNOPENED = sdk_test(f"{_T}_unopened_leg_is_reported", POOL)
_TRACES = sdk_test(f"{_T}_same_requests", POOL)
_FINAL = sdk_test(f"{_T}_final_block_only", POOL)
_LEGS = "        legs: legs.collect::<Result<_, _>>()?,"
_OPEN = "        let answer = zeroize::Zeroizing::new(open(&key, &words)?);\n        shown(&answer, raw.number, &raw.hash)"
_BLOCK = "        .read_at_block(final_block(&chain_profile), PURPOSE, |b: At| {"
_KEY = 'pub(super) fn opened(key: &ZetherKey, words: &[u8]) -> Result<String, Error> {\n    key.call("auditorRead", words)\n}'
TASKS["25"] = [
    # the entry's epoch not looked at: the token's auditor of now
    ("audit-read-present-auditor", [(_W, "} else if meta[28..] == modes[6..10] {", "} else if meta[28..] == modes[6..10] || named == [0; 32] {")], _REFUSES, "zether_audit_read_refuses_before_the_key"),
    ("audit-read-unopened-as-zero", [(_A, "            amount: l.amount,", '            amount: l.amount.or(Some("0".into())),')], _UNOPENED, "left"),
    # the net filled from the tax by the class's rate
    ("audit-read-unopened-from-the-other-legs", [(_A, _LEGS, "        legs: {\n            let mut l = legs.collect::<Result<Vec<_>, _>>()?;\n            let tax = l.get(1).and_then(|x| x.amount.clone());\n            let tax = tax.and_then(|x| x.parse::<u64>().ok());\n            if let (Some(net), Some(tax)) = (l.first_mut(), tax) {\n                net.amount.get_or_insert((tax * 10).to_string());\n            }\n            l\n        },")], _UNOPENED, "left"),
    ("audit-read-zero-leg-left-out", [(_A, "let legs = a.legs.into_iter().map(", 'let legs = a.legs.into_iter().filter(|l| l.amount.as_deref() != Some("0")).map(')], _OPENS, "left"),
    ("audit-read-tax-record-not-held-to-the-entry", [(_ZP, "        if (t.from_ua, t.send_counter) != (e.from, e.send_counter) {\n            return Err(\"the tax record is another payment's\".into());\n        }\n        Some(t)", "        Some(t)")], _FOREIGN, "is_err"),
    # a leg above the caller's bound tried again with a wider one
    ("audit-read-second-try", [(_A, _OPEN, '        let mut answer = open(&key, &words)?;\n        if answer.contains("aboveBound") {\n            let mut v: serde_json::Value = serde_json::from_slice(&words).map_err(|_| SdkError::Internal)?;\n            set(&mut v, "boundBits", json!(20))?;\n            answer = open(&key, v.to_string().as_bytes())?;\n        }\n        shown(&answer, raw.number, &raw.hash)')], _UNOPENED, "left"),
    # an entry that did not open is read again
    ("audit-read-follow-up-read", [
        (_A, "    sdk.heavy(move || {\n        let _seed = seed;", "    let out = sdk.heavy(move || {\n        let _seed = seed;"),
        (_A, _OPEN + "\n    })\n    .await\n", _OPEN + "\n    })\n    .await;\n    if out.is_err() {\n        let again = |b: At| fetch(p, b, at, of);\n        let _ = pool.read_at_block(final_block(&chain_profile), PURPOSE, again).await;\n    }\n    out\n"),
    ], _TRACES, "none after the key"),
    ("audit-read-tax-words-by-kind", [(_A, "        record: tax_record_at(pool, at, token, key).await?,", '        record: {\n            let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;\n            match class_kind(&rec).1 {\n                10 | 11 => tax_record_at(pool, at, token, key).await?,\n                _ => {\n                    let s = super::words::map_slot(key, &slot("taxedEntries[V].envelopes")?);\n                    [0, 1, 2].map(|i| (super::words::add(&s, i), [0; 32]))\n                }\n            }\n        },')], _TRACES, "tax word 0"),
    ("audit-read-at-the-head", [(_A, _BLOCK, "        .read_at_block({ let _ = final_block(&chain_profile); scaas_rpc::pool::BlockChoice::Latest }, PURPOSE, |b: At| {")], _FINAL, "zether_audit_read_final_block_only"),
    ("audit-read-token-not-catalogued", [(_A, "    if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {", "    if class > CLASS_TOKEN && !ZETHER_KINDS.contains(&kind) {")], _FOREIGN, "not the factory's"),
    # the fee out of the event, told as a leg
    ("audit-read-fee-from-an-event", [
        (_A, "    // --- nothing is asked of a node past this line ---\n", '    let event = b"ConfidentialPaymentTaxed(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint64,bytes32,uint8)";\n    let event = scaas_ua::keccak256(event).into();\n    let logs = pool.logs_since(Address::from(token), event, 1_000).await;\n    let fee = logs.ok().and_then(|l| l.first().and_then(|l| l.inner.data.data.last().copied()));\n    // --- nothing is asked of a node past this line ---\n'),
        (_A, _OPEN, "        let mut a = shown(&open(&key, &words)?, raw.number, &raw.hash)?;\n        a.legs.extend(fee.map(|f| ZetherAuditLeg {\n            to: ZetherAuditPaid::Pool,\n            amount: Some(f.to_string()),\n        }));\n        Ok(a)"),
    ], _OPENS, "left"),
    ("audit-read-sink-leg-as-a-ua", [(_ZP, "let ua = (y_t != sink).then(|| hx(&ua_of::<B>(&y_t)));", "let ua = (y_t != sink || e.m == 1).then(|| hx(&ua_of::<B>(&y_t)));")], _OPENS, "left"),
    # the built command, which signs an opening of each leg for a third party
    ("audit-read-returns-the-opening", [(_A, _KEY, 'pub(super) fn opened(key: &ZetherKey, words: &[u8]) -> Result<String, Error> {\n    let mut a: serde_json::Value = serde_json::from_str(&key.call("auditorRead", words)?).map_err(|_| Error::Argument)?;\n    let mut v: serde_json::Value = serde_json::from_slice(words).map_err(|_| Error::Argument)?;\n    let o = v.as_object_mut().ok_or(Error::Argument)?;\n    o.remove("taxWords");\n    o.insert("kind".into(), json!("auditor"));\n    o.insert("index".into(), json!(0));\n    let made: serde_json::Value = serde_json::from_str(&key.call("openDisclosure", v.to_string().as_bytes())?).map_err(|_| Error::Argument)?;\n    a.as_object_mut().ok_or(Error::Argument)?.insert("opening".into(), made);\n    Ok(a.to_string())\n}')], _NONE_MADE, "zether_audit_read_returns_no_opening"),
]
