# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A taxed payment is bound by its rows (OPL-0010 and the mutant table of its §7), and the review's rows beside it.
_OS = "clients/scaas-sdk/src/op/state.rs"
_OF = "clients/scaas-sdk/src/op/follow.rs"
_OU = "clients/scaas-sdk/src/op/submit.rs"
_OR = "clients/scaas-sdk/src/op/rebuild.rs"
_OT = "clients/scaas-sdk/src/confidential/zether_tax.rs"
_OD = "clients/scaas-sdk/src/confidential/zether_tax_read.rs"
_OI = "clients/scaas-sdk/src/tax/invoice.rs"
_OB = "--lib confidential::zether_tax::tests::"
_OP = "--lib confidential::pool_tax::tests::pay::"
_OL = "--lib op::tests::"
_OC = "--test confidential zether_rebuild_"
TASKS["O"] = [
    ("submit-does-not-compare", [(_OS, "if now.as_ref() != paying.map(|p| &p.seen) {", "if now.is_some() != paying.is_some() {")], sdk_test(_OB + "taxpay_two_prepares_one_payment", POOL), "PreparedStale"),
    ("record-written-over-another", [(_OS, "(now.as_deref() == was).then(|| st.keep_tax(payment, v))", "(now.is_some() || was.is_none()).then(|| st.keep_tax(payment, v))")], sdk_test(_OB + "taxpay_two_prepares_one_payment", POOL), "PreparedStale"),
    ("row-pruned-without-a-stub", [(_OS, "*held = end.max(*held);", "*held = end.max(*held);\n            payments.remove(name);")], sdk_test(_OB + "taxpay_retry_after_prune", POOL), "left"),
    ("stub-keeps-only-landed-or-not", [(_OS, "\"expired\" => Some(End::Expired),", "\"expired\" => Some(End::Consumed),")], sdk_test(_OB + "taxpay_retry_after_prune", POOL), "PaymentNonceSpent"),
    ("lost-record-is-never-built", [(_OT, "self.rows.iter().filter(|r| r.pays(&self.name))", "self.rows.iter().filter(|r| r.pays(&self.name) && r.imported)")], sdk_test(_OB + "taxpay_lost_record_rows_bind", POOL), "LaneCommitted"),
    ("lost-record-is-never-built-from-a-note", [(_OT, "self.rows.iter().filter(|r| r.pays(&self.name))", "self.rows.iter().filter(|r| r.pays(&self.name) && r.imported)")], sdk_test(_OP + "taxpay_lost_record_rows_bind", POOL), "another note"),
    ("another-reference-replaces-the-kept", [(_OT, "match held.filter(fixed).is_some_and(|k| k.meta != now) {", "match held.filter(fixed).is_some_and(|k| k.meta != now && k.meta.is_none()) {")], sdk_test(_OB + "taxpay_reference_fixed", POOL), "LaneCommitted"),
    ("name-is-the-id", [(_OD, "Ok(format!(\"zether:{}\", digits.trim_start_matches(\"0x\")))", "Ok(format!(\"zether:{payment}{}\", &digits[..0]))")], sdk_test(_OB + "taxpay_name_keyed", POOL)),
    ("name-is-a-plain-hash", [(_OD, "let digits = hex(&h.store_name(&of)?);", "let _ = h;\n    let digits = hex(&scaas_ua::keccak256(&of));")], sdk_test(_OB + "taxpay_name_keyed", POOL)),
    ("reported-refusal-ends-the-row", [(_OS, "now.refusal = Some(why.chars().take(REFUSAL_MAX).collect());", "now.refusal = Some(why.chars().take(REFUSAL_MAX).collect());\n        now.state = \"expired\".into();")], sdk_test(_OB + "taxpay_reported_refusal_ends_nothing", POOL)),
    ("refusal-stands-while-one-may-land", [(_OT, "(true, None) => Err(SdkError::TaxRefusalStands),", "(true, None) => Err(SdkError::TaxRefusalStands),\n            (true, Some(_)) if fresh => Err(SdkError::TaxRefusalStands),")], sdk_test(_OB + "taxpay_reported_refusal_ends_nothing", POOL), "TaxRefusalStands"),
    ("reported-refusal-is-not-named", [(_OT, "true => self.record.stands(),", "true => self.record.stands() && x.refusal.is_none(),")], sdk_test(_OB + "taxpay_reported_refusal_ends_nothing", POOL)),
    ("reverted-is-decided", [(_OS, "\"expired\" => Some(End::Expired),", "\"expired\" | \"reverted\" => Some(End::Expired),")], sdk_test(_OB + "taxpay_reverted_row_binds", POOL)),
    ("reverted-is-decided-for-a-note", [(_OS, "\"expired\" => Some(End::Expired),", "\"expired\" | \"reverted\" => Some(End::Expired),")], sdk_test(_OP + "taxpay_reverted_row_binds", POOL), "LaneCommitted"),
    ("live-record-gives-way", [(_OS, "(any || r.may_land())", "(any || r.state == \"landed\")")], sdk_test(_OL + "a_live_payments_record_never_gives_way", POOL)),
    ("landed-is-taken-back", [(_OS, "Some(r) if r.state == \"landed\" && row.state != \"landed\" => return None,", "Some(r) if r.state == \"landed\" && !row.terminal() => return None,")], sdk_test(_OL + "a_stale_copy_never_takes_a_state_back", POOL)),
    ("nonce-of-no-row-is-kept", [(_OU, "*f = before;", "*f = before.max(*f);")], sdk_test(_OL + "a_nonce_no_row_names_goes_back", POOL)),
    ("other-route-is-its-own", [(_OT, "let other = |r: &Row| r.name != route || ", "let other = |r: &Row| r.name == route && ")], sdk_test(_OP + "taxpay_one_id_one_route", POOL), "may land"),
    ("hidden-payment-binds-nothing", [(_OS, "Some(set) => Past::of(name, &of_set(&session(sdk), set), None),", "Some(set) => Past::of(name, &of_set(&[], set), None),"), (_OT, "seen(&mut rows, hidden);", "seen(&mut rows, None);")], sdk_test(_OP + "taxpay_hidden_set_writes_nothing", POOL)),
    ("full-store-found-after-the-proof", [(_OT, "state::room(sdk, state::row_room(p.form.calldata())).await?;", "state::room(sdk, 0).await?;")], sdk_test(_OB + "taxpay_full_store", POOL), "StateFull"),
    ("ended-attempt-of-another-payment-opens", [(_OR, "true => Err(SdkError::Argument),", "true => Ok(Some(vec![])),")], sdk_test(_OC + "of_an_expired_one_is_the_same_payment", POOL), "Argument"),
    ("cancel-is-seen-after-the-proof", [("clients/scaas-sdk/src/confidential/zether.rs", "Some(beside) if !e.alone(sdk, &beside).await? => return Err(SdkError::LaneCommitted),", "Some(beside) if !e.alone(sdk, &beside).await? && beside.is_empty() => return Err(SdkError::LaneCommitted),")], sdk_test(_OC + "beside_a_live_cancel", POOL), "LaneCommitted"),
    ("batch-asks-the-payee-first", [(_OD, "for s in &sellers {", "for s in std::iter::once(&ask.payee).chain(sellers.iter().filter(|s| **s != ask.payee)) {")], sdk_test(_OB + "ztax_batch_read_hides_the_payee", POOL), "the read tells"),
    ("batch-is-kept-whole", [(_OD, "kems.retain(|k| sealed.contains(&k.ua));", "kems.retain(|k| sealed.contains(&k.ua) || true);")], sdk_test(_OB + "ztax_batch_read_hides_the_payee", POOL)),
    ("invoice-taken-as-valid", [(_OI, "q.verify(s.kind, &key, &sig)\n                    .map_err(|_| SdkError::QrSignatureInvalid)?;", "let _ = q.verify(s.kind, &key, &sig);")], sdk_test(_OB + "taxpay_invoice_checked_by_review", POOL), "QrSignatureInvalid"),
    ("no-live-class-explains-nothing", [(_OR, "    \"ConfTaxNotConfigured()\",", "    \"ConfTaxNotConfigure_()\",")], sdk_test(_OP + "zpool_tax_pending_record_reused", POOL)),
    ("last-account-of-a-note-not-seen", [(_OD, "(of && here && to).then_some(", "(of && here && !to).then_some(")], sdk_test(_OP + "zpool_tax_last_account_of_either_route", POOL)),
    ("kem-key-over-q-is-sealed-to", [("clients/ua-rs/src/facade/tax_read.rs", "kem_pk_check(r.kem_pk).map_err(|_| unverified)?;", "let _ = kem_pk_check(r.kem_pk);"), ("clients/ua-rs/src/ua_portable.rs", "    let scheme = record_kem_scheme(kem_pk)?;\n    Ok(keccak(&[\n        &keccak256(PAYMENT_KEM_RECORD_TYPE.as_bytes()),", "    let scheme = kem_pk[0];\n    Ok(keccak(&[\n        &keccak256(PAYMENT_KEM_RECORD_TYPE.as_bytes()),")], sdk_test(_OB + "ztax_unusable_kem_key_is_refused", POOL), "PAY_ENVELOPE_KEY_UNVERIFIED"),
    ("import-drops-the-stubs", [("clients/scaas-profile/src/export.rs", "f.retain(|(k, _)| k != \"cursors\" && k != \"tax\");", "f.retain(|(k, _)| k != \"cursors\" && k != \"tax\" && k != \"payments\");")], "cd clients/scaas-profile && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --test export import_keeps_what_was_paid"),
]
