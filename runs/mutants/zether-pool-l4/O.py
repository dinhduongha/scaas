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
# PQZ's own: the build, its read, the tests
_OX = "clients/scaas-sdk/src/confidential/pqz_tax.rs"
_OY = "clients/scaas-sdk/src/confidential/tax_read.rs"
_OA = "clients/scaas-sdk/src/confidential/pool_tax.rs"
_OQ = "--test confidential_tax "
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
    ("refusal-stands-while-one-may-land", [(_OT, "(true, Some(_)) => Err(SdkError::LaneCommitted),", "(true, Some(_)) => Err(SdkError::TaxRefusalStands),")], sdk_test(_OB + "taxpay_reported_refusal_ends_nothing", POOL), "TaxRefusalStands"),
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
    # --- the re-review's rows (R-1 to R-14) ---
    ("payee-left-out-of-the-name", [(_OD, "let of = [b\"payment/\", &payee[..], payment.as_bytes()].concat();", "let of = [b\"payment/\", &payee[..0], payment.as_bytes()].concat();")], sdk_test(_OB + "taxpay_id_is_per_payee", POOL), "Argument"),
    ("payee-left-out-of-the-name-from-a-note", [(_OD, "let of = [b\"payment/\", &payee[..], payment.as_bytes()].concat();", "let of = [b\"payment/\", &payee[..0], payment.as_bytes()].concat();")], sdk_test(_OP + "taxpay_id_is_per_payee", POOL), "Argument"),
    ("payee-left-out-of-the-pqz-name", [(_OY, "let of = [b\"payment/\", &payee[..], payment.as_bytes()].concat();", "let of = [b\"payment/\", &payee[..0], payment.as_bytes()].concat();")], sdk_test(_OQ + "taxpay_id_is_per_payee", POOL), "Argument"),
    ("reread-names-by-the-id-alone", [(_OY, "        let r = held.filter(|(of, _)| *of == name).map(|(_, r)| r);", "        let r = held.map(|(_, r)| r);"), (_OY, "let of = [b\"payment/\", &payee[..], payment.as_bytes()].concat();", "let of = [b\"payment/\", &payee[..0], payment.as_bytes()].concat();")], sdk_test(_OQ + "taxpay_id_is_per_payee", POOL), "Argument"),
    ("token-in-the-name", [(_OT, "let name = pay_name(&seed, &r.payment, &payee)?;", "let name = pay_name(&seed, &format!(\"{}{}\", r.payment, r.token), &payee)?;")], sdk_test(_OB + "taxpay_id_is_per_payee", POOL), "PaymentLanded"),
    ("pqz-refused-simulation-is-not-counted", [(_OX, "let live = rows.iter().filter(|x| x.pays(&slot.name) && x.may_land());", "let live = rows.iter().filter(|x| x.pays(&slot.name) && x.may_land() && x.detail != \"SimRefused\");")], sdk_test(_OQ + "taxpay_pqz_live_binds", POOL), "its simulation refused"),
    ("pqz-confirmation-opens-a-build", [(_OX, "        if !fresh {\n            return Err(SdkError::LaneCommitted);", "        if !fresh && !r.paid_confirmed {\n            return Err(SdkError::LaneCommitted);")], sdk_test(_OQ + "taxpay_pqz_live_binds", POOL), "LaneCommitted"),
    ("pqz-second-prepared-is-sent", [(_OS, "if now.as_ref() != paying.map(|p| &p.seen) {", "if now.is_some() != paying.is_some() {")], sdk_test(_OQ + "taxpay_two_prepares_one_payment", POOL), "PreparedStale"),
    ("spent-nonce-binds-nothing", [(_OS, "self.ended == Some(End::Consumed)", "self.ended == Some(End::Consumed) && self.ops.is_empty()")], sdk_test(_OB + "taxpay_consumed_two_meanings", POOL), "PaymentNonceSpent"),
    ("spent-nonce-binds-nothing-on-pqz", [(_OX, "    if past.spent() {", "    if past.spent() && past.landed() {")], sdk_test(_OQ + "taxpay_consumed_two_meanings", POOL), "PaymentNonceSpent"),
    ("spent-note-is-a-spent-nonce", [(_OS, "\"consumed\" if self.pool.is_some() => Some(End::Expired),", "\"consumed\" if self.pool.is_some() => Some(End::Consumed),")], sdk_test(_OP + "taxpay_consumed_two_meanings", POOL), "PaymentNonceSpent"),
    ("spent-nonce-is-an-argument", [(_OT, "        if past.spent() {\n            return Err(SdkError::PaymentNonceSpent);", "        if past.spent() {\n            return Err(SdkError::Argument);")], sdk_test(_OB + "taxpay_consumed_two_meanings", POOL), "Argument"),
    ("standing-refusal-never-ends", [(_OD, "if refused.is_some() || (r.stands() && !live) || !r.read.covers(ask) {", "if refused.is_some() || !r.read.covers(ask) {")], sdk_test(_OB + "taxpay_standing_refusal_ends", POOL)),
    ("refusal-stands-with-none-left", [(_OD, "r.stands = match same && live {", "r.stands = match same {")], sdk_test(_OP + "taxpay_reported_refusal_ends_nothing", POOL), "TaxRefusalStands"),
    ("submit-compares-landed-bits-only", [(_OS, "(r.op.clone(), r.state.clone())", "(r.op.clone(), (r.state == \"landed\").to_string())"), (_OS, "ended: ours.filter_map(Row::end).chain(stub).max(),", "ended: ours.filter_map(Row::end).filter(|e| *e != End::Expired).chain(stub).max(),")], sdk_test(_OB + "taxpay_two_prepares_one_payment", POOL), "PreparedStale"),
    ("submit-compares-the-detail-too", [(_OS, "(r.op.clone(), r.state.clone())", "(r.op.clone(), format!(\"{}{}\", r.state, r.detail))")], sdk_test(_OB + "taxpay_two_prepares_one_payment", POOL), "PreparedStale"),
    ("balance-and-note-are-both-sent", [(_OS, "if now.as_ref() != paying.map(|p| &p.seen) {", "if now.is_some() != paying.is_some() {")], sdk_test(_OP + "taxpay_two_routes_prepared_one_sent", POOL)),
    ("pqz-prepare-reads-for-itself", [(_OX, "        None if !fresh => return Err(SdkError::TaxReadUnconfirmed),\n", "")], sdk_test(_OQ + "taxpay_prepare_writes_nothing", POOL), "TaxReadUnconfirmed"),
    ("pool-refuses-its-own-record", [(_OD, "now == self.was.as_deref() || now.is_some_and(mine)", "now == self.was.as_deref() || (false && now.is_some_and(mine))")], sdk_test(_OP + "taxpay_full_store", POOL), "PreparedStale"),
    ("only-a-taxed-write-is-refused-when-full", [(_OS, "if bytes.len() > STATE_MAX {", "if bytes.len() > STATE_MAX && st.ops.last().is_some_and(|r| r.payment.is_some()) {")], sdk_test(_OB + "taxpay_full_store", POOL), "StateFull"),
    ("pqz-full-store-found-after-the-proof", [(_OX, "state::room(sdk, state::row_room(CALLDATA)).await?;", "state::room(sdk, 0).await?;")], sdk_test(_OQ + "taxpay_full_store", POOL), "StateFull"),
    ("decided-row-keeps-its-bytes", [(_OS, "            if r.end().is_some() {\n                r.calldata", "            if r.end().is_some() && r.imported {\n                r.calldata")], sdk_test(_OB + "taxpay_decided_row_is_small", POOL), "landed"),
    ("decided-row-of-a-note-keeps-its-bytes", [(_OS, "            if r.end().is_some() {\n                r.calldata", "            if r.end().is_some() && r.imported {\n                r.calldata")], sdk_test(_OP + "taxpay_decided_row_is_small", POOL)),
    ("pqz-row-that-may-land-loses-its-bytes", [(_OS, "            if r.end().is_some() {\n                r.calldata", "            if r.terminal() || !r.pending() {\n                r.calldata")], sdk_test(_OQ + "taxpay_decided_row_is_small", POOL), "it may land"),
    ("pqz-message-keeps-its-proof", [(_OS, "                words_only(&mut r.message);\n", "")], sdk_test(_OQ + "taxpay_decided_row_is_small", POOL), "landed"),
    ("pqz-name-is-the-id", [(_OY, "Ok(format!(\"pqz:{}\", digits.trim_start_matches(\"0x\")))", "Ok(format!(\"pqz:{payment}{}\", &digits[..0]))")], sdk_test(_OQ + "taxpay_name_keyed", POOL)),
    ("pqz-record-kept-in-clear", [(_OY, "Ok(self.h.pool_record_seal(PAID_RECORD, of, &plain)?.into())", "self.h.pool_record_seal(PAID_RECORD, of, &plain)?;\n        serde_json::to_value(r).map_err(|_| SdkError::Internal)")], sdk_test(_OQ + "taxpay_name_keyed", POOL)),
    ("lost-record-of-a-decided-row-unsaid", [(_OT, "if t.unknown(k).next().is_some() {", "if t.lost(k) {")], sdk_test(_OB + "taxpay_lost_record_is_said", POOL), "warning.record"),
    ("no-gateway-hides-what-may-land", [(_OA, "            Some(g) if fresh => Ok(Err(waiting(g)?)),", "            Some(g) if fresh && g.live().next().is_none() => Ok(Err(waiting(g)?)),")], sdk_test(_OP + "taxpay_live_is_named_whatever_the_gateways", POOL), "SubmitPathNone"),
    ("held-gateways-hide-what-may-land", [(_OA, "            Err(SdkError::LaneCommitted | SdkError::NoFreeRelayer | SdkError::SubmitPathNone),", "            Err(SdkError::SubmitPathNone),")], sdk_test(_OP + "taxpay_live_is_named_whatever_the_gateways", POOL), "NoFreeRelayer"),
    ("failed-transaction-of-a-note-unsaid", [(_OF, "        Ended::Live => OpState::InFlight {\n            detail: tx_detail(pool, row, choice).await,", "        Ended::Live => OpState::InFlight {\n            detail: detail_of(&row.detail),")], sdk_test(_OP + "taxpay_failed_transaction_stays_in_flight", POOL), "TxFinalFailed"),
    ("reverted-row-frees-its-nonce", [(_OS, "self.may_land() && (self.payment.is_some() || !self.terminal())", "self.may_land() && !self.terminal()")], sdk_test(_OB + "taxpay_reverted_row_binds", POOL)),
    ("imported-row-binds-nothing", [(_OS, "        !self.pending() && self.end().is_none()", "        !self.pending() && self.end().is_none() && self.state != \"imported\"")], sdk_test(_OB + "taxpay_import_moves_forward", POOL), "LaneCommitted"),
    ("a-second-pending-row-stays", [(_OS, "(r.same_nonce(row) || same(r))", "(r.same_nonce(row) || (false && same(r)))")], sdk_test(_OL + "taxpay_one_pending_row", POOL)),
    ("another-store-is-not-named", [("clients/scaas-sdk/src/vault/seeds.rs", "                info.warnings.push(crate::OTHER_STORE.into());\n", "                info.warnings.truncate(9);\n")], sdk_test(_OB + "taxpay_guarantee_is_per_store", POOL), "other_store_payments"),
    ("pruned-landing-of-a-note-is-forgotten", [(_OS, "*held = end.max(*held);", "*held = end.min(End::Expired);")], sdk_test(_OP + "taxpay_retry_after_prune", POOL), "PaymentLanded"),
    ("pqz-invoice-taken-as-valid", [(_OI, "q.verify(s.kind, &key, &sig)\n                    .map_err(|_| SdkError::QrSignatureInvalid)?;", "let _ = q.verify(s.kind, &key, &sig);")], sdk_test(_OQ + "taxpay_invoice_checked_by_review", POOL), "QrSignatureInvalid"),
    # --- the third pass's rows (SO-1) ---
    ("record-of-another-token-is-refused", [(_OT, "    tries.keeps(held.as_ref(), meta)?;\n", "    tries.keeps(held.as_ref(), meta)?;\n    if slot.other {\n        return Err(SdkError::Argument);\n    }\n")], sdk_test(_OB + "taxpay_record_of_another_token_is_lost", POOL), "Argument"),
    ("record-of-another-token-before-the-rows", [(_OD, "        Ok((slot, record.filter(here)))", "        if slot.other {\n            return Err(SdkError::Argument);\n        }\n        Ok((slot, record.filter(here)))")], sdk_test(_OB + "taxpay_record_of_another_token_is_lost", POOL), "Argument"),
    ("record-of-another-token-is-used", [(_OD, "        Ok((slot, record.filter(here)))", "        Ok((slot, record))")], sdk_test(_OB + "taxpay_record_of_another_token_is_lost", POOL), "TaxReadUnconfirmed"),
    ("record-of-another-token-unsaid", [(_OT, "            other: slot.other,", "            other: false && slot.other,")], sdk_test(_OB + "taxpay_record_of_another_token_is_lost", POOL), "warning.record"),
    ("live-on-another-token-binds-nothing", [(_OT, " || !here(r);", ";")], sdk_test(_OB + "taxpay_record_of_another_token_is_lost", POOL), "LaneCommitted"),
    ("live-note-of-another-pool-binds-nothing", [(_OT, " || !here(r);", ";")], sdk_test(_OP + "taxpay_live_binds_another_token", POOL), "LaneCommitted"),
    ("attempt-of-another-pool-is-not-followed", [(_OT, "r.name == route && r.pool.is_some() && here(r);", "r.name == route && r.pool.is_some();")], sdk_test(_OP + "taxpay_live_binds_another_token", POOL), "PaymentLanded"),
    ("pqz-record-of-another-token-is-refused", [(_OX, "    let live = rows.iter().filter(|x| x.pays(&slot.name) && x.may_land());", "    if other {\n        return Err(SdkError::Argument);\n    }\n    let live = rows.iter().filter(|x| x.pays(&slot.name) && x.may_land());")], sdk_test(_OQ + "taxpay_record_of_another_token_is_lost", POOL), "Argument"),
    ("pqz-record-of-another-token-before-the-rows", [(_OX, "    let other = kept && held.is_none();", "    let other = kept && held.is_none();\n    if other && fresh {\n        return Err(SdkError::Argument);\n    }")], sdk_test(_OQ + "taxpay_record_of_another_token_is_lost", POOL), "Argument"),
    ("pqz-record-of-another-token-unsaid", [(_OX, "    if other || rows.iter()", "    if (other && false) || rows.iter()")], sdk_test(_OQ + "taxpay_record_of_another_token_is_lost", POOL)),
]
