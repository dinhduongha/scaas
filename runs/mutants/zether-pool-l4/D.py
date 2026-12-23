# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group D of the Codex review of 2026-12-22 (the account's registry writes): a signature kept until the send is confirmed for
# the `msig` forms and a KEM rotation, gas rows by signer kind, the agreed refusal, the holder's records, the kept proofs, the
# landed read, the caps and the L1 fee at the submit, the whole ABI answer.
_SE = "--lib account::review::tests::sends"
_G = "clients/scaas-sdk/src/op/gas.rs"
_F = "clients/scaas-sdk/src/op/follow.rs"
_RG = "clients/scaas-sdk/src/account/register.rs"
_RV = "clients/scaas-sdk/src/account/review.rs"
_M = "clients/scaas-sdk/src/account/msig.rs"
_SLOT = sdk_test("--lib account::register::tests::a_slot_without_a_verify_row_by_its_registration", POOL)
_SHAPE = sdk_test("--lib account::register::tests::registry_write_shapes", POOL)
_WHOLE = sdk_test("--lib account::register::tests::record_offsets_added_checked", POOL)
_PART = sdk_test(f"{_SE}::a_part_stored_meanwhile_is_landed", POOL)
_CAPS = sdk_test(f"{_SE}::every_write_of_a_review_is_held_to_both_caps", POOL)
_L1 = sdk_test(f"{_SE}::the_submit_holds_the_l1_fee", POOL)
_FEES = sdk_test(f"{_SE}::fee_requests_are_the_tables", POOL)
_AGREED = sdk_test(f"{_SE}::a_placeholder_refusal_is_agreed", POOL)
_HOLDER = sdk_test(f"{_SE}::set_payment_kem_key_goes_to_the_holder", POOL)
_PROOF = sdk_test(f"{_SE}::a_pending_cache_part_puts_the_proof_in_store_pqz_pop", POOL)
_ROTATE = sdk_test(f"{_SE}::a_kem_rotation_keeps_its_signature", POOL)
_SPLIT = sdk_test("--lib account::review::tests::split_entries_signed_once_and_kept", POOL)
_MSIG = sdk_test("--lib account::msig::tests::member_signatures_stay_until_the_confirmation", POOL)
_LONGEST = sdk_test("--lib account::msig::tests::members_held_by_their_longest_signature", POOL)
TASKS["D"] = [
    ("payment-row-without-the-margin", [(_G, 'kind.rsplit_once("-0x")\n        .and_then(|(_, h)|', 'kind.strip_prefix("ua-0x")\n        .and_then(|h|')], _SLOT, "half the row more"),
    ("slot-without-a-row-unquoted", [(_G, 'let row = base_gas(chain, opt_in, tables, "register", &kind, 0);', 'let row = base_gas(chain, opt_in, tables, "none", &kind, 0);')], _SLOT, "a_slot_without_a_verify_row"),
    ("payment-row-of-every-kind", [(_RG, 'format!("payment-kem-one-{of}")', '"payment-kem-one".into()')], _SHAPE, "registry_write_shapes"),
    ("part-landed-at-the-head", [(_F, "landed, ua, super::final_block(p))", "landed, ua, { let _ = p; scaas_rpc::pool::BlockChoice::Latest })")], _PART, "stored at the head alone"),
    ("cache-part-quoted-above-the-share", [(_RG, "if write.registration.is_some() || reviewed {", "if write.registration.is_some() {")], _CAPS, "every_write_of_a_review"),
    ("cache-part-sent-above-the-share", [(_RG, "if write.registration.is_some() || write.held.as_ref().is_some_and(|h| h.reviewed) {", "if write.registration.is_some() {")], _CAPS, "every_write_of_a_review"),
    ("l1-fee-not-held-at-the-submit", [(_RG, "                .await?;\n                let from_block = crate::op::final_number", "                .await\n                .ok();\n                let from_block = crate::op::final_number")], _L1, "the_submit_holds_the_l1_fee"),
    ("placeholder-of-two-requests", [(_RG, "let next = call()?.ok_or(SdkError::Internal)?;", "let next = data.clone();")], _FEES, "one used twice"),
    ("record-answer-of-another-shape", [(_RG, "(kemKeyAtCall::abi_encode_returns(&r) == out)", "(!out.is_empty())")], _WHOLE, "Kem(0)"),
    ("payment-record-answer-of-another-shape", [(_RG, "(paymentKemAtCall::abi_encode_returns(&r) == out)", "(!out.is_empty())")], _WHOLE, "PaymentKem"),
    ("refusal-of-two-endpoints-taken-as-a-pass", [(_RV, "pool.call_at(&at, to, data).await.map(drop)", "pool.call_at(&at, to, data).await.map(drop).or_else(|e| if at.endpoint > 0 { Ok(()) } else { Err(e) })")], _AGREED, "a_placeholder_refusal_is_agreed"),
    ("refusal-of-a-later-endpoint-not-read", [(_RV, "            failover_revert: Some(data),\n            ..", "            failover_revert: Some(data),\n            last: None,")], _AGREED, "a_placeholder_refusal_is_agreed"),
    ("payment-record-at-the-bound-registry", [(_RV, "read_record(pool, holder, l, &b.ua)", "read_record(pool, { let _ = holder; registry }, l, &b.ua)")], _HOLDER, "published at the holder"),
    ("kept-proof-not-used", [(_RV, "match with_kept_proof(sdk, &req, &b, &kept)? {", "match with_kept_proof(sdk, &req, &b, &kept)?.filter(|_| false) {")], _PROOF, "a second one"),
    ("kept-proof-of-other-keys", [(_RV, "find(|p| p.keys == keys)", "find(|_| !keys.is_empty())")], _PROOF, "a_pending_cache_part"),
    ("kept-proof-overwritten", [(_RV, "                kept.proofs.push(KeptProof {", "                kept.proofs.clear();\n                kept.proofs.push(KeptProof {")], _PROOF, "RegistrationPopInvalid"),
    ("published-key-not-shown", [(_RV, '(d.entry == "setPaymentKemKey").then_some(&args)', 'None::<&Value>')], _SPLIT, "no row kemPkHash.family1"),
    ("rotation-signature-sent", [(_RV, '|| entry == "setKemKey" && rotates())', '|| entry == "setKemKey" && !rotates())')], _ROTATE, "a_kem_rotation_keeps_its_signature"),
    ("rotation-refusal-of-a-registration", [(_RV, 'if !entry.starts_with("register") {', 'if entry == "setPaymentKemKey" {')], _ROTATE, "a_kem_rotation_keeps_its_signature"),
    ("msig-registration-signatures-sent", [(_M, "ua, args, None, s).await,", "ua, args, None, s.filter(|_| false)).await,")], _MSIG, "registerMsig"),
    ("inner-signatures-sent", [(_M, '            at.push((format!("{p}/members/{j}/sig"), longest(kind, &l.sig)));', '            let _ = (j, longest(kind, &l.sig));')], _MSIG, "a member's signature"),
    ("inner-msig-without-its-row", [(_M, '        g.rows.push((entry.into(), "msig-inner".into()));\n', "")], _MSIG, "member_signatures_stay"),
    ("inner-msig-above-its-row", [(_M, "inner.members.len() > INNER_SLOTS", "inner.members.len() > INNER_SLOTS + 1")], _LONGEST, "17 inner slots"),
    ("placeholder-shorter-than-its-signature", [(_M, "l.max(sig.len())", "l.max(sig.len().min(65))")], _LONGEST, "members_held_by_their_longest"),
]
