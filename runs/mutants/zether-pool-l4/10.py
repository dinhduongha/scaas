# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (the payment KEM entries at UA registration; the registration reviewed unsigned, then signed: ZAP-0077, ZAP-0054,
# CLI-SDK-0030). Slice A: the unsigned value, its split and its signing.
_V = "clients/scaas-sdk/src/account/review.rs"
_L = "clients/scaas-sdk/src/line.rs"
_T = "--lib account::review::tests"
_FLOW = sdk_test(f"{_T}::review_register_signs_and_sends_nothing", POOL)
_LEFT = sdk_test(f"{_T}::review_register_names_an_unlisted_family_left_out", POOL)
_SPLIT = sdk_test(f"{_T}::split_entries_signed_once_and_kept", POOL)
_PAY = sdk_test(f"{_T}::a_payment_only_value_signs_one_record_and_no_pop", POOL)
TASKS["10"] = [
    (
        # an entry of a family the registry does not list carried
        "reg-unlisted-family-sent",
        [(_V, "            if bits.bit(usize::from(f)) {", "            if bits.bit(usize::from(f)) || true {")],
        _LEFT,
        "review_register_names_an_unlisted_family_left_out",
    ),
    (
        # a registry of a release before the view taken as one that lists nothing
        "reg-release-check-dropped",
        [(_V, "        .ok_or(SdkError::RegistryReleaseUnsupported)", "        .map_or(Ok(alloy::primitives::U256::ZERO), Ok)")],
        _LEFT,
        "review_register_names_an_unlisted_family_left_out",
    ),
    (
        # a step above a cap taken into the split
        "reg-entry-step-uncapped",
        [(_V, "            if let Some(e) = self.chain.caps.refusal(&g.0) {", "            if let Some(e) = self.chain.caps.refusal(&g.0).filter(|_| false) {")],
        _SPLIT,
        "split_entries_signed_once_and_kept",
    ),
    (
        # the refusal of a foreign or used value dropped: the parts are taken before the check
        "register-foreign-value-used-up",
        [(_V, "    if !ours {\n        return", "    if !ours {\n        let _ = v.parts.lock().unwrap_or_else(PoisonError::into_inner).take();\n        return")],
        _FLOW,
        "used up by the other SDK's refusal",
    ),
    (
        # a second call signs again
        "register-signs-twice",
        [(_V, "            .unwrap_or_else(PoisonError::into_inner)\n            .take()\n", "            .unwrap_or_else(PoisonError::into_inner)\n            .as_ref()\n            .map(|p| Parts { writes: p.writes.iter().map(|w| Unsigned { entry: w.entry.clone(), args: w.args.clone(), landed: w.landed, shape: w.shape.clone(), to: w.to, registration: w.registration.clone(), review: w.review.clone(), gas: w.gas.clone(), signs: w.signs.clone() }).collect(), records: p.records.clone(), signer: Signer::Parts })\n")],
        _FLOW,
        "review_register_signs_and_sends_nothing",
    ),
    (
        # a kept entry's signature not taken: asked for again
        "kept-entry-signed-again",
        [(_V, "let sig = |r: &PaymentKemRecord| kept.entries.get(&r.family).cloned();", "let sig = |r: &PaymentKemRecord| kept.entries.get(&r.family).cloned().filter(|_| false);")],
        _SPLIT,
        "split_entries_signed_once_and_kept",
    ),
    (
        # the entries' signatures not kept at the signing
        "pending-entries-not-kept",
        [(_V, "            kept.entries.insert(*f, hex(s));", "            let _ = (&kept.entries, f, s);")],
        _SPLIT,
        "split_entries_signed_once_and_kept",
    ),
    (
        # a registered UA's published record written again
        "reg-published-record-resent",
        [(_V, "            if !has(Landed::PaymentKem(r.family, r.version)).await? {", "            if !has(Landed::PaymentKem(r.family, r.version)).await? || true {")],
        _PAY,
        "a_payment_only_value_signs_one_record_and_no_pop",
    ),
]

# Slices B to D: what leaves the device before a write's confirmation, the fee sources, what a write's state is told from.
_R = "clients/scaas-sdk/src/account/register.rs"
_Q = "clients/scaas-sdk/src/op/quote.rs"
_F = "clients/scaas-sdk/src/op/follow.rs"
def _s(t):
    return sdk_test(f"{_T}::sends::{t}", POOL)
TASKS["10"] += [
    # the signed calldata in the requests before the confirmation
    ("register-quote-sends-signature", [(_V, "    Ok(Some(registry_call(entry, &placeheld(args, kind)?)?))", "    let _ = placeheld(args, kind)?;\n    Ok(Some(registry_call(entry, args)?))")], _s("no_signature_leaves_before_the_confirmation"), "a signature before the confirmation"),
    # every revert of the unsigned call passes
    ("register-any-revert-passes", [(_V, "if expected.is_some_and(|e| e == data) {", "if expected.is_some_and(|e| e == data || true) {")], _s("register_unsigned_call_is_a_refusal_check"), "register_unsigned_call_is_a_refusal_check"),
    # the write's figure from an estimate of its unsigned call
    ("register-quote-from-estimate", [(_R, "(table.ok_or(SdkError::GasUnquoted)?, Bytes::from(data))", "(Figure::whole(77_000_000, table.ok_or(SdkError::GasUnquoted)?.from), Bytes::from(data))")], _s("register_unsigned_call_is_a_refusal_check"), "the table's figure"),
    # one placeholder in every field
    ("register-placeholder-repeated", [(_V, "        let mut b = vec![0u8; len];\n        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;\n        *args", "        static ONE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();\n        let b = ONE.get_or_init(|| {\n            let mut b = vec![0u8; 8_192];\n            let _ = getrandom::getrandom(&mut b);\n            b\n        });\n        let b = b.get(..len).unwrap_or_default();\n        *args")], _s("placeholders_are_fresh_random_bytes"), "a placeholder repeated"),
    ("placeholder-at-the-padded-length", [(_V, "    let len = scaas_ua::verify::signature_len(kind).ok_or(SdkError::Argument)?;\n    let mut args", "    let len = scaas_ua::verify::signature_len(kind).ok_or(SdkError::Argument)?.next_multiple_of(128);\n    let mut args")], _s("placeholders_are_fresh_random_bytes"), "placeholders_are_fresh_random_bytes"),
    # a cache part stored since the review sent all the same
    ("register-stored-part-resent", [(_R, "Landed::Cached(_) | Landed::PqzPop(_)", "Landed::PqzPop(_)")], _s("a_part_stored_meanwhile_is_landed"), "stored meanwhile"),
    ("payment-kem-unauthorized-passes-off-holder", [(_V, ".filter(|_| holder.parse() == Ok(to))", ".filter(|_| holder.parse() == Ok(to) || true)")], _s("set_payment_kem_key_goes_to_the_holder"), "a target other than the holder"),
    # the oracle's own bound at the plain length
    ("l1-bound-at-the-plain-length", [(_Q, "n.saturating_add(n.saturating_add(ENVELOPE_SIG).div_ceil(32))", "n")], _s("the_l1_fee_bound_holds_for_any_signature_bytes"), "the_l1_fee_bound_holds_for_any_signature_bytes"),
    ("l1-fee-read-on-the-placeholders", [(_Q, "        true => l1_bound(&chain_profile, &pool, unsigned.len()).await?,", "        true => l1_fee(&chain_profile, &pool, &unsigned).await?,")], _s("the_l1_fee_bound_holds_for_any_signature_bytes"), "the_l1_fee_bound_holds_for_any_signature_bytes"),
    ("linea-fee-request-in-the-registration", [(_Q, "Some(crate::L1Fee::Linea) if !registration =>", "Some(crate::L1Fee::Linea) if !registration || true =>")], _s("fee_requests_are_the_tables"), "fee_requests_are_the_tables"),
    # the record absent at an earlier final block decides
    ("reverted-from-an-earlier-record-read", [(_F, "self.decisive && !self.holds && self.block >= block", "self.decisive && !self.holds && (self.block >= block || true)")], _s("a_record_landed_by_another_sender_is_landed"), "landed between the two reads"),
]
