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
