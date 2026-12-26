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
        [(_V, "            .unwrap_or_else(PoisonError::into_inner)\n            .take()\n", "            .unwrap_or_else(PoisonError::into_inner)\n            .as_ref()\n            .map(|p| Parts { kind: p.kind, proves: p.proves.clone(), writes: p.writes.iter().map(|w| Unsigned { entry: w.entry.clone(), args: w.args.clone(), landed: w.landed, shape: w.shape.clone(), to: w.to, registration: w.registration.clone(), review: w.review.clone(), gas: w.gas.clone(), from: w.from.clone(), signs: w.signs.clone() }).collect(), records: p.records.clone(), signer: match &p.signer { Signer::Fields(f) => Signer::Fields(f.clone()), Signer::Parts => Signer::Parts } })\n")],
        _FLOW,
        "signed once",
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
        [(_V, "            if !super::register::read_record(pool, holder, l, &b.ua).await? {", "            if !super::register::read_record(pool, holder, l, &b.ua).await? || true {")],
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
    ("register-quote-sends-signature", [(_V, "    Ok(Some(registry_call(entry, &placeheld(args, at)?)?))", "    let _ = placeheld(args, at)?;\n    Ok(Some(registry_call(entry, args)?))")], _s("no_signature_leaves_before_the_confirmation"), "a signature before the confirmation"),
    # every revert of the unsigned call passes
    ("register-any-revert-passes", [(_V, "if expected.is_some_and(|x| x == *got) {", "if expected.is_some_and(|x| x == *got || true) {")], _s("register_unsigned_call_is_a_refusal_check"), "register_unsigned_call_is_a_refusal_check"),
    # the write's figure from an estimate of its unsigned call
    ("register-quote-from-estimate", [(_R, "(table.ok_or(SdkError::GasUnquoted)?, Bytes::from(next))", "(Figure::whole(77_000_000, table.ok_or(SdkError::GasUnquoted)?.from), Bytes::from(next))")], _s("register_unsigned_call_is_a_refusal_check"), "the table's figure"),
    # one placeholder in every field
    ("register-placeholder-repeated", [(_V, "        let mut b = vec![0u8; *len];\n        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;\n        *args", "        static ONE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();\n        let b = ONE.get_or_init(|| {\n            let mut b = vec![0u8; 8_192];\n            let _ = getrandom::getrandom(&mut b);\n            b\n        });\n        let b = b.get(..*len).unwrap_or_default();\n        *args")], _s("placeholders_are_fresh_random_bytes"), "a placeholder repeated"),
    ("placeholder-at-the-padded-length", [(_V, "Ok(signed_fields(args).into_iter().map(|p| (p, len)).collect())", "Ok(signed_fields(args).into_iter().map(|p| (p, len.next_multiple_of(128))).collect())")], _s("placeholders_are_fresh_random_bytes"), "placeholders_are_fresh_random_bytes"),
    # a cache part stored since the review sent all the same
    ("register-stored-part-resent", [(_R, "Landed::Cached(_) | Landed::PqzPop(_)", "Landed::PqzPop(_)")], _s("a_part_stored_meanwhile_is_landed"), "stored meanwhile"),
    ("payment-kem-unauthorized-passes-off-holder", [(_V, ".filter(|_| holder.parse() == Ok(to))", ".filter(|_| holder.parse() == Ok(to) || true)")], _s("set_payment_kem_key_goes_to_the_holder"), "a target other than the holder"),
    # the oracle's own bound at the plain length
    ("l1-bound-at-the-plain-length", [(_Q, "n.saturating_add(n.saturating_add(ENVELOPE_SIG).div_ceil(32))", "n")], _s("the_l1_fee_bound_holds_for_any_signature_bytes"), "every byte random"),
    ("l1-fee-read-on-the-placeholders", [(_Q, "        true => l1_bound(&chain_profile, &pool, unsigned.len()).await?,", "        true => l1_fee(&chain_profile, &pool, &unsigned).await?,")], _s("the_l1_fee_bound_holds_for_any_signature_bytes"), "the_l1_fee_bound_holds_for_any_signature_bytes"),
    ("linea-fee-request-in-the-registration", [(_Q, "Some(crate::L1Fee::Linea) if !registration =>", "Some(crate::L1Fee::Linea) if !registration || true =>")], _s("fee_requests_are_the_tables"), "fee_requests_are_the_tables"),
    # the record absent at an earlier final block decides
    ("reverted-from-an-earlier-record-read", [(_F, "self.decisive && !self.holds && self.block >= block", "self.decisive && !self.holds && (self.block >= block || true)")], _s("a_record_landed_by_another_sender_is_landed"), "landed between the two reads"),
    # the split with a cache part pending, and what a resumed registration sends
    ("register-split-ignores-pending-cache", [(_V, "                || (has_pop && proof && !cache.is_empty())\n", "")], _s("a_pending_cache_part_puts_the_proof_in_store_pqz_pop"), "the proof with a cache part pending"),
    ("pending-proof-dropped-at-the-signing", [(_V, "            if kept.proofs.iter().all(|p| p.proof != *proof) {", "            if kept.proofs.iter().all(|p| p.proof != *proof) && false {")], _s("a_pending_cache_part_puts_the_proof_in_store_pqz_pop"), "a second one"),
    ("proof-not-held-to-the-registered-hash", [(_V, ".find(|p| unhex(p).is_ok_and(|b| scaas_ua::keccak256(&b) == want))", ".find(|p| unhex(p).is_ok_and(|b| scaas_ua::keccak256(&b) != [0; 32]) || want == [0; 32])")], _s("a_pending_cache_part_puts_the_proof_in_store_pqz_pop"), "the proof of another registration"),
    ("pop-kept-by-ua-alone", [(_V, 'Ok(format!("{}:{}", p.chain_uid.to_ascii_lowercase(), hex(ua)))', "let _ = &p.chain_uid;\n    Ok(hex(ua))")], _s("a_pending_cache_part_puts_the_proof_in_store_pqz_pop"), "kept by the UA alone"),
    # what a write's state is told from
    ("landed-from-a-fallback-record", [(_F, "        (self.holds && self.decisive).then(|| OpState::Landed {", "        self.holds.then(|| OpState::Landed {")], _s("a_record_decides_only_on_a_decisive_read"), "a later endpoint's record"),
    ("consumed-left-in-flight", [(_F, "OpState::Consumed { .. } if !first.absent_from(0) =>", "OpState::Consumed { .. } if !first.absent_from(0) || true =>")], _s("a_record_decides_only_on_a_decisive_read"), "a_record_decides_only_on_a_decisive_read"),
    ("l1-component-added-to-an-estimate", [(_Q, "        Some(crate::L1Fee::InEstimate) if !estimated => {\n            let own = q.gas.unwrap_or(q.gas_limit).min(q.gas_limit);\n            let l1 = l1_gas(", "        Some(crate::L1Fee::InEstimate) if !estimated || registration => {\n            let own = q.gas.unwrap_or(q.gas_limit).min(q.gas_limit);\n            let l1 = l1_gas(")], _s("an_estimate_holds_its_l1_part_already"), "an_estimate_holds_its_l1_part_already"),
    # what is asked of the signer: nothing at the review, no PoP without a registration
    ("review-register-signs", [(_V, "    let kept = kept_registration(sdk, &kept_key(sdk, &req.chain, &ua)?).await?;\n", "    let kept = kept_registration(sdk, &kept_key(sdk, &req.chain, &ua)?).await?;\n    if let KeyRef::Key { .. } = &req.key {\n        if let Key::External(row, _) = crate::op::key_opened(sdk, &req.key).await? {\n            let _ = crate::op::external::answer(sdk, &row, &scaas_ua::ua_portable::pop_v2_tag(), &[0; 32]).await;\n        }\n    }\n")], sdk_test("--lib op::tests::key_rows_register", POOL), "asked at the review"),
    ("register-signs-unneeded-pop", [(_V, "    let pop = signs().any(|s| *s == Sign::Pop);", "    let pop = signs().any(|s| *s == Sign::Pop) || true;")], sdk_test("--lib op::tests::key_rows_register", POOL), "nothing left to sign"),
    ("review-register-omits-cache", [(_V, "            cache.push(Draft {", "            let _: Vec<Draft> = vec![Draft {"), (_V, "                landed: Landed::Cached(p),\n                signs: vec![],\n            });", "                landed: Landed::Cached(p),\n                signs: vec![],\n            }];")], _s("a_part_stored_meanwhile_is_landed"), "cacheExpandedKey"),
    ("disabled-kind-behind-the-registry", [(_V, "        crate::op::ua_kind_enabled(&chain_profile, *kind)?;\n    }", "        let _ = kind;\n    }")], sdk_test("--test evm_chain_profiles a_disabled_kind", POOL), "0x0131"),
]

# What the plan's list still owed: the reviewed bytes, every write listed and quoted, the repairs, the restart.
_M = "clients/scaas-sdk/src/account/msig.rs"
_S = "clients/scaas-sdk/src/op/submit.rs"
_FEW = "vault,account,wallet,zether,zether-anon,admin"  # no signer of family 2 in this build
TASKS["10"] += [
    ("register-reproves-at-sign", [(_V, "    let signs = || p.writes.iter().flat_map(|w| &w.signs);\n", "    if let Key::Ua(_, k) = key(sdk, &v.key)? {\n        for w in &mut p.writes {\n            if w.args.get(\"pqzPop\").and_then(Value::as_str).is_some_and(|s| s.len() > 2) {\n                let f = k.registration_build(&RegistrationOptions { kem: false, pqz: true, families: Some(vec![]), kem_commit: None })?;\n                if let Some(o) = w.args.as_object_mut() {\n                    o.insert(\"pqzPop\".into(), json!(hex(&f.pqz_pop)));\n                }\n            }\n        }\n    }\n    let signs = || p.writes.iter().flat_map(|w| &w.signs);\n")], _s("prepare_register_signs_the_reviewed_bytes"), "not the reviewed bytes"),
    ("register-rebuilds-at-sign", [(_V, "    let mut p = take().ok_or(SdkError::PreparedUnknown)?;\n", "    let mut p = take().ok_or(SdkError::PreparedUnknown)?;\n    let (_, _, pool) = evm(sdk, &v.chain)?;\n    super::register::read_record(&pool, super::register::registry_of(sdk, &v.chain)?, Landed::Registered, &v.ua).await?;\n")], _s("prepare_register_signs_the_reviewed_bytes"), "the signing read the chain"),
    ("review-register-omits-kem-fill", [(_V, "        if req.attrs.kem {\n", "        if req.attrs.kem && false {\n")], _s("review_register_lists_a_missing_kem_fill"), "the missing fill"),
    ("review-register-unquoted", [(_V, "            .ok_or(SdkError::GasUnquoted)?;\n        Ok((", "            .unwrap_or_else(|| Figure::whole(1, GasSources::both(crate::op::gas::GasFrom::App)));\n        Ok((")], _s("review_register_quotes_every_write"), "review_register_quotes_every_write"),
    ("payment-kem-write-to-the-bound-registry", [(_V, "        let mut review = super::register::head_fields(d.entry, &self.ua, to);", "        let to = if d.entry == \"setPaymentKemKey\" { self.chain.registry } else { to };\n        let mut review = super::register::head_fields(d.entry, &self.ua, to);")], _s("set_payment_kem_key_goes_to_the_holder"), "set_payment_kem_key_goes_to_the_holder"),
    ("later-write-sent-after-restart", [(_S, '                        && row.detail != "SimRefused"\n', "")], _s("a_restart_sends_no_later_write"), "a later write sent after the restart"),
    ("reg-repair-skipped-on-already-registered", [(_V, "            if !super::register::read_record(pool, holder, l, &b.ua).await? {", "            if !super::register::read_record(pool, holder, l, &b.ua).await? && false {")], _PAY, "a_payment_only_value_signs_one_record_and_no_pop"),
    ("reg-msig-carries-entry", [(_M, '"pop": pop, "inner": inner});', '"pop": pop, "inner": inner,\n                    "paymentKems": [{"family": 1, "version": "1", "kemPk": hex(&vec![1u8; 1601]), "sig": {"keyData": "0x", "signature": "0x", "members": []}}]});')], sdk_test("--lib account::msig::tests::msig_writes_landed_by_record", POOL), "msig_writes_landed_by_record"),
    ("reg-missing-signer-family-dropped", [(_V, "                return Err(SdkError::FeatureMissing);", "                continue;")], sdk_test(f"{_T}::registration_without_a_pool_signer_refused", _FEW), "registration_without_a_pool_signer_refused"),
]
