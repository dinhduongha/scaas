# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 36a, what the landing found: the two figures and the limit (CLI-SDK-0009's first Change of 2026-12-27), a public
# destination (PQP-0116, the SDK spec's 7.1), one PQZ key (its 7). The second Change's: every
# signature an entry has checked at this chain's own check for its key. A receiver before the signature on every credit.
_OG = "clients/scaas-sdk/src/op/gas.rs"
_OQ = "clients/scaas-sdk/src/op/quote.rs"
_LN = "clients/scaas-sdk/src/line.rs"
_RV = "clients/scaas-sdk/src/account/review.rs"
_RE = "clients/scaas-sdk/src/account/register.rs"
_SP = "clients/scaas-sdk/src/confidential/pqz_pool/spend.rs"
_OW6 = "clients/scaas-sdk/src/confidential/pqz_pool/owed.rs"
_DX = "clients/scaas-sdk/src/dex.rs"
_PZ = "clients/scaas-sdk/src/confidential/pqz.rs"
_HD6 = "clients/scaas-sdk/src/confidential/pqz_pool/hidden.rs"
_PR6 = "clients/scaas-sdk/src/op/prepared.rs"
_PT = "clients/scaas-sdk/gas/reference/PqzToken.json"
_ZT = "clients/scaas-sdk/src/confidential/zether.rs"
_PD = "clients/scaas-sdk/src/confidential/pqz_debit.rs"
# an integration suite: a `vectors` build keeps the key handles locked; `dex` for the orders' suite, which requires it
_IT36 = SDK_FEATURES + ",zether-anon,user-profile,dex"
_F36A = _IT36 + ",vectors,test-hooks"


def _m36a(name, file, old, new, test):
    return (name, [(file, old, new)], sdk_test(f"--offline --lib {test}", _F36A), test.rsplit("::", 1)[1])


def _pay(name, file, old, new):
    test = "payment_to_a_kind_that_does_not_sign"
    return (name, [(file, old, new)], sdk_test(f"--offline --test account_ops {test}", _IT36), test)


def _unshield(name, file, old, new, suite, test):
    return (name, [(file, old, new)], sdk_test(f"--offline --test {suite} {test}", _IT36), test)


_FG = "op::tests::figure::"
_SIDE = "op::gas::tests::the_regular_figure_is_the_larger_side"
_AT = _FG + "a_figure_at_its_cap_lands_and_one_above_is_refused"
_CUT = _FG + "a_limit_over_the_total_cap_is_cut_to_it"
_SEEN = "confidential::pqz_pool::spend::tests::a_public_recipient_is_checked_before_the_proof"
_HIDDEN = "confidential::pqz_pool::spend::tests::a_hidden_recipient_is_not_looked_up"
_FEE = "confidential::pqz_pool::owed::tests::a_fee_recipient_is_checked_before_the_proof"
_KEY = "account::review::tests::sends::a_pqz_key_of_another_ua_is_not_registered_again"
_BLOB = "account::register::tests::a_blob_with_the_pqz_key_of_another_ua_is_refused"
_TO = "    if let Err(to) = &payout {\n        receiver_accepted(sdk, &r.scan.chain, &word(to)?, Receiver::Payee).await?;\n    }\n"
_SIGNS = "                Receiver::Payee | Receiver::Derived => Some(scaas_ua::is_signing(kind)),\n"
_ALL = "op::tests::receiver::a_credit_is_refused_before_it_is_signed"
_NAMED = "op::tests::receiver::every_receiver_is_classified"
_USED = "op::tests::receiver::a_pqz_shield_asks_for_the_key_the_token_reads"
_ORDERS = "an_orders_receiver_is_checked_before_it_is_signed"
_TWICE = "op::gas::tests::a_statement_is_checked_as_its_envelope_is"
_PQZT = "confidential::pqz_pool::"
_FREE = "        crate::line::pqz_key_free(sdk, &req.chain, b.ua, &pk).await?;\n"
TASKS["36a"] = [
    # the figures
    _m36a("the-sum-for-the-larger-side", _OG, "side(self.per_byte).max(standard)", "side(self.per_byte).max(standard).max(side(self.per_byte).saturating_add(execution))", _SIDE),
    _m36a("the-floor-byte-on-the-standard-side", _OG, "side(self.standard_byte).saturating_add(execution)", "side(self.per_byte).saturating_add(execution)", _SIDE),
    _m36a("the-half-left-on-the-regular-figure", _OG, "        gas: with_margin(whole),\n        whole,\n        regular,\n", "        gas: with_margin(whole),\n        whole,\n        regular: with_margin(regular).min(whole),\n", _AT),
    _m36a("the-half-left-on-the-whole-figure", _OG, "        gas: with_margin(whole),\n        whole,\n", "        gas: with_margin(whole),\n        whole: with_margin(whole),\n", _AT),
    _m36a("the-half-taken-off-the-limit", _OG, "        gas: with_margin(whole),\n", "        gas: whole,\n", _CUT),
    _m36a("the-floor-and-the-execution-added-in-the-limit", _OG, "r.saturating_add(total.saturating_sub(regular))", "r.saturating_add(total)", _CUT),
    _m36a("the-signed-quote-keeps-the-quotes-figure", _OQ, "    let mut now = super::gas::signed_gas((regular, whole), counted, signed, &tx, split);\n", "    let _ = (counted, &tx, split);\n    let mut now = (regular, whole);\n", _FG + "a_longer_signature_over_the_cap_is_refused_before_it_is_written"),
    _m36a("a-limit-cut-below-the-whole", _OQ, "    Ok(asked.min(total))\n", "    Ok(asked.min(total).min(regular_cap(limits, chain_profile).unwrap_or(total)))\n", _CUT),
    _m36a("the-refusal-decided-on-the-limit", _OQ, "|| whole > total {", "|| asked > total {", _CUT),
    _m36a("the-cost-of-the-limit-before-its-cut", _OQ, "    let cost = check_caps(sdk, gas_limit, max_fee)?;\n", "    let cost = check_caps(sdk, gas, max_fee)?;\n", _FG + "the_cost_is_of_the_cut_limit"),
    _m36a("the-whole-read-back-from-the-cut-limit", _OQ, "=> super::gas::without_margin(asked),\n", "=> super::gas::without_margin(q.gas_limit),\n", _FG + "an_apps_figure_is_held_whole"),
    # a public destination
    _m36a("recipient-checked-after-the-proof", _SP, _TO, "", _SEEN),
    _m36a("fee-recipient-left-out", _OW6, "        receiver_accepted(sdk, &r.chain, &word(to)?, Receiver::Payee).await?;\n", "        word(to)?;\n", _FEE),
    _m36a("hidden-destination-looked-up", _SP, _TO, _TO + "    if let Ok(p) = &payout {\n        receiver_accepted(sdk, &r.scan.chain, &word(p.get(\"recipient\").and_then(Value::as_str).ok_or(SdkError::Argument)?)?, Receiver::Payee).await?;\n    }\n", _HIDDEN),
    # the receiver's kind
    _pay("the-kind-not-read", _LN, _SIGNS, "                Receiver::Payee | Receiver::Derived => Some(kind != 0),\n"),
    _pay("a-zether-ua-refused-as-a-payee", _LN, _SIGNS, "                Receiver::Payee | Receiver::Derived => Some(scaas_ua::is_signing(kind) && kind != 0x0141),\n"),
    _pay("the-check-in-one-prepare-only", _LN, "\"UAPayUnderMandate\" | \"UARelayFee\" =>", "\"UARelayFee\" =>"),
    _unshield("a-relay-fees-payee-left-out", _LN, "\"UAPayUnderMandate\" | \"UARelayFee\" =>", "\"UAPayUnderMandate\" =>", "wallet_ops", "relay_fee_to_a_derived_payee"),
    _unshield("a-zether-unshields-recipient-left-out", _ZT, "crate::line::receiver_accepted(&sdk, &p.chain, &w32(to)?, of).await?;", "let _ = (w32(to)?, of);", "confidential", "zether_unshield_to_a_derived_recipient"),
    _unshield("a-pqz-unshields-recipient-left-out", _PD, "if let Form::Burn { recipient, .. } | Form::Unwrap { recipient, .. } = &d.form {", "if let Form::Unwrap { recipient, .. } = &d.form {", "confidential_pqz", "pqz_unshield_to_a_derived_recipient"),
    _unshield("a-pqz-unwrap-legs-recipient-left-out", _PD, "if let Form::Burn { recipient, .. } | Form::Unwrap { recipient, .. } = &d.form {", "if let Form::Burn { recipient, .. } = &d.form {", "confidential_pqz", "pqz_unshield_to_a_derived_recipient"),
    # every credit before it is signed
    _m36a("the-shared-check-left-out", _PR6, "        crate::line::credit_accepted(sdk, &d.chain, (d.name, d.kind, d.contract), &d.message)\n            .await?;\n", "", _ALL),
    _m36a("a-wrap-to-a-ua-left-out", _LN, "\"WrapToUA\" | \"UAUnwrapToUA\" | \"UAMintToUA\" =>", "\"UAUnwrapToUA\" | \"UAMintToUA\" =>", _NAMED),
    _m36a("a-zether-shield-left-out", _LN, "\"UAShield\" | \"WrapShield\" if kind == \"zether\" =>", "\"WrapShield\" if kind == \"zether\" =>", _NAMED),
    _m36a("a-pqz-shield-left-out", _LN, "\"UAShield\" | \"WrapShield\" if kind == \"pqz\" =>", "\"UAShield\" if kind == \"pqz\" =>", _NAMED),
    _m36a("a-zether-shield-to-any-signer", _LN, "(\"/toUA\", Receiver::ZetherAccount)", "(\"/toUA\", Receiver::Payee)", _ALL),
    _m36a("a-native-id-taken-where-a-ua-is-asked", _LN, "            Receiver::Payee => Ok(()),\n", "            Receiver::Payee | Receiver::Derived => Ok(()),\n", _ALL),
    _m36a("a-key-without-its-proof-credits", _PZ, "let held = record[11] == 1 || field(slot0, \"pqzVerifyMode\") == 1;", "let held = field(slot0, \"pqzVerifyMode\") <= 1 && record.len() == 32;", _USED),
    _m36a("a-key-of-another-length-credits", _PZ, "len.is_none_or(|n| pk.len() == n)", "len.is_none_or(|n| pk.len() >= n)", _USED),
    _m36a("a-group-on-a-pqzh-token", _PZ, "usable.map(|_| Some(psid) != pqzh || scaas_ua::is_pqz_holder(kind))", "usable.map(|_| Some(psid) != pqzh || kind != 0)", _USED),
    _unshield("a-trade-orders-destination-left-out", _DX, "                    crate::line::credit_accepted(&sdk, &req.chain, of, &order).await?;\n", "                    let _ = of;\n", "dex", _ORDERS),
    _unshield("a-liquidity-orders-recipient-left-out", _DX, "                let of = (\"LiquidityOrder\", \"dex\", dex);\n                crate::line::credit_accepted(&sdk, &req.chain, of, &order).await?;\n", "", "dex", _ORDERS),
    # every signature an entry has checked
    _m36a("the-statements-check-left-in-its-row", _PT, "\"gas\": 27694000,\n      \"measured\": 27693776,", "\"gas\": 27868000,\n      \"measured\": 27867744,", "op::gas::tests::reference_rows_hold_their_sources"),
    _m36a("one-check-counted-where-two-are-made", _OG, "Some(true) if signer != MSIG => (gas.saturating_mul(2), bytes)", "Some(true) if signer != MSIG => (gas, bytes)", _TWICE),
    _m36a("one-check-counted-on-a-debit", _OG, "Some(_) => (gas.saturating_mul(2), bytes.saturating_mul(2))", "Some(_) => (gas, bytes.saturating_mul(2))", _TWICE),
    _m36a("one-signatures-bytes-on-a-debit", _OG, "Some(_) => (gas.saturating_mul(2), bytes.saturating_mul(2))", "Some(_) => (gas.saturating_mul(2), bytes)", _TWICE),
    _m36a("the-signers-kind-for-anothers-signature", _OG, "            tables,\n            k,\n            op.registry,\n", "            tables,\n            if k > 0 { signer } else { k },\n            op.registry,\n", "op::gas::tests::gas_second_signature"),
    _m36a("the-precompiles-row-in-software", _OG, "(!precompile && !own && scaas_ua::mldsa_cache::parts(signer) > 0).then_some(CACHE_PATH)", "(!precompile && !own && scaas_ua::mldsa_cache::parts(signer) > 9).then_some(CACHE_PATH)", _TWICE),
    _m36a("the-submit-counts-one-signatures-bytes", _OG, "own_checks(signer, (0, one), statement).1", "own_checks(signer, (0, one), statement.filter(|s| *s)).1", _TWICE),
    _unshield("a-step-ones-own-checks-after-its-proof", _HD6, "    f.step_one((sdk, &chain_profile), (0, &by), own_step, &later)?;\n", "    let _ = own_step;\n", "confidential_pqz_pool", "a_step_one_whose_two_checks_pass_the_cap_is_not_proved"),
    _m36a("an-estimate-loses-a-half-it-never-had", _OQ, "        _ => asked,\n", "        _ => super::gas::without_margin(asked),\n", _FG + "a_figure_without_a_half_is_held_whole"),
    _m36a("a-payers-l1-gas-left-out", _OQ, "        Some(crate::L1Fee::InEstimate) if !estimated => {\n            let l1 = u64::try_from(o.l1_of(data.len())).unwrap_or(u64::MAX);\n", "        Some(crate::L1Fee::InEstimate) if !estimated => {\n            let l1 = u64::from(o.l1_of(data.len()).is_zero());\n", _PQZT + "availability::tests::a_payers_l1_gas_is_in_its_step_two"),
    # one PQZ key, one UA
    _m36a("key-owner-read-after-the-proof", _RV, _FREE, "        let _ = pk;\n", _KEY),
    _m36a("key-owner-of-the-bound-registry-alone", _LN, "            for g in line.gens() {\n                let c = keyOwnerCall {", "            for g in &[line.bound()] {\n                let c = keyOwnerCall {", _KEY),
    _m36a("key-owner-of-generation-1-alone", _LN, "            for g in line.gens() {\n                let c = keyOwnerCall {", "            for g in line.gens().iter().take(1) {\n                let c = keyOwnerCall {", _KEY),
    _m36a("the-registering-ua-refused-its-own-key", _LN, "if owner != ua && !owner.is_zero() {", "if !owner.is_zero() {", _KEY),
    _m36a("a-blobs-key-owner-not-read", _RE, "        crate::line::pqz_key_free(sdk, chain, ua, &unhex(k)?).await?;\n", "        unhex(k)?;\n", _BLOB),
]
