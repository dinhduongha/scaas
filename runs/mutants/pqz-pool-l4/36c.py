# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 36c, the receiver check asks the registry of the contract that credits the receiver (CLI-SDK-0034, CTR-UA-0073): that generation
# and the ones before it, the proof-carrying callers before the proof.
_L36C = "clients/scaas-sdk/src/line.rs"
_F36C = SDK_FEATURES + ",zether-anon,user-profile,dex"
_ASKED = "op::tests::receiver::a_receiver_is_asked_of_the_registry_of_the_contract_that_credits_it"
_SPENT = "confidential::pqz_pool::spend::tests::a_public_recipient_is_checked_before_the_proof"
_OWED = "confidential::pqz_pool::owed::tests::a_fee_recipient_is_checked_before_the_proof"
_HELD36 = "        let Some((_, kind, _)) = line.holder_of("
_READ36 = "        let line = Line::read(pool, &at, registry).await?;\n" + _HELD36
_ARGS36 = "    let (to, pool) = (*to, &pool);\n    let held = "
# the chain profile's registry, read beside the closure (a captured profile does not build in it)
_WITH36 = (_L36C, _ARGS36, "    let bound: Option<Address> = chain_profile.registry.as_deref().and_then(|r| r.parse().ok());\n" + _ARGS36)
_BOUND = "bound.unwrap_or(registry)"


def _m36c(name, file, old, new, test=_ASKED):
    return (name, [(file, old, new)], sdk_test(f"--offline --lib {test}", _F36C + ",vectors,test-hooks"), test.rsplit("::", 1)[1])


def _bound36(name, new):
    edits = [_WITH36, (_L36C, _READ36, new)]
    return (name, edits, sdk_test(f"--offline --lib {_ASKED}", _F36C + ",vectors,test-hooks"), _ASKED.rsplit("::", 1)[1])


def _it36c(name, file, old, new, suite, test):
    return (name, [(file, old, new)], sdk_test(f"--offline --test {suite} {test}", _F36C), test)


TASKS["36c"] = [
    _bound36("the-bound-registry-asked", f"        let line = Line::read(pool, &at, {_BOUND}).await?;\n{_HELD36}"),
    # a holder of a later generation taken for one of the contract's
    _bound36("the-walk-taken-forward", f"        let newest = Line::read(pool, &at, {_BOUND}).await?;\n        let line = if newest.generation(registry).is_some() {{ newest }} else {{ Line::read(pool, &at, registry).await? }};\n{_HELD36}"),
    _m36c("the-contracts-generation-alone", _L36C, "Line::read(pool, &at, registry).await?;\n        let Some((_, kind, _)) = line.holder_of(pool, &at, to).await? else {", "Line::read(pool, &at, registry).await?;\n        let Some((_, kind, _)) = line.holder_of(pool, &at, to).await?.filter(|h| h.0 == registry) else {"),
    _m36c("a-contract-without-a-registry-passes", _L36C, "registry_of(pool, &at, contract).await? else {\n            return Ok(None);", "registry_of(pool, &at, contract).await? else {\n            return Ok(Some(true));"),
    _m36c("an-unwrap-asked-of-the-wrapper", _L36C, "        \"UAUnwrapToUA\" => \"/underlying\",\n", ""),
    _m36c("a-mandate-payment-asked-of-the-wallet", _L36C, "        \"UAPayUnderMandate\" => \"/token\",\n", ""),
    _m36c("a-wrap-order-asked-of-the-sold-token", _L36C, "        \"UAWrapOrder\" => \"/wrappedToken\",\n", ""),
    _it36c("a-trade-asked-of-the-sold-token", _L36C, "        \"UATradeOrder\" => \"/receiveToken\",\n", "", "dex", "an_orders_receiver_is_checked_before_it_is_signed"),
    _it36c("a-position-to-a-ua-passes", _L36C, "    if by.is_empty() && !scaas_ua::in_native_space(&to) {\n        return Err(SdkError::ReceiverUnregistered);\n    }\n", "", "dex", "an_orders_receiver_is_checked_before_it_is_signed"),
    _it36c("a-pqz-unwrap-leg-asked-of-the-token", "clients/scaas-sdk/src/confidential/pqz_debit.rs", "Some((*underlying, recipient))", "underlying.first().and(addr20(&d.token.to_ascii_lowercase()).ok()).map(|t| (t, recipient))", "confidential_pqz", "pqz_unshield_to_a_derived_recipient"),
    _it36c("a-zether-unwrap-leg-asked-of-the-token", "clients/scaas-sdk/src/confidential/zether.rs", "Some(u) => addr20(u)?,\n                        None => t,", "Some(u) => addr20(u).map(|_| t)?,\n                        None => t,", "confidential", "zether_unshield_to_a_derived_recipient"),
    _m36c("a-pools-recipient-asked-after-the-proof", "clients/scaas-sdk/src/confidential/pqz_pool/spend.rs", "        receiver_accepted(sdk, &r.scan.chain, at.token, &word(to)?, Receiver::Payee).await?;\n", "        let _ = (word(to)?, Receiver::Payee, receiver_accepted);\n", _SPENT),
    _m36c("a-fee-recipient-asked-of-no-token", "clients/scaas-sdk/src/confidential/pqz_pool/owed.rs", "receiver_accepted(sdk, &r.chain, at.token, &word(to)?, Receiver::Payee)", "receiver_accepted(sdk, &r.chain, [0; 20], &word(to)?, Receiver::Payee)", _OWED),
]
