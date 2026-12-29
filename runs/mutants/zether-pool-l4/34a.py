# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 34a: a public destination checked before the proof (ZAP-0077, the SDK spec's 7.1) and the figures of the pool's entries
# (CLI-SDK-0009's Change of 2026-12-27).
_W34 = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"
_L34 = "clients/scaas-sdk/src/line.rs"
_Q34 = "clients/scaas-sdk/src/op/quote.rs"
_Z34 = "clients/scaas-sdk/src/confidential/zether_tax_fit.rs"
_SEEN34 = sdk_test("--lib confidential::pool_withdraw::tests::a_public_recipient_is_checked_before_the_proof", POOL)
_BLIND34 = sdk_test("--lib confidential::pool_withdraw::tests::hidden_withdraw_credits_its_recipient", POOL)
_FIG34 = sdk_test("--lib op::tests::figure::the_zether_pools_entries_hold_the_figure", POOL)
_FIT34 = sdk_test("--lib pay::zpool_tax_fit_cap_read", POOL)
_CHECK34 = "        receiver_accepted(sdk, at.chain, at.token, &word(&c.recipient)?, of).await?;\n"
_SEEN_NAME = "a_public_recipient_is_checked_before_the_proof"
TASKS["34a"] = [
    ("recipient-checked-after-the-proof", [(_W34, _CHECK34, "        let _ = of;\n")], _SEEN34, _SEEN_NAME),
    ("leg-zether-checked-as-leg-public", [(_W34, "            ZetherAnonLeg::Zether => Receiver::ZetherAccount,\n", "            ZetherAnonLeg::Zether => Receiver::Payee,\n")], _SEEN34, _SEEN_NAME),
    ("a-hidden-withdraws-destination-looked-up", [(_W34, "    let (chain_profile, _, _) = evm(sdk, at.chain)?;\n    let t = terms(\n", "    if !matches!(c.payout, Payout::Public(_)) {\n        receiver_accepted(sdk, at.chain, at.token, &word(&c.recipient)?, Receiver::Payee).await?;\n    }\n    let (chain_profile, _, _) = evm(sdk, at.chain)?;\n    let t = terms(\n")], _BLIND34, "hidden_withdraw_credits_its_recipient"),
    ("a-record-of-another-kind-passes-on-leg-zether", [(_L34, "            Receiver::ZetherAccount => Some(scaas_ua::is_zether(kind)),\n", "            Receiver::ZetherAccount => Some(kind != 0),\n")], _SEEN34, _SEEN_NAME),
    ("the-taxed-fit-keeps-a-figure-of-its-own", [(_Z34, "        Ok(of.map(|f| (f.regular, f.whole)))\n", "        Ok(of.map(|f| (f.regular, f.gas)))\n")], _FIT34, "zpool_tax_fit_cap_read"),
    ("a-limit-cut-below-the-whole", [(_Q34, "    Ok(asked.min(total))\n", "    Ok(asked.min(total).min(regular_cap(limits, chain_profile).unwrap_or(total)))\n")], _FIG34, "the_zether_pools_entries_hold_the_figure"),
]
