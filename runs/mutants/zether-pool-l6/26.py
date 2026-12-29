# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 26 (the user's own account sends every pool entry, ZAP-0059 "The own account").
_DOOR = f"{SDK}/src/op/pool_door.rs"
_WD = "confidential::pool_withdraw::tests"
_EACH = sdk_test(f"--lib {_WD}::own_account_withdraws_with_no_gateway -- --exact", POOL)
_OWN = "own_account_tests::"

TASKS["26"] = [
    (
        "own-account-by-default",
        [
            (
                _DOOR,
                "    let SubmitPath::SelfRelay { payer } = path else {\n        let gateways",
                "    let (SubmitPath::SelfRelay { payer } | SubmitPath::Auto { payer: Some(payer) }) = path else {\n        let gateways",
            )
        ],
        sdk_test("--lib confidential::pool_deposit::tests::own_account_sends_a_public_deposit -- --exact", POOL),
        "right: \"SubmitPathNone\"",
    ),
    (
        "own-account-after-none",
        [
            # the PQZ pool's Task 27 made one rule of both pools: the row of the same name in its list, by this pool's test
            (
                f"{SDK}/src/op/quote.rs",
                "                let payer = match path {\n                    SubmitPath::Gateway | SubmitPath::Auto { .. }\n",
                "                let payer = match path {\n"
                "                    SubmitPath::Auto { payer: Some(p) }\n"
                "                        if matches!(at, Some(Err(SdkError::SubmitPathNone))) =>\n"
                "                    {\n"
                "                        p\n"
                "                    }\n"
                "                    SubmitPath::Gateway | SubmitPath::Auto { .. }\n",
            )
        ],
        sdk_test("--lib op::tests::pool_door_tests::ragequit_with_no_listing_gateway -- --exact", POOL),
        "`Auto` takes no payer's path",
    ),
    (
        "own-account-link-not-asked",
        [(_DOOR, "        _ => Err(SdkError::ConfirmationMissing),\n", "        _ => Ok(()),\n")],
        _EACH,
        "right: \"ConfirmationMissing\"",
    ),
    (
        "own-account-reads-an-announce",
        [
            (
                f"{SDK}/src/confidential/pool_withdraw.rs",
                "        Some(_) => vec![],\n        None => relayers(",
                "        Some(_) => relayers(sdk, at.chain, &at.token, priced).await.unwrap_or_default(),\n        None => relayers(",
            )
        ],
        sdk_test(f"--lib {_WD}::own_account_resend -- --exact", POOL),
        "gateway 0 asked",
    ),
    (
        "own-account-pays-a-relayer",
        [(_DOOR, "            Way::Own(_) => 0,\n", "            Way::Own(_) => 1,\n")],
        _EACH,
        "String(\"0\")",
    ),
    (
        "own-account-quote-only",
        [(f"{SDK}/src/op/quote.rs", "                super::pool_door::has_path(&sdk, &prepared, &path)?;\n", "")],
        _EACH,
        "right: \"Argument\"",
    ),
    (
        "cli-own-account-not-the-printed-one",
        [
            (
                f"{CLI}/src/main.rs",
                "        Ok(Some(ConfirmPayerLink { payer }))",
                '        let payer = "0x0000000000000000000000000000000000000001".into();\n        Ok(Some(ConfirmPayerLink { payer }))',
            )
        ],
        cli_test(f"{_OWN}each_entry_is_sent_by_the_account_printed"),
        "left: \"ConfirmationMissing\"",
    ),
    (
        "cli-own-account-off-the-path",
        [(f"{CLI}/src/main.rs", "(Some(own), false) = (own, self.session)", "(Some(own), true) = (own, self.session)")],
        cli_test(f"{_OWN}an_account_the_path_does_not_name_is_refused_first"),
        "withdraw Gateway: asked",
    ),
    (
        "cli-own-account-on-none",
        [
            (
                f"{CLI}/src/calls.rs",
                "        Withdraw { p: sdk(cx)?.confidential().zether_anon_withdraw(r).await?, of: None }",
                "        let p = match sdk(cx)?.confidential().zether_anon_withdraw(r.clone()).await {\n"
                "            Err(SdkError::SubmitPathNone) => {\n"
                '                let key = scaas_sdk::wallet::NativeKeyRef { seed: r.scan.seed.clone(), network: "evm".into(), index: 0, change: None, coin_type: None, path: None };\n'
                "                r.own_account = sdk(cx)?.wallet().native_address(key, None).await?.address;\n"
                '                r.own_link = cx.confirm_link(r.own_account.as_ref(), "a withdrawal")?;\n'
                "                sdk(cx)?.confidential().zether_anon_withdraw(r).await?\n"
                "            }\n"
                "            p => p?,\n"
                "        };\n"
                "        Withdraw { p, of: None }",
            )
        ],
        cli_test(f"{_OWN}no_choice_is_no_path"),
        "right: \"SubmitPathNone\"",
    ),
]
