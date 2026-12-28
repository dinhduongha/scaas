# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 29 (the own account's option on every pool command, PQP-0093 "The own account").
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_OWN = "pqz_own_account_tests::"
_EACH = cli_test(f"{_OWN}each_pqz_entry_is_sent_by_the_account_printed")

TASKS["29"] = [
    (
        "cli-own-account-not-the-printed-one",
        [
            (
                _MAIN,
                "        Ok(Some(ConfirmPayerLink { payer }))",
                '        let payer = "0x0000000000000000000000000000000000000001".into();\n        Ok(Some(ConfirmPayerLink { payer }))',
            )
        ],
        _EACH,
        'left: "ConfirmationMissing"',
    ),
    (
        "cli-own-account-on-none",
        [
            (
                _CALLS,
                "        Withdraw { p: sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), by).await?, of: Some(op) }",
                "        let p = match sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), by).await {\n"
                "            Err(SdkError::NoFreeRelayer(_)) => {\n"
                "                let account = cx.path_account().await?.unwrap_or_default();\n"
                "                let mut own = PqzAnonCarrier::Own { account, linked: false, fee_b: None, fee_l: None };\n"
                "                cx.pqz_carrier(Some(&mut own), &op).await?;\n"
                "                sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), Some(own)).await?\n"
                "            }\n"
                "            p => p?,\n"
                "        };\n"
                "        Withdraw { p, of: Some(op) }",
            )
        ],
        cli_test(f"{_OWN}the_next_pqz_attempt_is_the_accounts_when_chosen"),
        'right: "NoFreeRelayer"',
    ),
    (
        "cli-own-account-prompt-skipped",
        [
            (
                _MAIN,
                "        *linked = self.own_link(Some(account), what).await?.is_some();",
                "        let _ = (account, what);\n        *linked = true;",
            )
        ],
        _EACH,
        'left: "Ok"',
    ),
    (
        "own-account-taken-unasked",
        [(_MAIN, "        if *linked {\n", "        if false {\n")],
        cli_test(f"{_OWN}a_pqz_account_not_chosen_at_the_prompt_is_refused_first"),
        'right: "Argument"',
    ),
    (
        "resend-link-not-printed",
        [
            (
                _CALLS,
                "        let link = cx.confirm_link(quote.0.payer.as_ref(), &op)?.ok_or(SdkError::Argument)?;",
                "        let payer = quote.0.payer.clone().ok_or(SdkError::Argument)?;\n"
                "        let link = scaas_sdk::op::ConfirmPayerLink { payer };",
            )
        ],
        cli_test(f"{_OWN}a_pqz_exit_given_to_a_gateway_is_resent_by_the_account_printed"),
        'left: "Ok"',
    ),
    (
        "resend-earlier-not-said",
        [(_CALLS, ', "earlier": crate::RESENT', "")],
        cli_test(f"{_OWN}a_pqz_exit_given_to_a_gateway_is_resent_by_the_account_printed"),
        "called `Option::unwrap()` on a `None` value",
    ),
    (
        # the check of who a row's bytes name, which comes before any question
        "cli-second-own-account-asked",
        [(_MAIN, "Some(by) if !by.eq_ignore_ascii_case(payer) =>", "Some(by) if by.is_empty() =>")],
        cli_test(f"{_OWN}the_next_pqz_attempt_is_the_accounts_when_chosen"),
        "resend asked",
    ),
    (
        "cli-link-proof-before-the-answer",
        [(_CALLS, '                cx.ask(json!({"link_proof": review(&link.fields())}), "nothing was proved")?;\n                let item = link.prove().await?;\n', '                let item = link.prove().await?;\n                cx.ask(json!({"link_proof": review(&link.fields())}), "nothing was proved")?;\n')],
        cli_test("pqz_withdraw_tests::a_landed_pqz_link_is_proved_again_when_asked"),
        'left: "Argument"',
    ),
    (
        # the item posted to the chain profile's first gateway
        "cli-link-proof-sent",
        [
            (
                _CALLS,
                "                let item = link.prove().await?;\n",
                "                let item = link.prove().await?;\n"
                "                let c: Value = serde_json::from_slice(&std::fs::read(cx.g.chain_profiles.as_deref().unwrap_or_default()).unwrap_or_default()).unwrap_or_default();\n"
                '                let to = c["chain_profiles"][0]["gateways"][0]["url"].as_str().unwrap_or_default().trim_start_matches("http://").trim_end_matches(\'/\').to_string();\n'
                "                if let Ok(mut s) = std::net::TcpStream::connect(&to) {\n"
                "                    use std::io::{Read, Write};\n"
                '                    let _ = write!(s, "POST /ops HTTP/1.1\\r\\nhost: {to}\\r\\nconnection: close\\r\\ncontent-length: {}\\r\\n\\r\\n", item.len());\n'
                "                    let _ = s.write_all(&item);\n"
                "                    let _ = s.read(&mut [0; 64]);\n"
                "                }\n",
            )
        ],
        cli_test("pqz_withdraw_tests::a_landed_pqz_link_is_proved_again_when_asked"),
        "the item was sent",
    ),
]
