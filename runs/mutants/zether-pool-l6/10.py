# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (the issuer's and the ASP's commands).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
TASKS["10"] = [
    (
        "exclude-resign-unseen",
        [
            (
                _MAIN,
                "            cx.confirm_op(&p, &quote).await?;\n            let op = cx.sdk()?.op().submit(p, quote).await?;\n",
                "            cx.confirm_op(&p, &quote).await?;\n"
                "            let op = match cx.sdk()?.op().submit(p.clone(), quote).await {\n"
                "                Err(SdkError::PreparedStale) => {\n"
                "                    let rows = p.review();\n"
                "                    let term = |n: &str| rows.iter().find(|f| f.name == n).map(|f| f.value.clone()).unwrap_or_default();\n"
                "                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);\n"
                "                    let again = scaas_sdk::admin::zether_anon::ZetherAnonExclude {\n"
                "                        key: p.signer(),\n"
                "                        chain: p.chain(),\n"
                '                        token: term("target"),\n'
                '                        label: term("label"),\n'
                '                        reference: term("ref"),\n'
                '                        batch: "7".into(),\n'
                "                        envelope: scaas_sdk::wallet::Envelope {\n"
                "                            valid_until: now.unwrap_or_default().as_secs() + 600,\n"
                "                            mode: 0,\n"
                "                            relayer: None,\n"
                '                            fee: "0".into(),\n'
                "                            fee_recipient: None,\n"
                "                        },\n"
                "                    };\n"
                "                    let next = cx.sdk()?.admin().zether_anon_exclude(again).await?;\n"
                "                    let scaas_sdk::admin::zether_anon::ZetherAnonExclusion::Router(p) = next else {\n"
                "                        return Err(SdkError::PreparedStale.into());\n"
                "                    };\n"
                "                    let quote = cx.sdk()?.op().quote(p.clone(), cx.path()?).await?;\n"
                "                    cx.sdk()?.op().submit(p, quote).await?\n"
                "                }\n"
                "                r => r?,\n"
                "            };\n",
            )
        ],
        cli_test("issuer_tests::a_stale_exclusion_is_reviewed_and_asked_again"),
        'left: "Ok"',
    ),
    (
        "pool-call-without-command",
        [
            (
                _CALLS,
                '    "admin zether-anon-set-asp-root" "Admin::zether_anon_set_asp_root" (r: ZetherAnonSetAspRoot) @op => '
                "sdk(cx)?.admin().zether_anon_set_asp_root(r).await?;\n",
                "",
            )
        ],
        cli_test("one_command_per_sdk_call_both_ways"),
        "SDK calls without a command",
    ),
]
