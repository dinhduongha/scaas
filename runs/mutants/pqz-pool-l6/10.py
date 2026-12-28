# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (the issuer's, the ASP's and the auditor's commands). `audit-acceptance-by-default` comes with the acceptance input (Task 24).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_ISS = "pqz_issuer_tests::"
_AUDIT = cli_test(f"{_ISS}an_audit_names_what_it_did_not_read")
_SCAN = "js(sdk(cx)?.confidential().pqz_anon_audit_scan(r).await?)"

TASKS["10"] = [
    (
        "exclude-signed-before-row",
        [
            (
                _CALLS,
                "sdk(cx)?.admin().pqz_anon_exclude(r).await?;",
                "{ let x = sdk(cx)?.admin().pqz_anon_exclude(r).await?;\n"
                "        if let scaas_sdk::admin::exclusion::AnonExclusion::Router(p) = &x {\n"
                "            let quote = cx.sdk()?.op().quote(p.clone(), cx.path()?).await?;\n"
                "            cx.sdk()?.op().submit(p.clone(), quote).await?;\n        }\n        x };",
            )
        ],
        cli_test(f"{_ISS}a_pqz_exclusion_is_shown_and_asked_in_both_forms"),
        "sent without a yes",
    ),
    (
        "audit-unread-as-zero",
        [(_CALLS, _SCAN, _SCAN[:-1].replace("js(", "js(serde_json::from_str::<Value>(&json!(") + ").to_string().replace(\"\\\"Pending\\\"\", \"{\\\"Value\\\":{\\\"amount\\\":\\\"0\\\"}}\"))?)")],
        _AUDIT,
        '"Pending"',
    ),
    (
        "audit-from-block-defaulted",
        [
            (
                _CALLS,
                f"(r: PqzAnonAuditRequest) => {_SCAN}",
                "{signer: KeyRef, chain: String, token: String, from_block: Option<u64>} => {\n"
                "        let r = PqzAnonAuditRequest { signer, chain, token, from_block: from_block.unwrap_or(1) };\n"
                f"        {_SCAN}\n    }}",
            )
        ],
        _AUDIT,
        "no block given",
    ),
    (
        "pool-call-without-command",
        [
            (
                _CALLS,
                '    "admin pqz-anon-post-asp-root" "Admin::pqz_anon_post_asp_root" (r: PqzAnonPostAspRoot) @op => sdk(cx)?.admin().pqz_anon_post_asp_root(r).await?;\n',
                "",
            )
        ],
        cli_test("one_command_per_sdk_call_both_ways"),
        "SDK calls without a command",
    ),
]
