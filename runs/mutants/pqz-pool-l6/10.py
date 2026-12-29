# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 10 (the issuer's, the ASP's and the auditor's commands).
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
        'right: "NotConfirmed"',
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
            (_CALLS, "from_block: u64, accept_token_key_exposure: Option<bool>}", "from_block: Option<u64>, accept_token_key_exposure: Option<bool>}"),
            (
                _CALLS,
                "from_block, accept_token_key_exposure };\n        js(sdk(cx)?.confidential().pqz_anon_audit_scan(",
                "from_block: from_block.unwrap_or(1), accept_token_key_exposure };\n        js(sdk(cx)?.confidential().pqz_anon_audit_scan(",
            ),
        ],
        _AUDIT,
        "no block given",
    ),
    (
        "audit-acceptance-by-default",
        [(_MAIN, "if accept != Some(true) {\n            return Ok(false);", "if accept != Some(true) {\n            return Ok(true);")],
        cli_test(f"{_ISS}an_audit_never_accepts_an_exposed_key_by_itself"),
        'right: "TokenKeyExposureNotAccepted"',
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
    (
        "audit-entry-unread-as-zero",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().pqz_audit_read(r).await?)",
                "let mut v = sdk(cx)?.confidential().pqz_audit_read(r).await?;\n"
                '        v.legs.iter_mut().for_each(|l| _ = l.amount.get_or_insert("0".into()));\n'
                "        js(v)",
            )
        ],
        cli_test(f"{_ISS}an_auditor_reads_a_pqz_entry_by_its_place"),
        "unreadable is not 0",
    ),
    (
        "audit-entry-salt-without-a-sink",
        [(_CALLS, '    ("confidential pqz-audit-read", false),\n', "")],
        cli_test("every_answer_that_holds_a_salt_has_a_sink"),
        "left: with a sink",
    ),
]
