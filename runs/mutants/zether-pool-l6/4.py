# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the pool's reading commands).
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"
_READ = "    fn put(mut self, mut v: Value, dropped: &[u32], older: bool) -> Value {\n"
_WAITS = cli_test("read_tests::a_line_that_does_not_read_waits_and_says_no_more")
_ASP = cli_test("read_tests::an_asp_list_file_is_refused_alone")
_WORDS = cargo_test(
    CLI, "--bin scaas calls::tests::what_is_not_known_is_printed_as_no_number -- --exact", "dev-chain-profiles"
)


def _shown(more):
    return [(_CALLS, _READ, _READ + more)]


def _amounts(when):
    return _shown(
        '        for n in v.pointer_mut("/notes").and_then(Value::as_array_mut).into_iter().flatten() {\n'
        f"            if {when} {{\n"
        '                crate::set(n, "live_value", json!({"Value": {"amount": "0"}}));\n'
        "            }\n"
        "        }\n"
    )


TASKS["4"] = [
    (
        "scan-prints-the-salt",
        [(_CALLS, '    ("confidential zether-anon-scan", false),\n', "")],
        cli_test("every_answer_that_holds_a_salt_has_a_sink"),
        "left: with a sink",
    ),
    (
        "asp-file-unbounded",
        [(_CONFIG, "    match b.len() as u64 > max {\n", "    match false {\n")],
        _ASP,
        "AspListRefused",
    ),
    (
        "asp-bad-file-stops-scan",
        [
            (
                _CALLS,
                'Err(e) => out.refused.push(json!({"file": f, "code": e.code()})),',
                "Err(e) => return Err(e),",
            )
        ],
        _ASP,
        "FileUnreadable",
    ),
    (
        "import-follow-up-read",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().zether_anon_import_opening(req, opening).await?);",
                "{\n"
                "        let c = sdk(cx)?.confidential();\n"
                "        let n = c.zether_anon_import_opening(req.clone(), opening).await?;\n"
                "        c.zether_anon_scan(req).await?;\n"
                "        js(n)\n"
                "    };",
            )
        ],
        cli_test("read_tests::an_import_asks_the_same_whatever_it_took"),
        "assertion `left == right` failed",
    ),
    (
        "notes-unknown-as-zero",
        _amounts('n.get("live_value") == Some(&json!("Unknown"))'),
        _WORDS,
        "all else as the SDK gives it",
    ),
    (
        "waiting-line-as-zero",
        _amounts('n.get("state") == Some(&json!("Waiting"))'),
        _WAITS,
        '"Unknown"',
    ),
    (
        "waiting-line-offers-replay",
        _shown(
            '        if v.pointer("/notes").is_some_and(|n| n.to_string().contains("Waiting")) {\n'
            '            crate::set(&mut v, "waiting", "read it whole with `confidential zether-anon-replay`".into());\n'
            "        }\n"
        ),
        _WAITS,
        "replay: ",
    ),
    (
        "scan-paid-detail-none-as-zero",
        _shown(
            '        for p in v.pointer_mut("/paid").and_then(Value::as_array_mut).into_iter().flatten() {\n'
            '            if p.get("detail").is_some_and(Value::is_null) {\n'
            '                crate::set(p, "detail", json!({"net": "0", "tax": "0", "hidden_fee": "0"}));\n'
            "            }\n"
            "        }\n"
        ),
        _WORDS,
        "all else as the SDK gives it",
    ),
    (
        "custody-check-unverified-as-member",
        [
            (
                _CALLS,
                "        js(sdk(cx)?.confidential().zether_anon_custody_check(req, from.map(|f| f.0)).await?)\n",
                "        let named = req.attestation.member.clone();\n"
                "        let mut c = sdk(cx)?.confidential().zether_anon_custody_check(req, from.map(|f| f.0)).await?;\n"
                "        c.member.get_or_insert(named);\n"
                "        js(c)\n",
            )
        ],
        cli_test("read_tests::a_custody_check_names_a_member_or_none"),
        "no attestation of the version is kept",
    ),
    (
        "custody-approves-unasked",
        [
            (
                _CALLS,
                "Arc<ZetherAnonViewKey>>>} @sign => {\n        if req.approve {",
                "Arc<ZetherAnonViewKey>>>} @sign => {\n        if false {",
            )
        ],
        cli_test("read_tests::a_custody_check_names_a_member_or_none"),
        "NotConfirmed",
    ),
]
