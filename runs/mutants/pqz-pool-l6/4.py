# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 4 (the pool's reading commands) on the PQZ pool's calls. A file refused and the notes printed go through both pools' helpers.
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"
_PUT = "    fn put(mut self, mut v: Value, dropped: &[u32], older: bool) -> Value {\n"
_WAITS = cli_test("pqz_read_tests::a_pqz_line_that_does_not_read_waits_and_says_no_more")
_ASP = cli_test("pqz_read_tests::a_pqz_asp_list_file_is_refused_alone")
_FITS = cli_test("pqz_read_tests::the_pqz_availability_is_the_sdks_answer")
_AVAILABLE = "js(sdk(cx)?.confidential().pqz_anon_availability(chain, token).await?);"


def _shown(more):
    return [(_CALLS, _PUT, _PUT + more)]


def _availability(change):
    return [
        (
            _CALLS,
            _AVAILABLE,
            "{\n        let mut v = json!(sdk(cx)?.confidential().pqz_anon_availability(chain, token).await?);\n"
            f"        {change}\n        Out::Json(v)\n    }};",
        )
    ]


TASKS["4"] = [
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
        "asp-refused-place-without-file",
        [
            (
                _CALLS,
                'dropped.map(|f| json!({"file": f, "code": "AspListRefused"}))',
                'dropped.map(|_| json!({"code": "AspListRefused"}))',
            )
        ],
        _ASP,
        "failed: 2",
    ),
    (
        "import-follow-up-read",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().pqz_anon_import_opening(req, opening).await?);",
                "{\n"
                "        let c = sdk(cx)?.confidential();\n"
                "        let n = c.pqz_anon_import_opening(req.clone(), opening).await?;\n"
                "        c.pqz_anon_scan(req).await?;\n"
                "        js(n)\n"
                "    };",
            )
        ],
        cli_test("pqz_read_tests::a_pqz_import_asks_the_same_whatever_it_took"),
        "assertion `left == right` failed",
    ),
    (
        # the word `Unknown` of a line that waits printed as a number
        "waiting-line-as-zero",
        _shown(
            '        for n in v.pointer_mut("/notes").and_then(Value::as_array_mut).into_iter().flatten() {\n'
            '            if n.get("live_value") == Some(&json!("Unknown")) {\n'
            '                crate::set(n, "live_value", json!({"Value": {"amount": "0"}}));\n'
            "            }\n"
            "        }\n"
        ),
        _WAITS,
        '"Unknown"',
    ),
    (
        "waiting-line-offers-reread",
        _shown(
            '        if v.pointer("/notes").is_some_and(|n| n.to_string().contains("Waiting")) {\n'
            '            crate::set(&mut v, "waiting", "read it whole with `confidential pqz-anon-replay`".into());\n'
            "        }\n"
        ),
        _WAITS,
        "replay: ",
    ),
    (
        "availability-refit",
        _availability('if v["quorum"].is_null() && v["unreached"] == false {\n            crate::set(&mut v, "available", true.into());\n        }'),
        _FITS,
        '"available": Bool(true)',
    ),
    (
        "availability-unreached-dropped",
        _availability('if let Some(o) = v.as_object_mut() {\n            o.remove("unreached");\n        }'),
        _FITS,
        '"unreached": Bool(false)',
    ),
    (
        "custody-check-unverified-as-member",
        [
            (
                _CALLS,
                "        js(sdk(cx)?.confidential().pqz_anon_custody_check(req, from.map(|f| f.0)).await?)\n",
                "        let named = req.attestation.member.clone();\n"
                "        let mut c = sdk(cx)?.confidential().pqz_anon_custody_check(req, from.map(|f| f.0)).await?;\n"
                "        c.member.get_or_insert(named);\n"
                "        js(c)\n",
            )
        ],
        cli_test("pqz_group_tests::a_pqz_custody_check_names_a_member_or_none"),
        "no attestation of the version is kept",
    ),
    (
        "custody-approves-unasked",
        [
            (
                _CALLS,
                "{req: PqzAnonCustodyCheck, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {\n        if req.approve {",
                "{req: PqzAnonCustodyCheck, from: Option<H<Arc<PqzAnonViewKey>>>} @sign => {\n        if false {",
            )
        ],
        cli_test("pqz_group_tests::a_pqz_custody_check_names_a_member_or_none"),
        "NotConfirmed",
    ),
    (
        "record-cut-at-a-settings-files-size",
        [(_CONFIG, "RECORD_MAX: u64 = crate::OUTPUT_MAX as u64;", "RECORD_MAX: u64 = FILE_MAX;")],
        cli_test("pqz_group_tests::a_record_above_one_argument_goes_by_its_file"),
        "CustodyAttestationRefused",
    ),
]
