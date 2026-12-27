# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (the ragequit, the resend, the custody attestation).
_CALLS = f"{CLI}/src/calls.rs"
_EXIT = "exit_tests::"

TASKS["8"] = [
    (
        "ragequit-prove-no-confirm",
        [
            (
                _CALLS,
                '        cx.ask(json!({"ragequit": r.note,',
                '        crate::print_out(&cx.g, &json!({"ragequit": r.note,',
            ),
            (_CALLS, '"valid_until_block": r.valid_until_block}), "nothing was proved")?;', '"valid_until_block": r.valid_until_block}))?;'),
        ],
        cli_test(f"{_EXIT}a_cooperative_exit_takes_two_processes"),
        "NotConfirmed",
    ),
    (
        "custody-attest-signs-before-the-answer",
        [
            (
                _CALLS,
                "zether_anon_custody_attest(req.clone(), from.clone()).await?.shown;\n",
                "zether_anon_custody_attest(req.clone(), from.clone()).await?.shown;\n"
                "        req.confirmed = Some(shown.clone());\n"
                "        let made = sdk(cx)?.confidential().zether_anon_custody_attest(req.clone(), from.clone()).await?;\n"
                "        crate::print_out(&cx.g, &serde_json::to_value(made.attestation).unwrap_or_default())?;\n",
            )
        ],
        cli_test(f"{_EXIT}an_attestation_shows_the_record_and_asks"),
        "signed before the answer",
    ),
    (
        "ragequit-value-from-the-scan",
        [
            (
                f"{SDK}/src/confidential/pool_ragequit.rs",
                '        let shown = json!({"depositor": hex(&depositor), "value": value});\n        for (opening, _) in live.openings {\n',
                '        let _ = value;\n        for (opening, v) in live.openings {\n'
                '            let shown = json!({"depositor": hex(&depositor), "value": v});\n',
            )
        ],
        sdk_test("--lib confidential::pool_ragequit::tests::a_ragequit_of_another_value_proves_nothing -- --exact", POOL),
        'right: "Argument"',
    ),
]
