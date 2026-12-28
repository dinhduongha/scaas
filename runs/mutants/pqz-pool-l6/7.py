# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (the withdraws). `owed-exit-taken-unasked` has no row of its own: an exit is another carrier, which only the request names; the
# test counts the posts at that state. The own account's rows are Task 29's. The shared prompts' rows (`rebuild-fee-not-asked`, `rebuild-n-says-nothing-sent`,
# ) are here for this pool's own tests.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_WD = "pqz_withdraw_tests::"
_ASKED = cli_test(f"{_WD}each_attempt_of_a_pqz_withdraw_is_asked")
_CHANGE = cli_test(f"{_WD}a_chosen_pqz_change_is_the_users_to_revise")

TASKS["7"] = [
    (
        "own-account-taken-unasked",
        [(_MAIN, "    ok.then_some(())\n        .ok_or_else(|| Fail::cli(\"Argument\", \"`by`", "    Some(ok)\n        .map(|_| ())\n        .ok_or_else(|| Fail::cli(\"Argument\", \"`by`")],
        cli_test(f"{_WD}a_pqz_spend_goes_by_a_relayer_alone"),
        "left: ",
    ),
    (
        "rebuild-fee-not-asked",
        [
            (
                _MAIN,
                'let asked = self.ask(shown, "this next attempt was not signed or sent");',
                "let asked = print_out(&self.g, &shown);",
            )
        ],
        _ASKED,
        'left: "Ok"',
    ),
    (
        "rebuild-n-says-nothing-sent",
        [(_MAIN, '"this next attempt was not signed or sent"', '"nothing was signed or sent"')],
        _ASKED,
        "nothing was signed or sent",
    ),
    (
        "cli-drops-chosen-change",
        [
            (
                _CALLS,
                "pqz_anon_withdraw(r).await?, of: None",
                "pqz_anon_withdraw(PqzAnonWithdraw { change: None, ..r }).await?, of: None",
            )
        ],
        _CHANGE,
        "91 + 2 leaves 7",
    ),
    (
        "dead-guidance-names-the-other-pool",
        [
            (
                _MAIN,
                '                    next: "a new withdraw: `confidential pqz-anon-withdraw`",\n',
                '                    next: "a new withdraw: `confidential zether-anon-withdraw`",\n',
            )
        ],
        _CHANGE,
        "zether-anon-withdraw",
    ),
    (
        "next-on-argument-proposes-a-change",
        [
            (
                _CALLS,
                "Withdraw { p: sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), by).await?, of: Some(op) }",
                "match sdk(cx)?.confidential().pqz_anon_withdraw_next(op.clone(), by).await {\n"
                "            Ok(p) => Withdraw { p, of: Some(op) },\n"
                "            Err(_) => crate::revise(cx, op, Some(\"4\".into()), None, None).await?,\n        }",
            )
        ],
        _CHANGE,
        "left: ",
    ),
    (
        "owed-state-as-error",
        [
            (
                _CALLS,
                "sdk(cx)?.confidential().pqz_anon_withdraw_owed(req, nullifier, by, valid_blocks).await?\n",
                "match sdk(cx)?.confidential().pqz_anon_withdraw_owed(req, nullifier, by, valid_blocks).await? {\n"
                "            PqzAnonOwed::FeeBelowEveryQuote { .. } => return Err(SdkError::FeeAboveCap.into()),\n"
                "            s => s,\n        }\n",
            )
        ],
        cli_test(f"{_WD}what_a_pqz_spend_owes_is_one_transaction_a_command"),
        "FeeAboveCap",
    ),
    (
        "refused-relayer-free-at-once",
        [
            (
                f"{SDK}/src/confidential/pqz_pool/relay.rs",
                "t.end == End::Live && (",
                "t.end == End::Live && t.job != Job::Refused && (",
            )
        ],
        cli_test("pqz_withdraw_tests::each_attempt_of_a_pqz_withdraw_is_asked"),
        'right: "NoFreeRelayer"',
    ),
]
