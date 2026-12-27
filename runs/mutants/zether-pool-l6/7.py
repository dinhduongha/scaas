# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (the withdraws).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_WD = "withdraw_tests::"
_CHANGE = cli_test(f"{_WD}a_chosen_change_is_the_users_to_revise")
_LINK = cli_test(f"{_WD}a_self_relay_is_asked_by_its_link")

TASKS["7"] = [
    (
        "hidden-change-off-the-process-list",
        [(_CALLS, '("confidential zether-anon-withdraw", &["change"]),', '("confidential zether-anon-withdraw", &[]),')],
        cli_test("amount_flags_name_the_process_list"),
        "zether_anon_withdraw",
    ),
    (
        "self-relay-link-not-printed",
        [
            (
                _MAIN,
                '        self.ask(\n            json!({"sends": what, "payer": payer,',
                '        let _ = (\n            json!({"sends": what, "payer": payer,',
            ),
            (
                _MAIN,
                '            "it was not signed or sent",\n        )?;',
                '            "it was not signed or sent",\n        );',
            ),
        ],
        _LINK,
        "no link shown",
    ),
    (
        "linked-payer-not-the-printed-one",
        [(_MAIN, '"payer": payer,\n', '"payer": "0x0000000000000000000000000000000000000000",\n')],
        _LINK,
        "left: (\"NotConfirmed\"",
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
        cli_test(f"{_WD}each_attempt_of_a_withdraw_is_asked"),
        "left: \"Ok\"",
    ),
    (
        "rebuild-n-says-nothing-sent",
        [(_MAIN, '"this next attempt was not signed or sent"', '"nothing was signed or sent"')],
        cli_test(f"{_WD}each_attempt_of_a_withdraw_is_asked"),
        "nothing was signed or sent",
    ),
    (
        "cli-drops-chosen-change",
        [
            (
                _CALLS,
                "zether_anon_withdraw(r).await?, of: None",
                "zether_anon_withdraw(ZetherAnonWithdraw { change: None, ..r }).await?, of: None",
            )
        ],
        _CHANGE,
        "91 + 2 leaves 7",
    ),
    (
        "cli-revise-drops-the-revision",
        [(_CALLS, "crate::revise(cx, op, change, payout, own_account).await?", "crate::revise(cx, op, change.and(None), payout, own_account).await?")],
        _CHANGE,
        "left: \"Argument\"",
    ),
    (
        "cli-guidance-on-every-argument",
        [(_MAIN, "                if s.dead {", "                if s.dead || !s.attempts.is_empty() {")],
        cli_test(f"{_WD}a_revision_names_its_operation_and_its_way_on"),
        "right: false",
    ),
    # `cli-revise-starts-a-new-withdraw`: impossible by type, `op revise` takes an operation id and figures, never a withdraw's request.
    # `cli-revise-after-dead-starts-a-withdraw`: impossible by type, for the same reason.
    (
        "next-on-argument-proposes-a-change",
        [
            (
                _CALLS,
                "Withdraw { p: sdk(cx)?.confidential().zether_anon_withdraw_next(op.clone(), own_account, link).await?, of: Some(op) }",
                "match sdk(cx)?.confidential().zether_anon_withdraw_next(op.clone(), None, None).await {\n"
                "            Ok(p) => Withdraw { p, of: Some(op) },\n"
                "            Err(_) => crate::revise(cx, op, Some(\"4\".into()), None, own_account).await?,\n        }",
            )
        ],
        _CHANGE,
        "left: ",
    ),
]
