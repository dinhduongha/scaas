# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 8 (the ragequit). The resend's and the custody attestation's rows come with their commands (Tasks 21, 20).
_CALLS = f"{CLI}/src/calls.rs"
_EXIT = "pqz_exit_tests::"
_TWO = cli_test(f"{_EXIT}a_cooperative_pqz_exit_proves_the_terms_it_shows")

TASKS["8"] = [
    (
        "ragequit-hidden-refused-goes-public",
        [
            (
                _CALLS,
                "sdk(cx)?.confidential().pqz_anon_ragequit(r).await?",
                "match sdk(cx)?.confidential().pqz_anon_ragequit(r.clone()).await {\n"
                "            Err(_) if r.hidden => sdk(cx)?.confidential().pqz_anon_ragequit(PqzAnonRagequit { hidden: false, ..r }).await?,\n"
                "            p => p?,\n        }",
            )
        ],
        cli_test(f"{_EXIT}a_pqz_exit_is_asked_and_a_refused_one_starts_no_other"),
        "GasAboveTxCap",
    ),
    (
        "ragequit-prove-no-confirm",
        [
            (
                _CALLS,
                '        cx.ask(json!({"cooperative_exit": r.note,',
                '        crate::print_out(&cx.g, &json!({"cooperative_exit": r.note,',
            ),
            (_CALLS, '"valid_blocks": r.valid_blocks}), "nothing was proved")?;', '"valid_blocks": r.valid_blocks}))?;'),
        ],
        _TWO,
        "NotConfirmed",
    ),
    (
        "ragequit-prove-terms-not-the-printed",
        [(_CALLS, '"depositor": r.confirmed.depositor, "value": r.confirmed.value, "valid_blocks"', '"depositor": r.scan.ua, "value": r.confirmed.value, "valid_blocks"')],
        _TWO,
        "left: ",
    ),
]
