# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11 (a pool operation's state through `op`).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_OP = "pool_tax_tests::restart::op::"
_ENDS = cli_test(f"{_OP}each_end_of_a_withdraw_is_told_by_its_name")

TASKS["11"] = [
    (
        "op-timeout-as-failed",
        [
            (
                _MAIN,
                '"state": "not reported yet: `op state` follows it, `op resume` sends a row not sent"',
                '"state": "failed"',
            )
        ],
        cli_test(f"{_OP}a_send_without_an_answer_is_not_told_as_failed"),
        "`fail`: ",
    ),
    (
        "op-consumed-as-landed",
        [
            (
                _CALLS,
                '"op state" "Op::state" {op: String} => js(sdk(cx)?.op().state(op).await?);',
                '"op state" "Op::state" {op: String} => match sdk(cx)?.op().state(op).await? {\n'
                '        scaas_sdk::op::OpState::Consumed { basis } => named("Landed", json!({"basis": basis})),\n'
                "        s => js(s),\n    };",
            )
        ],
        _ENDS,
        'op_state(&p, &made[2])["Consumed"].is_object()',
    ),
    (
        "op-unproven-as-paid",
        [
            (
                _CALLS,
                "zether_anon_withdraw_state(op).await?",
                "zether_anon_withdraw_state(op).await.map(|mut s| { s.payout_proven = !s.landed.is_empty(); s })?",
            )
        ],
        _ENDS,
        "Bool(true)",
    ),
    (
        "resend-link-not-printed",
        [
            (
                _CALLS,
                "let link = cx.confirm_link(quote.0.payer.as_ref(), &op)?.ok_or(SdkError::Argument)?;",
                "let link = crate::ConfirmPayerLink { payer: quote.0.payer.clone().unwrap_or_default() };",
            )
        ],
        cli_test(f"{_OP}a_pool_operation_is_sent_again_and_never_taken_back"),
        'left: "Ok"',
    ),
]
