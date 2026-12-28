# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 11 (a pool operation's state through `op`).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_OP = "pqz_op_tests::"
_ENDS = cli_test(f"{_OP}each_end_of_a_pqz_withdraw_is_told_by_its_name")
_STATE = '"op state" "Op::state" {op: String} => js(sdk(cx)?.op().state(op).await?);'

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
        cli_test(f"{_OP}a_pqz_send_without_an_answer_is_not_told_as_failed"),
        "`fail`: ",
    ),
    (
        "op-consumed-as-landed",
        [
            (
                _CALLS,
                _STATE,
                '"op state" "Op::state" {op: String} => match sdk(cx)?.op().state(op).await? {\n'
                '        scaas_sdk::op::OpState::Consumed { basis } => named("Landed", json!({"basis": basis})),\n'
                "        s => js(s),\n    };",
            )
        ],
        _ENDS,
        'v["Consumed"].is_object()',
    ),
    (
        "op-waiting-reason-as-end",
        [
            (
                _CALLS,
                _STATE,
                '"op state" "Op::state" {op: String} => match cx.withdraw_state(op.clone()).await {\n'
                '        Ok(s) if s.dead => named("Expired", json!({})),\n'
                "        _ => js(sdk(cx)?.op().state(op).await?),\n    };",
            )
        ],
        _ENDS,
        "a gateway's word ended it",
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
        cli_test(f"{_OP}a_pqz_operation_is_sent_again_and_never_taken_back"),
        'left: "Argument"',
    ),
]
