# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 23 (a taxed payment after a restart). The pool's cases are a module of the CLI's own test target.
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"

TASKS["23"] = [
    (
        "restart-nonce-spent-as-not-sent",
        [
            (
                _MAIN,
                'if matches!(f, Fail::Cli("UnknownCommand" | "UnknownFlag", _)) {',
                'if matches!(f, Fail::Cli("UnknownCommand" | "UnknownFlag", _) | Fail::Sdk(SdkError::PaymentNonceSpent)) {',
            )
        ],
        cli_test("a_spent_nonce_is_never_said_to_be_unpaid", "zether_tax"),
        "left: Some(2)",
    ),
    (
        "restart-live-warning-dropped",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().zether_tax_review(payment, reported).await?)",
                "js({ let mut v = sdk(cx)?.confidential().zether_tax_review(payment, reported).await?;"
                ' v.fields.retain(|f| f.name != "warning.live"); v })',
            )
        ],
        cli_test("a_payment_sent_is_not_made_twice", "zether_tax"),
        'right: Some("refused by a relayer and still able to land: ',
    ),
    (
        "restart-replay-detail-as-verified",
        [
            (
                _CALLS,
                "let older = ZetherAnonNoteState::SpendableOlderRoot;\n        let older = notes.notes.iter().any(|n| n.state == older);\n"
                "        self.put(json!(notes),",
                "let older = ZetherAnonNoteState::SpendableOlderRoot;\n        let older = notes.notes.iter().any(|n| n.state == older);\n"
                '        let text = serde_json::to_string(notes).unwrap_or_default().replace("Unverified", "Value");\n'
                "        self.put(serde_json::from_str(&text).unwrap_or(Value::Null),",
            )
        ],
        cli_test("pool_tax_tests::restart::a_payment_landed_is_replayed_after_a_restore"),
        'left: (Object {"Value": Object {"amount": String("500")}}',
    ),
]
