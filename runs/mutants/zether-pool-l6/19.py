# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19 (the taxed payment from a balance through the CLI).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_BUILT = cli_test("built_on_the_printed_word_alone", "zether_tax")
_SALT = cli_test("salt_only_in_the_sink_asked_for", "zether_tax")
TASKS["19"] = [
    (
        "tax-build-fetches-the-word",
        [
            (
                _CALLS,
                "{payment: ZetherTaxPayment, confirm: String} @op => sdk(cx)?.confidential()"
                ".prepare_zether_tax_payment(payment, confirm).await?;",
                "{payment: ZetherTaxPayment, confirm: Option<String>} @op => {\n"
                "        let _ = confirm;\n"
                "        let v = sdk(cx)?.confidential().zether_tax_review(payment.clone(), None).await?;\n"
                "        sdk(cx)?.confidential().prepare_zether_tax_payment(payment, v.confirm).await?\n    };",
            )
        ],
        _BUILT,
        "no word:",
    ),
    (
        "tax-reported-dropped",
        [(_CALLS, "zether_tax_review(payment, reported)", "zether_tax_review(payment, reported.filter(|_| false))")],
        cli_test("reported_makes_a_read_never_a_value", "zether_tax"),
        "no refusal of the rule",
    ),
    (
        "tax-review-word-not-printed",
        [
            (
                _CALLS,
                "js(sdk(cx)?.confidential().zether_tax_review(payment, reported).await?)",
                "js({ let mut v = sdk(cx)?.confidential().zether_tax_review(payment, reported).await?;"
                " v.confirm = String::new(); v })",
            )
        ],
        _BUILT,
        'right: "NotConfirmed"',
    ),
    (
        "review-prints-the-salt",
        [(_MAIN, "Sink::Bare => Ok(without_salt(v)),", "Sink::Bare => Ok(v),")],
        _SALT,
        'the salt is shown: ["confidential", "zether-tax-review"',
    ),
    (
        "confirm-prints-the-salt",
        [(_MAIN, "if kind == ZETHER_KIND => without_salt(r),", "if kind == ZETHER_KIND => r,")],
        _SALT,
        'the salt is shown: ["confidential", "prepare-zether-tax-payment"',
    ),
    (
        "review-salt-in-json",
        [(_MAIN, 'Ok(json!({ "file": f }))', 'Ok(json!({ "file": f, "answer": v }))')],
        _SALT,
        'the salt is shown: ["confidential", "zether-tax-review"',
    ),
]
