# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 21 (the taxed payment from the pool).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_TAX = "pool_tax_tests::"
_WORD = cli_test(f"{_TAX}a_taxed_payment_is_built_on_the_words_of_its_review")

TASKS["21"] = [
    (
        "tax-pay-refused-list-unnamed",
        [(_CALLS, "        files.told(cx)?;\n", "        let _ = files;\n")],
        cli_test(f"{_TAX}a_refused_asp_list_of_a_payment_is_named_first"),
        'right: Array [Object {"code": String("FileUnreadable")',
    ),
    (
        "pooltax-pay-fetches-the-word",
        [
            (
                _CALLS,
                "Withdraw { p: sdk(cx)?.confidential().zether_anon_tax_pay(req, confirm).await?, of: None }",
                "let _ = confirm;\n"
                "        let confirm = sdk(cx)?.confidential().zether_anon_tax_review(req.clone(), None).await?.confirm;\n"
                "        Withdraw { p: sdk(cx)?.confidential().zether_anon_tax_pay(req, confirm).await?, of: None }",
            )
        ],
        _WORD,
        "right: \"TaxReadUnconfirmed\"",
    ),
    # `pooltax-next-calls-the-build`: impossible by type, the next attempt's command takes an operation id, never a payment's request.
    (
        "pooltax-link-not-printed",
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
        cli_test(f"{_TAX}a_taxed_payment_of_ones_own_account_names_its_payer"),
        "right: \"NotConfirmed\"",
    ),
    (
        "pooltax-review-prints-the-salt",
        [(_CALLS, '    ("confidential zether-anon-tax-review", false),\n', "")],
        _WORD,
        "pool_tax_tests.rs",
    ),
]
