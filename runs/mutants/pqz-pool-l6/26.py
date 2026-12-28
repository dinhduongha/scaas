# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 26 (the tax commands' records and salts). The rows named `pool-tax-` are the pool's own payout (T26-2).
_MAIN = f"{CLI}/src/main.rs"
_CALLS = f"{CLI}/src/calls.rs"
_CONFIG = f"{CLI}/src/config.rs"


def _tax(test):
    return cli_test(f"pqz_tax_tests::{test}")


_FLAG = cli_test("salt_never_in_a_flag")
_PAY = _tax("a_pqz_tax_payment_is_asked_and_its_salt_is_where_it_was_asked_for")
_PAID = _tax("a_paid_pqz_reference_is_refused_until_handed_back")
_ROW = '    ("confidential prepare-pqz-tax-payment", &["pay"]),\n'
_BUILD = "(r: PqzTaxPayment) @op => sdk(cx)?.confidential().prepare_pqz_tax_payment(r).await?;\n"
_SENT = "(r: PqzTaxSentRequest) => js(sdk(cx)?.confidential().pqz_tax_sent(r).await?);\n"

TASKS["26"] = [
    (
        "pqz-tax-inline-salt-taken",
        [(_CALLS, _ROW, "")],
        _FLAG,
        "prepare-pqz-tax-payment --pay, inline:",
    ),
    (
        "wallet-meta-inline-salt-taken",
        [(_CALLS, '    ("wallet prepare-pay", &["meta"]),\n', "")],
        _FLAG,
        "wallet prepare-pay --meta, inline:",
    ),
    (
        "review-prints-the-salt",
        [(_MAIN, "Sink::Bare => Ok(without_salt(v)),", "Sink::Bare => Ok(v),")],
        _tax("a_prepared_pqz_payment_shows_its_salt_by_name_alone"),
        "has a salt",
    ),
    (
        "confirm-prints-the-salt",
        [(_MAIN, "without_salt(review(&p.review()))", "review(&p.review())")],
        _PAY,
        "the confirm shows the salt",
    ),
    (
        "review-salt-in-json",
        [
            (
                _MAIN,
                "            Sink::File(f) => written(&f, &whole)?,\n",
                "            Sink::File(f) => {\n                written(&f, &whole)?;\n                print_out(&cx.g, &whole)?\n            }\n",
            )
        ],
        _PAY,
        "the salt is shown",
    ),
    (
        "salt-lost-without-a-word",
        [(_MAIN, "            Sink::File(f) => written(&f, &whole)?,\n", "            Sink::File(_) => {}\n")],
        _PAY,
        "NotFound",
    ),
    (
        "tax-sent-from-defaulted",
        [
            (
                _CALLS,
                _SENT,
                "{signer: KeyRef, chain: String, token: String, from: Option<u64>} => {\n"
                "        let r = PqzTaxSentRequest { signer, chain, token, from: from.unwrap_or_default() };\n"
                "        js(sdk(cx)?.confidential().pqz_tax_sent(r).await?)\n    };\n",
            )
        ],
        _tax("a_pqz_payers_list_over_two_pages"),
        "no count is defaulted",
    ),
    (
        "tax-paid-confirmed-by-the-cli",
        [
            (
                _CALLS,
                _BUILD,
                "(r: PqzTaxPayment) @op => {\n"
                "        let mut r = r;\n"
                "        r.paid_confirmed = sdk(cx)?.confidential().pqz_tax_fit(r.clone()).await?.paid;\n"
                "        sdk(cx)?.confidential().prepare_pqz_tax_payment(r).await?\n    };\n",
            )
        ],
        _PAID,
        'right: "PayIdPaid"',
    ),
]

_POOL = cli_test("pqz_anon_tax_tests::a_taxed_pool_payment_is_asked_whole_before_step_a")
_ASK = "        cx.ask(crate::without_salt(crate::tax_shown(&r)), no)?;\n"
_ONE = '            cx.ask(json!({"one_deposit": "this payment shows, or may show, which deposit paid"}), no)?;\n'
_REVIEW = "crate::tax_review(sdk(cx)?.confidential().pqz_anon_tax_review(req).await?)"

TASKS["26"] += [
    ("pool-tax-step-a-before-its-word", [(_CALLS, _ASK, "")], _POOL, "nothing asked"),
    ("pool-tax-deposit-not-asked", [(_CALLS, _ONE, "")], _POOL, "built before its word"),
    (
        "pool-tax-confirm-prints-the-salt",
        [(_CALLS, _ASK, "        cx.ask(crate::tax_shown(&r), no)?;\n")],
        _POOL,
        "the salt is shown",
    ),
    (
        "pool-tax-paid-confirmed-by-the-cli",
        [
            (
                _CALLS,
                _REVIEW,
                "let c = sdk(cx)?.confidential();\n"
                "        let r = match c.pqz_anon_tax_review(req.clone()).await {\n"
                "            Err(SdkError::PayIdPaid(ops)) => {\n"
                "                req.paid_confirmed = ops;\n"
                "                c.pqz_anon_tax_review(req).await?\n"
                "            }\n"
                "            r => r?,\n"
                "        };\n"
                "        crate::tax_review(r)",
            )
        ],
        _POOL,
        'right: "PayIdPaid"',
    ),
]
