# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The review of the round, area A: a taxed pool payment beside attempts of it from a balance (OPL-0010, 2), what its confirmation shows
# (PPX-0030, PPX-0050), and a resend with a verdict (PQP-0093).
_S = "clients/scaas-sdk/src"
_C = f"{_S}/confidential"
_P = f"{_C}/pqz_pool"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib pqz_pool::{name}", _V)


_REVIEW = _t("tax_pay::tests::pool_tax_review_sees_the_attempts_from_a_balance")
_STEP_B = _t("tax_pay::tests::pool_tax_step_b_waits_for_a_payment_from_a_balance")
_NAMES = _t("tax_pay::tests::pool_tax_step_b_names_a_payment_from_a_balance")
_RAISE = _t("tax_pay::tests::pool_tax_announced_raise_of_the_least_amount_is_shown")

TASKS["ra"] = [
    (
        "tax-review-blind-to-a-live-balance",
        [
            (
                f"{_P}/tax_pay.rs",
                "        return Err(SdkError::PaymentNonceSpent);\n    }\n    if before.balance_open(&slot.name) {",
                "        return Err(SdkError::PaymentNonceSpent);\n    }\n    if before.balance_open(\"\") {",
            )
        ],
        _REVIEW,
        f"sent until {1 << 40}",
    ),
    (
        "tax-review-blind-to-a-spent-nonce",
        [(f"{_P}/tax_pay.rs", "if before.all.spent() {", "if before.all.spent() && before.rows.is_empty() {")],
        _REVIEW,
        "consumed until",
    ),
    (
        "tax-review-held-by-an-expired-balance",
        [
            (
                f"{_C}/pqz_tax.rs",
                "own.any(|x| x.pqz_pool.is_none() && x.may_land())",
                "own.any(|x| x.pqz_pool.is_none())",
            )
        ],
        _REVIEW,
        "sent until 1\n",
    ),
    (
        "taxed-step-b-beside-a-live-balance",
        [
            (
                f"{_P}/tax_pay.rs",
                "for its end\n    if before.balance_open(&slot.name) {",
                "for its end\n    if before.balance_open(\"\") {",
            )
        ],
        _STEP_B,
        "untaxed: false",
    ),
    (
        "untaxed-step-b-beside-a-live-balance",
        [
            (
                f"{_P}/tax_pay.rs",
                "            balance_open: before.balance_open(&slot.name),",
                "            balance_open: before.balance_open(\"\"),",
            )
        ],
        _STEP_B,
        "untaxed: true",
    ),
    (
        "taxed-step-b-silent-after-a-balance",
        [(f"{_P}/tax_pay.rs", "let same = same && twice.is_none();", "let same = same || twice.is_some();")],
        _NAMES,
        "taxed, consumed",
    ),
    (
        "untaxed-step-b-silent-after-a-balance",
        [(f"{_P}/owed.rs", "        review.extend(twice);", "        review.extend(twice.filter(|_| unknown));")],
        _NAMES,
        "untaxed, consumed",
    ),
    (
        "tax-announced-raise-dropped",
        [(f"{_C}/tax_read.rs", "(min.eta > now).then_some(", "(min.eta > now && min.version == 0).then_some(")],
        _RAISE,
        "assertion `left == right` failed: at",
    ),
    (
        "tax-raise-in-force-as-announced",
        [(f"{_C}/tax_read.rs", "(min.eta > now).then_some(", "(min.eta > 0).then_some(")],
        _RAISE,
        "assertion `left == right` failed: at",
    ),
    (
        "tax-hidden-fee-share-of-the-net",
        [(f"{_P}/tax_pay.rs", "u128::from(s.total).max(1)", "u128::from(s.net).max(1)")],
        _t("tax_pay::tests::pool_tax_hidden_fee_is_shown_as_a_share"),
        "3 of 113",
    ),
    (
        "tax-step-b-again-at-the-default-threshold",
        [(f"{_P}/tax_pay.rs", "let few = least.unwrap_or(FEW);", "let few = least.map_or(FEW, |_| FEW);")],
        _t("tax_pay::tests::pool_tax_step_b_shown_again_keeps_the_threshold"),
        "Some(2)",
    ),
    (
        # an entry built for the own account, with a verdict beside it
        "resend-verdict-skips-the-door",
        [
            (
                f"{_S}/op/submit.rs",
                "if matches!(quote.path, SubmitPath::Gateway) && !row.op_json.is_null() {",
                "if matches!(quote.path, SubmitPath::Gateway) && !row.op_json.is_null() && row.verdict.is_none() {",
            )
        ],
        _t("tries::tests::resend_answers_case_by_case"),
        'right: "Argument"',
    ),
]
