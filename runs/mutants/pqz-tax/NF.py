# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Tasks F1 to F3, the node: a taxed payment's job, its fee decision and its refusals (PTX-0040, PTX-0041)."""

NODE = "scaas-node/src"


def node(test):
    """One node library test, by its name."""
    return f"cd scaas-node && ../scripts/capped cargo test --lib -- {test}"


_RATE = '            + num("args.feeRateLo")? * num("args.minAmt")? / U256::from(1_000_000);'
TASKS["NF"] = [
    (
        "f1-verdict-under-the-plain-id",
        [(f"{NODE}/pqz.rs", "IPqzToken::proofSystemIdTaxCall {}", "IPqzToken::proofSystemIdCall {}")],
        node("tax_verdict_tax_id"),
        "tax_verdict_tax_id",
    ),
    (
        "f1-hex-record-below-args-not-seen",
        [(f"{NODE}/typed.rs", "f.iter().any(|(t, n)| o.get(n).is_some_and(|x| hexed(t, x)))", "false")],
        node("tax_hex_args_refused"),
        "tax_hex_args_refused",
    ),
    (
        "f2-hidden-fee-ua-of-another-family-accepted",
        [(f"{NODE}/config.rs", 'matches!(self.family.as_str(), "evm" | "hedera")', "true")],
        node("tax_hidden_fee_ua_config"),
        "tax_hidden_fee_ua_config",
    ),
    (
        "f2-floor-without-the-scale",
        [(f"{NODE}/guard.rs", "paid.saturating_add(units.saturating_mul(scale))", "paid.saturating_add(units)")],
        node("tax_fee_floor_scale"),
        "scale 1000000",
    ),
    (
        "f2-floor-without-the-rate",
        [(f"{NODE}/guard.rs", _RATE, ";")],
        node("tax_fee_floor_reads_current_min_amt"),
        "tax_fee_floor_reads_current_min_amt",
    ),
    (
        "f2-tx-fee-of-any-beneficiary",
        [(f"{NODE}/guard.rs", 'if word("args.beneficiaryUA")? == payee {', "if true {")],
        node("tax_fee_pub_reaches_operator"),
        "txFee to another UA",
    ),
    (
        "f2-envelope-fee-of-any-recipient",
        [(f"{NODE}/guard.rs", "fixed && ours.into_iter().flatten().any(|a| a.into_word() == to)", "fixed")],
        node("tax_fee_pub_reaches_operator"),
        "tax_fee_pub_reaches_operator",
    ),
    (
        "f2-floor-of-an-unnamed-payee",
        [(f"{NODE}/guard.rs", "if rule.hidden_fee_ua.is_some() {", "if true {")],
        node("tax_fee_"),
        "FAILED",
    ),
    (
        "f2-quote-asked-without-a-fee-leg",
        [(f"{NODE}/guard.rs", "if payee.is_zero() {", "if false {")],
        node("tax_no_fee_leg_relayed_under_converting_rule"),
        "tax_no_fee_leg_relayed_under_converting_rule",
    ),
    (
        "f2-another-payee-relayed",
        [(f"{NODE}/guard.rs", "rule.hidden_fee_ua.filter(|ua| *ua != payee)", "rule.hidden_fee_ua.filter(|_| false)")],
        node("tax_fee_payee_not_operator_refused"),
        "tax_fee_payee_not_operator_refused",
    ),
    (
        "f2-the-tokens-value-past-a-functions",
        [(f"{NODE}/guard.rs", "&w.to, Some(&r.signature()));", "&w.to, None);")],
        node("tax_fee_payee_not_operator_refused"),
        "tax_fee_payee_not_operator_refused",
    ),
    (
        "f3-terminal-refusal-requeued",
        [
            (
                f"{NODE}/guard.rs",
                "    if names_auditor(w).is_some() {",
                '    if reason.starts_with("TaxTermsMismatch") {\n        return Verdict::Requeue(reason);\n    }\n'
                "    if names_auditor(w).is_some() {",
            )
        ],
        node("tax_terms_mismatch_terminal"),
        "TaxTermsMismatch at nonce Some(0)",
    ),
    (
        "f3-a-literal-block-limit",
        [(f"{NODE}/guard.rs", "    if est > block.limit {", "    if est > 30_000_000 {")],
        node("tax_exceeds_chain_limit_two_limits"),
        "tax_exceeds_chain_limit_two_limits",
    ),
]
