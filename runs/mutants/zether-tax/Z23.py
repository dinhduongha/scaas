# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task Z23, the node: the taxed Zether payment's price, the kinds of a taxed entry and its named fields (ZTX-0021, ZTX-0031;
the kinds and the shared floor rows for PQZ too)."""

NODE = "scaas-node/src"


def node(test):
    """One node library test, by its name."""
    return f"cd scaas-node && {'' if os.environ.get('CAPPED_SCOPE') else '../scripts/capped '}cargo test --lib -- {test}"


_PAID = "paid = paid.saturating_add(units.saturating_mul(scale));"
_RATE = '            + num("args.feeRateLo")? * num("args.minAmt")? / U256::from(1_000_000);'
TASKS["Z23"] = [
    (
        "z23-zether-not-priced",
        [(f"{NODE}/guard.rs", 'filter(|r| typed::taxed(r) && r.enveloped)', 'filter(|r| r.name == "UAPqzPayWithTax")')],
        node("ztax_fee_floor_below_quote_refused"),
        "ztax_fee_floor_below_quote_refused",
    ),
    (
        "z23-the-payee-of-another-leg",
        [(f"{NODE}/guard.rs", '"args.relayFee.yTo"', '"args.net.yTo"')],
        node("ztax_fee_payee_not_operator_refused"),
        "ztax_fee_payee_not_operator_refused",
    ),
    (
        "z23-the-key-hashed-without-its-tag",
        [(f"{NODE}/guard.rs", "keccak256([&tag[..], key].concat())", "keccak256([&tag[..0], key].concat())")],
        node("ztax_fee_payee_not_operator_refused"),
        "ztax_fee_payee_not_operator_refused",
    ),
    (
        "z23-a-key-of-zeros-is-a-leg",
        [(f"{NODE}/guard.rs", "if key.iter().all(|b| *b == 0) {", "if key.is_empty() {")],
        node("ztax_no_fee_leg_relayed_under_converting_rule"),
        "ztax_no_fee_leg_relayed_under_converting_rule",
    ),
    (
        "z23-each-part-converted-apart",
        [
            (
                f"{NODE}/guard.rs",
                _PAID,
                "let whole = |x: U256| x * U256::from(rate.units) / U256::from(rate.per) * U256::from(rate.per)\n"
                "            / U256::from(rate.units.max(1));\n"
                "        paid = whole(paid).saturating_add(whole(units.saturating_mul(scale)));",
            )
        ],
        node("ztax_fee_floor_scale"),
        "rate 5/1000",
    ),
    (
        "z23-the-floor-counted-with-no-ua-named",
        [(f"{NODE}/guard.rs", "if rule.hidden_fee_ua.is_some() {", "if true {")],
        node("ztax_fee_pub_reaches_operator"),
        "ztax_fee_pub_reaches_operator",
    ),
    (
        "z23-the-rate-part-left-out",
        [(f"{NODE}/guard.rs", _RATE, ";")],
        node("tax_fee_floor_rule_rows"),
        "tax_fee_floor_rule_rows",
    ),
    (
        "z23-the-rate-part-rounded-up",
        [(f"{NODE}/guard.rs", _RATE, _RATE.replace(";", "\n            + U256::from(1);"))],
        node("tax_fee_floor_rule_rows"),
        "tax_fee_floor_rule_rows",
    ),
    (
        "z23-the-kind-not-asked",
        [(f"{NODE}/guard.rs", "            taxed_kind_ok(chain, w.to, row).await?;\n", "")],
        node("ztax_kind2_token_refused"),
        "ztax_kind2_token_refused",
    ),
    (
        "z23-the-pool-entry-on-any-kind",
        [(f"{NODE}/typed.rs", '"mtxConfidentialPayWithTax" | "mtxPoolPayWithTax")', '"mtxConfidentialPayWithTax")')],
        node("ztax_kind2_token_refused"),
        "mtxPoolPayWithTax",
    ),
    (
        "z23-zether-on-the-pqz-kinds",
        [(f"{NODE}/guard.rs", '["zether"] => [10, 11],', '["zether"] => [10, 12],')],
        node("ztax_kind2_token_refused"),
        "ztax_kind2_token_refused",
    ),
    (
        "z23-an-unread-kind-is-final",
        [(f"{NODE}/guard.rs", 'Err(Refusal::Transport(format!("kind(): {e}")))', 'Err(Refusal::Policy(format!("kind(): {e}")))')],
        node("ztax_kind2_token_refused"),
        "ztax_kind2_token_refused",
    ),
    (
        "z23-hex-records-not-named",
        [(f"{NODE}/typed.rs", "if verdict_slot(row).is_some() || taxed(row) || second_auditor(row) {", "if verdict_slot(row).is_some() || second_auditor(row) {")],
        node("ztax_hex_args_refused"),
        "ztax_hex_args_refused",
    ),
    (
        "z23-an-unknown-field-passed-over",
        [
            (
                f"{NODE}/typed.rs",
                "o.keys().find(|k| pos(fields, k).is_none())",
                'o.keys().find(|k| pos(fields, k).is_none() && !path.starts_with("args.args"))',
            )
        ],
        node("ztax_job_reproduces_calldata"),
        "/op/args/args: [(",
    ),
    (
        "z23-an-unread-price-view-is-final",
        [
            (
                f"{NODE}/guard.rs",
                "(SimError::Revert(e) | SimError::Transport(e)): SimError| {\n        Refusal::Transport(",
                "(SimError::Revert(e) | SimError::Transport(e)): SimError| {\n        Refusal::Policy(",
            )
        ],
        node("tax_price_view_unanswered_is_queued"),
        "tax_price_view_unanswered_is_queued",
    ),
    (
        "z23-an-empty-price-view-is-zero",
        [
            (
                f"{NODE}/guard.rs",
                '        let scale = scale.map_err(|e| read("shieldScale()", e))?;',
                "        let scale = scale.unwrap_or(U256::ZERO);",
            )
        ],
        node("tax_price_view_unanswered_is_queued"),
        "tax_price_view_unanswered_is_queued",
    ),
]
