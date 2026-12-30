# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A4: R_TX_TAX's forms, block decoder, lengths and ids in pqz-stmt."""

TXR = f"{PC}/stmt/src/tax.rs"
LIB = f"{PC}/stmt/src/lib.rs"


def st(name):
    return (
        f"CARGO_INCREMENTAL=0 scripts/capped cargo test --manifest-path {PC}/stmt/Cargo.toml --release --offline -j2"
        f" --features set-{SET} --lib {name}"
    )


_reject = "tax_every_rule_rejects"
_sal = "    if header[H_SALT][..16].iter().any(|&b| b != 0) {"
TASKS["A4"] = [
    (
        "block-words-swapped",
        [
            (
                TXR,
                "            self.payee,\n            self.tax_account,\n",
                "            self.tax_account,\n            self.payee,\n",
            )
        ],
        st("tax_block_order"),
        "block word 0",
    ),
    (
        "rate-range-dropped",
        [(TXR, 'num(3, "taxRateLo", TAX_PPM)', 'num(3, "taxRateLo", u64::MAX)')],
        st(_reject),
        "taxRateLo",
    ),
    (
        "rate-bound-off-by-one",
        [(TXR, "Some(x) if x <= max", "Some(x) if x < max")],
        st(_reject),
        "tests::tax_every_rule_rejects",
    ),
    (
        "S-from-a-header-word",
        [
            (
                TXR,
                "    let split = tax_split(&stmt[n.min(32)..n.min(64)]).ok_or(Reject::ProofSystemId)?;\n",
                "    tax_split(&stmt[n.min(32)..n.min(64)]).ok_or(Reject::ProofSystemId)?;\n    let split = stmt.get(383) == Some(&1);\n",
            )
        ],
        st("tax_len"),
        "tests::tax_len",
    ),
    (
        "fee-words-free-without-a-leg",
        [(TXR, "        if !b.fee_leg() {", "        if false {")],
        st(_reject),
        "tests::tax_every_rule_rejects",
    ),
    (
        "tax-form-under-PQZL_ID",
        [(TXR, "x if x == PQZL_TAX_ID => Some(false)", "x if x == PQZL_TAX_ID || x == PQZL_ID => Some(false)")],
        st("tax_id_serves_only_tax"),
        "tests::tax_id_serves_only_tax",
    ),
    (
        "built-form-under-a-tax-id",
        [
            (
                LIB,
                "    id == PQZL_ID || id == PQZL_SPLIT_ID || id == aud2::PQZL_AUD2_ID || is_pqzh(id)\n",
                "    id == PQZL_ID || id == PQZL_SPLIT_ID || id == tax::PQZL_TAX_ID || id == aud2::PQZL_AUD2_ID || is_pqzh(id)\n",
            ),
            (
                LIB,
                "    } else if *id == PQZL_ID || is_pqzh(id) {\n        &FORMS\n",
                "    } else if *id == PQZL_ID || *id == tax::PQZL_TAX_ID || is_pqzh(id) {\n        &FORMS\n",
            ),
        ],
        st("tax_id_serves_only_tax"),
        "tests::tax_id_serves_only_tax",
    ),
    (
        "fee-leg-from-the-fee-rate",
        [(TXR, "    let fee = words[2] != [0; 32];", "    let fee = words[8] != [0; 32];")],
        st(_reject),
        "feePayee is F",
    ),
    ("salt-unchecked", [(TXR, _sal, "    if false {")], st(_reject), "salt"),
    ("toUA-free", [(TXR, '        (H_TO, "toUA"),\n', "")], st(_reject), "toUA"),
    ("coefficient-unchecked", [(TXR, "    if !coeffs_ok(body) {", "    if false {")], st(_reject), "a coefficient q"),
    (
        "auditorOn-2-accepted",
        [(TXR, "        Some(1) => true,", "        Some(1 | 2) => true,")],
        st(_reject),
        "auditorOn 2",
    ),
    (
        "ranges-before-the-length",
        [
            (
                TXR,
                "    if n != tax_len(split, fee, aud) {\n        return Err(Reject::Length);\n    }\n    let block = TaxBlock::from_words(&words)?;\n",
                "    let block = TaxBlock::from_words(&words)?;\n    if n != tax_len(split, fee, aud) {\n        return Err(Reject::Length);\n    }\n",
            )
        ],
        st("tax_order_of_the_rules"),
        "length, block range",
    ),
]
