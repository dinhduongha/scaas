# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A5: R_TX_TAX in the Rust prover and generic verifier. A constant shared by both sides changes the relation they agree
on: what turns red is an honest payment at the exact bound, or a violated row that the changed relation accepts."""

TAXRS = f"{PC}/pqzl/rust/src/tax.rs"
REL = f"{PC}/pqzl/rust/src/rel.rs"


# the reference of a mutant is what it does not change: A5 the generic verifier alone (no specialised one, no C core, whose
# disagreement would end the test before the row it is about), A6 the generic one beside sv.rs, A7 Rust beside the C core
GENERIC = f"--no-default-features --features set-{SET},test-hooks"
FAST = "--features test-hooks"
ORACLE = "--features c-oracle,test-hooks"


def pl(name, test="tax", feat=GENERIC):
    return (
        f"cd {PC}/pqzl/rust && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test -j2 --release --offline"
        f" {feat} --test {test} {name}"
    )


_FORMS = pl("tax_every_form_proves_and_verifies")
_REJ = pl("tax_violated_row_rejected_by_the_verifier")
_NAME = pl("tax_violated_row_refused_by_name")
_RULE = pl("tax_rule_json")
_L = "legs: [(leg, p), (0, -(rate as i64))],"
_KAPPA = "digit(PPM - 1, i) - p * digit(fl, i)"
_ROWS = "        for i in 0..tax::POS {\n            acc_zero(acc);\n"
_ROWM = "    for i in 0..16 {\n        acc_zero(acc);\n        for bit in 0..4 {\n            add_bit(acc, slot(w"
_SHAPE = pl("bound_rows_have_the_specs_shape", "tax").replace("--test tax", "--lib")


def end(cond):
    """the last position of the chosen row left out: its end carry is free"""
    return [
        (
            REL,
            _ROWS,
            _ROWS + f"            if i == tax::POS - 1 && {cond} {{\n                continue;\n            }}\n",
        )
    ]


TASKS["A5"] = [
    ("LF-million-off-by-one", [(TAXRS, _L, "legs: [(leg, p + 1), (0, -(rate as i64))],")], _REJ, "row L"),
    ("U-million-off-by-one", [(TAXRS, "(1, -p)],", "(1, -p - 1)],")], _FORMS, "tax_every_form_proves_and_verifies"),
    (
        "kappa-dropped",
        [(TAXRS, _KAPPA, "-p * digit(fl, i)")],
        pl("tax_floor_rounding_proves"),
        "tax_floor_rounding_proves",
    ),
    ("rate-word-ignored-L", [(TAXRS, _L, "legs: [(leg, p), (0, 0)],")], _REJ, "row L"),
    (
        "rate-word-ignored-U",
        [(TAXRS, "legs: [(0, t.tax_rate_hi as i64), (1, -p)],", "legs: [(0, PPM as i64), (1, -p)],")],
        _REJ,
        "row U",
    ),
    (
        "rule-check-skipped",
        [
            (
                REL,
                "        if !cheat_skips_checks() {\n            if crate::ct::verdict(mal)",
                "        if false {\n            if crate::ct::verdict(mal)",
            )
        ],
        _NAME,
        "row L",
    ),
    (
        "R-after-the-balance",
        [
            (
                TAXRS,
                "        wide | (*total >= W),\n        balance.is_some_and(|b| total > b),\n",
                "        balance.is_some_and(|b| total > b),\n        wide | (*total >= W),\n",
            )
        ],
        _RULE,
        "tax_rule_json",
    ),
    (
        "block-range-unchecked",
        [(TAXRS, "(rates.iter().all(|&r| r <= PPM) && fee_words)", "((rates[0] <= u64::MAX) && fee_words)")],
        pl("tax_terms_only_in_range"),
        "tax_terms_only_in_range",
    ),
    (
        "fee-leg-unchecked",
        [(REL, "        ok &= terms.is_some_and(|t| t.fee_leg == f);\n", "        ok &= terms.is_some();\n")],
        pl("tax_block_word_changed_rejected"),
        "no fee payee",
    ),
    ("end-carry-L-free", end("b.base == 0"), _REJ, "row L"),
    ("end-carry-U-free", end("b.base == tax::BOUND_BITS"), _REJ, "row U"),
    ("end-carry-F-free", end("b.base > tax::MIN_BASE"), _REJ, "row F"),
    ("end-carry-M-free", [(REL, _ROWM, _ROWM.replace("0..16", "0..15"))], _REJ, "row M"),
    (
        "layout-carry-bits",
        [(TAXRS, "const CARRY_BITS: usize = 22;", "const CARRY_BITS: usize = 23;")],
        _SHAPE,
        "bound_rows_have_the_specs_shape",
    ),
    (
        "layout-slack-bits",
        [(TAXRS, "BOUND_BITS: usize = POS * 4 +", "BOUND_BITS: usize = POS * 5 +")],
        _SHAPE,
        "bound_rows_have_the_specs_shape",
    ),
    (
        "layout-row-M-bits",
        [(TAXRS, "MIN_BITS: usize = 16 * 4 + 15;", "MIN_BITS: usize = 16 * 5 + 15;")],
        _SHAPE,
        "bound_rows_have_the_specs_shape",
    ),
    (
        "digit-16-witness",
        [
            (
                REL,
                "                if i < 16 {\n                    for (j, c) in b.legs {",
                "                if i < 17 {\n                    for (j, c) in b.legs {",
            )
        ],
        pl("tax_high_digit_rejected"),
        "a digit above index 15",
    ),
    (
        "tax-floor-dropped",
        [(TAXRS, "floor(0, 1, t.tax_rate_lo, t.tax_floor)", "floor(0, 1, t.tax_rate_lo, 0)")],
        pl("tax_floor_and_cap_rows"),
        "T = 70104, no checks",
    ),
    (
        "tax-cap-dropped",
        [(TAXRS, "p * digit(t.tax_cap, i))", "0 * p * digit(t.tax_cap, i))")],
        pl("tax_floor_and_cap_rows"),
        "T = 70105",
    ),
    (
        "tax-cap-larger",
        [(TAXRS, "p * digit(t.tax_cap, i))", "p * digit(t.tax_cap | 1, i))")],
        pl("tax_floor_and_cap_rows"),
        "T = 90121, no checks",
    ),
    (
        "kappa-one-less",
        [(TAXRS, "digit(PPM - 1, i) - p", "digit(PPM - 2, i) - p")],
        pl("tax_floor_rounding_proves"),
        "floor(0.999999) = 0",
    ),
    ("kappa-one-more", [(TAXRS, "digit(PPM - 1, i) - p", "digit(PPM, i) - p")], _REJ, "row L"),
    (
        "bound-rows-uncounted",
        [(REL, "        + h.tax.map_or(0, |f| 16 + tax::POS * (2 + usize::from(f)))", "        + 0")],
        pl("bound_rows_are_counted").replace("--test tax", "--lib"),
        "bound_rows_are_counted",
    ),
    # the widths the equations read, not only the layout's
    (
        "slack-digit-of-3-bits",
        [
            (
                REL,
                "                add_bit(acc, slot(y, 4, i, bit), -(1 << bit));",
                "                add_bit(acc, slot(y, 4, i, bit), if bit == 3 { 0 } else { -(1 << bit) });",
            )
        ],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "carry-of-21-bits",
        [
            (
                REL,
                "                    add_bit(acc, slot(k, tax::CARRY_BITS, i, bit), -(16 << bit));",
                "                    add_bit(acc, slot(k, tax::CARRY_BITS, i, bit), if bit == 21 { 0 } else { -(16 << bit) });",
            )
        ],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "row-M-slack-of-3-bits",
        [
            (
                REL,
                "            add_bit(acc, slot(w, 4, i, bit), 1 << bit);",
                "            add_bit(acc, slot(w, 4, i, bit), if bit == 3 { 0 } else { 1 << bit });",
            )
        ],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "row-M-carry-doubled",
        [(REL, "            add_bit(acc, m + i, -16);", "            add_bit(acc, m + i, -32);")],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "cap-rounded-up",
        [
            (
                TAXRS,
                "pubc: core::array::from_fn(|i| p * digit(t.tax_cap, i)),",
                "pubc: core::array::from_fn(|i| p * digit(t.tax_cap, i) + digit(PPM - 1, i)),",
            )
        ],
        pl("tax_last_unit_of_each_term"),
        "T = 1, no checks",
    ),
    (
        "fee-floor-dropped",
        [
            (
                TAXRS,
                "floor(2 * BOUND_BITS + MIN_BITS, 2, t.fee_rate_lo, t.fee_floor)",
                "floor(2 * BOUND_BITS + MIN_BITS, 2, t.fee_rate_lo, 0)",
            )
        ],
        pl("tax_last_unit_of_each_term"),
        "F = 6, no checks",
    ),
    (
        "fee-rate-dropped",
        [
            (
                TAXRS,
                "floor(2 * BOUND_BITS + MIN_BITS, 2, t.fee_rate_lo, t.fee_floor)",
                "floor(2 * BOUND_BITS + MIN_BITS, 2, 0, t.fee_floor)",
            )
        ],
        pl("tax_last_unit_of_each_term"),
        "F = 4, no checks",
    ),
    (
        "row-7-end-carry-free",
        [
            (
                REL,
                "        s.evaleq(None, 0, i, i, None, &mut acc, rhs)?;\n    }\n    if let Some(x) = &t.tax {",
                "        if i == 15 && h.tax.is_some() {\n            continue;\n        }\n        s.evaleq(None, 0, i, i, None, &mut acc, rhs)?;\n    }\n    if let Some(x) = &t.tax {",
            )
        ],
        pl("tax_sum_of_2_64_rejected"),
        "the sum is 2^64",
    ),
    (
        "memo-hash-unbound",
        [
            (
                REL,
                "&len.to_be_bytes(), stmt]).squeeze(&mut h);",
                "&len.to_be_bytes(), &if op == 16 { [&stmt[..608], &stmt[640..]].concat() } else { stmt.to_vec() }]).squeeze(&mut h);",
            )
        ],
        pl("tax_block_word_changed_rejected"),
        "header word 19",
    ),
    (
        "length-check-dropped",
        [(TAXRS, "if block.len() != 384 {", "if block.len() < 320 {")],
        pl("terms_take_exactly_one_block").replace("--test tax", "--lib"),
        "terms_take_exactly_one_block",
    ),
    # a slack digit's range one bit wider, the fifth bit the next one in the layout (T1-2)
    (
        "row-L-digit-0-of-5-bits",
        [
            (
                REL,
                "                add_bit(acc, slot(y, 4, i, bit), -(1 << bit));\n            }\n",
                "                add_bit(acc, slot(y, 4, i, bit), -(1 << bit));\n            }\n"
                "            if i == 0 {\n                add_bit(acc, slot(y, 4, 1, 0), -16);\n            }\n",
            )
        ],
        pl("tax_slack_digit_of_five_bits_rejected"),
        "row L, a digit of five bits",
    ),
    (
        "row-M-digit-0-of-5-bits",
        [
            (
                REL,
                "            add_bit(acc, slot(0, 4, i, bit), -(1 << bit));\n        }\n        if i > 0 {\n            add_bit(acc, m",
                "            add_bit(acc, slot(0, 4, i, bit), -(1 << bit));\n        }\n        if i == 0 {\n"
                "            add_bit(acc, slot(w, 4, 1, 0), 16);\n        }\n        if i > 0 {\n            add_bit(acc, m",
            )
        ],
        pl("tax_slack_digit_of_five_bits_rejected"),
        "row M, a digit of five bits",
    ),
    (
        "carry-of-23-bits",
        [
            (
                REL,
                "                    add_bit(acc, slot(k, tax::CARRY_BITS, i, bit), -(16 << bit));\n                }\n",
                "                    add_bit(acc, slot(k, tax::CARRY_BITS, i, bit), -(16 << bit));\n                }\n"
                "                if i + 1 < tax::POS - 1 {\n                    add_bit(acc, slot(k, tax::CARRY_BITS, i + 1, 0), -(16 << 22));\n                }\n",
            )
        ],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "row-M-borrow-of-2-bits",
        [
            (
                REL,
                "        if i < 15 {\n            add_bit(acc, m + i, -16);\n        }\n",
                "        if i < 15 {\n            add_bit(acc, m + i, -16);\n        }\n"
                "        if i < 14 {\n            add_bit(acc, m + i + 1, -32);\n        }\n",
            )
        ],
        _FORMS,
        "tax_every_form_proves_and_verifies",
    ),
    (
        "a-lost-fee-before-the-width",
        [(TAXRS, "let lost_fee = !wide & ", "let lost_fee = ")],
        _RULE,
        "a well-formed row",
    ),
    (
        "fee-without-a-payee-answered",
        [(TAXRS, "crate::ct::verdict(lost_fee)", "crate::ct::verdict(lost_fee && false)")],
        _RULE,
        "F = 1",
    ),
]
