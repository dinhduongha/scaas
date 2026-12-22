# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A5: R_TX_TAX in the Rust prover and generic verifier. A constant shared by both sides changes the relation they agree
on: what turns red is an honest payment at the exact bound, or a violated row that the changed relation accepts."""

TAXRS = f"{PC}/pqzl/rust/src/tax.rs"
REL = f"{PC}/pqzl/rust/src/rel.rs"


def pl(name, test="tax"):
    return (
        f"cd {PC}/pqzl/rust && CARGO_INCREMENTAL=0 ../../../scripts/capped cargo test -j2 --release --offline"
        f" --features c-oracle,test-hooks,bench --test {test} {name}"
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
        [(TAXRS, "(x, true) if x <= max => Some(x),", "(x, true) => Some(x),")],
        pl("tax_block_word_changed_rejected"),
        "word 3",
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
        "carry-range-widened",
        [(TAXRS, "const CARRY_BITS: usize = 22;", "const CARRY_BITS: usize = 23;")],
        _SHAPE,
        "bound_rows_have_the_specs_shape",
    ),
    (
        "slack-range-widened",
        [(TAXRS, "BOUND_BITS: usize = POS * 4 +", "BOUND_BITS: usize = POS * 5 +")],
        _SHAPE,
        "bound_rows_have_the_specs_shape",
    ),
    (
        "min-range-widened",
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
]
