# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z2: the range list's predicates and constants, the rule's reader."""

TAX = f"{ZP}/src/tax.rs"
LIST = zp("--test tax_statement", "tax_range_list")
RULE = zp("--test tax_statement", "tax_complete_on_rule")
ROWS = zp("--test tax_statement", "tax_rule_rows")
DEC = zp("--test tax_statement", "tax_decoder_negatives")
_ups = "        let lower_by_shift = self.tax_rate_lo == 0;\n"
_free = "        let upper_free = self.tax_rate_hi == PPM && self.tax_cap == W64 - 1;\n"
_ex = "        let exact = self.tax_rate_lo == self.tax_rate_hi && self.tax_floor == self.tax_cap;\n"
_fee = "        let fee_by_shift = self.fee_rate_lo == 0;\n"
_y = "            let g = ppm - 1 - ppm * i(self.tax_floor);\n"
_x = "            let g = ppm - 1 - ppm * i(self.fee_floor);\n"


def forced(name, line, value):
    head = line.split("=")[0]
    return (name, [(TAX, line, f"{head}= {value};\n")])


TASKS["Z2"] = [
    (*forced("lowerByShift-true", _ups, "true"), LIST, "T1 exact"),
    (*forced("lowerByShift-false", _ups, "false"), LIST, "T3 above a floor"),
    (*forced("upperFree-true", _free, "true"), LIST, "T1 exact"),
    (*forced("upperFree-false", _free, "false"), LIST, "T2 without an upper rate"),
    (*forced("exact-true", _ex, "true"), LIST, "T2 within bounds"),
    (*forced("exact-false", _ex, "false"), LIST, "T1 exact"),
    (*forced("feeByShift-true", _fee, "true"), LIST, "T1 exact, fee (d)"),
    (*forced("feeByShift-false", _fee, "false"), LIST, "T1 exact, fee (c)"),
    ("Y-rounding-10^6", [(TAX, _y, _y.replace("ppm - 1 -", "ppm -"))], RULE, "tax_complete_on_rule"),
    ("Y-rounding-0", [(TAX, _y, _y.replace("ppm - 1 -", "0 -"))], RULE, "tax_complete_on_rule"),
    ("X-rounding-10^6", [(TAX, _x, _x.replace("ppm - 1 -", "ppm -"))], RULE, "tax_complete_on_rule"),
    ("X-rounding-0", [(TAX, _x, _x.replace("ppm - 1 -", "0 -"))], RULE, "tax_complete_on_rule"),
    (
        "Y-sign",
        [(TAX, "[-i(self.tax_rate_lo), ppm, 0]", "[i(self.tax_rate_lo), ppm, 0]")],
        RULE,
        "tax_complete_on_rule",
    ),
    (
        "Z-sign",
        [(TAX, "[i(self.tax_rate_hi), -ppm, 0]", "[i(self.tax_rate_hi), ppm, 0]")],
        RULE,
        "tax_complete_on_rule",
    ),
    (
        "X-sign",
        [(TAX, "[-i(self.fee_rate_lo), 0, ppm]", "[i(self.fee_rate_lo), 0, ppm]")],
        RULE,
        "tax_complete_on_rule",
    ),
    (
        "shift-dropped",
        [(TAX, "if on { -i(floor) } else { 0 }", "if on { 0 * i(floor) } else { 0 }")],
        LIST,
        "T_lo's shift",
    ),
    ("minAmt-shift-dropped", [(TAX, "[1, 0, 0], -i(self.min_amt)", "[1, 0, 0], 0")], RULE, "tax_complete_on_rule"),
    (
        "changed-cell-accepted",
        [(TAX, '            Some("TAX_BELOW_FLOOR")\n', "            None\n")],
        ROWS,
        "T1 10 %: one below",
    ),
    (
        "fee-word-without-a-leg",
        [(TAX, "        if !self.fee_leg() && words &&", "        if !self.fee_leg() && !words &&")],
        DEC,
        "tax_decoder_negatives",
    ),
    (
        "clientkeys-Y-sign",
        [(f"{CK}/src/zether-tax.js", "on: [-rl, PPM,", "on: [rl, PPM,")],
        ck("zether-tax.test.js", "the range list"),
        "the range list",
    ),
]
