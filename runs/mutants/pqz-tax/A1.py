# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A1: the rule block, its evaluation and rule.json."""

TAX = f"{CK}/src/tax.js"
GEN = f"{CK}/scripts/tax-vectors.mjs"
RULE = "tax.rule.test.js"
_order = '  "payee",\n  "taxAccount",\n'
_width = '  if ([n, t, f, p].some((x) => x >= W64)) return "AMOUNT_RANGE";\n'
_sum = '  if (total >= W64) return "AMOUNT_RANGE";\n'
_last = "  return null;\n}\n\n/** The pool route's answer"

TASKS["A1"] = [
    (
        "L-ceiling",
        [(TAX, "PPM * t + (PPM - 1n) <", "PPM * t <")],
        ck(RULE, "every row of rule.json"),
        "T1 10 %, small: a tax of 0",
    ),
    (
        "R-left-out",
        [(TAX, "  if (total >= W64)", "  if (false)")],
        ck(RULE, "every row of rule.json"),
        "T1 10 %, top: N + 1",
    ),
    (
        "width-after-rules",
        [(TAX, _width, ""), (TAX, _sum, ""), (TAX, _last, _width + _sum + _last)],
        ck(RULE, "width rows"),
        "AMOUNT_RANGE",
    ),
    ("words-swapped", [(TAX, _order, '  "taxAccount",\n  "payee",\n')], ck(RULE, "blockOrder"), "blockOrder"),
    (
        "single-condition-dropped",
        [(GEN, "    must(failed.length === 1,", "    must(failed.length >= 1,")],
        ck(RULE, "the generator"),
        "two rules fail",
    ),
    (
        "width-among-negatives-allowed",
        [(GEN, "      [N, T, F, fee].every((v) => v <= MAX),\n", "      true,\n")],
        ck(RULE, "the generator"),
        "a width row among the negatives",
    ),
    (
        "balance-on-N-only",
        [(TAX, "  if (balance !== undefined && total > balance)", "  if (balance !== undefined && n > balance)")],
        ck(RULE, "the balance"),
        "BALANCE_BELOW_TOTAL",
    ),
    ("rate-range", [(TAX, "w[k] > PPM", "w[k] > PPM + 1n")], ck(RULE, "taxBlock refuses"), "taxRateLo"),
    (
        "F-ceiling",
        [(TAX, "PPM * f + (PPM - 1n) <", "PPM * f <")],
        ck(RULE, "every row of rule.json"),
        "N = 1050: F = 10",
    ),
    (
        "L-product-64-bit",
        [(TAX, "< w.taxRateLo * n + PPM", "< BigInt.asUintN(64, w.taxRateLo * n) + PPM")],
        ck(RULE, "every row of rule.json"),
        "T1 10 %, top: one below",
    ),
    (
        "F-product-64-bit",
        [(TAX, "< w.feeRateLo * n + PPM", "< BigInt.asUintN(64, w.feeRateLo * n) + PPM")],
        ck(RULE, "every row of rule.json"),
        "N = 10^19: one below",
    ),
    (
        "L-larger-not-sum",
        [
            (
                TAX,
                "< w.taxRateLo * n + PPM * w.taxFloor)",
                "< (w.taxRateLo * n > PPM * w.taxFloor ? w.taxRateLo * n : PPM * w.taxFloor))",
            )
        ],
        ck(RULE, "every row of rule.json"),
        "10 % and a floor of 5: one below",
    ),
    (
        "F-larger-not-sum",
        [
            (
                TAX,
                "< w.feeRateLo * n + PPM * w.feeFloor)",
                "< (w.feeRateLo * n > PPM * w.feeFloor ? w.feeRateLo * n : PPM * w.feeFloor))",
            )
        ],
        ck(RULE, "every row of rule.json"),
        "fee 1 % and a floor of 7: one below",
    ),
    (
        "public-floor-ceiling",
        [
            (
                TAX,
                "w.feeFloor + (w.feeRateLo * w.minAmt) / PPM",
                "w.feeFloor + (w.feeRateLo * w.minAmt + PPM - 1n) / PPM",
            )
        ],
        ck(RULE, "every row of rule.json"),
        "minAmt 550",
    ),
]
