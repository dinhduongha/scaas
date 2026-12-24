# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A6: R_TX_TAX in the Rust specialised verifier (sv.rs alone changed; the generic verifier is the reference). Killed by
tests/tax.rs, whose every verdict requires the two verifiers equal."""

SV = f"{PC}/pqzl/rust/src/sv.rs"
_DIFF = "verify_fast != verify"
_W = "            let w = g[e];\n            e += 1;\n            for b in 0..4 {\n                if i < 16 {"


def weight(cond):
    """the equations `cond` picks left out of the fold (weight 0)"""
    return [(SV, _W, _W.replace("let w = g[e];", f"let w = if {cond} {{ 0 }} else {{ g[e] }};"))]


_BLOCK = pl("tax_block_word_changed_rejected", feat=FAST)
_FORMS = pl("tax_every_form_proves_and_verifies", feat=FAST)
_REJ = pl("tax_violated_row_rejected_by_the_verifier", feat=FAST)
TASKS["A6"] = [
    ("million-off-by-one", [(SV, "sign * (TAX_PPM << b)", "sign * ((TAX_PPM + 1) << b)")], _FORMS, _DIFF),
    (
        "kappa-dropped",
        [(SV, "            if sign == 1 {\n                c += dig(TAX_PPM as u64 - 1, i);\n            }\n", "")],
        _FORMS,
        _DIFF,
    ),
    ("rate-ignored", [(SV, "-sign * ((rate as i64) << b)", "-sign * ((rate as i64 * 0) << b)")], _FORMS, _DIFF),
    (
        "bound-ignored",
        [(SV, "let mut c = -sign * TAX_PPM * dig(bound, i);", "let mut c = -sign * TAX_PPM * dig(bound * 0, i);")],
        _FORMS,
        _DIFF,
    ),
    ("min-ignored", [(SV, "modq(dig(x.min_amt, i))", "modq(dig(x.min_amt * 0, i))")], _FORMS, _DIFF),
    ("end-carry-L-free", weight("i + 1 == TAX_POS && at == 0"), _REJ, _DIFF),
    ("end-carry-U-free", weight("i + 1 == TAX_POS && at == TAX_ROW"), _REJ, _DIFF),
    ("end-carry-F-free", weight("i + 1 == TAX_POS && at == TAX_F"), _REJ, _DIFF),
    ("row-U-left-out", weight("at == TAX_ROW"), _REJ, _DIFF),
    ("row-F-left-out", weight("at == TAX_F"), _REJ, _DIFF),
    (
        "end-carry-M-free",
        [
            (
                SV,
                "        let w = g[e];\n        e += 1;\n        for b in 0..4 {\n            tx_bit(ab, slot(sl",
                "        let w = if i == 15 { 0 } else { g[e] };\n        e += 1;\n        for b in 0..4 {\n            tx_bit(ab, slot(sl",
            )
        ],
        _REJ,
        _DIFF,
    ),
    ("carry-offset", [(SV, "const TAX_OFF: i64 = 1 << 21;", "const TAX_OFF: i64 = 1 << 20;")], _FORMS, _DIFF),
    ("tax-copy-at-window-0", [(SV, "[(0, 0), (0, 1), (1, 0)][j]", "[(0, 0), (0, 0), (1, 0)][j]")], _FORMS, _DIFF),
    (
        "fee-leg-in-the-payment-group",
        [(SV, "[(0, 0), (0, 1), (1, 0)][j]", "[(0, 0), (0, 1), (0, 0)][j]")],
        _FORMS,
        _DIFF,
    ),
    (
        "new-balance-in-the-payment-group",
        [(SV, "let own = if s.split || rel::tax_form(r).is_some_and(|x| x.0) {", "let own = if s.split {")],
        _FORMS,
        _DIFF,
    ),
    ("digit-16-witness", [(SV, _W, _W.replace("i < 16", "i < 17"))], pl("tax_high_digit_rejected", feat=FAST), _DIFF),
    # a slack digit's range one bit wider (T1-2): row L's and row M's digit 0
    (
        "row-L-digit-0-of-5-bits",
        [
            (
                SV,
                "                tx_bit(ab, slot(y, 4, i, b), -(1 << b), w);\n            }\n",
                "                tx_bit(ab, slot(y, 4, i, b), -(1 << b), w);\n            }\n"
                "            if i == 0 {\n                tx_bit(ab, slot(y, 4, 1, 0), -16, w);\n            }\n",
            )
        ],
        _FORMS,
        _DIFF,
    ),
    (
        "row-M-digit-0-of-5-bits",
        [
            (
                SV,
                "            tx_bit(ab, slot(sl, 4, i, b), 1 << b, w);\n",
                "            tx_bit(ab, slot(sl, 4, i, b), 1 << b, w);\n"
                "            if i == 0 && b == 0 {\n                tx_bit(ab, slot(sl, 4, 1, 0), 16, w);\n            }\n",
            )
        ],
        _FORMS,
        _DIFF,
    ),
    (
        "carry-of-23-bits",
        [
            (
                SV,
                "                    tx_bit(ab, slot(k, TAX_CB, i, b), -(16 << b), w);\n                }\n",
                "                    tx_bit(ab, slot(k, TAX_CB, i, b), -(16 << b), w);\n                }\n"
                "                if i + 2 < TAX_POS {\n                    tx_bit(ab, slot(k, TAX_CB, i + 1, 0), -(16 << 22), w);\n                }\n",
            )
        ],
        _FORMS,
        _DIFF,
    ),
    (
        "row-M-borrow-of-2-bits",
        [
            (
                SV,
                "            tx_bit(ab, m + i, -16, w);\n        }\n",
                "            tx_bit(ab, m + i, -16, w);\n        }\n        if i < 14 {\n            tx_bit(ab, m + i + 1, -32, w);\n        }\n",
            )
        ],
        _FORMS,
        _DIFF,
    ),
]
