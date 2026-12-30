# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A7: R_TX_TAX in the C oracle: pqz_rel.c (its prover and generic verifier) and pqz_sv.c, each changed alone. Killed by
tests/tax.rs, whose every proof and verdict requires C equal to Rust."""

CR = f"{PC}/pqzl/src/pqz_rel.c"
CS = f"{PC}/pqzl/src/pqz_sv.c"
_CV = "C's verifiers != verify"
_CP = "C prove != Rust prove"
_ROWC = "        int64_t rhs = B[t].pub[i];\n"
_ROWS = "      {\n        const int64_t sg = t == 1 ? -1 : 1;\n        const unsigned y = tb + at[t]"


def free_c(cond):
    """pqz_rel.c: the equations `cond` picks are 0 = 0"""
    return [
        (
            CR,
            _ROWC,
            _ROWC
            + f"        if ({cond})\n          {{\n            acc_zero (acc, H->nbin);\n            evaleq (S, e++, NULL, 0, 0, 0, -1, acc, 0);\n            continue;\n          }}\n",
        )
    ]


def free_sv(cond):
    """pqz_sv.c: the equations `cond` picks left out of the fold"""
    return [(CS, _ROWS, _ROWS.replace("      {\n", f"      {{\n        if ({cond})\n          continue;\n", 1))]


_FORMS = pl("tax_every_form_proves_and_verifies", feat=ORACLE)
_REJ = pl("tax_violated_row_rejected_by_the_verifier", feat=ORACLE)
TASKS["A7"] = [
    (
        "rel-million-off-by-one",
        [(CR, "B[t].coef[0] = sg * TAX_PPM;", "B[t].coef[0] = sg * (TAX_PPM + 1);")],
        _FORMS,
        _CP,
    ),
    ("rel-kappa-dropped", [(CR, "(t != 1 && i < 16 ?", "(t == 9 && i < 16 ?")], _FORMS, _CP),
    ("rel-bound-ignored", [(CR, "- (i < 16 ? sg * TAX_PPM", "- (i > 99 ? sg * TAX_PPM")], _FORMS, _CP),
    ("rel-end-carry-L-free", free_c("t == 0 && i == TAX_POS - 1"), _REJ, _CV),
    ("rel-end-carry-U-free", free_c("t == 1 && i == TAX_POS - 1"), _REJ, _CV),
    ("rel-end-carry-F-free", free_c("t == 2 && i == TAX_POS - 1"), _REJ, _CV),
    (
        "rel-end-carry-M-free",
        [
            (
                CR,
                "      if (i < 15)\n        add_bit (acc, m + i, -16);\n      evaleq (S, e++, NULL, 0, 0, 0, -1, acc, digit (T->minamt, i));",
                "      if (i < 15)\n        add_bit (acc, m + i, -16);\n      if (i == 15)\n        acc_zero (acc, H->nbin);\n      evaleq (S, e++, NULL, 0, 0, 0, -1, acc, i == 15 ? 0 : digit (T->minamt, i));",
            )
        ],
        _REJ,
        _CV,
    ),
    (
        "rel-rule-unchecked",
        [(CR, "    bad |= tax_bits (T, &H, d, s1);", "    tax_bits (T, &H, d, s1);")],
        pl("tax_violated_row_refused_by_name", feat=ORACLE),
        _CP,
    ),
    (
        "rel-code-of-another-form",
        [
            (
                CR,
                "TAX_REL (000, 2, 0), TAX_REL (001, 2, 1)",
                "{ .P = pqz_tax000, .op = PQZ_OP_TRANSFER_TAX, .code = 0x20, .legs = 2, .aud = 0 }, TAX_REL (001, 2, 1)",
            )
        ],
        _FORMS,
        _CP,
    ),
    ("rel-window", [(CR, "((j) == 2 ? 0 : (j))", "0")], _FORMS, _CP),
    ("rel-own-group", [(CR, "a2->own : split || S ? G - 1 : 0;", "a2->own : split ? G - 1 : 0;")], _FORMS, _CP),
    ("sv-million-off-by-one", [(CS, "sg * (SVT_PPM << b)", "sg * ((SVT_PPM + 1) << b)")], _FORMS, _CV),
    ("sv-kappa-dropped", [(CS, "c = (t == 1 ? 0 :", "c = (t < 9 ? 0 :")], _FORMS, _CV),
    (
        "sv-bound-ignored",
        [(CS, "- sg * SVT_PPM * (int64_t)digit (lim[t], i);", "- 0 * sg * SVT_PPM * (int64_t)digit (lim[t], i);")],
        _FORMS,
        _CV,
    ),
    ("sv-end-carry-L-free", free_sv("t == 0 && i == SVT_POS - 1"), _REJ, _CV),
    ("sv-end-carry-U-free", free_sv("t == 1 && i == SVT_POS - 1"), _REJ, _CV),
    ("sv-end-carry-F-free", free_sv("t == 2 && i == SVT_POS - 1"), _REJ, _CV),
    ("sv-row-U-left-out", free_sv("t == 1"), _REJ, _CV),
    ("sv-min-ignored", [(CS, "(int64_t)digit (x[4], i)", "(int64_t)digit (x[4] * 0, i)")], _FORMS, _CV),
    ("sv-window", [(CS, "S->tax ? ((j) == 2 ? 0 : (j)) : (j) % lpg", "S->tax ? 0 : (j) % lpg")], _FORMS, _CV),
    ("sv-own-group", [(CS, "if (S->split || (S->tax && tf >> 2))", "if (S->split)")], _FORMS, _CV),
    # a slack digit's range one bit wider (T1-2), in each of C's verifiers
    (
        "rel-row-L-digit-0-of-5-bits",
        [
            (
                CR,
                "            add_bit (acc, SLOT (B[t].base, 4, i, b), -((int64_t)1 << b));\n",
                "            add_bit (acc, SLOT (B[t].base, 4, i, b), -((int64_t)1 << b));\n"
                "            if (i == 0 && b == 0)\n              add_bit (acc, SLOT (B[t].base, 4, 1, 0), -16);\n",
            )
        ],
        _FORMS,
        _CP,
    ),
    (
        "rel-row-M-digit-0-of-5-bits",
        [
            (
                CR,
                "          add_bit (acc, SLOT (w, 4, i, b), (int64_t)1 << b);\n",
                "          add_bit (acc, SLOT (w, 4, i, b), (int64_t)1 << b);\n"
                "          if (i == 0 && b == 0)\n            add_bit (acc, SLOT (w, 4, 1, 0), 16);\n",
            )
        ],
        _FORMS,
        _CP,
    ),
    (
        "sv-row-L-digit-0-of-5-bits",
        [
            (
                CS,
                "            tx_bit (Ab, SLOT (y, 4, i, b), -((int64_t)1 << b), g[e]);\n",
                "            tx_bit (Ab, SLOT (y, 4, i, b), -((int64_t)1 << b), g[e]);\n"
                "            if (i == 0 && b == 0)\n              tx_bit (Ab, SLOT (y, 4, 1, 0), -16, g[e]);\n",
            )
        ],
        _FORMS,
        _CV,
    ),
    (
        "sv-row-M-digit-0-of-5-bits",
        [
            (
                CS,
                "          tx_bit (Ab, SLOT (w, 4, i, b), (int64_t)1 << b, g[e]);\n",
                "          tx_bit (Ab, SLOT (w, 4, i, b), (int64_t)1 << b, g[e]);\n"
                "          if (i == 0 && b == 0)\n            tx_bit (Ab, SLOT (w, 4, 1, 0), 16, g[e]);\n",
            )
        ],
        _FORMS,
        _CV,
    ),
    # the carry's and row M's borrow's range one bit wider (Codex X1-8), in each of C's verifiers
    (
        "rel-carry-of-23-bits",
        [
            (
                CR,
                "              add_bit (acc, SLOT (k, TAX_CB, i, b), -((int64_t)16 << b));\n",
                "              add_bit (acc, SLOT (k, TAX_CB, i, b), -((int64_t)16 << b));\n"
                "            if (i < TAX_POS - 2)\n              add_bit (acc, SLOT (k, TAX_CB, i + 1, 0), -((int64_t)16 << 22));\n",
            )
        ],
        _FORMS,
        _CP,
    ),
    (
        "rel-row-M-borrow-of-2-bits",
        [
            (
                CR,
                "        add_bit (acc, m + i, -16);\n",
                "        add_bit (acc, m + i, -16);\n      if (i < 14)\n        add_bit (acc, m + i + 1, -32);\n",
            )
        ],
        _FORMS,
        _CP,
    ),
    (
        "sv-carry-of-23-bits",
        [
            (
                CS,
                "              tx_bit (Ab, SLOT (k, SVT_CB, i, b), -((int64_t)16 << b), g[e]);\n",
                "              tx_bit (Ab, SLOT (k, SVT_CB, i, b), -((int64_t)16 << b), g[e]);\n"
                "            if (i < SVT_POS - 2)\n              tx_bit (Ab, SLOT (k, SVT_CB, i + 1, 0), -((int64_t)16 << 22), g[e]);\n",
            )
        ],
        _FORMS,
        _CV,
    ),
    (
        "sv-row-M-borrow-of-2-bits",
        [
            (
                CS,
                "        tx_bit (Ab, m + i, -16, g[e]);\n",
                "        tx_bit (Ab, m + i, -16, g[e]);\n      if (i < 14)\n        tx_bit (Ab, m + i + 1, -32, g[e]);\n",
            )
        ],
        _FORMS,
        _CV,
    ),
]
