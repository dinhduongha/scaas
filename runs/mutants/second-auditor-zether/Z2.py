# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z2: the taxed payment with a second auditor, `Z_TX_TAX2` (SAU-0012)."""

_alone = zp("aud2_tax", "aud2_tax_negatives_alone")
_order = zp("aud2_tax", "aud2_tax_statement_and_transcript_order")
_trip = zp("aud2_tax", "aud2_tax_roundtrip")
_fold = zp("aud2_tax", "aud2_tax_fold_weights")
_salt = zp("aud2_tax", "aud2_tax_salt_hedged")


def _p(old, new):
    return [(f"{SRC}/tax_proof.rs", old, new)]


def _t(old, new):
    return [(f"{SRC}/tax.rs", old, new)]


def _a(old, new):
    return [(f"{SRC}/aud2_tax.rs", old, new)]


_line = "            f.equation([(g, z.z_v), (y_c, z.z_t), (c_aud2, -c), (a_aud2, -one)]);\n"

TASKS["Z2"] = [
    ("copy-placed-on-leg-1", _a("        if j == 0 {\n            b.extend(cat::<C>(&[c_aud2]));\n", "        if j == 1 {\n            b.extend(cat::<C>(&[c_aud2]));\n"), _order, "assertion `left == right` failed"),
    (
        "copy-commitment-not-absorbed",
        [
            (f"{SRC}/zether.rs", "        commits.extend(cat::<C>(&aud2.get(j).into_iter().collect::<Vec<_>>()));\n", ""),
            *_p("&m.commit_bytes_with(&a_aud2));", "&m.commit_bytes_with(&[]));"),
        ],
        _order,
        "assertion `left == right` failed",
    ),
    ("randomness-line-skipped-without-the-copy", _p("        if randomness && on(Equation::E6Prime) {\n", "        if st.auditor_on() && on(Equation::E6Prime) {\n"), _alone, "E6Prime_0 and E6Second off by opposite points, no state's copy: not alone"),
    ("copy-line-dropped", _p("copy.filter(|_| on(Equation::E6Second))", "copy.filter(|_| false && on(Equation::E6Second))"), _alone, "C_aud2_0 of another amount"),
    ("copy-line-with-the-power-of-the-one-before", _p(_line, '            f.w *= ark_ff::Field::inverse(&f.rho).expect("a weight");\n' + _line), _fold, "E6''_0: the weight, auditor true"),
    (
        "copy-line-with-the-power-of-the-one-before-by-the-negative",
        _p("            if skip == Some(Check::SecondWeight) {\n", "            if skip.is_none() || skip == Some(Check::SecondWeight) {\n"),
        _alone,
        "E6Prime_0 and E6Second off by opposite points",
    ),
    *(
        (
            f"negatives-without-{name}",
            [(f"{SRC}/aud2_fixtures.rs", f'        ("{name}", {cases}, {values}),\n', "")],
            _alone,
            f"no section {name}",
        )
        for name, cases, values in (
            ("decoder", "decoder", "vec![]"),
            ("equalKeys", "tax_fixtures::equal_key_cases(g, y_c)", "vec![]"),
            ("shift", "tax_fixtures::shift_cases(g, y_c)", "vec![]"),
        )
    ),
    ("salt-without-the-op-tag", _p("Some(_) => crate::secret_cat(&[&op_tag_tax_aud2(), &ctx]),", "Some(_) => ctx,"), _salt, "the op tag first"),
    ("a-gap-for-the-line-left-out", _p("        let randomness = st.auditor_on() || copy.is_some();\n", "        let randomness = st.auditor_on() || copy.is_some();\n        if !st.auditor_on() {\n            f.equation(Vec::new());\n        }\n"), _fold, "E6'_0: the weight, auditor false"),
    ("second-key-unchecked", _t("            if on(Check::SecondKey) {\n", "            if false && on(Check::SecondKey) {\n"), _alone, "Y_c = O"),
    ("second-copy-may-be-zero", _t("            if c_aud2.is_zero() && on(Check::SecondCopyZero) {\n", "            if false && c_aud2.is_zero() && on(Check::SecondCopyZero) {\n"), _alone, "C_aud2_0 = O"),
    ("randomness-point-may-be-zero", _t("                if own && l.d_aud.is_zero() && on(Check::DAudZero) {\n", "                if false && own && l.d_aud.is_zero() && on(Check::DAudZero) {\n"), _alone, "D_aud_0 = O"),
    ("record-without-the-copy", _a("        [salt, &[3], first, &copy, rest].concat()\n", "        let _ = copy;\n        [salt, &[3], first, rest].concat()\n"), _trip, "assertion `left == right` failed"),
    ("salt-without-the-second-key", _p("    auditors.extend(y_c);\n", ""), _salt, "assertion `left != right` failed"),
]
