# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z3t: the pool's taxed withdraw with a second auditor, `Z_POOL_OUT_TAX2` (SAU-0014)."""


def _t(name):
    return pool("aud2_tax", name)


def _s(old, new):
    return [(f"{POOL}/tax_sigma.rs", old, new)]


_order = _t("second_tax_transcript_sequence")
_forms = _t("second_tax_link_forms")
_lines = _t("second_tax_each_equation")
_points = _t("second_tax_points")
_keys = _t("second_tax_keys")
_only = _t("second_tax_points_only_with_c")

TASKS["Z3t"] = [
    (
        "a7-not-absorbed",
        _s('        items.extend(sigma.a7.filter(|_| j == 0).map(|p| ("a7", pt(&p))));\n', ""),
        _t("second_tax_commitment_after_the_challenge"),
        "left: Ok([])",
    ),
    ("second-ua-not-absorbed", _s('items.extend([("Y_c", pt(y_c)), ("secondAuditorUA", ua.to_vec())]);', 'items.extend([("Y_c", pt(y_c))]);\n        let _ = ua;'), _order, "assertion `left == right` failed"),
    ("copy-not-absorbed", _s('        items.extend(credit.c_a2.filter(|_| j == 0).map(|p| ("cA2_0", pt(&p))));\n', ""), _order, "assertion `left == right` failed"),
    ("the-twins-init", _s("        Some(_) => INIT_TAX_CREDIT_AUD2,\n", "        Some(_) => INIT_TAX_CREDIT,\n"), _order, "SCAAS-ZETHER-POOL-TAXCREDIT-V1"),
    (
        "l3-of-leg-0-skipped-without-the-copies",
        _s("        if j < p.t_legs() {\n            eqs.push(((TaxEq::L3, j)", "        if p.copies() {\n            eqs.push(((TaxEq::L3, j)"),
        _lines,
        "left: Ok([])",
    ),
    (
        "l7-with-another-legs-response",
        _s("vec![(SLOT_G, l.z_v), (y_c, l.z_t), (a7, -one), (c_a2, -e)]", "vec![(SLOT_G, s.legs[1].z_v), (y_c, l.z_t), (a7, -one), (c_a2, -e)]"),
        _forms,
        "[(L7, 0)]",
    ),
    ("l7-dropped", _s("second.filter(|_| j == 0) {\n            let terms", "second.filter(|_| j == 9) {\n            let terms"), _lines, "left: Ok([])"),
    ("l7-on-leg-1", _s("second.filter(|_| j == 0) {\n            let terms", "second.filter(|_| j == 1) {\n            let terms"), _forms, "(L7, 0)"),
    ("digest-without-the-second-auditor", [(f"{POOL}/tax_ctx.rs", "p.extend(self.second);", "p.extend(self.second.map(|_| [0u8; 32]));")], _t("second_tax_entry"), "digest"),
    ("digest-under-the-twins-struct", [(f"{POOL}/tax_ctx.rs", "Some(_) => (SECOND_PAY_TYPE, SECOND_CTX_TYPE)", "Some(_) => (PAY_TYPE, CTX_TYPE)")], _t("second_tax_entry"), "digest"),
    ("credit-hash-without-the-copy", [(f"{POOL}/tax_ctx.rs", "keccak(&credit.abi())", "keccak(&TaxCredit { c_a2: None, ..credit.clone() }.abi())")], _t("second_tax_entry"), "digest"),
    ("verifier-takes-any-second-key", _s("            || self.second.is_some_and(|(y, _)| self.keys().contains(&y))\n", ""), _keys, "account 0"),
    ("builder-takes-any-second-key", _s("            second_key(y, ua, &self.keys())?;\n", "            second_key(y, ua, &[])?;\n"), _keys, "account 0"),
    ("second-ua-of-another-key", _s("        if self.second.is_some_and(|(y, ua)| zether_ua(&y) != ua) {\n", "        if false {\n"), _keys, "assertion failed"),
    ("copy-may-be-the-identity", _s("let own = p.second.is_some() && own && !skip.identity;", "let own = false && own && !skip.identity;"), _points, "left: Err(BadTaxSigma)"),
    ("commitment-may-be-the-identity", _s("        [y_c, own[0], own[1], c.legs[0].d_a, s.legs[0].a3]\n", "        [y_c, own[0], own[0], c.legs[0].d_a, s.legs[0].a3]\n"), _points, "a7"),
    ("randomness-commitment-may-be-the-identity", _s("        [y_c, own[0], own[1], c.legs[0].d_a, s.legs[0].a3]\n", "        [y_c, own[0], own[1], c.legs[0].d_a, own[0]]\n"), _points, "a3"),
    # with a second auditor `points_ok` refuses an absent point as O; the twin has this rule alone
    ("twins-shape-with-a-copy", _s("(c.c_a2.is_some() != second ||", "((second && c.c_a2.is_none()) ||"), _only, "at the twin: [true, false]"),
    ("twins-shape-with-an-a7", _s("s.a7.is_some() != second)", "(second && s.a7.is_none()))"), _only, "at the twin: [false, true]"),
    ("the-states-points-without-its-auditor", _s("            c.c_a.is_zero() && s.a4.is_zero() && (t || j < p.t_legs())\n", "            c.c_a.is_zero() && (t || j < p.t_legs())\n"), _points, '("a4", 0)'),
    ("the-states-randomness-without-its-auditor", _s("            let t = c.d_a.is_zero() && s.a3.is_zero() && s.z_t.is_zero();\n", "            let t = c.d_a.is_zero() && s.a3.is_zero();\n"), _points, "zT_1"),
    ("l7-with-the-power-of-the-line-before", _s("eqs.last_mut().filter(|_| skip.own_weight)", "eqs.last_mut().filter(|_| true)"), _t("second_tax_l7_has_its_own_weight"), "left: Ok([])"),
    ("t-drawn-for-leg-1", _s("            usize::from(self.second.is_some())\n", "            2 * usize::from(self.second.is_some())\n"), _forms, "leg 1"),
]
