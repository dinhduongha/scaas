# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task Z3: the pool's hidden withdraw with a second auditor (SAU-0013, SAU-0033, SAU-0050)."""


def _t(name):
    return pool("aud2_credit", name)


def _s(old, new):
    return [(f"{POOL}/sigma.rs", old, new)]


# the first lines of `prove_withdraw_second`, no other entry's
_entry = "    let mut seed = os_seed()?;\n    let forge = Forge::default();\n    let (withdraw, copy, _)"
_order = _t("second_credit_transcript_sequence")
_forms = _t("second_credit_forms")
_lines = _t("second_credit_each_equation")
_points = _t("second_credit_points")
_keys = _t("second_credit_keys")

TASKS["Z3"] = [
    (
        "a6-not-absorbed",
        _s('            ("a5", &[("a6", pt(&x.a6))]),\n', ""),
        _t("second_credit_commitment_after_the_challenge"),
        "left: Ok(())",
    ),
    ("second-ua-not-absorbed", _s('let own = [("Y_c", pt(&c.y_c)), ("secondAuditorUA", c.ua.to_vec())];', 'let own = [("Y_c", pt(&c.y_c))];'), _order, "assertion `left == right` failed"),
    ("second-key-not-absorbed", _s('let own = [("Y_c", pt(&c.y_c)), ("secondAuditorUA", c.ua.to_vec())];', 'let own = [("secondAuditorUA", c.ua.to_vec())];'), _order, "assertion `left == right` failed"),
    ("copy-not-absorbed", _s('            ("dWa", &[("cWa2", pt(&x.c_wa2))]),\n', ""), _order, "assertion `left == right` failed"),
    ("the-built-credits-init", _s("    if second {\n        INIT_CREDIT_AUD2\n", "    if second {\n        INIT_CREDIT\n"), _order, "called `Option::unwrap()` on a `None` value"),
    (
        "randomness-line-skipped-without-the-copy",
        _s("!(copy || second.is_some()) || lc(&[g], &[s.z_t])", "!copy || lc(&[g], &[s.z_t])"),
        _lines,
        "line 4, the state's copy false",
    ),
    (
        "copy-line-dropped",
        _s("lc(&[g, second.y_c], &[s.z_w, s.z_t]) == rhs(x.a6, e, x.c_wa2)", "lc(&[g, second.y_c], &[s.z_w, s.z_t]) == rhs(x.a6, e, x.c_wa2) || true"),
        _lines,
        "line 6, the state's copy true",
    ),
    ("ctx-without-the-second-auditor", _s("[c.ua, c.pay_id]", "[[0; 32], c.pay_id]"), _t("second_credit_binds_c_and_the_reference"), "another second auditor"),
    ("ctx-without-the-reference", _s("[c.ua, c.pay_id]", "[c.ua, [0; 32]]"), _t("second_credit_binds_c_and_the_reference"), "another reference"),
    ("ctx-without-the-copy", _s("                    .chain(second.map(|s| s.1))\n", ""), _forms, "circuit 8: digest"),
    (
        "ctx-the-bare-struct-hash",
        _s("    Ok(st.domain.typed(ctx))\n", "    Ok(if second.is_some() { ctx } else { st.domain.typed(ctx) })\n"),
        _forms,
        "circuit 8: digest",
    ),
    (
        "transcript-absorbs-the-reduced-word",
        [
            (f"{POOL}/sigma.rs", "                credit_init(second.is_some()),\n                &st.domain,\n                &digest,\n", "                credit_init(second.is_some()),\n                &st.domain,\n                &fr_bytes(&Fr::from_be_bytes_mod_order(&digest)),\n"),
            (f"{POOL}/sigma.rs", "        credit_init(second.is_some()),\n        &st.domain,\n        digest,\n", "        credit_init(second.is_some()),\n        &st.domain,\n        &fr_bytes(&Fr::from_be_bytes_mod_order(digest)),\n"),
        ],
        _forms,
        "the whole digest",
    ),
    ("verifier-takes-any-second-key", _s("(SecondKey, second.check(&[st.y_rcpt, ya]).is_err()),", "(SecondKey, false),"), _keys, "the payee"),
    ("builder-takes-the-payees-key", _s("c.check(&[st.y_rcpt, ya][..1 + usize::from(copy)])?;", "c.check(&[st.y_rcpt, ya][1..1 + usize::from(copy)])?;"), _keys, "the payee"),
    ("a4-without-the-states-copy", _s("(A4Presence, copy == s.a[3].is_zero()),", "(A4Presence, copy && s.a[3].is_zero()),"), _points, "a4 without the state's copy"),
    ("a4-absent-with-the-states-copy", _s("(A4Presence, copy == s.a[3].is_zero()),", "(A4Presence, !copy && !s.a[3].is_zero()),"), _points, "a4 is O with the state's copy"),
    ("a3-may-be-the-identity", _s("            (A3Zero, s.a[2].is_zero()),\n", ""), _points, "a3 is O"),
    ("a6-may-be-the-identity", _s("            (A6Zero, x.a6.is_zero()),\n", ""), _points, "a6 is O"),
    # either place refuses it; the first gives the name
    ("randomness-point-absent", _s("absent(&c.d_wa, CreditRule::DWaZero) || ", ""), _points, "left: Err(BadCreditSigma)"),
    ("copy-absent", _s(" || absent(&x.c_wa2, CreditRule::CWa2Zero)", "") + _s("            (CWa2Zero, x.c_wa2.is_zero()),\n", ""), _points, "cWa2 is O"),
    ("prover-pays-another-ua", _s("    recipient_ok(st)?;\n" + _entry, _entry), _t("second_credit_recipient"), "another payee's UA proved"),
    ("prover-under-one-seed", _s(_entry, _entry.replace("os_seed()?", "[7u8; 32]")), _t("second_credit_draws"), "two calls, one draw"),
    (
        "opening-of-a-record-without-the-copy",
        # the record's last point read as the copy: an entry, not a refusal
        [
            (f"{SRC}/schnorr.rs", "        if ![6, 11, 16].contains(&(record.len() / n)) || !record.len().is_multiple_of(n) {\n", "        if record.len() < 5 * n || record.len() % n != 0 {\n"),
            (f"{SRC}/schnorr.rs", "            c_aud2: point(5)?,\n", "            c_aud2: point(5.min(record.len() / n - 1))?,\n"),
        ],
        _t("second_credit_opening"),
        "the built record holds no copy for C",
    ),
]
