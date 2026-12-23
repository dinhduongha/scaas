# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The review of Z1 to Z4 (2026-12-23): what each of its findings names as removable with every test green."""

HEAP = zp("--test secret_heap", "no_secret_is_freed_unwiped")
SHAPE = neg("tax_shape_fixtures")
BUILT = proofs("tax_built_statement")
HEDGE = proofs("tax_salt_hedged")
_wiped = "    let k = Zeroizing::new(v.into_bigint());\n    (n..Fr::<C>::MODULUS_BIT_SIZE as usize).all(|i| !k.get_bit(i))\n"
_low = "    let bits = Zeroizing::new(v.into_bigint());\n"
_refusals = "    st.refusals(skip)?;\n"


def off(name, on, case, test=SHAPE):
    """A refusal of Body::refusals or of the decoder never made."""
    return (name, [(TAX, on, "false")], test, f"{case}: ACCEPTED")


def equation(e):
    line = f"if on(Equation::{e}) {{"
    # E3, E6 and E6′ have a row per leg (review OA-1): leg 0's names the kill
    case = f"{e}_0" if e in ("E3", "E6", "E6Prime") else e
    return (f"without-{e}", [(PROOF, line, line.replace("if on", "if false && on"))], neg("tax_sigma_fixtures"), f"{case}: ACCEPTED")


TASKS["ZR"] = [
    ("bits-of-the-range-check-unwiped", [(BP, _wiped, "    v.into_bigint().to_bits_le().iter().skip(n).all(|b| !b)\n")], HEAP, "N - minAmt"),
    (
        "bits-of-the-proof-grown",
        [
            (BP, _low, "    let bits = Zeroizing::new(v.into_bigint().to_bits_le());\n"),
            (BP, "if bits.get_bit(i) {", "if bits[i] {"),
        ],
        HEAP,
        "a transfer's amount",
    ),
    (
        "witness-lengths-unchecked",
        [(ZETHER, "    if w.v.len() != m || w.gamma_v.len() != m || w.t.len() != m {\n", "    if false {\n")],
        proofs("witness_lengths_checked"),
        "witness_lengths_checked",
    ),
    (
        "short-generators-a-verdict",
        [(PROOF, 'ZError::Generators(\n            "fewer generators', 'ZError::BadStatement(\n            "fewer generators')],
        proofs("tax_roundtrip"),
        "the caller's fault, no verdict",
    ),
    (
        "clientkeys-hole-skipped",
        [(f"{CK}/src/zether-tax.js", ' || legList.some((l) => l === null || typeof l !== "object")', "")],
        ck("zether-tax.test.js", "the statement"),
        "the statement",
    ),
    (
        "token-rules-in-the-verifier",
        [(PROOF, _refusals, _refusals + "    TaxStatement::<C>::decode(statement)?.token_rules(&G::<C>::zero())?;\n")],
        neg("tax_token_rules_are_not_the_verifiers"),
        "the verifier refuses it",
    ),
    (
        "a-stale-balance-named-below",
        [(PROOF, "        if let Some(name) = name.filter(|n| *n != BELOW) {\n", "        if let Some(name) = name {\n")],
        proofs("tax_refused_before_the_salt"),
        "tax_refused_before_the_salt",
    ),
    *(equation(e) for e in ("E1", "E2", "E3", "E4", "E5", "E6", "E6Prime")),
    (
        "without-E7",
        [(PROOF, "        f.equation([(g, z.z_v), (hb, z.z_gv), (v_v, -c), (a_vv, -one)]);\n", "        let _ = (v_v, a_vv);\n")],
        proofs("tax_every_part_bound"),
        "proof byte",
    ),
    (
        "without-E8",
        [(PROOF, "    f.equation([(g, m.z_b), (hb, m.z_gb), (v_b, -c), (a_vb, -one)]);\n", "    let _ = a_vb;\n")],
        proofs("tax_every_part_bound"),
        "proof byte",
    ),
    off("D_out-zero-taken", "self.d_out.is_zero() && on(Check::DOutZero)", "D_out = O"),
    off("key-zero-taken", "keys.iter().any(|k| k.is_zero()) && on(Check::KeyZero)", "Y_0 = O"),
    off("D_aud-zero-taken", "l.d_aud.is_zero() && on(Check::DAudZero)", "D_aud_1 = O"),
    (
        "shared-copy-with-leg-0-alone",
        [(TAX, "            if self.legs[..j].iter().any(shared)", "            if self.legs[..j.min(1)].iter().any(shared)")],
        SHAPE,
        "D_aud_2 = D_aud_1: ACCEPTED",
    ),
    ("shared-C_aud-taken", [(TAX, "o.c_aud == l.c_aud || o.d_aud == l.d_aud", "o.d_aud == l.d_aud")], SHAPE, "C_aud_1 = C_aud_0: ACCEPTED"),
    ("C_aud-without-the-auditor", [(TAX, "!(l.c_aud.is_zero() && l.d_aud.is_zero())", "!l.d_aud.is_zero()")], SHAPE, "C_aud_0: ACCEPTED"),
    ("D_aud-without-the-auditor", [(TAX, "!(l.c_aud.is_zero() && l.d_aud.is_zero())", "!l.c_aud.is_zero()")], SHAPE, "D_aud_0: ACCEPTED"),
    *(
        (f"{name}-without-the-auditor", [(PROOF, "!(z.a_aud.is_zero() && z.a_daud.is_zero() && z.z_t.is_zero())", kept)], SHAPE, f"{case}: ACCEPTED")
        for name, kept, case in (
            ("A_aud", "!(z.a_daud.is_zero() && z.z_t.is_zero())", "A_aud_0"),
            ("A_Daud", "!(z.a_aud.is_zero() && z.z_t.is_zero())", "A_Daud_0"),
            ("z_t", "!(z.a_aud.is_zero() && z.a_daud.is_zero())", "z_t0"),
        )
    ),
    off("op-tag-unread", "b[..32] != op_tag_tax() && skip != Some(Check::OpTag)", "OpTag", neg("tax_decoder_fixtures")),
    off(
        "id-unread",
        "b[32..64] != proof_system_id_tax::<C>() && skip != Some(Check::ProofSystemId)",
        "ProofSystemId",
        neg("tax_decoder_fixtures"),
    ),
    off(
        "length-unread",
        "b.len() != TaxStatement::<C>::len_for(fee_leg) && skip != Some(Check::Length)",
        "Length",
        neg("tax_decoder_fixtures"),
    ),
    ("blindings-zero", [(PROOF, "w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();", "w.gamma_v = w.v.iter().map(|_| Fr::<C>::zero()).collect();")], BUILT, "blinding 0"),
    ("one-blinding", [(PROOF, "w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();", "w.gamma_v = vec![n.next::<C>(); w.v.len()];")], BUILT, "blinding 1"),
    ("salt-without-the-amounts", [(BUILD, "salt_context::<C>(h, acc, y_aud, legs)", "salt_context::<C>(h, acc, y_aud, &[])")], HEDGE, "N is not in the salt"),
    ("salt-without-the-block", [(BUILD, "&block.encode()[..352],", "&block.encode()[..96],")], HEDGE, "taxRateLo is not in the salt"),
    ("salt-without-the-class", [(BUILD, "        &[tax_class],\n", "        &[0 * tax_class],\n")], HEDGE, "taxClass is not in the salt"),
    ("memo-hash-over-the-sealed-part", [(PROOF, "keccak256(&memo));", "keccak256(&memo[16..]));")], BUILT, "memoHash over salt and sealedMemo"),
    ("memo-with-the-other-auditor-flag", [(PROOF, "&ua, &salt, p.auditor, &legs)", "&ua, &salt, !p.auditor, &legs)")], BUILT, "tax_built_statement"),
    ("record-copies-swapped", [(TAX, "                &self.d_out,\n                &l.c_aud,\n                &l.d_aud,\n", "                &self.d_out,\n                &l.d_aud,\n                &l.c_aud,\n")], BUILT, "R"),
    ("auditor-left-out-kept", [(PROOF, "        if self.auditor {\n            self.token_auditor\n", "        if true {\n            self.token_auditor\n")], BUILT, "tax_built_statement"),
    (
        "balance-check-variable-time",
        [(PROOF, "secret_mul(&self.acc.d, &key.x)?", "self.acc.d * key.x")],
        zp("--test secret_mul", "every_x_multiplication"),
        "prove_tax",
    ),
]
