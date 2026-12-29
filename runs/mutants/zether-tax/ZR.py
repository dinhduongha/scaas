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
_copy = "!(l.c_aud.is_zero() && (own || l.d_aud.is_zero()))"
_unread = "z.a_aud.is_zero() && (randomness || z.a_daud.is_zero() && z.z_t.is_zero());"


def off(name, on, case, test=SHAPE):
    """A refusal of Body::refusals or of the decoder never made."""
    return (name, [(TAX, on, "false")], test, f"{case}: ACCEPTED")


def both(name, file, old, new, case, own, test=SHAPE):
    """One fault, two rows: killed by the built form's negative `case`, and by `own` of the form with a second auditor
    (SAU-0012), whose negatives are one test that ends its assertion with the case's id."""
    return [
        (name, [(file, old, new)], test, f"{case}: ACCEPTED"),
        (f"{name}-second", [(file, old, new)], zp("--test aud2_tax", "aud2_tax_negatives_alone"), f"failed: {own}\n"),
    ]


def equation(e):
    line = f"if on(Equation::{e}) {{"
    # E3 has a row per leg (review OA-1): leg 0's names the kill
    case = f"{e}_0" if e == "E3" else e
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
    *(equation(e) for e in ("E1", "E2", "E3", "E4", "E5")),
    # per leg too, each behind its form's condition
    *both("without-E6", PROOF, "if st.auditor_on() && on(Equation::E6) {", "if false && on(Equation::E6) {", "E6_0", "E6_0", neg("tax_sigma_fixtures")),
    *both(
        "without-E6Prime",
        PROOF,
        "if randomness && on(Equation::E6Prime) {",
        "if false && on(Equation::E6Prime) {",
        "E6Prime_0",
        "E6Prime_0: D_aud_0 of another t, no state's copy",
        neg("tax_sigma_fixtures"),
    ),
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
    # with the state's copies; leg 0's without them: the second auditor's list Z2, randomness-point-may-be-zero
    *both("D_aud-zero-taken", TAX, "            if l.d_aud.is_zero() && on(Check::DAudZero) {", "            if false {", "D_aud_1 = O", "D_aud_1 = O"),
    (
        "shared-copy-with-leg-0-alone",
        [(TAX, "            if self.legs[..j].iter().any(shared)", "            if self.legs[..j.min(1)].iter().any(shared)")],
        SHAPE,
        "D_aud_2 = D_aud_1: ACCEPTED",
    ),
    ("shared-C_aud-taken", [(TAX, "o.c_aud == l.c_aud || o.d_aud == l.d_aud", "o.d_aud == l.d_aud")], SHAPE, "C_aud_1 = C_aud_0: ACCEPTED"),
    # leg 0's D_aud, A_Daud and z_t are read with a second auditor: its negatives of those start at leg 1
    *both("C_aud-without-the-auditor", TAX, _copy, "!(own || l.d_aud.is_zero())", "C_aud_0", "C_aud_0"),
    *both("D_aud-without-the-auditor", TAX, _copy, "!l.c_aud.is_zero()", "D_aud_0", "D_aud_1"),
    *both("A_aud-without-the-auditor", PROOF, _unread, "randomness || z.a_daud.is_zero() && z.z_t.is_zero();", "A_aud_0", "A_aud_0"),
    *both("A_Daud-without-the-auditor", PROOF, _unread, "z.a_aud.is_zero() && (randomness || z.z_t.is_zero());", "A_Daud_0", "A_Daud_1"),
    *both("z_t-without-the-auditor", PROOF, _unread, "z.a_aud.is_zero() && (randomness || z.a_daud.is_zero());", "z_t0", "z_t1"),
    *both("op-tag-unread", TAX, "b[..32] != tag && skip != Some(Check::OpTag)", "false", "OpTag", "OpTag", neg("tax_decoder_fixtures")),
    *both("id-unread", TAX, "b[32..64] != id && skip != Some(Check::ProofSystemId)", "false", "ProofSystemId", "ProofSystemId", neg("tax_decoder_fixtures")),
    *both("length-unread", TAX, "b.len() != len && skip != Some(Check::Length)", "false", "Length", "Length", neg("tax_decoder_fixtures")),
    ("blindings-zero", [(PROOF, "w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();", "w.gamma_v = w.v.iter().map(|_| Fr::<C>::zero()).collect();")], BUILT, "blinding 0"),
    ("one-blinding", [(PROOF, "w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();", "w.gamma_v = vec![n.next::<C>(); w.v.len()];")], BUILT, "blinding 1"),
    ("salt-without-the-amounts", [(BUILD, "salt_context::<C>(h, acc, auditors, legs)", "salt_context::<C>(h, acc, auditors, &[])")], HEDGE, "N is not in the salt"),
    (
        "salt-without-the-amounts-second",
        [(BUILD, "salt_context::<C>(h, acc, auditors, legs)", "salt_context::<C>(h, acc, auditors, &[])")],
        zp("--test aud2_tax", "aud2_tax_salt_hedged"),
        "T is not in the salt",
    ),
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
