# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R1: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

SIGMA = f"{R_POOL} --test sigma"


def r1(name, edits, test_file, test, expect):
    """A review round 1 mutant (scratchpad STATUS Z-<n>): the fix undone, killed by `test` in tests/<test_file>.rs at
    its own failure text."""
    return (name, edits, f"{R_POOL} --test {test_file} {test}", expect)


# The L0 review's round 1 fixes (Z-1 ... Z-32), one or more mutants per fix
TASKS["R1"] = [
    # Z-1: the key bound to its circuitId
    r1("z1-strict-no-key-id", [(ST, "    if vk.circuit_id() != Some(circuit_id) {\n", "    if false {\n")],
       "forged", "strict_binds_circuit_to_key", "key 17 accepted as circuit 16"),
    r1("z1-withdraw-no-key-id",
       [(SIG, "    key_is(vk.circuit_id(), var.id().id())?;\n    let nb = ", "    let nb = ")],
       "sigma", "entries_bind_circuit_to_key", "key 9 accepted as circuit 13"),
    r1("z1-deposit-no-key-id",
       [(SIG, "    key_is(vk.circuit_id(), 18)?;\n    let b = match vk.cp_bases", "    let b = match vk.cp_bases")],
       "sigma", "entries_bind_circuit_to_key", "a key of no circuitId accepted as the deposit's"),
    r1("z1-prover-no-key-id", [(SIG, "    key_is(pk.vk.circuit_id(), var.id().id())?;\n", "")],
       "sigma", "entries_bind_circuit_to_key", "the prover took key 13 for circuit 9"),
    # Z-21: the unlinked public-amount withdraws through the entry, ctx = ZAP-19's digest
    r1("z21-prover-plain-refused",
       [(SIG, "    key_is(pk.vk.circuit_id(), var.id().id())?;\n",
         "    if !(var.hidden || var.link) {\n        return Err(SigmaError::Input(\"no committed value\"));\n    }\n"
         "    key_is(pk.vk.circuit_id(), var.id().id())?;\n")],
       "sigma", "plain_withdraw_by_the_entry", "no committed value"),
    r1("z21-verify-plain-refused", [(SIG, "    if vk.cp_bases.len() != nb\n", "    if nb == 0 || vk.cp_bases.len() != nb\n")],
       "sigma", "plain_withdraw_by_the_entry", "left: Err(BadProof)"),
    # Z-6: the pool deposit's leg key is the token's H_pool (zether-prover)
    ("z6-sink-unchecked",
     [(f"{ZP}/src/zether.rs", "        if self.pool\n            && encode_point::<C>(&self.legs[0].y_t)\n",
       "        if false\n            && encode_point::<C>(&self.legs[0].y_t)\n")],
     f"{R_ZP} pool_sink_is_the_tokens", "another token's sink passed the statement check"),    # Z-3: the call's keys are non-identity subgroup points
    r1("z3-rcpt-unchecked", [(SIG, "        key_ok(&st.y_rcpt, ", "        (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.y_rcpt, ")],
       "sigma", "identity_keys_refused", "Y_rcpt = O accepted"),
    r1("z3-ya-unchecked", [(SIG, "        key_ok(&ya, ", "        (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&ya, ")],
       "sigma", "identity_keys_refused", "Y_a = O (the credit's copy) accepted"),
    r1("z3-hpool-unchecked", [(SIG, "    key_ok(&st.h_pool, ", "    (|_: &G1Affine, _: &str| Ok::<(), SigmaError>(()))(&st.h_pool, ")],
       "sigma", "identity_keys_refused", "H_pool = O accepted"),
    # Z-7: a hidden withdraw's recipient is the UA of Y_rcpt
    r1("z7-prover-unchecked",
       [(SIG, "    if var.hidden {\n        recipient_ok(st)?;\n    }\n    let mut seed = os_seed()?;\n", "    let mut seed = os_seed()?;\n")],
       "sigma", "recipient_is_the_keys_ua", "the prover encrypted to a key other than the recipient's"),
    r1("z7-verify-unchecked",
       [(SIG, "    if var.hidden {\n        recipient_ok(st)?;\n    }\n    if let Some((c, _)) = &out.credit {",
         "    if let Some((c, _)) = &out.credit {")],
       "sigma", "recipient_is_the_keys_ua", "a credit to a key other than the recipient's verified"),
    # Z-5: the pool deposit proves the transfer it prepared, the digest bound and nothing else changed
    ("z5-transfer-moves",
     [(f"{ZP}/src/zether.rs", "    st.header.binding = Binding::Unwrap(statement_digest);\n",
       "    st.header.binding = Binding::Unwrap(statement_digest);\n    st.header.salt[15] ^= 1;\n")],
     f"{R_ZP} pool_transfer_independent_of_digest", "the proved transfer is not the prepared one"),
    # Z-9: the credit's auditor copy is the statement's credit_copy
    r1("z9-copy-unchecked", [(SIG, "if copy != st.credit_copy {", "if copy != st.credit_copy && false {")],
       "sigma", "credit_copy_is_the_statements", "verified against credit_copy"),
    r1("z9-copy-unchecked-second", [(SIG, "if copy != st.credit_copy {", "if copy != st.credit_copy && false {")],
       "aud2_credit", "second_credit_points", "right: Err(AuditorCopy)"),
    # Z-10: the verified result carries the verified digest and public fields
    r1("z10-result-unchecked", [(SIG, "    if out.digest != digest || out.public != public {", "    if false {")],
       "sigma", "result_fields_are_the_verified", "a result with another digest verified"),
    # Z-11: the product deposit prover checks the transfer's opening
    r1("z11-opening-unchecked", [(SIG, "        || (gen() * s).into_affine() != st.d_out\n", "        && (gen() * s).into_affine() != st.d_out\n")],
       "sigma", "deposit_opening_checked", "a deposit with another v than the transfer's was proved"),
    # Z-22, Z-16, Z-12, Z-25: named refusals of out-of-range inputs
    r1("z22-w-truncated", [(SIG, "        if b[1..].iter().any(|l| *l != 0) {", "        if false {")],
       "sigma", "public_w_is_a_uint64", "a w ≥ 2^64 digested as its low 64 bits"),
    r1("z16-path-unbounded",
       [(f"{POOL}/src/tree.rs", "        if u64::from(index) >= self.next || index as usize >= self.leaves.len() {", "        if false {")],
       "note", "path_bounded", "past the last leaf"),
    r1("z12-shape-unchecked", [(f"{POOL}/src/setup.rs", "    (t.g1.len() >= 2 && t.g2.len() >= 2)", "    (true)")],
       "setup", "malformed_strings_refused", "a string of one G2 power reached the key generator"),
    r1("z25-bases-unchecked",
       [(f"{POOL}/src/plonk/cp.rs", "    if n.checked_add(2).is_none_or(|m| g.len() < m) || j as usize >= n || !n.is_power_of_two() {",
         "    if false {")],
       "setup", "bases_checked", "index out of bounds"),
    # Z-4: no nonce log in a product build; witnesses print no secret
    ("z4-trace-logs",
     [(SIG, "        #[cfg(feature = \"test-hooks\")]\n        pub draws: Vec<Draw>,", "        pub draws: Vec<Draw>,")],
     R_POOL.replace(" --features test-hooks", "") + " --lib keeps_no_secret", "the product trace kept a drawn secret"),
    ("z4-debug-prints",
     [(WD, "        f.write_str(\"WithdrawWit { .. }\")", "        f.write_str(&format!(\"{:?}\", self.ask))")],
     R_POOL.replace(" --features test-hooks", "") + " --lib witness_debug_shows_no_secret", "a witness printed its secret"),
    # Z-18: a label's nonce a decimal string in derive.json (the generator, then the committed file's check)
    ("z18-nonce-number",
     [(f"{ZP}/src/vectors.rs", '"source": s as u8, "nonce": n.to_string(),', '"source": s as u8, "nonce": n,')],
     R_ZP.replace(" --lib", " --test vectors pool_vectors_numbers_are_js_safe"), "is not a JS-safe integer"),
    # Z-17: --check opens only the generator's own inputs
    ("z17-any-input",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "            if !INPUTS.contains(&i.as_str()) {\n", "            if false {\n")],
     f"{R_POOL} --test vectors check_refuses_unexpected_input", "the named path was opened"),
    # Z-19: the transcript's [tau]_2 is the digest's beta_h; the columns' shared bases are the first's
    ("z19-transcript-power",
     [(f"{PLONK}/transcript.rs", "        vk.open_key\n            .beta_h\n", "        vk.open_key.powers_of_h[1]\n")],
     f"{R_POOL} --test sigma verifier_reads_only_the_pinned_key", "the transcript read a power the digest does not bind"),
    # Z-15: the published deposit negative proved under the statement it is published with (the old construction:
    # proved under dstmt(V), published as dstmt(V + 1)); the generator's isolation check refuses it
    ("z15-swapped-statement",
     [(f"{POOL}/src/bin/zether-pool-vectors.rs", "self.deposit(V + 1, V, 61, Forge::default());", "self.deposit(V, V, 61, Forge::default());"),
      (f"{POOL}/src/bin/zether-pool-vectors.rs", "isolated_deposit(self.vk(18), &dst2, &do2,", "isolated_deposit(self.vk(18), &dstmt(V + 1), &do2,")],
     f"{R_POOL} --test vectors check_regenerates", "not isolated"),
    # Z-32 (Codex A-17): the credit without the copy requires zT = 0
    ("a17-zt-unchecked",
     [(SIG, "s.a[2].is_zero() && s.a[3].is_zero() && s.z_t.is_zero()", "s.a[2].is_zero() && s.a[3].is_zero()")],
     f"{R_POOL} --test sigma credit_without_copy", "zT"),
    # Z-32 (Codex C-13): each role's PoK checked by the full entry
    ("c13-credit-pok-ignored",
     [(SIG, "                &s.pok,\n            )?;", "                &s.pok,\n            )\n            .ok();")],
     f"{R_POOL} --test sigma each_role_checks_its_pok", "credit"),
    ("c13-link-pok-ignored",
     [(SIG, "                &l.pok,\n            )?;", "                &l.pok,\n            )\n            .ok();")],
     f"{R_POOL} --test sigma each_role_checks_its_pok", "auditor link"),
    # Z-32 (Codex A-19): one zeta-in-domain check for the prover and the verifier
    ("a19-zeta-unchecked",
     [(PM, "zeta.pow([n as u64]).is_one()", "false && zeta.pow([n as u64]).is_one()")],
     R_POOL.replace(" --features test-hooks", "") + " --lib zeta_in_domain_exact", "not refused"),
    # Z-2: no bare PLONK verifier in a product build (the doc test plonk_verify_not_public, without test-hooks)
    ("z2-verify-public",
     [(PM, "#[cfg(feature = \"test-hooks\")]\npub fn verify(", "pub fn verify(")],
     R_POOL.replace(" --features test-hooks", "") + " --doc", "Test compiled successfully, but it's marked `compile_fail`"),
]
