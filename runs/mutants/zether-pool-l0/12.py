# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task 12: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

SIG = f"{POOL}/src/sigma.rs"


def m12(name, edits, test, expect=None):
    """A Task 12 mutant, killed by `test` in tests/sigma.rs: its own failure text, else the test's failure header."""
    return (name, edits, f"{R_POOL} --test sigma {test}", expect or f"---- {test} stdout ----")


def m12c(name, edits, test, expect):
    """The same fault on the form with a second auditor (SAU-0013), killed by `test` in tests/aud2_credit.rs."""
    return (name, edits, f"{R_POOL} --test aud2_credit {test}", expect)


def reduced(ctx):
    """`sig-digest-reduced`: a transcript absorbs `digest mod r` at one call site."""
    return ctx.replace("&st.digest,\n", "&fr_bytes(&Fr::from_be_bytes_mod_order(&st.digest)),\n", 1).replace(
        "&digest,\n", "&fr_bytes(&Fr::from_be_bytes_mod_order(&digest)),\n", 1
    ).replace(" digest,", " &fr_bytes(&Fr::from_be_bytes_mod_order(digest)),", 1)


DEP_SIGMA = "        &st.digest,\n        deposit_items(st, &b, &ccp, leaf, &a1, &a2),\n"
DEP_POK = "        &st.digest,\n        1,\n        &proof.to_bytes(),\n"
CR_SIGMA = "                &digest,\n                credit_items(st, &y, &b, &cr, &a, own),\n"
CR_EQ4 = "        !(copy || second.is_some()) || lc(&[g], &[s.z_t]) == rhs(s.a[2], e, c.d_wa),\n"
# the auditor link and its PoK: `audit_prove`, which every withdraw with the link calls, the one with a second auditor too
AU_SIGMA = "    let (e, rec) = run(INIT_AUDIT, &st.domain, digest, items);\n"
AU_NONCE = "    let ku_l = Fr::rand(rng);\n"
W_POK2 = "                &digest,\n                2,\n                &pb,\n                &b,\n"
W_POK3 = "        digest,\n        3,\n        proof,\n        b,\n"
H_RCPT = "            st.recipient,\n            fr_bytes(&p.wmemo),\n            st.relayer,\n            u256(st.fee),\n"
P_RCPT = "                st.recipient,\n                u256(amount),\n                st.relayer,\n                u256(st.fee),\n"


def reuse(line, pair):
    """`pr-reuse-cp-*`: the entry keeps its first call's blinders of one role (a static), all else fresh."""
    ind = line[: len(line) - len(line.lstrip())]
    return line.replace(
        f"{ind}let {pair} = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n",
        f"{ind}static PREV: std::sync::OnceLock<(Fr, Fr)> = std::sync::OnceLock::new();\n"
        f"{ind}let {pair} = *PREV.get_or_init(|| (Fr::rand(&mut rng), Fr::rand(&mut rng)));\n",
    )


def drop_eq(name, line, test):
    """`sig-drop-eq-<link>-<n>`: the reference verifier without one equation of a link (Fable FZ-5)."""
    ind = line[: len(line) - len(line.lstrip())]
    return m12(name, [(SIG, line, f"{ind}true,\n")], test)


R0 = "    let (r0, r1) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"
R0W = "        let (r0w, r1w) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"
R0L = "        let (r0l, r1l) = (Fr::rand(&mut rng), Fr::rand(&mut rng));\n"

TASKS["12"] = [
    # ZAP-68: the PoK's k_u = the link's amount nonce, every other nonce fresh, per pair
    m12("sig-reuse-ku-kv-deposit", [(SIG, "    let ku = Fr::rand(&mut rng);\n", "    let ku = kv;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    m12("sig-reuse-ku-kv-credit", [(SIG, "            let ku_w = Fr::rand(&mut rng);\n", "            let ku_w = kw;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    m12("sig-reuse-ku-kv-auditor", [(SIG, AU_NONCE, "    let ku_l = kl;\n")],
        "nonce_log_no_repeat", "a nonce repeated"),
    *(m12c(f"sig-reuse-ku-kv-{link}-second", [(SIG, line, line.replace(rand, nonce))], "second_credit_draws",
           "a nonce repeated")
      for link, line, rand, nonce in (
          ("credit", "            let ku_w = Fr::rand(&mut rng);\n", "Fr::rand(&mut rng)", "kw"),
          ("auditor", AU_NONCE, "Fr::rand(rng)", "kl"))),
    m12("sig-skip-entry-digest", [(SIG, '    t.absorb("stmt", stmt.to_vec());\n', "")],
        "pok_negatives", "another entry's digest accepted"),
    m12("sig-zero-challenge-ok", [(SIG, "    if e.is_zero() {\n", "    if false {\n")], "zero_challenge_refused"),
    # Codex Z-1, Fable FZ-7: one transcript absorbs digest mod r (the credit's with a second auditor: its runner's list Z3,
    # transcript-absorbs-the-reduced-word)
    m12("sig-digest-reduced-credit", [(SIG, CR_SIGMA, reduced(CR_SIGMA))], "hidden_withdraw_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-auditor", [(SIG, AU_SIGMA, reduced(AU_SIGMA))], "hidden_withdraw_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-deposit", [(SIG, DEP_SIGMA, reduced(DEP_SIGMA))], "deposit_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-pok-deposit", [(SIG, DEP_POK, reduced(DEP_POK))], "deposit_linked",
        "the digest not absorbed unreduced"),
    m12("sig-digest-reduced-pok-withdraw", [(SIG, W_POK2, reduced(W_POK2)), (SIG, W_POK3, reduced(W_POK3))],
        "hidden_withdraw_linked", "the digest not absorbed unreduced"),
    m12c("sig-digest-reduced-auditor-second", [(SIG, AU_SIGMA, reduced(AU_SIGMA))], "second_credit_forms",
         "SCAAS-ZETHER-POOL-AUDIT-V1: the whole digest"),
    *(m12c(f"sig-digest-reduced-pok-{role}-second", [(SIG, line, reduced(line))], "second_credit_forms",
           ": the whole digest")
      for role, line in (("credit", W_POK2), ("auditor", W_POK3))),
    # Fable FZ-5: each equation, killed by the negative that only it refuses
    drop_eq("sig-drop-eq-deposit-1", "            lc(&[gen(), st.h_pool], &[s.z_v, s.z_s]) == rhs(s.a1, e, st.c_out),\n",
            "deposit_wrong_v"),
    drop_eq("sig-drop-eq-deposit-2", "            lc(&[b.0, b.1, b.2], &[s.z_v, s.z_r0, s.z_r1]) == rhs(s.a2, e, out.ccp),\n",
            "cp_value_mismatch_deposit"),
    drop_eq("sig-drop-eq-auditor-1", "        lc(&[g, ya], &[l.z_l, l.z_t]) == rhs(l.a2, e, l.c_a),\n", "audit_wrong_label"),
    drop_eq("sig-drop-eq-auditor-2", "        lc(&[g], &[l.z_t]) == rhs(l.a1, e, l.d_a),\n", "audit_wrong_t"),
    drop_eq("sig-drop-eq-auditor-3", "        lc(&[b.0, b.1, b.2], &[l.z_l, l.z_r0, l.z_r1]) == rhs(l.a3, e, l.ccp),\n",
            "cp_value_mismatch_auditor"),
    drop_eq("sig-drop-eq-credit-1", "        lc(&[g, st.y_rcpt], &[s.z_w, s.z_s]) == rhs(s.a[1], e, c.c_w),\n",
            "credit_wrong_w"),
    drop_eq("sig-drop-eq-credit-2", "        lc(&[g], &[s.z_s]) == rhs(s.a[0], e, c.d_w),\n", "credit_wrong_s"),
    drop_eq("sig-drop-eq-credit-3", "        !copy || lc(&[g, ya], &[s.z_w, s.z_t]) == rhs(s.a[3], e, c.c_wa),\n",
            "credit_copy_wrong_w"),
    drop_eq("sig-drop-eq-credit-4", CR_EQ4, "credit_copy_wrong_t"),
    m12c("sig-drop-eq-credit-4-second", [(SIG, CR_EQ4, "        true,\n")], "second_credit_each_equation",
         "line 4, the state's copy true"),
    drop_eq("sig-drop-eq-credit-5", "        lc(&[b.0, b.1, b.2], &[s.z_w, s.z_r0, s.z_r1]) == rhs(s.a[4], e, c.ccp_w),\n",
            "cp_value_mismatch_credit"),
    # Fable FZ-3: the reference without the PoK and the Σ calls
    m12("sig-skip-pok+sigma", [(SIG, "    let (do_sigma, do_pok) = (!skip.sigma, !skip.pok);\n",
                                "    let (do_sigma, do_pok) = (false, false);\n")],
        "cp_out_of_span", "forgedCpOnPublicRow accepted"),
    # Fable F13-1, F14-5, Codex AC-6: ctx off the public inputs (the ragequit); the digest without one field, both encoders
    m12("c-free-ctx", [(f"{POOL}/src/circuit/ragequit.rs", "            self.ctx,\n", "")], "retarget_refused",
        "ragequit ctx retargeted"),
    m12("pr-digest-skip-recipient",
        [(SIG, H_RCPT, H_RCPT.replace("            st.recipient,\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                st.recipient,\n", "", 1))],
        "retarget_refused", "the call's digest"),
    m12("pr-digest-skip-fee",
        [(SIG, H_RCPT, H_RCPT.replace("            u256(st.fee),\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                u256(st.fee),\n", "", 1))],
        "retarget_refused", "the call's digest"),
    m12("pr-digest-skip-relayer",
        [(SIG, H_RCPT, H_RCPT.replace("            st.relayer,\n", "", 1)),
         (SIG, P_RCPT, P_RCPT.replace("                st.relayer,\n", "", 1))],
        "retarget_refused", "the call's digest"),
    *(m12c(f"pr-digest-skip-{field}-second", [(SIG, H_RCPT, H_RCPT.replace(f"            {line},\n", "", 1))],
           "second_credit_forms", "circuit 8: digest")
      for field, line in (("recipient", "st.recipient"), ("fee", "u256(st.fee)"), ("relayer", "st.relayer"))),
    # Codex Y-9: one role's preparation reused across calls
    m12("pr-reuse-cp-v", [(SIG, R0, reuse(R0, "(r0, r1)"))], "calls_fresh_per_role", "role 1 (v): cCp repeated"),
    m12("pr-reuse-cp-w", [(SIG, R0W, reuse(R0W, "(r0w, r1w)"))], "calls_fresh_per_role", "role 2 (w): cCpW repeated"),
    m12("pr-reuse-cp-label", [(SIG, R0L, reuse(R0L, "(r0l, r1l)"))], "calls_fresh_per_role",
        "role 3 (label): cCp repeated"),
    # P6, Codex Y-4: the seed reaches the PLONK blinding only
    m12("pr-seed-plonk-only", [(SIG, "    let draws = ChaCha20Rng::from_seed(s);\n",
                                "    let draws = ChaCha20Rng::from_seed(*os_seed()?);\n")],
        "seeded_call_reproducible", "one seed, two outputs"),
]
