# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 13 (PQP-0020, PQP-0021, PQP-0024, PQP-0091, PQP-0114; controller's additions 1-7): the deposits. Each mutant is killed
# by its named test of tests/pqz_pool_deposit.rs, run alone (feature vectors: the counters), with that test's own failure text.
# No mutant for hidden_deposit's comparison of the built PqzAuth with the shown terms: the same terms were compared before the
# keys, so nothing reaches it with another; the cosigner's twin of that line has its mutants below.
_D13 = f"{UA}/src/facade/pqz_pool/deposit.rs"
_C13 = f"{UA}/src/facade/pqz_pool/custody.rs"
_T13 = f"{UA}/src/facade/pqz_pool/typed.rs"
_S13 = f"{UA}/src/facade/pqz/step1.rs"
_L13 = f"{UA}/src/facade/pqz/leg.rs"


def _t13(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


_CHANGED = _t13("step1_refused_on_changed_term")
_BEFORE = _t13("step1_refusal_before_key")
_COMPLETE = _t13("complete_refusal_before_key")
_COSIGN = _t13("cosign_hidden_deposit_over_the_attestation")
_COSIGN_PUB = _t13("cosign_public_deposit_over_the_attestation")
_PUB = _t13("public_deposit_refused_on_changed_term")
_SALT = _t13("every_deposit_draws_its_salt")
_DIGITS = _t13("v::step1_digits_recovered_by_reencryption")
_OWNER = _t13("v::deposit_for_other_owner_uses_depositors_seed")
_STEP2 = _t13("step2_proof_verifies")

_AGREED = _t13("a_deposit_needs_agreed_reads")
_MODE = _t13("the_shown_mode_is_the_mode_read")

TASKS["13"] = [
    # Step 5's four
    (
        "fold-omits-delivery",
        [
            (
                _C13,
                '    let delivery = crate::keccak256(&abi_encode(&["PqzPoolDelivery"], &[delivery])?);\n',
                '    let _ = abi_encode(&["PqzPoolDelivery"], &[delivery])?;\n    let delivery = [0u8; 32];\n',
            )
        ],
        _t13("step1_memohash_folds_commitment_and_delivery"),
        "the row's memoHash",
    ),
    (
        "step1-auth-before-proof",
        [
            (
                _D13,
                "        let r = step1.prove(salt, fold)?;\n",
                "        let early = by.map(|s| s.sign_auth(&[0; 32])).transpose()?;\n        let r = step1.prove(salt, fold)?;\n",
            ),
            (_D13, "        let signature = by.map(|s| s.sign_auth(&digest)).transpose()?;\n", "        let signature = early;\n"),
        ],
        _t13("step1_auth_signed_after_proof"),
        "signed after the proof",
    ),
    (
        "step1-expect-skips-payee",
        [(_D13, "        shown_is(shown.payee == a.payee.map(payee_terms))?;\n", "        shown_is(shown.payee.is_some() == a.payee.is_some())?;\n")],
        _CHANGED,
        "changed: payee 0",
    ),
    (
        "other-owner-rho-from-payee-request",
        [
            (
                _D13,
                "            rho: self.deposit_rho(set, t, salt)?,\n",
                "            rho: self.deposit_rho(set, t, core::array::from_fn(|i| r.recipient[i]))?,\n",
            )
        ],
        _OWNER,
        "hidden: the payee opens that rho",
    ),
    # the comparisons before the keys
    ("step1-terms-compared-late", [(_D13, "        shown_is(shown.terms == *t)?;\n", "")], _CHANGED, "pool: no key used"),
    ("step1-lines-unchecked", [(_D13, "        shown_is(shown.lines == lines)?;\n        let pk_pool", "        let _ = &lines;\n        let pk_pool")], _CHANGED, "changed: line 0 not shown"),
    ("line-lock-dropped", [(_D13, "        if modes.named_asp {\n", "        if false {\n")], _CHANGED, "the lines of NAMED_ASP under LINEAGE"),
    ("step1-account-of-another", [(_D13, '            || !is("ua", &t.depositor)\n', "")], _BEFORE, "ua"),
    (
        "step1-verification-unchecked",
        [(_D13, "            || offchain != matches!(t.verification, Verification::Offchain { .. })\n", "            || (offchain && t.fee == u64::MAX)\n")],
        ua_test("--features vectors --test pqz3k -- --exact handle::pool::step_1_holds_the_terms_verification_to_the_token"),
        "Registry",
    ),
    (
        "step1-term-among-the-words",
        [(_D13, "            if o.insert(k.into(), v).is_some() {\n", "            if o.insert(k.into(), v).is_some() && k.is_empty() {\n")],
        _BEFORE,
        "amount",
    ),
    (
        "step1-receiver-among-the-words",
        [(_S13, "            if debit.insert(k.into(), v.into()).is_some() {\n", "            if debit.insert(k.into(), v.into()).is_some() && k.is_empty() {\n")],
        _BEFORE,
        "toUA",
    ),
    (
        "step1-any-signer",
        [(_D13, "            Some(s) if s.holder(&domain.chain_uid)? == self.0.ua => Ok(()),\n", "            Some(s) if s.holder(&domain.chain_uid).is_ok() => Ok(()),\n")],
        _BEFORE,
        "another UA's key",
    ),
    (
        "step1-signed-under-another-purpose",
        [(_T13, 'self.sign_under("zether-auth", digest)', 'self.sign_under("metatx", digest)')],
        _t13("step1_is_op1_to_the_sink_signed_as_confirmed"),
        "op 1's purpose",
    ),
    # the note and its delivery
    (
        "step1-salt-fixed",
        [(_D13, "        let salt = fresh_salt(given)?;\n        let beta", "        let salt = given.unwrap_or([7; 16]);\n        let beta")],
        _SALT,
        "step 1: a fresh salt a build",
    ),
    (
        "public-salt-fixed",
        [(_D13, "        let salt = fresh_salt(given)?;\n        let (pre", "        let salt = given.unwrap_or([7; 16]);\n        let (pre")],
        _SALT,
        "public: a fresh salt a build",
    ),
    (
        "delivery-anchored-to-the-precommitment",
        [(_D13, "a.payee, t.amount, beta, salt, &c, seed)?;", "a.payee, t.amount, beta, salt, &pre, seed)?;")],
        _STEP2,
        "the payee opens it",
    ),
    (
        "delivery-seals-beta-zero",
        [(_D13, "            v,\n            beta,\n            rho:", "            v,\n            beta: beta && v == 0,\n            rho:")],
        _STEP2,
        # B0 item 9: step 2 refuses first (the creator memo's β is not the commitment's); its unwrap now says so
        "step 2 proved from the landed step 1",
    ),
    # step 2
    (
        "complete-commitment-unchecked",
        [(_D13, "        if step1_commitment(set, m, &dom, &pre, beta)? != *a.commitment {\n", "        if step1_commitment(set, m, &dom, &pre, beta)? == [0; 8] {\n")],
        _COMPLETE,
        "no memo, another owner's",
    ),
    (
        "complete-beta-under-lineage",
        [(_D13, "        if beta && !a.creator {\n", "        if beta && !a.creator && a.deposit_no == 0 {\n")],
        _COMPLETE,
        "beta under LINEAGE: no proof",
    ),
    (
        "complete-credit-of-another-pool",
        [(_D13, "        if (s.chain_id, s.chain_uid, s.token, s.from_ua)\n            != (d.chain_id, d.chain_uid, d.contract, self.0.ua)\n", "        if (s.chain_id, s.chain_uid, s.from_ua) != (d.chain_id, d.chain_uid, self.0.ua)\n")],
        _COMPLETE,
        "another pool's credit: no key used",
    ),
    (
        "complete-any-transfer",
        [(_S13, "        if e.m != 1 || e.owner(0)? != crate::pqz_pool_sink() {\n", "        if e.m != 1 {\n")],
        _COMPLETE,
        "no sink credit: no key used",
    ),
    (
        "credit-u-unchecked",
        [(_L13, "    let same = enc.0.u[..].ct_eq(u) & v_eq;\n", "    let _ = u;\n    let same = v_eq;\n")],
        _DIGITS,
        "byte 7 changed",
    ),
    (
        "credit-v-unchecked",
        [(_L13, "    let same = enc.0.u[..].ct_eq(u) & v_eq;\n", "    let _ = v_eq;\n    let same = enc.0.u[..].ct_eq(u);\n")],
        _DIGITS,
        "byte 18439 changed",  # the first of v_t's changed bytes at n2304-kmax4096
    ),
    # the public deposit
    ("public-terms-compared-late", [(_D13, '        confirmed(&d.typed_data("PqzPoolPublicDeposit", &deposit)?, shown)?;\n', "")], _PUB, "token: no key used"),
    ("public-payee-compared-late", [(_D13, "        shown_is(*payee == a.payee.map(payee_terms))?;\n", "        let _ = payee;\n")], _PUB, "payee: no key used"),
    (
        "public-lines-unchecked",
        [(_D13, "        shown_is(lines == want)?;\n", "        let _ = (lines, want);\n")],
        _PUB,
        "changed: no line",
    ),
    # the cosigner
    (
        "cosign-any-deposit",
        [(_D13, "    shown_is(shown.terms.rebuilt(&auth)? == digest)?;\n    // the statement's own header", "    // the statement's own header")],
        _COSIGN,
        # B0 item 9: the rebuilt digest is the check of every shown term; the first changed is the pool (measured again after B-1:
        # the statement's own digest in a changed domain is refused as Argument, which the test does not take)
        "changed: pool",
    ),
    *(
        (f"rebuilt-skips-{name}", [(_D13, line, line.partition("\n")[2])], _COSIGN, f"changed: {term}")
        for name, term, line in (
            ("registry", "registry", '            ("registry", json!(to_hex(&self.registry))),\n'),
            ("fee", "fee", '            ("fee", json!(self.fee)),\n'),
            ("from", "depositor", '            ("from", json!(to_hex(&self.depositor))),\n'),
            ("beneficiary", "beneficiary", '            ("beneficiary", json!(to_hex(&self.beneficiary))),\n'),
            ("shield-in", "shield_in", '            ("shieldIn", json!(self.shield_in)),\n            ("auditorOn"'),
            ("auditor", "auditor", '            ("auditorOn", json!(self.auditor)),\n'),
            ("valid-until", "valid_until_block", '            ("validUntilBlock", json!(self.valid_until_block)),\n            ("binding"'),
            ("binding", "mode", '            ("binding", json!(to_hex(&self.binding()))),\n'),
        )
    ),
    ("cosign-payee-unchecked", [(_D13, "    shown_is(shown.payee == payee)?;\n", "")], _COSIGN, "changed: payee 0"),
    ("cosign-lines-unchecked", [(_D13, "    shown_is(shown.lines == lines)?;\n    // the key", "    let _ = lines;\n    // the key")], _COSIGN, "changed: amount"),  # B0 item 9: without the key the amount's line alone holds the amount
    (
        # B0 item 9: survived at b97586bf8, not equivalent: the test's other group put the cosigner at another index, so the slot's
        # own check refused it first; the test now gives its own index, and nothing but this line refuses that slot
        "cosign-any-group",
        [(_D13, "by.holder(chain_uid)? != v.msig() {\n", "by.holder(chain_uid)? == [0; 32] {\n")],
        _COSIGN,
        "another group's slot",
    ),
    ("cosign-public-payee-unchecked", [(_D13, "    shown_is(*payee == bound)?;\n", "    let _ = payee;\n")], _COSIGN_PUB, "changed: the payee"),
    ("cosign-public-any-deposit", [(_D13, "    shown_is(confirmed(&td, shown)? == digest)?;\n", "    confirmed(&td, shown)?;\n")], _COSIGN_PUB, "changed: another deposit"),
    (
        "cosign-public-lines-unchecked",
        [(_D13, "    shown_is(lines == want)?;\n    by.sign", "    let _ = (lines, want);\n    by.sign")],
        _COSIGN_PUB,
        "changed: the member not shown",
    ),
    # review round 1: I1 (the reads that shape the commitment), M1, M2, M3
    ("step1-reads-unagreed", [(_D13, "        agreed(a.modes.reads_agreed)?;\n        let (set, m) = instance(a.token)?;\n", "        let (set, m) = instance(a.token)?;\n")], _AGREED, "step 1 on reads that did not agree"),
    ("public-reads-unagreed", [(_D13, "        agreed(a.modes.reads_agreed)?;\n        let (t, d)", "        let (t, d)")], _AGREED, "a public deposit on reads that did not agree"),
    ("cosign-reads-unagreed", [(_D13, "    agreed(modes.reads_agreed)?;\n    // no proof, no signature", "    // no proof, no signature")], _AGREED, "a cosigner of step 1, no agreement"),
    ("cosign-public-reads-unagreed", [(_D13, "    agreed(modes.reads_agreed)?;\n    let (digest, bound, member)", "    let (digest, bound, member)")], _AGREED, "a public cosigner, no agreement"),
    ("verification-line-dropped", [(_D13, "        if step1 && relayed {\n", "        if step1 && relayed && other_owner && !other_owner {\n")], _t13("a_relayed_step1_and_its_cosigner"), "VerificationStated"),
    ("payee-key-checked-at-the-seal", [(f"{UA}/src/facade/pqz_pool/request.rs", "            return kem_pk_check(&self.kem_pk);\n", "            return Ok(());\n")], _t13("deposits_refuse_a_foreign_or_malformed_request"), "scheme 2: no key used"),
    ("public-creator-unchecked", [(_D13, "        shown_is(*creator == a.modes.creator)?;\n", "        let _ = creator;\n")], _MODE, "the builder's shown mode"),
    ("cosign-public-creator-unchecked", [(_D13, "    shown_is(*creator == modes.creator)?;\n", "    let _ = creator;\n")], _MODE, "the cosigner's shown mode"),
]
