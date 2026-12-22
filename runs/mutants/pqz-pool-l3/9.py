# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (PQP-0090, PQP-0112; controller calls 53, 83, 298): the custody attestation, each mutant killed by its named test
# of tests/pqz_pool_custody.rs, run alone, with that test's own failure text.
_C = f"{UA}/src/facade/pqz_pool/custody.rs"
_R = f"{UA}/src/wallet/pool/custody_rule.rs"
_D = f"{UA}/src/facade/pqz_pool/derive.rs"
_E = f"{UA}/src/wallet/eip712.rs"


def _t9(test, features="vectors"):
    return ua_test(f"--features {features} --test pqz_pool_custody -- --exact {test}")


def _off(cond, path=_C, pad="        "):
    """The refusal guarded by `cond` never taken."""
    old = f"{pad}if {cond} {{\n"
    return [(path, old, f"{pad}if ({cond}) && std::hint::black_box(false) {{\n")]


_SEED = _t9("attest_record_of_another_seed_refused")
_SHOWN = _t9("attest_refused_on_changed_shown_term")
_BAD = _t9("malformed_deposit_record_refused")
_OTHER = _t9("attestation_for_other_record_digest_refused")
_MODE = _t9("attest_holds_the_mode_and_the_pool")
_NOT = _t9("no_kept_role2_is_not_verified")
_MSIG = _t9("cosigner_refuses_a_record_not_the_msigs")

TASKS["9"] = [
    # Step 5's six, and controller call 298's
    (
        "custody-digest-omits-role",
        [(_E, '"role": role, "recordDigest"', '"role": role.min(1), "recordDigest"')],
        _t9("custody_rows"),
        "A/kem",
    ),
    (
        "custody-member-unchecked",
        [(_R, "Some(m) if verifies(family, m, a)? => Ok(Some(m)),", "Some(m) if members.iter().any(|x| verifies(family, x, a).unwrap_or(false)) => Ok(Some(m)),")],
        _t9("attestation_naming_c_signed_by_a_refused"),
        "names C, signed by A",
    ),
    (
        "custody-record-unbound",
        [(_R, "a.role != role || a.record_digest != want {", "a.role != role || want.is_empty() {")],
        _OTHER,
        "role 1: another record",
    ),
    (
        "custody-role3-trusts-handed-role2",
        [(_R, "    if k.member != m.id {\n        return Err(Error::Argument);\n    }\n", "")],
        _t9("role3_with_handed_role2_refused_against_kept"),
        "right: Err(Argument)",
    ),
    (
        "custody-role3-any-version-member",
        [(_R, "    if k.member != m.id {\n        return Err(Error::Argument);\n    }\n", "")],
        _t9("role3_under_other_members_version_refused"),
        "B/request",
    ),
    (
        "custody-attests-handed-record",
        [(_C, "let own = self.0.payment_kem(k.version)?.kem_pk_hash();", "let own = crate::keccak256(&k.kem_pk);")],
        _SEED,
        "role 2: A handed B's kem",
    ),
    (
        "custody-accepts-membership-form",
        [
            (
                _R,
                "    Ok(crate::verify::verify(\n        m.kind,\n        vk,\n        &msg,\n        &a.signature,\n        false,\n        true,\n    ))",
                "    let tag = crate::purpose_tag(\"member\")?;\n"
                "    let member = crate::ua_message(m.kind, &tag, &crate::member_digest(&a.msig, &digest))?;\n"
                "    Ok([msg, member]\n        .iter()\n        .any(|x| crate::verify::verify(m.kind, vk, x, &a.signature, false, true)))",
            )
        ],
        _t9("custody_in_the_membership_form_refused"),
        "over the digest",
    ),
    (
        "cus-role1-payee-unbound",
        [(_C, "custody_deposit_typed_data(&d.digest, *payee)?", "custody_deposit_typed_data(&d.digest, None)?"),
         (_C, "custody_deposit_typed_data(&digest, payee_paid.as_ref())?", "custody_deposit_typed_data(&digest, None)?")],
        _t9("role1_payee_swapped_in_the_proposal_refused"),
        "A/public/X: Y shown",
    ),
    # role 1's and role 3's seed check
    (
        "custody-hidden-commitment-unchecked",
        [(_C, "== **commitment", "== **commitment || std::hint::black_box(true)")],
        _SEED,
        "role 1: A handed B's hidden/self",
    ),
    (
        "custody-public-precommitment-unchecked",
        [(_C, '                own["precommitment"] = pool_digest(&p);\n', "                let _ = pool_digest(&p);\n")],
        _SEED,
        "role 1: A handed B's public/self",
    ),
    (
        "custody-public-passed-unchecked",
        [(_C, '                own["passed"] = u8::from(passed).into();\n', "")],
        _MODE,
        "A/public/X under LINEAGE",
    ),
    (
        "custody-beta-ignored",
        [(_D, "[u64::from(beta), 0,", "[u64::from(beta) * 0, 0,")],
        _t9("commitments_of_the_notes_rows"),
        "Mds 1",
    ),
    (
        "custody-role3-foreign-address",
        [(_R, "    if q.a_k != a_k || (q.kem_pk_hash", "    let _ = a_k;\n    if (q.kem_pk_hash")],
        _SEED,
        "role 3: A/request with B's a_k",
    ),
    (
        "custody-role3-any-hash-word",
        [(_R, " || (q.kem_pk_hash != [0; 32] && q.kem_pk_hash != *registered) {", " {")],
        _t9("role3_digest_with_zero_and_nonzero_kempkhash"),
        "another hash",
    ),
    ("custody-role3-reads-unasked", [(_C, "                agreed(read.reads_agreed)?;\n", "                let _ = agreed(read.reads_agreed);\n")], _t9("attest_request_reads"), "reads that disagree"),
    ("custody-role3-any-seq", _off("record.seq != read.request_count", pad=" " * 16), _t9("attest_request_reads"), "another seq"),
    # the terms shown and the key
    ("custody-shown-msig", _off("terms.msig != ua", _R, "    "), _SHOWN, "public/self: msig"),
    ("custody-shown-member", _off("terms.member != member", _R, "    "), _SHOWN, "public/self: member"),
    ("custody-shown-role", _off("terms.role != role", _R, "    "), _SHOWN, "public/self: role"),
    ("custody-shown-payee", _off("shown.payee != payee_paid"), _SHOWN, "public/self: payee Y"),
    (
        "custody-key-of-another-wallet",
        [(_C, "            .is_some_and(|s| s != self.0.secret.store_id())", "            .is_some_and(|s| s != self.0.secret.store_id() && std::hint::black_box(false))")],
        _SHOWN,
        "another wallet's key",
    ),
    # the deposit record's form: each held on both sides
    (
        "custody-step1-any-op",
        _off('encode_atom("uint8", m.get("op"))? != encode_atom("uint8", Some(&1.into()))?', pad=" " * 16),
        _BAD,
        "op 2",
    ),
    ("custody-step1-any-receiver", _off('word(m, "to")? != crate::pqz_pool_sink()', pad=" " * 16), _BAD, "not to the sink"),
    (
        "custody-step1-fold-unchecked",
        _off('word(m, "memoHash")? != fold_memo_hash(op_memo_hash, commitment, delivery)?', pad=" " * 16),
        _BAD,
        "another memoHash",
    ),
    (
        "custody-fold-omits-delivery",
        [(_C, "crate::keccak256(&abi_encode(&[\"PqzPoolDelivery\"], &[delivery])?)", "{ abi_encode(&[\"PqzPoolDelivery\"], &[delivery])?; [0u8; 32] }")],
        _t9("commitments_of_the_notes_rows"),
        "assertion `left == right` failed",
    ),
    (
        "custody-step1-delivery-form",
        [(_C, '                delivery_form(&json!({"delivery": delivery}), payee)?;\n', "")],
        _t9("step1_delivery_form"),
        "a short sealed note",
    ),
    (
        "custody-public-delivery-form",
        [(_C, "                delivery_form(td.message(), payee)?;\n", "")],
        _BAD,
        "a payee's deposit without a delivery",
    ),
    ("custody-attests-another-depositor", _off("d.depositor != self.0.ua"), _BAD, "another depositor's step 1"),
    ("custody-check-another-depositor", _off("d.depositor != *msig", pad=" " * 12), _BAD, "cosigner: another depositor's step 1"),
    ("custody-step1-domain-words", [(_E, '        || field("chainId", "uint256")? != encode_atom("uint256", Some(&chain_id.into()))?\n        || field("chainUid", "bytes32")? != *chain_uid\n', "")], _BAD, "another chain"),
    ("custody-step1-token-word", [(_E, '    if !complete(&td.types, "PqzAuth", message)\n        || field("token", "address")? != encode_atom("address", Some(&to_hex(contract).into()))?\n', '    if !complete(&td.types, "PqzAuth", message)\n')], _BAD, "another token"),
    ("custody-step1-missing-field", [(_E, '    if !complete(&td.types, "PqzAuth", message)\n', "    if false\n")], _BAD, "a field left out"),
    (
        "custody-token-not-the-domains",
        _off("(t.chain_uid, t.token) != (domain.chain_uid, domain.contract)"),
        _MODE,
        "A/public/self: another token",
    ),
    (
        "custody-payer-check-skipped",
        [(_C, "            r.payer_check(t, &PqzPoolPayout::Note)?;\n", "            let _ = r.payer_check(t, &PqzPoolPayout::Note);\n")],
        _MODE,
        "right: (Some(AnonRequestForeign), 0)",
    ),
    # the cosigner's check
    ("custody-any-role", [(_R, "a.msig != *msig || a.role != role ||", "a.msig != *msig || role == 0 ||")], _OTHER, "attested as role"),
    ("custody-any-msig", [(_R, "if a.msig != *msig || a.role", "if a.role")], _OTHER, "another msig's"),
    ("custody-none-kept-approves", [(_R, "        return Ok(CustodyVerdict::NotVerified);\n    };\n", "        return Ok(CustodyVerdict::Verified { member: m.id });\n    };\n")], _NOT, "none kept"),
    ("custody-kept-not-landed", [(_R, "        || k.record_digest != *landed\n", "")], _NOT, "another member's record"),
    ("custody-kept-unverified", [(_R, "        || signer(family, of.members, k)?.is_none()\n", "")], _NOT, "a signature that does not verify"),
    ("custody-kept-any-role", [(_R, "        || k.role != 2\n", "")], _NOT, "another role's"),
    ("custody-member-from-callers-list", [(_R, "    if !msig_ids(msig, of.first, of.current)?.contains(&m.id) {", "    if false {")], _t9("member_of_the_msigs_own_structure_only"), "an outsider in the members as read"),
    ("custody-disabled-slot", [(_R, "        .filter(|(_, i)| slot_enabled(&enabled, *i))\n", "        .filter(|(_, i)| true || slot_enabled(&enabled, *i))\n")], _t9("member_of_the_msigs_own_structure_only"), "A's slot enabled: false"),
    ("custody-key-data-unbound", [(_R, "crate::derive_ua(m.kind, &m.key_data, false).ok() != Some(m.id)", "m.key_data.is_empty()")], _t9("member_of_the_msigs_own_structure_only"), "another key under B's id"),
    ("custody-check-request-of-another-ua", _off("(record.ua, record.family) != (*msig, FAMILY)", pad=" " * 12), _MSIG, "A/request: another ua"),
    ("custody-check-kem-of-another-ua", [(_R, "    if (k.ua, k.family) != (*ua, family)\n        || crate", "    if crate")], _MSIG, "A/kem: another ua"),
    ("custody-check-kem-hash-not-the-keys", [(_R, "        || k.kem_pk_hash != own\n", "")], _MSIG, "a hash not the key's"),
]
