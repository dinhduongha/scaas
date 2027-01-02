# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 7: steps 5 to 9 of VS-0018: the record, the hook, the statement, the keys, the proof, the signature."""

_C = f"{SVC}/src/checks.rs"
_L = f"{SVC}/src/lib.rs"


def _m(name, old, new, test, path=_C, target="lean_checks"):
    return (name, [(path, old, new)], svc(target, test), test)


TASKS["7"] = [
    _m(
        "hook-called-on-a-repeat",
        "        if let Some(record) = there {\n",
        "        if let Some(record) = there {\n"
        "            if let Some(q) = &s.quota {\n"
        "                let _ = q.quota(&r.subject, r, &r.id).await;\n"
        "            }\n",
        "repeat_answered_from_the_record_after_its_own_step_4",
    ),
    _m(
        "record-created-before-authentication",
        "        s.authorized(at, r).await?;\n",
        "        if !at.reads_only && !self.is_created() {\n"
        "            let _ = self.create().await?;\n"
        "        }\n"
        "        s.authorized(at, r).await?;\n",
        "repeat_with_an_invalid_auth_is_refused_not_answered_from_the_record",
    ),
    _m(
        "statement-compared-by-length",
        "if rebuilt != r.statement {",
        "if rebuilt.len() != r.statement.len() {",
        "changed_statement_with_a_valid_auth_is_statement_mismatch",
    ),
    _m(
        "key-claim-after-the-signature",
        "        let mut uas = s.keys_held(at, r, &t).await?;\n        uas.push(r.subject);\n"
        "        let hash = s.carries_hash(at, &t.token).await?;\n"
        "        let outcome = s.verdict_of(at, r, &t, hash).await?.into();\n",
        "        let hash = s.carries_hash(at, &t.token).await?;\n"
        "        let outcome = s.verdict_of(at, r, &t, hash).await?.into();\n"
        "        let mut uas = s.keys_held(at, r, &t).await?;\n        uas.push(r.subject);\n",
        "overlapping_requests_at_adjacent_blocks_at_most_one_verdict",
    ),
    _m(
        "key-owner-check-skipped-when-claimed",
        "if owner != B256::ZERO && owner != ua {",
        "if owner != B256::ZERO && owner != ua && !self.keys.lock().unwrap().owner.contains_key(&h) {",
        "key_owner_names_another_ua_refused",
        _L,
    ),
    _m(
        "key-remembered-before-its-claim",
        "if !(at.reads_only || lean) {",
        "if !at.reads_only {",
        "checked_none_key_under_two_uas_second_refused",
        _L,
    ),
    _m(
        "proof-cache-key-drops-the-op-byte",
        "let of = (psid, op, ",
        "let of = (psid, 0, ",
        "two_entries_with_two_op_bytes_never_share_a_proof_answer",
    ),
    _m(
        "proof-cache-key-drops-the-psid",
        "let of = (psid, op, ",
        "let of = (B256::ZERO, op, ",
        "two_proof_systems_never_share_a_proof_answer",
    ),
    _m(
        "verdict-valid-until-from-the-clock",
        "validUntil: r.verdict_valid_until,",
        "validUntil: (self.clock)() + self.valid_secs,",
        "epoch_7_work_finishing_late_never_answers_the_epoch_9_request",
    ),
    _m(
        "oversized-result-kept",
        "if result.len() > RESULT_MAX {",
        "if result.len() > 16 * RESULT_MAX {",
        "result_fits_abi_not_json_signed_for_abi_result_too_large_for_json",
    ),
    _m(
        "failover-reenters-step-5",
        "if !at.reads_only && !self.is_created() {",
        "if !at.reads_only {",
        "transport_failure_after_admission_finished_on_the_second_node",
        target="lean_failover",
    ),
    _m(
        "signature-before-the-proof-answer",
        "        if answer != VALID {\n",
        "        let early = PqzVerdict { token: t.token.at, chainId: r.chain_id, ..Default::default() };\n"
        "        let _ = self.sign_verdict(&early)?;\n"
        "        if answer != VALID {\n",
        "valid_auth_over_an_invalid_proof_is_verdict_zero_nothing_signed",
    ),
    _m(
        "auditor-key-of-the-current-epoch",
        "                k.push((n.ua, n.key_version, keys_at + k.len() * PK));\n",
        "                let c = IPqzToken::auditorUAOfCall { entryRef: B256::ZERO };\n"
        "                let ua = self.read(at, t.at, c).await?;\n"
        "                let v = self.current(at, ua, scope).await?;\n"
        "                k.push((ua, v, keys_at + k.len() * PK));\n",
        "named_auditors_key_at_its_version_checked_not_the_current_epochs",
        _L,
    ),
    _m(
        "auditor-revert-read-as-view-reverted",
        ".and_then(|_| auditor_refusal(&d));",
        ".and_then(|_| None::<Refusal>);",
        "auditor_not_listed_is_auditor_refused",
    ),
    _m(
        "tax-key-list-is-op-1s",
        "for ua in [a.payee, a.taxAccount, a.feePayee] {",
        "for ua in [a.payee] {",
        "tax_key_of_each_named_party_checked",
        _L,
    ),
    _m(
        "tax-verdict-under-proof-system-id",
        "proofSystemId: t.psid,",
        "proofSystemId: self.proof_system(at, &t.token, &t.cfg, false).await?.0,",
        "tax_verdict_carries_the_tax_id",
    ),
    _m(
        "proof-cache-unbounded",
        "if self.kept.len() >= self.max {",
        "if self.kept.len() > 64 * self.max {",
        "proof_answer_cache_at_its_bound_checks_again",
        target="--lib",
    ),
    _m(
        "hook-code-of-any-length",
        "if !(1..=64).contains(&code.len()) || ",
        "if code.is_empty() || ",
        "hook_code_of_33_kib_or_lower_case_is_verifier_fault",
    ),
]
