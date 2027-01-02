# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 6: steps 3 and 4 of VS-0018: the pinned block, the token, the subject and its authentication (VS-0003, VS-0006)."""

_C = f"{SVC}/src/checks.rs"


def _m(name, old, new, test, path=_C):
    return (name, [(path, old, new)], svc("lean_subject", test), test)


TASKS["6"] = [
    _m(
        "subject-taken-from-the-request",
        "if party != Some(r.subject) {",
        "if party.is_none() {",
        "admitted_then_only_the_proof_changed_is_subject_sig_invalid",
    ),
    _m("role-kind-fit-dropped", "if !fits || ", "if ", "the_role_fits_the_kind"),
    _m(
        "auditor-subject-on-an-opt-out-entry",
        "opening).is_some_and(|l| l.1)",
        "opening).is_some_and(|_| true)",
        "role_3_audited_accepted_opt_out_is_subject_mismatch",
    ),
    _m(
        "sender-counter-ignored",
        "r.subject, r.op.sender_counter)",
        "r.subject, 0)",
        "role_1_with_a_wrong_sender_counter_is_subject_mismatch",
    ),
    _m(
        "revert-read-as-rpc-unavailable",
        'Err(refuse("SUBJECT_SIG_INVALID", what))',
        'Err(refuse("RPC_UNAVAILABLE", what))',
        "admitted_then_only_the_proof_changed_is_subject_sig_invalid",
    ),
    _m(
        "second-read-at-the-head",
        ".read(at, token.at, IPqzToken::pqzVerifyConfigCall {})",
        ".read(\n                At { block: crate::Block::Number(self.chain.head(at.node).await.unwrap_or(0)), ..at },\n"
        "                token.at,\n                IPqzToken::pqzVerifyConfigCall {},\n            )",
        "every_read_of_a_run_is_at_one_block_of_one_node",
    ),
    _m(
        "pin-by-number",
        "on_nodes(&*self.chain, true, ",
        "on_nodes(&*self.chain, false, ",
        "node_that_changes_fork_under_one_number_gives_no_mixed_run",
    ),
    _m(
        "tax-entry-checked-with-pqz-auths-digest",
        "Plan::Tax(t, _) => (PQZ_TAX_AUTH",
        "Plan::Tax(t, _) if t.taxClass > 254 => (PQZ_TAX_AUTH",
        "tax_request_admission",
        f"{SVC}/src/auth.rs",
    ),
    _m(
        "tax-id-not-read-at-step-3",
        "            self.proof_system(at, &token, &cfg, tax).await\n",
        "            let id = self.proof_system(at, &token, &cfg, false).await;\n"
        "            let own = [stmt::tax::PQZL_TAX_ID, stmt::tax::PQZL_TAX_SPLIT_ID][usize::from(opening)];\n"
        "            if tax { id.map(|x| (x.0, own)) } else { id }\n",
        "tax_id_is_read_from_the_token",
    ),
    _m(
        "taxed-leg-subject-by-leg-of",
        "if let Some(x) = self.taxed_entry(at, t, entry_ref).await.map_err(&named)? {",
        "if let Some(x) = None::<crate::TaxedBlobView> {",
        "taxed_leg_by_its_owner",
    ),
    _m(
        "request-words-revert-fails-over",
        "Some(d) if known_revert(d) => refuse(code, e.detail),",
        'Some(d) if known_revert(d) => refuse("RPC_UNAVAILABLE", format!("{code}: {}", e.detail)),',
        "a_view_of_a_request_word_that_reverts_is_refused_on_one_node",
    ),
    _m(
        "any-revert-data-is-the-requests-fault",
        "Some(d) if known_revert(d) =>",
        "Some(_) =>",
        "a_view_of_a_request_word_that_reverts_is_refused_on_one_node",
    ),
]
