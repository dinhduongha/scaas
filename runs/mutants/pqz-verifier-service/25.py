# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan 2026-12-27-second-auditor V1 (SAU-0073): the entries with a second auditor C. One command a file of tests."""

_SECOND = svc("lean_second_auditor", "--no-fail-fast")
_POOL = svc("lean_pool_checks", "--no-fail-fast")
# the one set with an opening-only tag of the pool (SAU-0028)
_OPENING = cargo(
    SVC, "--no-default-features --features set-n2048-kmax1024 --test lean_pool_checks opening_only_relation"
)
_MAIL = svc("lean_mailbox", "--no-fail-fast")
_KEEP = svc("lean_keep", "--no-fail-fast")


def _m(name, path, old, new, test, cmd=_SECOND):
    return (name, [(f"{SVC}/src/{path}", old, new)], cmd, f"{test} ... FAILED")


TASKS["25"] = [
    _m(
        "role-4-accepted-on-a-built-entry",
        "checks.rs",
        "let roles = if twin { SECOND_KIND + 1 } else { 3 };",
        "let roles = SECOND_KIND + 1;",
        "a_disclosure_takes_the_entries_of_its_own_name",
    ),
    _m(
        "kind-3-accepted-for-role-3",
        "checks.rs",
        "role.checked_sub(1) == Some(d.kind)\n",
        "role.checked_sub(1) == Some(d.kind) || (role, d.kind) == (3, SECOND_KIND)\n",
        "each_kind_of_an_entry_with_c_has_its_role",
    ),
    _m(
        "entry-read-without-the-second-auditors-words",
        "checks.rs",
        "if second.secondAuditorUA.is_zero() == twin {",
        "if false && second.secondAuditorUA.is_zero() == twin {",
        "a_disclosure_takes_the_entries_of_its_own_name",
    ),
    _m(
        "state-auditor-without-a-copy-is-a-party",
        "checks.rs",
        "3 if second.stateCopy => self",
        "3 => self",
        "the_state_auditor_of_an_entry_without_its_copies_is_no_party",
    ),
    _m(
        "opening-only-tag-accepted-without-the-opening",
        "checks.rs",
        "!opening && stmt::pool::opening_only(&tag.0) {",
        "false && stmt::pool::opening_only(&tag.0) {",
        "opening_only_relation_refused_without_the_opening",
        _OPENING,
    ),
    _m(
        "form-of-the-other-opening-flag",
        "checks.rs",
        ".filter(|f| f.split == opening && (opening || !f.opening_only))",
        ".filter(|_| opening || true)",
        "a_payment_with_c_gets_its_verdict_in_every_form",
    ),
    _m(
        "step-a-leaves-c-s-key-unread",
        "checks.rs",
        "                keys.push((a.secondAuditorUA, None, None));\n",
        "",
        "every_key_of_a_pool_statement_is_checked",
        _POOL,
    ),
    _m(
        "step-b-takes-c-s-current-key",
        "checks.rs",
        "                let version = Some(a.secondAuditorKeyVersion);\n                keys.push((record.secondAuditorUA",
        "                let version = None;\n                keys.push((record.secondAuditorUA",
        "second_auditor_key_at_the_named_version",
        _POOL,
    ),
    _m(
        "taxed-step-b-leaves-c-s-key-unread",
        "checks.rs",
        '                    (record.secondAuditorUA, b.secondAuditorKeyVersion, "pk_c"),\n',
        "",
        "every_key_of_a_pool_statement_is_checked",
        _POOL,
    ),
    _m(
        "merged-payout-leaves-c-s-key-unread",
        "checks.rs",
        '                keys.push((a.secondAuditorUA, version, field("pk_c")));\n',
        "                let _ = version;\n",
        "every_key_of_a_pool_statement_is_checked",
        _POOL,
    ),
    _m(
        "payment-leaves-c-s-key-unread",
        "lib.rs",
        "        if let Some((ua, version)) = plan.second_auditor() {\n",
        "        if let Some((ua, version)) = plan.second_auditor().filter(|_| false) {\n",
        "every_key_of_a_payment_with_c_is_checked",
    ),
    _m(
        "payment-takes-c-s-first-key",
        "lib.rs",
        "Plan::TransferSecond(_, a) => Some((a.secondAuditorUA, a.secondAuditorKeyVersion)),",
        "Plan::TransferSecond(_, a) => Some((a.secondAuditorUA, 0)),",
        "every_key_of_a_payment_with_c_is_checked",
    ),
    _m(
        "missing-key-of-c-has-no-name",
        "lib.rs",
        '        SecondRefusal::SecondAuditorKeyMissing(_) => "SECOND_AUDITOR_REFUSED",\n',
        "",
        "refusals_of_the_view_by_the_contracts_names",
    ),
    _m(
        "kind-3-owner-is-the-state-auditor",
        "lib.rs",
        "self.read(at, t.at, c).await?.secondAuditorUA",
        "{ self.read(at, t.at, c).await?; let c = IPqzToken::auditorUAOfCall { entryRef: entry_ref }; self.read(at, t.at, c).await? }",
        "the_key_of_a_disclosure_is_its_owners_at_the_named_version",
    ),
    _m(
        "c-not-signed-for",
        "auth.rs",
        "auditors.extend([a.payId, number(a.recordMode.into())]);",
        "auditors.extend([a.payId, number(0)]);",
        "the_signature_covers_every_word_of_both_auditors",
    ),
    _m(
        "disclosure-of-c-on-a-store",
        "lean.rs",
        "pub const DISCLOSURES: [&str; 2] = [DISCLOSE, DISCLOSE_SECOND];",
        "pub const DISCLOSURES: [&str; 2] = [DISCLOSE, DISCLOSE];",
        "disclosure_row_skipped_no_record_no_result_row",
        _MAIL,
    ),
    _m(
        "disclosure-of-c-kept",
        "held.rs",
        "Plan::Disclose(_) | Plan::DiscloseSecond(_) => return None,",
        "Plan::Disclose(_) => return None,",
        "every_checked_proof_but_a_disclosures_leaves_one_item",
        _KEEP,
    ),
]
