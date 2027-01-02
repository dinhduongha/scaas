# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Plan 2026-12-27-second-auditor V1, after its review (SAU-0004, SAU-0073): what the service holds of the second auditor C at the
four pool payouts, whose views check no state, and whose refusal `KeyReused` is."""

_C = svc("lean_pool_checks", "--no-fail-fast second_auditor")
_NAMES = svc("lean_second_auditor", "--no-fail-fast refusals_of_the_view_by_the_contracts_names")
_AUTH = svc("--lib", "second_auditor_auth_digests_equal_typed_ops_rows")


def _m(name, old, new, test, path="checks.rs", cmd=_C):
    return (name, [(f"{SVC}/src/{path}", old, new)], cmd, f"{test} ... FAILED")


TASKS["27"] = [
    _m(
        "payout-with-c-unchecked",
        "            self.payout_second_auditor(at, p, t).await?;\n",
        "            let _ = self.payout_second_auditor(at, p, t).await;\n",
        "second_auditor_who_is_another_party",
    ),
    _m("c-of-zero-accepted", "if c.is_zero() {", "if false {", "second_auditor_of_zero"),
    _m(
        "key-of-another-length-is-a-key",
        "            self.stored_key(at, c, t.scope(), version).await?;\n",
        "",
        "second_auditor_without_a_usable_key",
    ),
    _m(
        "missing-key-by-the-other-keys-name",
        'Err(e) if e.error == "KEY_NOT_STORED" => {\n                let e = E::SecondAuditorKeyMissing',
        'Err(e) if e.error == "NEVER" => {\n                let e = E::SecondAuditorKeyMissing',
        "second_auditor_without_a_usable_key",
    ),
    _m(
        "past-version-accepted",
        "signed.filter(|v| *v != current)",
        "signed.filter(|v| *v > current)",
        "second_auditor_key_at_another_version_than_the_current",
    ),
    _m(
        "version-ahead-accepted",
        "signed.filter(|v| *v != current)",
        "signed.filter(|v| *v < current)",
        "second_auditor_key_at_another_version_than_the_current",
    ),
    _m(
        "step-a-c-is-the-payee",
        "(a.secondAuditorUA, None, vec![w.recipient], None)",
        "(a.secondAuditorUA, None, vec![w.chainUid], None)",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "merged-c-is-the-payee",
        "(a.secondAuditorUA, version, vec![w.recipient], None)",
        "(a.secondAuditorUA, version, vec![w.chainUid], None)",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "step-b-c-is-the-payee",
        "let parties = vec![r.stepA.recipient];",
        "let parties = vec![b.chainUid];",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "taxed-c-is-the-payee",
        "vec![r.stepA.recipient, b.taxAccount, b.feePayee]",
        "vec![b.taxAccount, b.feePayee]",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "taxed-c-is-the-tax-account",
        "vec![r.stepA.recipient, b.taxAccount, b.feePayee]",
        "vec![r.stepA.recipient, b.feePayee]",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "taxed-c-is-the-fee-payee",
        "vec![r.stepA.recipient, b.taxAccount, b.feePayee]",
        "vec![r.stepA.recipient, b.taxAccount]",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "c-is-the-tokens-auditor",
        "        if mode.await? != 0 {\n            parties.push(",
        "        if mode.await? > 9 {\n            parties.push(",
        "second_auditor_who_is_another_party",
    ),
    _m(
        "auditor-of-a-token-without-one",
        "        if mode.await? != 0 {\n            parties.push(",
        "        if mode.await? != 9 {\n            parties.push(",
        "second_auditor_and_the_auditor_of_the_epoch",
    ),
    _m(
        "step-b-auditor-is-todays",
        "Some(e) => self.auditor_at(at, &t.token, e).await?,",
        "Some(_) => self.read(at, t.token.at, IPqzToken::auditorUACall {}).await?,",
        "second_auditor_and_the_auditor_of_the_epoch",
    ),
    _m(
        "key-reused-of-others-is-cs",
        "SecondRefusal::KeyReused(k) if k.ua == c =>",
        "SecondRefusal::KeyReused(_) =>",
        "refusals_of_the_view_by_the_contracts_names",
        "lib.rs",
        _NAMES,
    ),
    _m(
        "key-reused-of-c-is-nobodys",
        "SecondRefusal::KeyReused(k) if k.ua == c =>",
        "SecondRefusal::KeyReused(k) if k.ua == c && c.is_zero() =>",
        "refusals_of_the_view_by_the_contracts_names",
        "lib.rs",
        _NAMES,
    ),
    _m(
        "record-mode-signed-before-the-reference",
        "[a.payId, number(a.recordMode.into())]",
        "[number(a.recordMode.into()), a.payId]",
        "second_auditor_auth_digests_equal_typed_ops_rows",
        "auth.rs",
        _AUTH,
    ),
]
