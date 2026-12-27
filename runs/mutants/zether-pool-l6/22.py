# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22 (the auditor's route).
_CALLS = f"{CLI}/src/calls.rs"
_AUD = "audit_tests::"
_READ22 = "=> js(sdk(cx)?.confidential().zether_audit_read(r).await?);"
_READS = cli_test(f"{_AUD}an_auditor_reads_an_entry_by_its_place")
TASKS["22"] = [
    (
        "auditors-chosen-reworded",
        [
            (
                _CALLS,
                "=> js(sdk(cx)?.confidential().zether_payment_auditors(r).await?);",
                "=> { let mut all = sdk(cx)?.confidential().zether_payment_auditors(r).await?; "
                'for a in &mut all { a.chosen = a.chosen.replace("sender:", "the sender\'s "); } js(all) };',
            )
        ],
        cli_test(f"{_AUD}a_payments_auditor_is_told_with_its_word"),
        "sender:own",
    ),
    (
        "list-consent-signs-before-the-answer",
        [
            (
                _CALLS,
                '(r: AuditorListConsent) @sign => { cx.confirm(json!({"sign": r}))?; named("signature", sdk(cx)?.admin().sign_zether_auditor_list_consent(r).await?) };',
                '(r: AuditorListConsent) @sign => { let s = sdk(cx)?.admin().sign_zether_auditor_list_consent(r.clone()).await?; cx.confirm(json!({"sign": r}))?; named("signature", s) };',
            )
        ],
        cli_test(f"{_AUD}a_list_consent_is_shown_and_asked"),
        "asked the chain before the answer",
    ),
    (
        "audit-scan-stops-at-refused",
        [
            (
                _CALLS,
                "=> js(sdk(cx)?.confidential().zether_anon_audit_scan(r).await?);",
                "=> { let mut v = sdk(cx)?.confidential().zether_anon_audit_scan(r).await?; "
                "let n = v.deposits.iter().position(|d| d.amount == ZetherAnonAuditAmount::Refused); "
                "v.deposits.truncate(n.map_or(usize::MAX, |n| n + 1)); js(v) };",
            )
        ],
        cli_test(f"{_AUD}an_audit_scan_goes_on_past_a_refused_record"),
        "ended at the first refused record",
    ),
    (
        "audit-read-unopened-as-zero",
        [
            (
                _CALLS,
                _READ22,
                "=> { let mut v = sdk(cx)?.confidential().zether_audit_read(r).await?; "
                'for l in &mut v.legs { l.amount.get_or_insert_with(|| "0".into()); } js(v) };',
            )
        ],
        _READS,
        "not opened",
    ),
    (
        "audit-read-follow-up-read",
        [
            (
                _CALLS,
                _READ22,
                "=> { let (c, t, s, a) = (r.chain.clone(), r.token.clone(), r.seed.clone(), r.account); "
                "let v = sdk(cx)?.confidential().zether_audit_read(r).await?; "
                "if v.legs.iter().any(|l| l.amount.is_none()) { "
                "let q = ZetherBalanceRequest { seed: s, account: a, chain: c, token: t, pending: false, table_bits: None, bound_bits: None }; "
                "let _ = sdk(cx)?.confidential().zether_balance(q).await; } js(v) };",
            )
        ],
        _READS,
        "a leg that does not open",
    ),
]
