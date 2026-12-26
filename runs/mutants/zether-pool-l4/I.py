# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The pre-merge review's operations (W-2, W-6, F-4, F-5, R-4, ZL4-01, ZL4-04, ZL4-05, ZL4-07, ZL4-08; ZAP-0054, ZAP-0059, ZAP-0077,
# ZAP-0078, OPL §4).
_C = "clients/scaas-sdk/src/confidential/"
_F = "clients/scaas-sdk/src/op/follow.rs"
_AT = "        && f.valid_until_block > head;"
_OP = "    let p = Op::build(x.at.sdk, d, unsigned, reads, None)?;"


def _t(name):
    return sdk_test(f"--lib {name}", POOL)


TASKS["I"] = [
    ("auditor-line-says-include", [(_C + "pool_withdraw.rs", 'if copy { "include" } else { "omit" }', 'if copy || b.copy.is_some() { "include" } else { "omit" }')], _t("confidential::pool_withdraw::tests::hidden_withdraw_shows_the_auditor_copy"), "mode 2"),
    ("other-operation-on-the-note-unsaid", [(_C + "pool_withdraw.rs", "        same && r.holds_nonce() &&", "        same && !r.holds_nonce() &&")], _t("confidential::pool_withdraw::tests::another_operation_over_the_note_is_shown"), "called `Option::unwrap()`"),
    ("group-not-looked-at-again", [(_F, "    if all.iter().any(|(_, now, _)| over(now)) {", "    if all.iter().all(|(_, now, _)| over(now)) {")], _t("confidential::pool_withdraw::tests::landing_between_two_looks_is_seen"), "InFlight { detail: Signed }"),
    ("exit-signed-at-the-prepare", [(_C + "pool_ragequit.rs", _OP, "    let sign = |k: &PoolHandles<'_>| Ok(scaas_ua::facade::zether_pool::cmd::pool_call(\"poolSignRagequit\", &body, k)?);\n    x.by.sign(x.at.sdk, sign)?;\n" + _OP), (_C + "pool_deposit.rs", "with this signer's key.\n    fn sign<T>(", "with this signer's key.\n    pub(crate) fn sign<T>(")], _t("confidential::pool_ragequit::tests::cooperative_exit_across_two_wallets"), "left: (2, 0)"),
    ("handoff-held-to-the-final-block", [(_C + "pool_ragequit.rs", _AT, "        && f.valid_until_block > head.saturating_sub(4);")], _t("confidential::pool_ragequit::tests::cooperative_exit_across_two_wallets"), 'left: "Ok"'),
    ("another-request-is-this-one", [(_F, "let other = placed && there && !holds;", "let other = placed && there && holds;")], _t("confidential::pool_receive::tests::another_request_at_the_seq_consumes_the_write"), "InFlight { detail: Sent }"),
    ("another-request-ends-it-at-the-depth", [(_F, "if !strict || choice == last || record_at(pool, row, last).await?.other {", "if !strict || choice == last || first.other {")], _t("confidential::pool_receive::tests::another_request_consumes_at_the_finalized_block"), "not there at `finalized`"),
    ("finished-call-offered-again", [(_C + "pool_receive.rs", "    if let Some(name) = &o.sent {", "    if let Some(name) = o.sent.as_ref().filter(|n| n.is_empty()) {")], _t("confidential::pool_receive::tests::finished_call_is_not_offered_again_after_a_stop"), "a second publication offered"),
    ("dedication-forgets-the-earlier-versions", [(_C + "pool_dedications.rs", "|l| shared_before(l, version, &dedicated)),", "|l| shared_before(l, l[0], &dedicated)),")], _t("confidential::pool_dedications::tests::dedicated_version_keeps_the_earlier_shared_ones"), "left: []"),
    ("structure-cycle-followed", [(_C + "pool_receive.rs", "            if seen.contains(prev) {", "            if seen.len() > 1 << 40 {")], _t("confidential::pool_receive::tests::msig_structure_cycle_ends_the_read"), "the read never ends"),
    ("asp-root-of-post-0", [("clients/scaas-sdk/src/admin/zether_anon.rs", "    if r.seq == 0 {", "    if r.seq == u64::MAX {")], _t("admin::zether_anon::tests"), "seq 0"),
    ("published-request-on-one-nodes-word", [(_C + "pool_receive.rs", "let agreed = pool.pool().len() >= 3;", "let agreed = pool.pool().len() >= 9;")], _t("confidential::pool_receive::tests::published_request_over_several_nodes"), "AnonRequestUnverified"),
    ("auditor-epoch-not-the-tokens", [(_C + "pool_withdraw.rs", '"epoch": epoch, "full"', '"epoch": epoch * 0, "full"')], _t("confidential::pool_withdraw::tests::hidden_withdraw_shows_the_auditor_copy"), "the token's words"),
]
