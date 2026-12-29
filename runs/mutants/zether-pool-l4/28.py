# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 22, 23, 25 (a withdraw's end) and 28 (the withdraws and their attempts; ZAP-0052, ZAP-0059, ZAP-0060, ZAP-0077).
_W = "clients/scaas-sdk/src/confidential/pool_withdraw.rs"
_R = "clients/scaas-sdk/src/op/pool_door.rs"
_F = "clients/scaas-sdk/src/op/follow.rs"
_T = {
    n: sdk_test(f"--lib confidential::pool_withdraw::tests::{n}", POOL)
    for n in (
        "withdraw_refused_before_a_proof",
        "self_relay_only_on_the_confirmed_link",
        "withdraw_with_the_heads_association",
        "chosen_change_kept_and_revised",
        "no_attempt_while_a_relayer_holds_the_job",
    )
}
TASKS["28"] = [
    ("wd-free-expiry", [(_W, "if !offsets(sdk, &c.scan.chain)?.contains(&c.valid_blocks) {", "if offsets(sdk, &c.scan.chain)?.is_empty() {")], _T["withdraw_refused_before_a_proof"], "a free expiry"),
    ("wd-self-relay-without-confirmation", [(_R, "if l.and_then(|l| l.payer.parse().ok()) == Some(a) =>", "if l.is_none_or(|l| l.payer.parse().ok() == Some(a)) =>")], _T["self_relay_only_on_the_confirmed_link"], "unconfirmed"),
    ("wd-proves-without-witness", [(_W, "            own.filter(|p| !p.excluded).ok_or(SdkError::Argument)?;", "            own.ok_or(SdkError::Argument)?;")], _T["withdraw_with_the_heads_association"], "excluded"),
    ("retry-hands-the-residual-for-a-chosen-change", [(_W, "    if c.change.is_some_and(|q| q != rest) || (", "    if c.change.is_some_and(|q| q == u64::MAX) || (")], _T["chosen_change_kept_and_revised"], "the residual is 8"),
    ("reprove-while-a-relayer-holds-the-job", [(_W, "            .find(|d| g.free(&d.source, &head))", "            .find(|d| g.free(&d.source, &head) || !d.source.is_empty())")], _T["no_attempt_while_a_relayer_holds_the_job"], "held"),
    ("build-after-dead", [(_W, "        match self.dead() || ended {", "        match ended {")], _T["no_attempt_while_a_relayer_holds_the_job"], "dead"),
    ("end-fee-unchecked", [(_F, "    let same = units(&r[11..19]) == *fee\n", "    let same = units(&r[11..19]) >= *fee\n")], sdk_test("--lib op::follow::ended_tests::withdraw_by_every_field_of_its_record", POOL), "field 2"),
]
