# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 32: the ragequit and the cooperative exit, one guard removed a mutant.
_RQ = "clients/scaas-sdk/src/confidential/pqz_pool/ragequit.rs"
_AV = "clients/scaas-sdk/src/confidential/pqz_pool/availability.rs"
_F32 = SDK_FEATURES + ",zether-anon,user-profile,vectors,test-hooks"


def _t32(name, module="ragequit::tests"):
    return sdk_test(f"--offline --lib confidential::pqz_pool::{module}::{name}", _F32)


def _held(name, line, says):
    return (
        f"sign-takes-{name}",
        [(_RQ, f"            && {line}\n", "")],
        _t32("a_handoff_is_held_to_state_and_the_confirmed_terms"),
        says,
    )


_UNFIT = _t32("unfit_exit_refused_before_any_proof_then_the_public_one_is_its_own_call", "ragequit::world_tests")
TASKS["32"] = [
    (
        "sign-takes-another-shape",
        [(_RQ, "let ok = named\n            && ", "let ok = (named || true)\n            && ")],
        _t32("a_handoff_is_held_to_state_and_the_confirmed_terms"),
        "extra",
    ),
    _held("another-token", 'self.word("token")? == j.pool.1', "token"),
    _held("another-depositor", 'self.word("depositor")? == j.signer', "depositor"),
    _held("another-record", "j.record == Some((j.signer, 2))", "another's deposit"),
    _held("a-leaf-not-there", 'self.number("leafIndex")? < j.next_index', "leafIndex"),
    _held("a-spent-note", "!j.spent", "spent"),
    _held("a-hidden-payout", 'self.number("payout")? == 1', "payout"),
    _held("another-amount", 'self.number("amount")? == j.value', "amount"),
    _held("a-passed-block", 'self.number("validUntilBlock")? >= j.block', "validUntilBlock"),
    (
        "sign-takes-another-chain",
        [(_RQ, 'self.word("chainUid")? == j.pool.0', 'self.word("chainUid").is_ok()')],
        _t32("a_handoff_is_held_to_state_and_the_confirmed_terms"),
        "chainUid",
    ),
    (
        "sign-takes-any-length-of-proof",
        [(_RQ, "&& (1..=j.proof_max).contains(&proof.len())", "&& !proof.is_empty()")],
        _t32("a_handoff_is_held_to_state_and_the_confirmed_terms"),
        "0x010203",
    ),
    (
        "sign-before-the-proof-check",
        [(_RQ, "    checked.await?;\n", "    let _ = checked.await;\n")],
        _t32("cooperative_exit_between_two_wallets_sharing_no_state", "ragequit::world_tests"),
        "proof",
    ),
    (
        "terms-not-the-shown-ones",
        [(_RQ, "if word(&t.depositor)? != d.depositor.0 || units(&t.value)? != v {", "if word(&t.depositor)? != d.depositor.0 {")],
        _t32("cooperative_exit_between_two_wallets_sharing_no_state", "ragequit::world_tests"),
        "cooperative_exit_between_two_wallets_sharing_no_state",
    ),
    (
        "exit-fit-ignores-the-kind",
        [(_AV, "let key = self.tables(sdk, c).signature(kind, false);", "let key = self.tables(sdk, c).signature(kind, false).map(|(_, f)| (0, f));")],
        _t32("unfit_exit_refused_for_every_row_of_the_record", "availability::tests"),
        "REFUSED_CAP",
    ),
    (
        "exit-unfit-falls-back-to-public",
        [
            (_RQ, "        a => price::ragequit(&a?)?,", "        a => r.hidden = price::ragequit(&a?).is_ok() && r.hidden,"),
            (_RQ, "async fn ragequit(sdk: &Arc<Sdk>, r: PqzAnonRagequit)", "async fn ragequit(sdk: &Arc<Sdk>, mut r: PqzAnonRagequit)"),
        ],
        _UNFIT,
        "AnonExitUnfit",
    ),
    ("exit-unfit-goes-on", [(_RQ, "        a => price::ragequit(&a?)?,", "        a => drop(a?),")], _UNFIT, "AnonExitUnfit"),
]
