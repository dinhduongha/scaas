# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# PQP-0097's `pqz_signers`: a profile that names no path says so by one name, and nothing stands for it.
_ASK36 = "clients/scaas-sdk/src/confidential/pqz_pool/ask.rs"
_RAGE36 = "clients/scaas-sdk/src/confidential/pqz_pool/ragequit.rs"
_A36 = SDK_FEATURES + ",zether-anon,user-profile,test-hooks"

_LISTED36 = """    super::ask::listed(
        sdk,
        &r.scan.chain,
        fit.side.as_ref(),
        &[price::SIG_MAX_FLOOR],
    )?;
"""


def _m36(name, edits, test, failure=None):
    run = sdk_test(f"--offline --lib confidential::pqz_pool::ask::tests::{test}", _A36 + ",vectors")
    return (name, edits, run, failure or test)


TASKS["36S"] = [
    (
        "an-empty-list-is-at-send-without-its-reason",
        [
            (
                _ASK36,
                "sdk.lean(chain).filter(pathed) else {\n        return Ok(Commitment::SendUnpathed);\n",
                "sdk.lean(chain).filter(pathed) else {\n        return Ok(Commitment::Send);\n",
            )
        ],
        sdk_test("--offline --test confidential_pqz offchain_verdict_asked_at_submit", _A36),
        "no `pqz_signers`: the reason reviewed",
    ),
    (
        "the-later-of-two-entries-wins",
        [(_ASK36, "if out.caps.insert(ua, caps).is_some() {", "if out.caps.insert(ua, caps).is_some() && false {")],
        sdk_test("--offline --test config pqz_signers_refused_at_open", _A36),
        "twice",
    ),
    _m36(
        "an-entry-without-an-endpoint-is-counted",
        [
            (
                _ASK36,
                "reach(side, &self.paths, |_| CAPS).iter().any(|r| r.path)",
                "reach(side, &self.paths, |_| CAPS).iter().any(|r| r.path || self.caps.contains_key(&r.ua))",
            )
        ],
        "pqz_signers_absent_is_named",
        "no endpoint",
    ),
    _m36(
        "an-absent-validity-is-the-largest",
        [(_ASK36, "(SIG_MAX_FLOOR, 600, 300)", "(SIG_MAX_FLOOR, 600, 86_400)")],
        "pqz_signers_absent_caps",
    ),
    _m36(
        "the-name-is-the-operations-own",
        [
            (
                _ASK36,
                "l.reaches(s)) => Err(SdkError::SignerPathUnconfigured),",
                "l.reaches(s)) => Err(SdkError::AnonExitUnfit),",
            )
        ],
        "pqz_signers_absent_is_named",
    ),
    _m36(
        "paths-below-the-threshold-go-on",
        [(_ASK36, "        false => Err(SdkError::NoFittingPath),\n", "        false => Ok(()),\n")],
        "pqz_signers_absent_is_named",
        "below the threshold",
    ),
    (
        "a-debit-below-the-threshold-commits",
        [(_ASK36, "    listed(sdk, chain, Some(&side), &[])?;\n", "")],
        sdk_test("--offline --test confidential_pqz a_debit_below_the_threshold_is_refused_in_prepare", _A36),
        "a_debit_below_the_threshold_is_refused_in_prepare",
    ),
    (
        "a-list-over-the-cap-is-the-operations-own",
        [
            (
                "clients/scaas-sdk/src/confidential/pqz_pool/price.rs",
                "            why: Some(Unfit::NoPath | Unfit::Over { .. }),\n",
                "            why: Some(Unfit::NoPath),\n",
            )
        ],
        sdk_test("--offline --lib a_verdict_over_the_cap_is_no_fitting_path", _A36 + ",vectors"),
        "a_verdict_over_the_cap_is_no_fitting_path",
    ),
    (
        "an-operation-over-by-itself-is-the-verifiers",
        [
            (
                "clients/scaas-sdk/src/confidential/pqz_pool/price.rs",
                "Err(Unfit::Over { .. }) if !k.tx.fits(c) => {",
                "Err(Unfit::Over { .. }) if false && !k.tx.fits(c) => {",
            )
        ],
        sdk_test("--offline --lib a_verdict_over_the_cap_is_no_fitting_path", _A36 + ",vectors"),
        "a_verdict_over_the_cap_is_no_fitting_path",
    ),
    _m36(
        "the-path-is-checked-after-the-note",
        [
            ("clients/scaas-sdk/src/confidential/pqz_pool/spend.rs", _LISTED36, ""),
            (
                "clients/scaas-sdk/src/confidential/pqz_pool/spend.rs",
                "    let l = live(&w, &r.note).await?;\n    // the note",
                "    let l = live(&w, &r.note).await?;\n" + _LISTED36 + "    // the note",
            ),
        ],
        "pqz_signers_absent_is_named",
        "withdraw, no such note",
    ),
    (
        "a-handed-exit-asks-no-path",
        [
            (
                _RAGE36,
                "(false, Some(kind))).await?;\n    let reads",
                "(false, None)).await?;\n    let reads",
            )
        ],
        sdk_test("--offline --lib a_handed_exit_without_a_path_is_refused_by_name", _A36 + ",vectors"),
        "a good handoff",
    ),
    (
        "a-handed-exits-lists-are-not-priced",
        [(_RAGE36, "            a => price::listed(&a?)?,\n", "            _ => {}\n")],
        sdk_test("--offline --lib an_exit_no_list_of_signers_fits_is_refused_by_name", _A36 + ",vectors"),
        "handed, 12000000",
    ),
    (
        "a-moved-auditor-key-opens-no-rebuild",
        [
            (
                "clients/scaas-sdk/src/op/row.rs",
                'names(why, if r.kind == "pqz" { KEY_MOVED } else { REJECTED })',
                '(r.kind != "pqz" && names(why, REJECTED))',
            ),
        ],
        sdk_test("--offline --test confidential_pqz pqz_rebuild_is_the_refused_payment_only", _A36),
        "AuditorKeyMoved(bytes32,uint64,uint64)",
    ),
    (
        "a-moved-auditor-key-opens-a-zether-rebuild",
        [("clients/scaas-sdk/src/op/row.rs", 'names(why, if r.kind == "pqz" { KEY_MOVED } else { REJECTED })', "names(why, KEY_MOVED)")],
        sdk_test("--offline --test confidential zether_rebuild_after_a_named_refusal_only", _A36),
        "AuditorKeyMoved(bytes32,uint64,uint64)",
    ),
    (
        "a-sent-step-one-is-asked-of-the-pools-records",
        [
            (
                "clients/scaas-sdk/src/op/follow.rs",
                "        .is_some_and(|p| p.ends != super::row::pqz::Ends::Shared)\n",
                "        .is_some()\n",
            )
        ],
        sdk_test("--offline --test confidential_pqz_pool self_deposit_and_deposit_to_another_owner", _A36),
        "self_deposit_and_deposit_to_another_owner",
    ),
    (
        "a-debits-salt-is-fixed",
        [("clients/ua-rs/src/facade/pqz.rs", "            return Ok(s);\n        }\n        os16()\n", "            return Ok(s);\n        }\n        Ok([7; 16])\n")],
        sdk_test("--offline --test confidential_pqz pqz_payment_rebuilt_for_the_auditor_of_now", _A36),
        "salt",
    ),
]
