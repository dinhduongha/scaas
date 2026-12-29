// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 35: the pool's public calls are PQP-0116's, both ways, and each refusal of its last column has a test that
//! meets it and one in which the same call goes through. Read from the source and the spec: the calls and the tests themselves are
//! the library's. That a pool call needs the feature `pqz` is `feature_tree`'s, its pairs `completeness`', its codes `config`'s,
//! its bindings `binding`'s. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn read(p: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(p)).unwrap()
}
/// Every `.rs` file below `dir`, by its path.
fn sources(dir: &str) -> BTreeMap<String, String> {
    let (mut out, mut left) = (BTreeMap::new(), vec![dir.to_owned()]);
    while let Some(d) = left.pop() {
        for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(&d)).unwrap() {
            let e = e.unwrap();
            let p = format!("{d}/{}", e.file_name().into_string().unwrap());
            if e.path().is_dir() {
                left.push(p);
            } else if p.ends_with(".rs") {
                let text = read(&p);
                out.insert(p, text);
            }
        }
    }
    out
}
/// PQP-0116 whole, its table and the notes below it.
fn rule() -> String {
    let s = read("../../docs/superpowers/specs/2026-11-30-pqz-anonymity-sdk.md");
    let (_, s) = s.split_once("<a id=\"PQP-0116\">").unwrap();
    s.split_once("<a id=\"PQP-0117\">").unwrap().0.to_owned()
}
/// What stands between back quotes in `s`.
fn quoted(s: &str) -> impl Iterator<Item = &str> {
    s.split('`').skip(1).step_by(2)
}
fn name(s: &str) -> &str {
    let end = s.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    &s[..end.unwrap_or(s.len())]
}

#[test]
fn surface_is_exactly_pqp_0116() {
    let rule = rule();
    let listed: BTreeSet<&str> = quoted(&rule)
        .map(|q| q.trim_start_matches("admin::"))
        .filter(|q| q.starts_with("pqz_anon_") && name(q) == *q)
        .collect();
    let src = sources("src");
    let mut built = BTreeSet::new();
    // the bindings' own calls repeat the names: `binding` holds them to the library's
    let own = |p: &str| !p.ends_with("binding.rs") && !p.contains("/wasm/");
    for (p, text) in src.iter().filter(|(p, _)| own(p)) {
        for l in text.lines().map(str::trim_start) {
            let f = l
                .strip_prefix("pub async fn ")
                .or(l.strip_prefix("pub fn "));
            if let Some(f) = f.map(name).filter(|f| f.starts_with("pqz_anon_")) {
                assert!(built.insert(f), "{f} twice, again in {p}");
            }
        }
    }
    let want: BTreeSet<&str> = listed;
    let gone: Vec<_> = want.difference(&built).collect();
    let more: Vec<_> = built.difference(&want).collect();
    assert!(
        gone.is_empty() && more.is_empty(),
        "of PQP-0116 alone: {gone:?}; of the build alone: {more:?}"
    );
}

/// The last row of the table: what a view handle is refused is what the door's gate names.
#[test]
fn view_handle_keeps_exactly_the_listed_calls() {
    let rule = rule();
    let row = rule
        .lines()
        .find(|l| l.starts_with("| on a view handle"))
        .unwrap();
    let (refused, _) = row.split_once("(each proves").unwrap();
    let camel = |f: &str| -> String {
        let part = |w: &str| w[..1].to_uppercase() + &w[1..];
        f.split('_').map(part).collect()
    };
    let all: Vec<&str> = quoted(refused).collect();
    assert_eq!(all.len(), 13);
    let refused: BTreeSet<String> = all
        .into_iter()
        .map(|f| camel(f.strip_prefix("pqz_anon_").unwrap()))
        .collect();
    let door = read("src/confidential/pqz_pool/door.rs");
    let (_, of) = door.split_once("enum Restricted {").unwrap();
    let gate: BTreeSet<String> = of
        .split_once('}')
        .unwrap()
        .0
        .split(',')
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    assert_eq!(refused, gate);
}

/// Of the last column: a refusal, the test that meets it and the one in which the same call goes through.
const REFUSALS: &[(&str, &str, &str)] = &[
    (
        "AnonBlockTooSmall",
        "step1_rows_of_the_payee_deposit",
        "availability_equals_the_deposit_decision",
    ),
    (
        "AnonContinuationUnfit",
        "one_slot_over_the_block_refuses_before_the_first_step",
        "continuation_prices_reachable_slots",
    ),
    (
        "AnonDepositUnavailable",
        "one_slot_over_the_block_refuses_before_the_first_step",
        "availability_equals_the_deposit_decision",
    ),
    (
        "AnonExitUnfit",
        "a_verdict_over_the_cap_is_no_fitting_path",
        "a_public_ragequit_is_proved_and_waits_for_its_key",
    ),
    (
        "AnonPayeeDepositUnfit",
        "step1_rows_of_the_payee_deposit",
        "availability_equals_the_deposit_decision",
    ),
    (
        "AnonRequestForeign",
        "public_deposit_for_another_owner",
        "a_public_deposit_is_signed_as_shown",
    ),
    (
        "AnonRequestNone",
        "published_request_read_and_verified",
        "a_published_request_is_read_back",
    ),
    (
        "AnonRequestUnverified",
        "published_request_read_and_verified",
        "a_published_request_is_read_back",
    ),
    (
        "AnonTierRefused",
        "a_view_handle_makes_none_of_the_restricted_calls",
        "first_receive_steps_and_a_dedicated_version_1",
    ),
    (
        "Argument",
        "what_is_owed_is_told_before_a_proof",
        "a_step_b_is_proved_from_the_scan_and_again_after_a_rotation",
    ),
    (
        "AspListRefused",
        "asp_lists_checked_against_the_window",
        "label_states_over_the_window",
    ),
    (
        "ConfirmationMissing",
        "what_is_owed_is_told_before_a_proof",
        "a_step_b_is_proved_from_the_scan_and_again_after_a_rotation",
    ),
    (
        "CustodyAttestationRefused",
        "a_member_attests_what_its_seed_built_and_nothing_else",
        "a_cosigner_reads_who_holds_a_deposit",
    ),
    (
        "FeeAboveCap",
        "an_own_account_is_refused_as_any_self_relay",
        "a_row_sent_by_its_payer_takes_its_own_figure",
    ),
    (
        "GasUnquoted",
        "availability_names_what_does_not_fit",
        "continuation_prices_reachable_slots",
    ),
    (
        "HandoffMismatch",
        "handoff_naming_another_thing_refused",
        "a_matching_handoff_is_signed",
    ),
    (
        "KemDedicationsUnconfirmed",
        "a_restored_wallet_waits_for_its_confirmation",
        "first_receive_steps_and_a_dedicated_version_1",
    ),
    (
        "KemHashMismatch",
        "a_public_deposit_is_signed_as_shown",
        "public_deposit_for_another_owner",
    ),
    (
        "KemKeyNotOwn",
        "a_request_is_issued_under_the_registered_key_and_the_current_bundle",
        "request_a_k_differs_per_hash_matrix",
    ),
    (
        "KemVersionDedicated",
        "a_version_is_dedicated_to_one_pool_over_all_chains",
        "first_receive_steps_and_a_dedicated_version_1",
    ),
    (
        "LaneCommitted",
        "pool_tax_review_sees_the_attempts_from_a_balance",
        "pool_tax_one_confirmation",
    ),
    (
        "NoFittingPath",
        "pqz_signers_absent_is_named",
        "a_public_ragequit_is_proved_and_waits_for_its_key",
    ),
    (
        "NoFreeRelayer",
        "the_next_attempt_goes_to_the_next_free_relayer",
        "first_relayer_refuses_second_build_bound_to_the_second_both_live",
    ),
    (
        "OpeningRefused",
        "import_refused_locally",
        "replacement_opening_merged",
    ),
    (
        "PayIdPaid",
        "pool_tax_paid_names_the_landed_attempt_alone",
        "pool_tax_one_confirmation",
    ),
    (
        "PayerDelegated",
        "an_own_account_is_refused_as_any_self_relay",
        "a_row_sent_by_its_payer_takes_its_own_figure",
    ),
    (
        "PaymentNonceSpent",
        "pool_tax_review_sees_the_attempts_from_a_balance",
        "pool_tax_one_confirmation",
    ),
    (
        "PayoutBundleMismatch",
        "a_hidden_payout_asks_a_bundle_and_the_held_key",
        "a_hidden_payout_is_proved_for_the_key_its_bundle_names",
    ),
    (
        "PayoutBundleNotCurrent",
        "a_hidden_payout_names_the_current_key",
        "a_request_is_issued_under_the_registered_key_and_the_current_bundle",
    ),
    (
        "PayoutBundleRequired",
        "a_hidden_payout_asks_a_bundle_and_the_held_key",
        "a_hidden_payout_is_proved_for_the_key_its_bundle_names",
    ),
    (
        "PreparedUnknown",
        "first_receive_steps_and_a_dedicated_version_1",
        "the_next_address_number_is_above_every_one_seen",
    ),
    (
        "ProofNotValid",
        "a_handed_proof_that_fails_gets_no_signature_and_is_checked_once",
        "a_matching_handoff_is_signed",
    ),
    (
        "ReceiverUnregistered",
        "a_public_recipient_is_checked_before_the_proof",
        "a_public_payout_is_proved_for_the_carrier_named",
    ),
    (
        "RequestAuthDue",
        "a_payout_waits_for_its_recipient",
        "a_late_signature_asks_nothing_and_the_next_one_lands",
    ),
    (
        "RequestAuthRefused",
        "a_handed_signature_is_checked_by_the_sender",
        "a_late_signature_asks_nothing_and_the_next_one_lands",
    ),
    (
        "SignerPathUnconfigured",
        "pqz_signers_absent_is_named",
        "a_new_install_completes_an_own_step_one",
    ),
    (
        "SubmitPathNone",
        "a_step_two_has_a_path_before_step_one",
        "a_step_two_goes_where_it_is_listed",
    ),
    (
        "TaxReadUnconfirmed",
        "pool_tax_key_replaced_between_steps",
        "pool_tax_one_confirmation",
    ),
    (
        "VerdictRefused",
        "a_step_two_at_a_door_is_renewed_there_alone",
        "a_payout_is_signed_by_a_party_of_it_alone",
    ),
    (
        "ViewKeyCheckUnconfirmed",
        "a_view_keys_export_waits_for_its_check_and_its_versions",
        "late_dedication_republishes_after_its_record",
    ),
    (
        "WalletLocked",
        "chosen_change_kept_and_revised",
        "first_relayer_refuses_second_build_bound_to_the_second_both_live",
    ),
];
/// Named in that column and no refusal of the SDK's: the registry's own error, which passes through.
const THE_CONTRACTS: [&str; 1] = ["UAKemVersion"];
/// Named in that column and no refusal: the submit path `SubmitPathNone` never falls back to.
const A_PATH: &str = "Auto";
/// Shown by its test in another form than its name: beside the notes of a scan that goes on, by a list's place, never as an error
/// (PQP-0092); with the attempts it names.
const TOLD_BESIDE: [(&str, &str); 2] = [
    ("AspListRefused", "asp_refused"),
    ("PayIdPaid", "SdkError::PayIdPaid("),
];

#[test]
fn every_refusal_of_pqp_0116_has_a_negative_and_a_control() {
    let rule = rule();
    let mut of: BTreeSet<&str> = BTreeSet::new();
    for l in rule.lines().filter(|l| l.starts_with("| ")) {
        let last = l.trim_end().trim_end_matches('|').rsplit(" | ").next();
        let code = |q: &&str| {
            q.starts_with(|c: char| c.is_ascii_uppercase())
                && q.contains(|c: char| c.is_ascii_lowercase())
                && name(q) == *q
        };
        of.extend(quoted(last.unwrap()).filter(code));
    }
    assert!(of.remove(A_PATH), "no longer named");
    let named: BTreeSet<&str> = REFUSALS.iter().map(|r| r.0).chain(THE_CONTRACTS).collect();
    assert_eq!(named.len(), REFUSALS.len() + THE_CONTRACTS.len());
    assert_eq!(of, named);
    // each test's own text: from its attribute to the next test's
    let mut tests: BTreeMap<String, String> = BTreeMap::new();
    // a waiting operation's own refusals are the lifecycle's
    let waiting = "src/op/offchain_tests.rs";
    let waiting = (waiting.to_owned(), read(waiting));
    for (p, text) in sources("src/confidential/pqz_pool")
        .into_iter()
        .chain([waiting])
    {
        if !p.ends_with("_tests.rs") {
            continue;
        }
        let text = text.replace("#[tokio::test", "#[test");
        for t in text.split("#[test").skip(1) {
            let f = t.split_once("fn ").unwrap().1;
            assert!(
                tests.insert(name(f).into(), t.into()).is_none(),
                "{} twice",
                name(f)
            );
        }
    }
    for (code, negative, control) in REFUSALS {
        let t = tests
            .get(*negative)
            .unwrap_or_else(|| panic!("{code}: no test {negative}"));
        let told = TOLD_BESIDE.iter().find(|x| x.0 == *code);
        let shown = told.map_or(format!("\"{code}\""), |x| x.1.into());
        assert!(t.contains(&shown), "{negative} does not name {code}");
        assert_ne!(
            negative, control,
            "{code}: a refusal that always comes would pass"
        );
        assert!(tests.contains_key(*control), "{code}: no test {control}");
    }
}
