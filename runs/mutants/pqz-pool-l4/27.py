# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 27 to 33 (the deposits, withdraws, relayers, exit and audit as rules), one list for the group (owner 2026-12-23).
_P = "clients/scaas-sdk/src/confidential/pqz_pool/deposit.rs"
_Y = "clients/scaas-sdk/src/confidential/pqz_pool/relay.rs"
_W = "clients/scaas-sdk/src/confidential/pqz_pool/withdraw.rs"
_X = "clients/scaas-sdk/src/confidential/pqz_pool/ragequit.rs"
_L = "--lib pqz_pool::relay::tests::"
TASKS["27"] = [
    (
        "door-renewal-on-any-reason",
        [(_P, "p.offchain && p.reason == Some(REQUEST_AUTH)", "p.offchain && p.reason.is_some()")],
        sdk_test("--lib pqz_pool::deposit::tests::a_step_two_at_a_door_is_renewed_there_alone"),
        "POOL_INPUT_STALE",
    ),
    (
        "renewal-posts-the-lapsed-verdict",
        [(_P, "*at.ok_or(SdkError::Internal)? = verdict;", "at.ok_or(SdkError::Internal)?;\n    drop(verdict);")],
        sdk_test("--lib pqz_pool::deposit::tests::a_step_two_at_a_door_is_renewed_there_alone"),
        "validUntil",
    ),
    (
        "dead-frees-its-relayer",
        [(_Y, "t.end == End::Live && (", "t.end == End::Live && t.job != Job::Dead && (")],
        sdk_test(_L + "a_dead_job_builds_no_first_spend_and_ends_no_obligation"),
        "NoFreeRelayer",
    ),
    (
        "build-after-dead",
        [(_Y, "tx == Tx::First && tried.iter().any(|t| t.job == Job::Dead)", "tried.is_empty() && tx == Tx::First")],
        sdk_test(_L + "a_dead_job_builds_no_first_spend_and_ends_no_obligation"),
        "Argument",
    ),
    (
        "retry-hands-the-residual-for-a-chosen-change",
        [(_Y, "Some(q) if q != left => Err(SdkError::Argument),", "")],
        sdk_test(_L + "chosen_change_refused_when_a_fee_changes_it"),
        "Argument",
    ),
    (
        "bundle-not-compared-with-held-key",
        [(_W, "if a.held.is_some_and(|h| h != key) {", "if a.held.is_some_and(|h| h.is_empty() && !key.is_empty()) {")],
        sdk_test("--lib pqz_pool::withdraw::tests::a_hidden_payout_asks_a_bundle_and_the_held_key"),
        "PayoutBundleMismatch",
    ),
    (
        "handoff-of-a-spent-note-signed",
        [(_X, "            && !j.spent\n", "")],
        sdk_test("--lib pqz_pool::ragequit::tests::a_handoff_is_held_to_state_and_the_confirmed_terms"),
        "spent",
    ),
]
