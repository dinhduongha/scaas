# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The second review of the landing (2026-12-31): a request's form, a continuation's first spend, a lapsed verdict, a view read again, a
renewal at the door, services that do not know an entry, a scoped key's proof, step 1's holder check."""

_K = f"{POOL}/ask.rs"
_V = f"{POOL}/verifier.rs"
_S = f"{SDK}/src/op/submit.rs"
_C = f"{SDK}/src/account/scoped_key.rs"
_U = "clients/ua-rs/src/facade"


def _ua(target, test):
    """One test of `ua-rs`, in its test file `target`."""
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features pqz,pqz-set-n2304-kmax4096,vectors --test {target} {test}"


def _node(test):
    """One of the node's own tests."""
    return f"CARGO_INCREMENTAL=0 scripts/capped cargo test --locked --manifest-path scaas-node/Cargo.toml --lib {test}"


_WAITS = "a_continuation_waits_for_the_record_before_it"

TASKS["review2"] = [
    (
        "op-kept-as-it-was-made",
        [(_K, "    let op = pqz_request_op(&op)?;\n", "    pqz_request_op(&op)?;\n")],
        sdk("an_offchain_exit_is_asked_by_its_own_signature"),
        "no request of the service",
    ),
    (
        "op-of-the-other-route",
        [(f"{_U}/pqz_pool/verdict.rs", "    op_spelled(op, 32)\n", "    op_spelled(op, 64)\n")],
        _ua("pqz_pool_verify_request", "an_op_is_spelled_as_the_service_reads_it"),
        "assertion `left == right` failed",
    ),
    (
        "step-1-refuses-an-unmarked-slot",
        [
            (
                f"{_U}/pqz/step1.rs",
                "            .debit(k, s.shield_in, true, op1)\n",
                "            .debit(k, s.shield_in, false, op1)\n",
            )
        ],
        _ua("pqz3k", "handle::pool::step_1_spends_only_what_the_holder_check_passed"),
        "0, not marked: Argument",
    ),
    (
        "continuation-asked-at-once",
        [(_K, "        if self.kept.waits.is_some() {\n", "        if false {\n")],
        sdk("an_owed_step_is_asked_by_whom_the_verifier_admits"),
        "mtxPoolWithdrawStepB, own true",
    ),
    (
        "continuation-signature-asked-at-once",
        [
            (
                _K,
                "            (None, Some(_)) => Err(SdkError::RecipientUnverified),\n",
                "            (None, Some(_)) => Ok(()),\n",
            )
        ],
        sdk(_WAITS),
        'right: "RecipientUnverified"',
    ),
    (
        "first-spend-read-at-the-head",
        [
            (
                _V,
                "        final_block(&chain_profile),\n",
                "        before.map_or(final_block(&chain_profile), |_| BlockChoice::Latest),\n",
            )
        ],
        sdk("an_owed_step_is_asked_by_whom_the_verifier_admits"),
        "mtxPoolWithdrawStepB, own true",
    ),
    (
        "lapsed-verdict-waits-for-nobody",
        [(_S, "    if !out || verdict_holds(sdk, &row).await? {\n", "    if !out || !awaiting(&row) {\n")],
        sdk("a_lapsed_verdict_of_a_handed_payout_is_asked_again"),
        "called `Result::unwrap()` on an `Err` value: Argument",
    ),
    (
        "moved-statement-signed",
        [(_K, "            (Some(_), _) => Err(SdkError::PreparedStale),\n", "            (Some(_), _) => Ok(()),\n")],
        sdk("a_moved_statement_is_signed_by_nobody"),
        'right: "PreparedStale"',
    ),
    (
        "asking-lost-at-the-door",
        [(_S, "                    row = read;\n", "                    let _ = &read;\n")],
        sdk("an_expired_verdict_is_renewed_at_the_door"),
        "asked once",
    ),
    (
        "unknown-entry-ends-the-request",
        [(_V, ' | "FOREIGN_CHAIN_UID" | UNKNOWN_ENTRY => {\n', ' | "FOREIGN_CHAIN_UID" => {\n')],
        sdk("a_service_without_the_entry_is_waited_for"),
        "assertion `left == right` failed: UNKNOWN_ENTRY",
    ),
    (
        "unread-chain-drops-an-answer",
        [(_V, "                if !ok.ok()? {\n", "                if !matches!(ok, Ok(true)) {\n")],
        sdk("a_junk_verdict_of_a_single_key_hides_nothing"),
        "one post, two fetches",
    ),
    (
        "scoped-key-dropped-before-an-older-record-ends",
        [(_C, "row.last_signed.max(row.valid_until_block)", "row.valid_until_block")],
        sdk("a_scoped_key_keeps_its_one_proof", more=",zether-anon"),
        "ended while the first may land",
    ),
    (
        "view-of-step-b-is-step-as",
        [
            (
                f"{_U}/pqz_pool/verdict.rs",
                '("PqzVerifyStepB", _) => "poolStepBStatement"',
                '("PqzVerifyStepB", _) => "poolStepAStatement"',
            )
        ],
        _ua("pqz_pool_verify_request", "an_operation_has_its_statement_view"),
        "assertion `left == right` failed",
    ),
    (
        "verdict-names-no-time",
        [("scaas-node/src/typed.rs", "        .chain(verdict)\n", "        .chain(verdict.filter(|_| false))\n")],
        _node("the_sdks_ops_are_read"),
        "BAD_PAYLOAD: op.validUntil missing",
    ),
]
