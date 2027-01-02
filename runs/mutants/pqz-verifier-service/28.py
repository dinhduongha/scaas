# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""VS-0081: the kept proofs of tokens whose transactions may carry the hash alone."""


def _h(name, path, old, new, test, at="lean_hash_tokens"):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc(at, test), test)


_LAND = "every_landing_is_named_by_its_record"
_FLOOD = "a_flood_pushes_out_neither_the_unlanded_nor_the_landed"
_OWN = "a_proof_checked_here_is_taken_after_its_landing_with_its_own_arguments"
_BLOCK = "a_proof_unknown_here_is_checked_at_the_block_named"
_ONLY = "only_its_own_tokens_proofs_are_taken"
_READ = "a_failed_read_of_state_ends_no_item"
_SAID = "a_kept_proof_is_said_at_the_results_end"

TASKS["28"] = [
    _h(
        "a-failed-store-is-a-full-one",
        "checks.rs",
        "Some(self.hold(&r.call(), r.verdict_valid_until).await?)",
        "Some(self.hold(&r.call(), r.verdict_valid_until).await.unwrap_or(crate::lean::Held::FULL))",
        "no_verdict_is_signed_over_a_proof_the_store_did_not_take",
    ),
    _h(
        "any-way-to-carry-is-the-hash",
        "checks.rs",
        'n => Err(refuse("CHAIN_READ_FAILED", format!("pqzProofCarry: {n}"))),',
        "_ => Ok(true),",
        "an_unknown_way_to_carry_a_proof_is_refused",
    ),
    _h(
        "payout-by-the-nullifiers-record",
        "held.rs",
        "Pool::StepB((b, _)) => Self::StepA",
        "Pool::StepB((b, _)) => Self::Nullifier",
        _LAND,
    ),
    _h("no-share-of-the-unlanded", "held.rs", "over(waiting, self.hold.unlanded)", "over(0, u64::MAX)", _FLOOD),
    _h(
        "no-share-of-a-token",
        "held.rs",
        "over(own, self.hold.token)",
        "over(0, u64::MAX)",
        "one_tokens_landings_leave_the_others_their_room",
    ),
    _h(
        "a-landed-one-is-not-held",
        "held.rs",
        "let q = q.bind(int(now).saturating_sub(secs));",
        "let q = q.bind(int(now));",
        _FLOOD,
    ),
    _h("an-unlanded-one-is-not-held", "held.rs", "OR gone = 1 OR", "OR landed IS NULL OR", _FLOOD),
    _h("gone-while-its-verdict-stands", "held.rs", "int(time) > d.until", "int(time) >= d.until", _FLOOD),
    _h(
        "plain-proofs-over-the-bound",
        "kept.rs",
        " + (SELECT coalesce(sum(size), 0) FROM held_proofs)",
        "",
        "a_proof_on_the_chain_makes_room_and_takes_none",
    ),
    _h(
        "state-read-with-no-time-stated",
        "held.rs",
        "if self.kept.proofs.is_none() || self.kept.hold.secs == 0 {",
        "if self.kept.proofs.is_none() {",
        "with_no_time_stated_nothing_is_held",
    ),
    _h("state-read-at-every-pass", "held.rs", "const AGAIN: i64 = 60;", "const AGAIN: i64 = 0;", _READ),
    _h(
        "any-revert-is-no-record",
        "held.rs",
        "is_some_and(|d| unknown_debit(d))",
        "is_some_and(|d| unknown_debit(d) || !d.is_empty())",
        _READ,
    ),
    _h(
        "warning-from-over-80",
        "held.rs",
        ">= u128::from(self.share) * 4",
        "> u128::from(self.share) * 4",
        "the_log_says_each_hour_how_full_the_shares_are",
    ),
    _h(
        "any-hash-is-the-landed-one",
        "held.rs",
        "if landed != hash {",
        "if landed.is_zero() {",
        "a_flood_of_wrong_hashes_causes_no_check",
    ),
    _h(
        "any-arguments-are-the-checked-ones",
        "held.rs",
        "if !self.answered_valid(&r.id, &hash).await? {",
        "if !self.answered_valid(&r.id, &hash).await? && hash.is_zero() {",
        _OWN,
    ),
    _h(
        "the-head-is-final",
        "held.rs",
        "None => final_block(&*self.chain, node, self.finality).await?,",
        "None => self.chain.head(node).await?,",
        _BLOCK,
    ),
    _h("the-named-block-over-the-final-one", "held.rs", "if block > head {", "if block > head + 10 {", _BLOCK),
    _h("a-fifth-failed-check", "held.rs", "const TRIES: i64 = 4;", "const TRIES: i64 = 5;", _BLOCK),
    _h(
        "the-proof-not-checked",
        "held.rs",
        "self.proven(r, psid).await.map(|_| ());",
        "Ok::<_, Refusal>(psid).map(|_| ());",
        _BLOCK,
    ),
    _h("any-verifiers-token", "held.rs", "if verifier != self.ua && self", "if verifier.is_zero() && self", _ONLY),
    _h(
        "a-token-whose-proofs-are-on-the-chain",
        "held.rs",
        "if !self.carries_hash(at, &t).await? {",
        "if !self.carries_hash(at, &t).await? && verifier.is_zero() {",
        _ONLY,
    ),
    _h("a-plain-verdict-is-a-held-ones", "held.rs", "r.kept.is_some() && verdict", "verdict", _ONLY),
    _h(
        "a-debits-key-without-its-counter",
        "held.rs",
        "keccak256((*ua, *counter).abi_encode())",
        "keccak256((*ua, 0 * *counter).abi_encode())",
        "state_keys_are_their_rules",
        "--lib",
    ),
    (
        "reader-takes-a-refusal-that-is-kept",
        [
            (
                "clients/scaas-rpc/src/verify.rs",
                "(Some(_), _) if matches!(outcome, PqzOutcome::Refusal { .. }) => return None,",
                "",
            )
        ],
        svc("lean_wire", _SAID),
        _SAID,
    ),
    (
        "reader-takes-no-reason",
        [("clients/scaas-rpc/src/verify.rs", "(false, 1..=64) if", "(false, 0..=64) if")],
        svc("lean_wire", _SAID),
        _SAID,
    ),
]
