# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the families' expiry read (NODE-LANE-0009, docs/node/submit-lanes.md#expiry-family-read, #expiry-retention) on branch
node-generic-lane: each rule taken back, one at a time. runs/mutants_lib.py on scripts/mutant_guard.py; record
runs/2026-12-26-node-generic-lane-mutants.txt (full output in the git-ignored .log).

Six rows of branch node-lane-resend have no text here: the store counts an attempt at the `signed` row alone (plan SH-1), so there is no
list of uncounted put-backs. What stands for each:
  expiry-refusal-put-back-counted, send-pending-counts-an-attempt: attempt-counted-at-lease (runs/2026-12-26-node-evm-door-mutants.py),
      whose test puts a row back under each of the two reasons
  sui-full-journal-counts-an-attempt: full-journal-counted-at-its-lease
  own-queue-uncounted-send-forgotten: signed-row-not-counted
  hold-from-broadcast-uncounted: hold-after-a-send-takes-its-count-back
  own-row-told-by-its-count: unsigned-own-row-counted-at-its-lease

Can a job that was sent end `dead` with a transaction of it still able to land? Read, not run, on 2026-12-26 at 7eef0a727, after
sent-job-refused-is-dead and sent-job-without-a-record-dead survived the first sweep (run 51938298528): no way was found. `dead` comes
from adapter.rs alone, `claim_end`, `expiry_verdict` and `follow`, and for a sent job by `expiry` of its family:
  NEAR, Algorand: `dead` when the lane nonce is unspent in a block past the signed deadline; NEAR's block is a final one
  Aptos, Solana: the same (Solana at `finalized`), and only within 30 days of the deadline, after which the record may be gone:
      `consumed`, unknown
  Cosmos `pay`: the same at the head's height. NEAR's router job, any other Cosmos entry: no record. `dead` only for its one
      transaction, not seen, its sequence unused in a state past the deadline; with another one out `consumed`, unknown
  Soroban: by the host's nonce entry while its ledger keeps it, or by the payment's own record; without a record as Cosmos
  Sui: past the deadline never `dead`: `consumed`, or unknown
  GRAM: no such read is built: held, or `consumed`
  Hedera: the nonce and the time of one block; without a nonce `consumed`, unknown. A followed one waits for its slot's transfer
  EVM: not on this lane (`uses_adapter`)
The gate before a build (`settle_sent`) now answers first where a job without a record is claimed again, so the two rows' first test
did not reach their lines. What still needs them: a resend refused for good (Soroban's `Refused`), both lines; a job past its deadline
from a source that does not say `sent`, the second (undeclared-job-without-a-record-dead).

Usage: python3 runs/2026-12-26-node-generic-lane-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

S = "scaas-node/src/"


def m(name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [(S + file, old, new)], run, test.split("::")[-1])


def relay(name, new, test):
    """A mutant of the Hedera relay's receipt read, in the RPC client."""
    old = "Err(e) if e.as_error_resp().is_some_and(|r| r.code == NO_RECEIPT) => Ok(Value::Null),"
    row = m(name, "", old, new, test)
    return (name, [("clients/scaas-rpc/src/hedera.rs", old, new)], *row[2:])


LANE = "adapter::tests::"
FOREIGN = "solana::tests::a_foreign_expiry_is_dead_by_name_only_at_finalized"
UNREAD = "hedera::tests::an_unreadable_hedera_job_in_flight_waits_for_its_slot"
CLOCK = LANE + "an_unreadable_sent_job_ends_by_its_familys_clock"
GATE = LANE + "a_claim_asks_for_what_was_sent_before_it_builds"
BOTH = LANE + "a_followed_job_with_an_earlier_send_ends_by_both"
COUNT = "(CASE WHEN ?1 = 'signed' THEN 1 ELSE 0 END)"
COUNT_LEASE = "(CASE WHEN ?1 = 'leased' THEN 1 ELSE 0 END)"
COIN = "sui::tests::an_ended_unreadable_jobs_coin_stays_reserved"
MUTANTS = [
    m(
        "family-expired-by-the-node-clock",
        "adapter.rs",
        "    let read = adapter.expiry(job, lane).await;\n    if matches!",
        "    let read: Result<Expiry> = Ok(Expiry::Unspent(crate::typed::Bound::Time(0), true));\n    let _ = lane;\n    if matches!",
        LANE + "a_family_job_ends_only_on_a_state_past_its_deadline",
    ),
    m(
        "expiry-refusal-ends-dead",
        "adapter.rs",
        "            Verdict::Hold(why, now() + left.clamp(NOT_PAST_WAIT, UNREAD_WAIT))",
        "            { let _ = left; Verdict::Dead(why) }",
        LANE + "an_expiry_refusal_takes_the_read_and_is_never_held",
    ),
    m(
        "expiry-refusal-held",
        "adapter.rs",
        'let why = format!("{EXPIRY_NOT_PAST}: {r}: the state read',
        'let why = format!("{EXPIRY_UNREAD}: {r}: the state read',
        LANE + "an_expiry_refusal_takes_the_read_and_is_never_held",
    ),
    m(
        "put-back-waits-the-lane",
        "adapter.rs",
        "            Verdict::Hold(why, now() + left.clamp(NOT_PAST_WAIT, UNREAD_WAIT))",
        "            { let _ = left; Verdict::Requeue(why) }",
        LANE + "a_put_back_job_does_not_stall_its_lane",
    ),
    m(
        "no-read-job-dead-with-a-transaction-unseen",
        "adapter.rs",
        "                            (Some(next), Some(n)) => *next > n,\n                            _ => true,",
        "                            _ => false && next.is_some(),",
        LANE + "a_job_without_a_read_is_never_dead_with_its_transaction_unseen",
    ),
    m(
        "out-of-reach-ended-dead",
        "adapter.rs",
        "Verdict::Consumed(Some(OUT_OF_REACH.into()))",
        "{ let _ = OUT_OF_REACH; Verdict::Dead(guard::EXPIRED.into()) }",
        LANE + "an_expired_job_with_its_lane_out_of_reach_is_consumed_unknown_never_dead",
    ),
    m(
        "send-window-closed-after-a-send",
        "adapter.rs",
        "NoRead(..)), None) if !adapter.signs_deadline(job)",
        "NoRead(..)), _) if !adapter.signs_deadline(job)",
        LANE + "a_job_whose_bytes_sign_no_deadline_ends_by_what_was_sent",
    ),
    m(
        "no-deadline-job-dead-as-expired",
        "adapter.rs",
        "NoRead(..)), None) if !adapter.signs_deadline(job)",
        "NoRead(..)), None) if false && !adapter.signs_deadline(job)",
        LANE + "a_deadline_ends_dead_only_where_the_nonce_was_read",
    ),
    m(
        "shorter-bound-waits-the-signed-deadline",
        "adapter.rs",
        "if shorter && now()",
        "if false && shorter && now()",
        LANE + "a_transaction_whose_own_bound_passed_first_is_built_again",
    ),
    m(
        "absent-lane-unspent-past-the-window",
        "adapter.rs",
        "Some(k) if t > until.saturating_add(k)",
        "Some(k) if false && t > until.saturating_add(k)",
        "the_expiry_read_takes_its_time_from_the_answer",
    ),
    m(
        "cosmos-answer-of-another-height-counted",
        "adapters/cosmos.rs",
        'if dec(&v["height"]) != Some(height) {',
        'if false && dec(&v["height"]) != Some(height) {',
        "cosmos::tests::the_expiry_read_names_its_block_in_both_reads",
    ),
    m(
        "cosmos-record-read-at-the-latest-state",
        "adapters/cosmos.rs",
        "&data=0x{data}&height={height}",
        "&data=0x{data}",
        "cosmos::tests::the_expiry_read_names_its_block_in_both_reads",
    ),
    m(
        "near-answer-of-another-block-counted",
        "adapters/near.rs",
        '        if v["block_hash"] != *hash {\n            bail!("the lane was not read',
        '        if false && v["block_hash"] != *hash {\n            bail!("the lane was not read',
        "near::tests::the_expiry_read_names_its_block_in_both_reads",
    ),
    m(
        "near-expiry-read-at-an-unfinalised-head",
        "adapters/near.rs",
        'let b = self.rpc("block", json!({"finality": "final"})).await?;\n        let (hash, ns)',
        'let b = self.rpc("block", json!({"finality": "optimistic"})).await?;\n        let (hash, ns)',
        "near::tests::the_expiry_read_names_its_block_in_both_reads",
    ),
    m(
        "solana-expiry-read-at-an-unfinalised-head",
        "adapters/solana.rs",
        'self.lane_and_clock(&w.op, "finalized", None)',
        'self.lane_and_clock(&w.op, "confirmed", None)',
        "solana::tests::the_clock_and_the_lane_come_from_one_answer",
    ),
    m(
        "clock-from-a-second-call",
        "adapters/solana.rs",
        'let t = clock_of(of(1)?).ok_or_else(|| anyhow!("no Clock"))?;',
        'let _ = clock_of(of(1)?);\n        let t = self.rpc("getBlockTime", json!([slot])).await?.as_u64().unwrap_or(0);',
        "solana::tests::the_clock_and_the_lane_come_from_one_answer",
    ),
    m(
        "answer-without-a-height-counted",
        "adapters/solana.rs",
        "if slot.is_none() || slot < min_slot {",
        "if slot.is_some() && slot < min_slot {",
        "solana::tests::the_clock_and_the_lane_come_from_one_answer",
    ),
    m(
        "clock-below-the-simulations-slot-counted",
        "adapters/solana.rs",
        "if slot.is_none() || slot < min_slot {",
        "if slot.is_none() {",
        "solana::tests::an_answer_below_the_simulations_slot_is_unread",
    ),
    m(
        "foreign-expiry-requeued",
        "adapters/solana.rs",
        "                        true => r,\n",
        '                        true => format!("{OP_EXPIRED}: {r}"),\n',
        FOREIGN,
    ),
    m(
        "expiry-refusal-judged-by-the-node-clock",
        "adapters/solana.rs",
        "let foreign = matches!(t, Ok(t) if t <= until)",
        "let foreign = t.is_ok() && crate::submit::now() <= until",
        FOREIGN,
    ),
    m(
        "foreign-expiry-dead-at-confirmed",
        "adapters/solana.rs",
        '&& self.refused_finalized(&b64, &v["err"], &w.op).await;',
        '&& (true || self.refused_finalized(&b64, &v["err"], &w.op).await);',
        FOREIGN,
    ),
    m(
        "algorand-answer-without-a-height-counted",
        "adapters/algorand.rs",
        'round.ok_or_else(|| anyhow!("the lane was read at no named round"))?;',
        "round.unwrap_or(p.last_round);",
        "algorand::tests::the_lane_is_read_by_simulation_with_its_round",
    ),
    m(
        "aptos-one-answer-past-counted",
        "adapters/aptos.rs",
        "Ok(match at(a.min(b)) {",
        "Ok(match at(a.max(b)) {",
        "aptos::tests::both_answers_are_past_the_deadline",
    ),
    m(
        "nonce-entry-unspent-past-its-ledger",
        "adapters/soroban.rs",
        "if at > kept {",
        "if false && at > kept {",
        "an_absent_host_nonce_past_its_expiration_ledger_is_out_of_reach",
    ),
    m(
        "archived-view-unspent",
        "adapters/soroban.rs",
        "true if spent.is_none() => Expiry::OutOfReach,",
        "true if false && spent.is_none() => Expiry::OutOfReach,",
        "a_view_that_needs_a_restore_is_out_of_reach_at_expiry",
    ),
    m(
        "soroban-expiry-read-by-the-transaction-bound",
        "adapters/soroban.rs",
        "(Some(until), None, self.ua_record(job).await?)",
        "(Some(until.min(self.job_valid_until(job))), None, self.ua_record(job).await?)",
        "an_expiry_read_takes_the_signed_deadline_not_the_transaction_bound",
    ),
    m(
        "sui-lane-read-ends-dead",
        "adapters/sui.rs",
        "_ if t > until => Expiry::OutOfReach,",
        "_ if t > until => Expiry::Unspent(Bound::Time(until), true),",
        "sui::tests::a_lane_read_never_ends_a_job_dead",
    ),
    m(
        "sui-ended-jobs-coin-signed-again",
        "adapters/sui.rs",
        "        all.push(pending);\n",
        "        all = vec![pending];\n",
        "sui::tests::an_ended_jobs_coin_is_not_signed_again",
    ),
    m(
        "sui-coin-freed-by-an-endpoint-behind",
        "adapters/sui.rs",
        "|v| v <= p.gas_version",
        "|v| v == p.gas_version",
        "sui::tests::a_journal_entry_leaves_only_when_it_can_run_no_more",
    ),
    m(
        "sui-full-journal-signs-on",
        "adapters/sui.rs",
        "if skip.len() >= JOURNAL_MAX {",
        "if skip.len() > JOURNAL_MAX {",
        "sui::tests::a_journal_entry_leaves_only_when_it_can_run_no_more",
    ),
    m(
        "sui-unrecognised-abort-dead",
        "adapters/sui.rs",
        "        reason.starts_with(DRY_RUN)\n",
        "        false && reason.starts_with(DRY_RUN)\n",
        "sui::tests::an_abort_that_is_not_recognised_is_never_dead",
    ),
    m(
        "hedera-unread-slot-filled-before-ten-minutes",
        "adapter.rs",
        "pub(crate) const UNREAD_S: u64 = 600;",
        "pub(crate) const UNREAD_S: u64 = 500;",
        UNREAD,
    ),
    m(
        "hedera-unread-slot-filled-after-longer",
        "adapter.rs",
        "pub(crate) const UNREAD_S: u64 = 600;",
        "pub(crate) const UNREAD_S: u64 = 700;",
        UNREAD,
    ),
    m(
        "hedera-unread-slot-by-the-node-clock",
        "adapter.rs",
        "Ok((at, limit)) => at.saturating_sub(*since.get_or_insert(at)) >= limit,",
        "Ok((_, limit)) => now().saturating_sub(*since.get_or_insert(now())) >= limit,",
        UNREAD,
    ),
    m(
        "hedera-unread-payload-expired-at-once",
        "adapter.rs",
        "f.valid_until != 0 && now() >",
        "now() >",
        UNREAD,
    ),
    m(
        "hedera-used-slot-filled",
        "adapter.rs",
        "    if adapter.sequence(f.lane).await? != n {",
        "    if false && adapter.sequence(f.lane).await? != n {",
        UNREAD,
    ),
    m(
        "hedera-unread-job-back-in-the-queue",
        "adapter.rs",
        '        true => ("consumed", unread_end(',
        '        true => ("queued", unread_end(',
        UNREAD,
    ),
    m(
        "hedera-unread-job-reverted-as-ours",
        "adapter.rs",
        'true => back(format!("ours reverted: {reason}")),',
        'true => ("reverted", reason),',
        UNREAD,
    ),
    m(
        "unread-claimed-job-dead-after-a-send",
        "adapter.rs",
        "is::<NoOperation>() => match unread_claim(sent, &why) {",
        "is::<NoOperation>() => match unread_claim(sent, &why).filter(|_| false) {",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "unread-claimed-job-never-dead",
        "adapter.rs",
        "(*sent != Sent::No).then(",
        "(*sent != Sent::No || true).then(",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "own-row-tells-no-send",
        "external_pull.rs",
        'job["sent"] = json!(sent);',
        "let _ = sent;",
        "external_pull::tests::attempt_is_counted_at_signed_only",
    ),
    m(
        "evm-unread-job-reverted-back-in-the-queue",
        "submit.rs",
        "Some((id, its_own)) if read.is_none() => {",
        """Some((id, true)) if read.is_none() => {
                    _ = self.report(id, "queued", None, None, None).await;
                }
                Some((id, its_own)) if read.is_none() => {""",
        "submit::tests::a_refused_tracked_job_is_judged_by_its_nonce",
    ),
    m(
        "evm-unread-job-gap-filled-dead",
        "submit.rs",
        "Some((id, its_own)) if read.is_none() => {",
        "Some((id, its_own)) if its_own && read.is_none() => {",
        "submit::tests::a_refused_tracked_job_is_judged_by_its_nonce",
    ),
    m(
        "evm-unread-job-beside-back-in-the-queue",
        "submit.rs",
        """            self.tree_orphans.insert(j.job_id);
            work = None;
        }
""",
        """            self.tree_orphans.insert(j.job_id);
            work = None;
        } else if work.is_none() {
            self.requeued_orphans.insert(j.job_id, why.clone());
        }
""",
        "submit::tests::a_journaled_job_the_chain_does_not_show_waits_for_its_nonce",
    ),
    m(
        "evm-unread-claimed-job-dead-after-a-send",
        "adapter.rs",
        "(*sent != Sent::No).then(",
        "(*sent == Sent::Unsaid).then(",
        "submit::tests::an_unreadable_job_sent_before_is_never_dead",
    ),
    m(
        "undeclared-source-dead",
        "external_pull.rs",
        "if self.says_sent.load(Relaxed) {",
        "if true {",
        "submit::tests::an_unreadable_job_sent_before_is_never_dead",
    ),
    m(
        "declaration-not-read",
        "external_pull.rs",
        "self.says_sent.store(nc.relay_poll_sent, Relaxed);",
        "",
        "submit::tests::an_unreadable_job_sent_before_is_never_dead",
    ),
    m(
        "undeclared-source-dead-on-the-generic-lane",
        "adapter.rs",
        "is::<NoOperation>() => match unread_claim(sent, &why) {",
        "is::<NoOperation>() => match unread_claim(sent, &why).filter(|_| job.sent.is_some()) {",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "gram-lane-ttl-not-asked",
        "adapters/ton.rs",
        "if m.valid_until > crate::submit::now() + LANE_TTL_S {",
        "if false && m.valid_until > crate::submit::now() + LANE_TTL_S {",
        "ton::tests::a_payload_valid_past_the_lane_ttl_is_refused_on_every_kind",
    ),
    m(
        "gram-lane-ttl-not-asked-of-a-relayed-call",
        "adapters/ton.rs",
        "if m.valid_until > now + LANE_TTL_S {",
        "if m.op != 4 && m.valid_until > now + LANE_TTL_S {",
        "ton::tests::ton_relay_fee_refuses_failing_call_before_send",
    ),
    m(
        "unread-family-job-holds-its-lane",
        "adapter.rs",
        "if adapter.unreadable(&j.payload, lane).is_some() && !evm_rules(adapter) {",
        "if false && adapter.unreadable(&j.payload, lane).is_some() && !evm_rules(adapter) {",
        CLOCK,
    ),
    m(
        "unread-hedera-job-beside-its-lane",
        "adapter.rs",
        "if adapter.unreadable(&j.payload, lane).is_some() && !evm_rules(adapter) {",
        "if adapter.unreadable(&j.payload, lane).is_some() {",
        CLOCK,
    ),
    m(
        "unread-family-job-never-ends",
        "adapter.rs",
        "let over = over && family;",
        "let over = false && over && family;",
        CLOCK,
    ),
    m(
        "unread-family-job-back-in-the-queue",
        "adapter.rs",
        """                        let end = end.map(|(state, why)| match state {
                            "queued" => back(why),""",
        """                        let end = end.map(|(state, why)| match state {
                            "queued" if !family => back(why),""",
        CLOCK,
    ),
    m(
        "unread-count-kept-over-pending",
        "adapter.rs",
        "Ok(TxStatus::Pending) => since = None,",
        "Ok(TxStatus::Pending) => {}",
        CLOCK,
    ),
    m(
        "unread-algorand-round-taken-for-a-slot",
        "adapter.rs",
        "adapter.family() != Family::Algorand || !(unread",
        "true || adapter.family() != Family::Algorand || !(unread",
        CLOCK,
    ),
    m(
        "unread-job-not-followed-beside",
        "adapter.rs",
        "beside.spawn(async move { _ = rejoin(a.as_ref(), &o, lane, &j).await });",
        "beside.spawn(async move { let _ = (a, o, j); });",
        LANE + "an_unreadable_sent_job_does_not_hold_its_lane",
    ),
    m(
        "lost-slot-waits-for-the-deadline",
        "adapter.rs",
        "Some(_) if !expired && held < UNSEEN_ROUNDS => held += 1,",
        "Some(_) if !expired => held += 1,",
        LANE + "a_new_job_that_loses_its_slot_is_sent_again_once",
    ),
    m(
        "used-slot-receipt-not-asked-again",
        "adapter.rs",
        "    moved && gone(adapter.tx_status(f.tx_id).await)",
        "    moved || gone(anyhow::Ok(TxStatus::Pending))",
        LANE + "a_slot_used_by_the_jobs_own_transaction_is_never_dead",
    ),
    m(
        "second-build-refused-as-used-is-dead",
        "adapter.rs",
        "            Ok(Some(true)) => Verdict::Consumed(None),\n            Ok(_) if self.unread_refusal",
        "            Ok(Some(true)) if false => Verdict::Consumed(None),\n            Ok(_) if self.unread_refusal",
        LANE + "the_default_verdict_of_a_refused_build_reads_the_nonce",
    ),
    m(
        "content-not-asked",
        "adapter.rs",
        ".or_else(|| adapter.unreadable(&job, lane))",
        ".or_else(|| None::<String>)",
        LANE + "a_content_refusal_ends_by_what_was_sent",
    ),
    m(
        "sent-job-refused-is-dead",
        "adapter.rs",
        "(Verdict::Dead(why), Sent::Yes(_)) => Some(why),",
        "(Verdict::Dead(why), Sent::Yes(_)) => return Verdict::Dead(why),",
        LANE + "a_refusal_for_good_after_an_unknown_send_is_never_dead",
    ),
    m(
        "sent-near-job-dead-in-the-margin",
        "adapter.rs",
        "(Verdict::Dead(why), Sent::Yes(_)) => Some(why),",
        "(Verdict::Dead(why), Sent::Yes(_)) => return Verdict::Dead(why),",
        "near::tests::a_sent_job_inside_the_margin_is_not_dead",
    ),
    m(
        "sent-algorand-job-dead-in-the-margin",
        "adapter.rs",
        "(Verdict::Dead(why), Sent::Yes(_)) => Some(why),",
        "(Verdict::Dead(why), Sent::Yes(_)) => return Verdict::Dead(why),",
        "algorand::tests::a_sent_job_inside_the_margin_is_not_dead",
    ),
    m(
        "sent-job-without-a-record-dead",
        "adapter.rs",
        "(None, _) if !never && read.is_ok() =>",
        "(None, _) if false && !never && read.is_ok() =>",
        LANE + "a_refusal_for_good_after_an_unknown_send_is_never_dead",
    ),
    # the same line on a claim: past its deadline, from a source that does not say whether it was sent
    m(
        "undeclared-job-without-a-record-dead",
        "adapter.rs",
        "(None, _) if !never && read.is_ok() =>",
        "(None, _) if false && !never && read.is_ok() =>",
        LANE + "a_sent_job_without_a_read_never_ends_dead_on_its_next_claim",
    ),
    m(
        "undeclared-refused-job-dead",
        "adapter.rs",
        "(Verdict::Dead(why), Sent::Unsaid) => {",
        "(Verdict::Dead(why), Sent::Unsaid) if false => {",
        LANE + "a_refused_job_of_a_source_that_says_nothing_is_consumed_at_once",
    ),
    m(
        "unsent-job-parked-by-a-wrapped-calls-expiry",
        "adapter.rs",
        "if adapter.says_expired(&r) && !matches!(sent, Sent::Yes(_)) => {",
        "if false && adapter.says_expired(&r) && !matches!(sent, Sent::Yes(_)) => {",
        LANE + "a_wrapped_calls_expiry_holds_only_a_job_that_was_sent",
    ),
    m(
        "sent-job-dead-by-a-wrapped-calls-expiry",
        "adapter.rs",
        "if adapter.says_expired(&r) && !matches!(sent, Sent::Yes(_)) => {",
        "if adapter.says_expired(&r) => {",
        LANE + "a_wrapped_calls_expiry_holds_only_a_job_that_was_sent",
    ),
    m(
        "unsent-expired-job-dead-with-its-nonce-unread",
        "adapter.rs",
        'Err(e) => Verdict::Hold(format!("{unread}: {e:#}; {why}"), now() + UNREAD_WAIT),',
        "Err(_) => { let _ = unread; Verdict::Dead(why) }",
        LANE + "a_wrapped_calls_expiry_holds_only_a_job_that_was_sent",
    ),
    m(
        "sent-job-window-closed-before-the-deadline",
        "adapter.rs",
        "None => (!never).then(|| guard::EXPIRED.to_string()),",
        "None => None,",
        LANE + "a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline",
    ),
    m(
        "send-not-remembered",
        "adapter.rs",
        "    external_pull.sent_before(&job, &signed.tx_id, (lane, seq));\n",
        "",
        LANE + "a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline",
    ),
    m(
        "refused-send-remembered",
        "adapter.rs",
        "if sent.as_ref().err().is_some_and(refused) {",
        "if false && sent.as_ref().err().is_some_and(refused) {",
        LANE + "a_refusal_for_good_after_an_unknown_send_is_never_dead",
    ),
    m(
        "ended-jobs-sends-kept",
        "adapter.rs",
        "                external_pull.ended(r.job_id);\n",
        "",
        LANE + "a_sent_job_without_a_read_never_ends_dead_on_its_next_claim",
    ),
    m(
        "pruned-blocks-hold-a-status",
        "adapters/cosmos.rs",
        "let low = lowest_height(&e.to_string()).ok_or(e)?;",
        "let low = lowest_height(&e.to_string()).filter(|_| false).ok_or(e)?;",
        "cosmos::tests::a_cosmos_status_whose_blocks_are_pruned_is_not_seen",
    ),
    m(
        "every-block-error-read-as-pruned",
        "adapters/cosmos.rs",
        "let low = lowest_height(&e.to_string()).ok_or(e)?;",
        "let low = lowest_height(&e.to_string()).unwrap_or(height + 1);",
        "cosmos::tests::a_cosmos_status_whose_blocks_are_pruned_is_not_seen",
    ),
    m(
        "never-ran-by-the-nodes-clock",
        "adapter.rs",
        "if *next == f.nonce && *t > f.valid_until =>",
        "if *next == f.nonce && *t > 0 =>",
        LANE + "a_transaction_is_never_run_only_by_a_state_past_its_bound",
    ),
    m(
        "never-ran-without-a-signed-bound",
        "adapter.rs",
        "Ok(Expiry::NoRead(until, false, next, Some(t)))\n                            if *next == f.nonce && *t > f.valid_until =>",
        "Ok(Expiry::NoRead(until, false, next, t))\n                            if *next == f.nonce && t.is_none_or(|t| t > f.valid_until) =>",
        LANE + "a_transaction_is_never_run_only_by_a_state_past_its_bound",
    ),
    m(
        "soroban-state-time-not-given",
        "adapters/soroban.rs",
        "Expiry::NoRead(until, past, next, Some(t))",
        "Expiry::NoRead(until, past, next, Some(t).filter(|_| false))",
        "soroban::tests::an_expiry_read_takes_the_signed_deadline_not_the_transaction_bound",
    ),
    m(
        "cosmos-state-time-given",
        "adapters/cosmos.rs",
        "Expiry::NoRead(Bound::Time(until), t > until, next, None)",
        "Expiry::NoRead(Bound::Time(until), t > until, next, Some(t))",
        "cosmos::tests::the_expiry_read_names_its_block_in_both_reads",
    ),
    m(
        "near-every-invalid-transaction-rejected",
        "adapters/near.rs",
        "Some(why) if NEVER_PASSES.contains(&why) =>",
        "_ if true =>",
        "near::tests::submit_errors_are_classified",
    ),
    m(
        "near-no-invalid-transaction-rejected",
        "adapters/near.rs",
        "Some(why) if NEVER_PASSES.contains(&why) =>",
        "Some(why) if false && NEVER_PASSES.contains(&why) =>",
        "near::tests::submit_errors_are_classified",
    ),
    *(
        relay(f"hedera-receipt-{name}", new, "hedera::tests::an_unseen_hedera_transaction_gives_its_slot_to_a_filler")
        for name, new in (
            (
                "of-a-rejected-record-unread",
                "Err(e) if e.as_error_resp().is_some_and(|r| r.code == NO_RECEIPT && false) => Ok(Value::Null),",
            ),
            (
                "of-any-refusal-none",
                "Err(e) if e.as_error_resp().is_some_and(|r| r.code != 0) => Ok(Value::Null),",
            ),
        )
    ),
    m(
        "billed-reverts-retried-for-ever",
        "adapter.rs",
        "if !again || op != Some(false) {",
        "if !again || op != Some(true) {",
        LANE + "a_second_billed_revert_ends_the_job",
    ),
    m(
        "billed-revert-never-retried",
        "external_pull.rs",
        "s.billed > 1",
        "s.billed > 0",
        LANE + "a_second_billed_revert_ends_the_job",
    ),
    m(
        "reverted-while-an-earlier-one-waits",
        "adapter.rs",
        "for (tx, _) in all.iter().filter(|t| t.0 != f.tx_id) {",
        "for (tx, _) in all.iter().filter(|t| t.0 != f.tx_id && false) {",
        LANE + "a_second_billed_revert_ends_the_job",
    ),
    m(
        "expired-unreadable-row-without-its-hash",
        "adapter.rs",
        "    refused_end(adapter, &external_pull.sent(job), job,",
        "    let _ = external_pull;\n    refused_end(adapter, &Sent::row(job), job,",
        LANE + "an_expired_own_row_that_was_sent_is_not_dead_without_a_record",
    ),
    m(
        "send-not-taken-unsaid",
        "adapter.rs",
        "e.starts_with(guard::SEND_NOT_TAKEN) && !waits",
        "e.starts_with(guard::SEND_NOT_TAKEN) && waits",
        LANE + "a_send_not_taken_names_its_cause_and_goes_out_again",
    ),
    m(
        "fee-of-another-lane-dead",
        "adapter.rs",
        "if r.contains(FEE_NOT_OURS) && another_lanes(adapter, &job, lane).await {",
        "if r.contains(FEE_NOT_OURS) && false && another_lanes(adapter, &job, lane).await {",
        LANE + "a_fee_bound_to_another_lane_goes_back_for_it",
    ),
    m(
        "fee-of-a-stranger-requeued",
        "adapter.rs",
        "if r.contains(FEE_NOT_OURS) && another_lanes(adapter, &job, lane).await {",
        "if r.contains(FEE_NOT_OURS) || another_lanes(adapter, &job, lane).await {",
        LANE + "a_fee_bound_to_another_lane_goes_back_for_it",
    ),
    m(
        "job-of-another-lane-not-passed-over",
        "adapter.rs",
        "external_pull.pass_over(job.id, worker, now() + UNREAD_WAIT);\n                end(external_pull, job.id, Verdict::Requeue(r))",
        "end(external_pull, job.id, Verdict::Requeue(r))",
        LANE + "a_job_of_another_lane_does_not_stall_this_one",
    ),
    m(
        "cosmos-built-to-the-unsigned-deadline",
        "adapters/cosmos.rs",
        "valid_until: self.job_valid_until(job),",
        'valid_until: op["valid_until"].as_u64().unwrap_or(0),',
        "cosmos::tests::a_cosmos_build_takes_the_signed_deadline",
    ),
    m(
        "no-reading-held",
        "adapter.rs",
        '(Some(e), _) => Some(format!("{e:#}")),',
        "(Some(_), _) => None,",
        LANE + "an_answer_that_reads_no_nonce_holds_nothing",
    ),
    m(
        "no-reading-of-a-refused-job-requeued",
        "adapter.rs",
        "Err(e) if e.is::<NoReading>() => {\n                    let what",
        "Err(e) if false && e.is::<NoReading>() => {\n                    let what",
        LANE + "an_answer_that_reads_no_nonce_holds_nothing",
    ),
    m(
        "no-reading-holds-a-followed-job",
        "adapter.rs",
        "Err(e) if e.is::<NoReading>() => Ok(None),",
        "Err(e) if false && e.is::<NoReading>() => Ok(None),",
        LANE + "a_followed_job_whose_contract_reads_no_nonce_ends",
    ),
    m(
        "gram-sent-job-ended-unread",
        "adapter.rs",
        "let waits = adapter.family()",
        "let waits = false && adapter.family()",
        "ton::tests::an_expired_gram_job_waits_only_when_it_was_sent",
    ),
    m(
        "gram-spent-lane-told-as-unknown",
        "adapter.rs",
        "(_, Ok(Some(true))) => return Verdict::Consumed(None),",
        "(None, Ok(Some(true))) => return Verdict::Consumed(None),",
        "ton::tests::an_expired_gram_job_waits_only_when_it_was_sent",
    ),
    m(
        "gram-other-contract-readable",
        "adapters/ton.rs",
        "if !ours || m.network != self.global_id {",
        "if false && !ours || m.network != self.global_id {",
        "ton::tests::a_refused_gram_job_ends_by_its_nonce",
    ),
    m(
        "cosmos-missing-contract-unread",
        "adapters/cosmos.rs",
        "if there.is_empty() {",
        "if false && there.is_empty() {",
        "cosmos::tests::a_missing_contract_is_an_unused_lane",
    ),
    m(
        "cosmos-refusing-contract-taken-for-missing",
        "adapters/cosmos.rs",
        "if there.is_empty() {",
        "if true || there.is_empty() {",
        "cosmos::tests::a_missing_contract_is_an_unused_lane",
    ),
    m(
        "cosmos-pruned-height-taken-for-missing",
        "adapters/cosmos.rs",
        'self.state_at("/store/wasm/key", &key, height).await?;',
        'self.state_at("/store/wasm/key", &key, height).await.unwrap_or_default();',
        "cosmos::tests::a_missing_contract_is_an_unused_lane",
    ),
    m(
        "cosmos-payload-without-a-deadline-readable",
        "adapters/cosmos.rs",
        'None | Some(0) => bail!("it signs no valid_until"),',
        'None => bail!("it signs no valid_until"),',
        "cosmos::tests::a_refused_cosmos_job_ends_by_its_nonce",
    ),
    m(
        "sui-missing-account-as-an-unused-lane",
        "adapters/sui.rs",
        '            let what = format!("no account {} on this network", addr_hex(&op.contract));\n            return Err(NoReading::new(what).into());',
        "            return Ok(Some(false));",
        "sui::tests::a_missing_account_is_no_reading",
    ),
    m(
        "sui-object-that-is-no-account-unread",
        "adapters/sui.rs",
        "true => NoReading::new(what).into(),",
        "true => anyhow!(what),",
        "sui::tests::a_missing_account_is_no_reading",
    ),
    m(
        "solana-funded-lane-unread",
        "adapters/solana.rs",
        "Some((d, owner)) if owner == SYSTEM && d.is_empty() => Ok(0),",
        "Some((d, owner)) if false && owner == SYSTEM && d.is_empty() => Ok(0),",
        "solana::tests::a_funded_lane_address_is_an_unused_lane",
    ),
    m(
        "solana-any-foreign-account-unused",
        "adapters/solana.rs",
        "Some((d, owner)) if owner == SYSTEM && d.is_empty() => Ok(0),",
        "Some((d, _)) if d.is_empty() => Ok(0),",
        "solana::tests::the_clock_and_the_lane_come_from_one_answer",
    ),
    m(
        "soroban-content-not-asked",
        "adapters/soroban.rs",
        '        Some(format!("bad payload: {e:#}"))\n',
        '        Some(format!("bad payload: {e:#}")).filter(|_| false)\n',
        "soroban::tests::an_expired_job_that_does_not_parse_is_not_held",
    ),
    m(
        "hedera-sent-job-past-by-no-block",
        "adapters/hedera.rs",
        "=> Expiry::Unspent(until, past),",
        "=> Expiry::Unspent(until, true || past),",
        "hedera::tests::a_sent_hedera_job_ends_only_on_a_block_past_its_deadline",
    ),
    m(
        "hedera-deadline-taken-for-a-refusal",
        "adapter.rs",
        "|| (r == EXPIRED && !never) => Some(r),",
        "|| (false && r == EXPIRED && !never) => Some(r),",
        "hedera::tests::a_sent_hedera_job_ends_only_on_a_block_past_its_deadline",
    ),
    m(
        "vanished-transaction-not-sent-again",
        "adapter.rs",
        "if used == 0 && f.signed.is_some() && !expired && !consumed {",
        "if false && used == 0 && f.signed.is_some() && !expired && !consumed {",
        LANE + "an_accepted_transaction_that_vanishes_is_sent_again",
    ),
    m(
        "sent-again-at-a-used-slot",
        "adapter.rs",
        "if used == 0 && f.signed.is_some() && !expired && !consumed {",
        "if f.signed.is_some() && !expired && !consumed {",
        LANE + "a_new_job_that_loses_its_slot_is_sent_again_once",
    ),
    m(
        "resend-reported-again",
        "adapter.rs",
        "if sent.is_ok() && !std::mem::replace(&mut told, true) {",
        "if sent.is_ok() {",
        LANE + "an_accepted_transaction_that_vanishes_is_sent_again",
    ),
    m(
        "near-validity-period-assumed",
        "adapters/near.rs",
        'let limit = limit.ok_or_else(|| anyhow!("no transaction_validity_period"))?;',
        "let limit = limit.unwrap_or(86_400);",
        "near::tests::the_unread_clock_takes_the_chains_validity_period",
    ),
    m(
        "algorand-unread-clock-shorter",
        "adapters/algorand.rs",
        "Ok((self.sequence(0).await?, MAX_TXN_LIFE))",
        "Ok((self.sequence(0).await?, MAX_TXN_LIFE - 1))",
        "algorand::tests::the_unread_clock_counts_rounds",
    ),
    m(
        "sui-coin-freed-at-the-jobs-end",
        "adapters/sui.rs",
        "        Ok((self.epoch(true).await?, 2))",
        """        let e = self.epoch(true).await?;
        if e >= 414 {
            self.write_pending(0, &[])?;
        }
        Ok((e, 2))""",
        COIN,
    ),
    m(
        "sui-reserved-coins-not-named",
        "adapters/sui.rs",
        "all.into_iter().map(|p| p.gas).collect()",
        "all.into_iter().map(|p| p.gas).filter(|_| false).collect()",
        COIN,
    ),
    m(
        "sui-reserved-coins-count-an-attempt",
        "adapters/sui.rs",
        "let kept = match skip.is_empty() {",
        "let kept = match skip.is_empty() || true {",
        "sui::tests::restart_resends_the_journaled_tx_and_never_reuses_its_coin",
    ),
    # rows N1 to N8 and N10 of the second review
    *(
        m(
            "fill-built-again-" + kind,
            "adapter.rs",
            "            _ => Verdict::Consumed(Some(sent.unknown(&why))),",
            "            _ => return Gate::Build(None),",
            test,
        )
        for kind, test in (
            ("generic", LANE + "a_job_without_a_read_is_signed_once"),
            ("hedera", "hedera::tests::a_hedera_fill_is_sent_once"),
            ("soroban", "soroban::tests::a_soroban_fill_is_sent_once"),
        )
    ),
    m(
        "evm-fill-back-in-the-queue",
        "submit.rs",
        "                    (r, _)\n                        if r.is_some()\n                            || tree\n",
        "                    (r, _)\n                        if r.is_some()\n                            || true\n                            || tree\n",
        "submit::tests::an_evm_fill_is_sent_once",
    ),
    m(
        "refused-first-send-remembered",
        "adapter.rs",
        "e.is::<Refused>() || e.is::<Rejected>()",
        "e.is::<Refused>()",
        LANE + "a_job_without_a_read_is_signed_once",
    ),
    m(
        "gate-passes-a-landed-one",
        "adapter.rs",
        "                landed = Some(one);\n                break;",
        "                continue;",
        GATE,
    ),
    m(
        "gate-ends-on-the-first-failed-one",
        "adapter.rs",
        "                    external_pull.never_ran(job.id, failed);\n                }\n                continue;",
        "                    external_pull.never_ran(job.id, failed);\n                }\n                break;",
        GATE,
    ),
    m(
        "gate-passes-a-pending-one",
        "adapter.rs",
        'let why = format!("{}: {tx}", guard::SEND_PENDING);',
        "if true { continue; }\n                let why = String::new();",
        GATE,
    ),
    m(
        "gate-passes-an-unread-status",
        "adapter.rs",
        'let why = format!("{EXPIRY_UNREAD}: the status of {tx}: {e:#}");',
        'if true { continue; }\n                let why = format!("{e:#}");',
        GATE,
    ),
    m(
        "followed-revert-ends-beside-another",
        "adapter.rs",
        "Ok(op) if beside && !twice",
        "Ok(op) if false && beside && !twice",
        BOTH,
    ),
    m(
        "followed-end-dead-beside-another",
        "adapter.rs",
        "Verdict::Dead(_) if beside => {",
        "Verdict::Dead(_) if beside && false => {",
        BOTH,
    ),
    m(
        "only-revert-asked-again",
        "adapter.rs",
        "let beside = !unread && external_pull.sent_beside(job, f.tx_id);",
        "let beside = !unread;",
        BOTH,
    ),
    m(
        "sends-kept-without-bound",
        "external_pull.rs",
        "if s.known.len() == SENDS_MAX {",
        "if false && s.known.len() == SENDS_MAX {",
        "external_pull::tests::the_sends_of_a_job_are_bounded",
    ),
    m(
        "oldest-send-forgotten",
        "external_pull.rs",
        "                    s.earlier = true;\n",
        "",
        "external_pull::tests::the_sends_of_a_job_are_bounded",
    ),
    m(
        "hedera-timeout-taken-as-a-refusal",
        "adapters/hedera.rs",
        "if [-32010, -32603].contains(&resp.code) || msg",
        "if msg",
        "hedera::tests::a_hedera_fill_is_sent_once",
    ),
    m(
        "hedera-node-error-taken-as-a-refusal",
        "adapters/hedera.rs",
        '.contains(&resp.code) || msg.contains("Consensus node error") {',
        ".contains(&resp.code) {",
        "hedera::tests::a_hedera_fill_is_sent_once",
    ),
    *(
        m(
            f"no-nonce-{where}-{kind}",
            "guard.rs",
            old,
            "",
            test,
        )
        for where, old in (
            ("held-past-its-deadline", "            Err(e) if e.is::<NoReading>() => unanswered(e),\n"),
            ("requeued", "        Err(e) if e.is::<NoReading>() => return unanswered(e),\n"),
        )
        for kind, test in (
            ("hedera", "hedera::tests::a_hedera_token_without_code_holds_no_lane"),
            ("evm", "submit::tests::a_contract_without_a_nonce_holds_no_job"),
        )
        # back at the runner a refusal requeued for the unread nonce ends the same way
        if (where, kind) != ("requeued", "hedera")
    ),
    m(
        "no-nonce-dead-after-a-send",
        "guard.rs",
        "(why, Some(sent)) => Verdict::Consumed(Some(sent.unknown(&why))),",
        "(why, Some(sent)) if *sent == Sent::No => Verdict::Consumed(Some(sent.unknown(&why))),\n        (why, Some(_)) => Verdict::Dead(why),",
        "submit::tests::a_contract_without_a_nonce_holds_no_job",
    ),
    m(
        "no-nonce-dead-when-never-sent",
        "guard.rs",
        "(why, Some(sent)) => Verdict::Consumed(Some(sent.unknown(&why))),",
        "(why, Some(Sent::No)) => Verdict::Dead(why),\n        (why, Some(sent)) => Verdict::Consumed(Some(sent.unknown(&why))),",
        "submit::tests::a_contract_without_a_nonce_holds_no_job",
    ),
    m(
        "no-nonce-dead-on-hedera",
        "guard.rs",
        "(why, None) => Verdict::Requeue(why),",
        "(why, None) => Verdict::Dead(why),",
        "hedera::tests::a_hedera_refusal_without_a_reading_is_the_runners_to_end",
    ),
    m(
        "no-nonce-hedera-send-forgotten",
        "adapters/evm.rs",
        "&w, reason, None)",
        "&w, reason, Some(&crate::external_pull::Sent::No))",
        "hedera::tests::a_hedera_token_without_code_holds_no_lane",
    ),
    m(
        "no-nonce-ended-on-a-failover-refusal",
        "submit.rs",
        'if why.starts_with("unknown: ")\n',
        "if false\n",
        "submit::tests::a_refusal_on_a_failover_answer_is_requeued",
    ),
    m(
        "evm-claim-not-remembered",
        "submit.rs",
        "self.claimed = Some((job.id, SentBefore::row(&job)));",
        "",
        "submit::tests::a_contract_without_a_nonce_holds_no_job",
    ),
    m(
        "sui-no-number-unread",
        "adapters/sui.rs",
        'true => NoReading::new(format!("bad lane nonce {f}")).into(),',
        'true => anyhow!("bad lane nonce {f}"),',
        "sui::tests::a_lane_value_that_is_no_number_is_no_reading",
    ),
    m(
        "sui-no-field-is-a-reading",
        "adapters/sui.rs",
        'false => anyhow!("bad lane nonce {f}"),',
        'false => anyhow::Error::from(NoReading::new(format!("bad lane nonce {f}"))),',
        "sui::tests::a_lane_value_that_is_no_number_is_no_reading",
    ),
    m(
        "gram-no-getter-unread",
        "adapters/ton.rs",
        'true => SimError::Revert(format!("{e:#}")),',
        'true => SimError::Transport(format!("{e:#}")),',
        "ton::tests::a_contract_without_a_lane_nonce_ends_the_job",
    ),
    m(
        "gram-no-answer-ends-the-job",
        "adapters/ton.rs",
        'false => SimError::Transport(format!("{e:#}")),',
        'false => SimError::Revert(format!("{e:#}")),',
        "ton::tests::a_contract_without_a_lane_nonce_ends_the_job",
    ),
    m(
        "gram-no-number-unread",
        "adapters/ton.rs",
        'read().ok_or_else(|| NoReading::new(format!("no number: {v}")).into())',
        'read().ok_or_else(|| anyhow!("no number: {v}"))',
        "ton::tests::a_contract_without_a_lane_nonce_ends_the_job",
    ),
    m(
        "cosmos-other-lanes-fee-unreadable",
        "adapters/cosmos.rs",
        "(!ours).then(",
        "(!ours || true).then(",
        "cosmos::tests::a_cosmos_fee_bound_to_another_lane_is_readable",
    ),
    m(
        "cosmos-any-fee-readable",
        "adapters/cosmos.rs",
        "(!ours).then(",
        "(!ours && false).then(",
        "cosmos::tests::a_cosmos_fee_bound_to_another_lane_is_readable",
    ),
    m(
        "soroban-other-lanes-fee-unreadable",
        "adapters/soroban.rs",
        "why(lane).filter(|_| (0..self.lanes.len()).all(|l| why(l).is_some()))?",
        "why(lane)?",
        "soroban::tests::a_soroban_fee_bound_to_another_lane_is_readable",
    ),
    m(
        "expired-and-no-nonce-held",
        "adapter.rs",
        'Err(e) if e.is::<NoReading>() => {\n            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))',
        'Err(e) if e.is::<NoReading>() && unread != EXPIRY_UNREAD => {\n            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))',
        LANE + "a_wrapped_calls_expiry_holds_only_a_job_that_was_sent",
    ),
    m(
        "unread-refusal-ends-dead",
        "adapter.rs",
        "_ => return Verdict::Requeue(back),",
        "_ => return Verdict::Dead(back),",
        LANE + "a_refused_send_ends_the_job",
    ),
    m(
        "slot-not-asked-while-resends-fail",
        "adapter.rs",
        "sent.is_err() && !consumed && !expired && held < UNSEEN_ROUNDS =>",
        "sent.is_err() && !consumed && !expired =>",
        LANE + "a_failing_resend_does_not_hide_a_used_slot",
    ),
    m(
        "resent-at-each-round",
        "adapter.rs",
        "Ok(_) if !held.is_power_of_two() => {}",
        "Ok(_) if false => {}",
        LANE + "a_failing_resend_does_not_hide_a_used_slot",
    ),
    m(
        "refused-resend-is-no-send",
        "adapter.rs",
        "                    if consumed {\n                        return Followed::Ended;\n                    }\n                    report(\n                        external_pull,\n                        Report {\n                            error: Some(r.to_string()),",
        "                    if consumed {\n                        return Followed::Ended;\n                    }\n                    external_pull.never_ran(job, f.tx_id);\n                    report(\n                        external_pull,\n                        Report {\n                            error: Some(r.to_string()),",
        LANE + "a_refused_resend_after_an_accepted_send_builds_no_second_fill",
    ),
    m(
        "content-refusal-dead-with-its-nonce-used",
        "adapter.rs",
        "        Ok(Some(true)) => Verdict::Consumed(None),\n        Ok(Some(false)) if *sent == Sent::No",
        "        Ok(Some(true)) => Verdict::Dead(why),\n        Ok(Some(false)) if *sent == Sent::No",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "content-refusal-dead-after-a-send",
        "adapter.rs",
        "        Ok(Some(false)) if *sent == Sent::No =>",
        "        Ok(Some(false)) if true || *sent == Sent::No =>",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "content-refusal-dead-on-an-unread-nonce",
        "adapter.rs",
        'Err(e) => Verdict::Hold(format!("{unread}: {e:#}; {why}"), now() + UNREAD_WAIT),',
        "Err(_) => { let _ = unread; Verdict::Dead(why) }",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "content-refusal-dead-without-a-reading",
        "adapter.rs",
        '        Err(e) if e.is::<NoReading>() => {\n            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))',
        "        Err(e) if e.is::<NoReading>() => {\n            Verdict::Dead(why)",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "gram-refusal-dead-after-the-wait",
        "adapter.rs",
        '                && crate::adapters::ton::waited(&e, adapter.job_valid_until(job)) =>\n        {\n            Verdict::Consumed(Some(sent.unknown(&format!("{why}; {e:#}"))))',
        "                && crate::adapters::ton::waited(&e, adapter.job_valid_until(job)) =>\n        {\n            Verdict::Dead(why)",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "near-policy-refusal-reads-no-nonce",
        "adapters/near.rs",
        "        let Ok(w) = self.work(job) else {\n            let op",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let Ok(w) = self.work(job) else {\n            let op",
        "near::tests::a_refused_near_job_ends_by_its_nonce",
    ),
    m(
        "algorand-policy-refusal-reads-no-nonce",
        "adapters/algorand.rs",
        "        let (op, app) = self.pay_of(job)?;\n        let next = match self.box_value(",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let (op, app) = self.pay_of(job)?;\n        let next = match self.box_value(",
        "algorand::tests::a_refused_algorand_job_ends_by_its_nonce",
    ),
    m(
        "sui-policy-refusal-reads-no-nonce",
        "adapters/sui.rs",
        "        let op = signed_op(job, MetaOp::decode, |op, _| {",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let op = signed_op(job, MetaOp::decode, |op, _| {",
        "sui::tests::a_refused_sui_job_ends_by_its_nonce",
    ),
    m(
        "aptos-policy-refusal-reads-no-nonce",
        "adapters/aptos.rs",
        "        let op = self.pay_here(job)?;\n        Ok(Some(self.lane_next",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let op = self.pay_here(job)?;\n        Ok(Some(self.lane_next",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "solana-policy-refusal-reads-no-nonce",
        "adapters/solana.rs",
        "        let op = self.pay_here(job)?;\n        let pda =",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let op = self.pay_here(job)?;\n        let pda =",
        "solana::tests::a_refused_solana_job_ends_by_its_nonce",
    ),
    m(
        "cosmos-policy-refusal-reads-no-nonce",
        "adapters/cosmos.rs",
        "        let Some((contract, query, nonce)) = lane_of(job, &self.chain_id)? else {\n            return Ok(None);\n        };\n        let q",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let Some((contract, query, nonce)) = lane_of(job, &self.chain_id)? else {\n            return Ok(None);\n        };\n        let q",
        "cosmos::tests::a_refused_cosmos_job_ends_by_its_nonce",
    ),
    m(
        "gram-policy-refusal-reads-no-nonce",
        "adapters/ton.rs",
        "        let read = |b: &[u8]| boc_parse(b).and_then(",
        "        if self.unreadable(job, 0).is_some() {\n            return Ok(None);\n        }\n        let read = |b: &[u8]| boc_parse(b).and_then(",
        "ton::tests::a_refused_gram_job_ends_by_its_nonce",
    ),
    m(
        "near-router-job-dead-with-nothing-read",
        "adapters/near.rs",
        "return Err(NoReading::new(crate::adapter::REFUND_SPENDS).into());",
        "return Err(crate::adapter::NoOperation.into());",
        "near::tests::a_refused_router_job_is_never_dead",
    ),
    m(
        "gram-relay-fee-dead-with-nothing-read",
        "adapters/ton.rs",
        "        let read = |b: &[u8]| boc_parse(b).and_then(",
        '        if job.op.as_ref().is_some_and(|o| o["kind"] == "relay_fee") {\n            return Err(crate::adapter::NoOperation.into());\n        }\n        let read = |b: &[u8]| boc_parse(b).and_then(',
        "ton::tests::a_refused_gram_relay_fee_is_never_dead",
    ),
    m(
        "hedera-policy-refusal-reads-no-nonce",
        "adapters/hedera.rs",
        "Err(e) => *e.downcast::<PolicyRefused>().map_err(|_| NoOperation)?.work,",
        "Err(_) => return Err(NoOperation.into()),",
        "hedera::tests::a_refused_hedera_job_ends_by_its_nonce",
    ),
    m(
        "near-nonce-of-another-network",
        "adapters/near.rs",
        "(op.op != OP_PAY || op.network != self.network)\n                    .then_some",
        "(op.op != OP_PAY)\n                    .then_some",
        "near::tests::a_refused_near_job_ends_by_its_nonce",
    ),
    m(
        "near-refused-view-held",
        "adapters/near.rs",
        "is_none_or(|c| !NO_VIEW.contains(&c))",
        "is_none_or(|_| true)",
        "near::tests::a_refused_near_job_ends_by_its_nonce",
    ),
    m(
        "algorand-nonce-of-another-app",
        "adapters/algorand.rs",
        " || op.network != self.network || !here)",
        " || op.network != self.network || (false && !here))",
        "algorand::tests::a_refused_algorand_job_ends_by_its_nonce",
    ),
    m(
        "aptos-nonce-of-another-account",
        "adapters/aptos.rs",
        " && account_of(&self.package, &op.from) == op.contract;\n            (op.op",
        ";\n            (op.op",
        "aptos::tests::a_refused_aptos_job_ends_by_its_nonce",
    ),
    m(
        "solana-nonce-of-another-account",
        "adapters/solana.rs",
        " && account_of(&self.program, &op.from) == op.contract;\n            (op.op",
        ";\n            (op.op",
        "solana::tests::a_refused_solana_job_ends_by_its_nonce",
    ),
    m(
        "gram-nonce-of-another-network",
        "adapters/ton.rs",
        "let here = m.network == self.global_id && m.op == 1;",
        "let here = m.op == 1;",
        "ton::tests::a_refused_gram_job_ends_by_its_nonce",
    ),
    m(
        "cosmos-contract-into-the-gateway-path",
        "adapters/cosmos.rs",
        "contract.filter(|c| c.bytes().all(|b| b.is_ascii_alphanumeric()))",
        "contract.filter(|_| true)",
        "cosmos::tests::a_cosmos_content_refusal_ends_by_what_was_sent",
    ),
    # in place of the uncounted put-backs (above)
    m(
        "full-journal-counted-at-its-lease",
        "store/sqlite.rs",
        COUNT,
        COUNT_LEASE,
        "sui::tests::a_full_journal_ends_no_job_and_counts_no_attempt",
    ),
    m(
        "signed-row-not-counted",
        "store/sqlite.rs",
        COUNT,
        "0",
        "external_pull::tests::attempt_is_counted_at_signed_only",
    ),
    m(
        "hold-after-a-send-takes-its-count-back",
        "store/sqlite.rs",
        COUNT,
        "(CASE WHEN ?1 = 'signed' THEN 1 WHEN ?1 = 'queued' THEN -1 ELSE 0 END)",
        "external_pull::tests::a_hold_from_broadcast_puts_the_own_row_back",
    ),
    m(
        "unsigned-own-row-counted-at-its-lease",
        "store/sqlite.rs",
        COUNT,
        COUNT_LEASE,
        LANE + "an_own_row_put_back_unsigned_was_not_sent",
    ),
    m(
        "refused-job-of-no-reading-dead",
        "adapter.rs",
        'Ok(None) => Verdict::Consumed(Some(sent.unknown(&format!("{why}; {NO_NONCE}")))),',
        "Ok(None) => Verdict::Dead(why),",
        LANE + "a_content_refusal_ends_by_what_was_sent",
    ),
    m(
        "refused-simulation-of-no-reading-dead",
        "adapter.rs",
        "            (Verdict::Dead(why), Sent::No) => {\n",
        "            (Verdict::Dead(why), Sent::No) if false => {\n",
        LANE + "the_last_read_of_a_refused_job_is_its_end",
    ),
    m(
        "deadline-of-no-reading-dead",
        "adapter.rs",
        "(None, Ok(None)) => match read {",
        "(None, Ok(None)) if false => match read {",
        LANE + "a_deadline_ends_dead_only_where_the_nonce_was_read",
    ),
    m(
        "deadline-of-no-reading-by-the-wrong-end",
        "adapter.rs",
        "(true, true) => guard::EXPIRED.to_string(),",
        "(false, true) => guard::EXPIRED.to_string(),",
        LANE + "a_deadline_ends_dead_only_where_the_nonce_was_read",
    ),
    m(
        "undecodable-family-job-as-no-reading",
        "adapter.rs",
        "    let o = op_of(job)?;",
        '    let o = op_of(job).map_err(|_| NoReading::new("nothing"))?;',
        LANE + "every_family_ends_a_refused_job_by_what_was_read",
    ),
    m(
        "payload-in-another-form-as-no-operation",
        "adapter.rs",
        'let bytes = bytes.ok_or_else(|| NoReading::new("its op has no payload in hex"))?;',
        "let bytes = bytes.ok_or(NoOperation)?;",
        LANE + "an_op_in_another_form_is_no_reading",
    ),
    m(
        "field-beside-an-empty-payload-as-no-operation",
        "adapter.rs",
        "Value::Object(o) => o.values().all(empty),",
        'Value::Object(o) => o.get("payload").is_none_or(empty),',
        LANE + "an_op_in_another_form_is_no_reading",
    ),
    m(
        "cosmos-payload-in-another-form-as-no-operation",
        "adapters/cosmos.rs",
        '    let (_, p) = p.map_err(|e| NoReading::new(format!("its payload does not read here: {e:#}")))?;',
        "    let (_, p) = p.map_err(|_| crate::adapter::NoOperation)?;",
        "cosmos::tests::a_cosmos_payload_in_another_form_is_no_reading",
    ),
    m(
        "soroban-op-in-another-form-as-no-operation",
        "adapters/soroban.rs",
        'Err(NoReading::new("its op has neither a payload nor a function").into())',
        "Err(NoOperation.into())",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-nonce-asked-of-an-address-without-one",
        "adapters/soroban.rs",
        "address.filter(|a| matches!(a, ScAddress::Account(_) | ScAddress::Contract(_)));",
        "address.filter(|a| true || matches!(a, ScAddress::Account(_) | ScAddress::Contract(_)));",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    *(
        m(
            f"{family}-error-page-{how}",
            "adapter.rs",
            old,
            new,
            f"{family}::tests::a_{family}_error_page_is_not_the_contracts_answer",
        )
        for family in ["near", "cosmos"]
        for how, old, new in [
            ("cut-at-the-views-bound", "body, json, ANSWER_MAX, None);", "body, json, VIEW_MAX, None);"),
            (
                "read-as-an-answer",
                "if b.iter().all(u8::is_ascii_whitespace) || !(200..300).contains(&status) {",
                "if b.iter().all(u8::is_ascii_whitespace) {",
            ),
        ]
    ),
    m(
        "gram-gateway-status-as-the-contracts",
        "adapters/ton.rs",
        "if !matches!(status, 429 | 502..=504)",
        "if true || !matches!(status, 429 | 502..=504)",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "payload-of-a-later-release-as-no-operation",
        "adapter.rs",
        '.map_err(|e| NoReading::new(format!("its payload does not decode here: {e:#}")))?;\n    match elsewhere',
        ".map_err(|_| NoOperation)?;\n    match elsewhere",
        LANE + "every_family_ends_a_refused_job_by_what_was_read",
    ),
    m(
        "cosmos-payload-of-a-later-release-as-no-operation",
        "adapters/cosmos.rs",
        'return Err(NoReading::new("its payload does not decode here: no op").into());',
        "return Err(crate::adapter::NoOperation.into());",
        LANE + "every_family_ends_a_refused_job_by_what_was_read",
    ),
    *(
        m(
            f"{family}-answer-over-its-bound-as-a-failed-endpoint",
            "adapter.rs",
            "        FamilyError::Failure(f)\n            if matches!(",
            "        FamilyError::Failure(f)\n            if false && matches!(",
            f"{family}::tests::{test}",
        )
        for family, test in (
            ("near", "a_refused_near_job_ends_by_its_nonce"),
            ("cosmos", "a_cosmos_contract_holds_no_job_by_its_answer"),
            ("sui", "a_sui_object_holds_no_job_by_its_nesting"),
            ("ton", "a_nested_stack_is_no_reading"),
        )
    ),
    m(
        "cosmos-lane-of-any-length-asked",
        "adapters/cosmos.rs",
        "if contract.len() + q.to_string().len() > LANE_QUERY_MAX {",
        "if false && contract.len() + q.to_string().len() > LANE_QUERY_MAX {",
        "cosmos::tests::a_cosmos_contract_holds_no_job_by_its_answer",
    ),
    m(
        "gram-status-held-past-the-deadline",
        "adapters/ton.rs",
        "    answered && !(now..=now + LANE_TTL_S).contains(&valid_until)",
        "    false && answered && !(now..=now + LANE_TTL_S).contains(&valid_until)",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "gram-status-not-waited-for",
        "adapters/ton.rs",
        "    answered && !(now..=now + LANE_TTL_S).contains(&valid_until)",
        "    answered && (true || !(now..=now + LANE_TTL_S).contains(&valid_until))",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "gram-silent-endpoint-waited-for-to-the-deadline-only",
        "adapters/ton.rs",
        "    answered && !(now..=now + LANE_TTL_S).contains(&valid_until)",
        "    (true || answered) && !(now..=now + LANE_TTL_S).contains(&valid_until)",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "gram-sent-job-waits-to-its-deadline-only",
        "adapter.rs",
        "                && !matches!(sent, Sent::Yes(_))\n                && crate::adapters::ton::waited",
        "                && crate::adapters::ton::waited",
        "ton::tests::a_gram_job_waits_for_a_status_to_its_deadline",
    ),
    m(
        "gram-contract-on-no-workchain-read",
        "adapters/ton.rs",
        "if !matches!(m.contract.wc, -1 | 0) {",
        "if false && !matches!(m.contract.wc, -1 | 0) {",
        "ton::tests::a_refused_gram_job_ends_by_its_nonce",
    ),
    m(
        "cosmos-nonce-of-another-network",
        "adapters/cosmos.rs",
        'if p["network"] != chain_id {',
        'if false && p["network"] != chain_id {',
        "cosmos::tests::a_refused_cosmos_job_ends_by_its_nonce",
    ),
    m(
        "cosmos-nonce-by-the-unsigned-op-kind",
        "adapters/cosmos.rs",
        "let p = payload_of(op_of(job)?);",
        'let p = payload_of(Some(op_of(job)?).filter(|o| o["op_kind"] == "pay").ok_or(NoReading::new("kind"))?);',
        "cosmos::tests::a_refused_cosmos_job_ends_by_its_nonce",
    ),
    m(
        "gram-nonce-by-the-unsigned-op-kind",
        "adapters/ton.rs",
        "        let read = |b: &[u8]| boc_parse(b).and_then(",
        '        if job.op.as_ref().is_none_or(|o| o["op_kind"] != "pay") {\n            return Ok(None);\n        }\n        let read = |b: &[u8]| boc_parse(b).and_then(',
        "ton::tests::op_consumed_reads_the_lane_nonce_for_pay_only",
    ),
    m(
        "gram-nonce-of-another-op",
        "adapters/ton.rs",
        "let here = m.network == self.global_id && m.op == 1;",
        "let here = m.network == self.global_id;",
        "ton::tests::a_refused_gram_job_ends_by_its_nonce",
    ),
    m(
        "soroban-unlisted-contract-reads-no-nonce",
        "adapters/soroban.rs",
        "        let (a, c) = (call.args.as_slice(), &call.contract_address);\n        if f.class",
        "        if !listed(&call, f, &self.relay_fee) {\n            return Ok(None);\n        }\n        let (a, c) = (call.args.as_slice(), &call.contract_address);\n        if f.class",
        "soroban::tests::a_refused_soroban_job_ends_by_its_nonce",
    ),
    m(
        "soroban-op-kind-reads-no-nonce",
        "adapters/soroban.rs",
        "job.op.as_ref().map(|op| ua_call(&known_fields(op)))",
        "job.op.as_ref().map(ua_call)",
        "soroban::tests::a_refused_soroban_job_ends_by_its_nonce",
    ),
    m(
        "soroban-unknown-function-as-no-operation",
        "adapters/soroban.rs",
        "(_, Some(f)) if REGISTRY_WRITES.contains(&f) =>",
        "(_, Some(f)) if REGISTRY_WRITES.contains(&f) || UA_FNS.iter().all(|x| x.name != f) =>",
        "soroban::tests::a_refused_soroban_job_ends_by_its_nonce",
    ),
    m(
        "soroban-registry-write-as-no-reading",
        "adapters/soroban.rs",
        "(_, Some(f)) if REGISTRY_WRITES.contains(&f) =>",
        "(_, Some(f)) if false && REGISTRY_WRITES.contains(&f) =>",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-op-of-two-shapes-as-no-operation",
        "adapters/soroban.rs",
        "(p, Some(_)) if !p.is_null() => Ok(None),",
        "(p, Some(_)) if false && !p.is_null() => Ok(None),",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-payload-of-a-later-release-as-no-operation",
        "adapters/soroban.rs",
        '.map_err(|e| NoReading::new(format!("its payload does not read here: {e:#}")))?;',
        ".map_err(|_| NoOperation)?;",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-invocation-of-a-later-release-as-no-operation",
        "adapters/soroban.rs",
        '.map_err(|e| NoReading::new(format!("its invocation does not read here: {e:#}")))?;',
        ".map_err(|_| NoOperation)?;",
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-nonce-behind-the-signatures-shape",
        "adapters/soroban.rs",
        '        let c = &credentials_of(&op["from"], &p["nonce"], &p["expiry"])\n',
        '        auth_entry(op).map_err(|e| NoReading::new(format!("{e:#}")))?;\n'
        '        let c = &credentials_of(&op["from"], &p["nonce"], &p["expiry"])\n',
        "soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape",
    ),
    m(
        "soroban-host-nonce-past-its-ledger-unused",
        "adapters/soroban.rs",
        "if at > u64::from(c.signature_expiration_ledger) {",
        "if false && at > u64::from(c.signature_expiration_ledger) {",
        "soroban::tests::a_refused_signed_op_ends_by_the_hosts_nonce",
    ),
    m(
        "soroban-contract-of-another-network-unused",
        "adapters/soroban.rs",
        "if there.is_none() {",
        "if false && there.is_none() {",
        "soroban::tests::a_refused_signed_op_ends_by_the_hosts_nonce",
    ),
    m(
        "hedera-unknown-entry-as-no-operation",
        "adapters/hedera.rs",
        "            Err(e) if e.is::<NoReading>() => return Err(e),\n",
        "",
        "hedera::tests::a_hedera_entry_of_another_release_is_no_reading",
    ),
    m(
        "hedera-job-of-many-orders-as-no-operation",
        "adapters/hedera.rs",
        "            return match many {",
        "            return match false && many {",
        "hedera::tests::a_hedera_job_answers_by_its_own_mark",
    ),
    m(
        "hedera-many-orders-behind-an-unused-fee-unused",
        "adapters/hedera.rs",
        "Ok(Some(spent).filter(|spent| *spent || !many))",
        "Ok(Some(spent))",
        "hedera::tests::a_hedera_job_answers_by_its_own_mark",
    ),
    m(
        "hedera-expiry-of-many-orders-behind-a-fee-unspent",
        "adapters/hedera.rs",
        "let marked = !w.marks().is_empty() && !crate::mark::of_many(&w.data);",
        "let marked = !w.marks().is_empty();",
        "hedera::tests::a_hedera_job_answers_by_its_own_mark",
    ),
    m(
        "default-verdict-asks-again-for-no-operation",
        "adapter.rs",
        "match recorded(self.op_consumed(job).await) {",
        "match self.op_consumed(job).await {",
        "soroban::tests::a_refused_registry_write_is_dead_at_once",
    ),
    m(
        "gram-endpoint-failure-as-no-reading",
        "adapters/ton.rs",
        "return Err(anyhow::Error::from(e).context(route));",
        'return Err(NoReading::new(format!("{e}")).into());',
        "ton::tests::a_status_of_the_endpoint_is_a_failed_read",
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}
# the Algorand adapter's tests read the compiled apps (git-ignored smartcontracts/algorand/out)
PREPARE = {"one": "ALGORAND_ARTIFACTS_CHECK=1 smartcontracts/scripts/build.sh algorand"}

if __name__ == "__main__":
    main("node-generic-lane", MUTANTS, prefix="2026-12-26")
