# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the families' expiry read (NODE-LANE-0009, docs/node/submit-lanes.md#expiry-family-read, #expiry-retention) on branch
node-generic-lane: each rule taken back, one at a time. runs/mutants_lib.py on scripts/mutant_guard.py; record
runs/2026-12-26-node-generic-lane-mutants.txt (full output in the git-ignored .log).
Usage: python3 runs/2026-12-26-node-generic-lane-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

S = "scaas-node/src/"


def m(name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [(S + file, old, new)], run, test.split("::")[-1])


LANE = "adapter::tests::"
FOREIGN = "solana::tests::a_foreign_expiry_is_dead_by_name_only_at_finalized"
UNREAD = "hedera::tests::an_unreadable_hedera_job_in_flight_waits_for_its_slot"
CLOCK = LANE + "an_unreadable_sent_job_ends_by_its_familys_clock"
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
        "expiry-refusal-put-back-counted",
        "external_pull.rs",
        "                        || e.starts_with(crate::guard::EXPIRY_NOT_PAST)\n",
        "",
        "external_pull::tests::a_public_wraps_put_back_counts_no_attempt",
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
        LANE + "a_job_whose_bytes_sign_no_deadline_ends_by_what_was_sent",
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
        "round.unwrap_or(p.last);",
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
        "Some(v) => v <= p.gas_version,",
        "Some(v) => v == p.gas_version,",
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
        "sui-full-journal-counts-an-attempt",
        "external_pull.rs",
        "                        || e.starts_with(crate::guard::LANE_JOURNAL_FULL)\n",
        "",
        "sui::tests::a_full_journal_ends_no_job_and_counts_no_attempt",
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
        "let v = match unread_claim(&job, &why) {",
        "let v = match unread_claim(&job, &why).filter(|_| false) {",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "unread-claimed-job-never-dead",
        "adapter.rs",
        "Some(false) => None,",
        "Some(false) => Some(unread_end(why)),",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "own-row-tells-no-send",
        "external_pull.rs",
        ', "sent": sent}',
        "}",
        "external_pull::tests::a_public_wraps_put_back_counts_no_attempt",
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
        "Some(true) => Some(unread_end(why)),",
        "Some(true) => None,",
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
        "let v = match unread_claim(&job, &why) {",
        "let v = match unread_claim(&job, &why).filter(|_| job.sent.is_some()) {",
        "hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead",
    ),
    m(
        "own-queue-uncounted-send-forgotten",
        "external_pull.rs",
        "let sent = r.attempt_count > 0 || r.last_error.is_some();",
        "let sent = r.attempt_count > 0;",
        "external_pull::tests::a_public_wraps_put_back_counts_no_attempt",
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
        "beside.spawn(async move { rejoin(a.as_ref(), &o, lane, &j).await });",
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
        "    moved && matches!(adapter.tx_status(f.tx_id).await, Ok(TxStatus::Unknown))",
        "    moved",
        LANE + "a_slot_used_by_the_jobs_own_transaction_is_never_dead",
    ),
    m(
        "second-build-refused-as-used-is-dead",
        "adapter.rs",
        "            Ok(Some(true)) => Verdict::Consumed(None),\n            Ok(_) if self.unread_refusal",
        "            Ok(Some(true)) if false => Verdict::Consumed(None),\n            Ok(_) if self.unread_refusal",
        LANE + "an_answer_that_reads_no_nonce_holds_nothing",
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
        LANE + "a_sent_job_without_a_read_never_ends_dead_on_its_next_claim",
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
        "sent-job-window-closed-before-the-deadline",
        "adapter.rs",
        "None => (!never).then(|| guard::EXPIRED.to_string()),",
        "None => None,",
        LANE + "a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline",
    ),
    m(
        "send-not-remembered",
        "adapter.rs",
        "        external_pull.sent_before(job.id, &signed.tx_id);\n",
        "",
        LANE + "a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline",
    ),
    m(
        "refused-send-remembered",
        "adapter.rs",
        "if !sent.as_ref().err().is_some_and(refused) {",
        "if true || !sent.as_ref().err().is_some_and(refused) {",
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
        "no-reading-held",
        "adapter.rs",
        '(Some(e), _) => Some(format!("{e:#}")),',
        "(Some(_), _) => None,",
        LANE + "an_answer_that_reads_no_nonce_holds_nothing",
    ),
    m(
        "no-reading-of-a-refused-job-requeued",
        "adapter.rs",
        "Err(e) if e.is::<NoReading>() => {",
        "Err(e) if false && e.is::<NoReading>() => {",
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
        "ton::tests::a_gram_content_refusal_ends_by_what_was_sent",
    ),
    m(
        "hold-from-broadcast-uncounted",
        "external_pull.rs",
        "uncounted: (row.state, to) == (State::Leased, State::Queued)",
        "uncounted: to == State::Queued",
        "external_pull::tests::a_hold_from_broadcast_puts_the_own_row_back",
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
        "cosmos::tests::a_cosmos_content_refusal_ends_by_what_was_sent",
    ),
    m(
        "sui-missing-account-unread",
        "adapters/sui.rs",
        'Some("notExists" | "deleted")) {\n            return Ok(Some(false));',
        'Some("deleted")) {\n            return Ok(Some(false));',
        "sui::tests::a_missing_account_is_an_unused_lane",
    ),
    m(
        "sui-object-that-is-no-account-unread",
        "adapters/sui.rs",
        "true => NoReading::new(what).into(),",
        "true => anyhow!(what),",
        "sui::tests::a_missing_account_is_an_unused_lane",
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
        'read.err().map(|e| format!("bad payload: {e:#}"))',
        'read.err().filter(|_| false).map(|e| format!("bad payload: {e:#}"))',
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
        "adapters/hedera.rs",
        "reason == crate::adapter::EXPIRED || reason",
        "false && reason == crate::adapter::EXPIRED || reason",
        "hedera::tests::a_sent_hedera_job_ends_only_on_a_block_past_its_deadline",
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
        "        Ok((self.checkpoint_time().await?, crate::adapter::UNREAD_S))",
        """        let t = self.checkpoint_time().await?;
        if t >= 1_600 {
            self.write_pending(0, &[])?;
        }
        Ok((t, crate::adapter::UNREAD_S))""",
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
]

if __name__ == "__main__":
    main("node-generic-lane", MUTANTS, prefix="2026-12-26")
