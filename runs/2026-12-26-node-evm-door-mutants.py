# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the durable EVM door (NODE-GW-0011, NODE-LANE-0014, plan SH-1) on branch node-evm-door: each rule taken back, one at
a time. runs/mutants_lib.py on scripts/mutant_guard.py; record runs/2026-12-26-node-evm-door-mutants.txt (full output in the
git-ignored .log).
Usage: python3 runs/2026-12-26-node-evm-door-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

S = "scaas-node/src/"


def m(name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {test}"
    return (name, [(S + file, old, new)], run, test.split("::")[-1])


GW = "gateway::tests::"
LN = "submit::tests::"
HINT = "\\\n                           AND (lane_hint IS NULL OR lane_hint = ?) AND valid_until >= ? ORDER BY updated_at, uid LIMIT ?"
MUTANTS = [
    m(
        "door-202-before-commit",
        "gateway.rs",
        "        Err(e) => store_busy(e),\n    }\n}\n\nfn store_busy",
        '        Err(_) => ok(StatusCode::ACCEPTED, "queued"),\n    }\n}\n\nfn store_busy',
        GW + "evm_door_store_failure_answers_503_nothing_queued",
    ),
    m(
        "door-second-post-simulated-again",
        "gateway.rs",
        "            Ok(Some(row)) => {\n",
        "            Ok(Some(_)) if true => {}\n            Ok(Some(row)) => {\n",
        GW + "evm_door_item_is_a_gateway_row_and_a_second_post_answers_its_state",
    ),
    m(
        "door-other-bytes-refused",
        "gateway.rs",
        "        Ok(Accept::IdempotencyMismatch { uid }) => store",
        "        Ok(Accept::IdempotencyMismatch { uid }) if uid < 0 => store",
        GW + "same_digest_other_bytes_racing_one_row_second_200",
    ),
    m(
        "door-bound-item-simulated-from-the-first-lane",
        "gateway.rs",
        "        Ok(Some((r, _))) => *r,\n",
        "        Ok(Some(_)) => c.chain.address(),\n",
        GW + "bound_item_is_simulated_from_its_hinted_lane",
    ),
    m(
        "door-relayer-zero-refused",
        "gateway.rs",
        "    if !restricted || relayer == Address::ZERO {",
        "    if !restricted {",
        GW + "bound_item_is_simulated_from_its_hinted_lane",
    ),
    m(
        "door-unknown-lanes-called-not-ours",
        "gateway.rs",
        "    let Some(lanes) = lanes.filter(|l| !l.is_empty()) else {",
        "    let Some(lanes) = Some(lanes.unwrap_or_default()) else {",
        GW + "bound_item_is_simulated_from_its_hinted_lane",
    ),
    m(
        "intents-serves-foreign-origin",
        "store/sqlite.rs",
        '"SELECT * FROM job WHERE namespace = ? AND origin_scope = ? AND origin_producer = ? AND origin_key = ? \\\n'
        "                           ORDER BY generation DESC LIMIT 1",
        "\"SELECT * FROM job WHERE ? <> '' AND origin_scope = ? AND origin_producer = ? AND origin_key = ? \\\n"
        "                           ORDER BY generation DESC LIMIT 1",
        GW + "evm_door_digest_live_elsewhere_answers_200_and_no_foreign_row",
    ),
    m(
        "door-insert-past-the-cap",
        "store/sqlite.rs",
        "        if live >= max {",
        "        if live > max {",
        GW + "evm_door_at_the_live_job_cap_answers_quota_nothing_inserted",
    ),
    m(
        "cap-counted-over-all-chains",
        "store/sqlite.rs",
        "AND (?1 <> '~gateway' OR chain_key = ?2)",
        "AND (?1 <> '' OR chain_key = ?2)",
        "ops_door_cap_is_per_chain",
    ),
    m(
        "lane-send-before-journal",
        "store/sqlite.rs",
        "nonce_tx_in(&mut tx, chain_key, lane, nonce, hash, kind, job_uid).await?;",
        "let _ = nonce_tx_in(&mut tx, chain_key, lane, nonce, hash, kind, job_uid).await;",
        LN + "a_replacement_the_store_does_not_keep_is_not_sent",
    ),
    m(
        "queue-query-without-the-hint",
        "store/sqlite.rs",
        HINT,
        HINT.replace("lane_hint = ?", "lane_hint <> ?"),
        LN + "row_hinted_to_another_lane_is_not_offered",
    ),
    m(
        "queue-ordered-by-uid",
        "store/sqlite.rs",
        "ORDER BY updated_at, uid LIMIT ?",
        "ORDER BY uid LIMIT ?",
        LN + "ten_waiting_rows_do_not_hold_the_window",
    ),
    m(
        "attempt-counted-at-lease",
        "store/sqlite.rs",
        "(CASE WHEN ?1 = 'signed' THEN 1 ELSE 0 END)",
        "(CASE WHEN ?1 = 'leased' THEN 1 ELSE 0 END)",
        "external_pull::tests::attempt_is_counted_at_signed_only",
    ),
    m(
        "expired-row-dead-without-the-consumption-read",
        "submit.rs",
        "            let v =\n                guard::revert_verdict(&self.chain, &w, guard::EXPIRED.into(), Some(&sent)).await;\n            let behind",
        "            let v = guard::Verdict::Dead(guard::EXPIRED.into());\n            _ = &sent;\n            let behind",
        LN + "expired_row_never_leased_ends_dead_or_consumed",
    ),
    m(
        "expiry-step-behind-the-breaker",
        "submit.rs",
        "        self.end_expired().await;\n",
        "        if self.accepting() {\n            self.end_expired().await;\n        }\n",
        LN + "expired_row_never_leased_ends_dead_or_consumed",
    ),
    m(
        "expiry-step-starts-over-each-round",
        "external_pull.rs",
        "        after(Some(last.map_or(0, |r| r.uid)));\n",
        "        after(Some(last.map_or(0, |_| 0)));\n",
        LN + "unreadable_expired_rows_do_not_hold_the_expiry_step",
    ),
    m(
        "held-row-in-the-step",
        "submit.rs",
        "                guard::Verdict::Hold(_, next) => self.external_pull.hold(id, next),\n                guard::Verdict::Requeue(_) => {}",
        "                guard::Verdict::Hold(_, _) => {}\n                guard::Verdict::Requeue(_) => {}",
        LN + "expired_row_never_leased_ends_dead_or_consumed",
    ),
    m(
        "lost-end-not-written-again",
        "external_pull.rs",
        "            owed.push(Owed { uid, report, seen });\n",
        "            let _ = (&mut owed, Owed { uid, report, seen });\n",
        LN + "an_end_lost_by_the_store_is_written_by_the_next_round",
    ),
    m(
        "row-queued-before-the-gap-filler-receipt",
        "submit.rs",
        "                s.refused = Some((s.hashes.len(), why));\n            }\n            let door",
        "                s.refused = Some((s.hashes.len(), why));\n"
        "                let id = s.work.as_ref().and_then(|w| w.job_id);\n"
        '                self.report(id.unwrap(), "queued", None, None, None).await;\n            }\n            let door',
        LN + "a_signed_row_is_queued_only_at_its_gap_filler",
    ),
    m(
        "replacement-hash-not-kept",
        "submit.rs",
        "                    let kept = self.keep(*id, n, h, why.as_deref()).await;\n",
        "                    let kept = match why {\n"
        "                        None => Ok(()),\n"
        "                        _ => self.keep(*id, n, h, why.as_deref()).await,\n"
        "                    };\n",
        LN + "replaced_row_after_a_restart_settles_by_any_of_its_hashes",
    ),
    m(
        "lease-without-the-consumption-read",
        "submit.rs",
        "            }\n            match self.consumed(&w).await {\n                Ok(Some(used)) => return self.report_consumed(&w, used).await,\n",
        "            }\n            match self.consumed(&w).await {\n                Ok(Some(_)) => {}\n",
        LN + "consumption_is_read_before_the_deadline_and_the_simulation",
    ),
    m(
        "policy-refusal-dead-with-the-nonce-unread",
        "submit.rs",
        "            Err(Refusal::Policy(reason)) => return self.fail(&w, reason).await,\n            Err(Refusal::Transport",
        "            Err(Refusal::Policy(reason)) => return self.dead(&w, reason).await,\n            Err(Refusal::Transport",
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "policy-refusal-dead-on-a-used-nonce",
        "submit.rs",
        "            Ok(Some(used)) => guard::landed(w, used),\n            Ok(None) => guard::waits(",
        "            Ok(_) => guard::waits(",
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "policy-refusal-dead-with-no-reading",
        "submit.rs",
        'Err(e) if e.is::<NoReading>() => self.unread(w, format!("{reason}; {e:#}")),',
        "Err(e) if e.is::<NoReading>() => guard::Verdict::Dead(reason),",
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "policy-refusal-dead-on-a-failed-read",
        "submit.rs",
        '            Err(e) => guard::Verdict::Hold(\n                format!("{}: {e:#}; {reason}", w.mark_view()),\n'
        "                now() + guard::UNREAD_WAIT,\n            ),\n",
        "            Err(_) => guard::Verdict::Dead(reason),\n",
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "policy-refusal-of-a-failed-read-not-held",
        "submit.rs",
        '            Err(e) => guard::Verdict::Hold(\n                format!("{}: {e:#}; {reason}", w.mark_view()),\n'
        "                now() + guard::UNREAD_WAIT,\n            ),\n",
        '            Err(e) => guard::Verdict::Requeue(format!("mtxNonce: {e:#}; {reason}")),\n',
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "own-row-refusal-dead-by-the-lease-read",
        "submit.rs",
        "            Err(Refusal::Policy(reason)) => return self.fail(&w, reason).await,\n"
        "            Err(Refusal::Transport(reason)) => return self.unanswered(&w, reason).await,\n",
        "            Err(Refusal::Policy(reason)) if own => return self.dead(&w, reason).await,\n"
        "            Err(Refusal::Policy(reason)) => return self.fail(&w, reason).await,\n"
        "            Err(Refusal::Transport(reason)) => return self.unanswered(&w, reason).await,\n",
        LN + "an_own_row_landed_while_the_guard_reads_is_consumed",
    ),
    m(
        "tracked-refusal-without-a-reading-dead",
        "submit.rs",
        "                    let (state, why) = match unread {",
        "                    let (state, why) = match unread.filter(|_| false) {",
        LN + "a_refused_tracked_job_without_a_reading_is_consumed",
    ),
    m(
        "tracked-refusal-without-its-hash",
        "submit.rs",
        "                .and_then(tracked)\n                .into_iter()\n",
        "                .and_then(tracked)\n                .into_iter()\n                .skip(1)\n",
        LN + "a_refused_tracked_job_without_a_reading_is_consumed",
    ),
    m(
        "refused-used-nonce-without-its-digest",
        "submit.rs",
        "        _ = guard::fill_digest(&self.chain, &mut w).await;\n        let Some(m) = &w.meta else {",
        "        w.job_id = w.job_id;\n        let Some(m) = &w.meta else {",
        LN + "a_refused_job_whose_nonce_is_used_says_by_what",
    ),
    m(
        "nonce-out-of-gas-read-as-an-outage",
        "chain.rs",
        "                    Err(SimError::Transport(r)) if halted(&r) => Ok(Err(r)),\n",
        "                    Err(SimError::Transport(r)) if halted(&r) && false => Ok(Err(r)),\n",
        "chain::tests::a_nonce_view_that_runs_out_of_its_gas_gives_no_reading",
    ),
    m(
        "pinned-nonce-out-of-gas-read-as-an-outage",
        "chain.rs",
        "                        Err(SimError::Transport(r)) if halted(&r) => Err(r),\n",
        "                        Err(SimError::Transport(r)) if halted(&r) && false => Err(r),\n",
        "chain::tests::a_nonce_view_that_runs_out_of_its_gas_gives_no_reading",
    ),
    m(
        "nonce-read-without-a-gas-limit",
        "chain.rs",
        "data, NONCE_GAS, BlockNumberOrTag::Latest",
        "data, NONCE_GAS * 100, BlockNumberOrTag::Latest",
        "chain::tests::a_nonce_view_that_runs_out_of_its_gas_gives_no_reading",
    ),
    m(
        "view-read-without-a-gas-limit",
        "chain.rs",
        "                VIEW_GAS,\n                BlockNumberOrTag::Latest,",
        "                VIEW_GAS * 100,\n                BlockNumberOrTag::Latest,",
        "chain::tests::a_view_that_halts_is_the_contracts_answer",
    ),
    m(
        "halt-on-anvil-read-as-an-outage",
        "chain.rs",
        '    "evm error",\n',
        "",
        "chain::tests::a_view_that_halts_is_the_contracts_answer",
    ),
    m(
        "superseded-of-an-unchecked-domain",
        "submit.rs",
        "Ok(Some(_)) if m.digest.is_some() && self.guard.own_domain(&self.chain, w).await => {",
        "Ok(Some(_)) if m.digest.is_some() => {",
        LN + "a_refused_job_whose_nonce_is_used_says_by_what",
    ),
    m(
        "superseded-on-another-chains-token",
        "guard.rs",
        "        self.require_bound(chain, t.domain_of).await.is_ok()\n            && (read",
        "        (read",
        LN + "a_refused_job_whose_nonce_is_used_says_by_what",
    ),
    m(
        "superseded-on-another-kinds-token",
        "guard.rs",
        "            && (read\n                || self\n",
        "            && (true || read\n                || self\n",
        LN + "a_refused_job_whose_nonce_is_used_says_by_what",
    ),
    m(
        "unanswered-read-put-back-at-once",
        "submit.rs",
        "self.end(w, guard::Verdict::Hold(reason, next)).await",
        "self.requeue(w, reason + &next.to_string()[..0]).await",
        LN + "a_contract_that_does_not_answer_keeps_no_other_job_waiting",
    ),
    m(
        "unanswered-read-past-the-deadline-held",
        "submit.rs",
        "    async fn unanswered(&self, w: &Work, reason: String) {\n        if w.envelope_until < now() {",
        "    async fn unanswered(&self, w: &Work, reason: String) {\n        if w.envelope_until < 1 {",
        LN + "an_unanswered_guard_read_holds_a_job_up_to_its_deadline",
    ),
    m(
        "unanswered-guard-read-put-back-at-once",
        "submit.rs",
        "Err(Refusal::Transport(reason)) => return self.unanswered(&w, reason).await,",
        "Err(Refusal::Transport(reason)) => return self.requeue(&w, reason).await,",
        LN + "an_unanswered_guard_read_holds_a_job_up_to_its_deadline",
    ),
    m(
        "unanswered-digest-read-put-back-at-once",
        "submit.rs",
        'self.unanswered(&w, format!("chain_uid: {r}")).await',
        'self.requeue(&w, format!("chain_uid: {r}")).await',
        LN + "a_contract_that_does_not_answer_keeps_no_other_job_waiting",
    ),
    m(
        "own-row-without-a-reading-put-back",
        "submit.rs",
        "                Err(e) if e.is::<NoReading>() => {\n                    let v = self.unread(",
        "                Err(e) if false && e.is::<NoReading>() => {\n                    let v = self.unread(",
        LN + "a_policy_refusal_reads_the_nonce_first",
    ),
    m(
        "pqz-refusal-dead-with-the-nonce-unread",
        "submit.rs",
        "                Refusal::Policy(reason) => return self.fail(&w, reason).await,\n                Refusal::Transport",
        "                Refusal::Policy(reason) => return self.dead(&w, reason).await,\n                Refusal::Transport",
        LN + "a_late_refusal_reads_the_nonce_once",
    ),
    m(
        "gone-proposal-dead-with-the-nonce-unread",
        "submit.rs",
        'Ok(None) => return self.fail(&w, "AUDITOR_PROPOSAL_GONE',
        'Ok(None) => return self.dead(&w, "AUDITOR_PROPOSAL_GONE',
        LN + "a_held_confirm_is_sent_only_while_confirmable",
    ),
    m(
        "wrap-order-signature-in-the-wrappers-domain",
        "guard.rs",
        "let d = match t.struct_hash.filter(|_| wrap_order(&w.data)) {",
        "let d = match t.struct_hash.filter(|_| false) {",
        "guard::tests::a_wrap_order_signs_in_the_domain_of_its_underlying",
    ),
    m(
        "wrap-order-digest-in-the-wrappers-domain",
        "guard.rs",
        '    if t.contract == "service" || order {',
        '    if t.contract == "service" || (order && false) {',
        "guard::tests::a_wrap_order_signs_in_the_domain_of_its_underlying",
    ),
    m(
        "relay-fee-without-its-mark",
        "mark.rs",
        '        ("mtxRelayFee", _) => call(\n',
        '        ("mtxRelayFee", _) if false => call(\n',
        "mark::tests::every_row_has_a_mark_or_a_reason",
    ),
    m(
        "record-one-below-its-mark",
        "mark.rs",
        "? > self.above)",
        "? >= self.above)",
        LN + "a_refused_job_ends_by_the_record_it_signs",
    ),
    m(
        "inner-call-mark-not-carried",
        "typed.rs",
        "            marks.extend(c.meta().as_ref().map(Mark::nonce));\n",
        "",
        LN + "a_refused_relay_fee_says_which_nonce_is_used",
    ),
    m(
        "inner-call-mark-not-read-at-the-deadline",
        "guard.rs",
        "        false => (inner_used(chain, &marks).await?, past),\n",
        "        false => (None, past),\n",
        LN + "an_expired_relay_fee_whose_inner_call_landed_is_consumed",
    ),
    m(
        "used-record-reported-as-a-nonce",
        "guard.rs",
        "    Verdict::Consumed(w.meta.is_none().then_some(used))",
        "    Verdict::Consumed(w.meta.is_none().then_some(used).filter(|_| false))",
        LN + "a_refused_job_ends_by_the_record_it_signs",
    ),
    m(
        "stuck-job-without-a-lane-not-asked",
        "submit.rs",
        "if let Some(w) = s.work.clone().filter(|w| !w.marks().is_empty()) {",
        "if let Some(w) = s.work.clone().filter(|w| w.meta.is_some()) {",
        LN + "a_relay_fee_in_flight_ends_by_its_inner_calls_mark",
    ),
    m(
        "tree-set-ended-by-its-records-mark",
        "submit.rs",
        '        if tree_entry(&w.data) == Some("commit") {\n            return Ok(None);',
        '        if tree_entry(&w.data) == Some("none") {\n            return Ok(None);',
        LN + "a_stuck_piece_of_a_tree_set_is_not_ended_by_the_records_mark",
    ),
    m(
        "dex-order-read-in-a-tokens-domain",
        "guard.rs",
        "    if !dex {\n        return pull_digest",
        "    if !dex || true {\n        return pull_digest",
        "guard::tests::a_liquidity_order_is_recorded_under_its_dex_digest",
    ),
    m(
        "asp-nonce-of-another-word",
        "mark.rs",
        "ASP_WORD: usize = 6;",
        "ASP_WORD: usize = 7;",
        "chain::tests::an_asp_roots_nonce_is_of_the_pools_asp",
    ),
    m(
        "hedera-job-without-a-lane-not-asked",
        "adapters/hedera.rs",
        "        if w.marks().is_empty() {",
        "        if w.meta.is_none() {",
        "adapters::hedera::tests::a_hedera_job_answers_by_its_own_mark",
    ),
    m(
        "undeclared-refusal-dead",
        "submit.rs",
        "let open = sent != SentBefore::No && !over",
        "let open = matches!(sent, SentBefore::Yes(_)) && !over",
        LN + "a_refused_job_that_may_have_been_sent_is_never_dead",
    ),
    m(
        "sent-job-refused-dead",
        "submit.rs",
        "let open = sent != SentBefore::No && !over",
        "let open = sent == SentBefore::Unsaid && !over",
        LN + "a_refused_job_that_may_have_been_sent_is_never_dead",
    ),
    m(
        "undeclared-job-past-its-deadline-unknown",
        "submit.rs",
        "            guard::EXPIRED,\n            crate::adapter::EXPIRED,\n",
        "",
        LN + "a_refused_job_that_may_have_been_sent_is_never_dead",
    ),
    m(
        "evm-policy-refusal-as-unreadable",
        "submit.rs",
        "                    let e = match e.downcast::<PolicyRefused>() {\n                        Ok(p) => {",
        "                    let e = match e.downcast::<PolicyRefused>() {\n                        Ok(p) if true => anyhow::Error::from(p),\n                        Ok(p) => {",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-policy-refusal-past-its-deadline-by-its-content",
        "submit.rs",
        "match p.work.envelope_until < now() {",
        "match false {",
        LN + "a_refused_job_that_may_have_been_sent_is_never_dead",
    ),
    m(
        "evm-tracked-policy-refusal-as-unreadable",
        "submit.rs",
        "                    me.orphan_works.insert(j.job_id, *p.work);\n",
        "                    drop(p);\n",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    # no row for a hex `meta` or an unknown kind alone: `unbuilt_struct` reads the same nonce behind both guards, so neither changes an
    # answer by itself; `evm-refused-struct-reads-no-nonce` takes `unbuilt_struct` back
    m(
        "evm-other-kind-reads-no-nonce",
        "submit.rs",
        "        return Err(PolicyRefused::new(why, w).into());\n    }\n    Ok(w)\n}\n\n/// `(work",
        "        anyhow::bail!(why);\n    }\n    Ok(w)\n}\n\n/// `(work",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-fee-field-reads-no-nonce",
        "submit.rs",
        "        Ok(w) => PolicyRefused::new(why, w).into(),",
        "        Ok(_) => why,",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-expired-policy-refusal-as-unreadable",
        "submit.rs",
        "            let work = work.or_else(|e| e.downcast::<PolicyRefused>().map(|p| *p.work));\n",
        "",
        "submit::tests::expired_row_never_leased_ends_dead_or_consumed",
    ),
    m(
        "paused-chain-leases",
        "external_pull.rs",
        "            Some(q) if q.serves(&chain) && !q.paused() => {",
        "            Some(q) if q.serves(&chain) => {",
        LN + "a_paused_chain_leases_no_row",
    ),
    m(
        "digest-in-flight-not-read-past",
        "submit.rs",
        "                self.digests.held(),\n",
        "                0,\n",
        LN + "row_with_its_digest_in_flight_is_skipped_and_read_past",
    ),
    m(
        "expired-sent-row-ended-as-never-sent",
        "adapter.rs",
        "_ if sent != Sent::No => {",
        "_ if false && sent != Sent::No => {",
        "adapter::tests::an_expired_own_row_that_was_sent_is_not_dead_without_a_record",
    ),
    m(
        "evm-job-of-many-orders-dead",
        "submit.rs",
        "match (crate::mark::of_many(&w.data), open) {",
        "match (false && crate::mark::of_many(&w.data), open) {",
        "submit::tests::an_operation_without_a_nonce_is_never_dead",
    ),
    m(
        "evm-harmless-call-as-no-reading",
        "submit.rs",
        "match (crate::mark::of_many(&w.data), open) {",
        "match (w.marks().is_empty(), open) {",
        "submit::tests::an_operation_without_a_nonce_is_never_dead",
    ),
    m(
        "evm-unknown-entry-dead",
        "submit.rs",
        "None if e.is::<NoReading>() =>",
        "None if false && e.is::<NoReading>() =>",
        "submit::tests::an_operation_without_a_nonce_is_never_dead",
    ),
    m(
        "evm-pay-meta-mismatch-reads-no-nonce",
        "submit.rs",
        "Some(why) => Err(PolicyRefused::new(why, w).into()),",
        "Some(why) => anyhow::bail!(why),",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-retired-entry-reads-no-nonce",
        "typed.rs",
        "            let mut pay = op.clone();\n",
        "            if op.is_object() {\n                bail!(why);\n            }\n            let mut pay = op.clone();\n",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "uncacheable-key-dead-with-its-nonce-used",
        "guard.rs",
        "    match consumed(chain, w).await {\n        Ok(Some(used)) => return landed(w, used),\n        Ok(None) => {}",
        '    if reason.starts_with("UAKeyCache") {\n        return Verdict::Dead(format!("{UA_KEY_NOT_CACHEABLE}: {reason}"));\n    }\n    match consumed(chain, w).await {\n        Ok(Some(used)) => return landed(w, used),\n        Ok(None) => {}',
        "submit::tests::an_uncacheable_key_ends_by_the_nonce",
    ),
    m(
        "evm-many-orders-behind-an-unused-fee-dead",
        "mark.rs",
        "many(data) || crate::guard::relayed(data).is_some_and(|call| many(&call))",
        "many(data) || (false && crate::guard::relayed(data).is_some_and(|call| many(&call)))",
        "submit::tests::an_operation_without_a_nonce_is_never_dead",
    ),
    m(
        "evm-expired-row-of-many-orders-dead",
        "submit.rs",
        "guard::Verdict::Dead(why) if crate::mark::of_many(&w.data) => {",
        "guard::Verdict::Dead(why) if false && crate::mark::of_many(&w.data) => {",
        "submit::tests::an_expired_row_of_many_orders_is_unknown",
    ),
    m(
        "evm-gap-filled-job-of-many-orders-dead",
        "submit.rs",
        "let many = read.is_some_and(|w| crate::mark::of_many(&w.data));",
        "let many = read.is_some_and(|w| false && crate::mark::of_many(&w.data));",
        "submit::tests::a_refused_tracked_job_without_a_reading_is_consumed",
    ),
    m(
        "evm-refused-op-reads-no-mark",
        "typed.rs",
        "match unbuilt(op, services) {",
        "match unbuilt(op, services).filter(|_| false) {",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-refused-op-that-names-no-mark-dead",
        "typed.rs",
        "None => NoReading::whole(why).into(),",
        "None => e,",
        "submit::tests::an_operation_without_a_nonce_is_never_dead",
    ),
    m(
        "evm-refused-struct-dead",
        "submit.rs",
        "if e.is::<PolicyRefused>() || carried.iter().all(|x| x.is_none()) {",
        "if true || carried.iter().all(|x| x.is_none()) {",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-refused-struct-reads-no-nonce",
        "submit.rs",
        "match unbuilt_struct(job) {",
        "match unbuilt_struct(job).filter(|_| false) {",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-field-of-a-later-release-hides-the-nonce",
        "typed.rs",
        "v.map(|v| parse(ty, &known(ty, v), n))",
        "v.map(|v| parse(ty, v, n))",
        "submit::tests::a_refused_evm_job_ends_by_its_nonce",
    ),
    m(
        "evm-mark-of-the-first-of-two-structs",
        "typed.rs",
        "read.all(|x| x.is_some_and(|x| marks(&x) == marks(&first)))",
        "read.all(|x| x.is_some_and(|x| true || marks(&x) == marks(&first)))",
        "typed::tests::a_refused_op_says_its_mark_or_that_it_has_no_reading",
    ),
    m(
        "evm-order-mark-of-an-unknown-field",
        "typed.rs",
        'None if row.name == "UAWrapOrder" || row.entry == "mtxLiquidity" => return None,',
        'None if false && row.entry == "mtxLiquidity" => return None,',
        "typed::tests::a_refused_op_says_its_mark_or_that_it_has_no_reading",
    ),
    m(
        "evm-router-nonce-without-its-target",
        "typed.rs",
        'out.gov_target = Some(vals.get("target")?.as_address()?);',
        'out.gov_target = vals.get("target").and_then(|t| t.as_address());',
        "typed::tests::a_refused_op_says_its_mark_or_that_it_has_no_reading",
    ),
    m(
        "evm-fee-behind-a-fee-read",
        "typed.rs",
        'let call = op.get("call").filter(|c| !names_relay_fee(c))?;',
        'let call = op.get("call")?;',
        "typed::tests::a_refused_op_says_its_mark_or_that_it_has_no_reading",
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-evm-door", MUTANTS, prefix="2026-12-26")
