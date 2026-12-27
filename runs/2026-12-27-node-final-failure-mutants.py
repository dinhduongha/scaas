# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the end of a failed transaction (NODE-LANE-0026, docs/node/submit-lanes.md#final-failure) on branch
node-final-failure: each rule taken back, one at a time. runs/mutants_lib.py on scripts/mutant_guard.py; record
runs/2026-12-27-node-final-failure-mutants.txt (full output in the git-ignored .log).
Usage: python3 runs/2026-12-27-node-final-failure-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

A = "scaas-node/src/adapter.rs"
P = "scaas-node/src/external_pull.rs"
LANE = "an_unsettled_job_does_not_stop_its_lane"
HEIGHT = "a_failure_ends_by_the_mark_at_its_height"
LATER = "an_unsettled_transaction_that_lands_later_ends_its_job"
READS = "an_unsettled_job_ends_by_reads_at_its_failures_height"
TWO = "two_unsettled_jobs_and_no_third"
LONE = "a_lone_unsettled_job_is_built_again_after_the_pause"
TWICE = "a_job_that_fails_twice_is_refused_by_its_cause"
DEAR = "a_job_too_dear_holds_itself_alone"
OLD = "an_old_failure_of_the_same_bytes_is_no_second_one"
MANY = "many_jobs_too_dear_cost_a_round_one_balance_read"
PAST = "an_unsettled_job_is_not_built_past_its_deadline"
MARKLESS = "an_unsettled_job_without_a_mark_is_built_at_its_slot_only"
RESTART = "a_restart_keeps_an_unsettled_job"
OTHER = "a_mark_used_on_another_endpoint_ends_a_job_consumed"
HELD = "a_reverted_job_whose_mark_is_used_in_the_pool_is_held"
PAUSE = "a_job_is_looked_at_again_after_a_pause_before_it_ends"
FINAL = "a_job_of_many_orders_goes_back_once_the_gap_filler_is_final"
E = "scaas-node/src/submit.rs"
AT_SLOT = "an_unsettled_job_without_a_mark_lands_at_its_slot"
OWN_LANE = "a_hash_is_judged_by_its_own_lanes_slot"
REST = "a_restart_waits_for_no_unseen_transaction_at_a_standing_slot"
NO_OTHER = "a_job_without_a_mark_is_signed_at_no_other_slot"
UNSAID = "a_restart_builds_no_job_without_a_mark_whose_sends_are_not_said"


def m(name, old, new, test, file=A):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- adapter::tests::{test}"
    return (name, [(file, old, new)], run, test)


N = "scaas-node/src/adapters/near.rs"
G = "scaas-node/src/adapters/algorand.rs"
C = "scaas-node/src/adapters/cosmos.rs"
SUI = "scaas-node/src/adapters/sui.rs"
SOL = "scaas-node/src/adapters/solana.rs"
SOL_SEND = "a_refused_solana_send_keeps_its_hash_while_the_nonce_stands"
SOL_FROM = "a_solana_end_reads_from_the_failures_slot"
APT = "scaas-node/src/adapters/aptos.rs"
APT_SEND = "a_refused_aptos_send_keeps_its_hash_until_it_expires"
APT_FROM = "an_aptos_end_reads_from_the_failures_version"
SOR = "scaas-node/src/adapters/soroban.rs"
SOR_FROM = "a_soroban_mark_is_read_from_the_failures_ledger"
TON = "scaas-node/src/adapters/ton.rs"
GRAM = "tx_status_follows_the_tokens_and_spots_a_front_run_copy"
UNCHECKED = "a_sui_failure_in_no_checkpoint_is_pending"
LISTED = "a_listed_failure_is_told_by_the_sequence_at_its_block"
AGAIN = "a_failed_cosmos_transaction_listed_again_is_mined"
FROM = "a_cosmos_end_reads_from_the_failures_block"
COSMOS_BALANCE = "a_cosmos_lane_reads_its_balance"
LOST = "a_listed_failure_that_lost_its_sequence_is_built_again"
POOL = "a_pool_error_of_the_lanes_balance_is_the_lanes"
WINDOW = "a_group_is_over_past_its_last_valid_round"
NO_END = "a_pool_error_ends_no_algorand_job"
SUBMIT = "submit_and_status_are_classified"
SENT = "a_refused_send_keeps_its_hash"
REFUSED = "a_transaction_its_chunk_refused_did_not_use_its_nonce"
BLOCK = "a_refused_transactions_slot_and_mark_are_read_from_its_block"
WHOLE = "a_near_job_its_chunk_refused_is_queued_once_its_nonce_passed"


def family(module, name, file, old, new, test):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- {module}::tests::{test}"
    return (name, [(file, old, new)], run, test)


def near(name, old, new, test):
    return family("near", name, N, old, new, test)


def algorand(name, old, new, test):
    return family("algorand", name, G, old, new, test)


def cosmos(name, old, new, test):
    return family("cosmos", name, C, old, new, test)


MUTANTS = [
    m(
        "unused-slot-is-reverted",
        "            Ok(TxStatus::Unused(u)) if unread || u.height <= f.past => Ok(TxStatus::Unknown),\n",
        "            Ok(TxStatus::Unused(u)) => Ok(TxStatus::Reverted {\n                height: Some(u.height),\n"
        "                reason: u.reason,\n            }),\n",
        LANE,
    ),
    m("counted-failure-counted-again", "if unread || u.height <= f.past =>", "if unread =>", OLD),
    m("mark-read-at-no-height", "consumption_from(adapter, f.job, height).await", "consumption(adapter, f.job).await", HEIGHT),
    m("open-mark-read-at-no-height", "Some(h) => no_reading(recorded(adapter.op_consumed_from(job, h).await)),", "Some(_) => consumption(adapter, job).await,", READS),
    m("mark-read-before-the-slot-only", "    if matches!(over, Ok(true)) {\n        mark", "    if false {\n        mark", READS),
    m(
        "slot-unread-is-passed",
        "            r => over = r,\n",
        "            Ok(false) => over = Ok(false),\n            Err(_) => {}\n",
        READS,
    ),
    m("standing-slot-is-passed", "            r => over = r,\n", "            r => over = r.map(|_| true),\n", TWO),
    m(
        "spent-mark-built-again",
        "        (Ok(Some(true)), _) => {\n            Verdict::Consumed(Some(format!(\"unknown; ours failed",
        "        (Ok(Some(true)), _) if o.again => {\n            Verdict::Consumed(Some(format!(\"unknown; ours failed",
        READS,
    ),
    m(
        "unread-status-goes-on",
        '"{tx}: status unread; asked again: {e:#}");\n                return false;\n',
        '"{tx}: status unread; asked again: {e:#}");\n',
        LATER,
    ),
    m("digest-let-go", "open.add(external_pull, job, sent, failed, guard).await;", "open.add(external_pull, job, sent, failed, None).await;", LANE),
    m("digest-let-go-at-the-restart", "(&tx, (lane, nonce)), failed, held)", "(&tx, (lane, nonce)), failed, None)", RESTART),
    m(
        "restart-forgets-an-unsettled-job",
        "        if let Some(failed) = rejoin(adapter, external_pull, lane, &j).await {",
        "        if let Some(failed) = rejoin(adapter, external_pull, lane, &j)\n            .await\n            .filter(|_| false)\n        {",
        RESTART,
    ),
    m("a-third-job-claimed", "count() >= self.max", "count() > self.max", TWO),
    m("newest-built-first", "next.sort_by_key(|i| open.jobs[*i].built);", "next.sort_by_key(|i| u64::MAX - open.jobs[*i].built);", TWO),
    m("no-pause", "let due = now().saturating_sub(open.pause);", "let due = now();", LONE),
    m(
        "lone-job-not-built",
        "    let Some(job) = job else {\n        return rebuild(adapter, external_pull, lane, worker, breaker, open).await;\n    };",
        "    let Some(job) = job else {\n        return Ok(Step::Idle);\n    };",
        LONE,
    ),
    m("job-built-a-third-time", "Cause::Job => same.next().is_some(),", "Cause::Job => same.nth(1).is_some(),", TWICE, P),
    m("job-refused-at-its-first", "Cause::Job => same.next().is_some(),", "Cause::Job => true,", TWICE, P),
    m("chain-refused-at-a-standing-slot", "same.any(|f| f.1 .0 == slot.0 && f.1 != slot)", "same.next().is_some()", TWICE, P),
    m("chain-never-refused", "same.any(|f| f.1 .0 == slot.0 && f.1 != slot)", "false", TWICE, P),
    m(
        "slot-refused",
        "Cause::Slot | Cause::Balance(_) => false,",
        "Cause::Slot => same.next().is_some(),\n            Cause::Balance(_) => false,",
        TWICE,
        P,
    ),
    m(
        "balance-refused",
        "Cause::Slot | Cause::Balance(_) => false,",
        "Cause::Slot => false,\n            Cause::Balance(_) => same.next().is_some(),",
        DEAR,
        P,
    ),
    m("dead-while-its-bytes-may-land", "(Ok(Some(false)), Ok(true)) if o.again", "(Ok(Some(false)), Ok(_)) if o.again", TWICE),
    m("dear-job-takes-a-place", "filter(|o| !o.waits()).count()", "count()", DEAR),
    m("dear-job-built-while-short", "self.balance.is_none_or(|b| b < cost),", "self.balance.is_none() && cost == 0,", DEAR),
    m("every-dear-job-looked-at", "looks > WAIT_LOOKS) {", "looks > usize::MAX - 1) {", MANY),
    m("dear-jobs-looked-at-every-round", "now() >= self.looked + WAIT_PAUSE", "now() >= self.looked", MANY),
    m("balance-read-every-round", "any(|o| o.dear() && o.due())", "any(Open::dear)", MANY),
    m("the-same-dear-jobs-looked-at", "        self.jobs.append(&mut seen);", "        self.jobs.splice(0..0, seen);", MANY),
    m("deadline-not-looked-at", "    if past_deadline(adapter, job) {\n        return match", "    if false {\n        return match", PAST),
    m("built-past-its-deadline", "|| past_deadline(adapter, &o.job)", "", PAST),
    m("passed-slot-takes-a-place", "        self.idle || self.dear()", "        self.dear()", MARKLESS),
    m("slot-not-read-ends-it", "matches!(at_its_slot(adapter, lane, known).await, Ok(false)),", "!matches!(at_its_slot(adapter, lane, known).await, Ok(true)),", "a_restart_builds_no_job_without_a_mark_whose_sends_are_not_said"),
    m("markless-built-at-any-slot", "Sent::Yes(known) => !matches!(at_its_slot(adapter, lane, &known).await, Ok(true)),", "Sent::Yes(_) => false,", MARKLESS),
    m("markless-gate-ends-it", "            Some(last) if !external_pull.forgot(job.id) => {", "            Some(last) if false && !external_pull.forgot(job.id) => {", AT_SLOT),
    family("submit", "evm-refused-job-asks-no-other-endpoint", E, "        if let Ok(used) = self.elsewhere(w).await {", "        if let Ok(used) = Err::<String, bool>(true) {", OTHER),
    family("submit", "evm-reverted-job-asks-no-other-endpoint", E, "            Some(w) => match self.elsewhere(w).await {", "            Some(_) => match Err::<String, bool>(true) {", OTHER),
    family("submit", "evm-expired-row-asks-no-other-endpoint", E, "Dead(why) => match self.elsewhere(&w).await {", "Dead(why) => match Err::<String, bool>(true) {", OTHER),
    family("submit", "evm-one-unused-ends-the-question", "scaas-node/src/chain.rs", "                Some(false) => said = Some(false),", "                Some(false) => return Some(false),", OTHER),
    family("submit", "evm-other-endpoint-asked-of-its-pool", "scaas-node/src/chain.rs", ".call(tx.clone()).latest()", ".call(tx.clone()).pending()", OTHER),
    family("submit", "evm-refused-simulation-ends-at-once", E, "state_decides(&r) && !self.looked_again(w.job_id)", "false", PAUSE),
    family("submit", "evm-past-its-deadline-waits-a-pause", E, "    !past_its_end(reason) && ", "    ", PAUSE),
    family("submit", "evm-own-limit-waits-a-pause", E, " && !guard::over_cap(reason)", "", PAUSE),
    family("submit", "evm-own-refusal-waits-a-pause", E, "                .unwrap_or(guard::Verdict::Dead(reason)),", "                .unwrap_or(if self.looked_again(w.job_id) { guard::Verdict::Dead(reason) } else { guard::Verdict::Hold(reason, now() + self.cfg.rebuild_pause_secs) }),", PAUSE),
    family("submit", "evm-look-before-a-send-counts-after-it", E, "                m.remove(&id);\n", "", PAUSE),
    family("submit", "evm-reverted-job-not-held-for-the-pool", E, "                        if let Some(why) = guard::in_pool(&self.chain, w).await {", "                        if let Some(why) = None {", HELD),
    family("submit", "evm-held-receipt-takes-a-place", E, "filter(|s| s.held.is_none())", "filter(|_| true)", HELD),
    family("submit", "evm-lone-endpoint-ends-a-revert-at-once", E, "                    if !heard && !self.looked_again(id) {", "                    if false {", PAUSE),
    family("submit", "evm-other-endpoints-word-waits-a-pause", E, "                    if !heard && !self.looked_again(id) {", "                    if !self.looked_again(id) {", PAUSE),
    family("submit", "evm-many-orders-back-before-final", E, "        if back && job.is_some_and(|w| crate::mark::of_many(&w.data)) {", "        if false && back {", FINAL),
    family("submit", "evm-every-job-waits-for-final", E, "        if back && job.is_some_and(|w| crate::mark::of_many(&w.data)) {", "        if back && job.is_some() {", FINAL),
    m("no-reading-ends-it", "    let v = match no_reading(read) {", "    let v = match read {", AT_SLOT),
    m("unfailed-job-built-again", "s.failed.iter().rfind(|f| f.0 == *tx).cloned()", "Some(s.failed.last().cloned().unwrap_or((tx.clone(), (0, 3), Unused { height: 0, reason: String::new(), cause: Cause::Slot })))", AT_SLOT, P),
    m("signed-at-the-next-slot", "        if slot.is_some_and(|s| s != (lane, seq)) {", "        if false && slot.is_some_and(|s| s != (lane, seq)) {", NO_OTHER),
    m("built-at-the-next-slot", "                return match at_its_slot(adapter, lane, known).await {", "                return match anyhow::Ok(true) {", NO_OTHER),
    m("taken-back-as-a-second-failure", "f.0 != tx || f.2.height != failed.height;", "f.0 != tx || f.2.height <= failed.height;", NO_OTHER, P),
    m("taken-back-without-its-hash", "                tx_hash: Some(tx.clone()),\n                outer_nonce: Some(slot.1),", "                tx_hash: Some(String::new()),\n                outer_nonce: Some(slot.1),", NO_OTHER),
    m("hash-judged-by-this-lanes-slot", "adapter.over(*at, tx, *nonce, height, marked)", "adapter.over((*at).min(lane), tx, *nonce, height, marked)", OWN_LANE),
    m("another-lanes-job-ended-here", "        Gate::Wait(at) if at != lane => {", "        Gate::Wait(at) if false && at != lane => {", OWN_LANE),
    m("another-lanes-slot-says-the-lane-went-on", "f.1 .0 == slot.0 && f.1 != slot", "f.1 != slot", OWN_LANE, P),
    m("start-waits-for-an-unseen-job", "                if f.signed.is_none() && !unread && !expired {", "                if false && f.signed.is_none() && !unread && !expired {", REST),
    m("start-asks-for-no-slot", "    if !slotted(adapter) || f.nonce != Some(next) {", "    if !slotted(adapter) || next == 0 {", REST),
    m("unseen-life-from-no-height", "        Family::Near => adapter.unread_clock().await.ok()?.0,\n", "", REST),
    m("a-slot-that-no-failure-leaves", "matches!(adapter.family(), Near | Cosmos | Solana | Aptos)", "adapter.family() != Family::Algorand", REST),
    m("unsaid-sends-forgotten", "s.earlier || s.unsaid", "s.earlier", UNSAID, P),
    m("unsaid-job-ends-at-once", "if (over || passed) && external_pull.forgot(job.id) =>", "if external_pull.forgot(job.id) =>", UNSAID),
    m("forgotten-hash-goes-on", "            .is_none_or(|s| s.earlier || s.unsaid)", "            .is_none_or(|s| s.unsaid)", MARKLESS, P),
    near("near-refused-in-its-chunk-is-reverted", "if let Some(e) = v.pointer(IN_CHUNK) {", "if let Some(e) = v.pointer(IN_CHUNK).filter(|_| false) {", WHOLE),
    near("near-router-refused-in-its-chunk-is-reverted", "if let Some(e) = v.pointer(IN_CHUNK) {", "if let Some(e) = v.pointer(IN_CHUNK).filter(|_| !escrow) {", REFUSED),
    near("near-wrong-nonce-is-the-jobs", 'Some("InvalidNonce") => Cause::Slot,', 'Some("InvalidNonce") => Cause::Job,', REFUSED),
    near("near-stuck-shard-is-the-jobs", 'Some("ShardCongested" | "ShardStuck")', 'Some("ShardCongested")', REFUSED),
    near("near-enough-is-the-lanes", "if have < cost => Cause::Balance(cost)", "if have <= cost => Cause::Balance(cost)", REFUSED),
    near("near-missing-is-the-whole-cost", "Cause::Balance(had.saturating_add(missing))", "Cause::Balance(had.min(missing))", REFUSED),
    near("near-balance-of-now", '"block_id": at,', '"finality": "final",', REFUSED),
    near("near-read-below-the-failure", "Some(h) if h >= height => Ok(()),", "Some(_) => Ok(()),", BLOCK),
    near("near-used-nonce-stands", "if marked && used >= nonce {", "if marked && used > nonce {", BLOCK),
    near("near-markless-by-its-nonce", "if marked && used >= nonce {", "if used >= nonce {", BLOCK),
    m("refused-send-is-sent-again", "                if let Some(u) = refused {", "                if let Some(u) = refused.filter(|_| false) {", SENT),
    algorand("algorand-pool-error-is-reverted", "Some(e) => Ok(TxStatus::Unused(self.not_pooled(e, tx_id).await?)),",
        "Some(e) => Ok(TxStatus::Reverted {\n                    height: None,\n                    reason: e.to_string(),\n                }),", NO_END),
    algorand("algorand-refused-send-forgotten", "Err(refused.map_or(e, Into::into))", "Err(refused.map_or(e, |u| crate::adapter::Rejected(u.reason).into()))", SUBMIT),
    algorand("algorand-any-4xx-is-a-refusal", "if status_of(&e) == Some(400) => {", "if status_of(&e).is_some_and(|s| s < 500) => {", SUBMIT),
    algorand("algorand-over-in-its-last-round", "Ok(round > nonce.saturating_add(MAX_TXN_LIFE))", "Ok(round >= nonce.saturating_add(MAX_TXN_LIFE))", WINDOW),
    algorand("algorand-lane-read-below-the-failure", "        let (next, round) = self.lane_at(0, app, &op).await?;\n        ensure!(round >= height, ",
        "        let (next, round) = self.lane_at(0, app, &op).await?;\n        ensure!(round > 0, ", WINDOW),
    algorand("algorand-round-below-the-failure", "        let round = self.sequence(0).await?;\n        ensure!(round >= height, ",
        "        let round = self.sequence(0).await?;\n        ensure!(round > 0, ", WINDOW),
    algorand("algorand-any-accounts-balance-is-the-lanes", ".find(named).filter(|_| short)", ".next().filter(|_| short)", POOL),
    algorand("algorand-any-error-of-the-lane-is-its-balance", ".find(named).filter(|_| short)", ".find(named)", POOL),
    algorand("algorand-waits-for-the-cost-alone", "Cause::Balance(spent.saturating_add(min.into()))", "Cause::Balance(spent)", POOL),
    near("near-expired-a-block-early", "Ok(at > height.saturating_add(limit))", "Ok(at >= height.saturating_add(limit))", BLOCK),
    cosmos("cosmos-every-listed-failure-is-an-end", "        Ok(match used {", "        Ok(match used.or(Ok::<(), Cause>(())) {", LOST),
    cosmos("cosmos-short-fee-is-the-chains", "            Some(fee) => Cause::Balance(fee),", "            Some(_) => Cause::Chain,", LISTED),
    cosmos("cosmos-every-unused-failure-is-the-balance", "fee.filter(|_| own.iter().any(|r| too_poor(r)))", "fee", LISTED),
    cosmos("cosmos-short-by-the-code-alone", "    Ok(if after <= mine.1 {", "    Ok(if after <= mine.1 || own.iter().any(|r| too_poor(r)) {", LISTED),
    cosmos("cosmos-short-of-any-codespace", 'r["codespace"] == "sdk" && r["code"] == 5', 'r["code"] == 5', LISTED),
    cosmos("cosmos-events-not-read", "_ if results_of(b, r, &want).into_iter().any(passed_handler) => Ok(()),", "_ if false => Ok(()),", LISTED),
    cosmos("cosmos-one-event-is-enough", 'named("fee") && named("acc_seq")', 'named("fee")', LISTED),
    cosmos("cosmos-events-over-the-heights", "            (Ok(before), Ok(after)) => used_sequence(b, r, tx_id, (before, after))?,\n            _ if results_of", "            (Ok(before), Ok(after)) if !results_of(b, r, &want).into_iter().any(passed_handler) => used_sequence(b, r, tx_id, (before, after))?,\n            _ if results_of", LISTED),
    cosmos("cosmos-balance-not-read", "        let amount = pb_bytes(&a, 1).and_then(coin_amount);", "        let amount = pb_bytes(&a, 1).and_then(coin_amount).map(|_| 0);", COSMOS_BALANCE),
    cosmos("cosmos-code-of-any-codespace", 'r["codespace"] == "sdk" && r["code"] == 32', 'r["code"] == 32', LISTED),
    cosmos("cosmos-standing-sequence-is-used", "if after <= mine.1 {", "if after < mine.1 {", LISTED),
    cosmos("cosmos-passed-below-is-used", "} else if before > mine.1 || lost", "} else if lost", LISTED),
    cosmos("cosmos-lost-is-used", "before > mine.1 || lost ||", "before > mine.1 ||", LISTED),
    cosmos("cosmos-beside-another-is-used", "|| !others.iter().all(|r| wrong_sequence(r))", "", LISTED),
    cosmos("cosmos-any-other-took-it", "|| !others.iter().all(|r| wrong_sequence(r))", "|| !others.is_empty()", LISTED),
    cosmos("cosmos-any-key-at-its-sequence", "match signer_of(b) == Some(mine) {", "match signer_of(b).map(|s| s.1) == Some(mine.1) {", LISTED),
    cosmos("cosmos-pruned-state-is-no-reading", "                let head = self.head_at().await?.0;\n                let n =", "                let head = height;\n                let n =", LISTED),
    cosmos("cosmos-first-of-two-in-a-block", '.min_by_key(|r| r["code"].as_u64().unwrap_or(0))?;', '.max_by_key(|r| r["code"].as_u64().unwrap_or(0))?;', AGAIN),
    cosmos("cosmos-unknown-before-the-last-block", "None if head.height > from + 50 => TxStatus::Pending,", "None if head.height > from + 5_000 => TxStatus::Pending,", AGAIN),
    cosmos("cosmos-looks-at-the-listing-again", "                self.seen_to(tx_id, height + 1);\n            }\n            Ok(match listed", "                self.seen_to(tx_id, height);\n            }\n            Ok(match listed", AGAIN),
    cosmos("cosmos-mark-below-the-failure", "        let (at, _) = self.head_at().await?;\n        if at < height {\n            bail!(\"read at block {at}, below {height}\");\n        }\n        Ok(Some(", "        let (at, _) = self.head_at().await?;\n        Ok(Some(", FROM),
    cosmos("cosmos-sequence-below-the-failure", "        if at < height {\n            bail!(\"read at block {at}, below {height}\");\n        }\n        let key =", "        let key =", FROM),
    cosmos("cosmos-standing-sequence-is-over", "Ok(next > nonce && (marked", "Ok(next >= nonce && (marked", FROM),
    cosmos("cosmos-markless-by-its-sequence", "(marked || seen.is_some_and(|s| s.1 && s.0 > at))", "(marked || seen.is_none_or(|_| true))", FROM),
    cosmos("cosmos-markless-with-lost-blocks", "seen.is_some_and(|s| s.1 && s.0 > at)", "seen.is_some_and(|s| s.0 > at)", FROM),
    cosmos("cosmos-markless-before-the-last-block", "s.1 && s.0 > at", "s.1", FROM),
    cosmos("cosmos-markless-never-built-again", "(marked || seen.is_some_and(|s| s.1 && s.0 > at))", "marked", LOST),
    family("sui", "sui-failure-final-at-once", SUI, '(Some("failure"), Some(h)) => TxStatus::Reverted {\n                height: Some(h),', '(Some("failure"), h) => TxStatus::Reverted {\n                height: h,', UNCHECKED),
    family("sui", "sui-failure-names-no-checkpoint", SUI, "height: Some(h),\n                reason: r[", "height: Some(h).filter(|_| false),\n                reason: r[", UNCHECKED),
    family("sui", "sui-mark-below-the-failure", SUI, "        if at < Some(height) {", "        if at.is_none() {", UNCHECKED),
    family("solana", "solana-refused-send-forgotten", SOL, "Err(self.not_taken(lane, signed, e).await)", "Err(e)", SOL_SEND),
    family("solana", "solana-refused-send-sent-again", SOL, "                    .remove(&signed.tx_id);\n                Err(self", "                    .get(&signed.tx_id);\n                Err(self", SOL_SEND),
    family("solana", "solana-kept-past-its-nonce", SOL, "        if next != signed.sequence {\n            return refused;", "        if false {\n            return refused;", SOL_SEND),
    family("solana", "solana-any-short-name-is-the-lanes", SOL, "Ok(Some(b)) if b < needed => Cause::Balance(needed),", "Ok(Some(_)) => Cause::Balance(needed),", SOL_SEND),
    family("solana", "solana-needs-no-rent", SOL, "        named.unwrap_or(0),\n        RENT_FREE,", "        named.unwrap_or(0),", SOL_SEND),
    family("solana", "solana-needs-no-named-figure", SOL, "        named.unwrap_or(0),", "        named.map_or(0, |_: u64| 0),", SOL_SEND),
    family("solana", "solana-old-nonce-is-the-jobs", SOL, 'if names(&["BlockhashNotFound", "Blockhash not found"]) {\n            Cause::Slot', 'if names(&["BlockhashNotFound", "Blockhash not found"]) {\n            Cause::Job', SOL_SEND),
    family("solana", "solana-nonce-below-the-failure", SOL, ".filter(|s| *s >= from);", ".filter(|_| true);", SOL_FROM),
    family("solana", "solana-mark-below-the-failure", SOL, '.lane_and_clock(&op, "confirmed", Some(height)).await?;', '.lane_and_clock(&op, "confirmed", None).await?;', SOL_FROM),
    family("solana", "solana-markless-by-its-nonce", SOL, "Ok(marked && self.sequence_from(lane, height)", "Ok(self.sequence_from(lane, height)", SOL_FROM),
    family("solana", "solana-standing-nonce-is-over", SOL, ".await?.0 != nonce)", ".await?.0 == nonce)", SOL_FROM),
    family("solana", "solana-failure-names-no-slot", SOL, "            height: Some(slot),\n            reason: err", "            height: Some(slot).filter(|_| false),\n            reason: err", SOL_FROM),
    family("aptos", "aptos-refused-send-forgotten", APT, "Err(self.not_taken(signed, e).await)", "Err(e)", APT_SEND),
    family("aptos", "aptos-kept-past-its-sequence", APT, "Ok((next, ..)) if next > signed.sequence => return refused,", "Ok((next, ..)) if next > signed.sequence + 1 => return refused,", APT_SEND),
    family("aptos", "aptos-any-short-name-is-the-lanes", APT, "Ok(Some(b)) if b < cost => Cause::Balance(cost),", "Ok(Some(_)) => Cause::Balance(cost),", APT_SEND),
    family("aptos", "aptos-wrong-sequence-is-the-jobs", APT, 'if reason.contains("SEQUENCE_NUMBER") || next < signed.sequence {\n            Cause::Slot', 'if reason.contains("SEQUENCE_NUMBER") || next < signed.sequence {\n            Cause::Job', APT_SEND),
    family("aptos", "aptos-expiration-not-kept", APT, "        all.insert(signed.tx_id.clone(), expiration);", "        all.insert(signed.tx_id.clone(), expiration + 1);", APT_SEND),
    family("aptos", "aptos-sequence-below-the-failure", APT, 'if version < height {\n            bail!("the sequence', 'if version == 0 {\n            bail!("the sequence', APT_FROM),
    family("aptos", "aptos-mark-below-the-failure", APT, 'if version < height {\n                bail!("a lane answer', 'if version == u64::MAX {\n                bail!("a lane answer', APT_FROM),
    family("aptos", "aptos-markless-by-its-sequence", APT, "Ok(marked && next > nonce ||", "Ok(next > nonce ||", APT_FROM),
    family("aptos", "aptos-standing-sequence-is-over", APT, "Ok(marked && next > nonce ||", "Ok(marked && next >= nonce ||", APT_FROM),
    family("aptos", "aptos-over-at-its-last-second", APT, "until.is_some_and(|t| time > t)", "until.is_some_and(|t| time >= t)", APT_FROM),
    family("aptos", "aptos-failure-names-no-version", APT, '        height: num(&tx["version"]),', "        height: None,", APT_FROM),
    family("soroban", "soroban-mark-below-the-failure", SOR, 'if at < height {\n            bail!("the endpoint is at ledger', 'if at == 0 {\n            bail!("the endpoint is at ledger', SOR_FROM),
    family("soroban", "soroban-failure-names-no-ledger", SOR, '                    height: r["ledger"].as_u64(),\n                    reason: format!("tx failed', '                    height: None,\n                    reason: format!("tx failed', SOR_FROM),
    family("ton", "gram-mark-below-the-failure", TON, "        if at < Some(height) {", "        if at.is_none() {", "op_consumed_reads_the_lane_nonce_for_pay_only"),
    family("ton", "gram-refusal-names-no-block", TON, "                    height: block_of(&child),", "                    height: None,", GRAM),
    family("ton", "gram-bounce-names-no-block", TON, "                        height: block_of(&t),", "                        height: None,", GRAM),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}
# the Algorand adapter's tests read the compiled apps (git-ignored smartcontracts/algorand/out)
PREPARE = {"one": "ALGORAND_ARTIFACTS_CHECK=1 smartcontracts/scripts/build.sh algorand"}

if __name__ == "__main__":
    main("node-final-failure", MUTANTS, prefix="2026-12-27")
