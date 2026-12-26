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
PAST = "an_unsettled_job_is_not_built_past_its_deadline"
MARKLESS = "an_unsettled_job_without_a_mark_is_built_at_its_slot_only"
RESTART = "a_restart_keeps_an_unsettled_job"


def m(name, old, new, test, file=A):
    run = f"cd scaas-node && ../scripts/capped cargo test --locked -j 2 --lib -- adapter::tests::{test}"
    return (name, [(file, old, new)], run, test)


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
    m("open-mark-read-at-no-height", "consumption_from(adapter, job, Some(height)).await", "consumption(adapter, job).await", READS),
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
    m("digest-let-go-at-the-restart", "(&tx, nonce), failed, held)", "(&tx, nonce), failed, None)", RESTART),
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
    m("chain-refused-at-a-standing-slot", "same.any(|f| f.1 != slot)", "same.next().is_some()", TWICE, P),
    m("chain-never-refused", "same.any(|f| f.1 != slot)", "false", TWICE, P),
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
    m("dear-job-takes-a-place", "filter(|o| !dear(o)).count()", "filter(|o| dear(o) || !dear(o)).count()", DEAR),
    m("dear-job-built-while-short", "Ok(Some(b)) if b >= cost)", "Ok(Some(b)) if b >= cost || cost > 0)", DEAR),
    m("deadline-not-looked-at", "    if past_deadline(adapter, job) {\n        return match", "    if false {\n        return match", PAST),
    m("built-past-its-deadline", "|| past_deadline(adapter, &o.job)", "", PAST),
    m("markless-built-at-any-slot", "Sent::Yes(known) => !at_its_slot(adapter, lane, &known).await,", "Sent::Yes(_) => false,", MARKLESS),
    m("markless-gate-ends-it", "                && at_its_slot(adapter, lane, &known).await =>", "                && false =>", MARKLESS),
    m("forgotten-hash-goes-on", "(Ok(None), _) if external_pull.forgot(job.id) =>", "(Ok(None), _) if false =>", MARKLESS),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    main("node-final-failure", MUTANTS, prefix="2026-12-27")
