#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The node's rows with a second auditor and the jobs of a `HASH` token (plan 2026-12-27-second-auditor N1; SAU-0072, CTR-PQZ-0082):
`python3 -I runs/2027-01-01-second-auditor-node-mutants.py check | run [name...]`. Rules in mutants_lib.py. One baseline builds and runs
every named test once."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutants_lib as L  # noqa: E402

TESTS = " ".join(
    [
        "submit::tests::second_auditor",
        "submit::tests::the_payee_cap",
        "submit::tests::a_hash_",
        "submit::tests::a_proof_field",
        "submit::tests::a_pool_entrys",
        "submit::tests::auditor_payment_verdicts",
        "submit::tests::tax_fee_floor_below",
        "submit::tests::ztax_fee_floor_below",
        "submit::tests::ztax_kind2_token_refused",
        "submit::tests::every_debit_row_is_filled",
        "typed::tests::a_job_with_a_second",
        "typed::tests::a_proof_may_be",
        "typed::tests::auditor_job_shape",
        "typed::tests::a_shared_pool_entry",
        "mark::tests",
        "indexer::tests::auditor_index",
        "gateway::tests::pqz_fee_mismatch",
        "outlive_a_bad",
        "outlives_a_bad",
        "dex::venue::tests::a_tokens_odd",
        "dex::venue::tests::a_bad_failed",
        "dex::venue::tests::failed_trades",
        "dex::venue::tests::an_unknown_regulated",
    ]
)
CMD = f"cd scaas-node && ../scripts/capped cargo test --lib -- {TESTS}"
G, T, P, M, I = (f"scaas-node/src/{f}.rs" for f in ("guard", "typed", "pqz", "mark", "indexer"))
S, W = "scaas-node/src/store/sqlite.rs", "scaas-node/src/gateway.rs"
D, N = "scaas-node/src/drift.rs", "scaas-node/src/adapters/ton.rs"
V = "scaas-node/src/dex/venue.rs"

MUTANTS = [
    (
        "version-below-waits",
        [(G, "return Some(if signed < current {", "return Some(if signed > current {")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "key-missing-dead",
        [(G, 'if reason.starts_with("SecondAuditorKeyMissing(") {', "if false {")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "key-reused-dead",
        [(G, 'if !reason.starts_with("KeyReused(") {', "if true {")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "key-reused-of-any-party-waits",
        [(G, "reason.starts_with(&own).then(waits)", "Some(waits()).filter(|_| !own.is_empty())")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "recorded-c-is-the-word-after",
        [(G, "const STEP_A_SECOND_AUDITOR: usize = 8;", "const STEP_A_SECOND_AUDITOR: usize = 9;")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "unread-c-ends-the-job",
        [
            (
                G,
                'Some(Verdict::Requeue(format!(\n            "SECOND_AUDITOR_REFUSED read',
                'Some(Verdict::Dead(format!(\n            "SECOND_AUDITOR_REFUSED read',
            )
        ],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "refusals-of-every-payment",
        [(G, ".filter(|r| typed::second_auditor(r))\n}", ".filter(|_| true)\n}")],
        CMD,
        "second_auditor_verdicts",
    ),
    (
        "relayed-payout-not-seen",
        [
            (
                G,
                "    let inner = relayed(&w.data);\n    let sel = inner",
                "    let inner: Option<Bytes> = None;\n    let sel = inner",
            )
        ],
        CMD,
        "second_auditor_verdicts",
    ),
    ("cap-one-early", [(G, "if U256::from(payees) > cap =>", "if U256::from(payees) >= cap =>")], CMD, "the_payee_cap"),
    (
        "cap-of-c-alone",
        [(G, 't.contract == "pqz" && t.pqz_auditor && with_second', 't.contract == "pqz" && with_second')],
        CMD,
        "the_payee_cap",
    ),
    ("cap-not-asked", [(G, "            both_auditors_cap(chain, w).await?;\n", "")], CMD, "the_payee_cap"),
    (
        "cap-down-dead",
        [
            (
                G,
                'Ok(_) | Err(SimError::Revert(_)) => Ok(()),\n        Err(SimError::Transport(e)) => Err(Refusal::Transport(format!(\n            "secondAuditorBoth',
                'Ok(_) | Err(SimError::Revert(_)) => Ok(()),\n        Err(SimError::Transport(e)) => Err(Refusal::Policy(format!(\n            "secondAuditorBoth',
            )
        ],
        CMD,
        "the_payee_cap",
    ),
    (
        "taxed-with-c-not-priced",
        [(G, ".filter(|r| typed::taxed(r) && r.enveloped)", '.filter(|r| r.entry == "mtxConfidentialPayWithTax")')],
        CMD,
        "tax_fee_floor_below",
    ),
    (
        "taxed-with-c-any-kind",
        [(T, "let twin = row.entry.strip_suffix(SECOND_AUDITOR).unwrap_or(row.entry);", "let twin = row.entry;")],
        CMD,
        "ztax_kind2_token_refused",
    ),
    (
        "flag-in-second-not-read",
        [(T, 'has(nested(&second)?).then_some("second.")', 'false.then_some("second.")')],
        CMD,
        "auditor_job_shape",
    ),
    (
        "hex-args-read",
        [
            (
                T,
                "if verdict_slot(row).is_some() || taxed(row) || second_auditor(row) {",
                "if verdict_slot(row).is_some() || taxed(row) {",
            )
        ],
        CMD,
        "a_job_with_a_second",
    ),
    (
        "hash-of-another-proof",
        [
            (
                T,
                "if let Some(got) = got.filter(|x| *x != h) {",
                'if let Some(got) = got.filter(|x| *x != h && what != "args.proof") {',
            )
        ],
        CMD,
        "PROOF_HASH_MISMATCH",
    ),
    (
        "hash-of-another-verdict",
        [
            (
                T,
                "if let Some(got) = got.filter(|x| *x != h) {",
                'if let Some(got) = got.filter(|x| *x != h && what == "args.proof") {',
            )
        ],
        CMD,
        "a_proof_may_be",
    ),
    (
        "step-b-of-c-by-step-a",
        [
            (
                M,
                '            "poolStepASecondAuditor",\n            P::poolStepASecondAuditorCall {\n                nullifier:',
                '            "poolStepA",\n            P::poolStepACall {\n                nf:',
            )
        ],
        CMD,
        "a_payout_with_a_second",
    ),
    (
        "psid-of-the-token",
        [(P, "let psid = if typed::second_auditor(row) {", "let psid = if false {")],
        CMD,
        "every_debit_row_is_filled",
    ),
    (
        "hash-asked-of-nobody-off",
        [(P, "(proof_hash.is_some() && proof.is_empty()).then(", "false.then(")],
        CMD,
        "a_hash_job_without_its_proof",
    ),
    (
        "hash-with-proof-not-renewed",
        [(P, "(proof_hash.is_some() && proof.is_empty()).then(", "proof_hash.is_some().then(")],
        CMD,
        "a_hash_job_without_its_proof",
    ),
    ("old-shape-on-hash", [(P, '(true, None) => "takes', '(true, None) if false => "takes')], CMD, "a_proof_field"),
    (
        "hash-on-precompile",
        [(P, "            carry_ok(w.to, false, proof_hash)?; //", "            //")],
        CMD,
        "a_proof_field",
    ),
    (
        "pool-entry-carry-skipped",
        [
            (
                P,
                "return carry_ok(token, carries_hash(chain, token).await?, proof_hash);",
                "return carry_ok(token, proof_hash.is_some(), proof_hash);",
            )
        ],
        CMD,
        "a_pool_entrys",
    ),
    (
        "relayed-pool-entry-skipped",
        [(P, "Some((to, call)) => own(&call).map(|_| to),", "Some(_) => None,")],
        CMD,
        "a_pool_entrys",
    ),
    (
        "carry-down-is-proof",
        [
            (
                P,
                'Err(SimError::Transport(e)) => Err(Refusal::Transport(format!("pqzProofCarry(): {e}"))),',
                "Err(SimError::Transport(_)) => Ok(false),",
            )
        ],
        CMD,
        "a_proof_field",
    ),
    (
        "words-not-supplied-read",
        [
            (
                I,
                "        _ => return Ok(None),\n    }\n    let ua = auditor_view(",
                "        None => {}\n        _ => return Ok(None),\n    }\n    let ua = auditor_view(",
            )
        ],
        CMD,
        "auditor_index_reads_the_second",
    ),
    (
        "copy-flag-not-read",
        [(I, "Some(w) if w.secondAuditorUA.is_zero() || w.stateCopy => {}", "Some(_) => {}")],
        CMD,
        "auditor_index_reads_the_second",
    ),
    (
        "another-c-indexed",
        [(I, "words.filter(|r| r.secondAuditorUA == ua && !ua.is_zero())", "words.filter(|_| !ua.is_zero())")],
        CMD,
        "auditor_index_reads_the_second",
    ),
    (
        "rows-of-c-kept-after-a-reorg",
        [(S, '["auditor_event", "auditor_entry", "second_auditor_entry"]', '["auditor_event", "auditor_entry"]')],
        CMD,
        "auditor_index_reads_the_second",
    ),
    (
        "hash-no-verdict-503",
        [(W, "\n                || r.starts_with(crate::pqz::HASH_OWN_VERDICT) =>", " =>")],
        CMD,
        "pqz_fee_mismatch_is_422",
    ),
    # review C-1: a token's own answer
    (
        "odd-place-stops-the-range",
        [(I, "let Ok(idx) = r.index.try_into() else {", "let Ok(idx) = Ok::<i64, ()>(r.index.try_into()?) else {")],
        CMD,
        "auditor_index_outlives",
    ),
    (
        "halted-view-stops-the-range",
        [(I, "            SimError::Transport(e) if halted(&e) => Ok(None),\n", "")],
        CMD,
        "auditor_index_outlives",
    ),
    (
        "view-without-a-gas-bound",
        [(I, "        .with_gas_limit(VIEW_GAS);", "        ;")],
        CMD,
        "auditor_index_outlives",
    ),
    (
        "endpoint-failure-is-no-row",
        [(I, "SimError::Transport(e) if halted(&e) => Ok(None),", "SimError::Transport(_) if true => Ok(None),")],
        CMD,
        "auditor_index_outlives",
    ),
    (
        "odd-balance-stops-the-report",
        [(D, "Err(SimError::Revert(e)) => {", "Err(SimError::Revert(e)) if rows.len() > pairs.len() => {")],
        CMD,
        "balances_outlive",
    ),
    (
        "a-part-of-a-token-reported",
        [(D, "    rows.retain(|(token, ..)| !odd.contains(token));\n", "")],
        CMD,
        "balances_outlive",
    ),
    (
        "bad-master-stops-the-feed",
        [(N, "stack.get(4).and_then(|c| stack_cell(c).ok());", "stack.get(4).map(stack_cell).transpose()?;")],
        CMD,
        "ton_events_outlive",
    ),
    (
        "no-stack-is-no-master",
        [(N, 'stack.ok_or_else(|| anyhow!("get_jetton_data: no stack"))?;', "stack.unwrap_or(const { &Vec::new() });")],
        CMD,
        "ton_events_outlive",
    ),
    # NODE-DEX-0011, 2027-01-01: a token's own odd answer in the DEX venue
    (
        "odd-list-stops-the-round",
        [(V, 'Err(e) if is_odd(&e) => plan.odd.push((t, format!("{e:#}"))),', "")],
        CMD,
        "a_tokens_odd_list_answer",
    ),
    (
        "odd-list-read-as-admitted",
        [(V, 'self.set_odd(*t, TOKEN_ANSWER_ODD, &anyhow!("{e}"));', "_ = (t, e);")],
        CMD,
        "a_tokens_odd_list_answer",
    ),
    (
        "endpoint-failure-halts-the-token",
        [(V, "Some(SimError::Revert(_))) || e.is", "Some(SimError::Revert(_) | SimError::Transport(_))) || e.is")],
        CMD,
        "a_tokens_odd_list_answer",
    ),
    (
        "reopened-without-the-lists",
        [(V, "self.read_leg(t, c, &[], true).await?", "self.read_leg(t, c, &[], false).await?")],
        CMD,
        "a_tokens_odd_list_answer",
    ),
    (
        "reopened-unread",
        [
            (
                V,
                "                Err(e) if is_odd(&e) => {}\n",
                "                Err(e) if is_odd(&e) => _ = self.odd.lock().map(|mut o| o.remove(&t)),\n",
            )
        ],
        CMD,
        "a_tokens_odd_list_answer",
    ),
    (
        "odd-start-fails",
        [
            (
                V,
                "Err(e) if !is_odd(&e) => return Err(e),\n                read",
                "Err(e) => return Err(e),\n                read",
            )
        ],
        CMD,
        "a_tokens_odd_answer_at_start",
    ),
    (
        "odd-fill-unread-at-start",
        [(V, "left.push((self.remaining(t, r.hash, &r.order).await?, r));", "left.push((r.remaining, r));")],
        CMD,
        "a_tokens_odd_answer_at_start",
    ),
    (
        "odd-trade-acked",
        [(V, "                        continue 'trades;\n", "")],
        CMD,
        "a_tokens_odd_answer_holds",
    ),
    (
        "rematch-of-all-markets-at-once",
        [(V, "find(|(m, _)| *m == market)", "find(|_| true)")],
        CMD,
        "a_tokens_odd_answer_holds",
    ),
    (
        "stuck-market-not-split",
        [(V, "let mut left = SPLIT_SIMULATIONS;", "let mut left = 0;")],
        CMD,
        "failed_trades_too_heavy_together",
    ),
    (
        "waited-first-not-first",
        [(V, "unwrap_or(w.len()));", "map_or(0, |_| 0));")],
        CMD,
        "failed_trades_too_heavy_together",
    ),
    (
        "starved-beside-others-is-its-own-failure",
        [(V, "if ss.len() > 1\n", "if ss.len() > usize::MAX - 1\n")],
        CMD,
        "failed_trades_too_heavy_together",
    ),
    (
        "simulated-without-the-jobs-gas",
        [(V, ".gas_limit(crate::guard::settle_cap(self.chain.max_gas_per_tx, block));", ";\n        _ = block;")],
        CMD,
        "failed_trades_too_heavy_together",
    ),
    (
        "bad-trade-waits",
        [(V, "!= Some(vec![false])", "!= Some(vec![])")],
        CMD,
        "a_bad_failed_trade_holds_no_good_one",
    ),
    (
        "refused-alone-keeps-its-place",
        [
            (
                V,
                "if alone { &mut wait_last } else { &mut wait }",
                "if alone && false { &mut wait_last } else { &mut wait }",
            )
        ],
        CMD,
        "a_bad_failed_trade_holds_no_good_one",
    ),
    (
        "simulations-unbounded",
        [(V, "        *left -= 1;\n", "")],
        CMD,
        "a_bad_failed_trade_holds_no_good_one",
    ),
    (
        "failover-answer-halts-the-token",
        [(V, "&& may_keep(&self.chain, mark) =>", "&& may_keep(&self.chain, self.chain.failover_answers()) =>")],
        CMD,
        "a_tokens_odd_answer_at_start",
    ),
    (
        "frozen-maker-of-a-halted-token-kept",
        [(V, "&& self.odd_answer(a).is_some())", "&& false)")],
        CMD,
        "a_tokens_odd_answer_at_start",
    ),
]

# one task by this name: the CI sweep cuts it into shards
TASKS = {"one": MUTANTS}

if __name__ == "__main__":
    L.main("node", MUTANTS, prefix="2027-01-01-second-auditor")
