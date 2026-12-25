# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the review of the node round's part 1 (rows M-1 to M-13)."""

_CEILING = "match s.ceiling.filter(|_| live.is_some()) {"
_UNTIL = "return Some(w.enforced_until.unwrap_or(Bound::Time(w.envelope_until)));"
_STAYS = node("a_renewed_taxed_debit_stays_under_its_fee_ceiling")
TASKS["NR1"] = [
    (
        "m1-the-ceiling-ends-with-the-verdict",
        [
            (
                f"{NODE}/submit.rs",
                _CEILING,
                "match s.ceiling.filter(|_| live.as_ref().is_some_and(|w| w.valid_until >= now())) {",
            )
        ],
        _STAYS,
        "replaced, never above",
    ),
    (
        "m1-the-gap-fill-keeps-the-ceiling",
        [(f"{NODE}/submit.rs", _CEILING, "match s.ceiling {")],
        _STAYS,
        "the gap-fill: ",
    ),
    (
        "m4-the-auth-not-walked",
        [(f"{NODE}/typed.rs", '|v| hexed("UASig", v))', "Value::is_string)")],
        node("tax_hex_args_refused"),
        "/auth ",
    ),
    (
        "m4-the-verdict-not-walked",
        [(f"{NODE}/typed.rs", '|v| hexed("PqzVerdictJob", v))', "Value::is_string)")],
        node("tax_hex_args_refused"),
        "/args/pqz_verdict/auth",
    ),
    (
        "m2-rows-before-a-gap-kept",
        [(f"{NODE}/store/sqlite.rs", "(block >= ?3 OR block < ", "(block >= ?3 OR -1 > ")],
        node("auditor_index_answers_after_changes_and_a_reorg"),
        "auditor_index_answers_after_changes_and_a_reorg",
    ),
    (
        "m11-the-gap-filler-read-as-the-job",
        [(f"{NODE}/submit.rs", "(!s.hashes[..*own].contains(&h)).then(", "false.then(")],
        node("a_refused_re_fill_requeues_never_dead"),
        "gap-filler: ",
    ),
    (
        "m11-an-earlier-replacement-read-as-the-gap-filler",
        [(f"{NODE}/submit.rs", "s.refused = Some((s.hashes.len(), format", "s.refused = Some((1, format")],
        node("a_refused_re_fill_requeues_never_dead"),
        "replacement: ",
    ),
    (
        "m11-dead-by-the-clock",
        [(f"{NODE}/submit.rs", "let expired_job = s.refused.is_none()\n", "let expired_job = true\n")],
        node("a_refused_re_fill_requeues_never_dead"),
        "a_refused_re_fill_requeues_never_dead",
    ),
    (
        "m3-the-agreed-block-not-checked-again",
        [
            (
                f"{NODE}/indexer.rs",
                "Chain::block_hash(p, agreed).await == Some(hash),",
                "Chain::block_hash(p, agreed).await.is_some(),",
            )
        ],
        node("auditor_index_reads_one_source_at_one_block"),
        "auditor_index_reads_one_source_at_one_block",
    ),
    (
        "m3-a-record-read-at-the-head",
        [(f"{NODE}/indexer.rs", "match p.call(tx).block(at_hash(state)).await {", "match p.call(tx).await {")],
        node("auditor_index_reads_the_entries_records"),
        "a state read is pinned",
    ),
    (
        "m5-the-creation-flag-of-one-family-only",
        [
            (
                f"{NODE}/indexer.rs",
                "for (slot, byte) in AUDITOR_LIST {",
                "for (slot, byte) in &AUDITOR_LIST[..1] {\n            let (slot, byte) = (*slot, *byte);",
            )
        ],
        node("auditor_index_reads_the_entries_records"),
        "auditor_index_reads_the_entries_records",
    ),
    (
        "m5-another-byte-of-the-slot",
        [(f"{NODE}/indexer.rs", "        26,\n    ),\n];", "        27,\n    ),\n];")],
        node("auditor_list_is_the_pinned_byte"),
        "auditor_list_is_the_pinned_byte",
    ),
    (
        "m8-the-index-follows-the-feeds-range",
        [(f"{NODE}/indexer.rs", "Some((_, to)) if to < first => to + 1,", "Some((_, to)) if to < first => first,")],
        node("auditor_index_failure_does_not_stop_the_feed"),
        "auditor_index_failure_does_not_stop_the_feed",
    ),
    (
        "m12-back-in-the-queue-at-start",
        [(f"{NODE}/nonce.rs", "Some(_) => p.beside.push(job.job_id),", "Some(_) => p.requeue.push(job.job_id),")],
        node("a_journaled_job_the_chain_does_not_show_waits_for_its_nonce"),
        "a_journaled_job_the_chain_does_not_show_waits_for_its_nonce",
    ),
    (
        "m12-a-nonce-used-by-another-read-as-consumed",
        [
            (
                f"{NODE}/submit.rs",
                "(Some(w), _) if spent => self",
                "(Some(w), _) if spent || s.refused.is_none() => self",
            )
        ],
        node("a_journaled_job_the_chain_does_not_show_waits_for_its_nonce"),
        "a_journaled_job_the_chain_does_not_show_waits_for_its_nonce",
    ),
    (
        "m13-the-nonce-read-at-latest",
        [(f"{NODE}/chain.rs", ".block(scaas_rpc::evm::pinned(&at))", ".block(alloy::eips::BlockId::latest())")],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "in that block's state",
    ),
    (
        "m13-the-nodes-clock",
        [(f"{NODE}/chain.rs", "if !until.past(time, number) {", "if !until.past(crate::submit::now(), number) {")],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "a head at the deadline",
    ),
    (
        "m13-the-header-of-another-node",
        [
            (
                f"{NODE}/chain.rs",
                "let (time, number) = block_head(&p, &at).await?;",
                "let (time, number) = block_head(pool.primary(), &at).await?;",
            )
        ],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "one endpoint's",
    ),
    (
        "m13-the-deadline-exclusive",
        [(f"{NODE}/typed.rs", "Self::Time(t) => time > t,", "Self::Time(t) => time >= t,")],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "a head at the deadline",
    ),
    (
        "m13-submit-ends-by-the-clock",
        [
            (
                f"{NODE}/submit.rs",
                "if w.envelope_until < now() {\n            return self.refused(&w, guard::EXPIRED.into()).await;",
                "if w.envelope_until < now() {\n            return self.fail(&w, guard::EXPIRED.into()).await;",
            )
        ],
        node("an_expired_job_ends_on_a_block_past_its_deadline"),
        "submit, head",
    ),
    (
        "m13-send-ends-by-the-clock",
        [
            (
                f"{NODE}/submit.rs",
                "return self.refused(&w, guard::EXPIRED.into()).await;\n        }\n        let gas",
                "return self.fail(&w, guard::EXPIRED.into()).await;\n        }\n        let gas",
            )
        ],
        node("an_expired_job_ends_on_a_block_past_its_deadline"),
        "send, head",
    ),
    (
        "m13-the-contracts-own-expiry-read-at-latest",
        [
            (
                f"{NODE}/guard.rs",
                'gov_word(reason, "MetaTxExpired", "validUntil")',
                'gov_word(reason, "NotThisOne", "validUntil")',
            )
        ],
        node("an_expired_job_ends_on_a_block_past_its_deadline"),
        "simulation, head",
    ),
    (
        "m13-a-stuck-job-let-go",
        [
            (
                f"{NODE}/submit.rs",
                "if let (true, Some(s)) = (expired_job, self",
                "if let (false, Some(s)) = (expired_job, self",
            )
        ],
        node("an_expired_stuck_job_waits_for_its_nonce"),
        "an_expired_stuck_job_waits_for_its_nonce",
    ),
    (
        "m13-public-wraps-deadline-exclusive",
        [(f"{NODE}/submit.rs", "if read_at <= w.envelope_until", "if read_at < w.envelope_until")],
        node("an_expired_public_wraps_job_ends_on_a_block_past_its_deadline"),
        "head ",
    ),
    (
        "m13-hedera-reads-at-latest",
        [
            (
                f"{NODE}/adapters/hedera.rs",
                "            .spent_past(w.meta.as_ref(), until)\n            .await\n",
                '            .nonce_spent(w.meta.as_ref().expect("a nonce"))\n            .await\n            .map(Some)\n',
            )
        ],
        node("a_hedera_job_expires_on_a_block_past_its_deadline"),
        "still asked",
    ),
    (
        "m12-an-orphans-revert-without-a-read",
        [(f"{NODE}/submit.rs", "match work.as_ref().or(seen.as_ref()) {", "match work.as_ref() {")],
        node("a_refused_tracked_job_is_judged_by_its_nonce"),
        "unread, no verdict",
    ),
    (
        "expiry-read-at-the-job-deadline",
        [(f"{NODE}/guard.rs", _UNTIL, "return Some(Bound::Time(w.envelope_until));")],
        node("a_job_past_its_own_deadline_waits_for_the_signed_one"),
        "a_job_past_its_own_deadline_waits_for_the_signed_one",
    ),
    (
        "expiry-read-at-the-job-deadline-gap-filled",
        [(f"{NODE}/guard.rs", _UNTIL, "return Some(Bound::Time(w.envelope_until));")],
        node("an_expired_stuck_job_waits_for_its_nonce"),
        "then ",
    ),
    (
        "send-past-the-job-deadline",
        [
            (
                f"{NODE}/submit.rs",
                "if w.envelope_until < now() {\n            return self.refused",
                "if false {\n            return self.refused",
            ),
            (
                f"{NODE}/submit.rs",
                "if w.valid_until < now() {\n            // E N-3",
                "if false {\n            // E N-3",
            ),
        ],
        node("a_job_past_its_own_deadline_waits_for_the_signed_one"),
        "zero sends",
    ),
    (
        "the-enforced-deadline-narrowed",
        [
            (
                f"{NODE}/submit.rs",
                "enforced_until: p.enforced_until,",
                "enforced_until: Some(crate::typed::Bound::Time(p.valid_until)),",
            )
        ],
        node("a_job_deadline_never_outlives_the_signed_one"),
        "a_job_deadline_never_outlives_the_signed_one",
    ),
    (
        "no-deadline-job-dead-as-expired",
        [(f"{NODE}/guard.rs", "Ok(Some(false)) if w.enforced_until.is_none()", "Ok(Some(false)) if false")],
        node("a_job_without_a_signed_deadline_ends_send_window_closed"),
        "a_job_without_a_signed_deadline_ends_send_window_closed",
    ),
    (
        "no-deadline-job-ended-with-a-transaction-unsettled",
        [(f"{NODE}/adapters/hedera.rs", "Some(false) if w.enforced_until.is_none() =>", "Some(false) if false =>")],
        node("an_expired_hedera_job_waits_on_a_relay_without_pinned_reads"),
        "in flight at 7",
    ),
    (
        "block-number-deadline-judged-on-time",
        [(f"{NODE}/typed.rs", "Self::Block(n) => number > n,", "Self::Block(n) => time > n,")],
        node("a_block_number_deadline_is_judged_on_the_block_number"),
        "a_block_number_deadline_is_judged_on_the_block_number",
    ),
    (
        "the-l1-block-number-not-read",
        [(f"{NODE}/chain.rs", '.min(word("l1BlockNumber")?)', "")],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "block 15",
    ),
    (
        "a-settlement-ends-with-its-last-leg",
        [
            (
                f"{NODE}/typed.rs",
                "legs.collect::<Option<Vec<_>>>()?.into_iter().min()",
                "legs.collect::<Option<Vec<_>>>()?.into_iter().max()",
            )
        ],
        node("a_plan_ends_on_the_earliest_deadline_of_its_legs"),
        "a_plan_ends_on_the_earliest_deadline_of_its_legs",
    ),
    (
        "a-batch-ends-with-its-first-settlement",
        [
            (
                f"{NODE}/typed.rs",
                "all.collect::<Option<Vec<_>>>()?.into_iter().max()",
                "all.collect::<Option<Vec<_>>>()?.into_iter().min()",
            )
        ],
        node("a_dex_call_ends_with_the_orders_it_carries"),
        "a_dex_call_ends_with_the_orders_it_carries",
    ),
    (
        "held-job-in-the-poll",
        [(f"{NODE}/external_pull.rs", "filter(|j| !held.contains(&j.id))", "filter(|_| true)")],
        node("held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting"),
        "looked at once",
    ),
    (
        "held-jobs-take-the-polls-places",
        [(f"{NODE}/external_pull.rs", "(limit + skip(false))", "limit")],
        node("held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting"),
        "held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting",
    ),
    (
        "an-unread-expiry-is-dead",
        [
            (
                f"{NODE}/guard.rs",
                """Err(e) => Verdict::Hold(
                format!("{EXPIRY_UNREAD}: {reason}: {e:#}"),
                next_check(None),
            )""",
                """Err(e) => Verdict::Dead(
                format!("{EXPIRY_UNREAD}: {reason}: {e:#}"),
            )""",
            )
        ],
        node("an_expired_hedera_job_waits_on_a_relay_without_pinned_reads"),
        "an_expired_hedera_job_waits_on_a_relay_without_pinned_reads",
    ),
    (
        "an-unread-expiry-holds-a-used-slot",
        [
            (
                f"{NODE}/adapter.rs",
                "its slot is used by another\n                            if lost(adapter, &f).await {",
                "its slot is used by another\n                            if false {",
            )
        ],
        node("an_expired_hedera_job_waits_on_a_relay_without_pinned_reads"),
        "in flight at 6",
    ),
]
