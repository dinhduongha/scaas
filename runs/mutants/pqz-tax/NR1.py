# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the review of the node round's part 1 (rows M-1 to M-13) and of its recheck (RC-1 to RC-7)."""

_CEILING = "match s.ceiling.filter(|_| live.is_some()) {"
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
                "(Some(w), Some(used)) => self.report_consumed(&w, used).await,",
                "(Some(w), used) => self.report_consumed(&w, used.unwrap_or_default()).await,",
            )
        ],
        node("a_journaled_job_the_chain_does_not_show_waits_for_its_nonce"),
        "a_journaled_job_the_chain_does_not_show_waits_for_its_nonce",
    ),
    (
        "m13-the-nonce-read-at-latest",
        [(f"{NODE}/chain.rs", ".block(scaas_rpc::evm::pinned(&at))", ".block(alloy::eips::BlockId::latest())")],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "a head at the deadline",
    ),
    (
        "m13-the-nodes-clock",
        [(f"{NODE}/chain.rs", "|u| u.past(time, number)", "|u| u.past(crate::submit::now(), number)")],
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
                'gov_word(&reason, "MetaTxExpired", "validUntil")',
                'gov_word(&reason, "NotThisOne", "validUntil")',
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
        "m12-an-orphans-revert-without-a-read",
        [(f"{NODE}/submit.rs", "match work.as_ref().or(seen.as_ref()) {", "match work.as_ref() {")],
        node("a_refused_tracked_job_is_judged_by_its_nonce"),
        "unread, no verdict",
    ),
    (
        "send-past-the-job-deadline",
        [
            (
                f"{NODE}/submit.rs",
                "if w.envelope_until < now() {\n            return self.refused(&w, guard::EXPIRED.into()).await;\n        }\n        // closing",
                "if false {\n            return self.refused(&w, guard::EXPIRED.into()).await;\n        }\n        // closing",
            ),
            (
                f"{NODE}/submit.rs",
                "if w.valid_until < now() {\n            // E N-3",
                "if false {\n            // E N-3",
            ),
        ],
        node("a_job_past_its_own_deadline_ends_and_names_the_signed_one"),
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
        "block-number-deadline-judged-on-time",
        [(f"{NODE}/typed.rs", "Self::Block(n) => number > n,", "Self::Block(n) => time > n,")],
        node("a_block_number_deadline_is_judged_on_the_block_number"),
        "a_block_number_deadline_is_judged_on_the_block_number",
    ),
    (
        "a-settlement-ends-with-its-last-leg",
        [
            (
                f"{NODE}/typed.rs",
                "chain(makers).map(order);\n        legs.collect::<Option<Vec<_>>>()?.into_iter().min()",
                "chain(makers).map(order);\n        legs.collect::<Option<Vec<_>>>()?.into_iter().max()",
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
                "map(item);\n            all.collect::<Option<Vec<_>>>()?.into_iter().max()",
                "map(item);\n            all.collect::<Option<Vec<_>>>()?.into_iter().min()",
            )
        ],
        node("a_dex_call_ends_with_the_orders_it_carries"),
        "a_dex_call_ends_with_the_orders_it_carries",
    ),
    (
        "held-job-in-the-poll",
        [(f"{NODE}/external_pull.rs", "filter(|j| !held.contains(&j.id))", "filter(|_| true)")],
        node("held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting"),
        "the fresh job, round two",
    ),
    (
        "held-jobs-take-the-polls-places",
        [(f"{NODE}/external_pull.rs", "(limit + skip(false))", "limit")],
        node("held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting"),
        "held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting",
    ),
    (
        "no-deadline-job-dead-as-expired",
        [(f"{NODE}/guard.rs", "Verdict::Dead(window_closed(w.enforced_until))", "Verdict::Dead(reason)")],
        node("a_job_without_a_signed_deadline_ends_send_window_closed"),
        "a_job_without_a_signed_deadline_ends_send_window_closed",
    ),
    (
        "expired-by-the-node-clock",
        [
            (
                f"{NODE}/guard.rs",
                "Ok((None, false)) if closed => Verdict::Dead(window_closed(w.enforced_until))",
                "Ok((None, false)) if closed => Verdict::Dead(reason)",
            )
        ],
        node("a_job_past_its_own_deadline_ends_and_names_the_signed_one"),
        "a_job_past_its_own_deadline_ends_and_names_the_signed_one",
    ),
    (
        "job-held-for-a-deadline",
        [
            (
                f"{NODE}/guard.rs",
                "Ok((None, false)) if closed => Verdict::Dead(window_closed(w.enforced_until))",
                "Ok((None, false)) if closed => Verdict::Hold(reason, crate::submit::now() + UNREAD_WAIT)",
            )
        ],
        node("a_job_past_its_own_deadline_ends_and_names_the_signed_one"),
        "not held",
    ),
    (
        "send-window-reason-without-the-deadline",
        [
            (
                f"{NODE}/guard.rs",
                'format!("sign the deadline {until}: they stay valid until then")',
                'String::from("sign no deadline: they stay valid")',
            )
        ],
        node("a_job_past_its_own_deadline_ends_and_names_the_signed_one"),
        "a_job_past_its_own_deadline_ends_and_names_the_signed_one",
    ),
    (
        "an-unread-expiry-is-dead",
        [
            (
                f"{NODE}/guard.rs",
                """Err(e) => Verdict::Hold(
                format!("{EXPIRY_UNREAD}: {reason}: {e:#}"),
                crate::submit::now() + UNREAD_WAIT,
            )""",
                "Err(_) => Verdict::Dead(reason)",
            )
        ],
        node("an_expired_hedera_job_waits_on_a_relay_without_pinned_reads"),
        "an_expired_hedera_job_waits_on_a_relay_without_pinned_reads",
    ),
    (
        "block-number-from-the-smaller-header-word",
        [(f"{NODE}/chain.rs", "word(n)?))", 'word(n)?.min(word("number")?)))')],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "block 31",
    ),
    (
        "the-l1-block-number-not-read",
        [(f"{NODE}/chain.rs", 'false => "l1BlockNumber",', 'false => "number",')],
        node("an_expiry_read_is_one_block_of_one_endpoint"),
        "block ",
    ),
    (
        "used-nonce-without-the-second-ask",
        [
            (
                f"{NODE}/submit.rs",
                """match self.receipt_of(s.hashes.clone()).await {
                    Ok(Some((h, rc))) => {
                        self.settle(n, h, rc).await;
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(nonce = n, "nonce used, receipt""",
                """match Ok::<Option<(B256, _)>, anyhow::Error>(self.receipt_of(vec![]).await.unwrap_or(None)) {
                    Ok(Some((h, rc))) => {
                        self.settle(n, h, rc).await;
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(nonce = n, "nonce used, receipt""",
            )
        ],
        node("an_expired_stuck_job_waits_for_its_nonce"),
        "mined between",
    ),
    (
        "used-nonce-job-dropped-unreported",
        [
            (
                f"{NODE}/submit.rs",
                """_ = self.report(id, "consumed", None, None, Some(why)).await;
                    }
                }
                continue;""",
                "_ = why;\n                    }\n                }\n                continue;",
            )
        ],
        node("an_expired_stuck_job_waits_for_its_nonce"),
        "not held",
    ),
    (
        "used-nonce-job-without-a-read-queued",
        [
            (
                f"{NODE}/submit.rs",
                "(r, _)\n                        if r.is_some()\n",
                "(r, unread)\n                        if r.is_some() || unread.is_none()\n",
            )
        ],
        node("a_refused_tracked_job_is_judged_by_its_nonce"),
        "not held, ",
    ),
    (
        "used-nonce-tree-job-consumed",
        [(f"{NODE}/submit.rs", "                        || tree\n", "                        || false\n")],
        node("a_refused_tracked_job_is_judged_by_its_nonce"),
        "not held, tree",
    ),
    (
        "a-price-ends-a-tracked-job",
        [(f"{NODE}/submit.rs", "me.requeued_orphans.insert(j.job_id, why.into());", "_ = why;")],
        node("a_tracked_priced_relay_job_is_rechecked_after_a_restart"),
        "a_tracked_priced_relay_job_is_rechecked_after_a_restart",
    ),
    (
        "hedera-fill-before-the-deadline",
        [
            (
                f"{NODE}/adapter.rs",
                "let expired = f.valid_until != 0 && now() > f.valid_until.saturating_add(grace);",
                "let expired = true;",
            )
        ],
        node("an_unseen_hedera_transaction_gives_its_slot_to_a_filler"),
        "in time",
    ),
    (
        "hedera-slot-never-filled",
        [(f"{NODE}/adapter.rs", "(_, Ok(Some(b))) => Some(Ok(b)),", "(_, Ok(Some(_))) => None,")],
        node("an_unseen_hedera_transaction_gives_its_slot_to_a_filler"),
        "signed",
    ),
    (
        "hedera-a-job-dead-before-its-slot-is-taken",
        [(f"{NODE}/adapter.rs", "(Ok(_), Ok(None)) => {", "(Ok(_), Ok(_)) => {")],
        node("an_unreadable_hedera_job_in_flight_waits_for_its_slot"),
        "an_unreadable_hedera_job_in_flight_waits_for_its_slot",
    ),
    (
        "hedera-a-refused-fill-unsaid",
        [(f"{NODE}/adapter.rs", "if !std::mem::replace(&mut waits, true) {", "if false {")],
        node("a_refused_hedera_filler_leaves_the_job_broadcast_by_name"),
        "a_refused_hedera_filler_leaves_the_job_broadcast_by_name",
    ),
    (
        "hedera-a-refused-fill-said-each-time",
        [(f"{NODE}/adapter.rs", "if !std::mem::replace(&mut waits, true) {", "if true {")],
        node("a_refused_hedera_filler_leaves_the_job_broadcast_by_name"),
        "a_refused_hedera_filler_leaves_the_job_broadcast_by_name",
    ),
    (
        "hedera-a-refused-resend-drops-the-sent-fill",
        [
            (
                f"{NODE}/adapter.rs",
                "    *unseen = 0;",
                "    if refused {\n        sent.clear();\n    }\n    *unseen = 0;",
            )
        ],
        node("a_refused_resend_keeps_the_hedera_filler_sent_before"),
        "a_refused_resend_keeps_the_hedera_filler_sent_before",
    ),
    (
        "hedera-a-fill-sent-each-round",
        [(f"{NODE}/adapter.rs", "!sent.is_empty() && *unseen < FILL_RESEND", "false")],
        node("a_refused_resend_keeps_the_hedera_filler_sent_before"),
        "not each round",
    ),
    (
        "hedera-a-sent-fill-forgotten",
        [(f"{NODE}/adapter.rs", "if !refused && !sent.contains(&s.tx_id) {", "if false {")],
        node("an_unseen_hedera_transaction_gives_its_slot_to_a_filler"),
        "an_unseen_hedera_transaction_gives_its_slot_to_a_filler",
    ),
    (
        "hedera-a-sent-fill-read-as-another",
        [(f"{NODE}/adapter.rs", "_ if !fills.is_empty() && used < FILL_ROUNDS => None,", "_ if false => None,")],
        node("an_unseen_hedera_transaction_gives_its_slot_to_a_filler"),
        "receipt behind",
    ),
    (
        "hedera-a-fill-from-an-unfunded-lane",
        [
            (
                f"{NODE}/adapters/hedera.rs",
                "async fn filler(&self, lane: usize) -> std::result::Result<Option<Built>, SimError> {\n        self.funded(lane).await?;",
                "async fn filler(&self, lane: usize) -> std::result::Result<Option<Built>, SimError> {",
            )
        ],
        node("a_refused_hedera_filler_leaves_the_job_broadcast_by_name"),
        "a_refused_hedera_filler_leaves_the_job_broadcast_by_name",
    ),
    (
        "hedera-a-lower-nonce-is-a-used-slot",
        [(f"{NODE}/adapter.rs", "Family::Hedera => s > n,", "Family::Hedera => s != n,")],
        node("a_used_hedera_slot_is_judged_by_the_subject_nonce"),
        "behind",
    ),
    (
        "hedera-a-used-slot-without-a-read-queued",
        [
            (
                f"{NODE}/adapter.rs",
                'Ok(None) => Some(("consumed", external_pull.sent(f.job).unknown(LOST))),\n        Err(e)',
                'Ok(None) => Some(("queued", LOST.into())),\n        Err(e)',
            )
        ],
        node("a_used_hedera_slot_is_judged_by_the_subject_nonce"),
        "no read",
    ),
    (
        "hedera-a-slot-used-on-one-round",
        [
            (
                f"{NODE}/adapter.rs",
                "                            0 | 1 => None,",
                "                            0 => None,",
            )
        ],
        node("a_used_hedera_slot_is_judged_by_the_subject_nonce"),
        "late receipt",
    ),
    (
        "an-exchange-ends-with-its-last-order",
        [
            (
                f"{NODE}/typed.rs",
                "iter().map(order);\n        legs.collect::<Option<Vec<_>>>()?.into_iter().min()",
                "iter().map(order);\n        legs.collect::<Option<Vec<_>>>()?.into_iter().max()",
            )
        ],
        node("a_dex_call_ends_with_the_orders_it_carries"),
        "mtxExchange",
    ),
    (
        "an-exchange-batch-ends-with-its-first-plan",
        [
            (
                f"{NODE}/typed.rs",
                "map(exchange);\n            all.collect::<Option<Vec<_>>>()?.into_iter().max()",
                "map(exchange);\n            all.collect::<Option<Vec<_>>>()?.into_iter().min()",
            )
        ],
        node("a_dex_call_ends_with_the_orders_it_carries"),
        "mtxExchangeBatch",
    ),
]
