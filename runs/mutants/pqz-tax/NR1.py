# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of the review of the node round's part 1 (rows M-1 to M-12)."""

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
    ("m1-the-gap-fill-keeps-the-ceiling", [(f"{NODE}/submit.rs", _CEILING, "match s.ceiling {")], _STAYS, "right: \"dead\""),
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
        [(f"{NODE}/submit.rs", "s.refused = Some((s.hashes.len(), ", "s.refused = Some((1, ")],
        node("a_refused_re_fill_requeues_never_dead"),
        "replacement: ",
    ),
    (
        "m11-dead-by-the-clock",
        [(f"{NODE}/submit.rs", "(Some(w), None) if s.refused.is_none() => w.job_id,", "(Some(w), None) => w.job_id,")],
        node("a_refused_re_fill_requeues_never_dead"),
        "a_refused_re_fill_requeues_never_dead",
    ),
    (
        "m3-the-agreed-block-not-checked-again",
        [(f"{NODE}/indexer.rs", "Chain::block_hash(p, agreed).await == Some(hash),", "Chain::block_hash(p, agreed).await.is_some(),")],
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
        [(f"{NODE}/indexer.rs", "for (slot, byte) in AUDITOR_LIST {", "for (slot, byte) in &AUDITOR_LIST[..1] {\n            let (slot, byte) = (*slot, *byte);")],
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
        [(f"{NODE}/submit.rs", "(Some(w), _) if spent => self", "(Some(w), _) if spent || s.refused.is_none() => self")],
        node("a_journaled_job_the_chain_does_not_show_waits_for_its_nonce"),
        "a_journaled_job_the_chain_does_not_show_waits_for_its_nonce",
    ),
]
