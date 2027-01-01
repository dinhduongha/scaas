# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7 (scan, notes, recovery; ZAP-0056, ZAP-0077, ZAP-0078): each mutant breaks one property of the scan's reads,
# its records or its note states and is killed by the assertion that names it.
_SHELF = "clients/scaas-sdk/src/confidential/pool_shelf.rs"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_RT = "--lib confidential::pool_read::tests"
_S = "clients/scaas-sdk/src/confidential/pool_store.rs"
_C = "clients/scaas-sdk/src/confidential/pool_scan.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_P = "clients/scaas-rpc/src/pool.rs"
_RB = "cd clients/scaas-rpc && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --test read_by"
_NT = "--lib confidential::pool_notes::tests"
TASKS["7"] = [
    (
        "read-deposits-only-chain-derived",
        [(_R, "let deposit_count = match final_read || mode == CHAIN_DERIVED {", "let deposit_count = match mode == CHAIN_DERIVED {")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "whole pages from position 0",
    ),
    (
        # killed by the reader's own check, not by the test's list of requests: a record read again has its change at a leaf
        # below this read's first one, which the reader takes for an endpoint's fault
        "read-spends-from-zero",
        [(_R, "let mut spend_to = from.spend;", "let mut spend_to = 0;")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "a pool page short of its count",
    ),
    (
        "read-deposit-depositor-as-ref",
        [(_R, 'let d = w(slot_of("deposits[V].depositor", &label)', 'let d = w(slot_of("deposits[V].ref", &label)')],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages", POOL),
        "whole pages from position 0",
    ),
    (
        "scan-checkpoint-ignored",
        [(_N, "Some(ua), mark.as_ref(), known, src);", "Some(ua), None, known, src);")],
        sdk_test(f"{_NT}::scan_recovers_the_fixture_notes", POOL),
        "a delivery's code read again",
    ),
    (
        "scan-received-version-dropped",
        [(_N, "kem_version: received,", "kem_version: None,")],
        sdk_test(f"{_NT}::scan_recovers_the_fixture_notes", POOL),
        "assertion `left == right` failed",
    ),
    (
        "read-transfers-of-own-deposits-only",
        [(_R, "let t = if source == u64::from(HIDDEN) {", "let t = if source == u64::from(HIDDEN) && Some(d) == p.ua {")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages_of_hidden_records", POOL),
        "every hidden deposit's transfer and every credit",
    ),
    (
        "read-credits-skipped",
        [(_R, "let credit = if audit || is_credit(&rec) {", "let credit = if audit || (is_credit(&rec) && p.ua.is_some()) {")],
        sdk_test(f"{_RT}::pool_reads_are_whole_pages_of_hidden_records", POOL),
        "every hidden deposit's transfer and every credit",
    ),
    (
        "account-other-depositor",
        [(_N, "d.source == HIDDEN && d.depositor == *ua", "d.source == HIDDEN")],
        sdk_test(f"{_NT}::own_hidden_deposit_value_from_the_zether_account", POOL),
        "called `Result::unwrap()` on an `Err` value",
    ),
    (
        "account-credit-of-another",
        [(_N, "s.credit.as_ref().filter(|c| c.leads_with(y))", "s.credit.as_ref()")],
        sdk_test(f"{_NT}::own_hidden_deposit_value_from_the_zether_account", POOL),
        "called `Result::unwrap()` on an `Err` value",
    ),
    (
        "account-ua-unchecked",
        [(_N, "key.as_ref().is_some_and(|k| k.ua() != ua)", "false")],
        sdk_test(f"{_NT}::received_hidden_credits_from_the_slots", POOL),
        "assertion failed: matches!(scan(&s, &r).await, Err(SdkError::Argument))",
    ),
    (
        "account-late-resumes",
        [(_N, "c.account || y.is_none()", "true")],
        sdk_test(f"{_NT}::account_named_later_reads_from_zero", POOL),
        "the account's amounts missed",
    ),
    (
        "account-mark-kept",
        [(_N, "account: y.is_some(),", "account: true,")],
        sdk_test(f"{_NT}::account_named_later_reads_from_zero", POOL),
        "the account's amounts missed",
    ),
    # ZAP-0078's Change of 2026-12-22 (the store keeps one checkpoint a tier, so `discarded-checkpoint-resumes-from-an-
    # earlier-one` has nothing to resume from; `scan-discarded-keeps-its-cursor` breaks the same property)
    (
        # lines behind their checkpoint used
        "scan-skips-the-lines-digest",
        [(_N, 'kept.filter(|_| st.digest().is_ok_and(|d| d == c.lines_digest))', 'kept')],
        sdk_test(f"{_NT}::scan_rereads_when_a_line_record_is_behind_its_checkpoint", POOL),
        'each note its state',
    ),
    (
        # a line returned as it was compared again, and so taken for live
        "scan-rematches-an-unchanged-nullifier",
        [(_N, 'now.filter(|n| n != nf)', 'now')],
        sdk_test(f"{_NT}::scan_ends_on_a_line_returned_waiting", POOL),
        'each matched once a scan',
    ),
    (
        # the nullifier a match gains is not compared
        "scan-first-match-only",
        [(_N, 'self.watch(root, now, ordinal + 1);', 'let _ = now;')],
        sdk_test(f"{_NT}::scan_follows_lines_across_scans", POOL),
        'a line spent twice',
    ),
    (
        # a waiting line's floor ignored
        "scan-matches-a-gained-nullifier-from-the-checkpoint",
        [(_N, 'l.nullifier()?, l.at.unwrap_or(c.spend)', 'l.nullifier()?, c.spend')],
        sdk_test(f"{_NT}::gains_below_the_checkpoint_matched_from_kept_pages", POOL),
        'unspent false',
    ),
    (
        # the older deliveries of a version listed since compared from the checkpoint
        "scan-later-version-from-the-checkpoint",
        [(_N, 'st.found(got.lines, got.kept, 0, &p)?;\n            }\n        }\n        if start', 'st.found(got.lines, got.kept, passed, &p)?;\n            }\n        }\n        if start')],
        sdk_test(f"{_NT}::gains_below_the_checkpoint_matched_from_kept_pages", POOL),
        'its deliveries found, spent',
    ),
    (
        # a version listed since not tried on the older deliveries
        "scan-later-version-not-tried",
        [(_N, 'for (from, versions) in &due {', 'for (from, versions) in due.iter().take(0) {')],
        sdk_test(f"{_NT}::gains_below_the_checkpoint_matched_from_kept_pages", POOL),
        'its deliveries found, spent',
    ),
    (
        # each spend's ordinal not kept
        "scan-spend-ordinal-lost",
        [(_N, '"ordinal", json!(ordinal)', '"ordinal", json!(0)')],
        sdk_test(f"{_NT}::scan_follows_lines_across_scans", POOL),
        'failed\n  left: String("0x',
    ),
    (
        # a reread drops what it cannot write again
        "mismatch-drops-every-entry",
        [(_N, '                    n => is_head(n),\n', '                    _ => true,\n')],
        sdk_test(f"{_NT}::digest_mismatch_keeps_imported_and_outgoing_entries", POOL),
        'kept',
    ),
    (
        # the spend pages not kept
        "scan-keeps-no-spend-pages",
        [(_N, 'kept.spends.extend(p.spends.iter().map(', 'kept.spends.extend(p.spends.iter().take(0).map(')],
        sdk_test(f"{_NT}::scan_follows_lines_across_scans", POOL),
        'a leaf read again',
    ),
    (
        # the spend pages read from 0 for a waiting line
        # (the reader's own check kills it, as `read-spends-from-zero`, before the test compares the requests)
        "scan-rereads-spends-for-a-waiting-line",
        [(_N, '    let mark = from.as_ref().map(Checkpoint::mark).transpose()?;\n', '    let mut mark = from.as_ref().map(Checkpoint::mark).transpose()?;\n    if let (Some(m), Some(st)) = (&mut mark, State::load(on, &of, &stored).await?) {\n        if st.lines.values().any(|l| l.at.is_some()) {\n            m.cursor.spend = 0;\n        }\n    }\n')],
        sdk_test(f"{_NT}::scan_requests_are_a_function_of_public_inputs", POOL),
        "a pool page short of its count",
    ),
    (
        # the spend pages read from the last ordinal a line holds
        # (the reader's own check kills it, as `read-spends-from-zero`, before the test compares the requests)
        "scan-reads-spends-from-a-kept-ordinal",
        [(_N, '    let mark = from.as_ref().map(Checkpoint::mark).transpose()?;\n', '    let mut mark = from.as_ref().map(Checkpoint::mark).transpose()?;\n    if let (Some(m), Some(st)) = (&mut mark, State::load(on, &of, &stored).await?) {\n        let last = |l: &Line| fld(&l.line, "spends").as_array()?.last()?.get("ordinal")?.as_u64();\n        m.cursor.spend = st.lines.values().filter_map(last).max().unwrap_or(m.cursor.spend);\n    }\n')],
        sdk_test(f"{_NT}::scan_requests_are_a_function_of_public_inputs", POOL),
        "a pool page short of its count",
    ),
    (
        # kept pages short of the checkpoint used
        "scan-uses-kept-pages-past-a-differing-count",
        [(_SHELF, 'Ok(Some(all).filter(|a| a.len() as u64 == count * list.1 as u64))', 'Ok(Some(all).filter(|_| count < u64::MAX))')],
        sdk_test(f"{_NT}::kept_pages_short_of_the_checkpoint_reread_from_zero", POOL),
        '0 1 0',
    ),
    (
        # a delivery record short of its count passed over
        "short-read-commits-a-waiting-line",
        [(_R, "        if ptr.is_zero() || leaf >= next {", "        if leaf >= next {"), (_R, "            if c.len() != record_len {\n                return Err(short());\n            }\n", "")],
        sdk_test(f"{_NT}::short_delivery_pages_commit_nothing_for_every_reader", POOL),
        'deliveries[U].leafIndex',
    ),
    (
        # an entry not yet visible taken for compared
        "scan-drops-an-entry-above-the-leaf-count",
        [(_N, '.is_some_and(|(at, _)| (seen..p.next_index).contains(&at))', '.is_some()')],
        sdk_test(f"{_NT}::entry_above_a_lagging_reads_leaf_count_is_kept", POOL),
        'shown waiting',
    ),
    (
        # a final block below the checkpoint's not refused
        "behind-read-discards-the-checkpoint",
        [(_R, 'if at.number < m.number {', 'if false {')],
        sdk_test(f"{_NT}::read_behind_the_checkpoint_changes_nothing", POOL),
        'said to be behind',
    ),
    (
        # a discarded checkpoint read on from its position
        "scan-discarded-keeps-its-cursor",
        [(_R, 'from = if resumed { &m.cursor } else { &zero };', 'from = &m.cursor;')],
        sdk_test(f"{_NT}::discarded_checkpoint_rereads_from_zero_with_or_without_lines", POOL),
        'called `Result::unwrap()` on an `Err` value',
    ),
    (
        # an imported entry proven stale dropped
        "stale-deletes-an-imported-entry",
        [(_N, 'if matches!(n, Name::Entry { mark, .. } if *mark == POOL_MARK_REOPENABLE) {', 'if true {')],
        sdk_test(f"{_NT}::unused_mark_cleared_only_by_a_reread_from_zero", POOL),
        'marked',
    ),
    (
        # an entry marked unused handed to a scan from a checkpoint
        "marked-entry-handed-to-a-run",
        [(_N, '(marked && start.is_some())', '(marked && false)')],
        sdk_test(f"{_NT}::unused_mark_cleared_only_by_a_reread_from_zero", POOL),
        'a marked entry handed to a run',
    ),
    (
        # a reread that finds the leaf again leaves the mark
        "unused-mark-never-cleared",
        [(_N, '                if let Some(u) = unused(n).filter(|u| stored.contains(u)) {\n                    st.remove(u);\n                }', '                let _ = unused(n);')],
        sdk_test(f"{_NT}::unused_mark_cleared_only_by_a_reread_from_zero", POOL),
        'the mark gone',
    ),
    (
        # a head past the checkpoint not compared with its leaf
        "scan-head-not-rechecked",
        [(_N, 'l.entry_name(root).filter(is_head)?;', 'l.entry_name(root).filter(|_| false)?;')],
        sdk_test(f"{_NT}::head_contradicted_by_the_read_waits", POOL),
        'assertion `left == right` failed: 1',
    ),
    (
        # the last delivery below the checkpoint not remembered
        "scan-last-delivery-forgotten",
        [(_N, '.filter(|at| *at >= first)\n            .or(last)', '.filter(|_| false)')],
        sdk_test(f"{_NT}::lines_of_unknown_value_followed_across_scans", POOL),
        'assertion `left == right` failed',
    ),
    (
        # a full view handle shows a live note spendable
        "notes-full-tier-spendable",
        [(_N, 'Tier::Full => S::Watched,', 'Tier::Full => S::Spendable,')],
        sdk_test(f"{_NT}::full_view_handle_shows_the_lines_watched", POOL),
        '  left: Spendable\n right: Spendable',
    ),
    (
        # an incoming handle shows a received note at its value
        "notes-incoming-as-balance",
        [(_C, '"liveV": if nf.is_null() { json!("unknown") } else { v.clone() },', '"liveV": v.clone(),')],
        sdk_test(f"{_NT}::incoming_handle_keeps_no_line_record", POOL),
        ' right: (Received, Unknown)',
    ),
    (
        # an incoming handle keeps line records
        "notes-incoming-as-a-line-record",
        [(_N, '            Tier::Incoming => DEPOSIT_RECORD,\n', '')],
        sdk_test(f"{_NT}::incoming_handle_keeps_no_line_record", POOL),
        ' right: 0\n',
    ),
    (
        # a view handle's scan of another pool or UA taken
        "scan-view-of-another-pool",
        [(_N, 'if of != (ua, chain_uid, token) || r.account.is_some() {', 'if false {')],
        sdk_test(f"{_NT}::view_scan_of_another_pool_or_account_refused", POOL),
        'another UA',
    ),
    (
        # a completed trial that finds no match not counted
        "scan-coverage-skips-nonmatch",
        [(_N, 'coverage.insert(k.clone(), done.max(p.delivery_count));', 'if st.lines.iter().any(|(r, l)| !before.contains_key(r) && fld(&l.line, "outcome").get("received").is_some()) {\n                coverage.insert(k.clone(), done.max(p.delivery_count));\n            }')],
        sdk_test(f"{_NT}::foreign_delivery_reads_as_an_own_one", POOL),
        'own false',
    ),
    (
        # the label of a note found below the checkpoint not checked
        "scan-label-unchecked-before-show",
        [(_N, 'if a.start == 0 {\n                excluded.clear();', 'if true {\n                excluded.clear();')],
        sdk_test(f"{_NT}::note_found_below_the_checkpoint_of_an_excluded_label_shown_excluded", POOL),
        'excluded true',
    ),
    # ARCH-POS-0031 "Read policy for delivery replay": the reads behind a checkpoint against the current list and policy
    (
        # the reads behind a checkpoint not compared with the policy
        "scan-policy-uncompared",
        [(_N, 'Ok(!c.reads.is_empty() && accepts(sdk, &r.chain, &c.reads)?)', 'Ok(!c.reads.is_empty() || accepts(sdk, &r.chain, &c.reads)?)')],
        sdk_test(f"{_NT}::cached_inputs_held_to_the_read_policy", POOL),
        "A's kept page used",
    ),
    (
        # the reads before the last one forgotten
        "scan-policy-of-the-last-read-alone",
        [(_N, 'let mut reads = start.as_ref().map(|c| c.reads.clone()).unwrap_or_default();', 'let mut reads = BTreeSet::new();')],
        sdk_test(f"{_NT}::cached_inputs_held_to_the_read_policy", POOL),
        "A's kept page used",
    ),
    (
        # a weaker policy or another first node discards
        "scan-policy-discards-at-any-change",
        [(_N, 'Ok(!c.reads.is_empty() && accepts(sdk, &r.chain, &c.reads)?)', 'Ok(c.reads.is_empty() && accepts(sdk, &r.chain, &c.reads)?)')],
        sdk_test(f"{_NT}::cached_inputs_held_to_the_read_policy", POOL),
        'A still listed',
    ),
    (
        # half a list taken for its majority
        "read-by-half-a-list",
        [(_P, 'held.clone().count() > n / 2', 'held.clone().count() >= n / 2')],
        _RB,
        'a member replaced',
    ),
    (
        # a source now discovered still taken for a decryption
        "read-by-a-discovered-source",
        [(_P, 'Policy::Failover => self.usable(purpose).is_ok_and(', 'Policy::Failover => self.usable(Purpose::Plain).is_ok_and(')],
        _RB,
        'the source now discovered',
    ),
    (
        # an answer one endpoint gave counted as agreed
        "read-by-disagreed-majority",
        [(_P, 'by.agreed\n', '(by.agreed || held.clone().count() > 0)\n')],
        _RB,
        'two sources that did not agree',
    ),
]
