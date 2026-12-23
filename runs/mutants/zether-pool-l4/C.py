# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group C of the Codex review of 2026-12-22 (notes and states): the evidence compared before a trial is skipped, the first
# request before the store's lines, a second opening at a stale import, a line its ragequit ended, a group UA's deposits, the
# depositor, the pause and the full tree.
_S = "--lib confidential::pool_notes::tests::state"
_BL = "--lib confidential::pool_notes::tests::long"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_T = "clients/scaas-sdk/src/confidential/pool_store.rs"
_CHANGED = sdk_test(f"{_S}::changed_delivery_bytes_are_tried_again", POOL)
_FIRST = sdk_test(f"{_S}::first_request_leaves_before_any_line_is_read", POOL)
_SECOND = sdk_test(f"{_S}::second_opening_at_a_stale_import_is_refused_in_the_same_scan", POOL)
_ENDED = sdk_test(f"{_S}::ragequit_note_is_shown_no_more", POOL)
_LATE = sdk_test(f"{_S}::opening_of_a_ragequit_note_is_refused", POOL)
_MEMBER = sdk_test(f"{_S}::deposit_of_another_member_is_unattributed", POOL)
_NAMED = sdk_test(f"{_S}::received_note_names_its_depositor_and_the_pause", POOL)
_TIER = sdk_test("--lib confidential::pool_notes::tests::note_states_by_tier", POOL)
_BEHIND = sdk_test(f"{_BL}::records_behind_the_checkpoint_come_in_runs", POOL)
_SHORT = sdk_test("--lib confidential::pool_notes::tests::kept_pages_short_of_the_checkpoint_reread_from_zero", POOL)
TASKS["C"] = [
    ("evidence-not-compared", [(_N, "            Some(was) if *was != e => {", "            Some(was) if *was != e && was.is_empty() => {")], _CHANGED, "changed_delivery_bytes_are_tried_again"),
    ("evidence-of-the-listed-alone", [(_N, "                coverage.values_mut().for_each(|n| *n = agreed.min(*n));", "                let listed = p.registered.iter().flat_map(|r| &r.versions);\n                let listed: Vec<String> = listed.map(|(v, h)| version_key(*v, h)).collect();\n                let of = coverage.iter_mut().filter(|(k, _)| listed.contains(k));\n                of.for_each(|(_, n)| *n = agreed.min(*n));")], _CHANGED, "[[2], [1, 2]]"),
    # `ev.retain(|n, _| *n <= agreed)` removed is equivalent (run at 9d8a8d656: survived): a value left above the agreed one is
    # written over in the same run, differs again in the next, or is dropped by the checkpoint's own `retain`
    ("line-found-again-without-its-record", [(_N, "before.get(root) != Some(l) || again(root)", "before.get(root) != Some(l) || (again(root) && false)")], _CHANGED, "Internal"),
    ("evidence-of-every-ordinal", [(_N, "        if at.is_multiple_of(RUN) {\n            ev.insert(at, e.clone());\n        }\n", "        ev.insert(at, e.clone());\n"), (_N, "        n.is_multiple_of(RUN) || *n == p.delivery_count", "        *n > 0 || *n == p.delivery_count")], _BEHIND, "one value a run"),
    ("evidence-at-the-end-alone", [(_N, "        if at.is_multiple_of(RUN) {\n            ev.insert(at, e.clone());\n        }\n", ""), (_N, "        n.is_multiple_of(RUN) || *n == p.delivery_count", "        *n == p.delivery_count")], _BEHIND, "one value a run"),
    ("store-read-before-the-first-request", [(_N, "    let Some(mut p) = reader.next(&Cursor::default()).await? else {", "    State::load(on, &of, &stored).await?;\n    let Some(mut p) = reader.next(&Cursor::default()).await? else {")], _FIRST, "before the first request"),
    ("second-opening-over-a-mark-of-this-scan", [(_N, "if marked(&n) || unused(&n).is_some_and(|u| self.written.contains(&u)) {", "if marked(&n) {")], _SECOND, "second_opening_at_a_stale_import"),
    ("ragequit-line-kept", [(_N, '        if fld(&m.line, "end") == "ragequit" {', '        if fld(&m.line, "end") == "ended" {')], _ENDED, "scan 1"),
    ("ragequit-entry-kept", [(_N, "            self.remove(Name::Entry {\n                root,\n                position: root,\n                mark: POOL_MARK_REOPENABLE,\n            });\n            return Ok(());", "            return Ok(());")], _ENDED, "an entry of it left"),
    ("ragequit-opening-taken", [(_N, "            outcome = Got::Nothing;\n            let n", "            let n")], _LATE, "opening_of_a_ragequit_note_is_refused"),
    ("ragequit-opening-kept", [(_N, "            if !stored.contains(&n) {\n                st.remove(n);\n            }\n", "            let _ = n;\n")], _LATE, "opening_of_a_ragequit_note_is_refused"),
    ("group-never", [(_N, "            group = r.group;", "            group = false & r.group;")], _MEMBER, "deposit_of_another_member_is_unattributed"),
    ("group-by-another-byte", [(_R, "u16::from_be_bytes([record[30], record[31]])", "u16::from_be_bytes([record[28], record[29]])")], _MEMBER, "deposit_of_another_member_is_unattributed"),
    ("group-without-the-multi-kind", [(_R, "0x0112, 0x0113, 0x0120, 0x0121]", "0x0112, 0x0113, 0x0120, 0x0120]")], _MEMBER, "Some(289)"),
    ("depositor-from-the-new-pages-alone", [(_N, "    let depositors: BTreeMap<String, &W> = kept\n        .deposits\n        .iter()", "    let depositors: BTreeMap<String, &W> = kept\n        .deposits\n        .iter()\n        .skip(kept_before[2])")], _NAMED, "received_note_names_its_depositor_and_the_pause"),
    ("pause-not-kept", [(_N, "        paused_until: c.paused_until,", "        paused_until: None,")], _NAMED, "as kept"),
    ("pause-not-said", [(_N, "        block: Some(p.block),\n        paused_until: p.paused_until,", "        block: Some(p.block),\n        paused_until: None,")], _NAMED, "received_note_names_its_depositor_and_the_pause"),
    ("deposits-behind-kept-twice", [(_N, "p.deposits.iter().skip(behind)", "p.deposits.iter().skip(behind & 0)")], _BEHIND, "the kept pages' counts"),
    ("kept-deposits-short-taken", [(_T, "Ok(Some(all).filter(|a| a.len() as u64 == count * width as u64))", "Ok(Some(all).filter(|a| list == List::Deposits || a.len() as u64 == count * width as u64))")], _SHORT, "0 0 1"),
    ("full-tree-reads-spendable", [(_N, "let full = leaves >= CAPACITY;", "let full = leaves > CAPACITY;")], _TIER, "note_states_by_tier"),
    ("full-tree-own-note-cooperative", [(_N, "                None => ZetherAnonExit::Ragequit,\n            });", "                None => ZetherAnonExit::Cooperative,\n            });")], _TIER, "note_states_by_tier"),
]
