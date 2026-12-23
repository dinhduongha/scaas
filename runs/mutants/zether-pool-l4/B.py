# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fix group B of the Codex review of 2026-12-22 (the pool's reads): the length of a code a node answers, a long history in runs at
# one block, the path below the checkpoint, the pause.
_BT = "--lib confidential::pool_read::tests"
_R = "clients/scaas-sdk/src/confidential/pool_read.rs"
_W = "clients/scaas-sdk/src/confidential/words.rs"
_LEN = sdk_test(f"{_BT}::code_of_another_length_is_a_failed_read", POOL)
_BL = "--lib confidential::pool_notes::tests::long"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_HIST = sdk_test(f"{_BL}::history_above_one_read_is_read_in_runs", POOL)
_ONE = sdk_test(f"{_BL}::runs_stand_at_one_block", POOL)
_OTHER = sdk_test(f"{_BL}::another_block_at_the_pinned_number_is_a_failed_read", POOL)
_BEHIND = sdk_test(f"{_BL}::records_behind_the_checkpoint_come_in_runs", POOL)
_LATER = sdk_test(f"{_BL}::opening_in_a_later_run_is_imported_in_it", POOL)
_HEAD = sdk_test(f"{_BT}::head_root_is_not_shown", POOL)
_EPOCH = sdk_test(f"{_BT}::head_epoch_rereads_from_zero", POOL)
_PAUSE = sdk_test(f"{_BT}::pause_read_as_the_token_tells_it", POOL)
TASKS["B"] = [
    ("delivery-of-any-length", [(_R, "if c.len() != record_len {", "if c.is_empty() {")], _LEN, "a code of another length"),
    ("delivery-length-of-the-other-mode", [(_R, "if creator { CREATOR_MEMO_LEN } else { 0 }", "if creator { 0 } else { CREATOR_MEMO_LEN }")], _LEN, "code_of_another_length_is_a_failed_read"),
    ("pointed-code-unbounded", [(_R, "code_within(pool, at, a, BYTES_MAX as usize + 1)", "code_within(pool, at, a, usize::MAX)")], _LEN, "a code of another length"),
    ("token-code-unbounded", [(_W, "pub(crate) const CODE_MAX: usize = 1 << 17;", "pub(crate) const CODE_MAX: usize = usize::MAX;")], _LEN, "a code of another length"),
    # the runs: their bounds, their one block, the records behind the checkpoint first, an ask in the run of its leaf
    ("leaves-in-one-run", [(_R, "                .min(from.tree.next.saturating_add(RUN))\n", "")], _HIST, "runs of"),
    ("deposits-behind-in-one-run", [(_R, "if deposit_to - deposit_from == RUN {", "if deposit_to - deposit_from == u64::MAX {")], _BEHIND, "two runs"),
    ("deliveries-behind-in-one-run", [(_R, "leaf < from.tree.next && deliveries.len() as u64 == RUN", "leaf < from.tree.next && deliveries.len() as u64 == u64::MAX")], _BEHIND, "delivery 4096"),
    ("new-leaves-before-the-deposits-behind", [(_R, "        let end = match paused {", "        let end = match false {")], _BEHIND, "a new leaf before"),
    ("each-run-at-the-final-block", [(_R, "        _ if pin.is_some() => BlockChoice::Number(pin.map_or(0, |(n, _)| n)),\n", "")], _ONE, "runs_stand_at_one_block"),
    ("block-replaced-under-the-pin", [(_R, "p.pin.is_some_and(|(_, hash)| at.hash.0 != hash)", "p.pin.is_some_and(|(_, hash)| at.hash.0 == hash && hash == [0; 32])")], _OTHER, "called `Result::unwrap_err()`"),
    ("evidence-restarts-each-run", [(_N, "if done == 0 && run == 0 {", "if done == 0 {")], _BEHIND, "version 2"),
    ("evidence-of-the-prefix-again", [(_N, "        if ordinal < from {\n            continue;\n        }\n", "        let _ = from;\n")], _BEHIND, "version 1"),
    ("ask-in-the-first-run", [(_N, "asked.take_if(|_| here)", "asked.take_if(|_| here || run == 0)")], _LATER, "called `Result::unwrap()`"),
    # a proof's path below the checkpoint: the kept leaves are the checkpoint's, every deposit read
    ("leaves-below-not-compared", [(_R, "        if run.state != from.tree {\n            return Err(SdkError::VaultFormat);\n        }\n", "")], _HEAD, "head_root_is_not_shown"),
    ("deposits-from-the-cursor-for-a-position", [(_R, "            Some(_) => TreeState::empty(),\n            None => from.assoc.clone(),", "            Some(_) | None => from.assoc.clone(),"), (_R, "deposit: if deposit.is_some() { 0 } else { from.deposit },", "deposit: from.deposit,")], _EPOCH, "head_epoch_rereads_from_zero"),
    # the pause: its control bit, a live root, an end
    ("pause-of-any-control", [(_R, "control[11] & CONTROL_PAUSE != 0", "control[11] != 0")], _PAUSE, "not a pause's control"),
    ("pause-without-a-root", [(_R, " && counts[..16] != [0; 16];", ";\n    let _ = counts;")], _PAUSE, "no live root"),
    ("pause-of-no-end", [(_R, "(counted && until != 0).then_some(until)", "counted.then_some(until)")], _PAUSE, "never paused"),
]
