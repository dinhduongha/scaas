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
# the second commit: a newer pin, the source that gives every run, the versions a UA's registry lists
_PO = "clients/scaas-rpc/src/pool.rs"
_J = "smartcontracts/evm/test/v2/layout/namespaces.json"


def _rpc(test):
    return f"cd clients/scaas-rpc && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --all-features --test pool {test}"


_LAYOUT = (
    "cd smartcontracts/evm && FOUNDRY_TEST=test/v2 FOUNDRY_OUT=out/mutants-zpl4 ../../scripts/capped forge test "
    "--match-path test/v2/Layout.t.sol --match-test test_uaStoreSlotsArePinned"
)
_PREFIX = sdk_test(f"{_BL}::newer_block_of_another_prefix_restarts_the_read", POOL)
_KEEP = sdk_test(f"{_BL}::pruned_block_keeps_the_runs_read", POOL)
_MOVED = sdk_test(f"{_BL}::epoch_moved_between_runs_rereads_the_deposits", POOL)
_GROUP = sdk_test(f"{_BL}::one_agreeing_group_serves_every_run", POOL)
_LEFT = sdk_test(f"{_BL}::failed_source_is_left_with_all_it_gave", POOL)
_STILL = sdk_test(f"{_BL}::source_without_progress_over_three_pins_is_left", POOL)
_REPLAY = sdk_test(f"{_BL}::replay_of_old_deliveries_is_progress", POOL)
_EVERY = sdk_test(f"{_BL}::every_published_version_is_tried", POOL)
_ALIEN = sdk_test(f"{_BL}::version_of_another_seed_skipped", POOL)
_MANY = sdk_test(f"{_BL}::version_list_above_the_bound_refused_before_any_element", POOL)
_BETWEEN = sdk_test(f"{_BL}::version_listed_between_two_pins_is_tried_on_the_runs_before", POOL)
_LISTED = sdk_test(f"{_BT}::pool_reads_are_whole_pages_of_hidden_records", POOL)
TASKS["B"] = [
    ("delivery-of-any-length", [(_R, "if c.len() != record_len {", "if c.is_empty() {")], _LEN, "a code of another length"),
    ("delivery-length-of-the-other-mode", [(_R, "if creator { CREATOR_MEMO_LEN } else { 0 }", "if creator { 0 } else { CREATOR_MEMO_LEN }")], _LEN, "code_of_another_length_is_a_failed_read"),
    ("pointed-code-unbounded", [(_W, "code_within(pool, at, a, BYTES_MAX as usize + 1)", "code_within(pool, at, a, usize::MAX)")], _LEN, "a code of another length"),
    ("token-code-unbounded", [(_W, "pub(crate) const CODE_MAX: usize = 1 << 17;", "pub(crate) const CODE_MAX: usize = usize::MAX;")], _LEN, "131073: TokenUncatalogued"),
    # the runs: their bounds, their one block, the records behind the checkpoint first, an ask in the run of its leaf
    ("leaves-in-one-run", [(_R, "                .min(from.tree.next.saturating_add(RUN))\n", "")], _HIST, "runs of"),
    ("deposits-behind-in-one-run", [(_R, "deposit_from.max(behind.min(deposit_from.saturating_add(RUN)))", "deposit_from.max(behind)")], _BEHIND, "two runs"),
    ("deliveries-behind-in-one-run", [(_R, "(deliveries.len() + taken.len()) as u64 == RUN {", "(deliveries.len() + taken.len()) as u64 == u64::MAX {")], _BEHIND, "delivery 512"),
    ("new-leaves-before-the-deposits-behind", [(_R, "        let end = match paused {", "        let end = match false {")], _BEHIND, "a new leaf before"),
    ("each-run-at-the-final-block", [(_R, "        (Some(a), _) if a.same => BlockChoice::Number(a.number),\n", "")], _ONE, "runs_stand_at_one_block"),
    ("block-replaced-under-the-pin", [(_R, "(a.same && at.hash.0 != a.hash)", "(a.same && at.hash.0 != a.hash && a.hash == [0; 32])")], _OTHER, "called `Result::unwrap_err()` on an `Ok` value"),
    # the evidence over several runs: list L, whose one chain over every run took this list's row's line
    ("ask-in-the-first-run", [(_N, "asked.take_if(|_| here)", "asked.take_if(|_| here || run == 0)")], _LATER, "in the second run"),
    # a proof's path below the checkpoint: the kept leaves are the checkpoint's, every deposit read
    ("leaves-below-not-compared", [(_R, "                if run.state != self.base {\n                    return Err(SdkError::VaultFormat);\n                }\n", "")], _HEAD, "head_root_is_not_shown"),
    ("deposits-from-the-cursor-for-a-position", [(_R, "        Some(_) => from.deposits_from_0(),\n        None => from.clone(),", "        Some(_) | None => from.clone(),")], _EPOCH, "head_epoch_rereads_from_zero"),
    # the pause: its control bit, a live root, an end
    ("pause-of-any-control", [(_R, "control[11] & CONTROL_PAUSE != 0", "control[11] != 0")], _PAUSE, "not a pause's control"),
    ("pause-without-a-root", [(_R, " && counts[..16] != [0; 16];", ";\n    let _ = counts;")], _PAUSE, "no live root"),
    ("pause-of-no-end", [(_R, "(counted && until != 0).then_some(until)", "counted.then_some(until)")], _PAUSE, "never paused"),
    # a newer pin: an incremental read from the older one
    ("older-block-not-compared", [(_R, "if !a.same && pool.hash_at(at, a.number).await?.0 != a.hash {", "if false {")], _PREFIX, "another block"),
    ("shorter-block-goes-on", [(_R, "    if p.after.is_some()\n        && (next < from.tree.next", "    if false\n        && (next < from.tree.next")], _PREFIX, "a delivery fewer"),
    # its three counts no root holds, one by one; the leaves' alone is equivalent: `pages` holds the last run to `nextIndex`
    ("fewer-deliveries-go-on", [(_R, "(delivery_count < from.delivery || spend_count < from.spend)", "spend_count < from.spend")], _PREFIX, "a delivery fewer"),
    ("fewer-spends-go-on", [(_R, "(delivery_count < from.delivery || spend_count < from.spend)", "delivery_count < from.delivery")], _PREFIX, "a spend fewer"),
    ("fewer-deposits-go-on", [(_R, "&& deposit_count < from.deposit))", "&& false))")], _PREFIX, "a deposit fewer"),
    ("root-of-two-blocks-is-the-source-s-fault", [(_R, "Err(SdkError::Rpc(_)) if self.moved => self.denied(),", "Err(SdkError::Rpc(_)) if self.moved && self.pin.is_none() => self.denied(),")], _PREFIX, "newer_block_of_another_prefix_restarts_the_read"),
    ("pruned-block-restarts-the-read", [(_R, "        if let (Err(SdkError::Rpc(_)), Some(a)) = (&got, pin) {", "        if let (Err(SdkError::Rpc(_)), Some(a)) = (&got, pin.filter(|_| false)) {")], _KEEP, "pruned_block_keeps_the_runs_read"),
    ("deposits-kept-over-a-moved-epoch", [(_R, "        Some(_) => 0,\n        None => from.deposit,", "        Some(_) => from.assoc.next,\n        None => from.deposit,")], _MOVED, "epoch_moved_between_runs_rereads_the_deposits"),
    # who gives the runs
    ("later-runs-from-any-source", [(_R, "Some(g) => Source::These(g),", "Some(_) => Source::Any,")], _GROUP, "another node's word taken"),
    ("failed-source-s-runs-kept", [(_R, "            Err(SdkError::Rpc(e)) => return self.leave(SdkError::Rpc(e)).map(|()| None),\n            got => got?,", "            Err(SdkError::Rpc(e)) => {\n                self.leave(SdkError::Rpc(e))?;\n                self.at(from, None).await?\n            }\n            got => got?,")], _LEFT, "fails true"),
    ("failed-source-asked-again", [(_R, "        failed.push(these);\n", "        let _ = these;\n")], _LEFT, "asks of the failed source"),
    ("standstill-never-ends", [(_R, "if r.more && self.src.stuck == PINS {", "if r.more && self.src.stuck == u32::MAX {")], _STILL, "source_without_progress_over_three_pins_is_left"),
    ("standstill-after-two-pins", [(_R, "const PINS: u32 = 3;", "const PINS: u32 = 2;")], _STILL, "the third of them"),
    ("standstill-counts-the-lists-alone", [(_R, "        (delivery_count, delivery_from),\n        (deposit_count, deposit_from),", "        (delivery_count, delivery_count),\n        (deposit_count, deposit_from),")], _REPLAY, "EndpointAllFailed"),
    ("named-group-not-alone", [(_PO, "!matches!(source, Source::These(g) if !g.contains(&i))", "!matches!(source, Source::These(g) if g.is_empty() && i > 0)")], _rpc("a_named_group_alone_decides"), "a_named_group_alone_decides"),
    ("failed-group-decides-again", [(_PO, "Source::Not(failed) => self.group_of(ok, failed, purpose),", "Source::Not(_) => self.group_of(ok, &[], purpose),")], _rpc("a_failed_group_never_decides_again"), "a_failed_group_never_decides_again"),
    ("group-without-a-trusted-endpoint", [(_PO, "            trusted(g) && !failed.iter()", "            let _ = &trusted;\n            !failed.iter()")], _rpc("the_groups_of_an_answer_come_in_the_lists_order"), "the_groups_of_an_answer_come_in_the_lists_order"),
    ("failover-from-any-endpoint", [(_PO, "Source::These(g) => g.contains(i),", "Source::These(_) => true,")], _rpc("failover_goes_on_from_one_endpoint_or_without_the_failed_ones"), "failover_goes_on"),
    # the versions the UA's registry lists
    ("first-version-only", [(_R.replace("pool_read", "receive"), "    for i in 0..n {\n        let version", "    for i in 0..n.min(1) {\n        let version")], _EVERY, "every_published_version_is_tried"),
    ("version-list-length-unchecked", [(_R.replace("pool_read", "receive"), "    if n > max {\n        return Ok(None);", "    if n > 2 * max {\n        return Ok(None);")], _MANY, "version_list_above_the_bound_refused_before_any_element"),
    ("version-list-read-at-the-bound-registry", [(_R, "let (held, _) = held_at(pool, at, reg, ua).await?;", "let held = reg;")], _LISTED, "  left: 0\n right: 1"),
    ("listed-key-taken-as-own", [(_N, "Ok(own) => Ok(own == *hash),", "Ok(own) => Ok(own == *hash || *hash != [0; 32]),")], _ALIEN, "version_of_another_seed_skipped"),
    ("skipped-version-forgotten", [(_N, "covered.map(|(k, _)| k).chain(&c.skipped).cloned()", "covered.map(|(k, _)| k).cloned()")], _ALIEN, "version_of_another_seed_skipped"),
    ("version-list-read-once", [(_R, "let first = !after.is_some_and(|a| a.same);", "let first = after.is_none();")], _BETWEEN, "version_listed_between_two_pins_is_tried_on_the_runs_before"),
    ("late-version-from-the-cursor", [(_R, "        Some(known) if fresh(known) => 0,\n", "        Some(known) if fresh(known) && p.after.is_none() => 0,\n")], _BETWEEN, "version_listed_between_two_pins_is_tried_on_the_runs_before"),
    # the layout pin's rows
    ("uastore-list-row-moved", [(_J, '''      28,
      29,
      29,
      30,''', '''      28,
      28,
      29,
      30,''')], _LAYOUT, "payKemList[U][1].length"),
]
