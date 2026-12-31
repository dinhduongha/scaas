# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Mutants of a chat session that ended for this device (plan 2026-12-30-session-ended, E1): the tree rule and the flat one
(docs/clients/pqchat-core.md, session-ended and flat-session-ended). Record runs/2026-12-30-session-ended-mutants.txt (full output in
the git-ignored .log beside it). runs/mutants_lib.py on scripts/mutant_guard.py. Each mutant names its killing test and that test's
failure text. Usage: python3 runs/2026-12-30-session-ended-mutants.py check | run [name ...]. UNAUDITED tooling."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

SRC = "clients/pqchat-core/src/"
ENDED, TREE, CONSENT = SRC + "ended.rs", SRC + "tree.rs", SRC + "consent.rs"
MESSAGE, SESSION, RECOVERY = SRC + "message.rs", SRC + "session.rs", SRC + "recovery.rs"
CARGO = "cd clients/pqchat-core && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors"


def one(target, name):
    """One test of the crate, by its name in one target."""
    return f"{CARGO} --test {target} -- --exact {name}"


EVERY = one("tree_scenarios", "recovery_every_scenario_device")
TREE_WRITES = one("tree_scenarios", "an_ended_tree_device_writes_nothing")
AFTER_REPLAY = one("tree_scenarios", "a_tree_exit_after_the_replay_ends_the_writes")
UNDER_HEAD = one("recovery", "a_member_that_exited_under_the_head_sends_nothing")
TAKEN_OUT = one("recovery", "a_member_a_rekey_took_out_is_told_its_exit")
AT_START = one("recovery", "a_start_after_an_exit_keeps_an_accepted_session")
WALK = one("recovery", "the_walk_to_an_exit_is_bounded_and_kept")
UNREAD = one("recovery", "a_walk_that_does_not_read_is_not_a_missing_member")
AT_HEAD = one("session", "exits_are_checked_at_the_head")

_EXIT = "        self.tree_exit_refused(s, &me.ua).await?;\n"
_LEAVE = "        self.exit_epoch(s, epoch_id).await?;\n        self.tree_signer_fits"
_REMOVE = "        let mut members: Vec<String> = members.iter()"

MUTANTS = [
    (
        "the-last-replayed-epoch-as-the-head",
        [
            (
                TREE,
                "let head = ids.len().saturating_sub(1) as u64;",
                "let head = r.epochs.last().map_or(0, |e| e.epoch);",
            )
        ],
        EVERY,
        "the head is the home's",
    ),
    (
        "the-tree-ended-state-left-out",
        [(TREE, "let ended = crate::ended::in_tree(r.end_epoch, &r.pin, ua);", "let ended: Option<Ended> = None;")],
        EVERY,
        " ended",
    ),
    (
        "the-reason-swapped",
        [
            (
                ENDED,
                "            1 => Some(ExitReason::Left),\n            _ => Some(ExitReason::Removed),",
                "            1 => Some(ExitReason::Removed),\n            _ => Some(ExitReason::Left),",
            )
        ],
        EVERY,
        " ended",
    ),
    (
        "the-first-epoch-out-as-the-last-in",
        [(ENDED, "(end.checked_sub(1)?, ", "(end, ")],
        EVERY,
        " ended",
    ),
    (
        "a-commit-by-an-ended-device",
        [(TREE, "        self.tree_exit_refused(s, &c.me.ua).await?;\n", "")],
        TREE_WRITES,
        "a refresh's plan",
    ),
    ("a-leave-by-an-ended-device", [(TREE, _EXIT + _LEAVE, _LEAVE)], TREE_WRITES, "leave before a replay"),
    ("a-removal-by-an-ended-device", [(TREE, _EXIT + _REMOVE, _REMOVE)], TREE_WRITES, "removal before a replay"),
    (
        "the-homes-gone-of-not-read",
        [(ENDED, 'ExitReason::of(num(at(&g, "kind"))?)', 'ExitReason::of(0 * num(at(&g, "kind"))?)')],
        TREE_WRITES,
        "leave before a replay",
    ),
    (
        "a-tree-send-not-held-to-the-home",
        [(MESSAGE, "            self.tree_exit_refused(s, &ua).await?;\n", "")],
        TREE_WRITES,
        "a send",
    ),
    (
        "the-heads-exits-left-out-of-the-replays-answer",
        [(ENDED, '        None => (pin.get("epoch")?.as_u64()?, kind("exits")?),\n', "        None => return None,\n")],
        EVERY,
        " ended",
    ),
    (
        "a-commits-remove-named-at-the-first-epoch-out",
        [(ENDED, "epoch = epoch.saturating_sub(1);", "")],
        TREE_WRITES,
        "before a replay",
    ),
    (
        "a-removals-record-named-one-epoch-early",
        [(ENDED, '"0") != true {', '"0") != true || epoch > 0 {')],
        TREE_WRITES,
        "before a replay",
    ),
    (
        "a-send-after-the-replay-not-held-to-the-home",
        [(MESSAGE, "            self.tree_exit_refused(s, &ua).await?;\n", "")],
        AFTER_REPLAY,
        "a send after the exit",
    ),
    (
        "a-commit-on-a-state-older-than-the-exit",
        [
            (
                TREE,
                "        self.tree_exit_refused(s, &c.me.ua).await?;\n",
                "        crate::ended::refuse(st.ended)?;\n",
            )
        ],
        AFTER_REPLAY,
        "after the exit",
    ),
    (
        "a-gone-authors-commit-carried-on",
        [
            (
                TREE,
                "        self.tree_exit_refused(s, author.ok_or(PqChatError::Internal)?)\n            .await?;\n",
                "        let _ = author;\n",
            )
        ],
        AFTER_REPLAY,
        "a piece after the exit",
    ),
    (
        "the-refusal-as-epoch-incomplete",
        [(TREE, "Some(x) => PqChatError::SessionEnded(x),", "Some(_) => PqChatError::EpochIncomplete,")],
        TREE_WRITES,
        "the head opened",
    ),
    (
        "a-read-refused-for-an-ended-device",
        [
            (
                TREE,
                "        let k = match (&e.k, e.state.as_str()) {",
                "        crate::ended::refuse(st.ended)?;\n        let k = match (&e.k, e.state.as_str()) {",
            )
        ],
        TREE_WRITES,
        "SessionEnded",
    ),
    (
        "the-heads-exits-not-read-at-the-open",
        [
            (
                CONSENT,
                "let ended = self.flat_ended(s, &ep.epoch, &ua).await?;",
                "let ended: Option<Ended> = None;",
            )
        ],
        UNDER_HEAD,
        "assertion",
    ),
    (
        "a-flat-send-not-held-to-the-heads-exits",
        [(MESSAGE, "crate::ended::refuse(self.flat_ended(s, &ep.epoch, &ua).await?)?;", "")],
        UNDER_HEAD,
        "assertion",
    ),
    (
        "the-heads-epoch-named-as-the-exits",
        [(ENDED, "            epoch: e.epoch,\n", "            epoch: head.epoch,\n")],
        TAKEN_OUT,
        "open",
    ),
    (
        "a-rekey-that-took-the-ua-out-not-a-removal",
        [(ENDED, "} else if e.id != head.id || self", "} else if self")],
        TAKEN_OUT,
        "open",
    ),
    (
        "a-rekey-after-the-exit-as-a-taken-slot",
        [
            (
                SESSION,
                "            return Err(self.ended_or(s, &ua, PqChatError::EpochTaken).await);",
                "            return Err(PqChatError::EpochTaken);",
            )
        ],
        TAKEN_OUT,
        "rekey",
    ),
    (
        "an-accepted-session-declined-at-the-start",
        [(RECOVERY, "if left && !self.is_accepted(sid).await? {", "if left {")],
        AT_START,
        "accepted here",
    ),
    (
        "a-left-session-never-accepted-not-declined",
        [(RECOVERY, "if left && !self.is_accepted(sid).await? {", "if false {")],
        AT_START,
        "never accepted there",
    ),
    (
        "a-walk-with-no-cap",
        [(ENDED, "if steps == EXIT_STEPS {", "if false {")],
        WALK,
        "records read",
    ),
    (
        "a-walk-not-kept",
        [
            (
                ENDED,
                "        if e.id != head.id {\n            self.walks()",
                "        if false {\n            self.walks()",
            )
        ],
        WALK,
        "ExitUnread",
    ),
    (
        "a-kept-end-taken-before-the-epochs-above-it",
        [(ENDED, "kept.take_if(|(from, _)| *from == e.id)", "kept.take()")],
        WALK,
        "ended at",
    ),
    (
        "a-record-not-read-as-never-a-member",
        [(ENDED, "            Err(x) if matches!(e, PqChatError::NotMember) => x,\n", "")],
        UNREAD,
        "ExitUnread",
    ),
    (
        "a-flat-exit-not-held-to-the-heads",
        [(SESSION, "        crate::ended::refuse(self.flat_ended(s, &h, ua).await?)?;\n", "")],
        AT_HEAD,
        "assertion",
    ),
]

if __name__ == "__main__":
    main("E1", MUTANTS, prefix="2026-12-30-session-ended")
