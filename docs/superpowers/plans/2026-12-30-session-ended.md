# A session that ended for this device (`pqchat-core`, `scaas-tui`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-30). Not reviewed, nothing built or run. The code it touches is **UNAUDITED**.

**The rules (the authority):** [a tree session](../../clients/pqchat-core.md#session-ended) and
[a flat session](../../clients/pqchat-core.md#flat-session-ended) that ended for the device; controller calls of
2026-12-30, the owner may override. Names of types, tests and files are the build's
([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); `SessionEnded` is the rule's.

**What it does not build:** no change to a read, to "not followed" or to the compromise warning; no contract change;
scaas-app's screens.

## Tasks

### E1: The crate says that a session ended, and refuses its writes (`pqchat-core`)

- [ ] **First, the deciding test of the flat rule,** written before any fix and run as it is: its result is recorded
  in the commit (green: only the name and the epoch are added; red: the open and the send are held to the head's
  exits).
- [ ] **Required:** points 1 to 5 of the tree rule; the flat rule; `SessionEnded` in the crate's error list, its
  bindings and its message table's source; no new read keyed by anything a ciphertext gave.
- [ ] **Tests, red first, and mutants:** the two rules' own lists, on the crate's test world, the signing port
  counted; mutants through `scripts/mutant_guard.py`.
- [ ] **Shows it:** the crate's suite and clippy through `scripts/capped`; the tree scenarios on the local chain as
  the crate's plan runs them.

### E2: The TUI draws it and stops answering by itself (`scaas-tui`, after E1)

- [ ] **Required:** point 6: a session row and its pane say "ended for this device at epoch n: removed" or "left",
  from the crate's answer; reading stays, write, commit, refresh and leave are not offered; the TUI's own check of
  the head (its `EpochIncomplete` for this case) is removed, and
  [CLI-TUI-0031](../../decisions/CLI-TUI-0031.md)'s Change of 2026-12-30 points here.
- [ ] **Tests:** the row and the pane for a removed and for a left device (golden frames; control: a member at the
  head); the write keys do nothing on an ended row; the earlier messages are drawn. **Mutants:** the ended row
  drawn as current; a write offered on it.
- [ ] **Shows it:** the TUI's suites; its tree test on the local chain (`tree_session`) with the removed member.

## Round end

With the round these tasks run in: the CI matrix once on the final tree
([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)) and a `scaas-review` round by reviewers who did not write it.
