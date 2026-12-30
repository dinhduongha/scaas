# The cost of a chat message before the consent (SDK, `pqchat-core`, `scaas-tui`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-30). Not reviewed, nothing built or run. The code it touches is **UNAUDITED**.

**Goal:** the consent to pay gas per message, asked at a session's creation and at its acceptance
([CLI-PQC-0006](../../clients/pqchat-core.md#CLI-PQC-0006)), shows the cost of a message, or says in words that
this release has no figure for the chain, and asks either way.

**The rules (the authority):** [the SDK's row and the rule for bytes kept in state](../../clients/scaas-sdk.md#gas-bytes-kept);
[the cost of a message](../../clients/pqchat-core.md#message-cost). Both are controller calls of 2026-12-30 that the
owner may override. This plan states required properties and their tests; names of calls, types, tests and files
are the build's ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)).

**What it does not build:** no change to a send, to `ChainCostUnconfirmed` or to a relayed write; no message carried
by a gateway (only the six topic records are relayed today); no estimate where the row is absent; scaas-app's
screens.

**Read as facts** (2026-12-30, at `dev` `023a62f56`): the reference table has no row for `storeMessage` and says why;
the parser's per-byte bound is 1,000 whole gas; forge pins 46,744 regular and 674,730 state at a 64-B envelope,
52,144 and 8,410,410 at 5,100 B (`clients/scaas-sdk/gas/gas-8037-table.json`), a whole slope of 1,538 a byte; the
chat core's quote of a write is a method of its chain port, reached only with a session.

## Order

M1 and M2 (SDK) first, one after the other; M3 and M4 (`pqchat-core`) on the tree M2 leaves; M5 (the TUI) last, on
branch `scaas-tui` until that crate is in `dev` ([its plan](2026-12-28-scaas-tui-onto-dev.md)), then in `dev`. M5 can
be written against M3's answer of "none" before M2 lands: the words are shown today.

## Tasks

### M1: The gas table holds a kept byte's two parts (SDK)

- [ ] **Required:** points 1 to 4 of the SDK's rule. The format's version and every row that has no per-byte part
  stay as they are; a table of today still parses.
- [ ] **Tests, red first:** the rule's own list. **Mutants:** the rule's own list, through
  `scripts/mutant_guard.py`.
- [ ] **Shows it:** the SDK's suite and clippy at the default set, through `scripts/capped`.

### M2: The row of `storeMessage`, and the generator's check of the other rows (SDK, contracts' gas test)

- [ ] **Required:** point 5: a third pinned point at the largest envelope a client sends to a chain store, in
  forge's SDK gas test, old to new in the commit; the generator writes the row with both parts and its measured
  range. `storeMessage` is the only row whose bytes are kept today: the body rows stay as they are (no regular
  part, no measured range). The generator checks from the pins that the state gas of a row without a state part
  does not move with the length, and refuses the table if it does.
- [ ] **Tests:** the generator's pairing test; a body row whose pinned state gas differs between two lengths is
  refused with nothing written (control: the pins as they are write the table, the body rows unchanged); the
  reference table's quotes at the three points equal the pins. **Mutant:** the constant-state check removed.
- [ ] **Shows it:** `forge test` for the gas test's directory at the default set, isolated as `foundry.toml` sets it;
  the SDK's suite. No per-set run: no contract changes.

### M3: The cost of a message, with no session (`pqchat-core`)

- [ ] **Required:** points 1 to 3 and 6 of the chat core's rule. The call is on the crate's public surface and in
  its bindings' list, or named in the Rust-only list.
- [ ] **Tests, red first, and mutants:** the rule's own lists, on the crate's test world with a recorder on the
  chain port.

### M4: The consent records whether a figure was shown (`pqchat-core`)

- [ ] **Required:** point 4's second half: a consent given with no figure is asked again, once, at the session's
  next open after the call first gives a figure for its stores; a consent given with a figure is not; a stored
  consent of today reads as given with no figure.
- [ ] **Tests:** the three cases above, the last as the migration's test (nothing is live with value, so no
  compatibility beyond reading what a development device holds). **Mutant:** the old consent read as shown.
- [ ] **Required, the read of [the answer that stands](../../clients/pqchat-core.md#gas-answer-standing):** its five
  points, with the reason named in the answer and the read narrowed to confirmed stores; its tests and mutants as
  listed there. The read exists on branch `scaas-tui`; this task brings it to that text.

### M5: The creation and the acceptance show it (`scaas-tui`)

- [ ] **Required:** both creation forms and the acceptance draw, beside `pay gas per message`, the two sizes with
  their bytes and their cost in the chain's native unit for the payer picked, a sum where several chain stores are
  listed, or the words "no gas figure for this chain in this release" for a size without one; the question keeps no
  default and is asked either way; the review shows the answer and what was shown with it; the figures are read when
  the form opens or its payer changes, never on a timer; a session asked again (M4) says why.
- [ ] **Tests:** golden frames of the form with both figures, with one, with none; the answer typed with none shown
  is kept as "no figure shown"; a payer change reads again (control: no other key does). **Mutants:** the words
  drawn as a figure of 0; the question skipped when there is no figure; a default answer; the largest message's
  figure left out.
- [ ] **Shows it:** the TUI's suites; [CLI-TUI-0031](../../decisions/CLI-TUI-0031.md)'s Change of 2026-12-30 loses its
  "Open" sentence in the same commit.

## Round end

The CI matrix once on the final tree ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)); a `scaas-review` round by
reviewers who did not write it (SDK, client and cross-layer areas; cryptography: none touched, say so; adversarial:
a node that watches which requests the cost call makes, a gas table with hostile figures). Docs: the two rules'
status moves to BUILT with the code.
