# A gone member posts no message in a flat PqChat session Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** T1 BUILT and T4's node test written on branch `flat-session-gone` (2027-01-01), not reviewed; T2 and T3 not started. The code it touches is **UNAUDITED**.

**The rules (the authority):** [the contract's](../../contracts/pqchat.md#gone-member-post) (owner 2027-01-01) and
[the client's](../../clients/pqchat-core.md#gone-member-post). Names of fields, types and tests are the build's
([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); `PqChatNotMember` and `NotMember` are the rules'.

**Constraints.** The contract task lands before the testnet's reset. No new entry, error, event or storage word:
the selector tables, the typehashes and the storage layout pins do not move, and a pin that does is a finding. No
gas or timing calibration: the gas rows are forge's isolated rows, old → new in the commit. T1 first; T2, T3 and T4
side by side after it.

## T1. Contract (L2)

- [x] **Required:** the rule's check in `PqChat.postMessage`, in every instance, after the member-list check and
  before the record's signature check; the second read only where the epoch has a removal; the interface's
  comment of `postMessage` says it.
- [x] **Tests and mutants:** as the rule lists them, in the messages suite; mutants through
  `scripts/mutant_guard.py`.
- [x] **Pins, old → new in the commit:** `PqChatGas.t.sol` "postMessage 2 members, 1,040 B ciphertext" 167,129 →
  169,248, and its warm-list row 167,141 → 169,260, a new row for an epoch with a removal (167,782 → 172,354);
  `PqChatSigGas.t.sol`'s message rows do not move (330,648, the calldata floor); `PqChat`'s
  row of `size-baseline/` 33,840 → 33,926 (a ratchet: the reason is this rule). `PqVault`'s rows do not move.
- [ ] **Shows it:** every forge directory at the default set through `scripts/capped`; the size gate; the other
  sets' set-sensitive tests and modules on CI.

## T2. `pqchat-core` (L5)

- [ ] **Required:** the client rule: the two flags read at home before a message is sealed for any store,
  `NotMember` with no counter taken and no signer call; a failed read refuses by its own error; no change in what
  a reader shows.
- [ ] **Tests and mutants:** as the rule lists them.
- [ ] **Shows it:** the crate's tests and clippy through `scripts/capped`.

## T3. `scaas-tui` (L7)

- [ ] **Required:** the screen's words of the client rule, for the member that is gone and for the others; the
  send line refuses by `NotMember`'s words before any review is opened.
- [ ] **Tests:** the pane's lines for a session whose own member left, was removed, and was added again; no review
  opened for a refused send.
- [ ] **Shows it:** the TUI's tests through `scripts/capped`.

## T4. Node and end to end

- [ ] **Required:** no node rule. One test that a gone member's `postMessage` job is refused at the lane's
  simulation with the contract's error as its reason, zero transactions sent; the operators' note is not needed
  (no job shape moves).
- [ ] **Shows it:** the node's tests touched and the chat e2e (`cargo test --test e2e -- --ignored`, the chat
  rows) through `scripts/capped`, on the local chain only.
