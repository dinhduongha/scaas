# Gas-fee accounts, and the chat's two chains, in the terminal client: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-28). Not reviewed. The spec is SPECIFIED, nothing built.

**Goal:** in `clients/scaas-tui`, the two lists of gas-fee accounts with the payer field's order (Part A), and the
two chain fields of a chat session with their store entries (Part B); for scaas-app, which is another repository,
the list its view-model contract carries (Part C).

**What it does not build:** nothing below the client layer (the spec's §6: a list shared by two clients, a payer
field for a family that has none, a payer for each store, a `PqChatStore` on a public chain); no SDK or chat-core
change; no contract or node change.

**Spec (the authority):** [gas-fee accounts and the chat's chains](../specs/2026-12-27-gas-fee-accounts-chat-chains.md),
with [CLI-TUI-0033](../../decisions/CLI-TUI-0033.md), [CLI-TUI-0034](../../decisions/CLI-TUI-0034.md),
[CLI-PQC-0033](../../decisions/CLI-PQC-0033.md), [CLI-PQC-0034](../../decisions/CLI-PQC-0034.md). This plan adds
no rule and no rule id. "§3.n" and "§4.n" below are the spec's numbered properties; its §5 holds the tests.

**Tech stack:** Rust 1.100.1, the TUI's pins; Python 3 stdlib (the mutant runner).

**Branches:** `tui-gas-fee-accounts` (Part A), `tui-chat-chains` (Part B), each from `dev` once `clients/scaas-tui`
is in it ([its plan](2026-12-28-scaas-tui-onto-dev.md)). Commits local, by explicit path; no push and no merge by
an agent.

## What it stands on

Read on 2026-12-28 at branch `scaas-tui` `b5c5c1fa3`; nothing run.

| Part of the TUI | State on the branch | Used by |
|---|---|---|
| The payer field: the open seed's native EVM accounts and its EVM imports, each with its balance on the write's chain; the default the first above 0; a changed payer a new review | built ([CLI-TUI-0013](../../clients/scaas-tui.md#CLI-TUI-0013)) | Part A orders it; Part B builds it for a chain |
| The TUI's own files: bounded, unknown fields refused, a refusal that names no value | built | Part A's lists |
| A user profile in the TUI (Task T15 of the user profiles' plan) | **not built**, and in no task of the TUI's plan | Part A's §3.4 "apart for each user profile" |
| The chat's create form: members, name, topic; a session at the chain's newest `PqChat` instance; the count of chain stores a message pays | built | Part B adds the two chain fields |
| The chat core's `chain` and `chainstore` entries, on a chain other than the session's | in `dev` | Part B |

**Waits for:** `clients/scaas-tui` in `dev` (both parts). Neither part waits for the PQZ pool's L6 or for the
second auditor. Part B's Task B4 runs on two local chains and needs no public chain.

**§3.4 before T15** (a controller call; the owner may override): Part A is built with the lists in the TUI's own
configuration, keyed by the user profile where there is one and by the one implicit user where there is none; when
T15 lands, the key it gives is used and nothing moves into the profile's settings or its export. Part A does not
wait for T15.

## Global constraints

- AGENTS.md in full; heavy commands through `scripts/capped`, foreground.
- **None named, nothing changes** (§3.1): every task of Part A keeps a recorded run without any list equal, frame
  for frame and request for request.
- **Gas only** (§3.6): no task touches what is signed for the subject.
- **The client never fills a confirmation and never moves a payer by itself** (§3.7, §3.9).
- **No warning, question or step of its own for a test chain** (§4.5), and no line that names a balance when a
  chain is chosen (§4.6).
- Red first; each negative with its positive control. One mutant runner a part through `scripts/mutant_guard.py`;
  the spec's §5 names the mutants, each assigned to a task below.
- Plans state properties, not signatures: file, key, field and test names are the build's.
- Gates per task: the TUI's suites in its default cell and the cells the task touches, clippy, the golden frames
  it moves (old → new in the commit), `docs_check.py check` and `paths`; the matrix once at each part's end on CI.

## Part A: gas-fee accounts

### Task A1: The two lists in the TUI's configuration (§3.2, §3.3, §3.4)

**Required properties:** a family's list and a chain's own list, each an ordered list of the SDK's key references
and nothing else; the chain's list replaces the family's on that chain and an empty one means none there; a chain
profile added after the family's list was written takes it; the file is read as the TUI's other files are (bounded,
unknown fields refused, a refusal that names no value from it); the lists are in no export and no log.
**Tests:** the spec's §5 rows §3.2 and the last clause of §3.3. **Mutants:** a family's list applied where the
chain's list is empty; a family's list not applied to a chain added later; a field beside the key reference
accepted.

### Task A2: The screen that edits them (§3.3)

**Required properties:** entries are picked from the keystore's native and imported keys of the family; an address
without a key cannot be entered; an entry whose key cannot be opened now is listed, marked and cannot be chosen as
payer; reordering and removal are the user's acts; the screen shows no secret. **Tests:** §5 row §3.3. **Mutants:**
a typed address accepted; a locked entry offered as the default.

### Task A3: The payer field's order (§3.1, §3.5, §3.8)

**Required properties:** the listed accounts lead in the list's order and the accounts the field offered before
follow; the field's rules stand over that order (the default the first above 0, a balance not read drawn as not
read and never as 0, any row pickable for one write); with no list the field equals the recorded run; the forms
that have no payer field (a send of the chain's coin, a call to an outside token) gain none. **Tests:** §5 rows
§3.1, §3.5, §3.8. **Mutants:** a balance not read taken as 0 for the default; a listed account at 0 chosen; a
payer field drawn on the native send.

### Task A4: One payer an operation; the pools (§3.6, §3.7, §3.9)

**Required properties:** the same operation prepared with a list and without one has the same digest and token
fee, and the path asked of the SDK is `Auto` in both; a quote refused for the payer leaves the payer chosen and
shows the code; a resend's quote names the row's payer unless the user picks another there; a pool withdrawal asks
the gateway first whatever the lists hold, and self-relayed without the user's confirmation of the link it is the
SDK's `ConfirmationMissing`; the quote's line that the payer is linked on chain to the subject is drawn for a
listed payer as for any. **Tests:** §5 rows §3.6, §3.7, §3.9 (the pool's row runs once the pool's screens exist:
until then over the SDK's withdraw request alone). **Mutants:** the default moved to the next account after a
refused quote; the payer changed on a resend; a list that sets the path to `SelfRelay`; the link's confirmation
set by the client.

### Task A5: The local end-to-end, the docs, the part's end

**Required properties:** on anvil: two listed accounts, the first at balance 0: a registry write and a token
transfer are paid by the second and the subject's signed bytes equal those of a run without lists. `scaas-tui.md`
to BUILT only where code and tests are. The part's matrix on CI, then a `scaas-review` round by readers who did
not write it (the client layer; a cross-layer area TUI ↔ SDK paths; a cryptography area: that nothing signed
moved; an adversarial area: a hostile configuration file, a payer that links the user on a pool withdrawal).

## Part B: the chat's two chains

### Task B1: Two chain fields (§4.1, §4.2)

**Required properties:** the create form has the session's chain and the messages' chain; the second shows the
first and follows it until the user sets it; untouched, the session lists one `chain` entry naming its own `PqChat`
instance; the same form serves a rekey that changes the store; a Matrix room stays the user's addition and its
read order is not changed. **Tests:** §5 row §4.1, §4.2. **Mutants:** the default store on another chain than the
session's; the messages' field not following a changed session chain.

### Task B2: Another chain for the messages (§4.3, §4.4)

**Required properties:** another chain gives a `chainstore` entry at the address that chain's release data pins,
or a `chain` entry for an instance the user names; a chain with neither is absent from the field; the two are the
only chain stores the client lists. **Tests:** §5 row §4.3; the field over a chain with no pinned store.
**Mutants:** a chain with no store offered; an address typed by the user taken for the pinned one.

### Task B3: A test chain as any other; the payer by the write's chain (§4.5, §4.6, §4.7)

**Required properties:** the screens of a creation on a test chain equal those on another chain, line for line but
for the chain's name; no line names a balance or a lack of coin; the consent to a chain store's spend with its
figure a message stays as it is; a session write's payer field is built for the session's chain and a message
write's for the messages' chain (with Part A's lists where Part A is in; without it, the field as it is); a send
has one payer. **Tests:** §5 rows §4.5, §4.6 and §4.7. **Mutants:** a confirmation step added for a `-testnet`
chain; a store write's payer taken from the session's chain.

### Task B4: Two local chains, the docs, the part's end

**Required properties:** the spec's last §5 row on two local chains, the session on one and the store on the
other: send, read, restore from the recovery phrase, replace the store by a rekey. `scaas-tui.md` and
`pqchat-core.md` to BUILT only where code and tests are. The part's matrix on CI, then a `scaas-review` round
(the client layer; a cross-layer area TUI ↔ chat core ↔ `PqChatStore`; a cryptography area: that the store's
chain is trusted for nothing; an adversarial area: a store chain that drops, reorders or replays envelopes).

## Part C: the list for scaas-app's view-model contract

For that repository's contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)); each item is a property of the
spec read for a contract.

1. Two lists of key references, a family's and a chain's own, in the client's own configuration, for each user
   profile; no secret, in no export, not in the profile's settings (§3.2 to §3.4).
2. The payer field's rows in the spec's order, each with its balance as read, not read, or failed by its code; an
   entry that cannot be opened carried as marked and not selectable (§3.3, §3.5).
3. The payer as part of the quote; "payer changed" invalidates the review; no action that moves a payer without
   the user (§3.7).
4. No payer field on the forms of §3.8.
5. A pool withdrawal's path: the gateway first; the link's confirmation only as the user's input (§3.9).
6. A chat creation's two chain fields, the second following the first until set; the store entries of §4.2 and
   §4.3 and no other chain store (§4.1 to §4.4).
7. No field, step or text that differs for a test chain, and none that names a balance at the choice of a chain
   (§4.5, §4.6).
8. A write's payer field built for the write's own chain (§4.7).

## Order

A1 → A2 → A3 → A4 → A5. B1 → B2 → B3 → B4. The two parts are independent; where both are in, B3's payer field
reads A's lists. Part C is written here and waits only for its review.

## Open points for the owner

1. **§3.4 before the TUI has user profiles.** Planned: the lists are keyed by the one implicit user until T15, then
   by the profile. The other reading: Part A waits for T15.
2. **A `PqChatStore` on a public chain** is in no plan (the spec's §6). Until one is deployed and pinned, "another
   chain for the messages" is usable with an instance the user names, or on local chains.
