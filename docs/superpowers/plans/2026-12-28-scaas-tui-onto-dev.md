# `scaas-tui` onto `dev` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** S1 (`aa7e6ff56`) and S2 (`5f1476289`) done, S3 to S5 done, S6 done (`tui-b3-tokens` green at `79bc152cf`, once `dev` had measured `mtxRevokeRole`'s gas row on a holder), S7's docs done; S8 built, its suites green (`63efb8450`), its mutants not run yet (2026-12-31). Not reviewed. Written by reading: branch `scaas-tui` at `b5c5c1fa3`
(2026-11-30) and `dev` at `17739fc16`; a trial merge was computed with `git merge-tree` and nothing was built or
run. A statement below about what compiles is therefore a reading, and step S3 is where it is tested. The code
this plan moves is **UNAUDITED**. Where it stands among the other L7 work: [the order of L7](2026-12-28-l7-order.md).

**Goal:** `clients/scaas-tui` is in `dev`, built against the SDK, the app cores and the user profiles as they are
there, with every gate it had on its branch green again and its open tasks named. There is **one TUI**: every later
L7 plan (the pools, the taxed payment, the gas-fee accounts) starts from `dev` after this one and adds to that
crate; none builds a screen on a copy of it or on the branch.

**What it does not build:** no new screen but one: the registration's review, which `dev`'s SDK puts before the
signature (§2, S3). The pools' screens, the taxed payment's, the gas-fee accounts' and the
chat's chain fields are their own plans, after this one.

**Tech stack:** Rust 1.100.1 (the root `rust-toolchain.toml`), ratatui and crossterm at the TUI's pins, Python 3
stdlib (the docs scripts, the mutant runners), Docker with Synapse and `anvil` for the local gates only.

**Rules read with it:** [scaas-tui.md](../../clients/scaas-tui.md) (CLI-TUI-0001 to CLI-TUI-0019), the TUI's
[spec](../specs/2026-11-17-scaas-tui.md) and [plan](2026-11-17-scaas-tui.md) (T0 to T14),
[CLI-UPR-0001](../../decisions/CLI-UPR-0001.md), [CLI-UPR-0002](../../decisions/CLI-UPR-0002.md),
[CLI-UPR-0016](../../decisions/CLI-UPR-0016.md), [CLI-UPR-0029](../../decisions/CLI-UPR-0029.md) (the user profile
in a client), [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (dependencies),
[ARCH-POS-0032](../../decisions/ARCH-POS-0032.md) (the round's matrix on CI),
[ARCH-POS-0023](../../decisions/ARCH-POS-0023.md) (mutants).

## 1. What the branch holds (read 2026-12-28)

| Fact | Value |
|---|---|
| Tip | `b5c5c1fa3`, 2026-11-30, pushed (`origin/scaas-tui`) |
| Merge base with `dev` | `0db2bc1e0` (2026-11-30); 141 commits ahead, 8 of them merges (of `dev`, `deps-bump`, `pqchat-core-confirm`); 4,749 behind |
| The crate | `clients/scaas-tui`: about 41,000 lines of Rust in `src/` and `tests/`, 103 golden frames, 25 mutant runners with their records, a gate runner and its summary under `runs/` |
| Outside the crate | 21 files: two CI files; `clients/scaas-sdk/src/vault/{mod,seeds,tests}.rs` and `tests/binding.rs` (the read of a seed's imported keys, which the payer list draws: on the branch only); `clients/pqchat-core/src/{recovery,tree}.rs` with three test files (a tree session listed; the call that builds an Add); eight docs; two scripts |
| Features | default `zether`, `pqz`, `pqz-set-n2304-kmax4096`, `dex`; `admin`, `pqvault`, `pqchat`, `dev-chain-profiles`, `test-hooks` opt-in |
| Last gate rows | `tui-test` 343 passed; `tui-min` 142; `tui-vault` 192; `tui-chat` 211; `tui-pty` 13; `tui-e2e` 1 with its confidential step **not run** (no Zether or PQZ token in the pay fixture); `tui-e2e-vault` 1; `tui-b3-chain` 2; `tui-b3-tokens` 1; `tui-group` 1; **`tui-tree-chain` red** (`GasAboveTxCap` at the first PqChat write on anvil 1.9.0) |

**The tasks of the TUI's plan:**

| Task | State on the branch | Left |
|---|---|---|
| T0 to T11 | done, each with its mutants record and gate rows | the e2e's confidential step (S6) |
| T12 docs and summary | done for T0 to T11 and again after T14's parts | again after this merge (S7), in the split register and with four-digit ids |
| T13 closing review | not done (the controller's) | S10 |
| T14 part A, the vault | done | nothing |
| T14 part C, public topics | done | nothing |
| T14 part B1, the Matrix client | done | nothing |
| T14 part B2, sessions of `groupMode` 0 | done | nothing |
| T14 part B2c, tree sessions (`groupMode` 1) | built with its App-level tests; its anvil test `tree_session` red as above | S6: expected green on the merged tree, since the SDK's regular-gas limit is in `dev` (`Limits` has `max_regular_gas`); a red there is a finding |
| T14 B3a, the multi-PTY harness | done, no node gateway in it | the gateway fixture with the first slice that relays (S9) |
| T14 B3, the acceptance the owner ruled on 2026-11-28 | built: the seed lifecycle, the node list with a chain switch, a PQ UA's registration, a Normal token's admin and holder sides | S9: activity, relay, Matrix across instances, profiles, the DEX, the vault and the topics, confidential balances |
| T15, the user profile | not in the TUI's plan; named in the code (`matrix_store_key_temporary`, `MemoryStore` "until T15") and in [the user profiles' plan](2026-11-27-user-profiles.md), wave 2 | S8 |

## 2. What changed under it since (read, not built)

Of the SDK, app-core and profile types and calls the crate names, compared by definition between the two trees:

| Interface | Change in `dev` | What the TUI does with it today |
|---|---|---|
| `Limits` | `max_gas` is optional; `max_regular_gas`, `pool_valid_blocks` and `verdict_margin_secs` are new | sets `max_gas` from its caps and draws it on the quote and the settings screen ([CLI-TUI-0012](../../clients/scaas-tui.md#CLI-TUI-0012)) |
| `Event` | new: a Zether pool note changed, a PQZ pool note changed, the profile's keychain item is stale | matches the variants it knows |
| `ChainProfile` | new fields: the PQZ signers, the Zether pool's release row | compiles in `chain-profiles/release.json` under a pinned SHA-256 ([CLI-TUI-0011](../../clients/scaas-tui.md#CLI-TUI-0011)) |
| `GasBase` | two new optional fields | passes the gas rows of the chain profile |
| `ZetherTransfer`, `PqzTransfer` | the sender's auditor choice and its check on Zether; the rebuild word on both | builds both from its forms |
| `WrapOrder` | whether the underlying fee is on top | builds it from its form |
| `RegistryWrite` | one private field | reads its public fields |
| `prepare_register` | takes the registration as `review_register` returned it, reviewed; no longer the request itself ([CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009), its Change of 2026-12-13). **A change of flow, not of a name** | prepares from the form's request, with no review of the SDK's before it |
| `quote_registry_write` | answers a quote or none; none where what the write stores is on chain already (CLI-SDK-0030's Change of 2026-12-13): there is no transaction to send | takes a quote as always present |
| `SdkError` | new codes: the pools', the taxed payments', the profile's and what else landed since 2026-11-30 | its table has one message a code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005)), over the codes of 2026-11-30 |
| The SDK's entry table (`ua-rs`) | new rows: the taxed payments, both pools, the public wraps and what else landed since 2026-11-30 | `review_complete_both_ways` asserts that every row is offered or named with why not |
| The SDK's features | new: `zether-anon`, `user-profile`, `arweave`, `substrate`, the bindings' | `feature_tree` holds the TUI's tree to a list |
| `Vault::imported_keys`, `ImportedRow` | **on the branch only** | the payer list's imported keys ([CLI-TUI-0013](../../clients/scaas-tui.md#CLI-TUI-0013)) |
| `pqchat-core` | 24 source files changed (652 lines added); the session's stores can sit on another chain ([CLI-PQC-0033](../../decisions/CLI-PQC-0033.md)) | the types the TUI names are unchanged by definition; `recovery.rs` conflicts with the branch's own edit |
| `pqvault-core`, `scaas-matrix`, `scaas-rpc` | small changes; the types the TUI names are unchanged by definition | — |
| The user profile | built in the SDK (`user-profile`, `scaas-profile`) and used by the CLI | the TUI opens none (T15) |
| The toolchain and pins | Rust 1.100.1, the SDK on alloy 2.6 | `rust-version = "1.97.1"`, a dev-dependency on alloy `~1.6`, its own `Cargo.lock` |
| Rule ids and the register | four digits; one file per entry under `docs/decisions/` | two digits; entries `CLI-TUI-31` and `CLI-TUI-32` and many Change lines inline in `docs/decisions.md` |

**Corrected in S3 (2026-12-30), from the merged tree** (`dev` at `79bb4c000`, then the SDK's client calls `c1a8b67d9`):

- The dev-dependency on alloy is `~2.8`, `dev`'s own pin by then, not `~2.6`.
- The SDK's features `zether-anon` and `user-profile` do enter the TUI's tree: the first as a TUI feature of the same
  name, in the default set (§7, 3 as ruled again), the second with S8.
- `chain-profiles/release.json` holds no chain profile yet, so the new fields change no byte of it and its pinned SHA-256
  does not move.
- The underlying fee on top is asked for by the four wallet wraps too (wrap, wrap leg, add reserve, wrap to a UA), not only
  by `WrapOrder`: one field, "fee on top", typed yes or no, no default.
- The build's `Limits` states no gas cap of its own: a cap in `tui.toml` is taken whatever its value, and the SDK takes
  the lower of the two where both exist.
- The SDK's admin list has 12 entries more and two optional fields (`UARecordOrder`'s document hash, `UACreateToken`'s
  pool). The TUI's table is a copy of that list by CLI-TUI-0002's Change (Q-T4 (a), its test both ways), so it follows it:
  rows of one table under `admin`, no screen. S4's "none is offered by this plan" is read for the other rows.
- A crate new to the TUI's lock: `clients/scaas-qr`, from the SDK's client calls.

Unchanged by definition, among those the crate names: `SdkConfig`, `OpState`, `ReviewField`, `SubmitPath`,
`SubmitQuote`, `KeyRef`, `GasRows`, `AccountInfo`, `RegistrationGas`, `SeedInfo`, the wallet's balance and token
types, the shield, unshield, roll-over and balance requests of both families, the DEX's trade and cancel orders,
the app-core call types, the chat core's and the vault core's types. A type that kept its fields can still have
changed its meaning; S3 and S4 test that, this table does not.

## 3. Merge `dev` into the branch; do not replay its commits

**Decided: one merge of `dev` into `scaas-tui`, then the repair as commits on the branch, then the branch into
`dev` by a merge commit on the owner's word.** Reasons:

1. **The branch's records name its commits.** The gate summary's rows (`step | commit | rc | counts`), the 25
   mutants records, the plan's status and the register's statuses cite SHAs of the branch. A replay gives every
   commit a new SHA and leaves each of those records pointing at nothing.
2. **The branch is pushed.** A replay rewrites pushed history, which needs the owner's word and gains nothing here.
3. **Its history is not a line.** Eight merges lie in it; a replay either flattens them or repeats them.
4. **The drift is met once.** The trial merge conflicts in 13 files, seven of them docs, and in one hunk in each of
   the six code and CI files. A replay meets the changed SDK at each of 133 commits.
5. **The register's script is made for it:** `scripts/decisions_split.py` is run on a branch's own tree before it
   merges `dev`, so that an entry of the branch lands in its own file.

A controller call; the owner may override.

## 4. Global constraints

- AGENTS.md in full. Work in the branch's own worktree; `scripts/vendor.sh link <main checkout> core kat research`,
  then `check`.
- Heavy commands through `scripts/capped`, foreground, one gate a call; Docker with `--memory` and limited jobs.
- **The pins follow the repository's; no version is raised without the owner's word** (controller call 2026-12-28).
  Where `dev` pins a crate newer than the branch does, the TUI takes `dev`'s, as read on 2026-12-28:
  `rust-version` 1.97.1 → 1.100.1; `alloy` `~1.6` → `~2.6` (a dev-dependency); `toml` 0.9 → 1.2; `base64` 0.22 →
  0.23. S3 reads the list again and corrects it here. A crate only the TUI names (ratatui `=0.30.2`, crossterm
  `=0.29.0`, vt100 `=0.18.1`, vte `=0.15.0`, rustix, unicode-width, icu_properties) keeps the branch's pin; one that
  [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) calls behind is reported and waits for the owner.
- **A call renamed in the SDK is renamed in the TUI, never wrapped** (the TUI plan's own rule). A field the SDK
  added is filled from what the user chose on a form or left at the SDK's stated default; the TUI computes no
  value for it. Where neither exists the form's entry is not offered and is named in `review_complete_both_ways`
  with its reason.
- **No pin, bound, golden frame or test is edited to go green.** A golden frame that moves is named old → new in
  its commit with the SDK change that moved it.
- A mutant runner is only `check`ed locally (its anchors still load); CI runs the mutants.
- Commits local, staged by explicit path, `git commit --only -- <paths>` after `git diff --cached --name-only`; no
  push and no merge into `dev` by an agent.

## 5. Steps, smallest first

Each step ends with the check that shows it; a step whose check is red stops the plan there.

### S1: The register and the ids, on the branch's own tree

- [ ] With `dev`'s copies of `scripts/id_pad.py` and `scripts/decisions_split.py`, run on the branch's tree: ids to
  four digits, each entry of the branch (`CLI-TUI-0031`, `CLI-TUI-0032`, the Change lines under the entries it
  touched) into its own file.
- [ ] **Shows it:** `id_pad.py --check` and `decisions_split.py --check` exit 0 on the branch's tree; `git diff
  --stat` touches docs and comments only. Commit.

### S2: The merge

- [ ] Merge `dev` into `scaas-tui`. The 13 conflicted files, each by its rule:

| File | Rule |
|---|---|
| `docs/clients/scaas-tui.md` (11 hunks) | a rule's text is `dev`'s wherever `dev` changed it after 2026-11-30 (the Change of 2026-12-13 to CLI-TUI-0009; the links to CLI-TUI-0033 and CLI-TUI-0034); status tags and their evidence are the branch's |
| `docs/decisions.md` | the index is regenerated by `decisions_split.py`; no entry body stays in it |
| `docs/superpowers/specs/2026-11-17-scaas-tui.md`, `docs/superpowers/plans/2026-11-17-scaas-tui.md` | the branch's status and task text, `dev`'s ids and links |
| `docs/clients/scaas-sdk.md`, `docs/clients/pqchat-core.md`, `docs/audit/prompts/prompt-scaas-tui.md` | both sides' additions kept |
| `clients/scaas-sdk/src/vault/seeds.rs`, `clients/scaas-sdk/tests/binding.rs` | both: the branch's read of the imported keys beside `dev`'s key lock; the read is named in the bindings' list as the SDK's rule for a call asks ([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) |
| `clients/pqchat-core/src/recovery.rs`, `clients/pqchat-core/tests/common/chain.rs` | both, read hunk by hunk: the branch's listing of a tree session over `dev`'s reader |
| `.github/workflows/ci.yml`, `.github/ci_changes.py` | `dev`'s structure, with the TUI's job and its change filter as the branch has them |

- [ ] **Shows it:** no conflict marker in the tree; `python3 scripts/docs_check.py check` and `paths`;
  `scripts/decisions_split.py --check`; `scripts/chain_profile_rename_check.py`; `scripts/format.sh --check` over
  every language. Nothing is built in this step. Commit the merge.

### S3: It compiles

- [ ] The manifest: the toolchain's version, the dev-dependencies at the versions the SDK takes on `dev`, the lock
  file made again from `dev`'s pins.
- [ ] §2's rows, one commit each where they are apart: the caps over an optional `max_gas` and the new
  `max_regular_gas`, both drawn on the quote and the settings screen with the build's values (CLI-TUI-0012: lowered,
  never raised); the new events matched by name (a pool note's change redraws nothing until the pools' screens
  exist, and starts no request: [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4)); the stale keychain item
  as S8 gives it, until then by its code; the chain profiles' file with the new fields and **its pin old → new**;
  the forms' new fields as §4 says.
- [ ] **The registration, review first** (CLI-TUI-0009's Change of 2026-12-13; its own commit): the form's request
  goes to `review_register`; every write of that review is drawn with its rows and its quote before confirm is
  live; after confirm the device signs `prepare_register` of the reviewed value and of nothing else; each write is
  then quoted and confirmed on its own; a cancel or an error after the signatures returns to the review with the
  signatures made, the writes sent as their rows, and "signed on this device, not sent" for the writes dropped. The
  old flow is not wrapped (§4). A write for which `quote_registry_write` answers no quote is drawn as stored
  already, with no transaction and no confirm of its own, never as a quote of 0. Tests, red first: every line drawn before confirm; the signed value is the
  reviewed one (`PreparedUnknown` for another, drawn by its code); the third outcome's frame after a cancel between
  two writes; "nothing was signed" only where the writes carried no signature; a write stored meanwhile. Mutants:
  prepared before the review's confirm; "nothing was signed" drawn after signatures; a write stored meanwhile drawn as
  a quote of 0 and sent.
- [ ] **Shows it:** `cargo check --locked` in each cell (the smallest, the default, `pqvault`, `pqchat`, `admin`),
  then `cargo clippy --locked --all-targets -- -D warnings` in the same cells.

### S4: Its own suites

- [ ] `review_complete_both_ways`: every entry row that `dev` added is assigned, either to the plan that will
  offer it (the pools' L7 plans, the taxed payment's client plan) or "not offered" with its reason; none is left
  unassigned. This plan offers the admin entries only: the admin table follows the SDK's list
  ([CLI-TUI-0002](../../decisions/CLI-TUI-0002.md), its Change of 2026-12-30, held by its test), so the twelve
  entries that came with `dev` each have a form under `admin`, with no new screen. No other new entry is offered
  by this plan.
- [ ] The error table: every code `dev`'s `SdkError` holds has its message, and the table holds no code the SDK
  lacks (the TUI's own test of CLI-TUI-0005, both ways).
- [ ] `feature_tree`: the SDK's new features are in the TUI's tree only where a TUI feature passes them; this plan
  passes `zether-anon` (default, §7) and, with S8, `user-profile`.
- [ ] The golden frames, the PTY tests, the secret scans.
- [ ] **Shows it:** the gate runner's rows `tui-test`, `tui-min`, `tui-vault`, `tui-chat`, `tui-features`,
  `tui-pty`, `tui-deny`, `sdk-test` (the SDK's own suite with the imported keys' read in it) and
  `pqchat-core`'s suite, each green, with counts not below §1's unless a commit says which test went and why.

### S5: The mutant runners load

- [ ] Each of the 25 runners' `check` on the merged tree: an anchor that moved is corrected in the runner, with
  the record's note; a mutant whose target is gone is named in the summary, not dropped silently.
- [ ] **Shows it:** `mutants-check` green. The mutants themselves run on CI (S7).

### S6: The local chain gates

- [ ] `tui-e2e`, `tui-e2e-vault`, `tui-b3-chain`, `tui-b3-tokens`, `tui-tree-chain`, `tui-group`, each alone (ask
  the owner before a run if other sessions are busy; no timing is read from them).
- [ ] The e2e's confidential step: with a Zether and a PQZ token in the pay fixture it runs; without, its `not
  run` row stays and says why.
- [ ] **Shows it:** the rows in the summary; `tui-tree-chain` green, or red with its refusal as a finding for the
  controller.

### S7: CI and the docs

- [ ] T12 again: [scaas-tui.md](../../clients/scaas-tui.md)'s tags to BUILT only where code and tests are, with
  commits; the register's entries; the plan's status; `docs/superpowers/specs/features.toml`'s row, then
  `scripts/features_table.py`.
- [ ] After the owner's word to push (the secret scan of the outgoing diff first, `runs/` and the golden frames
  included, the hits read, then the push by explicit SHA): `gh workflow run ci.yml --ref scaas-tui -f full=ci-full`.
- [ ] **Shows it:** the run's conclusion `success` at the branch's head; the mutants' job with every mutant killed.

### S8: T15, the user profile

- [ ] **Required properties** ([CLI-UPR-0002](../../decisions/CLI-UPR-0002.md),
  [CLI-UPR-0016](../../decisions/CLI-UPR-0016.md), [CLI-UPR-0029](../../decisions/CLI-UPR-0029.md)): the TUI opens
  a user profile through the SDK's one surface, by name, a hidden one only through a prompt without echo, its name
  never drawn; a locked profile leaves no view model holding what a seed's lock clears; the chat core's store and
  the Matrix store key are the profile's sealed items, and the temporary store key and the in-memory store that
  the code marks "until T15" are gone; the chat client's close is registered with the profile's lock; a switch
  locks, then opens.
- [ ] **Tests:** a session accepted before a restart is still accepted after it (today it is pending again); the
  hidden profile's name in no frame, byte stream or log; the removed temporary key absent from the binary's
  strings; the secret scans extended with the profile passphrase as a canary. Mutants: the name drawn; the store
  left in memory; the lock not reaching the chat client.
- [ ] **Shows it:** the suites of S4 and the new tests green.

### S9: The rest of the acceptance (B3)

- [ ] One slice a commit, on anvil and Synapse through the multi-PTY harness: the activity list; a relayed write
  through a node gateway (the fixture B3a left out); Matrix between two instances; profiles (after S8); the DEX
  with a chain switch; the vault and the topics; the confidential balances of both families, Zether and PQZ each
  on its own view.
- [ ] **Shows it:** a gate row for each slice; a slice that cannot run writes its own `not run` row with the
  reason.

**The slices** (written 2026-12-30 by reading; nothing of them is built or run). The numbers in brackets are the owner's items
of [CLI-TUI-0032](../../decisions/CLI-TUI-0032.md). Each slice is one ignored test of `tests/group.rs`, its byte streams scanned
by `scanned` with the user profile's passphrase as one more canary, and has its positive control in the same test.

| Slice, gate | What it proves | What it stands on |
|---|---|---|
| `b3_activity` (3), `tui-b3-activity` | a pay reaches `Landed` (the control); one held from its block until the chain's time is past `valid until` reaches `Expired`; one whose balance is taken between the simulation and the block fails, drawn by its state | `World::chain`; anvil with automine off for the two held ones. The contract's error name is not on the operation (CLI-TUI-0032 Change (i)): the state is what can be shown |
| `b3_relay` (5), `tui-b3-relay` | path `gateway`: the pay lands and its sender on the chain is the node's lane, not the payer (the control: the same pay by `self-relay`); the node stopped: a relayed write answers the SDK's `EndpointAllFailed` (seen with the real node, `9bec68395`; `RelayUnavailable` is pqchat-core's answer where a port or a chain has no gateway at all, not where one is named and does not answer) and the payer's path is offered | **new fixture:** the `scaas-node` binary, built in the gate's step before the test and named by an environment variable, its gateway on a loopback port, its lane key funded by the fixture; stopped on drop |
| `b3_matrix` (6), `tui-b3-matrix` | a direct encrypted room between two instances, a text each way, the SAS verification, the recovery key on a second device; the texts in no stream but the two of the room | `World::start(2)`; **two missing actions:** a direct room and a verification request (`scaas-matrix` has `create_direct` and `request_verification`, the TUI calls neither) |
| `b3_profiles` (7), `tui-b3-user-profiles` | two visible user profiles and a hidden one opened in turn by a switch; after each switch no row of the one before; the Matrix client closed by the switch; an accepted session still accepted after a restart; the hidden name in no stream | S8; the user profiles made by the fixture through the SDK. **No action of the TUI** creates, exports or imports a user profile |
| `b3_dex` (8), `tui-b3-dex` | an order placed and cancelled, the chain profile switched while it is open and back, the order still listed | `b3_relay`'s node with its venue, a DEX and two tokens on the world's chain |
| `b3_vault` (10), `tui-b3-vault` | a vault shared by A, accepted by B, an item of A read by B, B removed: a later item not read by B | `tests/e2e_vault.rs`'s deploy and vault fixture, for two instances |
| `b3_topics` (10), `tui-b3-topics` | a topic of A with B a writer and C a reader: posts of A and B read by C; C's post refused, nothing of it on the chain | `World::chain(3)`; the posts through `b3_relay`'s node |
| `b3_zether` (11), `tui-b3-zether` | A shields, transfers to B, B rolls over and unshields; the decrypted amount in its holder's stream only | anvil deployed with `DEPLOY_ZETHER`; the reference gas rows, which now hold the Zether token's calls (`tui-e2e`'s step 4 says none does: to be read again there) |
| `b3_pqz` (11), `tui-b3-pqz` | the same on a PQZ token, on its own view | the local Nethermind copy with the PQZ precompile, as the SDK's `e2e_pqz_debit_on_a_node` |

**Order:** `b3_activity`, `b3_profiles`, `b3_vault`, `b3_zether` need no new service and no new action; then the node's fixture
with `b3_relay`, `b3_topics`, `b3_dex`; then S9a and S9b with `b3_accounts` and `b3_matrix`; then `b3_admin`, `b3_wrapped` and
`b3_pqz`.

**Ruled 2026-12-30** (controller calls; owner: no, the owner may override; the owner's items of CLI-TUI-0032 stand as written,
so nothing of them is dropped and each thing not yet run has its own `not run` row with the reason):

1. **Item (7)'s create, export and import are owed and are a step of their own, S9a, not part of S8.** The TUI gets the three
   forms over the SDK calls the CLI uses, with no user-profile code of its own (CLI-UPR-0002). Required: a create of a visible
   and of a hidden user profile, the hidden name and every passphrase in secret fields and in no stream; an export only with the
   user profile's passphrase typed; an import that shows the SDK's review and keeps an endpoint, a `first` mark, an idle lock or
   a clipboard choice only on the user's confirm of each, a credential reference never (CLI-UPR-0026 and the import's rule hold
   in the SDK; the form adds no path around them). Tests: each form's review read to its end before the confirm key works; an
   import with nothing confirmed keeps only what strengthens (the control: one endpoint confirmed is kept); the export file
   opened by a second instance. Mutants: a setting kept without its confirm; the hidden name drawn. `b3_profiles` runs first
   over user profiles the fixture makes (open, switch, hidden, the Matrix client closed, the restart) and writes `not run` for
   create, export and import; it takes them in when S9a lands.
2. **The four forms of CLI-TUI-0032's Change (f) are step S9b**: the `msig` registration, the smart-account deploy, a Matrix
   direct room, a verification request, each over the SDK or `scaas-matrix` call that exists, each write through review and
   confirm. `b3_matrix` waits for the two Matrix actions. Item (2)'s `msig` registration and smart-account deploy get the slice
   the table lacked: `b3_accounts` (2), gate `tui-b3-accounts`, on `World::chain`, its control the FN-DSA-512 registration
   `b3_register` already runs.
3. **Item (9) beyond `b3_tokens` gets its rows, none left unnamed**: `b3_admin` (9), every admin option and the holder's side
   on the Normal token, each non-admin refusal shown once by its state (by name once the operation keeps its revert's name,
   Change (i)); `b3_wrapped` (9), the Wrapped token over a fixture ERC-20 with its rate and deprecation options; the PQZ and the
   Zether tokens' creation in `b3_pqz` and `b3_zether`. Every creation through the TUI, the router's included, waits for the
   gas rows measured again (Change (j)); until then the fixture creates and the row says so.
4. **The PQZ view gets the action that prepares the account, beside its rollover** (corrected the same day: the first
   text said a user could not shield without it, which is wrong). The contract asks for a prepared account in one place, the
   rollover (`AccNotPrepared`); shielding, receiving and a debit that spends pending entries work without it. The action is
   two transactions (half 0 and half 1, one signed `UAPrepareAcc` each), needed once for a (UA, token, key version) and safe to
   repeat; the reference gas row puts each at about 23.3 M gas, mostly state gas. Required: the offer appears when the user asks
   for a rollover on an account not prepared, never as a standing prompt; before any signature the screen says "Needed once
   before the first rollover on this token: two transactions, about <figure> gas each, mostly state. Shielding and receiving
   work without it, and no balance changes", the figure from the chain's gas row and never a number of the TUI's own (no row:
   the words of a missing figure, as every quote); each half goes through review and confirm as any write; a half that landed
   is not asked again, and the rollover is offered once both have. Tests: a rollover asked on an account not prepared shows
   the offer and signs nothing (control: on a prepared account the rollover's review opens); a shield and a receive on an
   account not prepared never show it; with half 0 landed only half 1 is asked; the figure drawn is the row's. Mutants: the
   offer drawn at a shield; the rollover sent without the two halves; a figure written in the TUI; one confirm for both halves.
   Until the action lands `b3_pqz` prepares the account in the fixture before B's rollover and its row says so. Zether's view
   is not changed by this.

### S10: The closing review (T13)

- [ ] A `scaas-review` round on the built tree by reviewers who did not write it: every dimension of
  [review.md](../../review.md), one area for the client layer, a cross-layer area (the SDK's review, states and
  refusals against what is drawn), a cryptography area (nothing of its own: that the crate holds none) and an
  adversarial area (the terminal threat model of the TUI spec's §13: a hostile terminal, scrollback, a pasted
  escape sequence). Each P0 to P2 verified before it is fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).

### S11: Into `dev`

- [ ] On the owner's word: `dev` merged into the branch once more, S4's rows again, the CI matrix on the final
  tree, then a pull request and a merge commit. The local branch and its remote stay
  (they are deleted only when the owner names them).

## 6. Order and what may run beside what

S1 to S5 in order, one agent, no chain. S6 needs the machine's Docker and anvil.
S8 after S7 and before S9 (controller call 2026-12-28): the acceptance runs over a TUI that opens a user profile, and
the fee-account lists are keyed by the real user from the start. S10 after S9. The pools', the taxed payment's
and the fee accounts' plans start after S11.

**If S3 shows more drift than §2 lists,** the list is corrected in this plan's own commit before the repair goes
on, so that the plan stays what was done.

## 7. Ruled 2026-12-28 (controller calls; the owner may override)

1. **The order:** `dev` into the branch first (S1 to S7); T15 (S8) after it and before the acceptance (S9); the
   closing review (S10); then the branch into `dev` on the owner's word (S11).
2. **The pins** follow the repository's (§4): `dev`'s where it is newer, the branch's for a crate only the TUI
   names, and no version raised without the owner's word.
3. **The default features** hold `zether-anon` from this plan on (ruled again 2026-12-29), as `pqz` carries the PQZ pool:
   the build signs for the pool's key at a registration. The screens are [the Zether pool's plan](2026-12-09-zether-anonymity-l7.md).
