# PQZ anonymity, L7 (clients) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started. Written 2026-12-09; **renewed 2026-12-28** against the tree as built (`dev`
`17739fc16`, branch `scaas-tui` `b5c5c1fa3`; read, nothing run) and with the owner's rulings of that day
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)), which close the spec's §28.16: [§ The tree as built, and the
rulings of 2026-12-28](#the-tree-as-built-and-the-rulings-of-2026-12-28) says what changed and **holds wherever a
task's older text differs**. That section and the edits of the same day have had no review; the text before them was
reviewed (the L5–L7 round ended with no P0–P2 at `1ea979f9d`, re-read 12, 2026-12-13). Where it stands: the PQZ pool's L3, L4 and **L6 are in `dev`** (L6: pull request 226, `79bb4c000`, read 2026-12-29);
Part B waits for `clients/scaas-tui` in `dev` ([its plan](2026-12-28-scaas-tui-onto-dev.md)) and for the owner's order
of the L7 code ([the order](2026-12-28-l7-order.md)). The spec is SPECIFIED, scaas-app's screens and the browser
PLANNED; nothing of the pool is built in any client. Everything cryptographic below this layer is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: this is the PQZ pool; the classical Zether
pool's L7 has [its own plan](2026-12-09-zether-anonymity-l7.md).

**Goal:** build layer L7 of the PQZ anonymity design in this repository: for `scaas-tui`, the pool's screens under
PQP-0123 with the tests of §28.15, its rows (every row on screen, a revocable note is not money, the states' names,
availability, the view key) and S4's trace test at the client's boundary; for scaas-app, which is another
repository, only what this repository holds of it: what its view-model contract must carry for a pool screen, as a
list.

**What it does not build:** nothing in scaas-app's repository (its screens, its tests, its contract's files: PLANNED
there); nothing for the browser (PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md)); nothing in
scaas-app's default build (it links no SDK); no pool operation in the console and dApp, no notification, no scan the user did not ask for and no `OFFCHAIN`
line on a token's view, by ruling ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4), (6), (7)); no pool
screen for a group account (the same, (1)); nothing for a payment request carried as a PqChat message or a QR payload
(SPECIFIED in [PQP-0121](../specs/2026-11-30-pqz-anonymity-app.md#PQP-0121), outside this plan); no
cryptography, transport, byte format or fit of its own in a client
([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)); no new feature (the TUI's `pqz` and its one set carry
the pool, §28.13); nothing of the Zether pool.

**Architecture:** `scaas-tui` links `scaas-sdk` as a crate and draws what the SDK gives: a prepared value's review
fields on the review screen behind the confirm gate (`src/vm/review.rs`, `src/ui/review.rs`; tests
`tests/review.rs`: `review_shows_every_field`, `review_complete_both_ways`, `confirm_needs_every_line`), the
operations in flight on the activity list (`src/vm/activity.rs`; `tests/activity.rs`), the confidential families
each as its own view (`src/vm/confidential.rs`, `src/ui/confidential.rs`; `tests/confidential.rs`), errors by
their code (`tests/errors.rs`), text it did not write through the inert filter (`tests/text.rs`), secrets through
the secret field's means (`src/input/secret.rs`; `tests/seeds.rs`), the clipboard by OSC 52 for public values only
(`src/term.rs`), its features passed through to the SDK's and held by `tests/feature_tree.rs` (default: `zether`,
`pqz`, `pqz-set-n2304-kmax4096`, `dex`). All of it is on branch `scaas-tui` (read with
`git show scaas-tui:<path>`), not in `dev`. The pool adds views and rows to these; it adds no second review, gate,
filter or state.

**Tech stack:** Rust 1.100.1, ratatui and crossterm at the TUI's pins; Python 3 stdlib (the mutant runner).

**Spec (the authority):** [L7 clients](../specs/2026-11-30-pqz-anonymity-clients.md) (PQP-0123; §28.13 … §28.16;
revision 2). Read with it: the [overview](../specs/2026-11-30-pqz-anonymity.md) (PQP-0107, §13), the
[L6 spec](../specs/2026-11-30-pqz-anonymity-cli-bindings.md) (PQP-0125), the
[L4 SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md) (§10, PQP-0093, PQP-0116, PQP-0117, with their Changes of
2026-12-09), the [L3 spec](../specs/2026-11-30-pqz-anonymity-ua-rs.md) (PQP-0114, PQP-0126), the plans
[L6](2026-12-09-pqz-anonymity-l6.md), [L4](2026-12-09-pqz-anonymity-l4.md) and
[L3](2026-12-09-pqz-anonymity-l3.md), the component doc [scaas-tui.md](../../clients/scaas-tui.md) (CLI-TUI-0002,
-0003, -0004, -0005, -0008, -0009, -0014, -0016, -0017) with its spec
[2026-11-17-scaas-tui.md](../specs/2026-11-17-scaas-tui.md) (Q-T3), the view-model link
[CLI-TUI-0019](../../decisions/CLI-TUI-0019.md), the [stack](../../clients/stack.md), and the cross-layer specs,
final: [before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4, with the draft
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here. §28.16's seven
questions are answered ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); the tasks build the answers.

**Branch:** `pqz-pool-l7`, its own worktree from `dev` once L6 **and** `scaas-tui` are in it
(`scripts/vendor.sh link <main checkout> core kat research`, then `check`). Commits local, staged by explicit path,
`git commit --only -- <paths>` after `git diff --cached --name-only`, the session's attribution lines, no
`Signed-off-by`. No push, no merge: the owner says so.

## The tree as built, and the rulings of 2026-12-28

This section holds wherever a task's older text differs. It was written by reading; the first step of Task 2 reads
the merged tree again and corrects, in the plan's own commit, every name that moved.

### Where the layers below stand

| Below | State on 2026-12-28 |
|---|---|
| L3 `ua-rs` (the display check, the view key's custody) | in `dev` (pull requests 152, 164, 171) |
| L4 SDK (every call, state and refusal this plan names) | in `dev` (pull requests 175 and 197) |
| L6 CLI and bindings | in `dev` (pull request 226, `79bb4c000`; read 2026-12-29). Its lanes changed SDK calls after this plan's reading (the resend's rules, what a refused relayer holds, the own account, a link proved again): each task reads the call's name and rule again on that tree before it builds |
| The taxed payment from a note | in `dev` with L6 (pull request 226); its screens are [another plan](2026-12-28-taxed-payment-clients.md)'s |
| The verifier-service round (the **(offchain)** steps) | as this plan's older text says; not read again here |
| `clients/scaas-tui` | branch `scaas-tui`, not in `dev`: [its plan](2026-12-28-scaas-tui-onto-dev.md) |

### Names

| Older text of this plan | As built |
|---|---|
| "watched", "received; this handle does not report spend status" | the states `Watched` and `Received` of `PqzAnonNoteState`, each drawn under its name |
| `unknown`, `unverified` | `PqzAnonAmount`'s `Unknown`, `Unverified` |
| "no verified witness", "spendable using an older root", "unpassed", "revocable", "excluded", pending | the states `NoVerifiedWitness`, `SpendableOlderRoot`, `Unpassed`, `Revocable`, `Excluded`, `Pending`; the full list is the type's, twelve names, `Ended` and `Waiting` among them, and the notes view has a message for each; why a note is held apart is `PqzAnonApart` |
| what a spend still owes | `PqzAnonOwes` (the step B, the link, the link then the step B); `PqzAnonWithdrawState`'s `owes`; started by `pqz_anon_withdraw_owed`, a deposit's step 2 by `pqz_anon_deposit_complete` |
| the export "shows PQP-0114's row", then the bytes | `pqz_anon_view_key_terms` answers what is shown (`check` among it); `pqz_anon_view_key_export` takes the `check` the user confirmed |
| the import "draws PQP-0126's notice" | the text `pqz_anon_view_key_import_notice` returns; the import takes `told`, and without it `ConfirmationMissing` before any read |
| the self-relay's confirmation | `PqzAnonCarrier`'s own form with its `linked`, set by the user after the link was shown |
| a list the SDK refuses "drawn as `AspListRefused`" | the scan's answer lists the dropped lists by their place (`asp_refused`); each is drawn by that code |
| the availability's answer | `PqzAnonAvailability`: available or not, the continuation that does not fit, the quorum that does, that no signer list is reached |
| the refusal codes | the spec's §28.14 lists them as built |

Test names, file names, screen names and keys are the build's ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); a
test name in a task below is a proposal.

### The rulings in the tasks

[CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) answers the spec's seven questions; the spec's §28.14, §28.14a and
§28.15 carry them. By task:

- **Task 1** (the list for the contract): **written**, as the spec's §28.17, on 2026-12-28, ahead of L6's merge
  (it names no call L6 changes). Left: its review by a reader who did not write it, and the handover.
- **Task 2:** its "not offered" entries are the spec's §28.14a list (a group account's calls, the issuer's, the
  ASP's and the auditor's, `pqz_anon_request_auth`, the taxed call named with the plan that offers it).
- **Task 3:** "each pool operation the TUI offers" is the calls of §28.14a's five screens. The receive screen's
  plans pass the review with their quote before `pqz_anon_receive_submit`. The **(offchain)** step is the ruling
  now (CLI-TUI-0035 (7)): the verifier's line in the review, and a test that no view outside the review draws one.
- **Task 4:** the view draws **one figure**, the sum of `Spendable` notes of known value, under its own heading,
  apart from the public balance and the PQZ account balance; a `SpendableOlderRoot` note beside it, not in it; a
  view handle no figure. The task's older rule of no sum at all is replaced by this. Tests and mutants
  added: the spec's §28.15 row "the one figure"; mutants `older-root-in-figure`, `figure-added-to-account-balance`,
  `figure-on-view-handle`.
- **Task 6:** **what is owed is drawn as owed** (the spec's §28.14 row and §28.15 row "what is owed"): a hidden
  deposit whose step 2 has not landed, a spend that owes its link or its step B, each with the request that starts
  it; never as done, failed or optional; no owed step is sent without the user's request. Mutants added:
  `owed-step-sent-on-open`, `owed-drawn-as-done`.
- **Task 7:** the terms call before the export; the notice's text from the SDK; the `told` flag after it. A phone's
  target is not this repository's (CLI-TUI-0035 (5)); the TUI claims no check for a synchronised folder.
- **Task 9:** (b) and (c) no longer hold "while a question is open": they are the ruling. Added to (b): no request
  when the profile or the pool's view opens; `pqz_anon_replay` only as its own request, never from a note's row.
- **Task 12:** §28.16 is closed; nothing stays listed as open there.

### Controller calls of 2026-12-28 (the owner may override each)

1. **A `SpendableOlderRoot` note is not in the figure** (the ruling says `spendable`); it is drawn beside it.
2. **The issuer's, the ASP's and the auditor's calls and `pqz_anon_request_auth` are on no screen** of the TUI
   (former open point 3, reading A); the CLI offers them.
3. **Each second confirmation is a review of its own** (former open point 2, reading A), as the SDK gives it.
4. **The token's view asks the availability when the user opens it** (former open point 5, reading A): the opening
   is the user's act and no result of a scan.

## Prerequisites: what L7 waits for

**The rule as ruled** (PQP-0107, build order (b); owner 2026-12-09, Q1: no early start): no task starts before L6
is merged into `dev` and reviewed clean; the spec adds "this spec closes only after L4 and L6 are reviewed clean".
Part B waits for two more things: `clients/scaas-tui` in `dev`, and the owner's word for the L7 code. The screens
are ruled (CLI-TUI-0035 (1)). Of the table below, the rows from L3, L4 and L6 are in `dev` today (L6 since pull request 226). Lower outputs are taken by name; the task numbers
are those of the L3, L4 and L6 plans as they stood when this plan was written and follow those plans if they are
renumbered.

| Lower-layer output | From | Read here by |
|---|---|---|
| the pool's calls under `pqz` (PQP-0116's list); the pool's refusal codes by name | L4 Tasks 6, 35 | 2, 8 |
| the pool's operation classes in S3's machine: which decrypt in `prepare` (OPL-0007's Change of 2026-12-09), one row per attempt and per transaction under one group id, no cancel | L4 Tasks 2 … 5, 26 | 6, 9 |
| `pqz_anon_scan`, `pqz_anon_notes`; each note's state by name and what each tier shows (PQP-0117) | L4 Tasks 10, 11, 12 | 4, 9 |
| `pqz_anon_availability`: available or not, the continuation that does not fit, the largest fitting quorum (§10) | L4 Tasks 19, 20 | 5 |
| the prepared values of the deposits, the withdraw in its forms, the ragequit and its cooperative form, the KEM version, the published request, the custody attestation, the exclusion and the ASP root, each with its review fields | L4 Tasks 13 … 17, 27 … 32 | 3 |
| the wallet's rules as items of the review or of the note: the relayer and fee read from the announce and shown; the self-relay's confirmation that names the link; another relayer at a new fee; "committed fee below every quote" with its exits; revocable, unrequested and duplicate notes (PQP-0093) | L4 Tasks 12, 31 | 3, 4, 6 |
| the terminal facts (landed, consumed, expired); a job's waiting reason as a hint | L4 Tasks 26, 31 | 6 |
| `pqz_anon_view_key_export`, `pqz_anon_view_key_import`, `pqz_anon_dedications_confirm`; `AnonTierRefused`, `KemDedicationsUnconfirmed` | L4 Tasks 13, 16 | 7 |
| the pool's events; the paired traces at the SDK; `Op::end_preview` | L4 Tasks 5, 34 | 6, 9 |
| the verifier request's row and §20's states on an `OFFCHAIN` token | L4 Part F (after the verifier-service round, Q14) | 3, 6 (their `OFFCHAIN` cells only) |
| the display rows: PQP-0114's row per signature and for each approved spend | L3 Tasks 11, 20 | 3 |
| the bindings every client links (PQP-0125); the view key's bytes as `SecretBytes` only | L6 Task 13 | 1 (the TUI links the crate, not a binding) |
| the SDK tests' fake chain with the pool's state and its request record | L4 Task 7 and after | 9, 11 |
| the landing runner and its local chain | L4 Task 36 | 11 |
| L6 merged into `dev`; L4 and L6 reviewed clean | L6 Task 19 | every task |

**From branch `scaas-tui`** (not merged; `b5c5c1fa3` when this plan was written): everything under
"Architecture", the TUI's gate runner (`clients/scaas-tui/runs/2026-11-17-scaas-tui-gates.sh`), its golden frames
(`tests/golden/`) and its headless App driver. If the branch changes these before it merges, the tasks follow the
merged tree; a name above that no longer exists is replaced by what holds its role.

**From scaas-app's repository:** its view-model contract (`app-common/viewmodel/`) and its flow fixtures, which the
TUI pins and replays (CLI-TUI-0019, SPECIFIED, nothing built). Not readable from this repository; Task 1 hands a
list over and Task 10 waits for what comes back.

## Global Constraints

- AGENTS.md in full; "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo`) through `scripts/capped`, foreground, never inside `timeout`; no background shell, no
  `sleep` loop; Docker (Task 11) with `--memory` and limited build jobs.
- **A client draws; it decides nothing.** A state, a warning, a review line, a fit, a refusal's code are the SDK's
  and are drawn under the SDK's name (PQP-0123's table). A check, a default, a retry, a read, a fit or a timer a
  screen would add is refused in review (CLI-TUI-0003, CLI-TUI-0017).
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): a client does nothing that another party can observe
  because of what a scan, an imported opening or a decrypted value gave. By ruling
  ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4)): no notification, no scan the user did not ask for, no
  request after a scan's result.
- **No secret on screen, in scrollback, on the clipboard or in a log** (CLI-TUI-0004): a view key's bytes are a
  secret (PQP-0126) and are never drawn, copied, logged or shown as a code.
- **A revocable note is never money** (PQP-0093, PQP-0123): never drawn as settled, never added into a figure.
- **Never "failed" or "cancelled" for a row that may still land** (PQP-0116; OPL-0008); no cancel is offered for a
  pool operation; a row consumed by the depositor's ragequit is the payee's note revoked, never paid.
- **One set per build** (the SDK's rule, the TUI's `feature_tree`): a token of another set is drawn as the SDK's
  `PqzSetMismatch`.
- **No client or consumer name in the SDK, the node or current docs.** What Task 1 writes about scaas-app's
  contract names it as the component docs already do (the stack, CLI-TUI-0019) and nothing else.
- **Built once.** The Zether pool's L7 plan needs the same means in the TUI: the recorder that replaces every
  outward client (Task 9), the search of a known secret in every frame and every byte the terminal writer was
  given (Task 7), the per-operation run of CLI-TUI-0002's test over review fields as data (Task 3). Each is built
  once by whichever pool round comes first; a task here starts by reading the tree and, where they exist, adds
  only the PQZ pool's views, rows and cases.
- PQZ ≠ Zether on every screen and in every test: the pool's views sit with the PQZ family, apart from Zether's.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `clients/scaas-tui/runs/2026-12-09-pqz-pool-l7-mutants.py`, as the TUI's own runners
  are, through `scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task
  chosen by `POOL_TASK=<n>`, record beside it. Each mutant names its killing test and that test's failure text;
  "killed elsewhere" is a survivor. The guard refuses a target that differs from `HEAD`: the task's commit first,
  the mutants against that SHA, the last commit the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): screen names,
  key bindings, wording beyond the SDK's names, test and file names are the build's.
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify": a task runs its own suites, its mutants and the golden frames it moves; the matrix
runs once at the round end. No file of the PQZ gate's paths is edited, so the gate is not run by this plan.

- **G-tui** (every Part B task), from `clients/scaas-tui`: `../../scripts/capped cargo test --locked --test <the
  task's tests>` in the default cell (it holds `pqz` and the design set), the same with `--no-default-features
  --features zether,dex` where the task edits a shared file (the pool must be absent there), and
  `../../scripts/capped cargo clippy --locked --all-targets -- -D warnings`. A golden frame that moves is
  regenerated by the TUI's own means and named old → new in the commit.
- **G-tree** (Task 2): `--test feature_tree`, `--test term`.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language.
- **G-round:** Task 13.

## Review Focus

1. **A note drawn as money.** A revocable, pending, unrequested or outgoing note in a total, a view handle's notes
   as a balance, `unknown` as 0 (Task 4).
2. **Confirm live before the last line.** A pool review whose PQP-0114 row or a warning is below the fold when the
   gate opens; an approval (a withdraw, a step, the cooperative proof) that skips the screen because nothing is
   signed (Task 3).
3. **A fit the client computed.** "Available" drawn from anything but `pqz_anon_availability`'s answer (Task 5).
4. **Something another party can see because of a scan.** A read, a notification, a chat message, a log line that
   leaves, a timer started by a note found (Task 9).
5. **The view key on the terminal.** In a frame, in scrollback after the alternate screen closes, in an OSC 52
   sequence, in the log, in an error's detail (Task 7).
6. **A pool row with a cancel, or an exit sent unasked.** The activity list offers wait, resend and cancel for a
   lane's operation; a pool row offered the same, or a committed-fee exit that leaves without its own review
   (Tasks 3, 6).

## File Structure

Roles are the spec's; names are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `docs/superpowers/specs/2026-11-30-pqz-anonymity-clients.md` (a new subsection after §28.16) | what a view-model contract must carry for a pool screen, as a list for scaas-app's repository | 1 |
| `clients/scaas-tui/tests/feature_tree.rs`, `tests/term.rs`, `tests/review.rs` (`review_complete_both_ways`) | the pool only under `pqz`; the SDK's pool entries offered or named | 2 |
| `clients/scaas-tui/src/vm/` and `src/ui/` (the pool's views beside the PQZ family's; the review, the activity list and the error table only where a pool row needs a line) | the screens | 3–8 |
| `clients/scaas-tui/tests/` (new files beside `confidential.rs`, `review.rs`, `activity.rs`, `errors.rs`), `tests/golden/` | §28.15's rows; the trace test; the frames | 3–9 |
| `clients/scaas-tui/tests/e2e.rs` | the local e2e (ignored tests) | 11 |
| `docs/clients/scaas-tui.md`, the L7 spec's status line, `docs/superpowers/specs/README.md` | status tags | 12 |
| `clients/scaas-tui/runs/2026-12-09-pqz-pool-l7-*` | the mutant runner, its records, the summary | 2–13 |

## Controller calls (the owner may override each)

1. **Names and wording.** Screen and file names, keys, test names. The words the spec fixes are drawn as written:
   "watched", "received; this handle does not report spend status", `unknown`, `unverified`, "unpassed", the SDK's
   state names, the refusal codes.
2. **Where the list for the contract is written.** As a subsection of the L7 spec (a spec edit, written by a fresh
   Fable agent per [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)), not as a new doc: it is PQP-0123 read for a
   contract, and it adds no rule id. The same call as the Zether L7 plan's; the two subsections are written apart,
   one per pool's spec.
3. **The pool's views sit with the PQZ family** in the TUI (`vm::confidential`'s `Family::Pqz`), under the TUI's
   existing feature `pqz`. No feature is added: §28.13 says "with the SDK's `pqz` feature and its one set".

---

## Part A — the view-model contract (this repository's part)

### Task 1: What a view-model contract must carry for a pool screen (PQP-0123; CLI-TUI-0019; Q-T3)

**Files:** Modify `docs/superpowers/specs/2026-11-30-pqz-anonymity-clients.md` (a new subsection, SPECIFIED). A
spec edit: written by a fresh Fable agent, reviewed by another. No code. No file of scaas-app's repository.

**Written 2026-12-28** as the spec's §28.17, ahead of L6's merge: the list names no call that L6 changes, and the
screens are ruled (CLI-TUI-0035 (1)). What follows is the brief it was written from, kept for its review.

**Required properties of the subsection:** it is a list of properties, not of screens (the screens are question
1's answer, added as the answer gives them); each item points at the rule it reads, and none is new: a pool
review's view-model carries every review field of the SDK's prepared value and each line of PQP-0114's row, with
"every line drawn" as state the gate reads (as Q-T3 hands the signing-safety state); an approval that signs
nothing (a withdraw, step A, step B, the link, the cooperative ragequit's owner proof) passes the same view-model;
a note's view-model carries the SDK's state name and, for a revocable note, its depositor, and is summed only through the one figure's field (CLI-TUI-0035 (2)); a view handle's view-model has the tier's display
words and no balance field; the availability's view-model carries `pqz_anon_availability`'s answer as the SDK
gives it and no input from which a front-end could compute a fit; an operation's view-model has the SDK's states,
its rows under one group and no cancel action for a pool class; the view-key export's view-model has a target the
user names and **no field that holds the key's bytes**; the scan's view-model takes the ASP lists' files the user
names (PQP-0123's row, controller call 2026-12-13) and no list fetched for a match; a refusal is its code; no view-model has a field that a
scan's result, an imported opening or a decrypted value fills and that a service outside the device reads. It
says which parts are scaas-app's alone (its screens, its tests, the phone's export targets) and that the browser is
PLANNED.

**Restated from the spec (round 2):** PQP-0123 with verdict P-1: the view-model carries the export's `check`, the import's recomputed `check` and the `pqz_anon_view_key_check_confirm` entry.

- [ ] **Step 1:** write the subsection from PQP-0123's table, row by row.
- [ ] **Step 2:** G-docs; commit `specs L7: what a view-model contract carries for the PQZ pool`. A review of the
  edit follows the skill `scaas-review`; the reviewer is not the writer. The list is then handed to scaas-app's
  owner as Q-T3 says such lists are; this repository tracks nothing of that repository's work.

**Closes:** this repository's part of §28.13's scaas-app row.

## Part B — `scaas-tui` (starts only when the owner resumes the TUI and its branch is merged)

Every task of this part **waits for** the three conditions of § Prerequisites and for L6's merge; they are not
repeated per task. A step marked **(offchain)** waits also for L4 Part F and the verifier-service round (Q14).

### Task 2: Baseline: the pool under `pqz`, and the entries offered (§28.13's first row; CLI-TUI-0017)

**Files:** Modify `clients/scaas-tui/tests/feature_tree.rs`, `tests/term.rs`, `tests/review.rs`; the manifest and
the lock only if the SDK's pin moves

**Required properties:** the TUI has the pool only in a build with its feature `pqz` and exactly one set; a build
without `pqz` has no pool view, form or row (`feature_tree`'s check, with its scratch-manifest control); the start
check's feature bits are unchanged (the pool adds no bit); `review_complete_both_ways` holds with the pool built
in: every pool entry of the SDK's entry list is either offered by a task of this part or named with why it is not
(the issuer's, the ASP's and the auditor's entries: the TUI's `admin` feature, or not offered; open point 3), and
no row is left unassigned.

- [ ] **Step 1: tests:** the pool's absence without `pqz` in `feature_tree`; the pool's rows in
  `review_complete_both_ways`. Red: the pool's entries are unassigned.
- [ ] **Steps 2–4:** the assignments; green; G-tui, G-tree.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `tui-pool-view-without-pqz` (one pool view left outside the feature's
  guard), `tui-pool-entry-unassigned` (one pool entry dropped from the table), each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T2: the pool under the TUI's pqz feature, its entries assigned`.

### Task 3: Every row on screen (§28.15 row 1; §28.14's first row; CLI-TUI-0002, CLI-TUI-0008; PQP-0114)

**Files:** Modify `src/vm/` and `src/ui/` (the pool's forms; the review only where a pool line needs it); Test a
new file beside `tests/review.rs`

**Required properties:** for **each** pool operation the TUI offers (the hidden deposit with its relayed envelope,
the public deposit, the withdraw in each form the SDK gives, the ragequit, the cooperative exit's owner proof and
the depositor's signature, the KEM version, the published request, the custody attestation, the registration with
its `payment_kem.pqz_pool` switch on, and the issuer's and ASP's entries if Task 2 offers them): every field of the pool struct and every line of PQP-0114's row for the
step, the SDK's warnings among them (the mode lines under `LINEAGE`, `NAMED_ASP` and `CREATOR`; what a ragequit
publishes), is drawn before the confirm key is live, and the key is dead until the last line was drawn
(CLI-TUI-0002's test, run per pool operation over the review fields the SDK's prepare gives, as data); the
unsigned spends (a withdraw, step A, step B, the link) and the cooperative ragequit's owner proof are approved,
not signed, and pass the same screen and gate, with the recipient, the amount or "hidden" with its value, every
fee (`fee`, `feeB`, `feeL`) and its recipient, the relayer, the number of transactions and the kept or passed
change, as the SDK gives them; the relayer and fee the quote read from the announce are drawn as the SDK shows
them, and the user's override is an input of the form, never a default of the TUI; the self-relay's confirmation
that names the link, a rebuild for another relayer at a new fee, a KEM version's republication of a request, and
each exit of "committed fee below every quote" are each a review of their own through the same gate, never a
prompt beside it and never sent unasked; while a proof runs the form says so and takes no key, as the PQZ
family's forms do. **(offchain)** the verifier request's row (PQP-0114's last row) is drawn in the review of a
step on an `OFFCHAIN` token. The registration draws what the SDK's `review_register` returns (owner 2026-12-13: the user sees the
review and the quote first, then decides to sign): every write in order, a `cacheExpandedKey` part and a
`setKemKey` fill included, with its rows (PQP-0114's registration row with each family's `kemPkHash` or the
family left out) and its quote from the gas table, through the gate before `prepare_register` is called:
cancelled at the gate, zero signatures and zero sends, "nothing was signed"; gone on, `prepare_register` is
called with the value that was drawn, unchanged; each signed write then passes the gate with its own quote when
the one before it has landed; a write cancelled or refused there, the first included, leaves the earlier writes'
operations drawn with their SDK states and the form saying which signatures were made ("no payment KEM record was signed" where the registration carried none; "nothing was signed" where its writes carried no signature, round-6 rereads Z6-3, P6-2) and that the unsent writes were dropped (CLI-TUI-0009's Change of
2026-12-13; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; review Z-3's twin; round-3 rereads P3-1, Z3-3's twin).

- [ ] **Step 1: tests:** the registration cancelled at the gate (signature and send counters at zero;
  confirmed as the control: the signed writes equal to the drawn payloads outside the signature bytes under a
  prover whose two runs differ, one transaction and split, the value passed the one drawn); a registration with a
  missing cache part and one with a hash-committed KEM key: every write and quote drawn before the confirm is live
  (one `register` as the control); the first write cancelled after the signatures (zero sends, the form naming the
  signatures and not saying nothing was signed); a split's second write cancelled (the first drawn with its SDK
  state); a registry listing no family: the cancel's text says no payment KEM record was signed (one carried
  family as the control); per pool operation, `every field and every PQP-0114 line drawn before confirm` and
  `confirm dead until the last line`, with a transfer's review as the control; the approval without a signature
  through the gate; the rebuilt fee asked again; an exit reviewed before it is sent. Red: no pool form exists.
- [ ] **Steps 2–4:** the forms; green; G-tui; the new golden frames.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `pool-review-line-dropped` (one PQP-0114 line filtered out of the
  document), `pool-approval-skips-gate` (the withdraw submitted without the review), `pool-warning-below-gate`
  (the warning appended after the gate opened), `rebuild-fee-not-reviewed`, `committed-fee-exit-unreviewed`,
  `register-signs-before-gate`, `register-review-not-the-sdks` (the row built in the TUI), `register-signs-another-review` (a second `review_register`'s value signed, not the one drawn), `register-review-omits-a-write`, `register-cancel-says-nothing-signed`, `register-cancel-counts-kem-unsigned`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T3: the pool's reviews`.

**Closes:** §28.15 row 1.

### Task 4: The notes and their states (§28.15 rows 2 and 3; PQP-0117; PQP-0093)

**Files:** Modify `src/vm/` and `src/ui/` (the notes view); Test a new file beside `tests/confidential.rs`

**The figure:** CLI-TUI-0035 (2), as the section of 2026-12-28 gives it.

**Required properties:** each note is drawn with the SDK's state under its name, for every state `pqz_anon_notes`
gives: spendable; pending, with the SDK's reason as it names it (in the sink, waiting for step B or the link,
waiting with a named node reason, "committed fee below every quote"); revocable; excluded, or no verified witness,
with its exit; unrequested; a duplicate nullifier; outgoing (the payee or `unknown`, and under `LINEAGE` that this
wallet alone has no exit); "unpassed"; "spendable using an older root" with the SDK's line (spend before newer
posts push that root out). **The ASP lists** (PQP-0123's row; controller call 2026-12-13, the owner may override;
review P-7): the scan form takes one file the user names per posted root's whole leaf list, on the user's action,
whatever the wallet's notes match, read within the wallet's size limit and handed to the scan; the TUI parses
nothing of it; a missing or oversized file is refused alone, drawn by its refusal code with nothing of it handed to
the scan, the other lists still handed to it, and a list the SDK refuses is drawn as `AspListRefused`; in each case a
note a verified older list includes is drawn "spendable using an older root" with its line, and one no usable list
includes "no verified witness" (round-3 reread P3-4). A revocable note is drawn with its depositor and as revocable, never as
settled and never added into any figure, a spendable note beside it as the control; on a view handle the notes
are drawn as "watched" (full) or "received; this handle does not report spend status" (incoming), never as a
balance and never as spendable; `unknown` and `unverified` are drawn as those words, never as a number or a blank;
but for the one figure of the section of 2026-12-28 nothing is added into the token's public
balance or its PQZ account balance; the notes are read from the SDK each time the view opens and kept as the PQZ
family's decrypted balances are (forgotten at the seed's lock, read by nothing the TUI does).

- [ ] **Step 1: tests** (§28.15): `a_revocable_note_is_not_money` (searched in every figure the frame draws; the
  spendable control); the view handle's two displays and no balance; `unknown` never a digit; one frame per state
  with the SDK's name in it; a frame with mixed states holds no total; the ASP lists: a missing, an oversized and a malformed newer list, each beside a valid older one that
  includes the note (drawn "spendable using an older root" with its line and the refusal's code, in all three), the
  same three with no usable older list (drawn "no verified witness"), a valid newer list as the control. Red: no notes view exists.
- [ ] **Steps 2–4:** the view; green; G-tui; golden frames.
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `revocable-in-total` (a total drawn that includes it),
  `view-handle-as-balance`, `unknown-as-zero`, `state-renamed` (a state drawn under a word of the TUI's),
  `older-root-line-dropped`, `asp-file-unbounded`, `asp-bad-file-stops-scan`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T4: the pool's notes and their states`.

**Closes:** §28.15 rows 2 and 3 (the notes' half).

### Task 5: Availability (§28.15 row 4; §28.14's last row; §10)

**Files:** Modify `src/vm/` and `src/ui/` (the token's view, the deposit form); Test a new file beside
`tests/confidential.rs`

**Required properties:** the token's view and the deposit screen both draw `pqz_anon_availability`'s answer as
the SDK gives it: available or not, the continuation that does not fit, the largest fitting quorum; the TUI holds
no gas figure, no block limit, no proof length and no signing list and computes no fit of its own (CLI-TUI-0017);
when the answer is "not available" the deposit form says so with the SDK's reason and offers no confirm, and the
SDK's own refusal (`AnonDepositUnavailable`, `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`) is still drawn by its
code if the call is made; the answer is asked on the user's opening of the view, as the family's balance read is,
and its reads are the SDK's.

- [ ] **Step 1: tests:** each of the answer's three parts searched in the frame of the token's view and of the
  deposit screen, for an available token (the control) and for each unfit answer the SDK's test double gives; a
  source scan that no file of the TUI names a gas figure or a proof bound for the pool (as `feature_tree` scans
  today). Red: no view draws the answer.
- [ ] **Steps 2–4:** the two views; green; G-tui; golden frames.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `availability-not-drawn-on-deposit`, `availability-own-fit` (the TUI
  draws "available" from a constant of its own), `unfit-continuation-dropped`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T5: deposit availability on the token's view and the deposit screen`.

**Closes:** §28.15 row 4.

### Task 6: Pool operations on the activity list (§28.15 row 3; §28.14's third row; CLI-TUI-0003; S3)

**Files:** Modify `src/vm/activity.rs`, `src/ui/activity.rs` only where a pool row needs a line; Test a new file
beside `tests/activity.rs`

**Required properties:** a pool operation is drawn in the SDK's state, live until it lands, is consumed or
expires, its attempts and its one to three transactions as the SDK's rows of one group (OPL-0001's Change of
2026-12-09); a row that may still land is never drawn as failed or cancelled, whatever its send answered and
however long it waits; a job's waiting reason is drawn as a hint, never as an end; a `CREATOR` withdraw consumed
by the depositor's ragequit is drawn as the payee's note revoked, never paid; two attempts of one withdraw are
both drawn live until one lands or each expires; a hidden deposit whose step 2 has not landed is drawn as the
SDK's state, and the TUI runs no retry of its own (the step-2 retry is the SDK's `resume`, on the user's action);
the list offers no cancel for a pool row (the actions it offers for a lane's operation are absent, and the key
does nothing), with a lane's operation as the control; nothing is sent, resent or dropped by a timer, an event or
a decrypted value: a pool event only redraws. **(offchain)** `VerdictCommitted` and §20's waiting states are drawn
as the SDK names them.

- [ ] **Step 1: tests** on the headless App with fixed states: one per terminal fact; the live row past its wait;
  the two attempts; the three transactions of one group; the cancel key on a pool row and on the control; an
  event that changes no command. Red where the list offers its usual actions.
- [ ] **Steps 2–4:** fix; green; G-tui.
- [ ] **Step 5: Mutants** (`POOL_TASK=6`): `pool-row-cancel-offered`, `consumed-as-paid`, `live-as-failed`,
  `waiting-reason-as-end`, `event-resends`, each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T6: pool operations in the activity list`.

**Closes:** §28.15 row 3 (the operations' half); OPL-0008's wording at the TUI.

### Task 7: The view key and the dedications (§28.15 row 5; §28.14's fourth row; PQP-0126; CLI-TUI-0004, -0016)

**Files:** Modify `src/vm/` and `src/ui/` (the export and import dialogs, the dedications' confirm); Test a new
file beside `tests/seeds.rs`

**Required properties:** the export shows PQP-0114's row (the tier, the UA, its general terms) through the
review's gate, then the bytes go from the SDK to the place the user names and to nothing else, as a new
owner-only file created in one step (as L6 Task 9's path): an existing path or a symlink there is refused, the
destination left unchanged (PQP-0122; review P-1); the key's bytes
never appear in a drawn frame, in an OSC 52 sequence (the clipboard on or off), in the log or in an error's
detail, at any size and in scrollback after the alternate screen closes; the import takes a place the user names
and the chain whose registry it checks, never typed or pasted key text shown on screen; before
`pqz_anon_view_key_import` is called the import dialog draws PQP-0126's notice (the nodes read learn this device
watches `<ua>`, at import and at each later scan of a shared or full handle) and reads nothing until the user goes
on (review P-3); `<ua>` is the watched UA the user names in the dialog, the call's input, and bytes of another UA are
drawn as the SDK's `Argument` (round-3 reread P3-2); `AnonTierRefused` is
drawn by its code for a tier or scope above the handle's; the import display lists every registered version with
its status as the SDK gives it; after a restore or an import the dedications' confirm draws the entries the SDK
shows before they are added, and until it is answered a request is refused as the SDK refuses it
(`KemDedicationsUnconfirmed`, by its code), the TUI adding no entry of its own. A phone's target is scaas-app's
(CLI-TUI-0035 (5)).

**Restated from the spec (round 2):** §28.14's view-key row and §28.15 row 5 (verdict P-1; round-2 reread, the twin of Z2-3): the bytes are never drawn except `check`, the wire form's last field: the export screen draws it, the import screen draws the value `poolViewKeyImport` recomputed, each as 64 hex digits, and the import screen offers the confirm of `pqz_anon_view_key_check_confirm` only with that value drawn. Test: the bytes before `check` in a drawn frame, an OSC 52 sequence or the log fail; `check` not drawn on either screen fails (drawn on both as the control); a request issued before the confirm fails.

- [ ] **Step 1: tests:** a known key under the test's fixed seed searched in every frame the App drew, in every
  byte the terminal writer was given (OSC 52 among them, the clipboard turned on) and in the log; the export
  before the gate refused; the control: a public id copied with the clipboard on is found; the dedications drawn
  before they are added; an export to an existing file and to a symlink refused with the target unchanged; a new export
  created under umask `000` readable and writable by its owner alone (round-3 reread P3-7); the
  import cancelled at its notice with the request recorder empty, gone on as the control; the notice's drawn UA equal to the UA named in the dialog and to the `ua` the SDK's import and its recorded registry read were given, and bytes of another UA drawn as `Argument` with nothing kept (the genuine bytes as the control; round-4 reread P4-5). Red: no dialog exists.
- [ ] **Steps 2–4:** the dialogs; green; G-tui.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `viewkey-drawn` (the bytes shown as a code), `viewkey-osc52`,
  `viewkey-logged`, `viewkey-export-before-gate`, `viewkey-overwrites`, `viewkey-file-0644` (the mode widened), `viewkey-import-before-notice`, `viewkey-notice-other-ua` (the notice drawn from the bytes' or the profile's UA, not the named one), each killed
  by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T7: the view key's export and import, the dedications`.

**Closes:** §28.15 row 5.

### Task 8: The pool's refusals by their codes (§28.14's fifth row; CLI-TUI-0005; CLI-SDK-0013)

**Files:** Modify the TUI's error table; Test `tests/errors.rs`

**Required properties:** each refusal of PQP-0116's last column (read from the SDK's table at L4's merge, not
from this plan), `PqzSetMismatch`, and a contract error of the pool under its own name are drawn by their code
with a message, an unknown code as itself; text the TUI did not write (a detail, a depositor's or an ASP's name, a
node's waiting reason) passes the inert filter; no pool refusal ends the session. The TUI reads no refusal list
(S6: no table line of RFP-0008 is its). **(offchain)** §20's refusals the same way.

**Restated from the spec (round 2):** PQP-0116's new refusal `ViewKeyCheckUnconfirmed` (verdict P-1) is drawn by its name.

- [ ] **Step 1: test:** `errors_by_code` over the pool's codes, each named; the control: a code the table lacks is
  drawn as itself. Red: the pool's codes have no message.
- [ ] **Steps 2–4:** the rows; green; G-tui.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `pool-code-renamed` (one code drawn under another name), killed by the
  test.
- [ ] **Step 6: Commit** `pqz-pool L7 T8: the pool's refusals by code`.

### Task 9: Nothing another party can observe: scans, previews, the trace (§28.14's sixth row; §28.16; S4 §6)

**Files:** Test a new file; code only where a test goes red

**Waits also for:** open point 4 (owner 2026-12-09, Q13); CLI-TUI-0035 (3) and (4), which parts (b) and (c) build.

**Required properties:** with every outward client of the TUI replaced by a recorder (the SDK's endpoints and
gateways on the fake chain, the Matrix stack under `pqchat`, any other socket the process opens): **(a)** for each
pool class OPL-0007's Change of 2026-12-09 lists as decrypting in `prepare` (a withdraw of either form and each of
its steps, a ragequit and the cooperative exit's proof, the hidden deposit), the multiset of requests is the same
for a refused preview, a successful preview cancelled at the gate, a successful preview never answered (the
review left open past the prepared value's expiry; the App closed) and a successful preview whose quote was shown
and cancelled; after each, the profile's stores, an export and the log hold nothing of the preview (BCF-0005); a
refused preview is shown on the device only; **(b)** a scan runs only on the user's action (CLI-TUI-0035 (3): no interval, no scan at open), and the requests after a scan that accepted a note equal those after a scan
that accepted none, as do the requests after a merged and a refused import of an opening; **(c)** no notification
of any kind is made for a pool event (CLI-TUI-0035 (4)), and a pool event starts no request. What binds
today is CLI-SDK-0010, ARCH-POS-0013, the Changes of 2026-12-09 and §28.16's first paragraph; BCF-0004's wider
words bind when CLI-SDK-0038 is ruled, and the test is written so that ruling adds outcomes, not a second
recorder. The recorder is built once by whichever pool round comes first.

- [ ] **Step 1: tests:** (a) the paired traces per decrypting class, with a submitted operation as the control
  (its trace differs: the send); (b) the two scan traces and the two import traces; a clock advanced past any
  interval with the notes view open: no scan; (c) the recorder empty after a note-received event. Red only where
  the TUI adds a request; if green at once, the mutants are the proof it can fail.
- [ ] **Steps 2–4:** fix what is red; G-tui in the default cell and with `pqchat`.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`), S4 §6's and the spec's: one request added after a successful preview
  (an availability read when the review opens); a draft of the prepared value written to the profile at the gate;
  a re-scan started by a note-received event; a scan on a timer; each killed by its test.
- [ ] **Step 6: Commit** `pqz-pool L7 T9: pool scans and previews leave one trace at the TUI`.

**Closes:** S4 §6's client row for the PQZ pool at the TUI, as far as it binds today; §28.14's sixth row.

### Task 10: The contract's pool fixtures replayed (CLI-TUI-0019 B1)

**Files:** the TUI's pin and replay, where they exist by then

**Waits also for:** Task 1's list taken into scaas-app's contract, with flow fixtures for the pool; and the TUI's
replay of that contract existing at all (CLI-TUI-0019 is SPECIFIED, nothing built: building the replay itself is
the TUI's own plan, not this one).

**Required properties:** the TUI's pin moves to a scaas-app commit whose fixtures hold the pool's flows; the
replay runs them and the TUI's pool views pass; this repository gains no dependency on scaas-app. If the replay
does not exist when Part B ends, this task is recorded as waiting and does not hold the round.

- [ ] **Step 1:** move the pin; run the replay; G-tui. Commit `pqz-pool L7 T10: the contract's pool fixtures`.

### Task 11: The local end-to-end (what CI does not run)

**Files:** Modify `clients/scaas-tui/tests/e2e.rs` (ignored tests, as today's)

**Waits also for:** L4 Task 36 (its runner and local chain; anvil has no PQZ precompile and skips EIP-7825's cap).

**Required properties:** the App and the Runner over a real `Sdk` on the local chain L4's landing runner starts,
with its `PRECOMPILE` pool token: the availability drawn on the token's view; a public deposit through its review
and gate to its chain fact; the payee's scan on the user's action and its note drawn with its state; a withdraw
drawn live then landed. No timing is read from the run. The `OFFCHAIN` token's run is added after the
verifier-service round.

- [ ] **Step 1:** write the ignored tests; run them alone (ask the owner before the run if other sessions are
  busy); record `step | commit | rc | counts`; commit `pqz-pool L7 T11: local e2e`.

### Task 12: Component docs and status tags

**Files:** Modify `docs/clients/scaas-tui.md` (the pool's views under the rules that exist; no new rule id), the L7
spec's status line and §28.13's table, the overview's layer table, `docs/superpowers/specs/README.md`

- [ ] **Step 1:** BUILT only where code and tests exist, with the commit; the **(offchain)** steps stay SPECIFIED
  until built; scaas-app's rows and the browser stay PLANNED; §28.16 is closed.
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `pqz-pool L7 T12: docs`.

### Task 13: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; the TUI's gate runner's rows; the whole mutant
  list once more (`POOL_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/` and the golden frames included, read the hits, then push by explicit
  SHA): `gh workflow run ci.yml --ref pqz-pool-l7 -f full=ci-full` (the TUI's job as the merge of `scaas-tui`
  left it, with the pool's tests in its cells and its header line; `scaas-sdk`, `scaas-cli`, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: Task 11, and the TUI's PTY tests if its job leaves them
  local.
- [ ] **Step 4:** record `clients/scaas-tui/runs/2026-12-09-pqz-pool-l7-summary.txt` (`step | commit | rc |
  counts`, the CI run's URL). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the client layer, a cross-layer area (L4 ↔ L7: each state, warning, fit and review line against what is drawn;
  L6 ↔ L7), a cryptography area (the view key's custody on a terminal; nothing else new) and an adversarial area:
  a depositor who revokes after the payee saw the note, a payer who chose the delivery and watches for a reaction,
  a node that lies about a job's status, a hostile terminal and its scrollback), looped until no P0, P1 or P2 is
  open; each P0–P2 verified before it is fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Until an AI
  audit round covers it: **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`.

---

## Execution notes

- **Two parts, two clocks.** Task 1 is written (the spec's §28.17); its review may run at once. Tasks 2–13 start
  after L6 and `clients/scaas-tui` are in `dev` and on the owner's word for the L7 code; until then no worktree,
  no branch and no file of the TUI is touched for this plan.
- **Order of Part B.** 2 first; 3, 4, 5 and 7 side by side (their own views); 6 after 3; 8 beside them; 9 after 3
  and 4; 10 when its inputs exist; 11, 12, 13 last. The **(offchain)** steps of 3, 6 and 8 run as a second, small
  round after the verifier-service round, with its own matrix.
- **With the Zether L7 round.** Both rounds add views beside `vm::confidential` and rows to the review, the
  activity list and the error table. They run one after the other, or as one agent on one branch if the owner
  folds them; never two writers on one file.
- **Re-read the branch at the start.** This plan read `scaas-tui` at `b5c5c1fa3`; the first step of Task 2 is to
  read the merged tree and correct every path above that moved, in the plan's own commit.
- **A state, a line, a fit or a warning the TUI needs and the SDK does not give** is an L4 finding: it goes back
  with its property and test; the TUI computes none (CLI-TUI-0017).
- **Gate once on the final tree:** the matrix runs at Task 13 only.
- **No PQZ gate, no forge suite, no vector moves, no `proofSystemId` moves.**

## Open points for the owner

**The spec's questions (§28.16) are answered** ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); none is open. The
former points 2, 3 and 5 of this plan are taken as controller calls (the section of 2026-12-28), point 1 is moot
(the answers came before the build), and points 4 and 6 stand as written:

4. **Q13 against S4 §6's client row.** Q13: build only what binds today. The client row is PROPOSED;
   ARCH-POS-0013 and CLI-TUI-0035 (3), (4) bind today. Reading A (planned, Task 9, as the Zether L7 plan): the
   trace test is built on those rules and CLI-SDK-0038's ruling adds outcomes. Reading B: part (a) of Task 9 waits
   whole for the ruling; (b) and (c) are the ruling's and are built either way.
6. **The **(offchain)** steps wait for the verifier-service round**, as the owner's Q14 put it; the rest of Part B
   waits for L6 and the TUI.

Ruled 2026-12-28 as controller calls (the owner may override): a `SpendableOlderRoot` note is not in the figure;
the issuer's, the ASP's and the auditor's calls stay off the TUI; when a request may follow a read is
[CLI-TUI-0037](../../decisions/CLI-TUI-0037.md), built with Task 9's parts (b) and (c) (the spec's §28.15 row "the
next request's moment"; mutants `live-at-return`, `step-from-return`, `sent-at-boundary`).

**The review's line of what an `OFFCHAIN` token's verifier learns** (the spec's §28.16) was not found in the SDK's
pool reviews; [the SDK's client calls](2026-12-28-sdk-client-calls.md), Part 6, build it, and the screens draw it
where the SDK gives it and write none.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| PQP-0123 signing screens (PQP-0114's terms) | 3 | per pool operation; approvals through the same gate |
| PQP-0123 deposit availability on the token's view and the deposit screen (§10) | 5 | the SDK's answer only |
| PQP-0123 note states; a revocable note never settled money (PQP-0117, PQP-0093) | 4 | CLI-TUI-0035 (2) |
| PQP-0123 scaas-app: default build none, `scaas` flag through the SDK | 1 | that repository's work is its own |
| PQP-0123 the browser | — | PLANNED with CLI-SDK-0037 |
| §28.13 the TUI's row: the SDK's `pqz` feature and its one set | 2 | no feature added |
| §28.14 rows 1–7 | 3, 4, 6, 7, 8, 9, 5 | in the table's order |
| §28.15 rows 1–5 | 3, 4, 4 and 6, 5, 7 | each with its control and mutants |
| §28.16 | — | closed by [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md); its eight points by task: the section of 2026-12-28 |
| §28.17 | 1 | written 2026-12-28 |
| CLI-TUI-0019 | 1, 10 | the replay itself: the TUI's own plan |
| S3 (states, one row per attempt, no cancel) at the TUI | 6 | the machine: L4 Tasks 2 … 4, 26 |
| S4 BCF-0001, -0003, -0005 at a client | 9 | CLI-SDK-0038 open; open point 4 |
| S4 BCF-0006 | — | the TUI is native; the wasm32 pause is a browser client's |
| S6 | 8 | the TUI reads no refusal list |
| §20 and `OFFCHAIN` on screen | 3, 6, 8 (their **(offchain)** steps) | after the verifier-service round |
