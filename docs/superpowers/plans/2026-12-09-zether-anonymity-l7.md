# Zether anonymity, L7 (clients) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started. Written 2026-12-09; **renewed 2026-12-28** against the tree as built (`dev`
`17739fc16`, branch `scaas-tui` `b5c5c1fa3`; read, nothing run) and with the owner's rulings of that day
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)), which close the spec's §23.16: [§ The tree as built, and the
rulings of 2026-12-28](#the-tree-as-built-and-the-rulings-of-2026-12-28) says what changed and **holds wherever a
task's older text differs**. That section and the edits of the same day have had no review; the text before them was
reviewed (the L5–L7 round ended with no P0–P2 at `1ea979f9d`, re-read 12, 2026-12-13). Where it stands: the Zether pool's L3, L4 and L6 are in `dev` (L6 by pull request 207 on 2026-12-28), so of the layers below nothing is waited for;
Part B waits for `clients/scaas-tui` in `dev` ([its plan](2026-12-28-scaas-tui-onto-dev.md)) and for the owner's order
of the L7 code ([the order](2026-12-28-l7-order.md)). The spec is SPECIFIED, scaas-app's screens and the browser
PLANNED; nothing of the pool is built in any client. Everything cryptographic below this layer is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether pool; the PQZ
pool's L7 has [its own plan](2026-12-09-pqz-anonymity-l7.md).

**Goal:** build layer L7 of the Zether anonymity design in this repository: for `scaas-tui`, the pool's screens
under ZAP-0083 with the tests of §23.15, its rows (every row on screen, a revocable note is not money, the states'
names, the view key) and S4's trace test at the client's boundary; for scaas-app, which is another repository,
only what this repository holds of it: what its view-model contract must carry for a pool screen, as a list.

**What it does not build:** nothing in scaas-app's repository (its screens, its tests, its contract's files: PLANNED
there); nothing for the browser (PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md)); nothing in
scaas-app's default build (it links no SDK); no pool operation in the console and dApp, no notification and no scan the user did not ask for, by ruling
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4), (6)); no pool screen for a group account (the same, (1));
nothing for a payment request carried as a PqChat message or a QR payload
(SPECIFIED in [ZAP-0081](../specs/2026-11-30-zether-anonymity-app.md#ZAP-0081), outside this plan); no cryptography, transport or
byte format in a client ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)); nothing of the PQZ pool.

**Architecture:** `scaas-tui` links `scaas-sdk` as a crate and draws what the SDK gives: a prepared value's review
fields on the review screen behind the confirm gate (`src/vm/review.rs`, `src/ui/review.rs`; tests
`tests/review.rs`: `review_shows_every_field`, `review_complete_both_ways`, `confirm_needs_every_line`), the
operations in flight on the activity list (`src/vm/activity.rs`; `tests/activity.rs`), the confidential families
each as its own view (`src/vm/confidential.rs`, `src/ui/confidential.rs`; `tests/confidential.rs`), errors by
their code (`tests/errors.rs`), text it did not write through the inert filter (`tests/text.rs`), secrets through
the secret field's means (`src/input/secret.rs`; `tests/seeds.rs`), the clipboard by OSC 52 for public values only
(`src/term.rs`), its features passed through to the SDK's and held by `tests/feature_tree.rs`. All of it is on
branch `scaas-tui` (read with `git show scaas-tui:<path>`), not in `dev`. The pool adds views and rows to these;
it adds no second review, gate, filter or state.

**Tech stack:** Rust 1.100.1, ratatui and crossterm at the TUI's pins; Python 3 stdlib (the mutant runner).

**Spec (the authority):** [L7 clients](../specs/2026-11-30-zether-anonymity-clients.md) (ZAP-0083; §23.13 … §23.16;
revision 2). Read with it: the [overview](../specs/2026-11-30-zether-anonymity.md) (ZAP-0071), the
[L6 spec](../specs/2026-11-30-zether-anonymity-cli-bindings.md) (ZAP-0086), the
[L4 SDK spec](../specs/2026-11-30-zether-anonymity-sdk.md) (ZAP-0052, ZAP-0059, ZAP-0077, ZAP-0078), the
[L3 spec](../specs/2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0075, ZAP-0087), the plans
[L6](2026-12-09-zether-anonymity-l6.md), [L4](2026-12-09-zether-anonymity-l4.md) and
[L3](2026-12-09-zether-anonymity-l3.md), the component doc [scaas-tui.md](../../clients/scaas-tui.md) (CLI-TUI-0002,
-0003, -0004, -0005, -0008, -0014, -0016, -0017) with its spec
[2026-11-17-scaas-tui.md](../specs/2026-11-17-scaas-tui.md) (Q-T3), the view-model link [CLI-TUI-0019](../../decisions/CLI-TUI-0019.md), the [stack](../../clients/stack.md),
and the cross-layer specs, final: [before the confirmation](../specs/2026-12-08-before-confirmation.md) (S4, with
the draft [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md)),
[the operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3),
[refusal parity](../specs/2026-12-08-refusal-parity.md) (S6). The specs are not reopened here. §23.16's seven
questions are answered ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); the tasks build the answers.

**Branch:** `zether-pool-l7`, its own worktree from `dev` once L6 **and** `scaas-tui` are in it
(`scripts/vendor.sh link <main checkout> core kat research`, then `check`). Commits local, staged by explicit path,
`git commit --only -- <paths>` after `git diff --cached --name-only`, the session's attribution lines, no
`Signed-off-by`. No push, no merge: the owner says so.

## The tree as built, and the rulings of 2026-12-28

This section holds wherever a task's older text differs. It was written by reading; the first step of Task 2 reads
the merged tree again and corrects, in the plan's own commit, every name that moved.

### Where the layers below stand

| Below | State on 2026-12-28 |
|---|---|
| L3 `ua-rs` (the display check, the view key's custody) | in `dev` (pull request 115) |
| L4 SDK (every call, state and refusal this plan names) | in `dev` (pull requests 182 and 185) |
| L6 CLI and bindings | in `dev` (pull request 207), but for the web build with the pool |
| The taxed payment from a note (`zether_anon_tax_review`, `zether_anon_tax_pay`) | in `dev`; its screens are [another plan](2026-12-28-taxed-payment-clients.md)'s |
| `clients/scaas-tui` | branch `scaas-tui`, not in `dev`: [its plan](2026-12-28-scaas-tui-onto-dev.md) |
| The size of the reference string and the bytes received | **not built**: `zether_anon_load_reference` answers at its end and gives no size. [The SDK's client calls](2026-12-28-sdk-client-calls.md), Part 5; Task 6b waits for it |
| The text of the view-key import's notice | **not built** for this pool. The same plan, Part 4; Task 6's import dialog waits for it |

### Names

| Older text of this plan | As built |
|---|---|
| "watched", "received; this handle does not report spend status" | the states `Watched` and `Received` of `ZetherAnonNoteState`, each drawn under its name |
| `unknown`, `unverified` | `ZetherAnonAmount`'s `Unknown`, `Unverified`, and `AboveBound` beside them |
| "no verified witness", "spendable using an older root", "revocable", "excluded" | the states `NoVerifiedWitness`, `SpendableOlderRoot`, `Revocable`, `Excluded`; the full list is the type's, fourteen names, and the notes view has a message for each |
| `payout: unproven`, `payout: proven` | `ZetherAnonWithdrawState`'s `payout_proven`; beside it `change_proven`, `landed` (more than one attempt: the state does not say which relayer was paid) and `dead` |
| the export "shows ZAP-0075's row", then the bytes | `zether_anon_view_key_terms` answers what is shown (`check` among it); `zether_anon_view_key_export` takes the `check` the user confirmed |
| the import "draws ZAP-0087's notice" | the same, and the call takes `told`; without it `ConfirmationMissing` before any read. The SDK returns no notice text for this pool today: the dialog draws the text of the call the SDK's client calls add (Part 4), and the TUI's message table holds no copy |
| a list the SDK refuses "drawn as `AspListRefused`" | the scan's answer lists the dropped lists by their place (`asp_refused`); each is drawn by that code |
| "the paused token's line" | drawn while the scan's answer names a pause's end (`paused_until`) |
| the refusal codes of ZAP-0077's last column | the spec's §23.14 lists them as built |
| branch `zether-pool-l7` "from `dev` once L6 and `scaas-tui` are in it" | L6 is in it; the branch waits for the TUI alone |

Test names, file names, screen names and keys are the build's ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); a
test name in a task below is a proposal.

### The rulings in the tasks

[CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) answers the spec's seven questions; the spec's §23.14, §23.14a and
§23.15 carry them. By task:

- **Task 1** (the list for the contract): **written**, as the spec's §23.17, on 2026-12-28. Left: its review by a
  reader who did not write it, and the handover.
- **Task 2:** its "not offered" entries are the spec's §23.14a list (a group account's three calls, the issuer's,
  the ASP's and the auditor's, the two taxed calls named with the plan that offers them). Open point 1 is taken as a
  controller call: `zether-anon` joins the TUI's default set.
- **Task 3:** "each pool operation the TUI offers" is the calls of §23.14a's five screens. The receive screen's
  plans (`zether_anon_publish_kem`, `zether_anon_request`, `zether_anon_publish_request`) pass the review with their
  quote before `zether_anon_receive_submit`, and a later step is drawn as owed and started by the user.
- **Task 4:** the view draws **one figure**, the sum of `Spendable` notes of known value, under its own heading,
  apart from the public balance and the Zether account balance; a `SpendableOlderRoot` note beside it, not in it; a
  view handle no figure. The task's older rule of no sum at all is replaced by this. Tests and mutants
  added: the spec's §23.15 row "the one figure"; mutants `older-root-in-figure`, `figure-added-to-account-balance`,
  `figure-on-view-handle`; `revocable-in-total` stands.
- **Task 5:** the distinctions are read from `zether_anon_withdraw_state`'s fields as the table above names them.
- **Task 6:** the terms call before the export; the `told` flag after the notice. A phone's target is not this
  repository's (CLI-TUI-0035 (5)); the TUI claims no check for a synchronised folder.
- **Task 8:** (b) and (c) no longer hold "while a question is open": they are the ruling. Added to (b): no request
  when the profile or the pool's view opens; `zether_anon_replay` only as its own request. The test's recorder
  also covers Task 6b's fetch, which is in the trace of opening the screens and never in the trace after a scan.
- **Task 11:** §23.16 is closed; nothing stays listed as open there.

### Controller calls of 2026-12-28 (the owner may override each)

1. **A `SpendableOlderRoot` note is not in the figure** (the ruling says `spendable`); it is drawn beside it.
2. **"The first use of the pool"** is the first opening of the Zether pool's screens of a chain in a process, not
   the first proving operation: the fetch then never follows from what a scan found.
3. **The issuer's, the ASP's and the auditor's calls are on no screen** of the TUI; the CLI offers them.
4. **`zether-anon` is in the TUI's default set** (former open point 1, reading A): the five screens are ruled for
   the end-user client, and a build without them would be a second TUI.
5. **Each second confirmation is a review of its own** (former open point 3, reading A), as the SDK gives it: one
   prepared value a review.

## Prerequisites: what L7 waits for

The spec's "Build when": L6 is merged (ZAP-0071); "this spec closes only after L4 and L6 are reviewed clean". Part
B waits for two more things: `clients/scaas-tui` in `dev`, and the owner's word for the L7 code. The screens are
ruled (CLI-TUI-0035 (1)). Every row of the table below is in `dev` today.

| Lower-layer output | From | Read here by |
|---|---|---|
| feature `zether-anon` of `scaas-sdk`, its bit; the refusal codes of ZAP-0077's last column by name (review Z-8) | L4 Task 1 | 2, 7 |
| the pool's operation classes in S3's machine: which decrypt in `prepare`, their states, no cancel | L4 Task 2 | 5, 8 |
| `zether_anon_scan`, `zether_anon_notes`; each note's state by name and what each tier shows (ZAP-0078) | L4 Tasks 7, 16 | 4, 8 |
| the prepared values of the deposits, the withdraws, the ragequit and its cooperative form, the KEM version, the published request, the exclusion and the ASP root, each with its review fields | L4 Tasks 11, 14, 20–24, 26 | 3 |
| the wallet's warnings and the paused token's line as items of the review or of the note (ZAP-0052, ZAP-0059) | L4 Tasks 7, 22 | 3, 4 |
| the self-relay's confirmation that names the link; the rebuild for another relayer at a new fee | L4 Tasks 22, 28 | 3, 5 |
| the terminal facts (landed, consumed, expired); two attempts live | L4 Tasks 25, 28 | 5 |
| `zether_anon_view_key_export`, `zether_anon_view_key_import`; `AnonTierRefused` | L4 Task 16 | 6 |
| the pool's events | L4 Task 31 | 5, 8 |
| the paired traces at the SDK; the call that ends a preview without sending | L4 Tasks 29, 30 | 8 |
| the display check: ZAP-0075's row per step | L3 Task 19 | 3 |
| the bindings every client links (ZAP-0086); the view key's bytes as `SecretBytes` only | L6 Task 13 | 1 (the TUI links the crate, not a binding) |
| the SDK tests' fake chain with the pool token and its request record | L4 Task 4 and after | 8, 10 |
| L6 merged into `dev`; L4 and L6 reviewed clean | L6 Task 18 | every task |

**From branch `scaas-tui`** (not merged; `b5c5c1fa3` when this plan was written): everything under
"Architecture", the TUI's gate runner (`clients/scaas-tui/runs/2026-11-17-scaas-tui-gates.sh`), its golden frames
(`tests/golden/`) and its headless App driver. If the branch changes these before it merges, the tasks follow the
merged tree; a name above that no longer exists is replaced by what holds its role.

**From scaas-app's repository:** its view-model contract (`app-common/viewmodel/`) and its flow fixtures, which the
TUI pins and replays (CLI-TUI-0019, SPECIFIED, nothing built). Not readable from this repository; Task 1 hands a
list over and Task 9 waits for what comes back.

## Global Constraints

- AGENTS.md in full; "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo`) through `scripts/capped`, foreground, never inside `timeout`; no background shell, no
  `sleep` loop, no `anvil` left running.
- **A client draws; it decides nothing.** A state, a warning, a review line, a refusal's code are the SDK's and are
  drawn under the SDK's name (ZAP-0083's table). A check, a default, a retry, a read or a timer a screen would add
  is refused in review (CLI-TUI-0003, CLI-TUI-0017).
- **No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)): a client does nothing that another party can observe
  because of what a scan, an imported opening or a decrypted value gave. By ruling
  ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (3), (4)): no notification, no scan the user did not ask for, no
  request after a scan's result.
- **No secret on screen, in scrollback, on the clipboard or in a log** (CLI-TUI-0004): a view key's bytes are a
  secret (ZAP-0087) and are never drawn, copied, logged or shown as a code.
- **A revocable note is never money** (ZAP-0059, ZAP-0083): never drawn as settled, never added into a figure.
- **Never "failed" or "cancelled" for a row that may still land** (ZAP-0077; OPL-0008); no cancel is offered for a
  pool operation.
- **No client or consumer name in the SDK, the node or current docs.** What Task 1 writes about scaas-app's
  contract names it as the component docs already do (the stack, CLI-TUI-0019) and nothing else.
- Zether ≠ PQZ on every screen and in every test: the pool's views sit with the Zether family, apart from PQZ's.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing.
- **Mutants:** one runner, `clients/scaas-tui/runs/2026-12-09-zether-pool-l7-mutants.py`, as the TUI's own runners
  are, through `scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), a list per task
  chosen by `ZPL7_TASK=<n>`, record beside it. Each mutant names its killing test and that test's failure text;
  "killed elsewhere" is a survivor. The guard refuses a target that differs from `HEAD`: the task's commit first,
  the mutants against that SHA, the last commit the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): screen names,
  key bindings, wording beyond the SDK's names, test and file names are the build's.
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify": a task runs its own suites, its mutants and the golden frames it moves; the matrix
runs once at the round end.

- **G-tui** (every Part B task), from `clients/scaas-tui`: `../../scripts/capped cargo test --locked --features
  <the pool cell> --test <the task's tests>`, the same in the default cell where the task edits a shared file, and
  `../../scripts/capped cargo clippy --locked --all-targets --features <the pool cell> -- -D warnings`. A golden
  frame that moves is regenerated by the TUI's own means and named old → new in the commit.
- **G-tree** (Task 2): `--test feature_tree`, `--test term`.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`. **G-fmt:**
  `scripts/format.sh --check` over every language.
- **G-round:** Task 12.

## Review Focus

1. **A note drawn as money.** A revocable note in a total, a view handle's notes as a balance, `unknown` as 0
   (Task 4).
2. **Confirm live before the last line.** A pool review whose ZAP-0075 row or a warning is below the fold when the
   gate opens; an approval (a withdraw, the cooperative proof) that skips the screen because nothing is signed
   (Task 3).
3. **Something another party can see because of a scan.** A read, a notification, a chat message, a log line that
   leaves, a timer started by a note found (Task 8).
4. **The view key on the terminal.** In a frame, in scrollback after the alternate screen closes, in an OSC 52
   sequence, in the log, in an error's detail (Task 6).
5. **A pool row with a cancel.** The activity list offers wait, resend and cancel for a lane's operation; a pool
   row offered the same (Task 5).

## File Structure

Roles are the spec's; names are controller call 1.

| Path | Responsibility | Task |
|---|---|---|
| `docs/superpowers/specs/2026-11-30-zether-anonymity-clients.md` (a new subsection after §23.16) | what a view-model contract must carry for a pool screen, as a list for scaas-app's repository | 1 |
| `clients/scaas-tui/Cargo.toml`, `Cargo.lock`, `tests/feature_tree.rs`, `tests/term.rs`, `tests/review.rs` (`review_complete_both_ways`) | feature `zether-anon` passed through; the SDK's pool entries offered or named | 2 |
| `clients/scaas-tui/src/vm/` and `src/ui/` (the pool's views beside the Zether family's; the review, the activity list and the error table only where a pool row needs a line) | the screens | 3–7 |
| `clients/scaas-tui/tests/` (new files beside `confidential.rs`, `review.rs`, `activity.rs`, `errors.rs`), `tests/golden/` | §23.15's rows; the trace test; the frames | 3–8 |
| `clients/scaas-tui/tests/e2e.rs` | the local e2e (ignored tests) | 10 |
| `docs/clients/scaas-tui.md`, the L7 spec's status line, `docs/superpowers/specs/README.md` | status tags | 11 |
| `clients/scaas-tui/runs/2026-12-09-zether-pool-l7-*` | the mutant runner, its records, the summary | 2–12 |

## Controller calls (the owner may override each)

1. **Names and wording.** Screen and file names, keys, test names. The words the spec fixes are drawn as written:
   "watched", "received; this handle does not report spend status", `unknown`, `unverified`, the SDK's state names,
   the refusal codes.
2. **Where the list for the contract is written.** As a subsection of the L7 spec (a spec edit, written by a fresh
   Fable agent per [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)), not as a new doc: it is ZAP-0083 read for a
   contract, and it adds no rule id.
3. **The pool's views sit with the Zether family** in the TUI (`vm::confidential`'s `Family::Zether`), under the
   TUI's own feature `zether-anon`, which takes its `zether` and passes the SDK's. Whether that feature is in the
   TUI's default set is open point 1.

---

## Part A — the view-model contract (this repository's part)

### Task 1: What a view-model contract must carry for a pool screen (ZAP-0083; CLI-TUI-0019; Q-T3)

**Files:** Modify `docs/superpowers/specs/2026-11-30-zether-anonymity-clients.md` (a new subsection, SPECIFIED). A
spec edit: written by a fresh Fable agent, reviewed by another. No code. No file of scaas-app's repository.

**Written 2026-12-28** as the spec's §23.17 (the screens are ruled, CLI-TUI-0035 (1)); what follows is the brief it
was written from, kept for its review.

**Required properties of the subsection:** it is a list of properties, not of screens (the screens are question
1's answer, added as the answer gives them); each item points at the rule it reads, and none is new: a pool
review's view-model carries every review field of the SDK's prepared value and each line of ZAP-0075's row, with
"every line drawn" as state the gate reads (as Q-T3 hands the signing-safety state); an approval that signs
nothing passes the same view-model; a note's view-model carries the SDK's state name and, for a revocable note,
its depositor, and is summed only through the one figure's field (CLI-TUI-0035 (2)); a view handle's
view-model has the tier's display words and no balance field; an operation's view-model has the SDK's states and
no cancel action for a pool class; the view-key export's view-model has a target the user names and **no field
that holds the key's bytes**; the scan's view-model takes the ASP lists' files the user names (ZAP-0083's row,
controller call 2026-12-13) and no list fetched for a match; a refusal is its code; no view-model has a field that a scan's result, an imported
opening or a decrypted value fills and that a service outside the device reads. It says which parts are scaas-app's
alone (its screens, its tests, the phone's export targets) and that the browser is PLANNED.

**Restated from the spec (round 2):** ZAP-0083 with verdict Z-1: the view-model carries the export's `check`, the import's recomputed `check` and the `zether_anon_view_key_check_confirm` entry.

- [ ] **Step 1:** write the subsection from ZAP-0083's table, row by row.
- [ ] **Step 2:** G-docs; commit `specs L7: what a view-model contract carries for the Zether pool`. A review of
  the edit follows the skill `scaas-review`; the reviewer is not the writer. The list is then handed to scaas-app's
  owner as Q-T3 says such lists are; this repository tracks nothing of that repository's work.

**Closes:** this repository's part of §23.13's scaas-app row.

## Part B — `scaas-tui` (starts only when the owner resumes the TUI and its branch is merged)

Every task of this part **waits for** the three conditions of § Prerequisites and for L6's merge; they are not
repeated per task.

### Task 2: Baseline: the feature and the entries offered (§23.13's first row; CLI-TUI-0017)

**Files:** Modify `clients/scaas-tui/Cargo.toml`, `Cargo.lock`, `tests/feature_tree.rs`, `tests/term.rs`,
`tests/review.rs`

**Required properties:** the TUI has the pool only in a build with its feature `zether-anon`, which takes the
TUI's `zether` and passes the SDK's; a build without it has no pool view, form or row (`feature_tree`'s check, with
its scratch-manifest control); the start check's feature bits ask for the pool's bit only in that build;
`review_complete_both_ways` holds with the pool built in: every pool entry of the SDK's entry list is either
offered by a task of this part or named with why it is not (the issuer's and the ASP's entries: the TUI's `admin`
feature, or not offered), and no row is left unassigned.

- [ ] **Step 1: tests:** the feature's rows in `feature_tree`; the pool's rows in `review_complete_both_ways`.
  Red: the feature does not exist; the pool's entries are unassigned.
- [ ] **Steps 2–4:** the feature and the assignments; green; G-tui, G-tree.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=2`): `tui-anon-without-zether` (the feature no longer takes `zether`),
  `tui-pool-entry-unassigned` (one pool entry dropped from the table), each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T2: the TUI's zether-anon feature and the pool's entries`.

### Task 3: Every row on screen (§23.15 row 1; ZAP-0083's first row; CLI-TUI-0002, CLI-TUI-0008; ZAP-0075)

**Files:** Modify `src/vm/` and `src/ui/` (the pool's forms; the review only where a pool line needs it); Test a
new file beside `tests/review.rs`

**Required properties:** for **each** pool operation the TUI offers (both deposits, both withdraws, the ragequit,
the cooperative exit's owner proof and the depositor's signature, the KEM version, the published request, the
registration with a `payment_kem` switch on, and the issuer's and ASP's entries if Task 2 offers them): every field of the pool struct and every line of ZAP-0075's row
for the step, the SDK's warnings among them (a full public withdraw of a known value; a recipient linked to the
depositor), is drawn before the confirm key is live, and the key is dead until the last line was drawn
(CLI-TUI-0002's test, run per pool operation over the review fields the SDK's prepare gives, as data); the
withdraws and the cooperative ragequit's owner proof are approved, not signed, and pass the same screen and gate;
the self-relay's confirmation that names the link, and a rebuild for another relayer at a new fee, are each a
review of their own through the same gate, never a prompt beside it; while a proof runs the form says so and takes
no key, as the Zether family's forms do. The registration draws what the SDK's `review_register` returns (owner 2026-12-13: the user sees the
review and the quote first, then decides to sign): every write in order, a `cacheExpandedKey` part and a
`setKemKey` fill included, with its rows (ZAP-0075's registration row with each family's `kemPkHash` or the
family left out) and its quote from the gas table, through the gate before `prepare_register` is called:
cancelled at the gate, zero signatures and zero sends, "nothing was signed"; gone on, `prepare_register` is
called with the value that was drawn, unchanged; each signed write then passes the gate with its own quote when
the one before it has landed; a write cancelled or refused there, the first included, leaves the earlier writes'
operations drawn with their SDK states and the form saying which signatures were made ("no payment KEM record was signed" where the registration carried none; "nothing was signed" where its writes carried no signature, round-6 rereads Z6-3, P6-2) and that the unsent writes were dropped (CLI-TUI-0009's Change of
2026-12-13; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5; review Z-3; round-3 rereads Z3-1, Z3-3).

- [ ] **Step 1: tests:** the registration cancelled at the gate (signature and send counters at zero;
  confirmed as the control: the signed writes equal to the drawn payloads outside the signature bytes under a
  prover whose two runs differ, one transaction and split, the value passed the one drawn); a registration with a
  missing cache part and one with a hash-committed KEM key: every write and quote drawn before the confirm is live
  (one `register` as the control); the first write cancelled after the signatures (zero sends, the form naming the
  signatures and not saying nothing was signed); a split's second write cancelled (the first drawn with its SDK
  state); a registry listing no family: the cancel's text says no payment KEM record was signed (one carried
  family as the control); per pool operation, `every field and every ZAP-0075 line drawn before confirm` and
  `confirm dead until the last line`, with a transfer's review as the control; the approval without a signature
  through the gate; the rebuilt fee asked again. Red: no pool form exists.
- [ ] **Steps 2–4:** the forms; green; G-tui; the new golden frames.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=3`): `pool-review-line-dropped` (one ZAP-0075 line filtered out of the
  document), `pool-approval-skips-gate` (the withdraw submitted without the review), `pool-warning-below-gate`
  (the warning appended after the gate opened), `rebuild-fee-not-reviewed`, `register-signs-before-gate`, `register-review-not-the-sdks` (the row built in the TUI), `register-signs-another-review` (a second `review_register`'s value signed, not the one drawn), `register-review-omits-a-write`, `register-cancel-says-nothing-signed`, `register-cancel-counts-kem-unsigned`, each
  killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T3: the pool's reviews`.

**Closes:** §23.15 row 1.

### Task 4: The notes and their states (§23.15 rows 2 and 3; ZAP-0078; ZAP-0059)

**Files:** Modify `src/vm/` and `src/ui/` (the notes view); Test a new file beside `tests/confidential.rs`

**The figure:** CLI-TUI-0035 (2), as the section of 2026-12-28 gives it.

**Required properties:** each note is drawn with the SDK's state under its name; a revocable note is drawn with
its depositor and as revocable, never as settled and never added into any figure, a spendable note beside it as
the control; on a view handle the notes are drawn as "watched" (full) or "received; this handle does not report
spend status" (incoming), never as a balance; `unknown` and `unverified` are drawn as those words, never as a
number or a blank; the paused token's line ("the depositor can still revoke it and the payee cannot withdraw") is
drawn on the note as the SDK gives it; an excluded or revoked note is drawn as that state; "no verified witness"
and "spendable using an older root" with the SDK's line (spend before newer posts push that root out) as those
states. **The ASP lists** (ZAP-0083's row; controller call 2026-12-13, the owner may override; review Z-6): the
scan form takes one file the user names per posted root's whole leaf list, on the user's action, whatever the
wallet's notes match, read within the wallet's size limit and handed to the scan; the TUI parses nothing of it; a missing or oversized file is refused alone, drawn by its refusal code with nothing of it handed to the scan, the
other lists still handed to it, and a list the SDK refuses is drawn as `AspListRefused`; in each case a note a
verified older list includes is drawn "spendable using an older root" with its line, and one no usable list
includes "no verified witness" (round-3 reread P3-4's twin); but for the one figure of the section of 2026-12-28 nothing is added into the token's public balance or its Zether
account balance; the notes are read from the SDK each time the view opens and kept as the Zether family's
decrypted balances are (forgotten at the seed's lock, read by nothing the TUI does).

- [ ] **Step 1: tests** (§23.15): `a_revocable_note_is_not_money` (searched in every figure the frame draws;
  the spendable control); the view handle's two displays and no balance; `unknown` never a digit; a frame with
  mixed states holds no total; the ASP lists: a missing, an oversized and a malformed newer list, each beside a valid older one that
  includes the note (drawn "spendable using an older root" with its line and the refusal's code, in all three), the
  same three with no usable older list (drawn "no verified witness"), a valid newer list as the control. Red: no notes view exists.
- [ ] **Steps 2–4:** the view; green; G-tui; golden frames.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=4`): `revocable-in-total` (a total drawn that includes it),
  `view-handle-as-balance`, `unknown-as-zero`, `state-renamed` (a state drawn under a word of the TUI's),
  `older-root-line-dropped`, `asp-file-unbounded`, `asp-bad-file-stops-scan`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T4: the pool's notes and their states`.

**Closes:** §23.15 rows 2 and 3 (the notes' half).

### Task 5: Pool operations on the activity list (§23.15 row 3; ZAP-0083's third row; CLI-TUI-0003; S3)

**Files:** Modify `src/vm/activity.rs`, `src/ui/activity.rs` only where a pool row needs a line; Test a new file
beside `tests/activity.rs`

**Required properties:** a pool operation is drawn in the SDK's state, live until it lands, is consumed or
expires; a landed withdraw is drawn with the SDK's `payout: unproven` or `payout: proven`, never as paid to its
recipient when unproven, and an ASP root whose slot left the ring as the SDK's "sequence passed" (review Z-5; the
stated limit B-1 unchanged); a row that may still land is never drawn as failed or cancelled, whatever its send
answered and however long it waits; a withdraw consumed by the depositor's ragequit is drawn as the payee's note revoked, never paid;
two attempts of one withdraw are both drawn live until one lands; the list offers no cancel for a pool row (the
actions it offers for a lane's operation are absent, and the key does nothing), with a lane's operation as the
control; nothing is sent, resent or dropped by a timer, an event or a decrypted value: a pool event only redraws.

- [ ] **Step 1: tests** on the headless App with fixed states: one per terminal fact and per distinction
  (`payout: unproven` for two withdraws of one note with equal amount and fee to two recipients, `payout: proven`
  as the control; a rotated ASP slot as "sequence passed"); the live row past its wait;
  the two attempts; the cancel key on a pool row and on the control; an event that changes no command. Red where
  the list offers its usual actions.
- [ ] **Steps 2–4:** fix; green; G-tui.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=5`): `pool-row-cancel-offered`, `consumed-as-paid`, `live-as-failed`,
  `event-resends`, `unproven-as-paid`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T5: pool operations in the activity list`.

**Closes:** §23.15 row 3 (the operations' half); OPL-0008's wording at the TUI.

### Task 6: The view key (§23.15 row 4; ZAP-0083's fourth row; ZAP-0087; CLI-TUI-0004, CLI-TUI-0016)

**Files:** Modify `src/vm/` and `src/ui/` (the export and import dialogs); Test a new file beside `tests/seeds.rs`

**Required properties:** the export shows ZAP-0075's row through the review's gate, then the bytes go from the SDK
to the place the user names and to nothing else, as a new owner-only file created in one step (as L6 Task 9's
path): an existing path or a symlink there is refused, the destination left unchanged (ZAP-0082; review Z-1); the
key's bytes never appear in a drawn frame, in an OSC 52
sequence (the clipboard on or off), in the log or in an error's detail, at any size and in scrollback after the
alternate screen closes; the import takes a place the user names, never typed or pasted key text shown on screen; before
`zether_anon_view_key_import` is called the import dialog draws ZAP-0087's notice (the nodes read learn this device
watches `<ua>`, at import and at each later scan of a shared or full handle) and reads nothing until the user goes
on (review Z-2); `<ua>` is the UA the user names in the dialog, the call's input (round-4 reread P4-5's twin);
`AnonTierRefused` is drawn by its code for a tier or scope above the handle's; the import display lists every
registered version with its status as the SDK gives it. A phone's target is scaas-app's (CLI-TUI-0035 (5)).

**Restated from the spec (round 2):** §23.14's view-key row and §23.15 row 4 (verdict Z-1; round-2 reread Z2-3): the bytes are never drawn except `check`, the wire form's last field: the export screen draws it, the import screen draws the value `poolViewKeyImport` recomputed, each as 64 hex digits, and the import screen offers the confirm of `zether_anon_view_key_check_confirm` only with that value drawn. Test: the bytes before `check` in a drawn frame, an OSC 52 sequence or the log fail; `check` not drawn on either screen fails (drawn on both as the control); a request issued before the confirm fails.

- [ ] **Step 1: tests:** a known key under the test's fixed seed searched in every frame the App drew, in every
  byte the terminal writer was given (OSC 52 among them, the clipboard turned on) and in the log; the export
  before the gate refused; the control: a public id copied with the clipboard on is found; an export to an existing
  file and to a symlink refused with the target unchanged; a new export
  created under umask `000` readable and writable by its owner alone (round-3 reread Z3-4); the import cancelled at its notice with the request
  recorder empty, gone on as the control; the notice's drawn UA equal to the UA named in the dialog and to the `ua` the SDK's import and its recorded registry read were given, and bytes of another UA drawn as `Argument` with nothing kept (the genuine bytes as the control; round-4 reread P4-5's twin). Red: no dialog exists.
- [ ] **Steps 2–4:** the dialogs; green; G-tui.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=6`): `viewkey-drawn` (the bytes shown as a code), `viewkey-osc52`,
  `viewkey-logged`, `viewkey-export-before-gate`, `viewkey-overwrites`, `viewkey-file-0644` (the mode widened), `viewkey-import-before-notice`, `viewkey-notice-other-ua` (the notice drawn from the bytes' or the profile's UA, not the named one), each killed
  by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T6: the view key's export and import`.

**Closes:** §23.15 row 4.

### Task 6b: The reference string (CLI-TUI-0035 (8); the spec's §23.14 row and §23.15 row)

**Files:** Modify `src/vm/` and `src/ui/` (the pool's views); Test a new file beside `tests/confidential.rs`.
Order: after Task 2, beside Tasks 3 to 6. Mutants under `ZPL7_TASK=6b`.

**Required properties:** `zether_anon_load_reference` is called when the user first opens a Zether pool screen of
a chain in a process and `zether_anon_ready` is false, and at no other moment: not at start, not when the profile
opens, not after a scan; while it runs every pool screen draws that the reference string is being fetched, with
its size and the bytes received as the SDK reports them, and offers no operation that proves; its end is drawn as
loaded or by its refusal's code, and a retry is the user's; the crate holds no size of its own. **Waits for** the
SDK's client calls, Part 5; it is not built on a stand-in. The taxed payment's form on the withdraw screen
([its plan](2026-12-28-taxed-payment-clients.md), Task ZP1) stands behind this same gate.

- [ ] **Step 1: tests** over a fake source: the call's place in the recorder's trace (after the opening, before
  any scan; absent when the profile opens; absent a second time once ready); a proving form's confirm not offered
  while it runs (offered once ready as the control); `PoolTranscript` and `EndpointAllFailed` drawn by code and not
  retried by a clock advanced past any interval. Red: no call is made.
- [ ] **Steps 2–4:** the state and its lines; green; G-tui; golden frames.
- [ ] **Step 5: Mutants:** `reference-at-start`, `reference-after-scan`, `prove-offered-while-fetching`,
  `reference-retried-by-timer`, `byte-count-invented`, `size-held-in-the-crate`, each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T6b: the reference string at the first opening of the pool`.

### Task 7: The pool's refusals by their codes (ZAP-0083's fifth row; CLI-TUI-0005; CLI-SDK-0013)

**Files:** Modify the TUI's error table; Test `tests/errors.rs`

**Required properties:** each of the codes of ZAP-0077's last column (`ViewKeyCheckUnconfirmed` and
`AnonRecipientKeyMismatch` among them; review Z-8), `GasAboveTxCap`, and a contract error of
the pool under its own name are drawn by their code with a message, an unknown code as itself; text the TUI did
not write (a detail, a depositor's or an ASP's name) passes the inert filter; no pool refusal ends the session.
The TUI reads no refusal list (S6: no table line of RFP-0008 is its).

**Restated from the spec (round 2):** ZAP-0077's new refusals `ViewKeyCheckUnconfirmed` (verdict Z-1) and `AnonRecipientKeyMismatch` (round-2 review Z-13) are drawn by their names.

- [ ] **Step 1: test:** `errors_by_code` over the pool's codes, each named; the control: a code the table lacks is
  drawn as itself. Red: the pool's codes have no message.
- [ ] **Steps 2–4:** the rows; green; G-tui.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=7`): `pool-code-renamed` (one code drawn under another name), killed by the
  test.
- [ ] **Step 6: Commit** `zether-pool L7 T7: the pool's refusals by code`.

### Task 8: Nothing another party can observe: scans, previews, the trace (ZAP-0083's sixth row; §23.16; S4 §6)

**Files:** Test a new file; code only where a test goes red

**Builds:** CLI-TUI-0035 (3) and (4) in parts (b) and (c), and [CLI-TUI-0037](../../decisions/CLI-TUI-0037.md)'s clock (the spec's §23.15 row "the next request's moment"; mutants `live-at-return`, `step-from-return`, `sent-at-boundary`). Nothing else is waited for.

**Required properties:** with every outward client of the TUI replaced by a recorder (the SDK's endpoints and
gateways on the fake chain, the Matrix stack under `pqchat`, any other socket the process opens): **(a)** for each
pool class L4 Task 2 marked as decrypting in `prepare`, the multiset of requests is the same for a refused
preview, a successful preview cancelled at the gate, a successful preview never answered (the review left open
past the prepared value's expiry; the App closed) and a successful preview whose quote was shown and cancelled;
after each, the profile's stores, an export and the log hold nothing of the preview (BCF-0005); a refused preview
is shown on the device only; **(b)** a scan runs only on the user's action (CLI-TUI-0035 (3): no interval,
no scan at open), and the requests after a scan that accepted a note equal those after a scan that accepted none,
as do the requests after a merged and a refused import of an opening; **(c)** no notification of any kind is made
for a pool event (CLI-TUI-0035 (4)), and a pool event starts no request. What binds today is CLI-SDK-0010,
ARCH-POS-0013 and §23.16's first paragraph; BCF-0004's wider words bind when CLI-SDK-0038 is ruled, and the test
is written so that ruling adds outcomes, not a second recorder.

- [ ] **Step 1: tests:** (a) the paired traces per decrypting class, with a submitted operation as the control
  (its trace differs: the send); (b) the two scan traces and the two import traces; a clock advanced past any
  interval with the notes view open: no scan; (c) the recorder empty after a note-received event. Red only where
  the TUI adds a request; if green at once, the mutants are the proof it can fail.
- [ ] **Steps 2–4:** fix what is red; G-tui in the pool cell and with `pqchat`.
- [ ] **Step 5: Mutants** (`ZPL7_TASK=8`), S4 §6's and the spec's: one request added after a successful preview
  (a balance read when the review opens); a draft of the prepared value written to the profile at the gate; a
  re-scan started by a note-received event; a scan on a timer; each killed by its test.
- [ ] **Step 6: Commit** `zether-pool L7 T8: pool scans and previews leave one trace at the TUI`.

**Closes:** S4 §6's client row for the Zether pool at the TUI; ZAP-0083's sixth row.

### Task 9: The contract's pool fixtures replayed (CLI-TUI-0019 B1)

**Files:** the TUI's pin and replay, where they exist by then

**Waits also for:** Task 1's list taken into scaas-app's contract, with flow fixtures for the pool; and the TUI's
replay of that contract existing at all (CLI-TUI-0019 is SPECIFIED, nothing built: building the replay itself is
the TUI's own plan, not this one).

**Required properties:** the TUI's pin moves to a scaas-app commit whose fixtures hold the pool's flows; the
replay runs them and the TUI's pool views pass; this repository gains no dependency on scaas-app. If the replay
does not exist when Part B ends, this task is recorded as waiting and does not hold the round.

- [ ] **Step 1:** move the pin; run the replay; G-tui. Commit `zether-pool L7 T9: the contract's pool fixtures`.

### Task 10: The local end-to-end (what CI does not run)

**Files:** Modify `clients/scaas-tui/tests/e2e.rs` (ignored tests, as today's)

**Waits also for:** L4 Task 34 (its anvil token).

**Required properties:** the App and the Runner over a real `Sdk` on anvil with the pool token: a public deposit
through its review and gate to its chain fact, the payee's scan on the user's action and its note drawn with its
state, a withdraw drawn live then landed. No timing is read from the run.

- [ ] **Step 1:** write the ignored tests; run them alone (ask the owner before the run if other sessions are
  busy); record `step | commit | rc | counts`; commit `zether-pool L7 T10: local e2e`.

### Task 11: Component docs and status tags

**Files:** Modify `docs/clients/scaas-tui.md` (the pool's views under the rules that exist; no new rule id), the L7
spec's status line and §23.13's table, the overview's layer table, `docs/superpowers/specs/README.md`

- [ ] **Step 1:** BUILT only where code and tests exist, with the commit; scaas-app's rows and the browser stay
  PLANNED; §23.16 is closed.
- [ ] **Step 2:** G-docs, `python3 scripts/test_docs_check.py`; commit `zether-pool L7 T11: docs`.

### Task 12: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** on the final tree: G-fmt over every language; the TUI's gate runner's rows for the pool cell;
  the whole mutant list once more (`ZPL7_TASK=all`), the summary committed.
- [ ] **Step 2:** the full matrix on CI, dispatched by hand on the branch after the owner's word to push (secret
  scan of the outgoing diff first, `runs/` and the golden frames included, read the hits, then push by explicit
  SHA): `gh workflow run ci.yml --ref zether-pool-l7 -f full=ci-full` (the TUI's job as the merge of `scaas-tui`
  left it, with the pool cell added in this round and its header line; `scaas-sdk`, `scaas-cli`, the docs job).
- [ ] **Step 3:** what CI does not run, on the machine: Task 10, and the TUI's PTY tests if its job leaves them
  local.
- [ ] **Step 4:** record `clients/scaas-tui/runs/2026-12-09-zether-pool-l7-summary.txt` (`step | commit | rc |
  counts`, the CI run's URL). Any edit after it restarts it.
- [ ] **Step 5:** a `scaas-review` round (skill `scaas-review`; every dimension of `docs/review.md`; one area for
  the client layer, a cross-layer area (L4 ↔ L7: each state, warning and review line against what is drawn; L6 ↔
  L7), a cryptography area (the view key's custody on a terminal; nothing else new) and an adversarial area: a
  depositor who revokes after the payee saw the note, a payer who chose the delivery and watches for a reaction,
  a hostile terminal and its scrollback), looped until no P0, P1 or P2 is open; each P0–P2 verified before it is
  fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Until an AI audit round covers it: **UNAUDITED**.
- [ ] **Step 6:** report and hand-off, **only if** `gh run view <run id> --json headSha,conclusion` shows
  `conclusion = success` and `headSha` equal to `git rev-parse HEAD` of the branch; otherwise back to Step 2. No
  merge by an agent: the owner merges into `dev`.

---

## Execution notes

- **Two parts, two clocks.** Task 1 is written (the spec's §23.17); its review may run at once. Tasks 2–12 and
  6b start after `clients/scaas-tui` is in `dev` and on the owner's word for the L7 code; until then no worktree,
  no branch and no file of the TUI is touched for this plan.
- **Order of Part B.** 2 first; 3, 4 and 6 side by side (their own views); 5 after 3; 7 beside them; 8 after 3
  and 4; 9 when its inputs exist; 10, 11, 12 last.
- **Re-read the branch at the start.** This plan read `scaas-tui` at `b5c5c1fa3`; the first step of Task 2 is to
  read the merged tree and correct every path above that moved, in the plan's own commit.
- **A state, a line or a warning the TUI needs and the SDK does not give** is an L4 finding: it goes back with its
  property and test; the TUI computes none (CLI-TUI-0017).
- **Gate once on the final tree:** the matrix runs at Task 12 only.
- **No PQZ gate, no forge suite, no vector moves.**

## Open points for the owner

**The spec's questions (§23.16) are answered** ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); none is open. The
former points 1 and 3 of this plan are taken as controller calls (the section of 2026-12-28), point 2 is moot (the
answers came before the build), point 4 is the spec's §23.14a.

Ruled 2026-12-28 as controller calls (the owner may override): a `SpendableOlderRoot` note is not in the figure;
the first use is the first opening of the pool's screens; the reference string's size and progress and the import
notice's text come from the SDK first ([its plan](2026-12-28-sdk-client-calls.md)), and Tasks 6 (the import dialog) and 6b wait for it;
`zether-anon` joins the TUI's default features with these screens (Task 2).

**The owner's order.** The Zether pool's screens need the TUI in `dev` and those SDK calls
([the order](2026-12-28-l7-order.md), row 8), while the owner's order puts the L7 code after the PQZ pool's L6 and
the second auditor. This plan follows the owner's order.

## Appendix — rule → task

| Rule | Covered by | Note |
|---|---|---|
| ZAP-0083 signing screens (ZAP-0075's terms) | 3 | per pool operation |
| ZAP-0083 note states; a revocable note never settled money | 4 | CLI-TUI-0035 (2) |
| ZAP-0083 scaas-app: default build none, `scaas` flag through the SDK | 1 | that repository's work is its own |
| ZAP-0083 the browser | — | PLANNED with CLI-SDK-0037 |
| §23.14 rows 1–7 | 3, 4, 5, 6, 7, 8, 3 and 4 | in the table's order |
| §23.15 rows 1–4 | 3, 4, 4 and 5, 6 | each with its control and mutants |
| §23.16 | — | closed by [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md); its eight points by task: the section of 2026-12-28 |
| §23.17 | 1 | written 2026-12-28 |
| CLI-TUI-0019 | 1, 9 | the replay itself: the TUI's own plan |
| S3 (states, no cancel) at the TUI | 5 | the machine: L4 Tasks 2, 28 |
| S4 BCF-0001, -0003, -0005 at a client | 8 | CLI-SDK-0038 open |
| S4 BCF-0006 | — | the TUI is native; the wasm32 pause is a browser client's |
| S6 | 7 | the TUI reads no refusal list |
