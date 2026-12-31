# The pool screens of `scaas-tui`, screen by screen (Zether's pool and PQZ's pool) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, a frame written ahead (2026-12-30). Not reviewed, nothing built or run. Written by reading `dev`
at `6f562b1f7` and branch `offchain-pool-landing` at `33111d53c`. The code of L7 starts on the owner's word, after
the PQZ pool's L6 and the second auditor ([the order of L7](2026-12-28-l7-order.md), rows 8, 12 and 14). Everything
cryptographic below this layer is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).
**Zether ≠ PQZ:** the two pools have their own screens, their own parts here, their own branches, tests and mutant
lists; no view, list or figure holds both.

**Goal:** the five screens of each pool in `scaas-tui` (receive, deposit, withdraw, exit, view key), each stated
by its SDK calls, what is drawn before a signature, its refusals by name, its tests with a negative and that
negative's control, and its mutants; with what the landing of `OFFCHAIN` PQZ tokens added (the reviews of a handed
request, the proof carried or its hash alone) and, in a section of its own that waits, the second auditor.

**How it stands beside the two older plans.** [The Zether pool's L7](2026-12-09-zether-anonymity-l7.md) and
[the PQZ pool's L7](2026-12-09-pqz-anonymity-l7.md) are ordered by property (every row on screen, the notes, the
activity list, the view key, the refusals, nothing observable); their tasks, tests and mutants stand. This plan is
ordered by screen: each row below names the older task that builds it and adds only what those plans do not hold.
Where this plan and an older task differ on a point this plan adds (Parts P-L, S and the step table), this plan
holds; on everything else the older task holds; the specs
([Zether §23.14 to §23.15](../specs/2026-11-30-zether-anonymity-clients.md),
[PQZ §28.14 to §28.15](../specs/2026-11-30-pqz-anonymity-clients.md)) hold over both.

**What it does not build:** nothing in scaas-app's repository or the browser; no pool operation in the node
console ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (6)); no pool screen of a group account (the same, (1));
the taxed payment from a note ([its plan](2026-12-28-taxed-payment-clients.md)); the issuer's, the ASP's and the
state auditor's calls (the CLI offers them); no cryptography, transport or byte format in the client
([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)); no SDK call (a call a screen lacks is the SDK's plan's,
and the screen waits for it).

**Tech stack:** Rust 1.100.1, ratatui and crossterm at the TUI's pins; Python 3 stdlib (the mutant runner on
`scripts/mutant_guard.py`, [ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)).

**Names.** Call, state and refusal names below are the SDK's as read; the first step of each part reads the merged
tree again and corrects, in the plan's own commit, every name that moved. Test, file, screen and key names are the
build's ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); none is fixed here, and no signature is written here.

## 1. What is fixed

Owner, 2026-12-28 ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)), and the controller calls beside it
([CLI-TUI-0036](../../decisions/CLI-TUI-0036.md), [CLI-TUI-0037](../../decisions/CLI-TUI-0037.md); the owner may
override those). Each line is held by a test of §4:

| # | Fixed | Held by |
|---|---|---|
| F1 | Five screens a pool: receive, deposit, withdraw, exit (the ragequit), view key | the entry table both ways (§4, "entries") |
| F2 | One figure: the sum of notes in the state `Spendable` with a known value (on PQZ, without an `apart` mark); apart from the public balance and from the confidential account balance. `SpendableOlderRoot` is drawn beside it and is not summed. A view handle draws no figure | "the one figure" |
| F3 | A scan, a replay, a view scan and the import of an opening run only on the user's request on that screen | the request recorder |
| F4 | No notice of a received or changed note: no line outside the pool's own view, no badge, no sound | the request recorder; the frames of every other view |
| F5 | The view key's export goes to a path the user types; a phone's target is scaas-app's, and a synchronised folder is refused there. The TUI claims no check for a synchronised folder | the export's tests |
| F6 | What an `OFFCHAIN` token's verifier learns is drawn in the review before signing, and nowhere else | "learns only in the review" |
| F7 | Zether's reference file is fetched at the first opening of the Zether pool's screens of a chain in a process, with its progress and size | the reference's tests |
| F8 | After a read, the controls that ask a node become live one step of 10 seconds after that read's request, on the device's monotonic clock, never at its return | "the step" |
| F9 | No interim screen: a screen is built on the SDK's call that stands and is absent until it does; nothing stands in for a missing call, and a second confirmation is a review of its own through the same gate, never a prompt beside it | the entry table; the gate's tests |
| F10 | No automatic receipt: after a note was found, an opening imported or a payment landed, the client sends, writes and shows to another party nothing by itself ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)) | the request recorder |

## 2. What it stands on

| Below | Where | What the screens wait for |
|---|---|---|
| `clients/scaas-tui` in `dev` | [the TUI onto dev](2026-12-28-scaas-tui-onto-dev.md), S1 to S11 | all of it: the review gate, the activity list, the error table, the user profile (S8), the PTY harness (S9), the closing review (S10) |
| The Zether pool's SDK calls | in `dev` | nothing |
| The PQZ pool's SDK calls | in `dev` (L4, L6) | nothing for a `PRECOMPILE` token |
| The landing of `OFFCHAIN` PQZ tokens | branch `offchain-pool-landing`, [its plan](2026-12-29-offchain-pool-landing.md); the handed request's reviews are rule PQP-0172 of the PQZ pool's SDK spec on that branch | Part P-L waits for that branch in `dev` |
| The proof carried or its hash | [PQP-0171](../specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0171), [CTR-PQZ-0082](../../decisions/CTR-PQZ-0082.md); the contract side is the second auditor plan's Task PH | Part P-L's lines on a `HASH` token wait for it |
| The view-key import's notice (Zether), the reference file's progress and size, the review's line of what the verifier learns | [the SDK's client calls](2026-12-28-sdk-client-calls.md), Parts 4, 5, 6 | the rows that name them |
| The second auditor | [its plan](2026-12-27-second-auditor.md), Z11 (Zether) and P14 (PQZ) | Part S, whole |

## 3. One step or two

What a person starts once and what is owed afterwards. The SDK chooses the form; the client asks no question
about it and draws what the first review prices.

| Operation | Zether's pool | PQZ's pool |
|---|---|---|
| Public deposit | one transaction | one transaction |
| Hidden deposit | one transaction, through a relayer | **two steps.** Step 1, then step 2, which is owed with no deadline and drawn as owed (state `Pending`); the user starts it (`pqz_anon_deposit_complete`), a review of its own. Never drawn as done, failed or optional |
| Withdraw to a public amount | one transaction | one transaction |
| Withdraw to a hidden credit | one transaction (`zether_anon_withdraw_hidden`); the auditor's copy is inside it, there is no link step | **by the token's `poolWithdrawForm()`**, which the SDK reads: the merged form is one transaction and exists on a `PRECOMPILE` token only; the two-step form is step A, then step B, and is the form of every `OFFCHAIN` token |
| The auditor's link | none | a transaction of its own between step A and step B, on a token whose auditor reads links: the two-step withdraw is then three transactions. One call of `pqz_anon_withdraw_owed` sends one of them: the link first, then step B |
| Another attempt of a withdraw | one operation, two attempts, at most one lands (`zether_anon_withdraw_next`) | the same (`pqz_anon_withdraw_next`) |
| Ragequit | one transaction; the cooperative exit is two parties, one transaction | the same |
| A receive plan (a KEM version, a request, a published request) | one to three writes, each quoted and confirmed; the later ones drawn as owed | the same |
| A handed request (`OFFCHAIN` only) | none | two acts of the signing party: the review, then the signature that takes the review back (Part P-L) |

**`GasUnquoted` on the deposit and withdraw screens (Part P), and on the exit's hidden payout.** Where the chain
profile holds no gas row for the form, the SDK refuses an operation that owes a further transaction before the proof
(PQP-0116's Change of 2026-12-30). The screens draw that code as **"this chain's figures are not in this release"**,
never as a failure of the note or of the network, and offer no retry; a one-transaction operation is still offered
by a gateway, with its quote drawn as having no gas figure. Test: the message for the code on each of the three
screens (control: with the rows, the review opens); mutant `gas-unquoted-as-generic-failure`.

**Required of every two-step row:** the first review shows every later transaction with its price; each later
step is started by the user, passes the gate as a review of its own and is sent by no timer, event or scan; what
is owed is drawn under the SDK's name (`PqzAnonOwes`, the withdraw state's `owes`) on the screen that started it
and on the activity list, across a restart.

## 4. Tests that hold for every screen

One harness, the headless App over a recorded SDK double, as the TUI's suites have it. Each is run once for the
Zether pool and once for the PQZ pool, in that pool's own test file.

| Test | Negative | Its control | Mutants |
|---|---|---|---|
| Entries: every pool entry of the SDK is on one of the five screens or named "not offered" with its reason, both ways (`review_complete_both_ways`) | an entry added to the SDK without a place turns it red | the list as built is green | `entry-unassigned`, `entry-on-two-screens` |
| The gate: every field of the prepared value and every line of the SDK's review (ZAP-0075's row, PQP-0114's row), warnings among them, is drawn before confirm is live | confirm pressed before the last line: zero signatures, zero sends | a transfer's review through the same gate | `pool-review-line-dropped`, `pool-approval-skips-gate`, `pool-warning-below-gate` |
| The one figure (F2) | a `Revocable`, a `SpendableOlderRoot`, an unknown-value and (PQZ) an `apart` note each leave the figure unchanged | the same note as `Spendable`, known and unmarked moves it by its value | `revocable-in-total`, `older-root-in-figure`, `apart-in-figure`, `figure-added-to-account-balance`, `figure-on-view-handle` |
| The request recorder (F3, F4, F10): opening the user profile, opening each view, an SDK event of a changed note, a scan's answer, an imported opening and a landed payment start no request, write and notice | each of those, with the recorder empty after it | the user's scan key makes exactly the scan's requests | `scan-on-open`, `scan-on-event`, `notice-of-received-note`, `request-after-scan-result` |
| The step (F8), on a fake monotonic clock | a control that asks a node, used 9 s after a read's request and again right at a late read's return: no request | at 10 s, and at the next multiple of 10 s after a late return: the request is made; a control that asks no node, cancel and leaving the view are live at once | `step-from-return`, `step-skipped-for-one-read`, `step-per-view` (the clock is the open user profile's), `step-from-what-was-read` |
| Refusals: each name of the screen's list is drawn by its code through the error table, both ways | a code the SDK holds without a message turns it red | a code with its message | `refusal-as-generic`, `two-codes-one-message` |
| No secret (CLI-TUI-0004): the view key's bytes, a seed and a passphrase are in no frame, byte stream, clipboard write or log | a canary in each, searched in all four | `check`, a public value, is found where it is drawn | `view-key-drawn`, `view-key-to-clipboard` |

A negative that passes for another reason is no test: each is first shown red on the mutant it names.

## Part Z: the Zether pool's screens

Branch `zether-pool-l7` from `dev`, after `scaas-tui` is in it. Mutant selector and runner as the older plan's.

| Screen | SDK calls | Drawn before a signature | Refusals by name | Tests: negative, control | Mutants | Older task |
|---|---|---|---|---|---|---|
| Before any | `zether_anon_ready`, `zether_anon_load_reference` | the reference file's size before the fetch, its progress during it (F7); no operation that proves is offered until `zether_anon_ready` | the fetch's own refusal by its code | a pool view opened a second time in the process fetches nothing; the fetch is in the trace of opening the screens and never in the trace after a scan (control: the first opening fetches once) | `reference-fetched-after-scan`, `reference-progress-absent` | 6b |
| Receive | `zether_anon_versions`, `zether_anon_dedications_confirm`; the plans `zether_anon_publish_kem`, `zether_anon_request`, `zether_anon_publish_request` through `zether_anon_receive_quote` then `zether_anon_receive_submit`; `zether_anon_receive_owed`, `zether_anon_receive_next`, `zether_anon_receive_resume`; `zether_anon_published_request`; `zether_anon_notes`; on request `zether_anon_scan`, `zether_anon_replay`, `zether_anon_import_opening` | each write of a plan with its quote, in order; the dedications to confirm; that anyone may land a pending published request | `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`, `SubmitPathNone`, `AnonRequestNone`, `OpeningRefused`, `AspListRefused` | a later write is not sent when the one before it lands (control: the user's key sends it); a note's state under its own name, fourteen names, one message each (control: a missing message is red) | `owed-step-sent-by-itself`, `state-renamed`, `amount-unknown-as-zero` | 3, 4 |
| Deposit | `zether_anon_payee_terms`, `zether_anon_deposit_public`; `zether_anon_relayers`, `zether_anon_deposit_hidden`; `zether_anon_resend_opening` | the payee's terms, confirmed before the deposit is prepared; the relayer and its fee; the auditor's choice as the SDK gives it | `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`, `NoFreeRelayer` | a deposit prepared before the terms were confirmed is not reachable (control: after the confirm it is); the resend's bytes go to the path the user names and to no request | `terms-after-prepare`, `resend-sent-by-client` | 3 |
| Withdraw | `zether_anon_withdraw_relayers`, `zether_anon_withdraw`, `zether_anon_withdraw_hidden`, `zether_anon_withdraw_next`, `zether_anon_withdraw_state` | the note by the position the list showed, the leg, the recipient, the amount, the relayer and fee; the SDK's warnings (a full public withdraw of a known value; a recipient linked to the depositor); for the own account, the confirmation that names the link, which the client never fills ([CLI-TUI-0034](../../decisions/CLI-TUI-0034.md) (8)) | `ReceiverUnregistered`, `AnonRequestForeign`, `KemHashMismatch`, `ConfirmationMissing`, `NoFreeRelayer` | the own account sends nothing without `ConfirmPayerLink` set by the user (control: with it, one send); a landed withdraw with `payout_proven` false is not drawn as paid (control: true is); two attempts both live until one lands | `link-confirmation-prefilled`, `unproven-as-paid`, `rebuild-fee-not-reviewed`, `pool-row-cancel-offered` | 3, 5 |
| Exit | `zether_anon_ragequit`; `zether_anon_ragequit_prove`, `zether_anon_ragequit_sign` | the note's value, typed by the user and compared by the SDK; for the cooperative exit the depositor and the value; the handoff file's fields before the depositor signs | `HandoffMismatch`, `Argument` (another value than the note's) | a handoff changed in one field is refused with no signature (control: unchanged, it signs); the handoff file holds no secret (the canary search) | `ragequit-value-prefilled`, `handoff-signed-unshown` | 3 |
| View key | `zether_anon_view_key_terms`, `zether_anon_view_key_export`; `zether_anon_view_key_import`, `zether_anon_view_key_check_confirm`; `zether_anon_view_notes`; on request `zether_anon_view_scan`, `zether_anon_view_import_opening`; `zether_anon_view_request`, `zether_anon_view_dedications_confirm` | export: the terms and `check` as 64 hex digits, the export called only with the `check` confirmed; import: the SDK's notice (which nodes learn that this device watches the UA) before any read, then `told` | `ViewKeyCheckUnconfirmed`, `ConfirmationMissing`, `AnonTierRefused`, `KemDedicationsUnconfirmed` | the export to an existing path or a symlink is refused and the file left unchanged (control: a new path gets an owner-only file); the import makes no read before the notice was passed (control: after it, the import's reads); a handle's notes as `Watched` or `Received`, no figure | `export-overwrites`, `import-reads-before-notice`, `notice-text-of-the-tui`, `figure-on-view-handle` | 6 |

- [ ] **Z-1** The first step of the older plan's Task 2 on the merged tree; the names of this table corrected.
- [ ] **Z-2 to Z-6** One screen a commit, in the table's order, each with its tests red first, its golden frames
  and its mutants killed; the tests of §4 in the pool's own file.
- [ ] **Z-7** The local end-to-end, the docs' status tags and the round end as the older plan's Tasks 10 to 12.

## Part P: the PQZ pool's screens

Branch `pqz-pool-l7` from `dev`, after `scaas-tui` is in it. This part holds for every token; Part P-L adds what an
`OFFCHAIN` token needs.

| Screen | SDK calls | Drawn before a signature | Refusals by name | Tests: negative, control | Mutants | Older task |
|---|---|---|---|---|---|---|
| Receive | `pqz_anon_versions`, `pqz_anon_dedications_confirm`; the plans `pqz_anon_publish_kem`, `pqz_anon_request`, `pqz_anon_publish_request` through `pqz_anon_receive_quote` then `pqz_anon_receive_submit`; `pqz_anon_receive_owed`, `pqz_anon_receive_next`, `pqz_anon_receive_resume`; `pqz_anon_published_request`; `pqz_anon_notes`; on request `pqz_anon_scan`, `pqz_anon_replay`, `pqz_anon_import_opening` | as the Zether row; each note's state (`PqzAnonNoteState`), amount (`PqzAnonAmount`), why it is held apart (`PqzAnonApart`) and the exit its state names (`PqzAnonExit`), each under its name; under `NAMED_ASP` the leaf lists come from files the user names | `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`, `PayoutBundleNotCurrent`, `SubmitPathNone`, `AnonRequestNone`, `OpeningRefused`, `PoolIndexRefused`, `AspListRefused`, `PqzSetMismatch` | as the Zether row; a leaf-list file over the limit is refused alone and the other lists still reach the scan (control: within the limit it is handed on) | `owed-step-sent-by-itself`, `state-renamed`, `apart-in-figure`, `asp-file-refusal-drops-all` | 3, 4 |
| Deposit | `pqz_anon_availability`; `pqz_anon_payee_terms`, `pqz_anon_deposit_public`; `pqz_anon_deposit_hidden`, `pqz_anon_deposit_complete` | the availability answer as the SDK gives it, before any funding is approved; the payee's terms; for the hidden deposit both steps with their prices in the first review, and that step 2 is owed with no deadline | `AnonDepositUnavailable`, `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, `AnonContinuationUnfit`, `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`, `GasUnquoted`, `GasAboveTxCap`, `SubmitPathNone` | a deposit whose availability read failed is not offered (control: an available answer offers it); a step 1 that landed with step 2 not landed is drawn as owed after a restart and is never sent by the client (control: the user's key sends it through a review) | `availability-computed-by-client`, `step2-sent-by-itself`, `pending-as-done`, `pending-as-failed` | 3, 5 |
| Withdraw | `pqz_anon_withdraw_relayers`, `pqz_anon_withdraw`, `pqz_anon_withdraw_next`, `pqz_anon_withdraw_state`, `pqz_anon_withdraw_owed` | the note by its position, the recipient, the payout (a public amount or a hidden credit), the change, the relayer and its fee schedule; **every transaction of the form the SDK chose** (§3) with its price; the SDK's warnings; for the person's own account, the link shown and `linked` set by the user | `ReceiverUnregistered`, `AnonContinuationUnfit`, `PayoutBundleRequired`, `PayoutBundleMismatch`, `AnonRequestForeign`, `KemHashMismatch`, `NoFreeRelayer`, `ConfirmationMissing`, `GasUnquoted`, `GasAboveTxCap` | the client offers no choice of form and draws the one the prepared value carries, for a token of each form (control: the other token draws the other form); the link, then step B, each drawn as owed and each sent only by the user's key; a next attempt is a review of its own with every earlier attempt that can still land beside it | `withdraw-form-chosen-by-client`, `owed-link-sent-by-itself`, `owed-as-done`, `linked-prefilled`, `earlier-attempt-hidden` | 3, 6 |
| Exit | `pqz_anon_ragequit`; `pqz_anon_ragequit_prove`, `pqz_anon_ragequit_sign` | the note's value typed by the user (a required field whatever the payout); the payout; for the cooperative exit the depositor, the value and every field of the handoff before the depositor signs | `AnonExitUnfit`, `HandoffMismatch`, `Argument` | as the Zether row | `ragequit-value-prefilled`, `handoff-signed-unshown` | 3 |
| View key | `pqz_anon_view_key_terms`, `pqz_anon_view_key_export`; `pqz_anon_view_key_import_notice`, `pqz_anon_view_key_import`, `pqz_anon_view_key_check_confirm`; `pqz_anon_view_notes`; on request `pqz_anon_view_scan`, `pqz_anon_view_import_opening`; `pqz_anon_view_request`, `pqz_anon_view_dedications_confirm` | as the Zether row; the notice is the text `pqz_anon_view_key_import_notice` returns for the watched UA the user names | `ViewKeyCheckUnconfirmed`, `ConfirmationMissing`, `AnonTierRefused`, `KemDedicationsUnconfirmed` | as the Zether row | as the Zether row | 7 |

- [ ] **P-1** The first step of the older plan's Task 2 on the merged tree; the names of this table corrected.
- [ ] **P-2 to P-6** One screen a commit, as Part Z.
- [ ] **P-7** The local end-to-end, the docs and the round end as the older plan's Tasks 11 to 13.

## Part P-L: an `OFFCHAIN` token on the PQZ pool's screens (waits for `offchain-pool-landing` in `dev`)

No new screen: lines of the reviews of Part P, one further line on rows of the activity list, and the handed
request on the screen of the party that acts. Until the landing is in `dev`, the screens draw the SDK's refusal of
an `OFFCHAIN` operation by its name and build nothing on a stand-in (F9).

| What | SDK calls | Drawn before a signature | Refusals by name | Tests: negative, control | Mutants |
|---|---|---|---|---|---|
| What the verifier learns (F6) | the prepared operation's own row, as data | the row of the operation's class, with who posts the request (this device, a relayer, a store); nothing is asked of the verifier before the confirm | `SignerPathUnconfigured`, `NoFittingPath` | the line is in the review of every operation of an `OFFCHAIN` token and in no frame of the token's view, the notes' view or a form before its review; a `PRECOMPILE` token's review has none (the control); the verifier's paths show no call before the confirm | `learns-line-outside-review`, `learns-row-of-another-operation`, `verdict-asked-before-the-review`, `learns-text-of-the-tui` |
| The proof carried or its hash alone (PQP-0171 points 3 to 5) | the prepared operation's form and reason; the operation's named option | on a `HASH` token: whether this transaction carries the proof and why (it fits, it does not fit, the option); the quote of the chosen form with the saving of the other; **"may land without the proof"** on every form whose bytes the user's signature does not cover; where no proof is carried, the SDK's statement that the proof will not be on the chain and what the verifier states it keeps; the sentence of the accepted exposures where one applies. All of it the SDK's text | the fit's name when `carry` is forced and does not fit | the option is absent on a `PROOF` token and unset by default on a `HASH` token (control: set by the user, the review changes and is drawn again through the gate); a form the user does not sign never says the proof will be on the chain; the statement is absent where the bytes are carried under the user's signature | `carry-option-prefilled`, `may-land-without-as-will-carry`, `no-proof-statement-dropped`, `exposures-sentence-dropped`, `option-change-not-reviewed` |
| What the verifier kept | the answer's `kept`, before the operation is submitted; the row's note after the landing | `kept: false` with its reason and that the SDK's copy is then the only one it knows of; after the landing, whether the bytes were carried, on the activity row | none of its own | `kept: false` is drawn before the send key is live (control: `kept: true` draws its own line) | `kept-false-as-kept`, `kept-drawn-after-send` |
| A handed step 2 (the depositor signs for a submitter that carries it) | `pqz_anon_request_review`, then `pqz_anon_request_auth` with that review | from a handoff file the user names: `terms` (every field of the request), `learns` with who posts it, `expires_at`, `verdict_valid_until`, `handoff_hash`; the signature's fields go to a file the user names | `HandoffMismatch`, `ProofNotValid`, `VerdictRefused` | the signing call is never made without the review that was drawn, and is given that value unchanged (control: confirmed, one signature); a refusal is drawn to the user and written to no file and no request (ARCH-POS-0013: the other party gets the signed fields or nothing); the key shows no call from the review | `auth-without-drawn-review`, `auth-with-a-second-review`, `refusal-name-in-answer-file`, `review-reaches-the-key` |
| A handed payout (the recipient signs for a spender that neither relays nor gives it to a relayer) | the recipient: `pqz_anon_payout_review`, then `pqz_anon_payout_auth` with that review; the spender: `pqz_anon_payout_handoff`, `pqz_anon_payout_attach` | recipient, on the receive screen: as the row above, with whether the request links the recipient to the payout; spender, on the withdraw screen: that the operation waits for the recipient's signature (`RequestAuthDue`), the handoff written to a file the user names | `HandoffMismatch`, `ProofNotValid`, `VerdictRefused`; the spender's `RequestAuthDue`, `RequestAuthRefused` | as the row above; an expired review is refused and reviewed again by the user, the client picks no new times (control: within its times it signs); a waiting operation asks nothing meanwhile | as the row above, and `auth-retried-by-itself`, `auth-due-as-failed` |

**Placement (a call to confirm).** The spec's §28.14a put `pqz_anon_request_auth` on no screen (controller call
2026-12-28, before the landing). With the landing, a person who receives a payout on an `OFFCHAIN` token from a
spender that does not relay must sign for it, so the recipient's two calls stand on the receive screen, the
depositor's two on the deposit screen and the spender's two on the withdraw screen, each over files the user
names, as the cooperative exit's handoff. The spec's row is corrected with the code.

- [ ] **PL-1** Read the merged landing; correct this table's names and the spec's §28.14a row.
- [ ] **PL-2** The review lines (rows 1 to 3) on every operation of Part P, one commit, tests red first.
- [ ] **PL-3** The handed requests (rows 4 and 5), one commit; the secret and canary searches over the handoff
  and answer files.
- [ ] **PL-4** The local run on the chain without the precompile, one token of each proof setting, beside the
  landing plan's own runner; what CI does not run only ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)).

## Part S: the second auditor on the pool screens (waits for Z11 and P14)

**Not started before** the second auditor's SDK option stands: Z11 for the Zether pool's lines, P14 for the PQZ
pool's ([its plan](2026-12-27-second-auditor.md); [SAU-0070](../specs/2026-12-27-second-auditor.md#SAU-0070),
[SAU-0071](../specs/2026-12-27-second-auditor.md#SAU-0071)). C is the second auditor. The two pools' lines are
built apart, each in its pool's branch. The payments from a balance and the taxed payments with C are not here.

| What | SDK calls (as Z11, P14 name them) | Drawn before a signature | Refusals by name | Tests: negative, control | Mutants |
|---|---|---|---|---|---|
| Naming C on a hidden payout (the withdraw screen) | the payment's one named option, the second auditor's UA; on PQZ the SDK plans both steps before the first | C's UA and key version, and whether a payment request named it; **every statement the SDK returns for the payer** ([SAU-0040](../specs/2026-12-27-second-auditor.md#SAU-0040)): that C reads every leg, and the pool's cost of naming C in public ([SAU-0005](../specs/2026-12-27-second-auditor.md#SAU-0005)), before anything is proved; on PQZ the confirmation's sentence on the ways out of the record and the line on a step A without a reference | each row of SAU-0070's refusal table, before the payer signs and before a proof; `HiddenFeeUnfit` with its proposal | C is empty unless the user typed it or a request shown to the user named it, and a named C can be declined (control: typed, the review carries it); the public-fee form after `HiddenFeeUnfit` is built only on the user's second request, never by a retry or a stored choice (control: asked again, it is reviewed whole) | `second-auditor-prefilled`, `second-auditor-from-token-list`, `pool-cost-statement-dropped`, `public-fee-form-by-itself`, `statement-after-proving` |
| The payee's view | the payee's read from state | the C a received payment named, whether the state auditor's copy is present, the `payId`; on a PQZ opening token whether C's copy and opening are the seed's | the read's own | a payment without C draws no C (control: with C, its UA) | `second-auditor-shown-from-request-not-state` |
| C's own read (a view of its own, offered where the open user profile's UA holds a key that can be C) | C's `list`, `read`, `disclose` | the list and each read only on C's request on that view (F3), under the step (F8); a read's outcome is drawn on the device and starts no request, write or message (F10, ARCH-POS-0013); the disclosure is a review of its own: what it publishes and to whom, before it is signed | `unreadable`, `ProofUnavailable` and "not in the list" as three codes, never one | the recorder is empty after a read of each outcome (control: the user's disclose key makes the disclosure's requests after its review); the three outcomes have three messages | `read-outcome-starts-request`, `three-outcomes-one-message`, `disclose-without-review`, `list-read-on-open` |
| The `msig` sentence | as data of the prepared value or of C's read | where C is an `msig`, or the payer is one: the SDK's sentence for that case (Zether: no member gives a share for an entry its own checks refuse; PQZ: the operator's wallet reads, a member asks for C's disclosure; on a `HASH` token the accepted exposure of an `msig` holder's debit), drawn in the review and nowhere else | an `msig` refused as C on a shared-key token, by the SDK's name | the sentence is absent for a single key (the control) and present for an `msig`; its text is the SDK's | `msig-sentence-dropped`, `msig-sentence-text-of-the-tui` |

- [ ] **S-1** After Z11 and P14: read both, correct this table's names, add the refusal names of SAU-0070's table.
- [ ] **S-2** The Zether pool's lines; **S-3** the PQZ pool's lines; one commit each, tests red first.
- [ ] **S-4** C's own view, once for each pool, in that pool's branch.

## 5. Gates, order, review

- Each task: the TUI's suites at the default set, its mutants through the guard, the golden frames it moves (old
  to new in the commit). Heavy commands through `scripts/capped`. No gas or timing measurement here.
- Order: Part Z and Part P beside each other after `scaas-tui` is in `dev`; Part P-L after Part P and the landing;
  Part S last, after Z11 and P14. Parts of one pool share its branch; the two pools never share one.
- The round end, once, on the final tree: the CI matrix dispatched by hand
  ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md)), then a `scaas-review` round by reviewers who did not write
  it, with a client area, a cross-layer area (the SDK's review, states and refusals against what is drawn), a
  cryptography area (that the crate holds none) and an adversarial area (a hostile terminal; a hostile handoff
  file; a party that watches the times of requests). Each P0 to P2 is verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- Docs: the statuses of [scaas-tui.md](../../clients/scaas-tui.md) and of the two client specs move to BUILT only
  with the code and its tests.

## 6. Open

None for the owner. Calls made here, which the owner may override: the placement of the handed requests (Part
P-L); C's own read as a view of its own (Part S); F9 and F10 as worded in §1.
