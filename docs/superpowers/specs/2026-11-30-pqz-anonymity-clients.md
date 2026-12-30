# PQZ anonymity: L7, clients

**Status:** SPECIFIED; scaas-app's screens and the browser are PLANNED (§28.13); nothing of the pool is built in any
client. Written 2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer). **Renewed 2026-12-28**
(revision 7) against the tree as built and with the owner's rulings of that day
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); revision 7 is not reviewed. This file adds no rule id of its own: its
one rule is PQP-0123, and the rulings are the register's entry. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's, unchanged; this file's
subsections continue §28 after L6's. PQZ ≠ Zether: the Zether pool's L7 is
[2026-11-30-zether-anonymity-clients.md](2026-11-30-zether-anonymity-clients.md), and no screen, figure or test holds both.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)), as it stands on 2026-12-28 at `dev` `17739fc16`:

| Spec | What this one takes from it | State |
|---|---|---|
| [pqz-anonymity-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) (L6) | the bindings a client links (PQP-0125); the TUI links the SDK's crate, not a binding | BUILT, UNAUDITED, in `dev` since pull request 226 (`79bb4c000`), but for what its status line names |
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls (PQP-0116), the note states and the tiers' displays (PQP-0117), the wallet rules (PQP-0093) | BUILT, in `dev` (pull requests 175 and 197, the second on 2026-12-27); the lanes of L6 still change calls of it (the resend's rules, the taxed step B); its own status line still says nothing is built; **UNAUDITED** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | what is shown before each signature (PQP-0114), the view key's custody (PQP-0126) | BUILT, in `dev` (pull requests 152, 164 and 171); **UNAUDITED** |
| [scaas-tui](../../clients/scaas-tui.md), spec [2026-11-17-scaas-tui.md](2026-11-17-scaas-tui.md) | the review, the terminal's secret rules, the operation states | built on branch `scaas-tui` (`b5c5c1fa3`), **not in `dev`**; brought there by [its plan](../plans/2026-12-28-scaas-tui-onto-dev.md) |
| scaas-app (a separate repository; [stack](../../clients/stack.md)) | its builds and its view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)) | specified in that repository; not checked here |

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls, states and review lines; the signing
  display of [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md) (PQP-0114).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (PQP-0107): **it is not**. The screens wait for it and for the TUI in `dev` ([the order](../plans/2026-12-28-l7-order.md), row 12).

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Row fixed: U-5 (§28.16: what holds while questions 2 to 5 are open). No rule id is added.

**Revision 3 (2026-12-13).** After the Codex review of L5 to L7 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P-1 (§28.14, §28.15: the view key's file created new,
an existing path or a symlink refused), P-3 (the import's notice before its read), P-7 (§28.14, §28.15: the ASP lists
from files the user names; a controller call, the owner may override). No rule id is added.

**Revision 4 (2026-12-13).** After the Codex re-review of revision 3 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P3-1 (§28.14, §28.15: the registration's review), P3-2 (§28.14: the import's notice names the UA the user named), P3-4 (§28.14, §28.15: a bad ASP list file refused alone), P3-7 (§28.15: a new export's owner-only mode). No rule id is added.

**Revision 5 (2026-12-13).** After the second Codex re-review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: P4-1, P4-2 (§28.14, §28.15: the plan drawn with its quotes is the plan passed; a changed plan is drawn again before any signature), P4-4 (the first write cancelled), P4-5 (§28.15: the notice's UA asserted against the named input and the recorded read). No rule id is added.

**Revision 6 (2026-12-13).** After the third Codex re-review and the owner's ruling of 2026-12-13 (the user sees the review and the quote first, then decides to sign). §28.14, §28.15: the registration draws the unsigned registration, every write with its quote, before `prepare_register` signs that value unchanged; round 3's plan comparison is withdrawn; a write cancelled after the signatures is drawn as [CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13 gives it (round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6). No rule id is added.

**Revision 7 (2026-12-28).** The text brought to the tree as built and to the owner's rulings of 2026-12-28. §28.13:
where each client stands. §28.14: every call, type and refusal named is one of `dev` at `17739fc16` or is named with
the branch it comes from; the states are the SDK's types, where earlier revisions quoted their words; the rows of
[CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) are added. §28.14a (new): the five screens and the calls each draws.
§28.15: the tests of the added rows. §28.16: closed. §28.17 (new): what a view-model contract carries for a pool
screen (the plan's Task 1). The rows of revisions 2 to 6 stand as reviewed, but for the names. No rule id is added.

## 28. Clients (part of §28)

### 28.13 The clients (SPECIFIED; three rows PLANNED)

| Client | Where | The pool in it |
|---|---|---|
| `scaas-tui` | this repository, branch `scaas-tui` (not in `dev`); it links `scaas-sdk` as a crate and holds no cryptography, transport or byte format ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)) | SPECIFIED: PQP-0123, with the SDK's `pqz` feature and its one set; the five screens of §28.14a |
| scaas-app, feature `scaas` | a separate repository; its one Rust library holds the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)) | PLANNED there; PQP-0123 and [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) bind it; §28.17 is the list for its contract |
| scaas-app, default build | the same | none: the default build links no SDK and no SCaaS signing code ([stack](../../clients/stack.md) rule 2) |
| scaas-app in the browser | the same, over the JS binding | PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md) |
| The console and dApp ([app.md](../../clients/app.md)) | this repository | **none**, by ruling ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (6)): it signs with the `clientkeys` key worker and the pool's secrets are `ua-rs`'s alone (PQP-0112) |

### 28.14 The rule (SPECIFIED)

<a id="PQP-0123"></a>**PQP-0123 — Clients.** Clients show PQP-0114's terms on their signing screens
([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002) for the TUI), the deposit availability on the token's
view and the deposit screen (§10), and the note states of PQP-0117 (a
revocable note never as settled money, PQP-0093). scaas-app's default build has no SCaaS and so no design; its `scaas`
flag adds it through the SDK. The browser build is PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

**A client draws; it decides nothing.** A state, an amount, a warning, a review line, a quote and a refusal are the
SDK's, drawn under the SDK's name. Where the table says "under its name", the client has one message for each name of
the SDK's type (as its error table has one for each code,
[CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005)), never one message for two names and never a name of its own.

How the rules that exist read for a pool screen; none of this is new:

| Existing rule | For the pool |
|---|---|
| The signing screen shows every named field and the quote before anything is signed, and confirm counts only after each line was drawn ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002), [CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008)) | the lines are the SDK's review with PQP-0114's row for the step, its warnings included; the unsigned spends (a withdraw, step A, step B, the link) and the cooperative ragequit's owner proof are approved, not signed, and pass the same screen (PQP-0114); the registration draws the unsigned registration the SDK's `review_register` returns, every write in order with its rows and its quote from the gas table, through the same gate before `prepare_register` is called, and passes that value, unchanged (owner 2026-12-13: review first, then the decision to sign); cancelled there, nothing was signed; each signed write then passes the gate with its own quote before it is sent, no signed bytes leaving the device before that gate (ZAP-0077, round-6 reread Z6-1); a write cancelled or refused after the signatures is drawn as the registration's outcome ([CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13): the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"), the operations sent with their SDK states, the unsent writes dropped, "nothing was signed" only where the registration's writes carried no signature (ZAP-0077; round-3 reread P3-1; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6) |
| The SDK names each note's state and what each tier shows (PQP-0117) | a client draws the state of each note under its name, one of `PqzAnonNoteState`'s: a `Revocable` note with its depositor, never as settled money (PQP-0093); on a view handle `Watched` (a full one) or `Received` (an incoming one, which does not report the spend status), never a balance; an amount under its name, one of `PqzAnonAmount`'s: `Unknown` and `Unverified` as those names, never as a number alone and never as 0; why a note is held apart (`PqzAnonApart`) and the exit its state names (`PqzAnonExit`) beside it |
| Operation states and their ends are the SDK's; nothing is sent, resent or cancelled by a timer, an event or a decrypted value ([CLI-TUI-0003](../../clients/scaas-tui.md#CLI-TUI-0003)) | a pool operation has no cancel (PQP-0116) and is shown as live until it lands, is consumed or expires; a row consumed by the depositor's ragequit is the payee's note revoked, never paid; **what a spend or a hidden deposit still owes is drawn as owed, by its name** (`PqzAnonOwes`; `PqzAnonWithdrawState`'s `owes`; a hidden deposit whose step 2 has not landed, state `Pending`): it is an obligation with no deadline (PQP-0091, PQP-0092), never drawn as done, failed or optional; the client sends none of it by itself: the user starts each owed step (`pqz_anon_deposit_complete`, `pqz_anon_withdraw_owed`), which passes the review as any write; a next attempt (`pqz_anon_withdraw_next`) is a review of its own with every earlier attempt that can still land drawn beside it; `dead` is the SDK's word that nothing more is built for that withdraw |
| No secret on screen, in scrollback, on the clipboard or in a log ([CLI-TUI-0004](../../clients/scaas-tui.md#CLI-TUI-0004)); no QR payload carries a secret ([qr-payloads](2026-11-28-qr-payloads.md) §3.5) | a view key's bytes (PQP-0126: a secret, never to a node, never logged) go from `pqz_anon_view_key_export` to the place the user names, as a new owner-only file created in one step, an existing path or a symlink there refused and left unchanged (PQP-0122; review P-1), and are never drawn, copied or shown as a code, except `check`: the export screen draws what `pqz_anon_view_key_terms` answers and calls the export only with the `check` the user confirmed; the import screen draws the value the import recomputed (`poolViewKeyImport`), each as 64 hex digits, and offers the confirm of `pqz_anon_view_key_check_confirm` only with that value drawn, for the user to compare it with the exporter's; before `pqz_anon_view_key_import` is called, the import screen draws the text `pqz_anon_view_key_import_notice` returns, that the nodes read learn this device watches `<ua>`, at import and at each later scan of a shared or full handle (PQP-0126's notice), reads nothing until the user goes on (review P-3), and only then passes the call its `told`; `<ua>` is the watched UA the user names, the call's input (PQP-0116; round-3 reread P3-2) |
| Text the client did not write passes its filter; a refusal is shown by its code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005), [CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) | the pool's refusals by their names: `AnonDepositUnavailable`, `AnonPayeeDepositUnfit`, `AnonBlockTooSmall`, `AnonContinuationUnfit`, `AnonExitUnfit`, `AnonTierRefused`, `AnonRequestNone`, `AnonRequestForeign`, `AnonRequestUnverified`, `ViewKeyCheckUnconfirmed`, `ConfirmationMissing`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`, `KemHashMismatch`, `HandoffMismatch`, `OpeningRefused`, `PoolIndexRefused`, `PayoutBundleNotCurrent`, `AspListRefused`, `SubmitPathNone`, `NoFreeRelayer`, `GasAboveTxCap`, `GasUnquoted`, `PqzSetMismatch`, and the contract's |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | a client does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave: no request, no write, no notice, no message, no line of a log that leaves the device, and no timer started by it |
| The SDK prices a deposit before anything is sent and reports what does not fit (`pqz_anon_availability`, §10) | the token's view and the deposit screen show that answer (`PqzAnonAvailability`: available or not, the continuation that does not fit, the quorum that does, that no signer list is reached); a client computes no fit of its own |
| The SDK fetches no `NAMED_ASP` list; its caller hands it each posted root's leaf list (PQP-0092, PQP-0038) | controller call 2026-12-13 (the owner may override; review P-7): the client takes each posted root's whole leaf list from a file the user names, read within the wallet's size limit, on the user's action, whatever the wallet's notes match, and hands it to the scan (`PqzAnonAspLists`); it draws the states `NoVerifiedWitness` and `SpendableOlderRoot` under their names, the second with the SDK's line, and each list the scan dropped (`asp_refused`, by its place in the call) as `AspListRefused`; a file it cannot read or one over the limit is refused alone, by its code, the other lists still handed to the scan (round-3 reread P3-4) |
| **The screens** ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (1)) | receive, deposit, withdraw, exit and the view key: §28.14a. No pool screen for a group account now; the issuer's, the ASP's and the auditor's calls are on none of the five |
| **One figure** (CLI-TUI-0035 (2)) | the pool's view draws one figure: the sum of `live_value` of the notes whose state is `Spendable`, whose `live_value` is a known value and which carry no `apart` mark. A PQZ note with an `apart` mark is left out of the figure and shown in a group of its own, under the mark's name. It stands under its own heading, apart from the token's public balance and from the PQZ account balance; no figure of a client adds it to either, and none adds a note of another state. Controller call 2026-12-28 (the owner may override): a `SpendableOlderRoot` note is **not** in the figure; it is drawn beside it under its name with the SDK's line, because a newer root can push it out before it is spent. A view handle draws no figure at all |
| **Scans** (CLI-TUI-0035 (3)) | `pqz_anon_scan`, `pqz_anon_view_scan`, `pqz_anon_replay` and the import of an opening run only on the user's request on that screen: not when the profile or the view opens, not on an interval, not on an event of the SDK, not in the background. A view that opens draws what the last scan kept (`pqz_anon_notes`, which asks no node) with that scan's block, or that no scan was made. `pqz_anon_replay` is offered as its own request and never from a note's row |
| **No notification** (CLI-TUI-0035 (4)) | no push, no local notice, no badge, no sound and no line outside the pool's own view for a note received or changed. The SDK's event of a changed note redraws that view if it is open, and starts no request |
| **The next request's moment** ([CLI-TUI-0037](../../decisions/CLI-TUI-0037.md), a controller call) | after a scan, a replay, a view scan, the import of an opening, a read of what is owed or of its next step, the availability read: the same read again and every other control of the pool's views that asks a node become live one fixed step after that read's request on the device's clock, or at the next multiple of the step where the read took longer, never at its return. What the read gave is drawn when it returns |
| **The view key's export** (CLI-TUI-0035 (5)) | on a device with a file picker of its own (the TUI: a path the user types) the target is the place the user names, as the row above gives it. On a device without one the target is scaas-app's to give, and a synchronised folder is refused there, not warned about (§28.17). The TUI cannot tell whether a path the user names is synchronised by another program and claims no such check |
| **An `OFFCHAIN` token** (CLI-TUI-0035 (7); §13 of the overview) | what the token's verifier learns is a line of the review before signing, where PQP-0114 puts it and as the SDK gives it. The token's view, the notes' view and the deposit screen before the review draw no such line of their own |

### 28.14a The five screens (SPECIFIED)

What each screen draws and from which calls. Every call named is in `dev` (the PQZ pool's L4); the lanes of L6 still
change some of them, so the screens are built on the tree L6 leaves (§28.16). A screen offers a call only through
the review of row 1 where the call prepares, plans or exports something.

| Screen | Calls | Notes |
|---|---|---|
| Receive | `pqz_anon_versions`, `pqz_anon_dedications_confirm`; `pqz_anon_publish_kem`, `pqz_anon_request`, `pqz_anon_publish_request` (each a plan: `pqz_anon_receive_quote`, then `pqz_anon_receive_submit` with the terms the user confirmed); `pqz_anon_receive_owed`, `pqz_anon_receive_next`, `pqz_anon_receive_resume`; `pqz_anon_published_request`; the notes: `pqz_anon_notes`, on request `pqz_anon_scan`, `pqz_anon_replay`, `pqz_anon_import_opening` | a plan's later steps are drawn as owed and are started by the user; the one figure of §28.14 is here |
| Deposit | `pqz_anon_availability`; `pqz_anon_payee_terms`, `pqz_anon_deposit_public`; `pqz_anon_deposit_hidden` (step 1), `pqz_anon_deposit_complete` (step 2, owed until it lands) | the availability is drawn before any funding is approved; step 2 is the user's request, however long after step 1 |
| Withdraw | `pqz_anon_withdraw_relayers`, `pqz_anon_withdraw`, `pqz_anon_withdraw_next`, `pqz_anon_withdraw_state`, `pqz_anon_withdraw_owed` (the auditor link, then step B) | the later transactions are priced in the first review; a relayer is the default, and the user's own account (`PqzAnonCarrier`'s own form) sends only with its `linked` set by the user after the link was shown, which the client never fills ([CLI-TUI-0034](../../decisions/CLI-TUI-0034.md) (8)) |
| Exit | `pqz_anon_ragequit`; the cooperative exit: `pqz_anon_ragequit_prove` (the owner's half) and `pqz_anon_ragequit_sign` (the depositor's) | the handoff between the two halves is a file the user names; it holds no secret |
| View key | `pqz_anon_view_key_terms`, `pqz_anon_view_key_export`; `pqz_anon_view_key_import_notice`, `pqz_anon_view_key_import`, `pqz_anon_view_key_check_confirm`; on the handle: `pqz_anon_view_notes`, on request `pqz_anon_view_scan`, `pqz_anon_view_import_opening`; `pqz_anon_view_request`, `pqz_anon_view_dedications_confirm` | a handle's notes are `Watched` or `Received`, never a figure |

**On none of the five** (named so that no entry is left unassigned): a group account's pool calls (later,
CLI-TUI-0035 (1)); the issuer's `pqz_anon_exclude`, the ASP's `pqz_anon_post_asp_root`, the auditor's
`pqz_anon_audit_scan`, `pqz_anon_audit_export` and `pqz_anon_audit_import`, and the depositor's authorization of a
submitter's verifier request, `pqz_anon_request_auth` (the CLI offers them; controller call 2026-12-28, the owner may
override); the taxed payment from a note, whose SDK call is in `dev` since pull request 226 (Task 25 of lane `pqz-pool-l6-s`) and whose
screens are [the taxed payment's](2026-12-28-taxed-payment-clients.md).

### 28.15 Tests (SPECIFIED)

In `clients/scaas-tui` once it is in `dev`; each negative with its positive control and one mutant run through
`scripts/mutant_guard.py`. scaas-app's tests are its repository's.

| Test | Fails when |
|---|---|
| Every row on screen | a field of a pool struct or a line of PQP-0114's row is missing from the drawn review, or confirm is live before the last line was drawn (CLI-TUI-0002's test, for each pool operation); the registration calls `prepare_register` before its review was confirmed, or signs or sends when cancelled there (confirmed as the control); a write `prepare_register` returns, a `cacheExpandedKey` part and a `setKemKey` fill among them, or its quote, was not drawn before that confirm was live; the value passed is not the one drawn; a signed write is sent without its own quote drawn and confirmed; a write cancelled after the signatures is drawn as "nothing was signed", loses an earlier operation's row, or with no family carried names a payment KEM record as signed (one carried family as the control; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6) |
| A revocable note is not money | a `Revocable` note is drawn as settled or added into a figure; a `Spendable` note as the control |
| The states' names | a view handle's notes are drawn as a balance or with a figure; an `Unknown` or `Unverified` amount is drawn as a number alone; two names of `PqzAnonNoteState` share one message, or a name has none; a row that may still land is drawn as failed or cancelled |
| What is owed | a hidden deposit whose step 2 has not landed, or a spend that owes its link or its step B, is drawn as done, as failed or without its owed step; an owed step is sent with no request of the user (the clock advanced, the view reopened, an event delivered: zero sends; the user's request as the control) |
| Availability | the token's view or the deposit screen does not show `pqz_anon_availability`'s answer, or a client computes its own |
| The view key | its bytes before `check` appear in a drawn frame, an OSC 52 sequence or the log; `check` is not drawn on the export or the import screen (drawn on both as the control); the handle issues a request before `pqz_anon_view_key_check_confirm` was confirmed; an export to an existing file or a symlink is not refused, or the target's bytes change; a newly created export is readable by group or others under a permissive umask (round-3 reread P3-7); the import reads before its notice was drawn and the user went on; the notice's `<ua>` is not the UA named in the dialog, or not the `ua` the SDK's import and its recorded registry read were given; bytes of another UA are not drawn as `Argument` (the genuine bytes as the control; round-4 reread P4-5); the export is called with a `check` the user did not confirm, or before `pqz_anon_view_key_terms`'s answer was drawn |
| The ASP lists | a missing file or one over the size limit is parsed or handed to the scan, or stops the scan of the other lists; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, is not drawn with its refusal's code and the note the older list includes as "spendable using an older root" with its line; the same three with no usable older list are not drawn "no verified witness" (a valid newer list as the control) |
| The one figure (CLI-TUI-0035 (2)) | the figure holds a note of any state but `Spendable`, one per other state in its own case (`SpendableOlderRoot`, `Revocable`, `Watched`, `Received`, `Waiting` and the rest), or an amount that is not a known value, or a note with an `apart` mark, or `value` where `live_value` differs; it is drawn in, or added to, the public balance's or the PQZ account balance's figure; a view handle draws one; two `Spendable` notes of known value as the control |
| Scans on request (CLI-TUI-0035 (3)) | with every outward client replaced by a recorder: a read of the pool's records (a scan, a replay, a view scan, an import) is made when the profile opens, when the pool's view opens, after any interval with the view open, or on an event of a changed note; the trace of opening the pool's screens differs between a wallet that holds notes and one that holds none (what an opening does ask, the availability read, is the same in both); the requests after a scan that found a note differ from those after one that found none, or those after a merged import of an opening from those after a refused one; the user's request as the control (its trace is the scan's) |
| No notification (CLI-TUI-0035 (4)) | a changed-note event writes anything outside the pool's view (a bell, a title, a status line of another view, an OSC sequence, a log line that leaves) or starts a request; the open view's redraw as the control |
| An `OFFCHAIN` token (CLI-TUI-0035 (7)) | a view outside the review draws a line of what the verifier learns; the review of an operation on an `OFFCHAIN` token lacks PQP-0114's line where the SDK's review holds one (present as the control). Which operations' reviews hold it is the SDK's: §28.16 |
| The next request's moment (CLI-TUI-0037) | on a fake clock, two worlds that differ only in the notes found and their amounts (and so in how long the fake scan takes, both under one step): the moment "scan again" and the operations become live differs, or the times of the next requests in the recorder differ; a scan longer than one step opens them elsewhere than at the next multiple; a control that asks a node is live at the return; the client sends a request by itself at the boundary. Also, each its own case: two worlds on the two sides of a step (one read of 9 s, one of 11 s): the next request is possible at 10 s in the first and at 20 s in the second and at no other moment, which is the whole steps CLI-TUI-0037 (7) accepts, and a difference finer than a step fails; the step differs between two chains, two views or two answers, or is read from a setting; cancel, a row's opening or leaving the view is not live before the boundary, or the answer is drawn only at the boundary; a view opened while a step runs sends its opening request before the boundary, or never; a waiting control is not drawn as waiting with the seconds left, or its line differs between the two worlds |
| The console and dApp (CLI-TUI-0035 (6)) | a `pqz_anon_*` call is among the entries the console or the dApp of this repository offers, or in their sources (a call they do offer as the control) |
| The entries assigned | a pool call of the SDK is offered by none of the five screens and is not in §28.14a's "on none" list (the TUI's `review_complete_both_ways`, both ways) |

### 28.16 Closed: the owner's answers of 2026-12-28

The seven questions of this section are answered; the rule is [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md), and
nothing here is open.

| # | The question was | Answer | Where it reads |
|---|---|---|---|
| 1 | Which pool screens, and when they enter the contract | receive, deposit, withdraw, exit, the view key; a group account's later | CLI-TUI-0035 (1); §28.14a; the list for the contract is §28.17, written now |
| 2 | What is summed | only `spendable` notes, apart from the public and the PQZ account balance | CLI-TUI-0035 (2); §28.14's row |
| 3 | Notifications | none of a received note | CLI-TUI-0035 (4) |
| 4 | Scans | only when the user asks | CLI-TUI-0035 (3) |
| 5 | The view key on a device with no file picker | left to scaas-app; a synchronised folder refused | CLI-TUI-0035 (5); §28.17 |
| 6 | The console and dApp | no pool operation | CLI-TUI-0035 (6); §28.13 |
| 7 | An `OFFCHAIN` token: is the line of what its verifier learns wanted on the token's view | in the review before signing only | CLI-TUI-0035 (7); §28.14's row |

**What the rulings leave, ruled 2026-12-28 as controller calls (the owner may override):** a
`SpendableOlderRoot` note is not in the figure; the issuer's, the ASP's and the auditor's calls and
`pqz_anon_request_auth` are on no screen of the TUI (the CLI offers them); when a request may follow a read is
[CLI-TUI-0037](../../decisions/CLI-TUI-0037.md).

**What waited for a layer below:** the PQZ pool's L6, in `dev` since pull request 226 (`79bb4c000`). Its lanes
changed calls of the SDK that §28.14a names; the screens are built on the tree it left, and a name it moved is
corrected here in the build's own commit. **The review's line of what an `OFFCHAIN` token's verifier learns:** PQP-0114's row states
it for a request a recipient signs and for a disclosure; read at `dev` `17739fc16`, no such line was found in the
SDK's pool reviews. The client writes none of its own: the line is drawn where the SDK's review holds it, and the
ruling (7) is whole on the screens only when the SDK's reviews hold it for every operation the verifier sees. It
is built by [the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md), Part 6, on the tree L6 leaves.

### 28.17 What a view-model contract carries for a pool screen (SPECIFIED)

For scaas-app's view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md); the TUI spec's Q-T3), which is
that repository's: a list of properties, each one PQP-0123 or CLI-TUI-0035 read for a contract. None is new. The
Zether pool's list is its own spec's; the two share no view model.

1. **Five screens:** receive, deposit, withdraw, exit, the view key; none for a group account yet.
2. **A review's view model** carries every review field of the SDK's prepared value and each line of PQP-0114's row,
   with "every line drawn" as state the confirm reads; an approval that signs nothing passes the same view model.
3. **A note's view model** carries the SDK's state name, its amount under its name, for a `Revocable` note its
   depositor, and the exit its state names. It has no numeric field for an amount that is not a known value.
4. **One figure:** a field for the sum of `live_value` of `Spendable` notes of known `live_value` with no `apart`
   mark, a PQZ note with an `apart` mark in a group of its own with no figure, separate from the public balance's and
   the PQZ account balance's fields; no field holds a sum across them; a view handle's view model has no figure.
5. **A scan is an action** of the user on that screen; the view model has no interval, no "refresh on open" and no
   background task for it, and shows the last scan's block or that none was made.
6. **No notification** field, channel or payload for a pool event.
7. **An operation's view model** has the SDK's states and no cancel action for a pool operation; each next attempt
   is a review of its own.
8. **The view key:** the export's target is a place the user names, and **no field holds the key's bytes**; the
   export's `check`, the import's recomputed `check` and the confirm; the notice's text as the SDK returns it and the UA it names. **On a device without a file picker
   of its own the targets offered are scaas-app's to choose, and a target the platform marks as synchronised is
   refused, not warned about** (CLI-TUI-0035 (5)).
9. **The ASP lists** come from files the user names; no list is fetched for a match.
10. **A refusal** is its code.
11. **Nothing leaves because of a result:** no view model has a field that a scan's result, an imported opening or a
    decrypted value fills and that a service outside the device reads.
12. **For this pool:** the deposit's availability as the SDK answers it, on the token's view and on the deposit screen; every owed step (a deposit's step 2, a spend's link and step B) as owed, with the request that starts it; on an `OFFCHAIN` token no line of what the verifier learns outside the review.

scaas-app's alone: its screens, its tests, its phone's export targets. The browser is PLANNED with
[CLI-SDK-0037](../../decisions/CLI-SDK-0037.md); scaas-app's default build has no pool.
