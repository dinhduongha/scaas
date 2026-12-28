# Zether anonymity: L7, clients

**Status:** SPECIFIED; scaas-app's screens and the browser are PLANNED (§23.13); nothing of the pool is built in any
client. Written 2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer). **Renewed 2026-12-28**
(revision 7) against the tree as built and with the owner's rulings of that day
([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)); revision 7 is not reviewed. This file adds no rule id of its own: its
one rule is ZAP-0083, and the rulings are the register's entry. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's, unchanged; this file's
subsections continue §23 after L6's. Zether ≠ PQZ: the PQZ pool's L7 is
[2026-11-30-pqz-anonymity-clients.md](2026-11-30-pqz-anonymity-clients.md), and no screen, figure or test holds both.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)), as it stands on 2026-12-28 at `dev` `17739fc16`:

| Spec | What this one takes from it | State |
|---|---|---|
| [zether-anonymity-cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) (L6) | the bindings a client links (ZAP-0086); the TUI links the SDK's crate, not a binding | BUILT, in `dev` (pull request 207, 2026-12-28) but for the web build with the pool; its own status line still names its branch |
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | the calls (ZAP-0077), the note states and the tiers' displays (ZAP-0078), the wallet rules (ZAP-0059) | BUILT, in `dev` (pull requests 182 and 185, 2026-12-26 and 2026-12-27); **UNAUDITED** |
| [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) (L3) | what is shown before each signature (ZAP-0075), the view key's custody (ZAP-0087) | BUILT, in `dev` (pull request 115); **UNAUDITED** |
| [scaas-tui](../../clients/scaas-tui.md), spec [2026-11-17-scaas-tui.md](2026-11-17-scaas-tui.md) | the review, the terminal's secret rules, the operation states | built on branch `scaas-tui` (`b5c5c1fa3`), **not in `dev`**; brought there by [its plan](../plans/2026-12-28-scaas-tui-onto-dev.md) |
| scaas-app (a separate repository; [stack](../../clients/stack.md)) | its builds and its view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)) | specified in that repository; not checked here |

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls, states and review lines; the signing
  display of [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0075).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (ZAP-0071): it is, since 2026-12-28. What the screens still wait for is the TUI in `dev` ([the order](../plans/2026-12-28-l7-order.md), row 8).

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Row fixed: U-5 (§23.16: what holds while questions 2 to 5 are open). No rule id is added.

**Revision 3 (2026-12-13).** After the Codex review of L5 to L7 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z-1 (§23.14, §23.15: the view key's file created
new, an existing path or a symlink refused), Z-2's notice part (the import's notice before its read), Z-5 (§23.14:
`payout: unproven` and "sequence passed"), Z-6 (§23.14, §23.15: the ASP lists from files the user names; a controller
call, the owner may override). No rule id is added.

**Revision 4 (2026-12-13).** After the Codex re-review of revision 3 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z3-1 (§23.14, §23.15: the registration's review), Z3-4 (§23.15: a new export's owner-only mode), P3-4's twin (§23.14, §23.15: a bad ASP list file refused alone). No rule id is added.

**Revision 5 (2026-12-13).** After the second Codex re-review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: Z4-1, P4-1, P4-2 (§23.14, §23.15: the plan drawn with its quotes is the plan passed; a changed plan is drawn again before any signature), P4-4's twin (the first write cancelled), P4-5's twin (§23.15: the notice's UA asserted against the named input and the recorded read). No rule id is added.

**Revision 6 (2026-12-13).** After the third Codex re-review and the owner's ruling of 2026-12-13 (the user sees the review and the quote first, then decides to sign). §23.14, §23.15: the registration draws the unsigned registration, every write with its quote, before `prepare_register` signs that value unchanged; round 3's plan comparison is withdrawn; a write cancelled after the signatures is drawn as [CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13 gives it (round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5). No rule id is added.

**Revision 7 (2026-12-28).** The text brought to the tree as built and to the owner's rulings of 2026-12-28. §23.13:
where each client stands. §23.14: every call, type and refusal named is one of `dev` at `17739fc16` or is named with
the branch it comes from; the states are the SDK's types, where earlier revisions quoted their words; the rows of
[CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) are added. §23.14a (new): the five screens and the calls each draws.
§23.15: the tests of the added rows. §23.16: closed. §23.17 (new): what a view-model contract carries for a pool
screen (the plan's Task 1). The rows of revisions 2 to 6 stand as reviewed, but for the names. No rule id is added.

## 23. Clients (part of §23)

### 23.13 The clients (SPECIFIED; three rows PLANNED)

| Client | Where | The pool in it |
|---|---|---|
| `scaas-tui` | this repository, branch `scaas-tui` (not in `dev`); it links `scaas-sdk` as a crate and holds no cryptography, transport or byte format ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)) | SPECIFIED: ZAP-0083, with the SDK's `zether-anon` feature; the five screens of §23.14a |
| scaas-app, feature `scaas` | a separate repository; its one Rust library holds the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)) | PLANNED there; ZAP-0083 and [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) bind it; §23.17 is the list for its contract |
| scaas-app, default build | the same | none: the default build links no SDK and no SCaaS signing code ([stack](../../clients/stack.md) rule 2) |
| scaas-app in the browser | the same, over the JS binding | PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md) |
| The console and dApp ([app.md](../../clients/app.md)) | this repository | **none**, by ruling ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (6)): it signs with the `clientkeys` key worker and the pool's secrets are `ua-rs`'s alone (ZAP-0074) |

### 23.14 The rule (SPECIFIED)

<a id="ZAP-0083"></a>**ZAP-0083 — Clients.** Clients show ZAP-0075's terms on their signing screens
([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002) for the TUI) and the note states of ZAP-0078 (a
revocable note never as settled money, ZAP-0059). scaas-app's default build has no SCaaS and so no design; its `scaas`
flag adds it through the SDK. The browser build is PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

**A client draws; it decides nothing.** A state, an amount, a warning, a review line, a quote and a refusal are the
SDK's, drawn under the SDK's name. Where the table says "under its name", the client has one message for each name of
the SDK's type (as its error table has one for each code,
[CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005)), never one message for two names and never a name of its own.

How the rules that exist read for a pool screen; none of this is new:

| Existing rule | For the pool |
|---|---|
| The signing screen shows every named field and the quote before anything is signed, and confirm counts only after each line was drawn ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002), [CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008)) | the lines are the SDK's review with ZAP-0075's row for the step, its warnings included; the withdraws and the cooperative ragequit's owner proof are approved, not signed, and pass the same screen (ZAP-0075); the registration draws the unsigned registration the SDK's `review_register` returns, every write in order with its rows and its quote from the gas table, through the same gate before `prepare_register` is called, and passes that value, unchanged (owner 2026-12-13: review first, then the decision to sign); cancelled there, nothing was signed; each signed write then passes the gate with its own quote before it is sent, no signed bytes leaving the device before that gate (ZAP-0077, round-6 reread Z6-1); a write cancelled or refused after the signatures is drawn as the registration's outcome ([CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13): the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"), the operations sent with their SDK states, the unsent writes dropped, "nothing was signed" only where the registration's writes carried no signature (ZAP-0077; round-3 reread Z3-1; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5) |
| The SDK names each note's state and what each tier shows (ZAP-0078) | a client draws the state of each note under its name, one of `ZetherAnonNoteState`'s: a `Revocable` note with its depositor, never as settled money; on a view handle `Watched` (a full one) or `Received` (an incoming one, which does not report the spend status), never a balance; an amount under its name, one of `ZetherAnonAmount`'s: `Unknown`, `AboveBound` and `Unverified` as those names, never as a number alone and never as 0; the exit a state names (`ZetherAnonExit`) beside it |
| Operation states and their ends are the SDK's; nothing is sent, resent or cancelled by a timer, an event or a decrypted value ([CLI-TUI-0003](../../clients/scaas-tui.md#CLI-TUI-0003)) | a pool operation has no cancel (ZAP-0077) and is shown as live until it lands, is consumed or expires; a row consumed by the depositor's ragequit is the payee's note revoked, never paid; a landed withdraw is drawn from `zether_anon_withdraw_state`: with `payout_proven` false never as paid to its recipient, with more than one attempt in `landed` not as paid to one relayer, `dead` as the SDK's word that nothing more is built for it; a next attempt (`zether_anon_withdraw_next`) is a review of its own with every earlier attempt that can still land drawn beside it; an ASP root whose slot left the ring as the SDK's "sequence passed" (ZAP-0077; review Z-5; the stated limit B-1 unchanged) |
| No secret on screen, in scrollback, on the clipboard or in a log ([CLI-TUI-0004](../../clients/scaas-tui.md#CLI-TUI-0004)); no QR payload carries a secret ([qr-payloads](2026-11-28-qr-payloads.md) §3.5) | a view key's bytes (ZAP-0087: a secret, never to a node, never logged) go from `zether_anon_view_key_export` to the place the user names, as a new owner-only file created in one step, an existing path or a symlink there refused and left unchanged (ZAP-0082; review Z-1), and are never drawn, copied or shown as a code, except `check`: the export screen draws what `zether_anon_view_key_terms` answers (the scope, `check`, whether the importing device may issue requests, what each version is for, and that one version's key also opens the envelopes of taxed payments where the SDK says so) and calls the export only with the `check` the user confirmed; the import screen draws the value the import recomputed (`poolViewKeyImport`), each as 64 hex digits, and offers the confirm of `zether_anon_view_key_check_confirm` only with that value drawn, for the user to compare it with the exporter's; before `zether_anon_view_key_import` is called, the import screen draws ZAP-0087's notice, that the nodes read learn this device watches `<ua>`, at import and at each later scan of a shared or full handle, reads nothing until the user goes on (review Z-2), and only then passes the call its `told`; `<ua>` is the watched UA the user names, the call's input (ZAP-0077; round-4 reread P4-5's twin). The Zether SDK has no call that returns the notice's text today (the PQZ pool's has): the screen draws the text of the call that [the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md), Part 4, add, and waits for it; the client's message table holds no copy of the words |
| Text the client did not write passes its filter; a refusal is shown by its code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005), [CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) | the pool's refusals by their names: `AnonTierRefused`, `AnonRequestNone`, `AnonRequestForeign`, `AnonRequestUnverified`, `AnonRecipientKeyMismatch`, `ViewKeyCheckUnconfirmed`, `ConfirmationMissing`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`, `KemHashMismatch`, `HandoffMismatch`, `OpeningRefused`, `PoolIndexRefused`, `PoolTranscript`, `AspListRefused`, `SubmitPathNone`, `NoFreeRelayer`, `GasAboveTxCap`, and the contract's |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | a client does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave: no request, no write, no notice, no message, no line of a log that leaves the device, and no timer started by it |
| The SDK fetches no `NAMED_ASP` list; its caller hands it each posted root's leaf list (ZAP-0056, ZAP-0026) | controller call 2026-12-13 (the owner may override; review Z-6): the client takes each posted root's whole leaf list from a file the user names, read within the wallet's size limit, on the user's action, whatever the wallet's notes match, and hands it to the scan (`ZetherAnonAspLists`); it draws the states `NoVerifiedWitness` and `SpendableOlderRoot` under their names, the second with the SDK's line, and each list the scan dropped (`asp_refused`, by its place in the call) as `AspListRefused`; a file it cannot read or one over the limit is refused alone, by its code, the other lists still handed to the scan (round-3 reread P3-4's twin) |
| The wallet's warnings and the paused token's line are the SDK's (ZAP-0052, ZAP-0059) | a full public withdraw of a known value, a recipient linked to the depositor, and, while `ZetherAnonNotes` names a pause's end (`paused_until`), "the depositor can still revoke it while it holds the note's live opening, and the payee cannot withdraw" (ZAP-0059; round-2 review Z-13) are lines of the review or of the note, as the SDK gives them |
| **The screens** ([CLI-TUI-0035](../../decisions/CLI-TUI-0035.md) (1)) | receive, deposit, withdraw, exit and the view key: §23.14a. No pool screen for a group account now; the issuer's, the ASP's and the auditor's calls are on none of the five |
| **One figure** (CLI-TUI-0035 (2)) | the pool's view draws one figure: the sum of the notes whose state is `Spendable` and whose amount is a known value. It stands under its own heading, apart from the token's public balance and from the Zether account balance; no figure of a client adds it to either, and none adds a note of another state. Controller call 2026-12-28 (the owner may override): a `SpendableOlderRoot` note is **not** in the figure; it is drawn beside it under its name with the SDK's line, because a newer root can push it out before it is spent. A view handle draws no figure at all |
| **Scans** (CLI-TUI-0035 (3)) | `zether_anon_scan`, `zether_anon_view_scan`, `zether_anon_replay` and the import of an opening run only on the user's request on that screen: not when the profile or the view opens, not on an interval, not on an event of the SDK, not in the background. A view that opens draws what the last scan kept (`zether_anon_notes`, which asks no node) with that scan's block, or that no scan was made. `zether_anon_replay` is offered as its own request and never from a note's row |
| **No notification** (CLI-TUI-0035 (4)) | no push, no local notice, no badge, no sound and no line outside the pool's own view for a note received or changed. The SDK's event of a changed note redraws that view if it is open, and starts no request |
| **The next request's moment** ([CLI-TUI-0037](../../decisions/CLI-TUI-0037.md), a controller call) | after a scan, a replay, a view scan, the import of an opening, a read of what is owed or of its next step: the same read again and every other control of the pool's views that asks a node become live one fixed step after that read's request on the device's clock, or at the next multiple of the step where the read took longer, never at its return. What the read gave is drawn when it returns |
| **The view key's export** (CLI-TUI-0035 (5)) | on a device with a file picker of its own (the TUI: a path the user types) the target is the place the user names, as the row above gives it. On a device without one the target is scaas-app's to give, and a synchronised folder is refused there, not warned about (§23.17). The TUI cannot tell whether a path the user names is synchronised by another program and claims no such check |
| **The reference string** (CLI-TUI-0035 (8); ZAP-0078: 3,552,323 bytes, once per release) | the client calls `zether_anon_load_reference` when the user first opens the Zether pool's screens of a chain in a process, where `zether_anon_ready` is false, and at no other moment. Controller call 2026-12-28 (the owner may override): "first use" is that first opening and not the first proving operation, so that the fetch follows the user's opening of the screen and never what a scan found. While the call runs the screens draw that the reference string is being fetched, with its size and the bytes received, both as the SDK reports them and neither held or computed by the client, and offer no operation that proves; its end is drawn as loaded or by its refusal (`PoolTranscript`, `EndpointAllFailed`), and a retry is the user's. **The SDK reports neither today** (the call answers at its end, and the size is a constant inside `ua-rs`): the screen waits for [the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md), Part 5, and is not built on a stand-in (§23.16) |

### 23.14a The five screens (SPECIFIED)

What each screen draws and from which calls; every call is in `dev`. A screen offers a call only through the review
of row 1 where the call prepares, plans or exports something.

| Screen | Calls | Notes |
|---|---|---|
| Receive | `zether_anon_versions`, `zether_anon_dedications_confirm`; `zether_anon_publish_kem`, `zether_anon_request`, `zether_anon_publish_request` (each a plan: `zether_anon_receive_quote`, then `zether_anon_receive_submit` with the terms the user confirmed); `zether_anon_receive_owed`, `zether_anon_receive_next`, `zether_anon_receive_resume`; `zether_anon_published_request`; the notes: `zether_anon_notes`, on request `zether_anon_scan`, `zether_anon_replay`, `zether_anon_import_opening` | a plan's later steps are drawn as owed and are started by the user; the one figure of §23.14 is here |
| Deposit | `zether_anon_payee_terms`, `zether_anon_deposit_public`; `zether_anon_relayers`, `zether_anon_deposit_hidden`; `zether_anon_resend_opening` | the payee's terms are confirmed before the deposit is prepared; the resend's text is public to its payee only and goes where the user puts it, the client sends it nowhere |
| Withdraw | `zether_anon_withdraw_relayers`, `zether_anon_withdraw`, `zether_anon_withdraw_hidden`, `zether_anon_withdraw_next`, `zether_anon_withdraw_state` | the gateway is the default; the user's own account sends only on the confirmation that names the link (`ConfirmPayerLink`, sent by `Op::submit_linked`), which the client never fills ([CLI-TUI-0034](../../decisions/CLI-TUI-0034.md) (8)) |
| Exit | `zether_anon_ragequit`; the cooperative exit: `zether_anon_ragequit_prove` (the owner's half) and `zether_anon_ragequit_sign` (the depositor's) | the handoff between the two halves is a file the user names; it holds no secret |
| View key | `zether_anon_view_key_terms`, `zether_anon_view_key_export`; `zether_anon_view_key_import`, `zether_anon_view_key_check_confirm`; on the handle: `zether_anon_view_notes`, on request `zether_anon_view_scan`, `zether_anon_view_import_opening`; `zether_anon_view_request`, `zether_anon_view_dedications_confirm` | a handle's notes are `Watched` or `Received`, never a figure |
| Before any of them | `zether_anon_ready`, `zether_anon_load_reference` | §23.14's reference-string row |

**On none of the five** (named so that no entry is left unassigned): a group account's `zether_anon_deposit_propose`,
`zether_anon_custody_attest` and `zether_anon_custody_check` (later, CLI-TUI-0035 (1)); the issuer's
`zether_anon_exclude`, the ASP's `zether_anon_set_asp_root` and the auditor's `zether_anon_audit_scan` (the CLI offers
them; controller call 2026-12-28, the owner may override); the taxed payment from a note, `zether_anon_tax_review` and
`zether_anon_tax_pay`: [the taxed payment's](2026-12-28-taxed-payment-clients.md) plan builds its form and offers
it on this pool's withdraw screen, behind the same gate as every operation that proves (`zether_anon_ready`).

### 23.15 Tests (SPECIFIED)

In `clients/scaas-tui` once it is in `dev`; each negative with its positive control and one mutant run through
`scripts/mutant_guard.py`. scaas-app's tests are its repository's.

| Test | Fails when |
|---|---|
| Every row on screen | a field of a pool struct or a line of ZAP-0075's row is missing from the drawn review, or confirm is live before the last line was drawn (CLI-TUI-0002's test, for each pool operation); the registration calls `prepare_register` before its review was confirmed, or signs or sends when cancelled there (confirmed as the control); a write `prepare_register` returns, a `cacheExpandedKey` part and a `setKemKey` fill among them, or its quote, was not drawn before that confirm was live; the value passed is not the one drawn; a signed write is sent without its own quote drawn and confirmed; a write cancelled after the signatures is drawn as "nothing was signed", loses an earlier operation's row, or with no family carried names a payment KEM record as signed (one carried family as the control; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5) |
| A revocable note is not money | a `Revocable` note is drawn as settled or added into a figure; a `Spendable` note as the control |
| The states' names | a view handle's notes are drawn as a balance or with a figure; an `Unknown`, `AboveBound` or `Unverified` amount is drawn as a number alone; two names of `ZetherAnonNoteState` share one message, or a name has none; a row that may still land is drawn as failed or cancelled; a withdraw landed with `payout_proven` false is drawn as paid to its recipient (two withdraws of one note, equal amount and fee, two recipients; `payout_proven` true as the control); a rotated ASP slot is not drawn as "sequence passed" |
| The view key | its bytes before `check` appear in a drawn frame, an OSC 52 sequence or the log; `check` is not drawn on the export or the import screen (drawn on both as the control); the handle issues a request before `zether_anon_view_key_check_confirm` was confirmed; an export to an existing file or a symlink is not refused, or the target's bytes change; a newly created export is readable by group or others under a permissive umask (round-3 reread Z3-4); the import reads before its notice was drawn and the user went on; the notice's `<ua>` is not the UA named in the dialog, or not the `ua` the SDK's import and its recorded registry read were given; bytes of another UA are not drawn as `Argument` (the genuine bytes as the control; round-4 reread P4-5's twin); the export is called with a `check` the user did not confirm, or before `zether_anon_view_key_terms`'s answer was drawn |
| The ASP lists | a missing file or one over the size limit is parsed or handed to the scan, or stops the scan of the other lists; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, is not drawn with its refusal's code and the note the older list includes as "spendable using an older root" with its line; the same three with no usable older list are not drawn "no verified witness" (a valid newer list as the control) |
| The one figure (CLI-TUI-0035 (2)) | the figure holds a note of any state but `Spendable`, one per other state in its own case (`SpendableOlderRoot`, `Revocable`, `Watched`, `Received`, `Waiting` and the rest), or an amount that is not a known value; it is drawn in, or added to, the public balance's or the Zether account balance's figure; a view handle draws one; two `Spendable` notes of known value as the control |
| Scans on request (CLI-TUI-0035 (3)) | with every outward client replaced by a recorder: a read of the pool's records (a scan, a replay, a view scan, an import) is made when the profile opens, when the pool's view opens, after any interval with the view open, or on an event of a changed note; the trace of opening the pool's screens differs between a wallet that holds notes and one that holds none (what an opening does ask, the reference string's fetch, is the same in both); the requests after a scan that found a note differ from those after one that found none, or those after a merged import of an opening from those after a refused one; the user's request as the control (its trace is the scan's) |
| No notification (CLI-TUI-0035 (4)) | a changed-note event writes anything outside the pool's view (a bell, a title, a status line of another view, an OSC sequence, a log line that leaves) or starts a request; the open view's redraw as the control |
| The reference string (CLI-TUI-0035 (8)) | `zether_anon_load_reference` is called before the user opened a Zether pool screen, a second time while `zether_anon_ready` is true, or after a scan's result and not after the opening; a proving operation is offered while it runs; its refusal is drawn as loaded, or retried without the user; a size or a byte count is drawn that the SDK did not report, or the crate holds the size as a number of its own |
| The next request's moment (CLI-TUI-0037) | on a fake clock, two worlds that differ only in the notes found and their amounts (and so in how long the fake scan takes, both under one step): the moment "scan again" and the operations become live differs, or the times of the next requests in the recorder differ; a scan longer than one step opens them elsewhere than at the next multiple; a control that asks a node is live at the return; the client sends a request by itself at the boundary. Also, each its own case: two worlds on the two sides of a step (one read of 9 s, one of 11 s): the next request is possible at 10 s in the first and at 20 s in the second and at no other moment, which is the whole steps CLI-TUI-0037 (7) accepts, and a difference finer than a step fails; the step differs between two chains, two views or two answers, or is read from a setting; cancel, a row's opening or leaving the view is not live before the boundary, or the answer is drawn only at the boundary; a view opened while a step runs sends its opening request before the boundary, or never; a waiting control is not drawn as waiting with the seconds left, or its line differs between the two worlds |
| The console and dApp (CLI-TUI-0035 (6)) | a `zether_anon_*` call is among the entries the console or the dApp of this repository offers, or in their sources (a call they do offer as the control) |
| The entries assigned | a pool call of the SDK is offered by none of the five screens and is not in §23.14a's "on none" list (the TUI's `review_complete_both_ways`, both ways) |

### 23.16 Closed: the owner's answers of 2026-12-28

The seven questions of this section are answered; the rule is [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md), and
nothing here is open.

| # | The question was | Answer | Where it reads |
|---|---|---|---|
| 1 | Which pool screens, and when they enter the contract | receive, deposit, withdraw, exit, the view key; a group account's later | CLI-TUI-0035 (1); §23.14a; the list for the contract is §23.17, written now |
| 2 | What is summed | only `spendable` notes, apart from the public and the Zether account balance | CLI-TUI-0035 (2); §23.14's row |
| 3 | Notifications | none of a received note | CLI-TUI-0035 (4) |
| 4 | Scans | only when the user asks | CLI-TUI-0035 (3) |
| 5 | The view key on a device with no file picker | left to scaas-app; a synchronised folder refused | CLI-TUI-0035 (5); §23.17 |
| 6 | The console and dApp | no pool operation | CLI-TUI-0035 (6); §23.13 |
| 7 | The reference string: when is it fetched, and is the download shown | at the first use of the pool, with its progress shown | CLI-TUI-0035 (8); §23.14's row |

**What the rulings leave, ruled 2026-12-28 as controller calls (the owner may override):** a
`SpendableOlderRoot` note is not in the figure; "the first use" is the first opening of the pool's screens in a
process; the issuer's, the ASP's and the auditor's calls are on no screen of the TUI (the CLI offers them); the
TUI's default features hold `zether-anon`, as `pqz` carries the PQZ pool; when a request may follow a read is
[CLI-TUI-0037](../../decisions/CLI-TUI-0037.md).

**What waits for a layer below** ([the SDK's client calls](../plans/2026-12-28-sdk-client-calls.md)): the size of the reference string and the bytes
received while it is fetched (`zether_anon_load_reference` answers at its end and gives no size), and the text of
the view-key import's notice. The reference string's state and the import's dialog are built when those calls are
in `dev`, not on a stand-in.

### 23.17 What a view-model contract carries for a pool screen (SPECIFIED)

For scaas-app's view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md); the TUI spec's Q-T3), which is
that repository's: a list of properties, each one ZAP-0083 or CLI-TUI-0035 read for a contract. None is new. The
PQZ pool's list is its own spec's; the two share no view model.

1. **Five screens:** receive, deposit, withdraw, exit, the view key; none for a group account yet.
2. **A review's view model** carries every review field of the SDK's prepared value and each line of ZAP-0075's row,
   with "every line drawn" as state the confirm reads; an approval that signs nothing passes the same view model.
3. **A note's view model** carries the SDK's state name, its amount under its name, for a `Revocable` note its
   depositor, and the exit its state names. It has no numeric field for an amount that is not a known value.
4. **One figure:** a field for the sum of `Spendable` notes of known value, separate from the public balance's and
   the Zether account balance's fields; no field holds a sum across them; a view handle's view model has no figure.
5. **A scan is an action** of the user on that screen; the view model has no interval, no "refresh on open" and no
   background task for it, and shows the last scan's block or that none was made.
6. **No notification** field, channel or payload for a pool event.
7. **An operation's view model** has the SDK's states and no cancel action for a pool operation; each next attempt
   is a review of its own.
8. **The view key:** the export's target is a place the user names, and **no field holds the key's bytes**; the
   export's `check`, the import's recomputed `check` and the confirm; the notice's words (ZAP-0087) and the UA they name. **On a device without a file picker
   of its own the targets offered are scaas-app's to choose, and a target the platform marks as synchronised is
   refused, not warned about** (CLI-TUI-0035 (5)).
9. **The ASP lists** come from files the user names; no list is fetched for a match.
10. **A refusal** is its code.
11. **Nothing leaves because of a result:** no view model has a field that a scan's result, an imported opening or a
    decrypted value fills and that a service outside the device reads.
12. **For this pool:** the reference string's state (not loaded, being fetched with its size and the bytes received as the SDK reports them, loaded, refused by its code) and no operation that proves while it is not loaded; no size and no count of the client's own.

scaas-app's alone: its screens, its tests, its phone's export targets. The browser is PLANNED with
[CLI-SDK-0037](../../decisions/CLI-SDK-0037.md); scaas-app's default build has no pool.
