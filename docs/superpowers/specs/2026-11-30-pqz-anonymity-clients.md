# PQZ anonymity: L7, clients

**Status:** SPECIFIED; scaas-app's screens and the browser are PLANNED (§28.13); nothing of the pool is built in any
client. Written 2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer), kept to the frame's
one rule (owner 2026-12-08): this file adds no rule id. Reviewed once by Fable (2026-12-08); revision 2 is not reviewed again. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's, unchanged; this file's
subsections continue §28 after L6's. PQZ ≠ Zether: the Zether pool's L7 is
[2026-11-30-zether-anonymity-clients.md](2026-11-30-zether-anonymity-clients.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) (L6) | the bindings a client links (PQP-0125) | written 2026-12-08; **review pending** |
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls (PQP-0116), the note states and the tiers' displays (PQP-0117), the wallet rules (PQP-0093), availability (§10) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | what is shown before each signature (PQP-0114), the view key's custody (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [scaas-tui](../../clients/scaas-tui.md), spec [2026-11-17-scaas-tui.md](2026-11-17-scaas-tui.md) | the review, the terminal's secret rules, the operation states | Fable (2026-11-17); built on branch `scaas-tui`, **not merged** |
| scaas-app (a separate repository; [stack](../../clients/stack.md)) | its builds and its view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)) | specified in that repository; not checked here |

This spec closes only after L4 and L6 are reviewed clean.

- **Takes from below:** L6's bindings and CLI; the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s note states (PQP-0117); the
  signing display of [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md) (PQP-0114).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (PQP-0107).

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

## 28. Clients (part of §28)

### 28.13 The clients (SPECIFIED; two rows PLANNED)

| Client | Where | The pool in it |
|---|---|---|
| `scaas-tui` | this repository, branch `scaas-tui` (not merged); it links `scaas-sdk` as a crate and holds no cryptography, transport or byte format ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)) | SPECIFIED: PQP-0123, with the SDK's `pqz` feature and its one set |
| scaas-app, feature `scaas` | a separate repository; its one Rust library holds the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)) | PLANNED there; PQP-0123 binds it |
| scaas-app, default build | the same | none: the default build links no SDK and no SCaaS signing code ([stack](../../clients/stack.md) rule 2) |
| scaas-app in the browser | the same, over the JS binding | PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md) |

### 28.14 The rule (SPECIFIED)

<a id="PQP-0123"></a>**PQP-0123 — Clients.** Clients show PQP-0114's terms on their signing screens
([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002) for the TUI), the deposit availability on the token's
view and the deposit screen (§10), and the note states of PQP-0117 (a
revocable note never as settled money, PQP-0093). scaas-app's default build has no SCaaS and so no design; its `scaas`
flag adds it through the SDK. The browser build is PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

How the rules that exist read for a pool screen; none of this is new:

| Existing rule | For the pool |
|---|---|
| The signing screen shows every named field and the quote before anything is signed, and confirm counts only after each line was drawn ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002), [CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008)) | the lines are the SDK's review with PQP-0114's row for the step, its warnings included; the unsigned spends (a withdraw, step A, step B, the link) and the cooperative ragequit's owner proof are approved, not signed, and pass the same screen (PQP-0114); the registration draws the unsigned registration the SDK's `review_register` returns, every write in order with its rows and its quote from the gas table, through the same gate before `prepare_register` is called, and passes that value, unchanged (owner 2026-12-13: review first, then the decision to sign); cancelled there, nothing was signed; each signed write then passes the gate with its own quote before it is sent, no signed bytes leaving the device before that gate (ZAP-0077, round-6 reread Z6-1); a write cancelled or refused after the signatures is drawn as the registration's outcome ([CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13): the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"), the operations sent with their SDK states, the unsent writes dropped, "nothing was signed" only where the registration's writes carried no signature (ZAP-0077; round-3 reread P3-1; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6) |
| The SDK names each note's state and what each tier shows (PQP-0117) | a client draws the SDK's state under its name: a revocable note with its depositor, never as settled money; on a view handle "watched" (full) or "received; this handle does not report spend status" (incoming), never a balance; `unknown` and `unverified` as those words |
| Operation states and their ends are the SDK's; nothing is sent, resent or cancelled by a timer, an event or a decrypted value ([CLI-TUI-0003](../../clients/scaas-tui.md#CLI-TUI-0003)) | a pool operation has no cancel (PQP-0116) and is shown as live until it lands, is consumed or expires; a row consumed by the depositor's ragequit is the payee's note revoked, never paid |
| No secret on screen, in scrollback, on the clipboard or in a log ([CLI-TUI-0004](../../clients/scaas-tui.md#CLI-TUI-0004)); no QR payload carries a secret ([qr-payloads](2026-11-28-qr-payloads.md) §3.5) | a view key's bytes (PQP-0126: a secret, never to a node, never logged) go from the export to the place the user names, as a new owner-only file created in one step, an existing path or a symlink there refused and left unchanged (PQP-0122; review P-1), and are never drawn, copied or shown as a code, except `check`, the wire form's last field (PQP-0126, verdict P-1): the export screen draws it, the import screen draws the value `poolViewKeyImport` recomputed, each as 64 hex digits, and the import screen offers the confirm of `pqz_anon_view_key_check_confirm` only with that value drawn, for the user to compare it with the exporter's; before `pqz_anon_view_key_import` is called, the import screen draws that the nodes read learn this device watches `<ua>`, at import and at each later scan of a shared or full handle (PQP-0126's notice), and reads nothing until the user goes on (review P-3); `<ua>` is the watched UA the user names, the call's input (PQP-0116; round-3 reread P3-2) |
| Text the client did not write passes its filter; a refusal is shown by its code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005), [CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) | the pool's refusals (`AnonDepositUnavailable`, `AnonTierRefused`, `PqzSetMismatch`, the contract's) by their names |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | a client does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave |
| The SDK prices a deposit before anything is sent and reports what does not fit (`pqz_anon_availability`, §10) | the token's view and the deposit screen show that answer; a client computes no fit of its own |
| The SDK fetches no `NAMED_ASP` list; its caller hands it each posted root's leaf list (PQP-0092, PQP-0038) | controller call 2026-12-13 (the owner may override; review P-7): the client takes each posted root's whole leaf list from a file the user names, read within the wallet's size limit, on the user's action, whatever the wallet's notes match, and hands it to the scan; it draws the SDK's "no verified witness" and "spendable using an older root" with its line, and `AspListRefused` by its code; a file it cannot read or one over the limit is refused alone, by its code, the other lists still handed to the scan (round-3 reread P3-4) |

### 28.15 Tests (SPECIFIED)

In `clients/scaas-tui` once its branch is merged; each negative with its positive control and one mutant run through
`scripts/mutant_guard.py`. scaas-app's tests are its repository's.

| Test | Fails when |
|---|---|
| Every row on screen | a field of a pool struct or a line of PQP-0114's row is missing from the drawn review, or confirm is live before the last line was drawn (CLI-TUI-0002's test, for each pool operation); the registration calls `prepare_register` before its review was confirmed, or signs or sends when cancelled there (confirmed as the control); a write `prepare_register` returns, a `cacheExpandedKey` part and a `setKemKey` fill among them, or its quote, was not drawn before that confirm was live; the value passed is not the one drawn; a signed write is sent without its own quote drawn and confirmed; a write cancelled after the signatures is drawn as "nothing was signed", loses an earlier operation's row, or with no family carried names a payment KEM record as signed (one carried family as the control; round-5 rereads P5-1, P5-2, P5-4, P5-5; twins of Z5-1, Z5-2, Z5-3, Z5-4, Z5-6) |
| A revocable note is not money | a revocable note is drawn as settled or added into a balance; a spendable note as the control |
| The states' names | a view handle's notes are drawn as a balance; `unknown` is drawn as a number; a row that may still land is drawn as failed or cancelled |
| Availability | the token's view or the deposit screen does not show `pqz_anon_availability`'s answer, or a client computes its own |
| The view key | its bytes before `check` appear in a drawn frame, an OSC 52 sequence or the log; `check` is not drawn on the export or the import screen (drawn on both as the control); the handle issues a request before `pqz_anon_view_key_check_confirm` was confirmed; an export to an existing file or a symlink is not refused, or the target's bytes change; a newly created export is readable by group or others under a permissive umask (round-3 reread P3-7); the import reads before its notice was drawn and the user went on; the notice's `<ua>` is not the UA named in the dialog, or not the `ua` the SDK's import and its recorded registry read were given; bytes of another UA are not drawn as `Argument` (the genuine bytes as the control; round-4 reread P4-5) |
| The ASP lists | a missing file or one over the size limit is parsed or handed to the scan, or stops the scan of the other lists; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, is not drawn with its refusal's code and the note the older list includes as "spendable using an older root" with its line; the same three with no usable older list are not drawn "no verified witness" (a valid newer list as the control) |

### 28.16 Open, for the owner

Questions only; none is a rule of this spec. While questions 2 to 5 are open, §28.14's row holds for them: a client
does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave.

1. **The screens.** The TUI's screen map has one "Confidential" screen, an addition to scaas-app's view-model
   contract (the TUI spec's Q-T3). Which pool screens are wanted (receive, deposit, withdraw, exit, watching, the
   view-key export, group custody), and are they written into that contract now or after the L4 build?
2. **What is summed.** PQP-0117 names the states but not which of them a client may add into one figure. Only
   `spendable` notes, shown apart from the token's public balance and its PQZ account balance?
3. **Notifications.** May a client notify about a pool event (a note received), through a push service or locally,
   and with which fields?
4. **Scans.** When does a client scan: on the user's action only, on a fixed interval while the profile is open, or
   also in the background on mobile?
5. **The view key on a device with no file picker of its own** (a phone): which target is allowed, and is a
   synchronised folder warned about or refused?
6. **The console and dApp** ([app.md](../../clients/app.md)) signs with the `clientkeys` key worker, and the pool's
   secrets are `ua-rs`'s alone (PQP-0112). Confirm that it offers no pool operation.
7. **An `OFFCHAIN` token.** §13 says what the verifier learns. Is that line wanted on the token's view, or only in
   the review where PQP-0114 puts it?
