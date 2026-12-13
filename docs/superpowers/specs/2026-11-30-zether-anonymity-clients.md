# Zether anonymity: L7, clients

**Status:** SPECIFIED; scaas-app's screens and the browser are PLANNED (§23.13); nothing of the pool is built in any
client. Written 2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer), kept to the frame's
one rule (owner 2026-12-08): this file adds no rule id. Reviewed once by Fable (2026-12-08); revision 2 is not reviewed again. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's, unchanged; this file's
subsections continue §23 after L6's. Zether ≠ PQZ: the PQZ pool's L7 is
[2026-11-30-pqz-anonymity-clients.md](2026-11-30-pqz-anonymity-clients.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [zether-anonymity-cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) (L6) | the bindings a client links (ZAP-0086) | written 2026-12-08; **review pending** |
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | the calls (ZAP-0077), the note states and the tiers' displays (ZAP-0078), the wallet rules (ZAP-0052, ZAP-0059) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) (L3) | what is shown before each signature (ZAP-0075), the view key's custody (ZAP-0087) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [scaas-tui](../../clients/scaas-tui.md), spec [2026-11-17-scaas-tui.md](2026-11-17-scaas-tui.md) | the review, the terminal's secret rules, the operation states | Fable (2026-11-17); built on branch `scaas-tui`, **not merged** |
| scaas-app (a separate repository; [stack](../../clients/stack.md)) | its builds and its view-model contract ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)) | specified in that repository; not checked here |

This spec closes only after L4 and L6 are reviewed clean.

- **Takes from below:** L6's bindings and CLI; the [SDK](2026-11-30-zether-anonymity-sdk.md)'s note states (ZAP-0078); the
  signing display of [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md) (ZAP-0075).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (ZAP-0071).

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

## 23. Clients (part of §23)

### 23.13 The clients (SPECIFIED; two rows PLANNED)

| Client | Where | The pool in it |
|---|---|---|
| `scaas-tui` | this repository, branch `scaas-tui` (not merged); it links `scaas-sdk` as a crate and holds no cryptography, transport or byte format ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)) | SPECIFIED: ZAP-0083, with the SDK's `zether-anon` feature |
| scaas-app, feature `scaas` | a separate repository; its one Rust library holds the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)) | PLANNED there; ZAP-0083 binds it |
| scaas-app, default build | the same | none: the default build links no SDK and no SCaaS signing code ([stack](../../clients/stack.md) rule 2) |
| scaas-app in the browser | the same, over the JS binding | PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md) |

### 23.14 The rule (SPECIFIED)

<a id="ZAP-0083"></a>**ZAP-0083 — Clients.** Clients show ZAP-0075's terms on their signing screens
([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002) for the TUI) and the note states of ZAP-0078 (a
revocable note never as settled money, ZAP-0059). scaas-app's default build has no SCaaS and so no design; its `scaas`
flag adds it through the SDK. The browser build is PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md).

How the rules that exist read for a pool screen; none of this is new:

| Existing rule | For the pool |
|---|---|
| The signing screen shows every named field and the quote before anything is signed, and confirm counts only after each line was drawn ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002), [CLI-TUI-0008](../../clients/scaas-tui.md#CLI-TUI-0008)) | the lines are the SDK's review with ZAP-0075's row for the step, its warnings included; the withdraws and the cooperative ragequit's owner proof are approved, not signed, and pass the same screen (ZAP-0075); the registration draws the unsigned registration the SDK's `review_register` returns, every write in order with its rows and its quote from the gas table, through the same gate before `prepare_register` is called, and passes that value, unchanged (owner 2026-12-13: review first, then the decision to sign); cancelled there, nothing was signed; each signed write then passes the gate with its own quote before it is sent, no signed bytes leaving the device before that gate (ZAP-0077, round-6 reread Z6-1); a write cancelled or refused after the signatures is drawn as the registration's outcome ([CLI-TUI-0009](../../clients/scaas-tui.md#CLI-TUI-0009)'s Change of 2026-12-13): the signatures made (the registration's PoP and the number of payment KEM records; with none carried, a registry that lists no family included, "no payment KEM record was signed"), the operations sent with their SDK states, the unsent writes dropped, "nothing was signed" only where the registration's writes carried no signature (ZAP-0077; round-3 reread Z3-1; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5) |
| The SDK names each note's state and what each tier shows (ZAP-0078) | a client draws the SDK's state under its name: a revocable note with its depositor, never as settled money; on a view handle "watched" (full) or "received; this handle does not report spend status" (incoming), never a balance; `unknown` and `unverified` as those words |
| Operation states and their ends are the SDK's; nothing is sent, resent or cancelled by a timer, an event or a decrypted value ([CLI-TUI-0003](../../clients/scaas-tui.md#CLI-TUI-0003)) | a pool operation has no cancel (ZAP-0077) and is shown as live until it lands, is consumed or expires; a row consumed by the depositor's ragequit is the payee's note revoked, never paid; a landed withdraw is drawn with the SDK's `payout: unproven` or `payout: proven`, never as paid to its recipient when unproven, and an ASP root whose slot left the ring as the SDK's "sequence passed" (ZAP-0077; review Z-5; the stated limit B-1 unchanged) |
| No secret on screen, in scrollback, on the clipboard or in a log ([CLI-TUI-0004](../../clients/scaas-tui.md#CLI-TUI-0004)); no QR payload carries a secret ([qr-payloads](2026-11-28-qr-payloads.md) §3.5) | a view key's bytes (ZAP-0087: a secret, never to a node, never logged) go from the export to the place the user names, as a new owner-only file created in one step, an existing path or a symlink there refused and left unchanged (ZAP-0082; review Z-1), and are never drawn, copied or shown as a code, except `check`, the wire form's last field (ZAP-0087, verdict Z-1): the export screen draws it, the import screen draws the value `poolViewKeyImport` recomputed, each as 64 hex digits, and the import screen offers the confirm of `zether_anon_view_key_check_confirm` only with that value drawn, for the user to compare it with the exporter's; before `zether_anon_view_key_import` is called, the import screen draws that the nodes read learn this device watches `<ua>`, at import and at each later scan of a shared or full handle (ZAP-0087's notice), and reads nothing until the user goes on (review Z-2); `<ua>` is the watched UA the user names, the call's input (ZAP-0077; round-4 reread P4-5's twin) |
| Text the client did not write passes its filter; a refusal is shown by its code ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005), [CLI-SDK-0013](../../clients/scaas-sdk.md#CLI-SDK-0013)) | the pool's refusals (`AnonTierRefused`, `AnonRequestNone`, `GasAboveTxCap`, the contract's) by their names |
| Nothing decrypts for another party and lets it learn the result ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) | a client does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave |
| The SDK fetches no `NAMED_ASP` list; its caller hands it each posted root's leaf list (ZAP-0056, ZAP-0026) | controller call 2026-12-13 (the owner may override; review Z-6): the client takes each posted root's whole leaf list from a file the user names, read within the wallet's size limit, on the user's action, whatever the wallet's notes match, and hands it to the scan; it draws the SDK's "no verified witness" and "spendable using an older root" with its line, and `AspListRefused` by its code; a file it cannot read or one over the limit is refused alone, by its code, the other lists still handed to the scan (round-3 reread P3-4's twin) |
| The wallet's warnings and the paused token's line are the SDK's (ZAP-0052, ZAP-0059) | a full public withdraw of a known value, a recipient linked to the depositor, and "the depositor can still revoke it while it holds the note's live opening, and the payee cannot withdraw" while the token is paused (ZAP-0059; round-2 review Z-13) are lines of the review or of the note, as the SDK gives them |

### 23.15 Tests (SPECIFIED)

In `clients/scaas-tui` once its branch is merged; each negative with its positive control and one mutant run through
`scripts/mutant_guard.py`. scaas-app's tests are its repository's.

| Test | Fails when |
|---|---|
| Every row on screen | a field of a pool struct or a line of ZAP-0075's row is missing from the drawn review, or confirm is live before the last line was drawn (CLI-TUI-0002's test, for each pool operation); the registration calls `prepare_register` before its review was confirmed, or signs or sends when cancelled there (confirmed as the control); a write `prepare_register` returns, a `cacheExpandedKey` part and a `setKemKey` fill among them, or its quote, was not drawn before that confirm was live; the value passed is not the one drawn; a signed write is sent without its own quote drawn and confirmed; a write cancelled after the signatures is drawn as "nothing was signed", loses an earlier operation's row, or with no family carried names a payment KEM record as signed (one carried family as the control; round-5 rereads Z5-1, Z5-2, Z5-3, Z5-4, Z5-6; twins of P5-1, P5-2, P5-4, P5-5) |
| A revocable note is not money | a revocable note is drawn as settled or added into a balance; a spendable note as the control |
| The states' names | a view handle's notes are drawn as a balance; `unknown` is drawn as a number; a row that may still land is drawn as failed or cancelled; a withdraw landed with `payout: unproven` is drawn as paid to its recipient (two withdraws of one note, equal amount and fee, two recipients; `payout: proven` as the control); a rotated ASP slot is not drawn as "sequence passed" |
| The view key | its bytes before `check` appear in a drawn frame, an OSC 52 sequence or the log; `check` is not drawn on the export or the import screen (drawn on both as the control); the handle issues a request before `zether_anon_view_key_check_confirm` was confirmed; an export to an existing file or a symlink is not refused, or the target's bytes change; a newly created export is readable by group or others under a permissive umask (round-3 reread Z3-4); the import reads before its notice was drawn and the user went on; the notice's `<ua>` is not the UA named in the dialog, or not the `ua` the SDK's import and its recorded registry read were given; bytes of another UA are not drawn as `Argument` (the genuine bytes as the control; round-4 reread P4-5's twin) |
| The ASP lists | a missing file or one over the size limit is parsed or handed to the scan, or stops the scan of the other lists; a missing, an oversized or a malformed newer list beside a valid older one, each in its own case, is not drawn with its refusal's code and the note the older list includes as "spendable using an older root" with its line; the same three with no usable older list are not drawn "no verified witness" (a valid newer list as the control) |

### 23.16 Open, for the owner

Questions only; none is a rule of this spec. While questions 2 to 5 are open, §23.14's row holds for them: a client
does nothing that another party can observe because of what a scan, an imported opening or a decrypted value gave.

1. **The screens.** The TUI's screen map has one "Confidential" screen, an addition to scaas-app's view-model
   contract (the TUI spec's Q-T3). Which pool screens are wanted (receive, deposit, withdraw, exit, watching, the
   view-key export, group custody), and are they written into that contract now or after the L4 build?
2. **What is summed.** ZAP-0078 names the states but not which of them a client may add into one figure. Only
   `spendable` notes, shown apart from the token's public balance and its Zether account balance?
3. **Notifications.** May a client notify about a pool event (a note received), through a push service or locally,
   and with which fields?
4. **Scans.** When does a client scan: on the user's action only, on a fixed interval while the profile is open, or
   also in the background on mobile?
5. **The view key on a device with no file picker of its own** (a phone): which target is allowed, and is a
   synchronised folder warned about or refused?
6. **The console and dApp** ([app.md](../../clients/app.md)) signs with the `clientkeys` key worker, and the pool's
   secrets are `ua-rs`'s alone (ZAP-0074). Confirm that it offers no pool operation.
7. **The reference string** (ZAP-0078: 3,552,323 bytes, once per release). When does a client let the SDK fetch it,
   and does it show the download?
