# PQZ anonymity: L7, clients

**Status:** SPECIFIED; the browser and scaas-app's own screens are PLANNED (§28.13); nothing of the pool is built in
any client. Written 2026-12-08 from the frame of 2026-12-01 (owner 2026-12-01: one file per layer). Not reviewed.
Everything cryptographic is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview,
[2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's: this file continues §28 after L6's §28.8 to §28.12, and its new ids start at
PQP-0160. PQZ ≠ Zether: the Zether pool's L7 is
[2026-11-30-zether-anonymity-clients.md](2026-11-30-zether-anonymity-clients.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-cli-bindings](2026-11-30-pqz-anonymity-cli-bindings.md) (L6) | the bindings a client links, what crosses them (PQP-0156), long calls (PQP-0158) | written 2026-12-08; **review pending** |
| [pqz-anonymity-app](2026-11-30-pqz-anonymity-app.md) (L5) | content starts nothing (PQP-0140), no trace in a channel (PQP-0142), pay by UA (PQP-0144), a carried request (PQP-0145) | written 2026-12-08; **review pending** |
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls (PQP-0116), the note states and the tiers' displays (PQP-0117), the wallet rules (PQP-0093), availability (§10) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | what is shown before each signature (PQP-0114), the view key's custody and stated limits (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex (review pending)** |
| [scaas-tui](../../clients/scaas-tui.md) (CLI-TUI-0001 to CLI-TUI-0019), spec [2026-11-17-scaas-tui.md](2026-11-17-scaas-tui.md) | the review gate, the terminal's secret rules, the operation states | Fable (2026-11-17); built on branch `scaas-tui`, **not merged** |
| scaas-app (a separate repository; [stack](../../clients/stack.md)) and its view-model contract | the screens every front-end shares ([CLI-TUI-0019](../../decisions/CLI-TUI-0019.md)) | specified in that repository; not checked here |
| [operation lifecycle](2026-12-08-confidential-op-lifecycle.md) (S3), [before-confirmation](2026-12-08-before-confirmation.md) (S4, a proposal, not ruled) | OPL-0008 (what the holder sees), BCF-0004 and BCF-0005 (a client adds nothing before the confirmation and keeps nothing of an unconfirmed preview) | written 2026-12-08; **review pending** |

This spec closes only after L4, L5 and L6 are reviewed clean. Where S4 is cited, the rule here holds on its own words
and does not wait for the owner's ruling on S4.

- **Takes from below:** L6's bindings and CLI; the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s note states (PQP-0117); the
  signing display of [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md) (PQP-0114).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (PQP-0107).

## 28. Clients (part of §28)

### 28.13 The clients, and what each may offer (SPECIFIED; two rows PLANNED)

| Client | Where | The pool in it |
|---|---|---|
| `scaas-tui` | this repository, branch `scaas-tui` (not merged); links `scaas-sdk` as a crate ([CLI-TUI-0017](../../clients/scaas-tui.md#CLI-TUI-0017)) | SPECIFIED here: the screens of PQP-0160, with the SDK's `pqz` feature and its one set |
| scaas-app, feature `scaas` | a separate repository; its one Rust library holds the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)) | PLANNED there; the rules of this file bind it, its screens are its view-model contract's |
| scaas-app, default build | the same | none: the default build links no SDK and no SCaaS signing code ([stack](../../clients/stack.md) rule 2), so it has no pool call, no pool screen and no pool data |
| scaas-app in the browser | the same, over the JS binding | PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md) and PQP-0158's figures |
| the console and dApp ([app.md](../../clients/app.md)) | this repository's web app, whose signer is the `clientkeys` key worker | none: the pool's secrets and proofs are `ua-rs`'s alone (PQP-0112), and `clientkeys` holds the pool's vectors only |
| a third party's client | over a binding | the same rules; the SDK enforces those it can (the confirmation, the tiers' refusals, the reads), the rest are asked of the client |

<a id="PQP-0123"></a>**PQP-0123 — Clients.** A client is a front-end only: every pool screen is drawn from an SDK
value or event, and every pool action is one SDK call (CLI-TUI-0017). Clients show PQP-0114's terms on their signing
screens ([CLI-TUI-0002](../../clients/scaas-tui.md#CLI-TUI-0002) for the TUI), the deposit availability on the token's
view and the deposit screen (§10), and the note states of PQP-0117 (a revocable note never as settled money,
PQP-0093). scaas-app's default build has no SCaaS and so no design; its `scaas` flag adds it through the SDK. The
browser build is PLANNED with [CLI-SDK-0037](../../decisions/CLI-SDK-0037.md). A client holds no pool cryptography, no
pool byte format, no pool read and no pool record of its own.

<a id="PQP-0160"></a>**PQP-0160 — The screens and the calls behind them.** Names are provisional until scaas-app's
view-model contract carries them; the TUI hands the screens the contract lacks to scaas-app's owner as additions, as it
does for its confidential screen (the TUI spec's Q-T3).

| Screen | SDK calls (PQP-0116) | What it must show |
|---|---|---|
| The pool on a token's view | `pqz_anon_availability`, `pqz_anon_notes` | whether a deposit is available and, if not, which continuation does not fit; the pool's modes as the SDK reports them; the notes by state (PQP-0162) |
| Receive | `pqz_anon_request`, `pqz_anon_publish_request`, `pqz_anon_publish_kem` | the request as the SDK returns it; before a publication, PQP-0114's row (public, write-once, shows that this UA receives this token through the pool) |
| Deposit (hidden, public) | `pqz_anon_deposit_hidden`, `pqz_anon_deposit_public`, `pqz_anon_deposit_complete` | availability before the form; the payee as a UA or "self"; the review of PQP-0161; step 2 as a step of the same operation |
| Withdraw | `pqz_anon_withdraw` | the note, the recipient, the payout form, the relayer and every fee; the number of transactions; under `CREATOR` kept or passed |
| Exit | `pqz_anon_ragequit`, `…_prove`, `…_sign` | what a ragequit publishes and can link (PQP-0114); for the cooperative exit, the two shown terms |
| Activity | the operations of the SDK's state | pool operations in the one activity list, by the SDK's states (PQP-0163) |
| Watching | `pqz_anon_view_key_import`, `pqz_anon_dedications_confirm`, the scans | PQP-0167 |
| View key export | `pqz_anon_view_key_export` | PQP-0114's export row whole, then the file (PQP-0165) |
| Group custody | `pqz_anon_custody_attest`, `pqz_anon_custody_check` | the attesting member and who can spend, recover and ragequit, before a cosigner approves |

The issuer's, the ASP's and the auditor's calls are admin screens (the TUI's feature `admin`); they follow the same
review rule and have no rule of their own here.

### 28.14 Review, money and states (SPECIFIED)

<a id="PQP-0161"></a>**PQP-0161 — The review shows every row, and its warnings are rows.** Before any pool signature
or approval a client draws, from the SDK's review: every named field of the struct, PQP-0114's row for it, and §13's
row of what the step reveals. In the TUI these are lines under CLI-TUI-0008's gate, so confirm is dead until each was
drawn. The unsigned spends (a withdraw, step A, step B, the link) and the owner's cooperative proof are approved, not
signed; they pass the same screen and the same gate. A warning the SDK returns (PQP-0030's lock, a revocable note, a
self-relay's link to the sender's account, a recipient that links itself at a verifier) is a row of that review, never
a popup that can be dismissed unseen and never a setting that hides it next time. A client describes a pool operation
by what §13 says is public and hidden; it does not call one "anonymous", "untraceable" or "private" without that row.

<a id="PQP-0162"></a>**PQP-0162 — What may be drawn as money.** Only notes in the state `spendable` on a spend handle
are added into a figure, and that figure is labelled as the pool's spendable notes, apart from the token's public
balance and its PQZ account balance. Every other state of PQP-0117 is listed in its own group under its own name and
is added into no total: pending (with its named reason), revocable (with the depositor's name), excluded or without a
verified witness (with its exit), unrequested, a duplicate nullifier (with the reason), outgoing, unpassed. On a view
handle nothing is a balance: the full tier's notes are "watched", and the incoming tier's are "received; this handle
does not report spend status". A value the SDK gives as `unknown` or `unverified` is drawn as that word, never as 0,
a dash that reads as zero, or an estimate. No screen sorts, hides or merges unrequested notes into the others.

<a id="PQP-0163"></a>**PQP-0163 — Operation states are the SDK's, and a pool operation has no cancel.** One operation
is one activity row, with its one to three transactions as steps of that row. A client shows the SDK's state and
reason and adds no word of its own that says "failed", "dead" or "cancelled" for a row that is not ended
([OPL-0008](2026-12-08-confidential-op-lifecycle.md#OPL-0008),
[CLI-TUI-0003](../../clients/scaas-tui.md#CLI-TUI-0003)). For a pool row:

- No cancel action is drawn. A row handed to a relayer is "live until block N" until it lands, is consumed or expires.
- "Another relayer" is the SDK's rebuild (PQP-0093): a new review with the new fee, and both attempts shown as one
  operation. A client never resends a relayer-bound entry's bytes to another gateway.
- `consumed` by the depositor's ragequit is drawn as "revoked by the depositor", never as paid or received.
- "Committed fee below every quote" is drawn by that name with PQP-0093's exits as actions, each with its own review.
- A verdict that is pending or refused on an `OFFCHAIN` token is the SDK's state with its code; nothing is drawn as
  sent before the SDK wrote the row, and nothing as failed after it.

<a id="PQP-0164"></a>**PQP-0164 — Nothing automatic.** Every pool operation starts from a user action on a pool screen
(CLI-TUI-0003, PQP-0140). No timer, event, notification, decrypted value, scanned code, link or chat message starts,
confirms, continues or resends one in a client. What continues by itself is only what the SDK does inside an
operation the user confirmed (step 2, PQP-0091). A scan runs on the user's action or on a schedule that depends on no
content and no event (a fixed interval while the profile is open); a client starts none because a message, a push
or a payment arrived. Between a preview and its confirmation a client makes no request of its own
([BCF-0004](2026-12-08-before-confirmation.md#BCF-0004)), and an unconfirmed preview is dropped with nothing kept
([BCF-0005](2026-12-08-before-confirmation.md#BCF-0005)).

### 28.15 What leaves the screen (SPECIFIED)

<a id="PQP-0165"></a>**PQP-0165 — Secrets and traces at a client.**

- **A view key** is never drawn, never put on a clipboard, never encoded as a QR symbol (no QR payload carries a
  secret, [qr-payloads](2026-11-28-qr-payloads.md) §3.5) and never handed to a share target the client chose. The
  export writes it to the file or the location the user names; the screen then says where it is, that it cannot be
  revoked, and, when the location may be synchronised or backed up off the device, that as well. The import takes a
  file the user picks.
- **Notes.** A client draws what the SDK returns for the handle's tier and nothing else of a note: no nullifier, `ρ`,
  salt or key exists on the binding to draw (PQP-0156).
- **The clipboard** takes public values only, and only when the user turned it on
  ([CLI-TUI-0014](../../clients/scaas-tui.md#CLI-TUI-0014)): a payment request, a UA, an operation's hash. Before a
  request is copied or shown as a code, the screen says that it names the UA, the token and one address.
- **Notifications.** No pool event is sent through a push service. A local notification about a pool event carries no
  amount, payee, depositor, token or deposit number.
- **Logs, crash reports, telemetry.** Nothing about a pool operation, note, request or preview is written to them
  (BCF-0004). The TUI's `--log` carries no form value already ([CLI-TUI-0016](../../clients/scaas-tui.md#CLI-TUI-0016)).
- **Outside text.** A payee's name, a node's reason and a token's name pass the client's filter for text it did not
  write ([CLI-TUI-0005](../../clients/scaas-tui.md#CLI-TUI-0005)); a refusal is shown by its code with the client's own
  message, never with remote text.

<a id="PQP-0166"></a>**PQP-0166 — Paying a contact.** A chat screen may offer "pay through the pool" for the session's
peer. The UA is the one `pqchat-core` verified for that peer, never one read from a message (PQP-0144). The client
opens the deposit screen with that UA; the SDK reads and verifies the published request, and its refusals are shown by
name (`AnonRequestNone`, `AnonRequestUnverified`). A request that arrived as content is a proposal: the screen shows
its recipient UA, chain and token as the SDK returns them and whether that UA is the sender's verified UA, and the
user decides (PQP-0145). The client writes nothing about the payment into the chat or the vault: no "paid", no
receipt, no hash, no error (PQP-0142).

<a id="PQP-0167"></a>**PQP-0167 — A watching device.** On a view handle a client:

- shows the import's display whole before the handle is used: the tier, the scope, every registered version with its
  status, and that a per-version key may miss a dedicated pool's earlier deliveries (PQP-0126);
- draws no action that proves, signs or seals for another party; the SDK refuses them (`AnonTierRefused`), and a
  client that drew one would only show that refusal;
- offers a payment request only after saying that two devices issuing requests for one UA can hand two payers one
  address (PQP-0126's stated limit), so the user lets one device issue;
- after a restore from the seed, or on `KemDedicationsUnconfirmed`, opens the dedications' confirmation before any
  request can be issued; an empty list is a valid answer.

<a id="PQP-0168"></a>**PQP-0168 — Limits are shown before the form is filled.** The token's view and the deposit screen
call `pqz_anon_availability` first and say, by name, what does not fit (§10). A token of a set the build does not hold
is `PqzSetMismatch` with the build's set named; a chain whose profile has no pool token shows no pool screen. A
refusal of the SDK or the contract is drawn by its code (`AnonDepositUnavailable`, `AnonPayeeDepositUnfit`,
`AnonBlockTooSmall`, `SubmitPathNone`, …) with the client's own sentence for it; a client pre-checks nothing the SDK or
the contract checks.

### 28.16 Tests (SPECIFIED)

In `clients/scaas-tui` once its branch is merged; each negative with its positive control and one mutant run through
`scripts/mutant_guard.py`. For scaas-app the same cases are asked of its view-model fixtures, which the TUI replays
(CLI-TUI-0019); this repository cannot run scaas-app's tests.

| Test | Fails when |
|---|---|
| Every row on screen | a field of a pool struct, a row of PQP-0114 or §13's row is missing from the drawn review, or confirm is live before the last line was drawn (extends CLI-TUI-0002's test to each pool operation, the unsigned spends included) |
| Warnings are rows | PQP-0030's lock warning, the revocable line or the self-relay's link can be confirmed without having been drawn |
| What is summed | a revocable, pending, excluded, unrequested, duplicate, outgoing, unpassed or watched note is added into a figure; `unknown` is drawn as a number; the spendable figure with only spendable notes as the control |
| No cancel, no "failed" | a pool row offers cancel, or a row that may still land is drawn as failed, dead or cancelled; a row consumed by a ragequit is drawn as paid |
| Nothing automatic | a storm of SDK events, a chat message carrying a request and a notification cause any SDK call that proves, signs, seals or sends (counted); the same operation after a key press as the control |
| The view key stays in its file | its bytes appear in a drawn frame, an OSC 52 sequence, a QR symbol or the log |
| No trace in a channel | paying a chat peer writes a message, a receipt or a vault item |
| A watching device | a spend action is drawn on a view handle; a request is issued before the dedications are confirmed |
| No pool in the default build | scaas-app's gate (the binary's symbols and `cargo tree -e features`) finds a pool symbol in a default build: its repository's test, named here as the requirement |

### 28.17 Open, for the owner

1. **The screens in the view-model contract.** PQP-0160's screens are additions to scaas-app's contract. Written
   there now, as a frame, or after the L4 build fixes the SDK's types?
2. **Notifications** (PQP-0165): no push at all for a pool event, and a local notification without amount, payee or
   token. Confirm, or allow the amount on a device the user unlocked.
3. **A view key in a synchronised location** (PQP-0165): this spec warns and does not refuse. Confirm.
4. **The console and dApp** (§28.13) offers no pool operation while its signer is `clientkeys`. Confirm that no pool
   screen is wanted there.
5. **Scans on a schedule** (PQP-0164): a fixed interval while the profile is open. Is a background scan while the app
   is closed wanted on mobile? It needs a platform wake-up, which this spec does not allow to depend on a push.
