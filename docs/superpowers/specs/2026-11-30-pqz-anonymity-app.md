# PQZ anonymity: L5, app cores

**Status:** SPECIFIED, except §28.5's bytes, which are PLANNED; nothing built. Written 2026-12-08 from the frame of
2026-12-01 (owner 2026-12-01: one file per layer). Not reviewed. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's. PQZ ≠ Zether: the
Zether pool's L5 is [2026-11-30-zether-anonymity-app.md](2026-11-30-zether-anonymity-app.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls (PQP-0116), the records and note states (PQP-0117), the payment request and its checks (PQP-0092) | Fable clean 2026-12-02; **not reviewed by Codex** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | where the secrets stay (PQP-0112), the view keys (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex** |
| The app-core rule, [CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019); [pqchat-core](../../clients/pqchat-core.md), [pqvault-core](../../clients/pqvault-core.md) | the place of an app core and what the two built ones hold | BUILT; see those docs |
| [qr-payloads](2026-11-28-qr-payloads.md) | the canonical form a carried request would use (§28.5) | Fable (2026-11-28); a frame, not built |

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls, records and note states (PQP-0116, PQP-0117)
  through its app-core surface.
- **Offers above:** nothing new to the layers above: no app core holds this design's state. A client reaches the pool
  through the SDK's bindings (L6), not through an app core.
- **Build when:** L4, the SDK layer, is merged (PQP-0107). What L5 builds is tests (§28.6); it adds no crate.

## 28. App cores (part of §28)

### 28.1 The place of the pool at L5 (SPECIFIED)

<a id="PQP-0121"></a>**PQP-0121 — App cores.** No app core holds the design's state or keys: notes, deposits and
obligations are the SDK's records (PQP-0117), and an app core reaches them only through the SDK
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)). `pqvault-core` and `pqchat-core` gain nothing in this design. A
payment request carried as a PqChat message or a QR payload is §28.5 (its rules SPECIFIED, its bytes PLANNED: the
request's named fields are PQP-0092's).

<a id="PQP-0138"></a>**PQP-0138 — The pool is a token operation, so its code is the SDK's.** A pool deposit or withdraw
moves a token's value, as a confidential transfer does; it is not an application above tokens. Its calls are the SDK's
`confidential` module (PQP-0116), its secrets `ua-rs`'s (PQP-0112), its records the SDK's sealed store (PQP-0117). L5
adds no crate and no feature of an app core for the pool, and the SDK gains no app module for it (CLI-SDK-0019: the SDK
names no app core). An app that offers the pool links the SDK with the pool built in; an app core that wants a pool
call makes it as any consumer of the SDK does, under the rules below. A third party's app core is under the same rules:
the SDK gives it the calls of its handle's tier and refuses the rest (`AnonTierRefused`, PQP-0116).

### 28.2 Rules for an app core that uses the pool (SPECIFIED)

<a id="PQP-0139"></a>**PQP-0139 — No second copy.** An app core keeps no copy of the SDK's pool records outside the
SDK's sealed store: no note, deposit number, salt, obligation, opening, dedication entry or view key in a vault item, a
chat message or its stores, a cache, a log or a notification. It reads them from the SDK each time it shows them
(`pqz_anon_notes`). A view key leaves the SDK only by the export the user asked for, to the file the user named
(PQP-0126); no app core calls the export on its own, and none stores its bytes. Why: a second copy has other
protection and another backup path than the sealed store, and a restored wallet must hold exactly what PQP-0117 says
it holds.

<a id="PQP-0140"></a>**PQP-0140 — Content never starts an operation.** A pool operation starts on the user's action in a
front-end and is sent only after the SDK's confirmation
([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009), [CLI-SDK-0036](../../decisions/CLI-SDK-0036.md)). Content that
arrives (a chat message, a scanned code, a vault item, a link) never causes a call that sends, signs, proves or seals,
and never confirms one. An app core may hand arriving content to the front-end as a proposal; the front-end shows it
and the user decides.

<a id="PQP-0141"></a>**PQP-0141 — No reads and no scan of its own.** An app core makes no chain read and no node call
for the pool and runs no scan: every read is the SDK's, through `scaas-rpc` and its node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md); PQP-0092's whole ordered pages). A read keyed by a note, a deposit or
a nullifier of the user would tell a node which one is the user's; the SDK makes none, and an app core must not add
one.

<a id="PQP-0142"></a>**PQP-0142 — Nothing about a pool operation enters a channel by itself.** An app core writes no
message, receipt, status, reaction or vault item about a pool operation on its own: not "paid", not "received", not a
transaction hash, not an error. A chat identity is a UA; an automatic note about a deposit or a withdraw in a chat with
that UA would tie the chat to the operation the pool hides. The user may write what they choose.

### 28.3 No decryption oracle through an app core (SPECIFIED)

<a id="PQP-0143"></a>**PQP-0143 — What another party sent is opened only by the SDK, and the sender learns nothing of
the result** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)).
Two things of this design can reach a wallet through a channel an app core runs: a payment request, which is public
data and decrypts nothing, and a replacement opening (PQP-0092), which the SDK checks against the chain and merges or
refuses locally (`pqz_anon_import_opening`, `OpeningRefused`). For both:

- The app core passes the bytes to the SDK's call unchanged and runs no check, parse or trial of its own on their
  contents.
- Whether the SDK accepted or refused is shown to the user only. The app core sends the other party nothing that
  depends on it: no reply, no receipt, no read marker, no retry request, no change of a later message, and no
  difference in timing it controls. A transport receipt, where the transport has one, is sent before the bytes are
  handed to the SDK or not at all.
- A refused opening is dropped; it is not kept for a later attempt with other keys.

Pin (build test, §28.6): the same channel given an accepted opening and a refused one produces the same outgoing
traffic, byte for byte, and the same stored channel state.

### 28.4 Paying a chat peer by its UA (SPECIFIED)

<a id="PQP-0144"></a>**PQP-0144 — A peer's UA is enough; no carried request is needed.** The SDK pays a payee named by
its UA alone: it reads and verifies the payee's published request itself (`pqz_anon_published_request`; the hidden and
the public deposit take "a payee UA", PQP-0116). So a front-end can offer "pay this contact through the pool" with
nothing carried in the chat:

- The UA is the one `pqchat-core` verified for the session's peer, never one read from message text.
- The app core passes that UA to the front-end; the front-end calls the SDK; PQP-0140 to PQP-0142 hold. The SDK's
  refusals reach the user by name (`AnonRequestNone` when the peer published none, `AnonRequestUnverified`).
- The lookup of a published request is a read of public data keyed by the payee, which the SDK is allowed (PQP-0092:
  "nothing secret of the payee"); it proves no payment.

This is the path that works when L4 is built, with no new byte format.

### 28.5 A carried payment request (rules SPECIFIED; bytes PLANNED)

<a id="PQP-0145"></a>**PQP-0145 — What a carrier does with a request.** A payment request is PQP-0092's named fields,
issued by the SDK (`pqz_anon_request`). When an app core or a front-end carries one (a chat message, a code on a
screen, a file):

- **Whole and unchanged.** The carrier holds the request's canonical bytes and passes them to the SDK as received; it
  reads only the envelope that says what kind of content this is. Every check of the request is the SDK's
  (`AnonRequestForeign`, `KemHashMismatch`, `PayoutBundleMismatch`; PQP-0092), made when the user pays, not when the
  request arrives.
- **Bounded before any parse.** The carried form has one fixed maximum length; a carrier reads within it and within
  the format's depth bound, and drops a longer or deeper item unparsed.
- **Authenticated by nothing.** A carrier proves nothing about who issued a request. The front-end shows the request's
  recipient UA, chain and token as the SDK returns them, and, in a chat, whether that UA is the sender's verified UA.
  A difference is shown, never refused: a request may be forwarded.
- **PQP-0140 and PQP-0142 hold:** a request that arrives is a proposal, and paying it leaves no trace in the channel.

<a id="PQP-0146"></a>**PQP-0146 — The carried form's bytes (PLANNED).** Not specified here. Required of the spec that
defines them:

1. One canonical encoding for every carrier: a payload kind of the QR format
   ([qr-payloads](2026-11-28-qr-payloads.md), its canonical form and decode bounds), and a PqChat content type whose
   body is exactly those bytes. No second encoding per carrier.
2. Named fields only, each of PQP-0092's with its fixed length (`kemPk` 1,601 B); the payout-key bundle present only
   when the request offers a hidden PQZ-account payout; an unknown field refused.
3. The kind names the pool design, so a PQZ request and a Zether request are never mistaken for each other; the two
   designs' requests are two kinds.
4. Its maximum length stated in bytes, with the number of QR parts it takes.
5. Vectors in `smartcontracts/vectors/`, read by every language that carries one (AGENTS.md "Clients and vectors").

Until that spec exists, a request travels as the SDK's own value: through the bindings, or the CLI's `--json`
(PQP-0122), by whatever means the user chooses.

### 28.6 Tests (SPECIFIED)

L5's build is these tests, in the crates that exist:

| Test | Where | Fails when |
|---|---|---|
| No app core below the SDK, none named by it | `clients/scaas-sdk/tests/app_core.rs` (`no_app_core_below_the_sdk`), `clients/pqchat-core/tests/deps.rs`; the same dependency check added to `pqvault-core` | an app core depends on `ua-rs`'s pool module, `pqz-core` or `scaas-rpc` directly, or the SDK names an app core (PQP-0138, PQP-0141) |
| No pool record in an app core's stores | each app core's store tests | a type of the SDK's pool records appears in a stored or sent structure of the app core (PQP-0139): a compile-time check where the types allow it, else a test that walks the store's schema |
| Content starts nothing | `pqchat-core`'s hostile tests | a message of any content type, a carried request included once §28.5's bytes exist, causes an SDK call that sends, signs, proves or seals (PQP-0140); the positive control is the same request paid after a user action |
| The same traffic for accepted and refused | `pqchat-core`'s hostile tests | PQP-0143's pin differs in one byte or one stored field; the positive control is a test channel that does send a receipt, which the test must catch |
| Nothing written by itself | `pqchat-core`, `pqvault-core` | a pool operation's start, landing or failure causes a message or an item (PQP-0142) |

Each negative test has its positive control, and each is run once with the rule's guard removed (a mutant) to show it
can fail (AGENTS.md "Security").

### 28.7 Open, for the owner

1. **The carried form** (PQP-0146): written now, with the QR format's spec, or left PLANNED until the QR crate is
   built? PQP-0144's pay-by-UA path needs none.
2. **A difference between a request's recipient and the chat sender** (PQP-0145) is shown, not refused. Confirm.
3. **PQP-0142** forbids every automatic trace of a pool operation in a chat or a vault, a "paid" note included.
   Confirm that no opt-in is wanted.
