# Zether anonymity: L5, app cores

**Status:** SPECIFIED, except §23.5's bytes, which are PLANNED; nothing built. Written 2026-12-08 from the frame of
2026-12-01 (owner 2026-12-01: one file per layer). Not reviewed. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's. Zether ≠ PQZ: the
PQZ pool's L5 is [2026-11-30-pqz-anonymity-app.md](2026-11-30-pqz-anonymity-app.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | the calls (ZAP-0077), the records and note states (ZAP-0078), the payment request and its checks (ZAP-0055) | Fable clean 2026-12-02; **not reviewed by Codex** |
| [zether-anonymity-ua-rs](2026-11-30-zether-anonymity-ua-rs.md) (L3) | where the secrets stay (ZAP-0074), the view keys (ZAP-0087) | Fable clean 2026-12-02; **not reviewed by Codex** |
| The app-core rule, [CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019); [pqchat-core](../../clients/pqchat-core.md), [pqvault-core](../../clients/pqvault-core.md) | the place of an app core and what the two built ones hold | BUILT; see those docs |
| [qr-payloads](2026-11-28-qr-payloads.md) | the canonical form a carried request would use (§23.5) | Fable (2026-11-28); a frame, not built |

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls, records and note states (ZAP-0077, ZAP-0078)
  through its app-core surface.
- **Offers above:** nothing new to the layers above: no app core holds this design's state. A client reaches the pool
  through the SDK's bindings (L6), not through an app core.
- **Build when:** L4, the SDK layer, is merged (ZAP-0071). What L5 builds is tests (§23.6); it adds no crate.

## 23. App cores (part of §23)

### 23.1 The place of the pool at L5 (SPECIFIED)

<a id="ZAP-0081"></a>**ZAP-0081 — App cores.** No app core holds the design's state or keys: notes and labels are the
SDK's records (ZAP-0078), and an app core reaches them only through the SDK
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)). `pqvault-core` and `pqchat-core` gain nothing in this design. A
payment request carried as a PqChat message or a QR payload is §23.5 (its rules SPECIFIED, its bytes PLANNED: the
request's named fields are ZAP-0055's).

<a id="ZAP-0096"></a>**ZAP-0096 — The pool is a token operation, so its code is the SDK's.** A pool deposit or withdraw
moves a token's value, as a confidential transfer does; it is not an application above tokens. Its calls are the SDK's
`confidential` module (ZAP-0077), its secrets `ua-rs`'s (ZAP-0074), its records the SDK's sealed store (ZAP-0078). L5
adds no crate and no feature of an app core for the pool, and the SDK gains no app module for it (CLI-SDK-0019: the SDK
names no app core). An app that offers the pool links the SDK with the pool built in; an app core that wants a pool
call makes it as any consumer of the SDK does, under the rules below. A third party's app core is under the same rules:
the SDK gives it the calls of its handle's tier and refuses the rest (`AnonTierRefused`, ZAP-0077).

### 23.2 Rules for an app core that uses the pool (SPECIFIED)

<a id="ZAP-0097"></a>**ZAP-0097 — No second copy.** An app core keeps no copy of the SDK's pool records outside the
SDK's sealed store: no note, label, salt, opening, dedication entry or view key in a vault item, a
chat message or its stores, a cache, a log or a notification. It reads them from the SDK each time it shows them
(`zether_anon_notes`). A view key leaves the SDK only by the export the user asked for, to the file the user named
(ZAP-0087); no app core calls the export on its own, and none stores its bytes. Why: a second copy has other
protection and another backup path than the sealed store, and a restored wallet must hold exactly what ZAP-0078 says
it holds.

<a id="ZAP-0098"></a>**ZAP-0098 — Content never starts an operation.** A pool operation starts on the user's action in a
front-end and is sent only after the SDK's confirmation
([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009), [CLI-SDK-0036](../../decisions/CLI-SDK-0036.md)). Content that
arrives (a chat message, a scanned code, a vault item, a link) never causes a call that sends, signs, proves or seals,
and never confirms one. An app core may hand arriving content to the front-end as a proposal; the front-end shows it
and the user decides.

<a id="ZAP-0099"></a>**ZAP-0099 — No reads and no scan of its own.** An app core makes no chain read and no node call
for the pool and runs no scan: every read is the SDK's, through `scaas-rpc` and its node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md); ZAP-0056's whole ordered pages). A read keyed by a note, a label or
a nullifier of the user would tell a node which one is the user's; the SDK makes none, and an app core must not add
one.

<a id="ZAP-0100"></a>**ZAP-0100 — Nothing about a pool operation enters a channel by itself.** An app core writes no
message, receipt, status, reaction or vault item about a pool operation on its own: not "paid", not "received", not a
transaction hash, not an error. A chat identity is a UA; an automatic note about a deposit or a withdraw in a chat with
that UA would tie the chat to the operation the pool hides. The user may write what they choose.

### 23.3 No decryption oracle through an app core (SPECIFIED)

<a id="ZAP-0101"></a>**ZAP-0101 — What another party sent is opened only by the SDK, and the sender learns nothing of
the result** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md); [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)).
Two things of this design can reach a wallet through a channel an app core runs: a payment request, which is public
data and decrypts nothing, and a replacement opening (ZAP-0054), which the SDK checks against the chain and merges or
refuses locally (`zether_anon_import_opening`, `OpeningRefused`). For both:

- The app core passes the bytes to the SDK's call unchanged and runs no check, parse or trial of its own on their
  contents.
- Whether the SDK accepted or refused is shown to the user only. The app core sends the other party nothing that
  depends on it: no reply, no receipt, no read marker, no retry request, no change of a later message, and no
  difference in timing it controls. A transport receipt, where the transport has one, is sent before the bytes are
  handed to the SDK or not at all.
- A refused opening is dropped; it is not kept for a later attempt with other keys.

Pin (build test, §23.6): the same channel given an accepted opening and a refused one produces the same outgoing
traffic, byte for byte, and the same stored channel state.

### 23.4 Paying a chat peer by its UA (SPECIFIED)

<a id="ZAP-0102"></a>**ZAP-0102 — A peer's UA is enough; no carried request is needed.** The SDK pays a payee named by
its UA alone: it reads and verifies the payee's published request itself (`zether_anon_published_request`; the hidden and
the public deposit take "a payee UA", ZAP-0077). So a front-end can offer "pay this contact through the pool" with
nothing carried in the chat:

- The UA is the one `pqchat-core` verified for the session's peer, never one read from message text.
- The app core passes that UA to the front-end; the front-end calls the SDK; ZAP-0098 to ZAP-0100 hold. The SDK's
  refusals reach the user by name (`AnonRequestNone` when the peer published none, `AnonRequestUnverified`).
- The lookup of a published request is a read of public data keyed by the payee, which the SDK is allowed (ZAP-0056):
  a lookup proves no payment.

This is the path that works when L4 is built, with no new byte format.

### 23.5 A carried payment request (rules SPECIFIED; bytes PLANNED)

<a id="ZAP-0103"></a>**ZAP-0103 — What a carrier does with a request.** A payment request is ZAP-0055's named fields,
issued by the SDK (`zether_anon_request`): one request for many payers and payments, with no amount and no expiry,
possibly public. When an app core or a front-end carries one (a chat message, a code on a
screen, a file):

- **Whole and unchanged.** The carrier holds the request's canonical bytes and passes them to the SDK as received; it
  reads only the envelope that says what kind of content this is. Every check of the request is the SDK's
  (`AnonRequestForeign`, `KemHashMismatch`; ZAP-0055), made when the user pays, not when the
  request arrives.
- **Bounded before any parse.** The carried form has one fixed maximum length; a carrier reads within it and within
  the format's depth bound, and drops a longer or deeper item unparsed.
- **Authenticated by nothing.** A carrier proves nothing about who issued a request. The front-end shows the request's
  recipient UA, chain and token as the SDK returns them, and, in a chat, whether that UA is the sender's verified UA.
  A difference is shown, never refused: a request may be forwarded or public.
- **ZAP-0098 and ZAP-0100 hold:** a request that arrives is a proposal, and paying it leaves no trace in the channel.

<a id="ZAP-0104"></a>**ZAP-0104 — The carried form's bytes (PLANNED).** Not specified here. Required of the spec that
defines them:

1. One canonical encoding for every carrier: a payload kind of the QR format
   ([qr-payloads](2026-11-28-qr-payloads.md), its canonical form and decode bounds), and a PqChat content type whose
   body is exactly those bytes. No second encoding per carrier.
2. Named fields only, each of ZAP-0055's with its fixed length; an unknown field refused.
3. The kind names the pool design, so a PQZ request and a Zether request are never mistaken for each other; the two
   designs' requests are two kinds.
4. Its maximum length stated in bytes, with the number of QR parts it takes.
5. Vectors in `smartcontracts/vectors/`, read by every language that carries one (AGENTS.md "Clients and vectors").

Until that spec exists, a request travels as the SDK's own value: through the bindings, or the CLI's `--json`
(ZAP-0082), by whatever means the user chooses.

### 23.6 Tests (SPECIFIED)

L5's build is these tests, in the crates that exist:

| Test | Where | Fails when |
|---|---|---|
| No app core below the SDK, none named by it | `clients/scaas-sdk/tests/app_core.rs` (`no_app_core_below_the_sdk`), `clients/pqchat-core/tests/deps.rs`; the same dependency check added to `pqvault-core` | an app core depends on `ua-rs`'s pool module, `zether-prover` or `scaas-rpc` directly, or the SDK names an app core (ZAP-0096, ZAP-0099) |
| No pool record in an app core's stores | each app core's store tests | a type of the SDK's pool records appears in a stored or sent structure of the app core (ZAP-0097): a compile-time check where the types allow it, else a test that walks the store's schema |
| Content starts nothing | `pqchat-core`'s hostile tests | a message of any content type, a carried request included once §23.5's bytes exist, causes an SDK call that sends, signs, proves or seals (ZAP-0098); the positive control is the same request paid after a user action |
| The same traffic for accepted and refused | `pqchat-core`'s hostile tests | ZAP-0101's pin differs in one byte or one stored field; the positive control is a test channel that does send a receipt, which the test must catch |
| Nothing written by itself | `pqchat-core`, `pqvault-core` | a pool operation's start, landing or failure causes a message or an item (ZAP-0100) |

Each negative test has its positive control, and each is run once with the rule's guard removed (a mutant) to show it
can fail (AGENTS.md "Security").

### 23.7 Open, for the owner

1. **The carried form** (ZAP-0104): written now, with the QR format's spec, or left PLANNED until the QR crate is
   built? ZAP-0102's pay-by-UA path needs none.
2. **A difference between a request's recipient and the chat sender** (ZAP-0103) is shown, not refused. Confirm.
3. **ZAP-0100** forbids every automatic trace of a pool operation in a chat or a vault, a "paid" note included.
   Confirm that no opt-in is wanted.
