# `pqchat-core`: the PqChat client core

`pqchat-core` is the Rust crate that holds PqChat's client logic: sessions, epochs, wraps, the sender chains' state, the
checks of every record it reads, dedupe and conversation order, recovery from contract state, public topics and the store
adapters. It is an **app core above `scaas-sdk`**: every key operation, signature and chain read goes through the SDK, and its
Matrix store is the app's own Matrix client. The protocol it implements is normative elsewhere: the contract
[pqchat.md](../contracts/pqchat.md) (CTR-CHAT-0001 to CTR-CHAT-0021) and the UA-7 spec
[`2026-10-25-ua7-pq-e2e-sessions.md`](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md) (P1–P49) with the topics spec
[`2026-11-07-pqchat-public-topics.md`](../superpowers/specs/2026-11-07-pqchat-public-topics.md) (P33–P46); this page holds what
the crate adds. Status: **BUILT** in `clients/pqchat-core` (plan T0 to T12, T10b and the review rounds; gate rows
`clients/pqchat-core/runs/2026-11-17-pqchat-core-summary.txt`), except [payment requests](#payment-request) and the tree mode
([CLI-PQC-0017](#CLI-PQC-0017)), **SPECIFIED**, and the sealed local history ([CLI-PQC-0009](#CLI-PQC-0009)), **PLANNED** (spec
[`2026-11-17-pqchat-core.md`](../superpowers/specs/2026-11-17-pqchat-core.md), plan
[`2026-11-17-pqchat-core.md`](../superpowers/plans/2026-11-17-pqchat-core.md); Fable's review of 2026-11-17 applied, the spec's
§14). UNAUDITED.

**Contents**

1. [Place and scope](#1-place-and-scope)
   - [Payment requests](#payment-request)
2. [Secrets and signing](#2-secrets-and-signing)
3. [The Matrix store](#3-the-matrix-store)
4. [Protocol duties](#4-protocol-duties)
5. [Vectors and tests](#5-vectors-and-tests)

## 1. Place and scope

Status: **BUILT** (`tests/deps.rs`: the `cargo tree` check; the content types in `src/content.rs`, out-of-scope types shown
unsupported; `MsigAuthorPlanned` in `src/session.rs`, `src/topics.rs`; tests `tests/session.rs`, `tests/topics.rs`,
`tests/message.rs`, `tests/stores.rs`).

<a id="CLI-PQC-0001"></a>**CLI-PQC-0001** — **`pqchat-core` is an app core above `scaas-sdk`: it depends on the SDK and on the app's
Matrix client, and the SDK names no chat** (owner 2026-11-17, the dependency reversed for pqchat-core too; BUILT). It depends on
`scaas-sdk` with the SDK's app-core feature and the feature that carries the SDK's `PqChat` record entries (the SDK spec's App
cores section, [`2026-11-17-scaas-sdk.md`](../superpowers/specs/2026-11-17-scaas-sdk.md), as rewritten on branch `scaas-sdk`,
names them `app-core` and `pqchat-records`), and on nothing else that touches a key or a node: no `scaas-ua`, no `scaas-rpc` and no
Matrix SDK of its own (a `cargo tree` test). It reaches the app's live Matrix client (`scaas-matrix`, [CLI-PQC-0020](../decisions/CLI-PQC-0020.md)) through a small
transport trait it defines and the app's Matrix crate implements, so the dependency points from the app to `pqchat-core`, never
into the app's repository. It holds no cryptography: no KEM, KDF, MAC, AEAD, signature, and no writer, hash or decoder of a
signed or encrypted byte format (typed digests, ids, `sigHash`, wrap hashes, the envelope's inner ABI bytes, padding, the canonical
JSON of a content or of `sealedInfo`); those are `ua-rs`'s, reached through the SDK ([CLI-UAL-0001](ua-libraries.md#CLI-UAL-0001)).
It owns the state machine: what to build, when, from which reads, and what to show. In scaas-app it is the Cargo feature `pqchat`
of the one library `app-core-rust` (implying `scaas`), so the SDK, `scaas-matrix`, `pqchat-core` and `ua-rs` share one process, one
tokio runtime and one Matrix login ([CLI-SDK-0012](scaas-sdk.md#CLI-SDK-0012)'s one library per app).

**The Matrix client moves into this repository** (owner 2026-11-27; BUILT on branch `scaas-matrix`): scaas-app's planned
`app-matrix` becomes the crate `clients/scaas-matrix` ([scaas-matrix.md](scaas-matrix.md)), which implements `MatrixTransport` and is
used by scaas-app's front-ends, `scaas-tui` and this crate's e2e (PLANNED there: the e2e still runs its test-only HTTP client). The
trait, its error `TransportError`, its value types and `conformance` live in the trait-only crate `clients/pqchat-transport`
([CLI-MTX-0001](scaas-matrix.md#CLI-MTX-0001)), re-exported here at `pqchat_core::matrix`, so neither crate depends on the other; every bound room is told to the
transport (`bound`) on each `join_room`, and all of them by `tell_bound_rooms`, which the app calls after `attach_matrix`; this
crate's normal graph still holds no Matrix crate (`tests/deps.rs`). **Each user profile has its own Matrix**:
its logins, session, store, crypto keys and device id are sealed in that profile and shared with no other; the app runs one
`scaas-matrix` client per open profile, not per app, and a profile switch closes it before the other profile's opens. So "the app's
live Matrix client" below is the open profile's: [CLI-PQC-0020](../decisions/CLI-PQC-0020.md).

<a id="CLI-PQC-0002"></a>**CLI-PQC-0002** — **This round's scope: 1:1 sessions first, groups correct; Matrix and chain stores; public
topics; attachments (owner 2026-11-21); no calls, no HCS, Waku or libp2p, no `msig` author** (owner 2026-11-10: the 2-person chat is the main case;
controller call for the cut, owner may override; BUILT). In: sessions, epochs and rekeys, wraps in chunks, `leave`, `remove`,
the home rule and replicas, `msig` expansion of members, the sender chains, the envelope, `postMessage` and `storeMessage`, the
message stores `matrix`, `chain` (a `PqChat` instance) and `chainstore` (a `PqChatStore`, below), dedupe and order, recovery from state, pending until accepted, the content types `text`, `edit`, `redact`, `react`, `receipt`,
`typing` and `file` (UA-7 §6.4.1), and public topics. Out, PLANNED in later tasks of the UA-7 plan: calls and their content types
(`callMember`, `callOffer`, `callAnswer`, `callCandidates`, `callKey`), the HCS, Waku and libp2p adapters,
device linking and the epoch-key export (UA-7 P6, §14 O5), and records authored by an `msig` (an `msig` admin's epoch or removal,
an `msig` topic owner), whose co-signers need the full record on other devices (`MsigAuthorPlanned`). A content of a type out of
scope is shown as unsupported and never acted on (UA-7 P49). This includes
[`paymentRequest`](#payment-request) until the SPECIFIED support in §1.1 is built.

<a id="chainstore-entry"></a>**The `chainstore` entry is served** (owner 2026-11-28: implemented before the tag; its means
controller calls, CLI-PQC-0002's Change in [decisions](../decisions.md)): a session that lists
`{"kind": "chainstore", "chainId", "chainUid", "contract"}` (a `PqChatStore`,
[CTR-CHAT-0022](../contracts/pqchat.md#CTR-CHAT-0022)) sends and reads through it, where the build refused it before
(`StoreUnsupported`). `PqChatStore` has `PqChat`'s store selectors, event and error, so the crate writes and reads it by the
path of a `chain` store at the store's own address: `storeMessage(1, hint, env)` (anyone writes, unsigned), `storedRange(hint,
offset, 16)` paged from the kept position (trusted reads, [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)), each payload checked
as any message (CLI-PQC-0007). No factory lists it, so before each use the crate checks the contract itself:
the entry resolves only to a chain the app serves whose `chain_uid` **and** chain id it names (with [NET-ALL-0022](../networks/README.md#NET-ALL-0022)'s
derived word, BUILT 2026-12-02, C-Chain and Fuji have different words and the chain id is redundant; the check stays), the pair being the SDK chain profile's (`AppCore::chain_pair`, read from the chain profile: the pair the chain profile's node list
checks every endpoint against, CLI-RPC-0003; the crate keeps no copy of the id, and a `ChainConf` whose `chain_uid` is not its
chain profile's serves nothing: review chainstore R-8), the same pair a `chain` entry and the test-store warning resolve by
(UA-7 §4.2 O3 (a)); the address is the one the chain's release data pins (`ChainConf.chainstore_address`, compared before any
read: CREATE2 from the deterministic deployer with salt 0 binds the init code, so the store's state started empty, and is
one address on every chain of the build; this holds only where the release data's address is the deployer's CREATE2 of its
`initCodeHash`, which the deploy script checks (`CHATSTORE_RELEASE`): any other address a chain states is trusted on its
release data's word, bounded by the count checks and the page cap below: review chainstore R-6); the runtime code hash at the address (`eth_getCode` at the final block, a trusted
read through the SDK's `code_hash_app`, agreed under `agreed_reads`) equals the one the release data pins
(`ChainConf.chainstore_code_hash`, `release-data/PqChatStore.json` `runtimeCodeHash`: spec 2026-11-21-avax-polkadot-arweave
§5.5, C4); and the address answers `supportsInterface(type(IPqChatStore).interfaceId = 0xf33ad180)` true by a trusted read
(agreed under `agreed_reads` too). A chain without the chain profile's id, the address pin or the code pin serves no `chainstore`
entry; any check failing is `InstanceUnlisted`, nothing written or read there. **Where the pins come from:** an embedder sets
`chainstore_code_hash` and `chainstore_address` per chain from that chain's `release-data/PqChatStore.json`
(`runtimeCodeHash`, `address`; one value of each for every chain of one build, the node's `CHATSTORE_CODE_HASH` and
`CHATSTORE_ADDRESS` read the same file); absent, the chain serves no `chainstore`. A read takes `storedCount(hint)` first:
a count above 2^40 (more gas than any chain has run) is no store's (`InstanceUnlisted`); a count below the kept position, or a
page shorter than the count promises, is an endpoint behind the one read before (`StoreBehind`, the position kept, retried
at the next read: review chainstore R-5); it then pages at most 64 pages per read from the position kept by chain id,
`chain_uid`, contract and hint, and the next read resumes there; an open reports a store it read only in part, by index with
the payloads left (`Opened.behind`: the page cap, or a failure after some pages, whose messages are counted in
`Opened.shown`: review chainstore R-3, R-7). Every rule of a `chain` store holds: its gas only under the session's
spend consent (`ChainCostUnconfirmed`), a store the user has not confirmed neither written nor read (`StoreUnconfirmed`), the
same envelope to every store of the list (CLI-PQC-0006). Its blob is at most 24,576 B (`env` ≤ 24,416 B, the smallest bound of
spec §5.5): an envelope above it is refused for that store (`ContentTooLarge`, nothing prepared), the other stores of the
send written; the largest envelope of this build fits it (a sender is a member and holds a KEM key, so the largest signature
is `mldsa87`'s; `slhdsa128s` holds no KEM key), a test. `chainId` is read as a JSON number or a decimal string and written as the string; a string that is not the
canonical decimal names no chain; chain entries are distinct by what they resolve to (kind, chain id, `chain_uid` and
`contract` in any case), else `StoreListInvalid`. BUILT (`src/chain_store.rs`, `src/session.rs`, `src/stores.rs`,
`src/consent.rs`, the SDK's `AppCore::code_hash_app` and `AppCore::chain_pair`; tests `tests/stores.rs` `chainstore_*`,
`store_entries_resolve_by_the_chain_pair`, `read_position_per_chain`, `stored_count_checked`, `stored_range_pages_capped`,
`verification_rpc_error_keeps_the_payload`, `a_failing_check_does_not_hold_the_store`, `a_kept_envelope_survives_an_rpc_failure`,
`chain_entries_by_identity`, `tests/recovery.rs` `open_skips_an_unservable_chain_store`, `accept_confirms_the_previewed_list`,
`first_open_keeps_the_spend_consent`, `open_reports_a_store_behind_the_cap`, `open_keeps_the_shown_count_on_a_failure`,
`open_retries_a_check_that_could_not_run`, `open_reads_a_store_beside_a_failing_one`, on anvil
`tests/chain_chainstore.rs`, the store deployed by `smartcontracts/evm/script/deploy_pqchatstore.py local --rpc` (twice: the
rerun sends nothing), its pin equal to the forge build and the chain's code; review fixes on `chainstore-fixes`), UNAUDITED.

<a id="payment-request"></a>
### 1.1 Payment requests

Status: **SPECIFIED** (owner 2026-12-16, [CLI-QR-0002](../decisions/CLI-QR-0002.md)).

One encrypted session content type, `paymentRequest`, carries one request on any payment path. Its `parts` array
carries the canonical bytes of a single `receive` or `pay-request` in
[QR §3](../superpowers/specs/2026-11-28-qr-payloads.md#payment-requests). Use the same named fields and the same
`SQ` parts (§4), in §8.1 file order (info, declared signature parts, systematic bulk frames). Only the outer
[UA-7 §6.4.1](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md) JSON represents each part as lowercase
`0x`-hex. The decoded bytes must match the QR parts byte for byte. There is no second set of payment fields in chat.

Apply the session and QR §7 bounds before allocation. Before sealing or selecting stores, count the complete canonical JSON
content in UTF-8 bytes, including common fields, hex prefixes and framing. Above S5's 16,380-byte limit
([CLI-PQC-0003](../decisions/CLI-PQC-0003.md)), refuse the send with `ContentTooLarge` for the whole session.
Even the [smallest PQZ payout key](../contracts/pq-zero-knowledge.md) takes 16,384 bytes, or 32,768 hex digits
alone. Until the sender can carry it, every PQZ payout bundle fails this check, even on Matrix. Never split
the request across messages, truncate it or drop the bundle. For content that fits, apply the existing
per-store envelope limits separately.

After ordinary message verification and opening, pass the parts through
the SDK's QR import and review (§9). A malformed or incomplete request or any other payload kind offers no payment.
The chat sender's identity does not verify a payee signature. Receiving a message never signs or submits a payment.
A `pay-request`'s token policy and repeat payments follow QR [§3.2](../superpowers/specs/2026-11-28-qr-payloads.md#token-policy)
and §9 as for a scanned request.
Test round trips and refusals against the shared [QR §10 vectors](../superpowers/specs/2026-11-28-qr-payloads.md#10-vectors).

## 2. Secrets and signing

Status: **BUILT** (the SDK's `app_core` surface and its `pqchat_*` entries; the crate's handles in `src/lib.rs`,
`src/message.rs`; tests `tests/message.rs`, `tests/vectors.rs`, `tests/e2e.rs`, the bindings check `runs/bind_surface.py`).

**Attachments are in this round** (owner 2026-11-21: in this round; images, files and data embedded in a message or a vault item may be encrypted and pushed to Arweave; O9 (b); owner 2026-11-22: two new calls and an app id for PqChat): the `file` content (UA-7 §6.4.1 with its 2026-11-21 Change, P28) is sent and read; the file is sealed under a fresh file key by the SDK's `seal_for_arweave` under PqChat's app id (`keccak256("scaas.pqchat.v1")`), framed to its power-of-two bucket inside the AEAD, its key entered into the content inside `ua-rs` by `pqchat_seal_file_message`, so no key byte reaches the crate; the signed item is returned for the app to post to Arweave (`url` = `ar://<id>`) and keep, the crate posts nothing; a reader opens the object by `pqchat_open_file`, which checks its length and `ctSha256` before any decryption and reads the key from the opened content inside `ua-rs`; a failed file is shown on the device only. BUILT (plan T10b, `src/file.rs`: `send_file`, `file_info`, `open_file`; tests `tests/stores.rs`; the form and the controller calls in CLI-PQC-0002's Change of 2026-11-23 in [decisions](../decisions.md)), UNAUDITED; a `file` without an `ar://` url is not built or read in this round.

<a id="CLI-PQC-0003"></a>**CLI-PQC-0003** — **Secrets stay below the SDK: `pqchat-core` holds key handles only, and only decrypted
plaintext leaves** (coordinator condition 1, 2026-11-17; BUILT). The epoch key `K` and the sender chains' positions are `ua-rs`
handles; each wrap's shared secret and KEK, the message keys and nonces, `k_env` and the `sealedInfo` key never leave the `ua-rs`
call that uses them. The KEM encapsulation and decapsulation with the FIPS 203 checks of UA-7 P14, HKDF, the HMAC steps of the
sender chain, padding, canonical JSON and every AES-256-GCM or AES-256-GCM-SIV operation run in `ua-rs`. The only bytes that leave
are plaintexts decrypted for the user: a message content and an epoch's `sealedInfo` (the store list, the room id, the Matrix
user ids, the session's name and topic), as `SecretBytes`, plus one public 8-byte value derived from `K`, the epoch hint.
Every key-derivation label PqChat uses starts with `scaas/pqchat/v1/`, the one label prefix the crate declares to the SDK, so
it cannot use the user's KEM key to open another app's keys; the KEM scheme's own combiner label `scaas.kem.1` is the scheme's
(CTR-UA-0032), not an app label. A handle's usage tag never changes the bytes UA-7 pins: separation comes from UA-7's labels and
HMAC inputs, and the SDK enforces a usage on the handle without mixing it into a derivation. Handles die at the seed's lock
([CLI-UAL-0009](ua-libraries.md#CLI-UAL-0009)); the crate derives them again lazily, when a session is opened or a message arrives,
and persists no secret (CLI-PQC-0009). A handle, a key byte or a ciphertext never appears in an error, an event, a log line or
`Debug` output ([CLI-UAL-0004](ua-libraries.md#CLI-UAL-0004), [CLI-SDK-0002](scaas-sdk.md#CLI-SDK-0002)).

<a id="CLI-PQC-0004"></a>**CLI-PQC-0004** — **No blind signing: PqChat records are signed only through the SDK's named, typed PqChat
entries, under `PURPOSE_PQCHAT` in `DS_C`, built from named fields; never a digest, never the generic app signing call**
(coordinator ruling 2026-11-17, correcting condition 2; the owner may override; BUILT). `PqChat` is a SCaaS contract, so the SDK
keeps one signing entry per record struct the contract checks, as it does for every SCaaS contract's operations
([CLI-SDK-0008](scaas-sdk.md#CLI-SDK-0008)): `PqChatSession`, `PqChatEpoch`, `PqChatLeave`, `PqChatRemove`, `PqChatMessage`, `PqTopic`,
`PqTopicUpdate`, `PqTopicWriter`, `PqTopicEntry`, `PqTopicEdit`, `PqTopicVote` ([CTR-CHAT-0003](../contracts/pqchat.md#CTR-CHAT-0003)).
`ua-rs` builds the typed data, hashes it and signs `uaMessage(kind, PURPOSE_PQCHAT, typed(record))`. **No byte string the app core
makes is signed:** the session and epoch entries take `sealedInfo`'s named fields and the `K` handle and seal it inside (the review
shows the store list and the Matrix ids as request fields), and compute `wrapHashes` from the wraps the SDK made; the message
entry takes the content and the sender chain's position, and pads, encrypts and signs in one `ua-rs` call, so what is signed is
always a ciphertext `ua-rs` made under this session's key. Every entry except the message entry shows its review before it signs;
the message entry signs each message the user sends without a per-message prompt, because a prompt per chat message is not usable
and its ciphertext can only be the user's content under the session's key. `pqchat-core` passes named fields and receives the
`UASig`, the typed digest and the record's id; it never passes a digest. The SDK's generic app signing call stays closed to every
SCaaS purpose and domain, `PURPOSE_PQCHAT`, `DS_C` and PqChat's app id and its `appPurpose` included (owner 2026-11-23;
BUILT, UNAUDITED), while PqChat's own paths (the record entries, the card, the file seal) sign. So the SDK knows PqChat's record formats and none of its logic.
Messages and leaves are signed by a leaf UA, never by an `msig` (UA-7 P13).

**Sign after confirm** (owner 2026-11-27, [CLI-SDK-0036](../decisions/CLI-SDK-0036.md); BUILT, UNAUDITED, the gap closed on branch
`pqchat-core-confirm`): each record entry above is built and quoted for the review and signed only on the user's confirm
([CLI-PQC-0021](#CLI-PQC-0021)); the message entry keeps its form (the send is the confirm).

## 3. The Matrix store

Status: **BUILT** on the crate's side (`src/matrix.rs` over `clients/pqchat-transport`'s trait, the conformance test `tests/matrix_conformance.rs`, the fake
`tests/matrix_fake.rs`, the e2e over a local Synapse); scaas-app's contract, its section 11, is the app side, in its own
repository, held to the trait by the same conformance test.

<a id="CLI-PQC-0005"></a>**CLI-PQC-0005** — **The Matrix store is the app's live Matrix client: one stack, one client, one login; a
PqChat session is never a Matrix room to the user; a room and a Matrix id count only when bound** (owner 2026-11-17, option (b);
the binding rules a controller call after Fable's review, owner may override; BUILT). `pqchat-core` attaches to the app's
`scaas-matrix` client (the open profile's, CLI-PQC-0020) after the app's Matrix login and detaches before the app's Matrix logout; it opens no Matrix client, login or
sync loop of its own and links no second Matrix SDK. It sends each envelope as one `net.scaas.pqchat.v1` event `{v, hint, env}`
(UA-7 P15; `hint` and `env` in RFC 4648 §4 base64 with padding, the `matrixEvent` row's form, and only that form read back).
**Binding.** A room counts for a session only if this client created it for that session, or joined it through that session's
acceptance; a room the account had joined before only once its members check against the epoch (every Matrix id it holds, joined
or invited, is the account's own or one the epoch's `sealedInfo` maps to a member of that epoch: a fresh device's state-only
recovery, controller call 2026-11-22), else not used; one room serves one session, the first accepted keeps it. A Matrix id counts
for a UA only when that UA asserted it: its signed contact card (UA-7 §14 O7; `add_card`, checked through the SDK's
`verify_pqchat_card`), or an envelope signed by that UA and received from that Matrix sender; invites and removals go only to ids bound so, and only as an epoch's members and `sealedInfo` say. The room id
goes only in `sealedInfo` (never on chain in the clear, D10); no PqChat right comes from a Matrix power level. **In a bound room the
transport sends no Matrix read receipt, read marker, typing notice or presence update, and joins only on `pqchat-core`'s call**
(UA-7 P15: never Matrix's plaintext ephemeral events, D10); the trait states it and the crate's conformance test holds every
implementation to it. **PqChat rooms carry their events without Matrix's own encryption**, so a fresh device with the seed alone
reads the room's history (UA-7 P15 makes Megolm optional; the homeserver then sees the event type and the hint, as UA-7 P20 lists);
the app's rule that ordinary conversations are encrypted from their first event does not apply to them. The app never shows a
PqChat room as an ordinary Matrix room, never upgrades a Matrix room into a PqChat session in place, and never joins a PqChat room
before its session is accepted (CLI-PQC-0008). Without an attached client a session that lists Matrix cannot send (`MatrixDetached`)
and its chain stores still serve reads.

**Defaults in the front-ends** (owner 2026-11-27; SPECIFIED): Matrix rooms and PqChat sessions are two row kinds that never mix, in
`scaas-tui` too; Matrix rooms send private read receipts, no typing notice and no presence by default; PqChat sends no push by
default (`event_id_only` with a generic text on the user's opt-in) and no typing (the in-session `typing` content off by default);
chat comes to the web build later and not to the extension: [CLI-PQC-0019](../decisions/CLI-PQC-0019.md).

## 4. Protocol duties

Status: **BUILT** for CLI-PQC-0006 to CLI-PQC-0010 and CLI-PQC-0013 to CLI-PQC-0016 (`src/stores.rs`, `consent.rs`, `check.rs`,
`drops.rs`, `session.rs`, `recovery.rs`, `reads.rs`, `message.rs`, `signed.rs`; tests `tests/stores.rs`, `check.rs`, `session.rs`,
`recovery.rs`, `reads.rs`, `message.rs`, `signed.rs`, `chain_*.rs`; the reads check `runs/check_reads.py`),
but the sealed local history of CLI-PQC-0009, **PLANNED**; the tree mode, CLI-PQC-0017, **BUILT** (`src/tree.rs`).

<a id="CLI-PQC-0006"></a>**CLI-PQC-0006** — **Every message goes to every listed message store its type may use; a session with a store
the crate does not implement cannot send; chain-store gas is spent only under the user's consent; a new store is used only after the
user confirms it** (UA-7 P27, P49; the refusal, the consent and the confirmation controller calls, the owner may override;
BUILT). A send builds one signed record and one envelope and delivers the same bytes to each store the epoch's `sealedInfo` lists
that the content type may use (UA-7 P49): every type in scope to the Matrix room and to each chain store by `storeMessage` (an
instance the factory lists as class 3, version ≠ 0, or a `chainstore` entry's `PqChatStore`, [its check](#chainstore-entry)), except `typing`, which goes only to the Matrix room and is not sent when no
Matrix room is listed. When the list names a message store kind this build does not implement (HCS or Waku in this round), the send
is refused before anything is signed (`StoreUnsupported`) and the session stays readable from the stores it does implement. **Chain
stores cost gas on every message:** the user gives a per-session consent to that spend, shown with the figure per message, at
creation or acceptance (`ChainCostUnconfirmed` otherwise); `receipt` is off by default while a chain store is listed.
`postMessage` happens only by the user's choice (D2), above the 1,024-B bucket only after the user confirms the cost (UA-7 §6.5).
**A store list changed by a rekey** (any member may author one, UA-7 P10): a store the user has not seen is neither joined nor read
until the user confirms it, the session stays readable from the stores already confirmed, the change shows its author, and a change
by a non-admin is flagged. The acceptance confirms the list the user saw: the one `preview` last showed while the session was
pending (review chainstore R-1); accepted without a preview, the session's first open on the device confirms its list then.
A later epoch's new store waits for the user's confirmation, and confirming a chain store the session did not list before clears the
spend consent, asked again with the new figure (review chainstore E-3; controller call 2026-11-28). An open reads every chain
store it can and skips one it cannot (unserved, unconfirmed, an RPC failure), naming it by index and code (`Opened.skipped`);
the room and the other stores are read (review chainstore A-1). The crate creates sessions only with stores it implements, at least one message store.

<a id="message-cost"></a>**Change (controller call 2026-12-30; owner: no, the owner may override; BUILT in the crate,
`src/cost.rs` `PqChat::message_cost` (Rust-only, as the tree mode: its answer holds the SDK's quote) and `Opened.ask_spend`,
`tests/message_cost.rs`, `tests/recovery.rs`; what a client draws SPECIFIED; UNAUDITED): the figure per message that the consent
shows.** The rule above asks for it and nothing gave it: the SDK's release data had no row for `storeMessage` ([its row](scaas-sdk.md#gas-bytes-kept)), and the crate's quote of a
write is inside a session.

1. **One call for the cost of a message, with no session.** It takes the chain, the chain store's contract, the
   payer, and the kind of the key that will sign the sender's messages (it sets the envelope's length). It needs no
   session, no epoch key and no signature, so it serves a creation before the session exists and an acceptance while
   the session is pending. It answers, for each size of point 2, the SDK's native quote of `storeMessage` with an
   envelope of that length, or none with the reason by its code.
2. **Two sizes, each named in the answer** by what it is and by its bytes: **a short text** (the envelope of the
   smallest padded message) and **the largest message** (the envelope of the longest text the crate sends). The cost
   follows the length, so one figure would be wrong for most messages; the two bound every message between them. A
   session that lists several chain stores gets the answer for each, and a client shows their sum beside them.
3. **The figure comes from the gas table's row, never from an estimate of a stand-in envelope.** The call's requests
   are the chain's fee read and the payer's own; none names the store's contract, the session or a member, so asking
   for the cost of a pending session tells a node nothing of what its preview opened
   ([CLI-PQC-0008](#CLI-PQC-0008), [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)). They go by the node list as every
   read ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)).
4. **With no figure a client says so in words and still asks.** Where the chain has no row, or a size is outside the
   row's measured range, the answer is none, and the creation or the acceptance shows **"not shown in this version"**
   (controller call 2027-01-01: true of a chain without a row and of a size outside it; first "no gas figure for this
   chain in this release") in the figure's place and asks `pay gas per message` all the same, with no default. The
   consent then records that no figure was shown; once the call first gives a figure for that session's stores, the
   session's next open asks again with it, once (as a new chain store asks again); an open says so until the user
   has answered. **A chain whose fee grows with the call itself** (the chain profile's `L1Fee::Linea`, where the
   node raises the fees over the very call, contract included) has no figure either, `GasUnquoted` as for a missing
   row: a row's figure without that raise would be under what a send pays, and this call names no contract to ask
   over (point 3). The user is asked without a figure, in the same words, and a send there still quotes over the
   real call before it is confirmed. Test (required): on a chain profile with that fee kind both sizes answer no
   figure with `GasUnquoted` and no request names a contract (the control: the same rows on a chain profile
   without it give figures).
5. **A message carried by a gateway.** Where a message goes relayed (only the six topic records do today), the
   gateway's lane pays the gas and the user pays the relayer's fee the gateway announces, 0 at the open door. The
   screen shows the path, that fee and "no transaction from you", and no gas figure; the consent of this rule is
   for the payer's path alone, and is asked the moment a session's messages would go by a payer.
6. **A message sent** is still quoted by the send itself as before; this call changes no send and no refusal.

*Tests:* the call with no session in the store, at a creation and for a pending session, answers both sizes with
the table's figures for the signer's kind (an EOA key and an ML-DSA-65 key give different lengths: each the other's
control); the answer names each size; a recorder on the chain port shows no request that names the store's contract
or a session, and no signing call; a chain without the row answers none with its code, and the same chain with the
row answers figures (the control); a size above the measured range is none while the short text still has its
figure; two chain stores give two answers; a consent given with no figure is asked again once a figure exists, and
one given with a figure is not; a relayed write asks no consent and shows no gas figure. *Mutants:* a session
required; the short text's figure shown for both sizes; an estimate used where the row is absent; a request that
names the store; none drawn as 0; the consent taken as given when no figure was shown and one appears; the size left
out of the answer.

<a id="gas-answer-standing"></a>**Change (controller call 2026-12-30; owner: no, the owner may override; the read of point 1 and
points 2 to 4 BUILT (`095e94ffe`; `tests/stores.rs`), the reason and the second asking of point 5 SPECIFIED, UNAUDITED): the question on the gas of a session's messages is asked again
while no answer stands.** The consent of the rule above is the core's fact, so its rule stands here and a client
keeps only its screen.

1. **One public read tells a client that a session wants the answer and has none**
   (`PqChat::chain_spend_asked`): true when the session lists a chain store the user has confirmed and no yes stands
   for it. No yes stands when the question was never answered, when the answer was lost (the device's store failed
   at the creation), after a no, and after a newly confirmed chain store cleared the consent (the rule above). A
   store not yet confirmed does not count: nothing is sent to it (`Delivery::Unconfirmed`).
2. **The answer never confirms a store list.** A store a later epoch added is confirmed first, with its author
   shown, as the rule above says; only then is the gas of the session asked, with the figure of
   [the message's cost](#message-cost). One step does not do both.
3. **A creation's answer is kept once the creation is signed, and a failure to keep it never holds the signed
   creation back.** The creation goes on to its send; the session then has no answer and point 1 says so.
4. **Until a yes, a send to a chain store is refused before any signature** (`ChainCostUnconfirmed`), as today;
   the Matrix room is not held back by it. A no is an answer the user may change: a client says on the open session
   that its chain stores are not written to and offers the question, and does not stop the user with it at every
   open. The question is local and signs nothing.
5. **The second asking of [the message's cost](#message-cost), point 4** (a yes given with no figure, asked once
   more when a figure exists) is this read's too: one place tells a client to ask, whatever the reason, and names
   the reason.

*Tests:* a session with a confirmed chain store and no answer: the read is true and a send is
`ChainCostUnconfirmed` with no signing call (control: after a yes, false, and the send goes); after a no: true,
and no send; a session of Matrix only: false; a store added by a later epoch and not confirmed: false, and the
yes given then does not confirm it (its sends stay `Delivery::Unconfirmed`); that store confirmed: true again; a
creation whose answer could not be stored is still sent, and its session reads true. *Mutants:* the read true for
an unconfirmed store; a yes confirming the list; the creation held back by the store's failure; a no read as a
yes; the reason left out.

<a id="store-confirmed"></a>**Change (controller call 2026-12-31; owner: no, the owner may override; points 1 and 3 BUILT
(`095e94ffe`: `confirm_first_stores`, `stores_shown`; `tests/stores.rs`, scaas-tui's `tree_session` on a local chain), points 2 and 4 BUILT
(`507432232`: `stores_waiting`, `confirm_waiting`; mutants 15/15), point 5 BUILT in scaas-tui (`124c8cf44`); UNAUDITED): a store is confirmed by the user's own act, never by
an open.** The rule above says it for a rekey's store; this states it for every open and both session kinds, since
the tree session's open confirmed the whole list each time it ran, so a store a later epoch added was read and
written to without the user.

1. **One act confirms a list: the acceptance, or the session's first open on the device where there was no
   preview** (as above). No later open, of a flat session ([CLI-PQC-0008](#CLI-PQC-0008)) or of a tree session
   ([CLI-PQC-0017](#CLI-PQC-0017)), confirms anything, and no other call does as a side effect: not the answer on
   the gas ([above](#gas-answer-standing)), not a send, not a replay.
2. **The core tells a client what waits.** One read gives, for a session, each listed store the user has not
   confirmed: its index, its kind, its chain or host, the epoch that added it, that epoch's author, and whether the
   author was an admin then. It reads state the device already holds and the session's home; it asks nothing of the
   store that waits. `Opened.skipped` keeps naming it at each open.
   **Who added it has three states, never two** (controller call 2026-12-31; owner: no, the owner may override; BUILT,
   `507432232`, UNAUDITED): the adding epoch with its author and whether the
   author was an admin then, or **not known to this device**. A store is listed in either case: one whose adding
   epoch the device cannot read still waits and is still shown. Not known is the answer when the device cannot read
   the epoch before the first one that lists the store (it joined later, or was out of the session meanwhile); when
   the epochs between have a gap or a tree info flagged as not checked; when the store was added more than 32
   epochs before the newest in use (the search's bound, for a flat session, whose epochs are read from its home one by
   one; a tree session's are in the replay the device holds, so the search there has no bound); and when a read at the
   session's home fails. It is never
   given as an empty author and never as "not an admin": a client says in words that this device cannot tell who
   added the store, and shows no flag for it. An answer found is kept in memory until the newest epoch in use changes or
   the device locks, so a second open asks the home for no ancestor; "not known" from a read that failed is not kept.
3. **Until confirmed the store is not used, in either direction.** No request goes to it or names it: not a read,
   not a join of its room, not a quote of its write (its figure comes from the gas table's row,
   [the message's cost](#message-cost)). A send goes to the confirmed stores and reports the other
   (`Delivery::Unconfirmed`); a call that names it alone is `StoreUnconfirmed`. Why also no read: a read tells the
   store's host or node that this device follows this session, and that is what the user has not agreed to.
4. **The confirmation is one call for the stores the user was shown**, local, with no signature and no request. It
   takes the list as the read of point 2 gave it and refuses when the list has changed since (a rekey between the
   two: the client shows the new list). After it the store is read from its start and written to; a confirmed chain
   store the session did not list before clears the spend consent, so the gas question follows
   ([above](#gas-answer-standing)). A user who leaves it unconfirmed keeps the session on the stores confirmed
   before; nothing asks again by itself and the read of point 2 keeps answering.
5. **What a client says of a store before the user confirms it**, by kind, in these words' sense: a **Matrix room**:
   its homeserver sees the room, the Matrix ids in it, and each message's time and size, and the network address
   this device reaches it from; a **chain store**: each message's sealed envelope is kept in that chain's public
   state for good, under the session's id, and each of this user's messages is a transaction of the payer's, public
   with its time and size, paid in gas; the nodes this device reads it from see which session it follows; a **store
   of a kind this build does not use** (HCS or Waku in this round): "This build uses no store of this kind:
   confirmed, it stays unused here." (controller call 2026-12-31; BUILT in scaas-tui) and, before the confirm:
   "This build cannot send in this session while the store is on its list." (controller call 2027-01-01; BUILT in
   scaas-tui), which is all that can be said of it: the build has no code that would read or write it, and the
   refusal of a send while the list names such a kind (`StoreUnsupported`, above) stands whether it is confirmed or
   not. No store reads a message's text. The kind and the chain or host are drawn inert: they come from a member's rekey.

*Tests, for a flat and for a tree session each:* a later epoch adds a store; every open after it leaves the store
unconfirmed, and a recorder on the ports shows no request to it or naming it (control: the first open of a session
accepted without a preview confirms its list); the read lists it with epoch and author, a non-admin's flagged; a store whose adding epoch cannot be told is
listed as not known, one test for each cause (joined later; a gap; a flagged tree info; more than 32 epochs ago;
a failed read at home), and its confirmation works as any other's; a
send reaches the confirmed stores and reports `Delivery::Unconfirmed` for it; after the confirmation it is read and
written to; left unconfirmed, it stays out across a restart; a rekey between the read and the confirmation refuses
the confirmation; a chain store confirmed clears the spend consent. *Mutants:* confirmed at open; confirmed by the
gas answer; a read of the waiting store before the confirmation; the confirmation taking the latest list instead of
the one shown; the author left out; a store with an unknown adding epoch left out of the list; not known given
as an empty author; not known given as "not an admin"; the search going on past a gap.

<a id="CLI-PQC-0007"></a>**CLI-PQC-0007** — **Every record read is checked before it is shown or used; a record that fails is dropped
silently, and nothing sent depends on whether anything opened or checked** (UA-7 P25, P49, P12; [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)
as amended on 2026-11-13; BUILT).

- **A message from a store** counts only when its envelope opens, its record decodes within bounds, its portable signature verifies
  against the sender's registry record, the sender is a member of a complete epoch as the home instance orders it, its counter is
  fresh in its scope `(epochId, sender, device)`, its `messageId` is new (P19), and its content unpads and is canonical (re-serialised
  and compared byte for byte, in `ua-rs`). A signature that could not be checked (an RPC failure of the registry read) is not a
  failed one: a chain-store read stops at that payload, keeps its position there and fails as a read, nothing counted, the next
  read checks it again (review chainstore E-4; an envelope the app hands to `receive` still counts it as `signature`); the third
  read failing at the same payload drops it (`signature`) and reads on, so no payload holds a store for ever (`CHECK_TRIES`); an
  envelope kept for an epoch not yet in use whose check could not run is kept again. A store fault while a record is checked
  (review C-3: a profile locked part-way, `ProfileBusy`, `ProfilePartFull`) is no drop either: `receive` and `posted` fail
  with `Unread::Store` and `incoming` with the store's code, nothing counted (a drop is `Unread::Dropped`); a chain-store read stops at that payload with its position kept and no
  try spent; `use_epoch` fails by the code and keeps every kept envelope not yet read (they leave the store only once read). A revert of the registry read is the
  registry's answer, a failed check (`signature`); the sender's membership is checked before the registry read, so only a
  member's record is ever read there (review chainstore R-2, R-7). Two bounds of the store (review C-1, CLI-PQC-0009): a record
  from a device past the 16 distinct ones of its (epoch, sender) is dropped (`devices`) before any store write, and a record of
  a pruned epoch is dropped (`pruned`).
- **A posted message read from state** (`messageAt`) counts only from a listed instance, read under CLI-PQC-0013's trust, with the
  sender's membership checked again at the home; on an `sstore2` instance its kept signature must verify first
  ([CLI-PQC-0015](#CLI-PQC-0015)); on a `none` one it counts on the contract's check.
- **Control-plane records** (session, epoch, leave, removal) read at the home are checked: each wrap's `hashStruct` equals the
  signed record's `wrapHashes[i]` **before** it enters a decapsulation; the epoch number is the verified parent's plus one; the
  author's rights hold against the parent; members and admins are strictly sorted and the creator is in both. On an `sstore2` home
  each record's kept signature verifies over its rebuilt typed digest, `sealedInfo` included, before any of this
  ([CLI-PQC-0015](#CLI-PQC-0015)); on a `none` home their authorship rests on the contract's check and CLI-PQC-0013's trusted reads. A
  replica's record counts only when it equals the home's record and `sigHash` under the same id (P32); where both instances keep
  signatures, the two kept signatures are compared with their `msig` version tags stripped instead of the `sigHash` (A-1,
  [CTR-UA-0074](../contracts/accounts.md#CTR-UA-0074): a replica's copy carries the tag of its registry's current version; the
  signed content and every other signature byte must be the home's; controller call 2026-11-26, BUILT `reads.rs`
  `replica_kept`, `recovery.rs`, UNAUDITED).
- **A failure** is no error, no receipt, no retry and no write; it is counted on the device only, per reason (`envelope`, `decode`,
  `signature`, `member`, `counter`, `duplicate`, `replica`, `unlisted`, `wrap-hash`, `content`, `too-far`, and `control` for a
  control-plane record that breaks the epoch rule, the rights or the shapes, which only a forged answer shows; an own wrap that
  passed its hash check and does not open counts as `envelope`; controller call 2026-11-22; `signature` also for a control-plane
  record or posted message whose kept signature fails, and `unsigned` for a record of a `none` home under
  `require_signed_records`, CLI-PQC-0015).
- **No automatic reaction** to a result that depends on an opening or an epoch: an own wrap of the winning epoch that does not open
  is shown, never answered by a rekey, a leave or a message; a member's higher KEM version raises an event and the rekey is a write
  the user confirms; between the first sight of a complete child and its finality the client sends under neither epoch and holds the
  sends, then sends under the child once it is final.

Every read whose bytes enter a decryption is a trusted read (CLI-PQC-0013). The hybrid KEM's decapsulation and its one-shot AEAD are
outside ARCH-POS-0013 by its Change of 2026-11-13; this rule keeps PqChat's own no-reaction rule for them anyway.

<a id="CLI-PQC-0008"></a>**CLI-PQC-0008** — **A session is pending until its user accepts it: before that, no network call and no write
derived from its wraps or `sealedInfo`** (UA-7 P12, Fable P2-4; BUILT). A pending session may be read from contract state and,
when the user looks at it, its own wrap and `sealedInfo` opened locally to show the creator, the members, the name and the cost of
accepting; nothing else: no store read or joined, no Matrix invite answered, no subscription, no receipt, no `leave`, no rekey. The
transport holds an invite to a room a pending session's `sealedInfo` names, unanswered. Acceptance is the user's act on this device;
declining writes nothing. A session found in any instance is shown only when its home instance is listed and reachable, holds the
equal record and has `epochCount > 0` (CTR-CHAT-0014).

<a id="flat-session-ended"></a>**Change (controller call 2026-12-30; owner: no, the owner may override; BUILT in the
crate, `src/ended.rs`, `Opened.ended`, `tests/recovery.rs`; what a client draws SPECIFIED; UNAUDITED): a flat session that
ended for this device.** The rule of
[a tree session](#session-ended) holds for a flat one (`groupMode` 0): the open's answer says that the device's UA left
or was removed, at which epoch and why; a send, a rekey, a removal and a leave by that UA are `SessionEnded` before
anything is signed; the epochs it was in stay readable. **What the code did before, (b) run on 2026-12-31 (the test red: the send
went out):**
`open_session` opens the home's `latestEpoch` for the device. (a) After a rekey that dropped the UA, that epoch holds
no key of it, so the open is `NotMember`: the session is not drawn as current, but the answer names no epoch and no
reason, and the earlier epochs are not opened by that call. (b) Between a UA's signed leave or its removal and the
next rekey, the latest epoch still holds the UA's wrap, and nothing read in the open or in the send holds the
session against the head's exits (`leftIn`, `removedIn`): there the session opens as current. Rekey, remove and
leave are refused for such a UA (`NotMember`). **One test decides (b):** a member removed by a record under the head,
with no rekey after it, opens the session and sends; the rule holds if the open says ended and the send is refused
with nothing signed. If the code already does it, the test is green as written and only the name and the epoch are
added. *Tests:* that one, for a removal and for a leave (control: a member that did not exit opens and sends); case
(a) answers `SessionEnded` with the epoch of its exit, `ExitUnread` while the epochs from the head down to it are not
all read. *Mutants:* the head's exits not read at the open; the send not
held to them.
**The walk down, and `ExitUnread`** (BUILT, `src/ended.rs`; the message-cost review's A-5 and A-10). Where the head
does not list the UA, the crate reads the epochs from the head down, one record a step, to the last epoch that
lists it as a member or an admin; that epoch is its exit's. A call reads at most 256 records (`EXIT_STEPS`) and
keeps where it stopped, in memory, under the head it started from, so the next call reads on from there and, after
the head moved, reads the epochs since that head alone. An epoch that lists the UA is met before anything kept is
used, so a UA that was added again is never read as ended. While the walk is not at its end, or a record of it did
not read or does not hold, the answer is `ExitUnread`: refused as `SessionEnded` is, nothing signed, and asked
again it goes on; a home the factory does not list answers `InstanceUnlisted` instead. Nothing is kept across a
restart: the walk starts again at the head. **What an app shows on `ExitUnread`:** neither "not a member" nor
"ended", which are not known yet, but that the session's history is still being read, with a way to ask again; no
send, rekey, removal or leave is offered meanwhile. *Tests:* a UA dropped more than 256 epochs below the head
answers `ExitUnread`, then `SessionEnded` with its epoch on a later call, the second call reading only what the
first did not; a record of the walk that does not read gives `ExitUnread` and nothing signed; a UA added again
above a kept stop opens as current. *Mutants:* the bound dropped; the kept stop used before the head's list is
read; `ExitUnread` answered as `NotMember`.

<a id="CLI-PQC-0009"></a>**CLI-PQC-0009** — **Recovery from contract state alone; the local store is a cache with no secret and no
source of truth, encrypted at rest by the app, and bound to the device** (owner 2026-11-10,
[CTR-CHAT-0014](../contracts/pqchat.md#CTR-CHAT-0014); the store's content a controller call; BUILT). A new or reinstalled device
finds its sessions by paging the factory index for class 3 on each chain it serves and reading `sessionCount` / `sessionsOf` on each
listed instance (batched), de-duplicating entries; follows each session's epochs at its home (`epochsOf`, `latestEpoch`, `childOf`,
after finality); opens its own wraps (a tree session, `groupMode = 1`, is listed from its home's own record, complete there with an
epoch, marked `SessionSummary.tree`, and followed by its replay, [CLI-PQC-0017](#CLI-PQC-0017): Change 2026-11-30 in
[decisions.md](../decisions.md) §43 under CLI-PQC-0009, BUILT on branch `scaas-tui`, UNAUDITED); and, after acceptance, reads the latest messages from the session's chain stores
(`storedRange`) and its Matrix room's history. It reads no event. The local store keeps only public or rebuildable data, in items
keyed apart, each with its own revision: the device id and its anchor check, each own sender chain's next counter, the counters seen
per scope, the highest KEM version seen per UA, accepted and declined session ids, envelopes not yet processed, and read positions.
It still links sessions to rooms and hints, which the chain does not show, so the app's storage keeps it encrypted at rest under the
app's own store key (the one its Matrix store uses) and excludes it from backups. That store key is a sealed item of the user profile ([CLI-UPR-0029](../decisions/CLI-UPR-0029.md)). **Device binding:** the app keeps a random anchor
for the store in the platform's non-backed-up secret storage; at start a missing or different anchor (a restore, a copied data
directory, a cloned phone) makes a new device id, and so does a lost store
([CTR-CHAT-0012](../contracts/pqchat.md#CTR-CHAT-0012)); a counter is never used twice. **No plaintext** is stored until the
sealed local history lands (spec §13 O7 (b), owner 2026-11-23: under an app-scoped storage key the SDK derives, a handle never
exported; built with scaas-app after the pre-freeze tag; PLANNED); a topic draft (CLI-PQC-0018 F5) is the one plaintext kept, and
only in a user profile's sealed store. A draft is the one item that is **not rebuildable**: no chain or Matrix copy exists, and
the PqChat store is left out of a profile export (user-profiles spec, export and import; Q-UP11), so a draft is lost with the store, at a
restore, an import or a new device (review C-9). **With user profiles** (feature `user-profile`; user-profiles spec §7.2, plan W1) the store
is `ProfileStore` over the profile's part `pqchat` (`UserProfile::pqchat_part()`, the store's raw face: its stored revision is the
crate's), its calls run on Tokio's blocking threads, and a fault carries the store's code (`ProfileLocked`, `VaultFormat`,
`ProfileRollback`, `ProfileDamaged`, `ProfilePartFull`, `ProfileBusy`, `ProfilePassphraseRequired`, `Argument`, by the SDK's
names; else `StoreIo`); BUILT on branch `user-profiles`, UNAUDITED. **Change (controller 2026-11-28 call 3, review C-1 = F-1, C-5 (b); BUILT on branch `user-profiles`, UNAUDITED:
`a_device_and_epoch_flood_stays_bounded`, `a_full_part_is_profile_part_full`, `a_cleared_draft_leaves_the_manifest`):** the
store stays bounded. The per-epoch items (`seen/`, `own/`, `devices/`, `read/`, `tries/`) are epoch items
`e/<session>/<epoch number>/…`; when epoch `n` is put in use (`use_epoch`) the session's epochs at or below
`n − EPOCHS_KEPT` (4) are pruned (`PqChatStore::prune`: in a profile, the part's pruned-epoch watermark, user-profiles spec
§7.2) and a record of a pruned epoch is dropped (`pruned`); at most 16 distinct devices are read per (epoch, sender), a record
from one more dropped (`devices`) before any store write; a full part reaches the caller as `ProfilePartFull`, never as a
drop; a cleared draft is removed (`PqChatStore::delete`), not kept as `null`. **Cost per message (review C-4; stated, not
measured):** a received message makes four store reads (the watermark, the devices, the seen counters, and the read of the
seen update) and one write (two for a new device); in a user profile each read opens part `pqchat`'s whole manifest and each write
reads it twice more, writes three files with `fsync` and the keychain anchor (CLI-UPR-0025); a send's counter is one read and one
write. The cost grows linearly with the part (about 1 MiB of manifest at 5,000 entries); the pruning is its bound.
**Change (controller 2026-11-28, review C-2 = F-2, C-3, C-5, C-7, F-3, H-2; BUILT on branch `user-profiles`, UNAUDITED:
`store_codes_pass_by_name`, `store_damage_codes_pass_by_name`, `a_rolled_back_counter_is_never_taken_again`,
`a_store_fault_keeps_the_kept_envelopes`, `a_store_fault_keeps_the_chain_store_position`, `draft_ids_and_body_bounded`):**
`ProfileBusy` (a writer held past the store's wait: nothing written, retry), `ProfilePassphraseRequired` (an unprotected
user profile) and `Argument` (a value above 16 MiB) reach the caller by name, not as `StoreIo` (O21). A rolled-back item read through
the raw face is `ProfileRollback` on read as on write, so a put-back `sessions` or `prefs/…` never revives a declined consent;
`accept_rollback` of part `pqchat` is refused (`Argument`), so a counter is never re-anchored below one used; a rolled-back own
chain's counter is left by `start_device` with a new anchor (a new device id, new own chains; the old item is pruned with its
epoch). A store fault while a received record is checked is a read that could not run, never a drop (CLI-PQC-0007). A draft's
topic id and parent are `0x` and 64 hex digits and its body at most `BODY_MAX` (16,000) bytes, else `Argument`, nothing
written; the draft's plaintext is copied out of the store's wiped buffer into a plain `Item.value` and `String` (recorded
against user-profiles spec §7.2's zeroisation). The store's calls leave the async thread only inside a Tokio runtime: polled
outside one (a binding's own executor) a call runs in place and can block the caller up to the 120 s write-lock wait
(`PqChatStore::blocking`; plan W7 binds no `PqChatStore`: `pqchat_part` stays Rust-only, so no binding's executor polls one). **Change (controller 2026-11-29 call 5, review C2: a
rolled-back item that is not an epoch item; BUILT on branch `user-profiles`, UNAUDITED: `unread_delete_takes_only_rebuilt_items`,
`a_rolled_back_rebuilt_item_is_reset_and_its_old_bytes_refused`, `a_rolled_back_session_list_is_rebuilt_from_the_chain`):** an item
the crate rebuilds from other data is deleted unread when the store reports it rolled back (`ProfileRollback`), and only such an
item: a closed list in the crate (`store::rebuilt`), `sessions` (rebuilt from the chain by recovery, `sessionsOf` /
`latestEpoch`: every session pending again, as on a fresh device) and `prefs/<session>` (the defaults: stores confirmed again,
the chain spend and receipts asked again). `Items::delete_unread` refuses any other name (`Argument`, nothing removed): `device`,
a counter and every epoch item stay fail closed (a new anchor at `start_device`, or a fresh user profile). The crate does it by
itself on a read or a write of such an item, then goes on from its absence, and tells the app every time by `Event::ItemReset`
(`session: None` the session list, `Some` that session's choices), never silently. In a user profile the delete is the raw face's
unread delete ([CLI-UPR-0019](scaas-sdk.md#CLI-UPR-0019)), whose tombstone refuses the rolled-back bytes put back, before and after
the rebuild; `accept_rollback(PqChat)` stays refused.

<a id="CLI-PQC-0010"></a>**CLI-PQC-0010** — **An envelope that arrives while the seed is locked is kept and processed at unlock: never
dropped, never answered** (the SDK review's finding F27, moved with the chat module to `pqchat-core`, 2026-11-17; BUILT). The
Matrix sync loop runs while the seed is locked; `pqchat-core` keeps every `net.scaas.pqchat.v1` event it is handed in its store, up to
a bound per room, and past the bound keeps the room's read position instead, so the rest is read again from the room's history; it
processes them in order after the next unlock, dropping then those of rooms no accepted session binds. Nothing the sender can see
depends on the lock.

<a id="CLI-PQC-0013"></a>**CLI-PQC-0013** — **Every read that chooses an encryption key, a recipient or an epoch, or feeds a decryption,
is a trusted read** (coordinator call K1 after Fable's review, 2026-11-17; the owner may override; BUILT). The reads of
`kemKeyOf`, `kemKeyAt`, `checkedOf`, `memberAccepted`, `latestEpoch`, `epochsOf`, `childOf`, `removedIn`, the factory listing, the
signer's registry record for a signature check, an instance's `sigStore`, the kept signatures and leave records (`sessionSig`,
`epochSig`, `leaveCount`, `leaveAt`, `leaveSig`, `removalSig`, `messageSig`; CLI-PQC-0015), and the reads of wraps, `sealedInfo`,
`messageAt` and `storedRange` are all made
under `scaas-rpc`'s decryption-feeding mark, `Purpose::FeedsDecryption` ([CLI-RPC-0006](scaas-rpc.md#CLI-RPC-0006)): never a discovered
endpoint alone; under strict majority the agreeing group holds a named or default endpoint. The recipient key inside the SDK's KEM
wrap is read the same way. So one endpoint the app did not name cannot choose a key the client encrypts to, an epoch it sends under,
or a ciphertext it decrypts. The highest KEM version seen per UA is kept in the store (CLI-PQC-0009), so a lower version served later
is refused.

<a id="CLI-PQC-0014"></a>**CLI-PQC-0014** — **No skipped message key is kept; a verified message is read at any counter up to 2^20
steps past the nearest held chain position** (coordinator call K2 after Fable's review, 2026-11-17, a client rule within UA-7 §6.3's
bound; the owner may override; BUILT). UA-7 §6.3 bounds the skipped message keys a receiver keeps at 2,000 per chain; this
client keeps none: every message key is derived again from `K` when its message arrives, through one `ua-rs` call that advances a
chain position by `n` steps. A chain walk runs only for a record that has passed the signature and membership checks of CLI-PQC-0007,
so its work is charged to a signed member record; it advances at most 2^20 steps from the nearest position held for that chain (a
message beyond is shown as unreadable on the device, reason `too-far`). Positions are a cache: at most a bounded number of chains per
session are held, the least recently used dropped, and every position is derived again after a lock. So a fresh device reads the
latest messages of a long epoch without the earlier ones, and no member can fill the shared `ua-rs` arena by opening chains under new
device ids. This needs no change to UA-7.

<a id="CLI-PQC-0015"></a>**CLI-PQC-0015** — **On an `sstore2` home every control-plane record the crate uses counts only with its
author's kept signature; the option `require_signed_records` also refuses a `none` home** (owner 2026-11-23, the spec's O11 settled
by [CTR-CHAT-0023](../contracts/pqchat.md#CTR-CHAT-0023); the default off a controller call, the owner may override; BUILT on branch
`pqchat-sigs`, `src/signed.rs`, `tests/signed.rs`, UNAUDITED).

- **The setting.** The crate reads an instance's `sigStore()` under CLI-PQC-0013's trust and pins its first answer per instance in
  its store; a later different answer, or a value neither 0 nor 2, is a forged one (`control`). So an endpoint cannot report
  `none` for an `sstore2` instance this device has seen.
- **On an `sstore2` instance** the session and epoch records (`sessionSig`, `epochSig`), the parent's leaves and removals (from
  the kept `leaveAt` / `removalAt` records, each with its signer's signature, kept under the parent and naming it or,
  at home since the change of 2026-11-24 to [CTR-CHAT-0020](../contracts/pqchat.md#CTR-CHAT-0020) and
  [CTR-CHAT-0010](../contracts/pqchat.md#CTR-CHAT-0010) (BUILT), an ancestor of it on the home's chain at most
  `EXIT_LAG_MAX` = 16 epochs above, each ancestor the record its id names (the id recomputed, of the session, its number one
  below, fable re-review D2-1); each is judged order-free among the exits kept under the parent, exactly as the
  contract could have accepted it there (a remover in the parent's admins, whose own leave or removal
  kept under the same parent does not void it, in either order; 1 to 16 UAs strictly sorted, each a member or an admin of
  the parent, `nextEpoch` the named number plus one; a leaver a member of the parent; at most as many records as the
  parent has UAs), so no chain the home took is refused; the `leftIn` and `removedIn`
  flags are not read there). A child is plain exactly as the contract's `_keeps` judges it: the parent's lists less some
  UAs that left or were removed there, a flagged UA dropped or kept (E-1). Every record is the one its id names, and an
  epoch counts only through its chain down to the signed session record: each link judged against its parent with the
  parent's exits, the verified epochs remembered per instance so each is walked once (U-1, `reads.rs` `walk`, BUILT
  2026-11-25, UNAUDITED). A remembered id binds the hash of the record verified under it: a record read again under that id
  counts only when it is the same (an author can sign another record with the same nonce, so the same id: C-1), else
  `control`; each parent read is numbered one below its child, so a record naming itself or a later epoch ends the walk
  (`control`, C-2). Along the session, oldest first, no `msig` signs a record with a structure version below the highest
  one the session's verified records named, a signing `msig` member's tag included (the reader rule's step 6,
  [CTR-UA-0074](../contracts/accounts.md#msig-reader-rule); the exits kept under an epoch judged order-free against the
  versions after it; kept with the walk's memory, so never below what this device saw before; C-3, R-2): else `control`
  (BUILT 2026-11-26, `reads.rs` `walk`, `tests/signed.rs`, UNAUDITED). A replica's record counts only when it equals the home's, which was judged at home, so no exit
  is read at a replica (E-5). Left to the read trust (CLI-PQC-0013): a genuine leave of a UA that is still a member, shown
  again under a later head within the lag (the contract refuses the replay by its spent nonce, which a reader cannot
  see), makes a non-admin's drop of that UA look plain and a posted message (`messageSig`) each count only when their signer's `UASig` verifies over the
  typed digest the SDK rebuilds from the record's fields (V1, the signer's registry record a trusted read along F2's registry
  line: `holderOf` on the bound registry names the generation whose record is read, every call of it by one endpoint at one
  block; the SDK's `tests/pqchat_keys.rs` `v1_follows_the_registry_line`, TODO 8b-8 (4)), `sealedInfo` included;
  else `signature`. A single-key author's UA id is the hash of its key, so a forged record fails even when the same endpoint lies
  about the registry; an `msig` author's structure is a registry read, for which the agreed reads of CLI-PQC-0016 are the defence.
- **`require_signed_records`** (`PqChatConfig`, default `false`): `true` also refuses a `none` home: its records are dropped
  `unsigned` and a session created there refused `HomeUnsigned`. `false` reads a `none` home as before, on the contract's check;
  an `sstore2` home is verified either way, with no switch that turns it off. **Why off by default** (controller call): new homes
  are `sstore2` by default, so the check runs wherever a signature is kept; a `none` home is its creator's explicit choice, and
  refusing it by default would leave its sessions unreadable to every default client, while the pin above already stops the
  downgrade the owner named.

<a id="CLI-PQC-0016"></a>**CLI-PQC-0016** — **Strict majority for the control-plane reads is an explicit option, never forced** (owner
2026-11-23, option (d); BUILT on branch `pqchat-sigs`, UNAUDITED). `PqChatConfig.agreed_reads` (default `false`): every trusted
`IPqChat` read (the control plane at an instance) goes through the SDK's `read_app_agreed`, the agreed read of
[CLI-RPC-0005](scaas-rpc.md#CLI-RPC-0005) and [CLI-RPC-0006](scaas-rpc.md#CLI-RPC-0006) whatever the chain's list policy (scaas-rpc
`read_at_block_agreed`); a list of one endpoint or without a pinned `chain_uid` is the SDK's `Argument`. The other reads keep the
list's policy.

<a id="CLI-PQC-0017"></a>**CLI-PQC-0017** — **In a tree session (`groupMode` 1, or 2 with path-less Adds) the crate obtains each epoch key by replaying the
commits since its Welcome; every tree secret stays in `ua-rs`; a committer's path secrets derive from its KEM seed; a device
that cannot follow an epoch shows it and sends nothing by itself** (owner 2026-11-23: our own TreeKEM in `ua-rs` after RFC
9420's algorithms, no MLS library; seed-derived committer secrets, no self-wrap; spec
[`2026-11-23-pqchat-treekem.md`](../superpowers/specs/2026-11-23-pqchat-treekem.md), revision 3, §5, §8, §10, §11, §15; the contract
side is [CTR-CHAT-0026](../contracts/pqchat.md#CTR-CHAT-0026)). Status: **BUILT** for the crate's core (plan T6a, T6b, branch `treekem-t4-t10`, `src/tree.rs`: the views read by `ua-rs`'s names through the port, the creation in one transaction, a commit built by `ua-rs` and sent in C37's order, the exits, the replay with its pin kept by `treeId`, the epoch opened for messages from the replay's `K`; `tests/chain_tree.rs` on a local chain), with the strict-majority read before a changed info (the TreeKEM spec's ruling 13), an admin's info after a gap, the prepared creation across a restart, the size hint, one snapshot per state and the Add warning's lookup (versions to the highest when it is at most 64, else 0, the highest and the leaves' versions, with what it did not cover), an Add as a commit takes it read from the registry alone (`tree_add`: the version `kemKeyOf` names, trusted, and that version's `kemHash` from `kemKeyAt`; scaas-tui B2c, `tests/reads.rs`), and its suites `tests/tree_scenarios.rs` (every scenario's every device replayed through the crate to the vectors, the hostile reads, the trace test of ARCH-POS-0013, the majority read, the snapshot) and `tests/chain_tree.rs` (a local chain), UNAUDITED; the tree calls are Rust-only in the bindings this round; **the T4-T9 review's fixes (2026-11-26, [CTR-CHAT-0027](../decisions/CTR-CHAT-0027.md)'s Change of the day, UNAUDITED):** the TreeKEM spec's ruling 13 on the sending side (the agreed read over named endpoints only, `treeOf` compared whole, before anything is built), the first pin and the conflict at the pin by the majority (`unconfirmed`, `pin_replaced`), the receiving side never refused, a commit on a moved head refused (`TreeStale`), completion by `epochComplete` at the final block with the record-stored fallback for every plan, the message branch (`tree_open` carries the info in force and the parent; no receipt by default; `tests/chain_tree.rs` sends and receives under a tree epoch), the snapshot checked before each call (a resume never consumed and thrown away), a resume's reads from its pin; **the re-check's fixes (the second Change of the day, UNAUDITED):** `treeOf.owed` tied to the head's exits (ruling 13 covers a hidden exit), `K` handles for every followed epoch the walk opens, a resume below the store's pin (`TreeCheckpoint`) or from a consumed replay (`TreePeriod`) refused, the previous replay's node keys moved only after the pin is stored, `unconfirmed` until a strict majority read of the head agreed (sending on an unconfirmed head is the app's choice), a tree epoch with its author and admins, a record unknown behind a down first endpoint read as not stored; a batch of Adds over the cap split into several commits within the cap less the SDK's margin and within the session's changes per commit (ARCH-POS-0033, round `gas-8037`: at most 8 changes at 1,024 leaves, 20 at 512, and at 512 at most 16 Adds from an ML-DSA-87 author; SDK `adds_cap`) (`tree_commit_plan`, `adds_left`; owner 2026-11-27, the Change of that day); left: the epochs of a resumed state are the new ones only (the app keeps the earlier state for older epochs), and the info in force crosses the SDK as a string (Rust-only);
**ARCH-POS-0033 (owner 2026-11-30; BUILT on branch `gas-8037`, UNAUDITED):** `CreateTree` names the session's mode
(`pathless_adds`: `groupMode` 2, Adds may go without refreshing the group's keys; else 1, every commit with its path) and its
size (`tree_leaves`: 512 by default, or 1,024); in mode 1 the path form is always built (the SDK's `PqPathlessCheck`); a tree
record of a session of 1,024 by an ML-DSA-87 signer is `TreeSigner`, nothing signed; a `treeRemove` there names at most 8
UAs; left: the commit splitter by the size's change bound (8 at 1,024; today the gas rows split).
its `ua-rs` side (the tree secrets, the forward walk, replay, the signing operations; plan T2, T11) is **BUILT**, UNAUDITED. The bullets below
other than the owner's rulings are controller calls, the owner may override. **Owner rulings of 2026-11-23 on the second
review:** the joiner without RFC 9420's `init` chain and its cost; the compromise warning; no automatic receipts in a tree
session; freshness before a changed session info; no return, the way back being a new UA. **After the third review:** the
warning before an Add of a key registered to another UA. **Codex's third review (controller calls):** the two ranges of
replay, the comparison at the pin, the warning's roster and empty path, the prepared creation, the lookup behind the Add
warning, an admin's new info after a gap, the order of a commit's pieces, the closed session.

- **Path-less Adds (Change 2026-11-25, the [delta spec](../superpowers/specs/2026-11-25-treekem-pathless-add.md) §6; the owner's ruling for the warning, controller calls
  C45-C47; BUILT with the path-less round and `treekem-f1`, UNAUDITED).** The admins are warned from `sincePath ≥ W(N)`, `W(0)` = 20, `W(N) = max(1, N − ⌈N/4⌉)`,
  with the next refresh's cost; every path-less Add's review shows the count; the default form is path-less only when the device
  followed the head, nothing is owed, no head admin is `gone`, no path commit of the device's own is staged on the head (F-5, owner
  2026-11-27), a `try` is left and the bound leaves room;
  the default bound is 20. A device anchored in a run keeps the chain's key when a tag fails ("the author did not hold the
  epoch"), unless the record is its own: then the compromise warning, with no key and no chain until a path commit (owner
  2026-11-28, F-1, C-11 / G-4), its own or an admin's after reviewing the record's leaves; a path-less joiner whose later tag
  fails sees "this device's Welcome may not match the group", unless the record is its own (the same warning); a device
  holding no chain for a path-less epoch judges none of its Adds, so its leaves under review are a subset of the anchored
  members' (delta §6.2); a good tag with a
  `sealedInfo` that fails is "followed, info not taken"; the leaves under review are listed in every path commit's review,
  and a path commit over them is built only once the caller acknowledged them (`TreeLeavesUnderReview`); a
  path-less record of the device's own `(ua, keyId)` whose nonce no `try` of its seed reproduces is the compromise warning.
- **One branch.** Both modes end in an epoch key `K` per epoch id; sender chains, `sealedInfo`, messages, stores and consent sit
  above `K` and do not change. Until the mode is built the crate refuses `groupMode ≠ 0` by name. A tree session's state,
  consent and pins are keyed by `treeId = hashStruct(PqChatSession)`, which binds the home and the genesis record.
- **Secrets.** KEM, AEAD, HKDF and every path, node and epoch secret are `ua-rs`'s, behind handles
  ([CLI-UAL-0001](ua-libraries.md#CLI-UAL-0001)); the crate holds the public tree, the records and handles, no key byte.
- **The committer.** `ps[0]` is an HKDF of the KEM seed of the author's leaf key over `treeId`, the parent epoch and its tree
  hash, the membership change and the target list, so a device restored from the seed opens its own commits and a commit
  rebuilt on another tree, session or home never repeats a secret. The nonce is random, stored before a piece leaves the device
  and never reused. A random device key recovers its commits on that device only.
- **Signing.** One typed `ua-rs` operation builds the path, the pieces and `PqChatCommit` inside the signing boundary for the
  review, and signs it on the user's confirm ([CLI-PQC-0004](#CLI-PQC-0004), [CLI-PQC-0021](#CLI-PQC-0021)); no digest from outside is
  signed.
- **Before it encrypts** the crate refuses a head below its checkpoint (which holds the hash of the verified head record, not
  only its id; a mismatch at a pinned number is settled by a strict-majority read over at least 3 nodes, else the session
  shows "conflicting head" and nothing is built on it; **before it extends its state above a pin it compares the record
  that won at the pinned number with the pin**, because a child binds its parent's id and tree hash and not its
  `sealedInfo` or `admins`, and on a mismatch the epoch is replayed from the majority's record with its metadata), reads every page of a tree snapshot at one block, at an epoch-0 head rebuilds the tree from the signed member list and builds on it, **builds only on the tree it reached by
  walking every record forward from that cold tree or from its own verified tree at its pin** (each record's signature for
  the signer's kind, its parent's id and the walk's tree hash, the author's live leaf, not gone, and its right on that tree,
  the tree after it against its signed `treeHash`, after the bounds of the tree checked before anything is allocated, and
  every other acceptance check of the contract whose inputs are the record and the walk's state; a record that fails is a
  lying read, never followed, pinned or built on; the served snapshot is only compared; the pin keeps the verified tree
  **and the exits verified up to it**, so a restart cannot follow a removed UA's next epoch; a device with no verified tree
  writes its first pin only from a strict-majority read over at least 3 named endpoints, else it shows the head as
  "unconfirmed"; Change 2026-11-24, the code review's E-1, C-1, B-1, F-1, C-3, and the spec check), compares each target key with its hash in the tree, and has `ua-rs` verify against the
  registry record every key no signed tree hash covers yet (an added key, a member at creation, every leaf of the cold
  tree a walk rebuilds: `kemKeyAt` with its kept signature, the re-review's C-1, BUILT in `ua-rs` and clientkeys 2026-11-25,
  UNAUDITED), in every tree session; an `msig` signer is verified at the structure version its tag names, never another
  (the reader rule of [CTR-UA-0074](../contracts/accounts.md#msig-reader-rule): a record signed before an update stays
  verifiable after it, F-1b fixed), and along the walk no `msig` version a record names, the signer's or a signing `msig`
  member's, goes below one named before it or held by the pin (step 6, C-4, R-1, BUILT 2026-11-26 in `ua-rs` and
  clientkeys, UNAUDITED); reads
  follow [CLI-PQC-0013](#CLI-PQC-0013). A replay resumes from the device's previous one (`tree_resume`: its pin, the node keys
  it held, the info in force there) and reads and opens only the epochs after it, and a walk holds the public tree at its
  start and its head only, so a device pays the history once (spec §10 step 3; the re-review's E-3, BUILT 2026-11-25). What a candidate seals counts as disclosed to every key of the tree it was built on.
- **Session info.** A commit seals the full info only when the device holds the one in force at the parent; otherwise the
  marker "unchanged" (empty content). A device that did not follow an epoch has no info in force from that epoch on: it
  seals the marker until a commit it follows carries a full info, taken under the joiner rule and never sealed while
  flagged. A changed info is taken only from an admin's commit. **After a gap an admin may establish the info anew:**
  a full info the user enters or confirms in the signing review, treated as a changed info; the value cached before the
  gap is at most a draft marked "not in force" and is never sealed automatically. **Freshness (owner):** a commit that
  seals a changed info (room and store lists) is built only after the head and the roster were read at a final block under
  the strict majority over at least 3 named endpoints ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)); with fewer the crate
  refuses the change by name.
- **No return (owner).** The crate leaves and removes by `PqChatTreeLeave` and `PqChatTreeRemove`, whose review says the UA
  cannot come back. A user comes back as a **new UA** with a fresh KEM key, added by an admin: the crate shows it as a new
  member, never links it to the old UA on its own, and gives it no history before its join. No "rejoin" call exists. The
  removal of a UA's only key is worded as an exclusion for good; replacing it is one commit that removes and adds.
  **Before an Add (owner):** the admin's client checks whether the added key's `kemHash` is registered to another UA in
  the registry and warns "this key is also held by UA …". It is a client warning only: the contract's two-level key sets
  ([CTR-CHAT-0026](../contracts/pqchat.md#CTR-CHAT-0026)) do not depend on it, and a lookup that finds nothing proves nothing.
  **The lookup.** The registry has no index by `kemHash` and its versions are sparse and stored in any order
  ([accounts.md](../contracts/accounts.md)). Candidates `(ua, version)` are: every UA of the session (live, admin, and
  the gone ones replay showed) and of the device's contacts, at each version from 0 to that UA's highest when the highest
  is at most `KEM_SCAN_MAX` = 64, else at version 0, the highest and the versions the session's leaves name; and any
  pair an index offers, as a hint. A positive is verified: `kemKeyAt(ua, version)` hashes to the `kemHash`; a hint that
  does not verify is dropped. The result is "also held by UA … (version …)" or "not found among the N UAs checked" with
  what was not covered, never "held by nobody".
- **Creation.** The wraps of epoch 0 cannot be built a second time (the record signs their hashes; `joiner_0` and every
  encapsulation are random). The crate keeps the signed record and every wrap from before the first send until epoch 0
  completes and finishes from that store after a restart. A device restored without them reads the session as
  incomplete, shows "creation incomplete, cannot be finished", sends nothing and offers a new session.
- **The order of a commit's pieces.** The record; then the list, page by page ([ARCH-POS-0033](../decisions/ARCH-POS-0033.md):
  pages of 128 targets, one `addPathList` each with every page's hash, each final before the next; a list longer than one
  page never goes inline in `commit`), and the node keys, each final before anything else leaves the device; then
  ciphertexts and Welcome wraps; one ciphertext is held back and sent alone last, because the
  last piece pays the completion and an indivisible piece may not fit with it. The quote names the completion with the
  held ciphertext and the dearest piece that would be last if the order were broken; a commit whose order was broken
  and cannot complete is reported by name and rebuilt with a new nonce.
- **A closed session.** A session whose every live leaf belongs to a UA that left or was removed has no author and takes
  no member: it is shown as closed, and the review of the leave that closes it says so.
- **Replay** needs state only ([CLI-PQC-0009](#CLI-PQC-0009)). Its reads are fixed by public data, the same whether a ciphertext
  opens or not, and each fetched record, list, ciphertext, wrap and key is compared with its signed hash before use: the
  Welcome wrap and the joiner's path ciphertext, then one path ciphertext per later commit (the target that covers the device's
  leaf), each derived node key compared with the signed hash, `sealedInfo` opened as the confirmation. **Two ranges:** the
  commit records are read from the session record (or from the device's own verified tree at its pin) to the head, a
  commit joiner's included, also after the key was taken out; ciphertexts are opened only while the key was in the tree, from the join to the epoch before the commit that
  removed it, and nothing at that commit. A genesis key joins by the signed `members` and its wrap. The roster of each epoch
  is the forward walk's tree, never a snapshot with later commits undone; a non-admin's drop of another UA, and its drop of
  a gone admin from `admins` (plain, as the contract judges it), needs that UA's signed leave or removal, kept under the
  epoch `h` it was applied at and read for every epoch from the fixed lists (`leaveCount` / `removalCount` and their
  records); it counts when the contract could have accepted it at `h`, judged order-free among the exits kept under `h`
  (the remover in `h`'s `admins` and not gone before `h`, a removal of its own signer or of a keyless admin included; the
  epoch it names at most 16 below `h`), so no chain the home accepted is a lying read; every tree record's signature is verified for the signer's kind, an `msig` or WebAuthn admin's
  included (Change 2026-11-24, E-3, F-2, F-3); a key has one period per UA in a session (`goneOwnKeyOf`, then `goneKeyOf`);
  which epoch won is the home's state.
- **Not followed.** A missing or wrong ciphertext leaves that epoch unreadable on the device: it is shown, the reads go on
  unchanged, and nothing is sent automatically ([CLI-PQC-0007](#CLI-PQC-0007)). The device follows again at the next commit that
  reaches its leaf or a node it holds, its own commit on the user's request included (it seals the marker).
- **A compromise warning (owner).** One UA signature lets its holder build the next epoch (accepted, as mode 0's `rekey`). A
  completed commit from the device's own `(ua, keyId)` that its seed does not reproduce is shown as a compromise warning, a
  state of its own, never as "not followed". To reproduce is both tests: the derived node keys equal the signed hashes
  and `sealedInfo` opens under the derived key; with an empty path (the last live leaf) `sealedInfo` alone decides, and
  bytes that fail the signature at the read boundary are "read corrupted", not this state. It names two cases: one
  foreign signature, where the warning shows what that commit changed (leaves added and removed, the admin list, the
  info) and stays until the roster is reconciled, because a refresh keeps every leaf the foreign commit added; a stolen
  UA signing key, which it does not end: an admin removes the UA and the user returns as a new UA, the old
  UA being lost everywhere (no key rotation inside a UA, [CTR-UA-0013](../contracts/accounts.md#CTR-UA-0013)).
- **What shows that a device followed (owner).** The claim "the same whether a ciphertext opens or not" holds for the replay
  reads and for contract writes. A tree session sends **no automatic receipt**; a send held while a child was not final goes
  back to the user. The store read by the epoch hint stays and is the one inherited signal (one bit per epoch to a watcher of
  the store; scheme 1 is outside [ARCH-POS-0013](../decisions/ARCH-POS-0013.md) by the owner's change of 2026-11-13).
- **The home's setting** comes from pinned deployment data or a majority read and is pinned; the mode is pinned with `treeId`.
- **The size hint.** The crate proposes the tree mode from about 7 keys where several members commit; it enforces nothing.

**Public topics on the client** (owner 2026-11-27, [CLI-PQC-0018](../decisions/CLI-PQC-0018.md)): topic writes go relayed by default
(fee 0 allowed, the payer's own transaction an option), the sorts work over a 256-id window with a visible down-vote fold at the
user's threshold, and a pinned `contentHash` is checked; BUILT, UNAUDITED ([CLI-PQC-0021](#CLI-PQC-0021)). Drafts stay local in the
profile's sealed store: `PqChat::{draft, set_draft}` per (topic, parent), `Argument` on a store that is not sealed (BUILT on branch
`user-profiles`, plan W1, UNAUDITED). The contract's entry times, batched rows and version nonce are BUILT
([CTR-CHAT-0029](../contracts/pqchat.md#CTR-CHAT-0029) to [CTR-CHAT-0031](../contracts/pqchat.md#CTR-CHAT-0031)).

<a id="session-ended"></a>**Change to [CLI-PQC-0017](#CLI-PQC-0017) (controller call 2026-12-30; owner: no, the owner may
override; BUILT in the crate, `src/ended.rs`, `TreeState.ended`, `tests/tree_scenarios.rs`; what a client draws SPECIFIED;
UNAUDITED): the session's head and the device's range are two things, and the replay says which.** Found in a client: a removed member's replay ends at the last epoch it was in, the client took
that epoch for the head and drew the session as current. Any client can make the same mistake, so the rule is the
crate's.

1. **The head is the session's.** It is the home's head as the replay's commit records give it, read to the head also
   after the device's key was taken out (above). The last epoch the device followed is never taken for it.
2. **The replay's answer says where the device's range ends.** Beside the head it gives the device's range in the
   session and, where the range ends before the head because its UA left or was removed, **the ended state**: the
   epoch at which it ended and the reason, `left` or `removed`. A device that is in the tree at the head has no ended
   state, unless its UA left or was removed under that head (no commit has to follow an exit): then its range ends at the
   head. "Not followed" (a ciphertext that did not open) and the compromise warning stay states of their own and
   are never this one.
3. **Its own name.** A call that needs a member at the head and meets the ended state is refused `SessionEnded`, with
   the epoch and the reason, never `EpochIncomplete` (which says that a parent is not complete, a passing condition)
   and never `NotMember` alone (which gives no epoch).
4. **The crate refuses the writes itself, before anything is signed:** a message sent under an epoch of an ended
   device, a commit (path or path-less, a refresh included) and a leave are `SessionEnded` at the build, with the
   signing port not reached and nothing sent. Each of these writes asks the home (`goneOf`), so an exit after the
   device's last replay ends them too, before any commit applies it.
5. **Earlier messages stay readable.** An epoch inside the device's range opens for reading as before, and its
   stores are read on the user's request; the ended state changes no read and starts none
   ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md): the reads of a replay do not depend on what opened).
6. **A client draws the session as ended for this device**, with the epoch and the reason, from the answer; it offers
   reading and no write.

*Tests:* a device whose UA was removed, and one whose UA left, each get the ended state with its epoch and its
reason, while a member at the head gets none (the control); the head in each answer is the home's, above the ended
epoch; a send, a path commit, a path-less commit and a leave built for the ended device are each `SessionEnded` with
the signing port's counter at zero and no request to send (control: the same calls by a member at the head sign
once); an epoch inside the ended device's range still opens and its stored messages are read; a device that did not
follow one epoch and is still in the tree has no ended state. *Mutants:* the last replayed epoch taken as the head;
the ended state left out of the answer; the reason swapped; the refusal made after the signature; the refusal
answered `EpochIncomplete`; a read refused for an ended device.

<a id="CLI-PQC-0021"></a>**CLI-PQC-0021** — **Every write is a `Prepared` until the user's confirm; a topic write is relayed by default;
feeds are ranked over a window by one deterministic arithmetic; a pinned `contentHash` is checked** (controller calls 2026-11-28
under CLI-SDK-0036 and CLI-PQC-0018; the owner may override; BUILT on branch `pqchat-core-confirm`, UNAUDITED).

- **Prepared** (`src/confirm.rs`). `create`, `rekey`, `leave`, `remove`, `create_tree`, `tree_commit` (path and path-less),
  `tree_leave`, `tree_remove` and the six topic writes return `Prepared<W>`: `review()` the SDK's review of the record as it
  will be signed (an exit's lag line, a tree commit's lines with the leaves under review), `quote()` the SDK's
  `quote_app_call` of the payer's call with the signature empty (`None` for a relayed write and a tree commit, whose cost is
  `facts().plan`), `facts()` the write's own facts (ids, the UAs skipped, a tree commit's plan). A topic record's review
  also says that it carries no deadline and cannot be withdrawn once it leaves the device (`NO_DEADLINE`). Nothing is signed
  or sent when it is built; a dropped one leaves no trace. `PqChat::confirm(p) -> Confirmed { out, reviewed }` checks what
  must still hold (a rekey's parent slot still free, else `EpochTaken`; a path-less commit's `try` reserved in the store by
  one compare-and-set, still the next on its head and no later head stored, else `TreeStale`, so no `try` is signed twice),
  makes the one signing call through the chain port (`Net::sign`, which the tests count; `tests/sign_sites.rs` holds every
  `.sign(` of the crate to that port), and builds `out` (a creation binds its room after the signature, releases it when its
  first write cannot be prepared, and accepts its session once that write is prepared): `Built` (the first `createSession` or `rekey` fitted as before),
  `TreeCreated`, `TreeBuilt`, or a `SignedWrite` (a topic record or an exit: the call's named arguments, no network after
  the signature). `dispatch(&SignedWrite)` sends it by its path: `Sent::Relayed(AppRelay)` (queued or not, each gateway's
  refusal by its code, the gateways unreachable) or `Sent::Call(AppCall)`; `dispatch_paid` sends a relayed one by the payer's
  transaction instead. `Confirmed::within_review(&fresh)` is [CLI-PQV-0018](pqvault-core.md#CLI-PQV-0018)'s rule for the one call
  the confirm covers (`Built.call`, `TreeCreated.call`, or the `Sent::Call` of this write): sent on the confirm given only with
  the reviewed payer and a `max_cost` no higher; `false` with no reviewed quote; a later call of the same write (an
  `addWraps` chunk, a tree commit's next piece) is shown with its own quote and confirmed. Tests: `tests/session.rs` `nothing_is_signed_before_the_confirm`,
  `tests/topics.rs` `topic_writes_sign_after_confirm_relayed_by_default`,
  `a_fresh_quote_within_the_review_needs_no_second_confirm`, `tests/tree_scenarios.rs` (the exits),
  `tests/chain_tree.rs` (a creation and a commit on a local chain).
- **Gas rows of a payer's call** (controller call 2026-11-30, owner: no; wave-2 review C-2, C-5; BUILT, UNAUDITED): the
  flat creation and `rekey` pass the record's signer to `prepare_app_call`, so where the chain profile opts in to a table
  with PqChat's rows (the SDK's `app_3` rows, [scaas-sdk](scaas-sdk.md)) their regular gas is bound by the rows (plus the
  estimate's excess over them); a flat session's `addWraps`, `storeMessage`, `postMessage`, a confirmed write on the payer
  path pass none (the estimate, whole); `tests/common/net.rs` `assert_signer_table` holds every prepare of the fakes to this
  table (review C-2-open). A tree creation and each piece of a tree commit (the record, `addPathList`, `addPathKeys`,
  `addPath`, `addWraps`) are quoted from the chain's tree rows' figure, regular and state apart (`pt::creation_gas` for the
  creation, kept beside its record for `tree_resume_create`; the plan's `PqTreeTx::gas` for a piece): `Net::prepare_measured`,
  the SDK's `prepare_app_call_measured` (owner 2026-12-01, [CLI-PQC-0032](../decisions/CLI-PQC-0032.md)'s Change; BUILT,
  UNAUDITED; `tests/chain_tree.rs` on anvil `--enable-tx-gas-limit`). Without rows, or for a signer kind they do not name, the
  estimate, whole. A tree creation's review carries no quote (the flat rows do not describe it, review
  B-3) and reads none: `Net::review`, the SDK's `review_app_call` (review B-3-open: the flat row's refusal stopped a creation
  that fits; `tests/chain_tree.rs` with every quote refused). A flat session on a chain with a per-transaction gas cap holds at
  most 64 member keys, the measured range of the `app_3 createSession` row ([CLI-PQC-0032](../decisions/CLI-PQC-0032.md), owner
  2026-12-01): above it the SDK refuses the creation with `GasAboveTxCap` before anything is sent; a larger group is a tree
  session, created small and grown by commits. With the reference tree rows (`clients/scaas-sdk/gas/pqchat-tree.json`), on a
  chain with the 2^24 regular cap and no ML-DSA precompile (an ML-DSA-65 creator on the registry's cached path, verify
  5,950,000) a tree session is created in one transaction with up to 35 member keys on a 200 M block (the SCaaS testnet;
  the regular cap binds: 227,420 + 5,950,000 + 301,613 per key), up to 11 on a 60 M block (the block binds), and grows by
  commits to the tree's bound. `fit` halves a creation's wraps on `GasAboveTxCap` (a cap, the chain's or a lowered `Limits`),
  and the rows follow the wraps sent (a second count); when not one wrap fits beside a creation's or a rekey's record, the
  record goes alone (the contract takes a record with no wrap) and every wrap by `addWraps` after it, whose own refusal
  stands when not one wrap fits there (2026-12-01: a flat rekey whose record with one wrap is estimated above 2^24, held
  whole for want of a row, which held a flat rekey on a capped chain to 14 member keys). A flat rekey is quoted from the
  reference table's `app_3 rekey` row ([CLI-PQC-0032](../decisions/CLI-PQC-0032.md), owner 2026-12-01, the fourth re-review's
  C-2, option (a)), derived from forge's pinned rekey rows (`clients/scaas-sdk/gas/inputs.json` `derived`; nothing new
  measured) and counted by member keys and wraps: its regular part the member keys' alone (146,000 + 129,087 a key; a wrap
  adds none), a wrap's state 2,680,560. At 64 member keys the row's regular part is 8,407,568, so with the signer's verify,
  the calldata and the 50 % margin a flat session of up to 64 member keys is rekeyed under the 2^24 regular cap by a signer
  with a light verify (the native key, secp256k1, P-256, ed25519, ML-DSA on its precompile), the state against the block:
  the record with as many wraps as the block and the cap take, the rest by `addWraps`. A heavy verify takes its share of the
  cap: an ML-DSA-65 signer on the registry's cached path (6.1 M) about 33 member keys, FN-DSA-1024 about 44 (estimates from
  the row), on a chain whose gas table has that cached-path verify row; without one the rekey's quote falls back to the whole estimate held as regular (ARCH-POS-0033), at most 14 member keys (the fifth re-review's X-2). The review of a record with every wrap that does not fit one transaction carries no quote
  (`GasAboveTxCap` at the review's quote), the confirm sends the chunks, each quoted. Tests: `tests/session.rs` `chunks_sized_by_the_quote`,
  `plain_rekey_is_the_parents_number_plus_one` (the signer each prepare names); the e2e harness holds every landed call's
  receipt to its quote (`receipt_within`: the regular split where the receipt carries it; anvil 1.9.0's carries none, so the
  regular bound is unchecked on every recorded run: review X-2-open. The run on the local Nethermind copy, image
  `scaas/nethermind-pqz:2.2.0-pqz11` (`runs/2026-12-01-user-profiles-x2-nethermind.sh`, its rows file), landed every call
  of the three `chain_tree` tests under the node's 2^24 regular cap, each gas used within its quote's gas limit, but that
  node's receipt carries no split either (`gasUsed`, `cumulativeGasUsed` only), so the bound is still unchecked; the
  two-instance e2e passes on it (2 / 2, after `571b0cb0c` keyed instance B by its registered account). X-2-open was closed
  by the owner's ruling of 2026-12-01: the split cannot be checked on chain with the current clients, the chain enforces
  the 2^24 regular cap itself and every call stayed within its quoted gas limit; to revisit when a node returns the split
  in receipts or traces).
- **Relayed** (`Path::Relayed`, the default a front-end passes; `Path::Payer(key)` the option). Only the six topic records
  (`net::RELAYED`); `SdkNet` relays through the SDK's `AppCore::relay_app_call` to the chain profile's gateways (door A,
  [NODE-GW-0009](../node/gateway.md#NODE-GW-0009), which an operator may switch off and which holds an hourly bucket per signing
  key); a port or a chain without gateways answers `RelayUnavailable`. A relayed record that was not queued stays valid until
  its nonce or `seq` is used: a front-end keeps it and reads whether it landed before it builds another. The `seq` or `version`
  a record is signed at comes from trusted reads (`topicOf`, `writerOf`, `voteOf`, `entryOf`, CLI-PQC-0013's mark): an
  endpoint that raised it would make a record refused now and valid later (review E-1). Tests: `tests/topics.rs`
  `no_relay_then_the_payers_transaction`, `no_gateway_is_relay_unavailable`.
- **Rows and sorts** (`src/topics.rs`). `entry_rows(on, ids, viewer, fold_at)` reads `entryRows` in calls of 64 ids and
  refuses an answer of another length; `page_newest(on, list, before, count)` the page below `before`, newest first;
  `ranked(on, list, Rank, snapshot, viewer, fold_at)` reads the window (Top and Controversial the newest 256 ids before the
  snapshot, Best the first 256), each id once, `whole` only when every index of the list was read, and orders it by `rank`: Top `up − down`, Controversial
  `min · log2(up + down) / max` in Q32 integers (Reddit's order, no platform `pow`), Best the Wilson lower bound at
  z = 1.2816 (`+ − × ÷ √` on `f64`, correctly rounded everywhere; 0 with no up-vote), highest first, ties by the lower index; `whole` false
  when the list is longer than the window. A row is `folded` when `down ≥ up + fold_at` (the user's setting, default
  `FOLD_DEFAULT` = 5; `None`: no fold), never dropped. Tests: `window_sorts_are_deterministic`,
  `entry_rows_fold_and_newest_pages`, `a_window_is_the_newest_256`, `tests/chain_topics.rs` on a local chain.
- **A pinned `contentHash`** (`resolve_ref`, G5): compared with the typed digest of each version rebuilt from state by the SDK
  (`pqchat_entry_hash`: version 1's `PqTopicEntry`; `pqchat_edit_hash`: a later `PqTopicEdit`), newest first, at most
  `REF_VERSIONS_MAX` = 64: a match is `VerifiedVersion(v)` (the front-end shows that version, or says the entry was edited
  after it), none equal is `HashMismatch` once every version was read, else `HashUnchecked`; up to 3 + 64 reads with bodies,
  so a front-end resolves a `ref` when it is shown and keeps the answer; `content_hash_at(on, entry, version)` gives the hash
  a writer pins. Tests: `a_pinned_content_hash_is_checked`,
  `tests/vectors.rs` (the vectors' `typed` rows), the e2e and `tests/chain_topics.rs`.

| Old (dev `9ed19e100`) | New |
|---|---|
| `create(r) -> Built`, `rekey(s, parent, r) -> Built` | `-> SessionWrite` (`Prepared<EpochWrite>`); `confirm(p).out: Built` |
| `leave(s, e, me, nonce, payer) -> AppCall`, `remove(…) -> AppCall` | `-> ExitWrite`; `confirm(p).out: SignedWrite`, `dispatch(&w) -> Sent::Call(AppCall)` |
| `create_tree(r) -> TreeCreated` | `-> TreeCreateWrite`; `confirm(p).out: TreeCreated` |
| `tree_commit(s, st, c, leaf) -> TreeBuilt` | `-> TreeWrite` (`facts().plan`, `head_confirmed`, `adds_left`, `review`); `confirm(p).out: TreeBuilt` |
| `tree_leave(…, payer) -> AppCall`, `tree_remove(…, payer) -> AppCall` | `-> TreeExitWrite`; `confirm`, then `dispatch` |
| `create_topic`, `update_topic`, `set_writer`, `post`, `edit`, `vote` (…, `payer: &KeyRef`) `-> TopicWrite { id, call }` | (…, `path: &Path`) `-> TopicWrite` (`Prepared<RecordWrite>`); `confirm(p).out: SignedWrite { id, at, path }`, `dispatch(&w) -> Sent` |
| `resolve_ref`: a pinned hash `HashUnchecked` | checked: `VerifiedVersion(v)`, `HashMismatch` or `HashUnchecked` (past 64 versions) |
| — | `entry_rows`, `page_newest`, `ranked`, `rank`, `content_hash_at`; `Net::quote`, `Net::sign`, `Net::relay` (defaults: unquoted, the SDK's signature, `RelayUnavailable`) |

<a id="wraps-from-state"></a>**Change (controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; BUILT, UNAUDITED).** **Where the next `addWraps` starts is read from contract state.** A record whose wraps go in several calls (a creation, a rekey, an exit) continues from the number of its wraps that are in state at home, counted from the first with none missing (`wrapAt`), not from the count the process kept: after a dismissed review, a call that never landed, a call that landed late or a gap the two differ, and a call built on the kept count would repeat wraps or leave a gap. The count is read at the latest block and its last wrap is then asked at the final block (`EpochNotFinal` while it is not there), so no call is built on a write that can still go. The read is public (`PqChat::wraps_landed` on the branch). Tests (required): a continuation after a dismissed review, after a call that never landed and after one that landed late starts at the state's count; a gap stops the count at it; a last wrap not yet final is `EpochNotFinal` and nothing is prepared (the control: final, the next call is prepared). Mutants: the kept count used; the final read dropped.

**Not across a restart (PLANNED, nothing built).** The built record and its wraps are held in memory only, by the process that prepared them. After a restart there is nothing to continue from: a client that is asked to go on answers that no wraps are left (the TUI: `NoWrapsLeft`). Continuing needs the wraps kept in the device's sealed store, or built again from the epoch's key, and neither is specified. Until then, from the contract's rules ([CTR-CHAT-0008](../contracts/pqchat.md#CTR-CHAT-0008)): a child epoch whose wraps did not all land is incomplete and never takes its parent's slot (`childOf` stays zero), so the user makes a new rekey from the same parent, with a new key and a new nonce, and it goes through as if the first had not been sent. Lost: the gas of the first record and of the wraps that landed, whose bytes stay in state under an epoch that no client completes today, since the wraps not yet sent are gone; and a message cannot be posted under it (`PqChatIncomplete`). No message, no member and no key of the session is lost, and the session is not locked. A creation left incomplete by a restart has no parent to rekey from: the user creates the session again.

<a id="gone-member-post"></a>**Change (owner 2027-01-01 for the rule, [CTR-CHAT-0011](../contracts/pqchat.md#gone-member-post);
its client half a controller call of that day, owner: no, the owner may override; BUILT, `src/ended.rs`, the rule of
[a flat session that ended](#flat-session-ended); UNAUDITED).**
**A member that left a flat session's epoch or was removed from it sends nothing under it, and is told why before
anything is signed.** Before a message is sealed for any store, the crate reads the two flags of the epoch in use for
the sender's own UA at the session's home, by the trusted reads its rekey and removal checks use, and refuses with
`SessionEnded`, which carries the last epoch the UA was in and whether it left or was removed, when either is set
(controller call 2027-01-01: the built name; the first text said `NotMember`; the contract's own refusal stays
`PqChatNotMember`): no counter is taken, nothing is sealed, signed or handed to a lane, so no lane pays
for the contract's refusal. A read that fails refuses too, by the read's own error. The refusal covers every store,
not the contract's alone: the user is no longer in the session. **A reader decides nothing by this rule and drops
nothing:** messages stored before the exit stay shown, and no message is hidden for its sender's later exit.
**What a screen says** to the member that is gone: that it left, or was removed, at that epoch; that it can send
no more here; that it still reads what the others post until they change the session's key, since its device holds
the key until then; and that being added again lets it send again. To the others: the member is shown as gone from
the exit on, and that it still reads until the next key change. On a device that never accepted the session, a UA
removed and not yet taken out by a rekey still sees the session as pending, until the rekey. A tree session has its own rule
([CLI-PQC-0017](#CLI-PQC-0017)). Tests (required): after a leave and after a removal read at home, a send gives
`SessionEnded` with zero counters taken and zero signer calls (the control: before the exit it sends); the flags' read
failing gives the read's error and nothing signed; a reader's list of the session's messages is the same before
and after the sender's exit. Mutants: one flag's read dropped; the check made after the counter is taken.

## 5. Vectors and tests

Status: **BUILT** (`tests/vectors.rs` over `smartcontracts/vectors/pqchat/`; the local real-crypto e2e `tests/e2e.rs`, gate
`pqc-e2e`, with its mutants under `runs/`); the same run on the SCaaS testnet, **PLANNED**.

<a id="CLI-PQC-0011"></a>**CLI-PQC-0011** — **The crate reproduces clientkeys' PqChat rows: the bytes that cross the SDK boundary in
`pqchat-core`'s tests, the secrets between in `ua-rs`'s** (owner, byte formats change everywhere at once; BUILT). `pqchat-core`'s
tests read `smartcontracts/vectors/pqchat/` (`records.json`, `topics.json`, `keys.json`, `messages.json`) and check every output
that leaves the SDK: typed digests, ids, scopes, `sigHash`, record blobs, wrap bytes and `wrapHashes`, the P14 refusals, message
ciphertexts, envelopes, payloads, the Matrix event, `sealedInfo` and hints, through the SDK's test-only vectors build (fixed
randomness and key import). That build is refused in any release build by the SDK's load check, and the app library's symbols and
features are tested to hold none of it. The intermediate secrets of those rows (`ss`, `kek`, `ck_i`, `mk_i`, `n_i`, `k_env`) and the
padding and canonical JSON rows are checked in `ua-rs`'s own tests, since `pqchat-core` never sees them. clientkeys writes new rows
first where a rule has none: keys whose order differs in UTF-16 and UTF-8, a control character, an integer at `2^53 − 1`, `unpad`
refusals, and a chain read far past its first counter. Every unbound field is non-zero in some row (`via`, `device`, `parents`,
`ref`). The call-key rows wait for the call tasks (CLI-PQC-0002).

<a id="CLI-PQC-0012"></a>**CLI-PQC-0012** — **A real-crypto end-to-end run is a gate of the crate** (owner 2026-11-17, the e2e put
into the pqchat-core plan; BUILT locally, UNAUDITED; the SCaaS testnet run PLANNED). On a local chain that enforces EIP-7825's per-transaction cap and a local Matrix
homeserver, through `pqchat-core` over the SDK with no stand-in wrap: a 1:1 session wrapped by the hybrid KEM to registered KEM keys;
a message sent by one member and decrypted by the other, equal byte for byte; an epoch rekey after which a removed member cannot
read; a fresh device recovering its sessions and the latest messages from state alone, after an explicit acceptance; a replica read
checked against the home; a public topic; and at least one mutant per decryption or verification check, each guarding a check its
own fixture reaches and killed by that check's failure reason. Writes an honest client refuses go through a named hostile harness on
the SDK's vectors build, never through `pqchat-core`. The same run on the SCaaS testnet follows at its next reset, on the owner's word.
