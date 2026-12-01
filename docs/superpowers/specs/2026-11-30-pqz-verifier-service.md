# Spec: the PQZ verifier as a service (direct and external-store transports, `msig` assembly)

2026-11-30. Status of every section: **SPECIFIED** (nothing built). Everything cryptographic is **UNAUDITED**. It specifies
the owner's ruling [CTR-PQZ-81](../../decisions.md#ctr-pqz-81--the-pqz-verifier-runs-as-a-service-with-two-transports-direct-and-an-external-store-as-a-mailbox) for the off-chain verifier of `OFFCHAIN` PQZ tokens
([CTR-PQZ-28](../../contracts/pq-zero-knowledge.md#CTR-PQZ-28), [CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29),
[CTR-PQZ-30](../../contracts/pq-zero-knowledge.md#CTR-PQZ-30), [CTR-PQZ-36](../../contracts/pq-zero-knowledge.md#CTR-PQZ-36)).
Background, field list, prior art, store backends and costs: the research note
[2026-11-30-pqz-verifier-service.md](../../research/2026-11-30-pqz-verifier-service.md). Rule ids here are local (`VS-n`); a
build round gives them `CTR-PQZ-*` / `CLI-*` / `NODE-*` ids and `decisions.md` entries. **No contract change from this spec:**
`PqzVerdict`, its typehash, the token's `_check` and the registry are untouched; the new signed records are checked off chain
through views that exist today. It relies on one change made by another round: `PqzAuth` gains `proofHash` in round
`gas-8037`'s contract release (ARCH-POS-33 on branch `gas-8037`, owner 2026-11-30); every PQZ token is deployed from that
release at the SCaaS testnet reset, and no release without `proofHash` is ever deployed (owner Q9), so this spec serves no
other form. **Scope: EVM**, the only family with `OFFCHAIN` PQZ tokens; a family that gets one takes the same formats in its
own round. Owner 2026-11-30: spec only; no build plan here. The review of 2026-11-30 (Fable, areas A, E and F) and its
re-review (Fable R) are applied; their controller calls are C7 to C17. **The pool's dependencies** (pool spec
[PQP-95](2026-11-30-pqz-anonymity-pool.md#PQP-95), rows D-V1 … D-V14, and the node review's ALL-23) are applied
(2026-12-01); their controller calls are C18 to C25. **Scope: the service only**
([ARCH-POS-35](../../decisions.md#ARCH-POS-35), owner 2026-12-01): the request and result formats, the checks and
refusal codes, `202` and `retryable` as the service answers them, verdict signing, the two transports as the service
sees them, `msig` members, security and the service's pins. Its API is the wire protocol every client calls (the SDK, a
relayer, the node); how a client chooses, sends, sizes, assembles, retries or keeps is client side, in the pool spec
([PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96) … PQP-105, OPEN); the node is specified separately in `docs/node/`.
Rules moved out keep their id here as a one-line anchor.

**Contents**

0. [Rulings applied; controller calls](#0-rulings-applied-controller-calls)
1. [Model and flows](#1-model-and-flows)
2. [The request](#2-the-request)
3. [The result](#3-the-result)
4. [The verifier's descriptor and request key](#4-the-verifiers-descriptor-and-request-key)
5. [The checks and the refusals](#5-the-checks-and-the-refusals)
6. [Transport 1: direct](#6-transport-1-direct)
7. [Transport 2: an external store](#7-transport-2-an-external-store)
8. [`msig` verifiers](#8-msig-verifiers)
9. [Security](#9-security)
10. [Outside this spec](#10-outside-this-spec)
11. [Vectors](#11-vectors)
12. [Open questions for the owner](#12-open-questions-for-the-owner)

## 0. Rulings applied; controller calls

**Applied, not reopened:** CTR-PQZ-81 and its Change (two transports, one format in two encodings, named fields; the store an
interface named by no vendor in core code, an option per deployment and per client, a configured list with failover, no
backend mandatory; Cloudflare the first adapter specified in detail; results also on Arweave; a permanent store may hold
requests as an option, never a disclosure request, and a public testnet store that resets or prunes does not count as
permanent; a store or transport withholds or delays, never forges; each result signed by its verifier and checked by the
client; `msig` parts assembled by anyone; the signing key never in the store; requests encrypted to each verifier's KEM key;
a debit's request authenticated by the operation's own `pqzAuth`, which gains `proofHash` in round gas-8037's release, the
only release ever deployed (Q9), so every request's authentication binds its proof; a pool
withdraw's request signed by the relayer its context word binds or by the recipient, never the note's owner; the request key
in a signed off-chain descriptor; requests size-bounded, rate-limited, expiring; request id = hash of (token,
`statementHash`, `proofHash`); a mailbox, not a ledger, as the 2026-11-25 correction says);
[ARCH-POS-13](../../decisions.md#ARCH-POS-13) (no decryption oracle; the KEM is outside it by its Change of 2026-11-13);
[ARCH-POS-15](../../decisions.md#ARCH-POS-15) (lists, failover, strict majority); ARCH-POS-31's Change of 2026-11-30 on
branch `pqz-anonymity` (the pool's PQZH relations are served by `OFFCHAIN` verifiers too); ARCH-POS-33 on branch `gas-8037`
(`PqzAuth.proofHash`); CTR-UA-32's KEM scheme 1; the registry's `msig` verify rule (`UARegistry._msig`,
[CTR-UA-37](../../contracts/accounts.md#CTR-UA-37), [CTR-UA-38](../../contracts/accounts.md#CTR-UA-38)) and its version tag
([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74)); The owner's answers to §12's questions are rulings.

**Controller calls** (the simplest choice consistent with the rules; the owner may override):

| # | Call | Why |
|---|---|---|
| C1 | **Replaced by the owner's Q2 answer (2026-11-30).** It was a typed `PqzVerifyRequest` signed by every subject. Now a request is authenticated by the operation's own signature where it has one (VS-3); `PqzVerifyRequest` stays only for the classes with none (a pool withdraw, a disclosure) | Q2 |
| C2 | The request fixes the verdict's `validUntil` (`verdictValidUntil`), always (no `"0"`, C11) | the only field of `PqzVerdict` a verifier chose; `msig` members must sign one digest (research F-1) |
| C3 | A verifier's request KEM key is published in a typed descriptor signed by the verifier UA, or by each `msig` member, off chain (owner Q3: as proposed) | most verifier kinds hold no CTR-UA-32 record (an EOA, `p256`, an `msig` never); a descriptor rotates without a chain write (research F-4) |
| C4 | The store's row key is `envelopeId = keccak256(sealed bytes)`, not `requestId`; `requestId` is sealed | a clear `requestId` links the row to the landed op for anyone (research T-4); CTR-PQZ-81's "blob and its id" holds |
| C5 | Results go to the store under an unlinkable `resultId`, encrypted with a symmetric key from a secret the request carries, **one secret per recipient** (VS-12) | a result is small and may sit in a public store; nothing in it links to the request row or the op; one shared secret would let one `msig` member read, forge refusals for and block the others (review F-2) |
| C6 | `POST /v1/pqz-verdict` (BUILT) stays; **amended by the owner's ruling of 2026-12-01 (R11-2)**: it gains VS-1's authentication fields as optional named fields and admits a request only as `/v1/pqz-verify` does (VS-20); its callers move to `POST /v1/pqz-verify` in the build round | the route kept, never a second signing path around VS-3, VS-24 and C9 |
| C7 | The binary encoding is the Solidity ABI encoding of one typed struct per object (VS-7) | every reader already has an ABI codec (contracts, `ua-rs`, alloy, clientkeys); canonical by re-encoding |
| C8 | **Withdrawn by the owner's Q9 answer (2026-11-30).** It was a failed-proof bound (`PROOF_LIMIT`) for releases without `PqzAuth.proofHash`; none is deployed, so every request's authentication binds its proof and only the ordinary rate limits stay (VS-6) | Q9 |
| C9 | A `disclose` request is always sealed, on the direct transport too, and its result comes back sealed (VS-20) | its content is never on chain; TLS alone would leave it to whatever terminates TLS (review E-7) |
| C10 | The Cloudflare adapter is the `http` mailbox of VS-42 in a Worker over one R2 bucket (VS-43); KV and D1 hold no rows | R2 lists what it holds at once; KV is eventually consistent for up to 60 s across regions [cited, research §5.1] against a 2 s poll |
| C11 | `verdictValidUntil = "0"` is dropped: the client always chooses | one rule for the kept key, the client's rebuild and `msig` members (review A-19, F-11) |
| C12 | No `descriptor` row kind in a store: descriptors come from endpoints, release data and chain profiles (VS-16) | the row had no format, id or reader (review A-20) |
| C13 | Numbers of this round: JSON depth 5; 4 kept verdicts per `requestId` (now C25's cap of 32 live slots), both expiries multiples of 60; descriptor windows of at most 30 days; a 900 s rotation grace; 8 endpoints and 8 stores per descriptor; result buckets 16 KiB and 64 KiB; 32 rows and 32 MiB fetched per poll per store, at most 8 listing pages per poll | each from the bound it serves (VS-5, VS-15, VS-34, VS-38) |
| C14 | A ragequit's request is authenticated by that entry's own depositor signature, as a debit's by `pqzAuth`. **Amended 2026-12-01** (pool PQP-63, D-V4): the deposit's step 2 carries no signature (pool owner ruling), so its request is the depositor's `requestSig` (VS-3) | Q2's rule for an operation that carries its own UA signature; the pool's spec names the struct (VS-3) |
| C15 | That depositor struct carries `proofHash = keccak256(proof)`, as `PqzAuth` does from gas-8037's release: a requirement of this spec on the pool's spec (VS-3) | Q9: every request's authentication binds its proof, and no failed-proof bound remains to fall back on |
| C16 | A verifier member that re-sends a request it received to the other members and assembles k parts is stated, and accepted as information (VS-62); the reply secrets keep other things from a member (VS-12) | its effect is only the op the holder signed (T27, VS-64); re-review R-1 found the first round's "a member cannot" (E-16's reject) wrong |
| C17 | The subject quota of a `poolNoteOut` request is charged after the proof check passed (VS-24), not per (relayer, recipient) | one rule for both withdraw subjects; a junk proof then charges no one, and its cost stays under the rate, queue and concurrency bounds (re-review R-6) |
| C18 | A kept result's key is `(requestId, verifier, pqzVerifierEpoch, verdictValidUntil)`: the fields of `PqzVerdict` (and its signer) a request chooses beside the hashes. **Amended by the owner's ruling of 2026-12-01 (R18):** the slot `(requestId, contentHash)`, `contentHash` over every field steps 11 to 15 read, these three included; `GET /v1/pqz-verify/{requestId}` names `contentHash` (VS-11, VS-20) | a cache or an in-flight join keyed without the verifier and epoch answers a request with a verdict the token refuses (D-V11, node review ALL-23) |
| C19 | The descriptor field is `maxAssertionLen` (`uint32`): non-zero only for a `webauthn-p256` signer, at most 65,536 (VS-15) | the pool prices a WebAuthn signer at its committed bound (D-V5); 65,536 B is the pool's largest fixture and fits no result path |
| C20 | A result's JSON form is fixed: keys in VS-7's field order, absent fields omitted, separators `", "` and `": "`, numbers and strings as VS-10 says | the pool's §10 framed sizes were computed with these separators, so its boundary pins hold (D-V8) |
| C21 | A writer whose result would not fit VS-34's 64 KiB bucket in the asked encoding answers `RESULT_TOO_LARGE` instead (VS-34) | fail closed by name; the client then asks in the other encoding (D-V7) |
| C22 | New refusals `KEY_SINK_MISMATCH` (a step-1 or step-2 statement whose sink key is not the one recomputed from the token's seed) and `POOL_DISABLED` (a pool class on a token whose pool is off) (VS-18) | PQP-62's duties, each refused by name before the proof |
| C23 | `op.args` of a pool entry holds its statement view's arguments, named in JSON and as the typed tuple of `op.entry` in the binary form (VS-7); for ops 8–14 `op` carries `class`, `entry` and `args` only, step 1 also its `binding` (VS-1, VS-3) | one source for the view call (step 13), the context word (step 8) and the subject (step 10) |
| C24 | The handoff check before a request signature (a wallet verifies a proof it did not make or record) is the SDK's for every class signed by `requestSig`, not only step 2 (client side since 2026-12-01: pool spec [PQP-104](2026-11-30-pqz-anonymity-pool.md#PQP-104)) | one rule: a request signature spends the signer's quota, and a refusal never triggers re-proving (D-V10) |
| C25 | At most 16 signed results kept or in flight per `requestId`, a slot taken after step 12, a lower-epoch result of the token dropped first, refusals kept apart. **Amended by the owner's ruling of 2026-12-01 (R19):** one cap of 32 live slots per `requestId` over every outcome (a fixed figure), a slot taken once the run is admitted, `SLOT_LIMIT` at the cap; at most four reply destinations per slot; result rows append-only, at most eight per writer and `resultId`; the rule is VS-11's | a `202` must stay fetchable (R2-4, R3-2 … R4-4); a holder filling the slots delays only the op it holds |

## 1. Model and flows

Roles: the **client** (the SDK with `ua-rs`; or a relayer or the node forwarding a client's request), the **verifier** (the
UA the token names, a process under its own operator), an **`msig` member** (a verifier member that verifies and signs its
part on its own), the **store** (a mailbox: keeps and lists bytes, trusted for nothing), the **chain** (read through a list
of RPC endpoints). Two transports carry the same request and result objects.

Direct (VS-20 … VS-25):

```mermaid
sequenceDiagram
  participant C as client (SDK + ua-rs)
  participant R as RPC list
  participant V as verifier (one of its endpoints)
  C->>R: pqzVerifyConfig(), msig structure, shape, descriptor check; a debit's statement view (a pool entry built locally)
  C->>C: build the request with the op's pqzAuth (VS-3), requestId
  C->>V: POST /v1/pqz-verify (named fields; sealed for disclose)
  V->>V: bounds, route filter, expiry, subject quota read (no RPC yet)
  V->>R: pin a block; requireAuthorized(subject, …) eth_call; freshness; token code, config, statement view, keys
  V->>V: pqz-offchain(statement, proof)
  V-->>C: 200 result, or 202 pending
  C->>V: GET /v1/pqz-verify/{requestId}?contentHash=… (later, or another endpoint)
  C->>R: requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig) eth_call
  C->>C: verdict checked; job or transaction carries it
```

External store, an `msig` verifier with members M1 … Mn (VS-30 … VS-44, VS-50 … VS-55):

```mermaid
sequenceDiagram
  participant C as client
  participant S as stores (list)
  participant M as member Mi (each on its own)
  participant R as RPC list
  C->>R: msigOf(verifier), its version, accepted slots; descriptors (signed), at one block
  C->>C: one request; per member: its replySecret(Mi), sealed to Mi's descriptor key, header as AAD
  C->>S: put(request row) to the stores Mi polls
  M->>S: list(recipient = Mi) by polling, or on a push hint
  M->>M: open; same checks as direct; sign its MemberSig part
  M->>S: put(result row under resultId(Mi), sealed under replySecret(Mi))
  C->>S: get results by resultId(Mi) for each member
  C->>C: open; check each part; assemble k parts (strictly increasing index, stop at threshold, version tag)
  C->>R: requireAuthorized(verifier, …, assembled UASig) eth_call
```

## 2. The request

<a id="VS-1"></a>**VS-1 — The request object, named fields only.** The same object on both transports, in either encoding:
JSON (bytes as `0x` hex, `uint64` values as decimal strings, `chainId` a number as today's route) or the
binary form of VS-7. Unknown fields are refused (`BAD_REQUEST`); nothing is a packed blob beyond the statement, the proof and
signatures.

```json
{ "v": 1, "family": "evm", "chainId": 22779, "chainUid": "0x…", "registry": "0x…",
  "token": "0x…", "release": "0x…", "set": "n2304-kmax4096", "setDigest": "0x…", "proofSystemId": "0x…",
  "verifier": "0x…", "pqzVerifierEpoch": 2,
  "op": { "class": "transfer", "entry": "mtxConfidentialTransfer", "args": {…}, "binding": "0x…" },
  "statement": "0x…", "proof": "0x…", "verifierFee": "0",
  "verdictValidUntil": "1800000420", "expiresAt": "1800000240",
  "subject": "0x…",
  "pqzAuth": { "keyData": "0x", "signature": "0x…", "members": [] },
  "replySecret": "0x…" }
```

| Field | Type | Meaning; the check against chain state (§5) |
|---|---|---|
| `v` | number | format version, 1 |
| `family` | string | `evm` |
| `chainId`, `chainUid` | number, bytes32 | the chain; the verifier's pinned values, the token's `ChainEnv`, the statement's header words by op (VS-18 step 7: a debit's 64 and 512, a disclosure's 64 and 96, a pool relation's 64 and 128) |
| `registry` | address | the UA registry; pinned, the token's `ChainEnv`, the statement's registry word where its header has one (VS-18 step 7: a debit's 128, a disclosure's 160; a pool relation has none) |
| `token` | address | the statement's token word by op (VS-18 step 7: a debit's and a pool relation's 96, a disclosure's 128); an EIP-1167 proxy of `release` |
| `release` | address | the implementation; the proxy's target, listed in the verifier's configuration |
| `set`, `setDigest` | string, bytes32 | the parameter set; the release's configured set; the token's `pqzSet()` ([CTR-PQZ-42](../../contracts/pq-zero-knowledge.md#CTR-PQZ-42)) |
| `proofSystemId` | bytes32 | by entry (VS-3's map): the token's value `proofSystemId()` for every op outside the pool (ops 1, 2 and 7, the disclosures, the pool's step 1), the token's `poolPsid()` for ops 8–14 (pool PQP-61); statement word 32 |
| `verifier` | bytes32 | the UA the token names (`pqzVerifyConfig().verifier`) |
| `pqzVerifierEpoch` | number (uint32) | `pqzVerifyConfig()` |
| `op` | object | `class` one of `transfer`, `burn`, `refresh`, `unwrap`, `disclose`, and the pool's `poolNoteIn`, `poolNoteOut`, `poolRagequit` (VS-3); `entry`, `args`, `binding`, `amount`, `recipient`, `unwrap` as today's `op` (README of `scaas-pqz-verifier`), a disclosure's `args` the seven fields of VS-7 (R4-7); the token's statement view rebuilds `statement` from them. For a pool entry (ops 8–14) `op` carries `class`, `entry` and `args` only, `args` the entry's statement view's arguments by their parameter names, each struct by its field names, as every entry's `args` (pool PQP-61; C23) |
| `statement`, `proof` | bytes | the public statement and the proof |
| `verifierFee` | decimal string (uint64) | the debits (ops 1, 2, 7; the pool's step 1): the token's configured verifier fee the client built with (`pqzVerifyConfig().verifierFee`), one component of the statement's `fee` word; a disclosure and ops 8–14 (no fee word): `0` (VS-25) |
| `verdictValidUntil` | decimal string (uint64), unix s | the `validUntil` the verdict carries (VS-4); never 0 |
| `expiresAt` | decimal string (uint64), unix s | the request's expiry, a multiple of 60: no work starts after it; the store drops the row after it |
| `subject` | bytes32 | the party that authenticates the request, by class (VS-3) |
| `pqzAuth` | `UASig` | a debit's: the operation's own `pqzAuth`, as the entry carries it (VS-3) |
| `poolAuth` | `UASig` | a ragequit's: the entry's own depositor signature (VS-3) |
| `requestSig` | `UASig` | a pool deposit's step 2 (the depositor's), a pool withdraw's or a disclosure's: the subject's signature over `PqzVerifyRequest` (VS-3) |
| `replySecret` | bytes32 | sealed requests only (absent on an unsealed direct request): this recipient's reply secret (VS-12) |

Exactly one of `pqzAuth`, `poolAuth`, `requestSig` is present: the one VS-3 names for `op.class` (else `BAD_REQUEST`). Each
`UASig` is `IUARegistry`'s (VS-7), an `msig`'s version tag in `signature`
([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74)).

<a id="VS-2"></a>**VS-2 — The request id.** `requestId = keccak256(abi.encode(token, statementHash, proofHash))` with
`statementHash = keccak256(statement)` and `proofHash = keccak256(proof)`, the two hashes `PqzVerdict` carries. Always
recomputed by whoever uses it, never read from a request. It names the statement and proof; a result's slot is
`(requestId, contentHash)` (VS-11) and the clear fetch names
both (VS-20; R18-6). It does not depend on the encoding (VS-7).

<a id="VS-3"></a>**VS-3 — What authenticates a request (owner Q1, Q2).** By `op.class`:

| `op.class` | Field | `subject` (else `SUBJECT_MISMATCH`) | Checked by `eth_call` at the pinned block (a revert is `SUBJECT_SIG_INVALID`) |
|---|---|---|---|
| `transfer`, `burn`, `refresh`, `unwrap` | `pqzAuth` | the statement's `fromUA` (word 160) | `requireAuthorized(subject, PURPOSE_ZETHER_AUTH, authDigest, pqzAuth)` on the token's registry, as the token checks it on chain (`PqzCore._auth`) |
| `poolNoteIn` (step 2) | `requestSig` | the depositor of the deposit record `poolDeposit(n.depositNo)`, read at the pinned block (step 2 carries no signature, pool PQP-21, PQP-63) | `requireAuthorized(subject, PURPOSE_PQZ_VERIFY_REQUEST, requestDigest, requestSig)` |
| `poolRagequit` | `poolAuth` | the struct's `depositor` (`r.depositor`) | `requireAuthorized(subject, PURPOSE_PQZ_POOL, digest, poolAuth)`, `digest` the typed digest of `PqzPoolRagequitAuth(r, proofHash)` in the token's domain, as the token checks it (pool §6, PQP-30; C14, C15) |
| `poolNoteOut` | `requestSig` | the struct's `relayer` (its address as a native id) or the recipient: the struct's `recipient` (a withdraw, a merged withdraw, step A); for step B the step-A record's (`poolStepA(nf)`), for the link the nullifier record's (`PqzPoolLinkOpen` names none), each read at the pinned block; never the note's owner | `requireAuthorized(subject, PURPOSE_PQZ_VERIFY_REQUEST, requestDigest, requestSig)` |
| `disclose` | `requestSig` | the owner of the disclosed kind, each established without trusting the request (R2-10): `SENDER_S` the entry's sender: the request's `subject` with `op.args.subjectRole = 1` and `op.args.senderCounter`, accepted when `entryRefOf(chainUid, subject, senderCounter)` (`PqzCore.entryRefOf`) equals the `entryRef`, with no read; `RECEIVER_X` the leg's receiver, read from the entry's blob at the pinned block as today's service reads the leg owner; `AUDITOR` `auditorUAOf(entryRef)` ([CTR-PQZ-43](../../contracts/pq-zero-knowledge.md#CTR-PQZ-43)) at the pinned block. On an opening token, whose one kind `SENDER_S` any holder of `seed_leg` proves (CTR-PQZ-37's Change), any of these three, each established as just said; for an entry with no sender UA (a pool payout, pool PQP-27, leg 0 only) its leg-0 receiver or that auditor (R1-17) | the same |

**`pqzAuth`.** `authDigest` is the EIP-712 digest of `PqzAuth` in the token's domain (`"SCaaS PqzToken"`, `"1"`, chain id,
token, salt `chainUid`), purpose `PURPOSE_ZETHER_AUTH`, built by the verifier from the statement it holds, never taken from
the request: `hashStruct` = the typehash, the op byte, the 20 statement header words verbatim (`opTag`, `psid`, `chainId`,
`token`, `registry`, `from`, `to`, `beneficiary`, `fee`, `amount`, `recipient`, `sendCounter`, `p`, `validUntilBlock`,
`auditorOn`, `shieldIn`, `chainUid`, `binding`, `salt`, `memoHash`) and `bodyHash = keccak256(statement[640:])`
(`PqzCore.authDigest`), with `proofHash = keccak256(proof)` (below). The **op byte** is not a statement word: it is the
first byte of the token's buffer `u8(op) ‖ be32(len) ‖ statement ‖ proof` (`PqzCore._buffer`), and the verifier takes it
from `op.entry` by the token's own map: 1 for `mtxConfidentialTransferSingle[Compact]` and the pool deposit's step 1
`mtxPoolDepositHidden`, 7 for `mtxConfidentialTransfer[Compact]`, 2 for `mtxUnshield` (a burn, a refresh) and
`mtxUnshieldUnwrap`; an entry outside the map is `OP_NOT_SERVED`.

**The pool entries** (pool PQP-50, PQP-61, PQP-63; D-V1). Step 1 is an op-1 debit in every check; ops 8–14 are the pool's
own, each with its class, statement view (whose arguments are `op.args`, C23) and `proofSystemId` `poolPsid()`:

| `op.entry` | Op | `op.class` | Statement view |
|---|---|---|---|
| `mtxPoolDepositHidden` (step 1) | 1 | `transfer` | `poolDepositHiddenStatement(args.t, args.commitment, args.delivery, op.binding)`, `op.binding` the raw input `transferSingleStatement` takes: zero for a direct call, the envelope's binding otherwise (R1-24, R2-12) |
| `mtxPoolDepositComplete` (step 2) | 8 | `poolNoteIn` | `poolNoteInStatement(n)` |
| `mtxPoolWithdraw` | 9 | `poolNoteOut` | `poolWithdrawStatement(w)` |
| `mtxPoolWithdrawStepA` | 9 | `poolNoteOut` | `poolStepAStatement(w)` |
| `mtxPoolWithdrawHidden` | 10 | `poolNoteOut` | `poolWithdrawHiddenStatement(w, out)` |
| `mtxPoolWithdrawStepB` | 11 | `poolNoteOut` | `poolStepBStatement(b, out)` |
| `mtxPoolRagequit` | 12 | `poolRagequit` | `poolRagequitStatement(r, out)` |
| `mtxPoolLink` | 14 | `poolNoteOut` | `poolLinkStatement(l, link)` |

A class that does not match its entry's row is `OP_NOT_SERVED`. It binds the whole statement, hence the op, the parties, the amounts, the fee word, the chain, the
token, `sendCounter` and `validUntilBlock`, and, through `proofHash` (ARCH-POS-33, gas-8037's release, the only release
ever deployed, owner Q9), the proof: a request with another proof fails authentication at step 10 and costs no proof
check. Its type string is the one gas-8037's release pins (as every typehash, `*TypehashIsPinned`); the field's position
is fixed there, not here, and its vector row is written in that round (VS-80).
**`pqzAuth` does not bind** `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`, `expiresAt`, `replySecret` or any routing
field: whoever holds (statement, proof, `pqzAuth`) can ask any verifier, or any `msig` member, for any
`verdictValidUntil`, under reply secrets of its own (VS-12, VS-62). That is harmless by VS-64 (a verdict lets only the op
the holder signed land) and bounded by VS-11's kept verdicts per `requestId` and the rate limits of VS-24.

**`PqzVerifyRequest`** (a pool deposit's step 2, a pool withdraw, a disclosure: no operation signature exists). Typed EIP-712 in the token's own
domain, as the verdict:

```text
PqzVerifyRequest(bytes32 requestId,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)
```

signed by the subject under `PURPOSE_PQZ_VERIFY_REQUEST = keccak256("scaas.ua.purpose.pqz-verify-request.v1")` as any UA signs
a purpose digest (a native id `UAAuth` in the registry's domain; a derived key its kind's message; an `msig` its members). No
registry change: the registry checks any purpose. It binds the proof through `requestId`, the verifier and both expiries; it
authorizes nothing on chain, it only admits a request. A withdraw's relayer signs it with the key of the address the context
word names.

<a id="VS-4"></a>**VS-4 — The verdict's `validUntil` comes from the request (C2, C11).** A verifier signs `PqzVerdict` with
`validUntil = verdictValidUntil` when `now < verdictValidUntil ≤ now + valid_max_secs` (its configuration, 60 to 3,600 s, as
today's `valid_minutes` 1 to 60, and stated in its descriptor); else `VALID_UNTIL_RANGE`. Both values are multiples of 60 (else `BAD_REQUEST`), so one `requestId` has at most 60 values an hour. `expiresAt` is at
most `verdictValidUntil`, and `now < expiresAt ≤ now + request_max_secs` (default 600 s, stated in the descriptor), else
`REQUEST_EXPIRED` or `REQUEST_TOO_LONG`. How a client chooses both values is client side (pool spec
[PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)).

<a id="VS-5"></a>**VS-5 — Bounds of a request.** With `S` the largest served statement, `P` the largest served `MAX_PROOF(id)`
(98,304 B PQZL; 327,680 B PQZH) and `G` the largest signature object: a `UASig` as the bounded decoder admits it (two
levels, at most 16 slots at each, no `members` on an inner slot),
each leaf signature at most the longest a kind the registry accepts for that signer produces (a PQZ holder's own key
ML-DSA-87, 4,627 B, [CTR-PQZ-12](../../contracts/pq-zero-knowledge.md#CTR-PQZ-12); an `msig` holder's member of another
kind at that kind's longest, e.g. `slhdsa128s` 7,856 B; R4-1), so `G ≤ 256 · (7,856 + 141)` ≈ 2.05 MB in ABI [estimate:
141 B of slot framing per leaf]. `op.args` carries the operation's ciphertext parts once more, at most `S` bytes
(today's `body_limit`). The body limit is then `2·S + P + G + 4 KiB` in the binary form and `2 · (2·S + P + G) + 8 KiB` in
JSON, set at start from the served sets and proof systems, checked before decoding (`BODY_TOO_LARGE`); JSON depth at most 5
below the request object (the request's `UASig` is five containers deep with an `msig` member; `op.args` four), checked
before decoding (`JSON_TOO_DEEP`); the binary form's depth is fixed by its type. The statement's length must be one of the
set's lengths for its op, the proof at most `MAX_PROOF(id)` (`STATEMENT_LENGTH`, `PROOF_TOO_LARGE`).

**What fits a seal** (VS-32: at most 1 MiB − 64 of plaintext). At `n2304-kmax4096` with PQZH served and a single ML-DSA-65
holder: binary ≈ 2 · 83,072 + 327,680 + 3,309 + 4,096 = 501,229 B (the 512 KiB bucket), JSON ≈ 2 · (166,144 + 327,680 +
3,309) + 8,192 = 1,002,458 B (the 1 MiB bucket); with a holder of 16 ML-DSA-65 members (`G` ≈ 55,296 B) JSON is ≈ 1,106,432 B
and only the binary form fits [estimate, the pool's statements not yet specified]. A `disclose` request arrives only
sealed (VS-18 step 6); how a client chooses the encoding and when it refuses
by name (`REQUEST_TOO_LARGE_FOR_SEAL`, owner Q10) is client side (pool spec
[PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)).

**Every registered disclosure subject fits a seal (owner Q10).** An `msig` registers only where its minimal authorizing set
fits the registry's `verifyBudget` ([accounts.md](../../contracts/accounts.md#CTR-UA-37) registration step 4: Σ of the `c`
largest member caps + `c` · `MSIG_MEMBER_GAS` 45,000 + `MSIG_ACCEPTED_GAS` 3,500, every signature of both levels counted)
and, with its signatures' calldata at the EIP-7976 floor of 64 gas a byte, one transaction of `txGasCap`
([CTR-UA-60](../../contracts/accounts.md#CTR-UA-60)'s hard bound); the registry fails a part after the threshold, so an
authorizing `UASig` carries at most `c` leaf signatures. With `verifyBudget ≤ 12,000,000` (`min(12 M, 0.7 ×` the chain's
cap`)`, CTR-UA-23) that is at most ⌊11,996,500 / 45,000⌋ = 266 leaves, and for the densest signing kind per gas (`mldsa44`
on a precompile: 2,420 + 141 B against ≈ 20,000 + 45,000 gas, a provisional cap) `G ≤ 184 · 2,561 = 471,224 B`; the
calldata floor bounds every kind at once, `G ≤ (txGasCap − 21,000 − 350,000) / 64` = 256,347 B at EIP-7825's 2^24. A
disclosure request is then at most `STMT_DISCLOSE` (45,472 B at `n2816-kmax65536`, the largest set) + `MAX_PROOF` (98,304 B,
PQZL) + 471,224 + 4,096 = 619,096 B in ABI, inside the seal's 1,048,512 B, and fits in JSON too wherever `G ≤ 376,384 B`
(every 2^24 chain) [estimate: 141 B of framing per leaf; a disclosure's `op.args` inside the 4 KiB]. The one signature with
no length of its kind, a native ERC-1271 member's, is bounded by the calldata floor alone: it stays inside the seal's room
(900,640 B in ABI) while `txGasCap ≤ 58,011,960`; on a chain with a larger cap such a subject meets the refusal above (§12
Q10). **Later extension, not specified now:** a chunked seal (STREAM-style chunks, each sealed with its index, the chunk
count and the digest of the whole plaintext in its associated data) for requests beyond one seal.

<a id="VS-6"></a>**VS-6 — Every request's authentication binds its proof; no failed-proof bound (owner Q9).** No release
without `PqzAuth.proofHash` is ever deployed, so each authenticating signature binds the proof: `pqzAuth` through its
`proofHash`, `poolAuth` through the pool struct's `proofHash` (C15), `requestSig` through `requestId` (VS-2). A request
carrying a proof other than the one signed fails authentication at step 10 (`SUBJECT_SIG_INVALID`) at the cost of one
`eth_call` (and, where the subject comes from state, the reads VS-3 and VS-61 name for it) and no proof check, and only
the subject can make a new `requestId` of its statement, except a ragequit's, whose `poolAuth` leaves the
statement body outside `r` unbound (VS-24 bounds that case by digest and charges only after step 15; R13-9). There is no
per-statement
count of failed proofs and no `PROOF_LIMIT`; the ordinary rate limits of VS-24 stay.

<a id="VS-7"></a>**VS-7 — The binary encoding (owner Q7, C7).** The same named fields as the JSON form, as the Solidity ABI
encoding (`abi.encode`) of one typed struct per object, with these type strings (a store row in ABI is the tuple of its
fields in the order VS-32 and VS-34 show, `kind` a `string`, the header numbers with VS-32's AAD types, `sealed` `bytes`):

```text
PqzVerifyRequestWire(uint8 v,string family,uint256 chainId,bytes32 chainUid,address registry,address token,address release,string set,bytes32 setDigest,bytes32 proofSystemId,bytes32 verifier,uint32 pqzVerifierEpoch,Op op,bytes statement,bytes proof,uint64 verifierFee,uint64 verdictValidUntil,uint64 expiresAt,bytes32 subject,UASig pqzAuth,UASig poolAuth,UASig requestSig,bytes32 replySecret)
Op(string class,string entry,<Args> args,bytes32 binding,uint256 amount,bytes32 recipient,Unwrap unwrap)
Unwrap(address underlying,bytes32 recipient,uint256 amount,uint256 minOut)
PqzVerifyResultWire(uint8 v,bytes32 requestId,bytes32 writer,uint64 verdictValidUntil,uint8 outcome,PqzVerdict pqzVerdict,UASig pqzVerdictSig,MemberSig part,Refusal refusal)
PqzVerdict(address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil)
Refusal(string error,string code,string detail,bool retryable)
PqzVerifyErrorWire(string error,string code,string detail)
PqzVerifyPendingWire(uint8 v,bytes32 requestId,bytes32 contentHash,string status)
PqzVerifyRowsWire(bytes[] rows)
MailboxHeadersWire(MailboxHeader[] headers,bytes page)
MailboxHeader(bytes32 envelopeId,uint64 recipientKeyVersion,uint8 enc,uint256 chainId,bytes32 chainUid,uint64 expiresAt,uint32 size)
```

**Every answer has one form per encoding** (R11-11), chosen by `Accept`; without `Accept` the request body's encoding
(its `Content-Type`), and for a request with no body (a `GET`, a `DELETE`) JSON, on every route, the mailbox's included
(R12-7), except `GET /v1/descriptor`, whose answer is always VS-15's JSON document (`application/json`) whatever
`Accept` asks (R13-6):
the error body of VS-10 is `PqzVerifyErrorWire`; a `202` is `PqzVerifyPendingWire` (`requestId` and `contentHash` zero and
absent in JSON for a sealed request); a clear result `PqzVerifyResultWire`; the rows of a route that may answer several (`GET
/v1/pqz-verify/sealed/{resultId}`, a
mailbox `GET` of a result) `PqzVerifyRowsWire`, each element one row's own ABI tuple (VS-32, VS-34), and in JSON
`{rows: [row]}`, even for one row; a route that answers one row (a sealed `POST`'s `200`, a mailbox request `GET`)
the row itself; a
mailbox listing `MailboxHeadersWire` (`page` empty at the end), in JSON `{headers, page}`; a single row its own tuple.

`UASig`, `MemberSig` and `InnerSig` are `IUARegistry`'s (`UASig(bytes keyData,bytes signature,MemberSig[] members)`,
`MemberSig(uint16 index,InnerSig[] members,bytes sig)`, `InnerSig(uint16 index,bytes sig)`), `PqzVerdict` is
`IPqzToken.PqzVerdict`, `Unwrap` is today's `op.unwrap`, and `outcome` is 1 `verdict`, 2 `part`, 3 `refusal`. Nested
structs are nested tuples, never flattened. `op.args` is the entry's own argument struct (`IPqzToken.sol`, named by
`op.entry`; for a pool entry the arguments of its statement view, VS-3's map, without `binding`, which is `op.binding`):
`<Args>` is that entry's own argument tuple, nested in `Op` as a tuple (never `bytes`), so `PqzVerifyRequestWire` is one
type string per `op.entry` (R2-1). A reader decodes `op.class` and `op.entry` first (the two strings at the fixed head of
`Op`, the same for every entry), then the whole object strictly by the type that entry names, and re-encodes it (else
`BAD_ENCODING`); an entry it does not serve is `OP_NOT_SERVED`. **A disclosure's** `<Args>` is
`(bytes32 entryRef,uint256 leg,uint256 amount,uint8 kind,uint64 keyVersion,uint8 subjectRole,uint64 senderCounter)`: the
view's five arguments, which alone go to `disclosureStatement`, then the subject's role (1 the sender, 2 the leg's
receiver, 3 the auditor; VS-3) and the sender's counter, read only for role 1 (0 a valid counter there) and `0`
otherwise, else `BAD_REQUEST` (R3-1). In JSON, `op.args` is the same tuple as an object by
parameter and field names, every integer of 64 bits or more (a `PqzPoolDigest` word, an amount, a block bound) a decimal
string, so no reader loses a bit (R2-1). **Absent fields:** a field the class (or
the outcome) does not name is absent in JSON and its zero value in ABI (empty `bytes` and `string`, zero words, an empty
`UASig`); a non-zero value in such a slot is `BAD_REQUEST`. `replySecret` is non-zero in a sealed request and zero in an
unsealed one (else `BAD_REQUEST`). A reader decodes strictly: lengths and counts bounded (VS-5) before any allocation, and
the bytes re-encoded must equal the input (one canonical encoding; else `BAD_ENCODING`). Content types: `application/json` and `application/x-scaas-pqzv-abi`; inside a seal
the encoding is the header's `enc` (1 JSON, 2 ABI), bound as associated data (VS-32), and the plaintext is length-prefixed
(VS-33), so no reader guesses. Every endpoint and store adapter takes both; a clear result is answered in the request's
encoding,
or the one `Accept` asks for; a sealed result's inner body, its `resultId(w, enc)` and its AAD always use the sealed
request's `enc` (VS-12), and `Accept` chooses only the outer row's representation (VS-34; R11-8). `requestId` and every
signed digest are over raw bytes and hashes, never over an encoding; the
vectors prove both encodings give the same `requestId`, digests and verdict (VS-80).

## 3. The result

<a id="VS-10"></a>**VS-10 — The result object.** One of three outcomes, named fields:

```json
{ "v": 1, "requestId": "0x…", "writer": "0x…", "verdictValidUntil": "1800000420",
  "outcome": "verdict",
  "pqzVerdict": { "token": "0x…", "chainId": 22779, "proofSystemId": "0x…", "statementHash": "0x…",
                  "proofHash": "0x…", "pqzVerifierEpoch": 2, "validUntil": "1800000420" },
  "pqzVerdictSig": { "keyData": "0x", "signature": "0x…", "members": [] } }
```

- `outcome: "verdict"`: a single-key verifier's `pqzVerdict` and its `UASig` (`pqzVerdictSig`), the full kind-specific
  `UASig` the registry checks under `PURPOSE_PQZ_VERDICT`: a `webauthn-p256` verifier's
  carries its 96-byte `keyData` (`x ‖ y ‖ rpIdHash`, from which the registry derives the UA), a native EOA's and a
  registered `mldsa44` / `mldsa65` key's an empty `keyData` (pool §10; D-V7).
- `outcome: "part"`: an `msig` member's `pqzVerdict` and `part`, its `MemberSig` (VS-7) with `members` empty:
  `{index, members: [], sig}` (§8).
- `outcome: "refusal"`: `refusal: {error, code, detail, retryable}`: the service's **error body** `{error, code, detail}`
  (`error` and `code` both the code of §5, `detail` at most 300 characters with no URL) and `retryable` (VS-11); never a
  signature. The same object on both transports (VS-20).

`writer` is the UA that signed (the verifier, or the member). A result is self-authenticating. **The verdict signed** is
the `PqzVerdict` of
the request's own fields as checked at the pinned block, its seven fields (VS-7): `token`, `chainId`, `proofSystemId`
(by entry), `statementHash`, `proofHash`, `pqzVerifierEpoch` and `validUntil = verdictValidUntil`; the verifier UA is
not a field: it is the signing authority and part of the slot's content (VS-11; R11-17). The `proofSystemId` by entry
(D-V13, pool PQP-61):
the token's value `proofSystemId()` for every op outside the pool (step 1 included), its `poolPsid()` for ops 8–14
(VS-3's map); a verdict built with the other id is refused by the token (`PqzVerdictMismatch(2)`). Nothing in a result
is trusted for having come from a store or an endpoint; an unsigned refusal is a hint only. How a client checks a result
before it uses it (its expected verdict, the signature, a WebAuthn signer's bound) is client side (pool spec
[PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)).

**The JSON form of a result is fixed** (D-V8, C20), so a client computes a framed result's size exactly (VS-34): keys in
the order of VS-7's type strings, a field the outcome does not name omitted, separators `", "` and `": "` and no other
whitespace, `uint64` values as decimal strings and `chainId`, `pqzVerifierEpoch`, `v`, `index` as JSON numbers (decimal,
no sign, no leading zero, no fraction or exponent), bytes as lowercase `0x` hex (`"0x"` when empty), strings in UTF-8
with only the escapes RFC 8259 requires (`\"`, `\\`, and `\u00xx` in lowercase for control characters). A writer
emits exactly this form; a reader accepts any JSON that decodes to the same fields and re-checks sizes on what it
received.

<a id="VS-11"></a>**VS-11 — Which results are kept, and how a repeat is answered.** A result, and the work that
produces it, is kept in a **slot** named `(requestId, contentHash)` (C18; owner 2026-12-01, R18), with
`contentHash = keccak256(abi.encode(PqzVerifyRequestWire))`: VS-7's canonical ABI form of the request with `expiresAt`,
`replySecret`, `pqzAuth`, `poolAuth` and `requestSig` set to their zero values. It covers every field steps 11 to 15
read (`token`, `release`, `set`, `setDigest`, `proofSystemId`, `verifier`, `pqzVerifierEpoch`, `op`, the statement, the
proof, `verifierFee`, `verdictValidUntil`, `subject` and the chain fields), so ALL-23's `verifier`, `pqzVerifierEpoch`
and `verdictValidUntil` are in it, and never the expiry, the encoding, the reply address or the signature, which each
request's own steps 1 to 10 check; it does not depend on the encoding (VS-7). **Equal content shares one slot**: one
run, one `202`, one outcome for every caller in it; **different content gets its own slot**, and no slot's outcome is
ever read, published or replaced as another's (D-V11). A verifier returns a slot's verdict (a member: its part) to a
repeat of that content (a new reply destination counted against VS-22's four, R19-5) only after the repeat passed its
own steps 1 to 10 (its authentication at a new pinned block;
R11-3), verifying nothing else again, only while `now < validUntil` (an expired request is refused at step 4 before any
lookup). A request whose `verifier` or `pqzVerifierEpoch` differs (a token reassigned A → B → A with a new epoch, before
the old verdict's `validUntil`) has other content: it runs steps 1 to 14 at a new pinned block, signs the current
verdict and makes it retrievable in its own slot; any other content of the same `requestId` reruns the chain checks
and signs anew (re-signing is harmless, §9.5). **A signed result is never evicted before its retention (VS-23) while it can
be used**, so a `202` always leads to a fetchable outcome (R1-8, R2-4): **one cap on live slots per `requestId`**,
32, a fixed figure and not a setting (R18-1, R19, R19-6), counts every
slot whatever its state (pending work behind a `202`, a signed verdict or part, `VERDICT_ZERO`, a kept refusal), and a
slot lives until its own retention ends (VS-23). A slot is taken when an authenticated run is admitted (step 10 passed
and the run counted below) and before step 11; at the cap a new content is refused `SLOT_LIMIT` (`retryable: true`)
in its `POST`, with zero work after step 10 (the old route's filling reads excepted: they come first and count
against the run, VS-20; R19-3) and nothing kept, while a repeat of a live slot's content is answered from
it; a kept result of the token whose `pqzVerifierEpoch` is below an epoch read at a final block (the chain's finality
rule), which the token then refuses for ever (the epoch only grows on one history), is dropped first and frees its
slot (R3-4, R5-3); a higher epoch seen only above the final block evicts nothing, never a result of the same or a
higher epoch, so a run on an older pinned block evicts nothing newer (R4-4). **The cap bounds storage per
`requestId`**: at most 32 slots, each one request's fields, its outcome per encoding and at most four reply
destinations (VS-22), whatever content a caller varies; a store receives result rows only from those slots (at most
eight per writer and `resultId`, VS-36). **Chain checks per
`requestId`** (R1-9, R2-5): at most
`checks_per_request_minute` (default 8) runs past step 10 per `requestId` (a ragequit: per `poolAuth` digest, VS-24) per
minute, every slot counted, chain-state
refusals included; a run beyond it is `BUSY`, answered in the `POST` (VS-20) and not kept; on a store path it writes nothing at all (no
result row), and a fresh seal of the same request brings it back once the allowance resets (R5-4). Only an authenticated run counts: a run that fails
step 10 draws on the per-address rate and the store-path read budget only (VS-24, VS-38), so nobody without the
authorization spends the allowance. Filling the slots or the allowance takes the statement, the proof and the
authorization, and delays only the op their holder already holds (VS-62). Only the proof check's answer is reused across
slots,
because `pqz-offchain(proofSystemId, statement, proof)` is a pure function of the bytes.
**Refusals are kept only after authentication:** `VERDICT_ZERO` (a function of `(token, statement, proof)` and the served
configuration, reached after every check) is kept per `requestId`, `retryable: false`; a refusal of steps 11 to 14 whose
code is `retryable: true` below (chain state, or load: `RPC_UNAVAILABLE`, `BUSY`;
bounded by the authenticated runs below)
is kept in its slot until `expiresAt`, `retryable: true` (until the latest `expiresAt` among the requests that joined
the slot, VS-22; R5-2), so that a later fetch answers it, and a new `POST` checks again; the two refusals after step 15,
`RESULT_TOO_LARGE`
and `VERIFIER_FAULT` (VS-15, VS-34), are kept and published the same way, `RESULT_TOO_LARGE` per slot and encoding: the
same slot fetched or sealed in the other encoding has its own outcome (R11-7);
a later run of the same content (a new `POST` after a retryable refusal) replaces its slot's outcome, the answer
of that content for every caller in it; a refusal planted with a wrong `verifierFee` (outside `pqzAuth`) is another
content's slot and never stands for the honest request's (R18). A refusal
before authentication (steps 3 to 10) is answered and never kept: it would follow from fields outside `requestId` that
anyone holding the statement and proof could set.

**`retryable` by code** (R1-10, R11-10), whatever the step that answers it: `true` for `RATE_LIMITED`,
`SUBJECT_THROTTLED` (step 9's pre-filter and step 11's charge alike), `BUSY`, `RPC_UNAVAILABLE` (at any step, step
10's `UAVerifyGas` included), `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL` (`503`, the verifier's own
key-record capacity), `BODY_TIMEOUT` (`408`), `RESULT_TOO_LARGE` (the other encoding may fit, VS-34), `SLOT_LIMIT` and
`DESTINATION_LIMIT` (a slot ends with its
retention, VS-11, VS-22), and the chain-state
codes `NOT_A_TOKEN`, `RELEASE_MISMATCH`, `NOT_OFFCHAIN`, `POOL_DISABLED`, `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`,
`VERIFIER_SHAPE_CHANGED`, `FEE_WORD_MISMATCH`, `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH`, `KEY_*`, `POP_*`,
`KEY_SINK_MISMATCH`, `POOL_RECORD_MISSING` (the parent may still land), and `STATEMENT_STALE` unless the state that made
it stale (a debit's account counter, a pool entry's consumed state) is stale at the final block too: on a stale answer
the service reads the same predicate once more at the final block (the chain's finality rule, under the request's RPC
policy, VS-11); stale there, `false`; not stale there or not readable, `true` (a reorganisation may undo it; R12-3,
R13-4) (answered at once or kept, R3-2); `false` for every other code: the codes of steps 1
to 10 (the
request is wrong), `SET_MISMATCH` at step 6 or 12 (a token's set never changes), `STATEMENT_EXPIRED` and
`STATEMENT_STALE` from final state (a statement never becomes fresh again), `DISCLOSE_NOT_SEALED` and `VERDICT_ZERO`.
These are the
refusals VS-11 keeps (`true` ones per slot, `VERDICT_ZERO` per `requestId`); a `false` code of steps 11 to 14 is answered
and not kept, except after a `202`: every outcome of acknowledged work is kept as VS-23 says, whatever its
`retryable`, on the clear and the sealed fetch routes alike (R12-2). **`404 UNKNOWN_REQUEST`** is one answer for an id
never seen, one past its retention and pending work a
restart lost (VS-21, VS-23): the error body with `code` `UNKNOWN_REQUEST` and no `retryable`; the same request sent
again is a repeat (VS-22).
What a client does with each answer is client side (pool spec [PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)).

An error answered before a request object exists (VS-20: the error body alone, no `retryable`) takes its code's value above. A
step-10 `eth_call` that the registry answers `UAVerifyGas` (a starved check, not a refused signature) is
`RPC_UNAVAILABLE`, never `SUBJECT_SIG_INVALID`.
A repeat of a key that arrives sealed under another `replySecret` is answered under that secret, in its own result row
(its own `resultId`, VS-12), within the store bounds of VS-36 and VS-38.

<a id="VS-12"></a>**VS-12 — The reply secret, one per recipient (C5).** A sealed request carries `replySecret`. The client
draws `replyMaster`, 32 bytes from its OS RNG, fresh per request; for each recipient `w` (the verifier, or each
member) the copy sealed to `w` carries only:

```text
replySecret(w) = HKDF-SHA256(ikm = replyMaster, salt = empty, info = "scaas/pqz-verify/reply/v1" ‖ w, L = 32)
resultId(w, enc) = keccak256("scaas/pqz-verify/result-id/v2" ‖ replySecret(w) ‖ w ‖ u8(enc) ‖ contentHash)
resultKey(w)   = HKDF-SHA256(ikm = replySecret(w), salt = empty, info = "scaas/pqz-verify/result/v1" ‖ w, L = 32)
sealed         = nonce (12 B, OS RNG at every seal) ‖ AES-256-GCM-SIV(resultKey(w), nonce, pt, aad = resultId(w, enc) ‖ be32(seq))
```

with `pt` the result in the request's encoding, length-prefixed and padded (VS-34), and its `resultId(w, enc)` that
encoding's (`enc` as VS-32: 1 JSON, 2 ABI), so a reader knows each row's decoder from the id it fetched, and one
`replyMaster` serves a request sent in both encodings (R3-5, R3-6). `contentHash` is the request's slot (VS-11), so two
slots never share
a result address (R19-2), and `seq` the row's sequence number (VS-34). `resultId(w)` elsewhere in this spec names
`resultId(w, enc)` for the request's encoding and slot. `w` is the 32-byte UA. AES-256-GCM-SIV
with a random nonce (as `ua-rs` `appkey.rs` already uses) tolerates a writer that writes twice. Only the client and `w` know
`replySecret(w)`: no member can derive another's `resultId` or `resultKey`, read the part another member wrote for this
client, write a forged refusal under its id, or block its row. The store sees `resultId(w)`, which links to nothing it
holds. The request objects sealed to two members differ in `replySecret` only. **What the secrets do not give:** they do
not keep the request from a member. Neither `pqzAuth` nor `PqzVerifyRequest` binds a reply secret, a requester or a
recipient, so a member that opens its copy holds the whole request and may send it again, under a `replyMaster` of its
own, to the other members, and get its own parts from them (VS-62 says what it can then land).

## 4. The verifier's descriptor and request key

<a id="VS-15"></a>**VS-15 — The descriptor (C3).** Each signer (a single verifier UA, or each `msig` member UA) publishes,
per chain, a typed record in the domain (`"SCaaS PqzVerifier"`, `"1"`, chain id, `verifyingContract` = the registry, salt
`chainUid`):

```text
PqzVerifierDescriptor(bytes32 verifier,bytes32 signer,uint16 memberIndex,uint64 keyVersion,bytes32 kemPkHash,uint64 validFrom,uint64 validUntil,uint32 validMaxSecs,uint32 requestMaxSecs,uint32 maxAssertionLen,bytes32 arweaveOwner,string[] endpoints,Store[] stores)Store(string kind,string url,uint8 retention)
```

signed by `signer` under `PURPOSE_PQZ_VERIFIER_DESCRIPTOR = keccak256("scaas.ua.purpose.pqz-verifier-descriptor.v1")`,
checked by `requireAuthorized(signer, PURPOSE_PQZ_VERIFIER_DESCRIPTOR, digest, sig)` by `eth_call`. Carried as JSON
`{descriptor: {…named fields…, kemPk: {scheme, mlkemEk, x25519}}, sig: UASig}`; `kemPkHash = keccak256(scheme ‖ mlkemEk ‖
x25519)`, CTR-UA-32's scheme 1 (1,601 B). For a single verifier `signer = verifier` and `memberIndex = 0`; for an `msig`,
`signer` is the member in slot `memberIndex` of `msigOf(verifier)`, enabled and accepted. `validMaxSecs` and `requestMaxSecs`
are its VS-4 caps. `maxAssertionLen` (D-V5, C19) is, for a `webauthn-p256` signer, the longest canonical encoded
assertion (the leaf `sig` bytes the registry's WebAuthn verifier takes) it signs a verdict or a part with; it never
publishes a verdict or part over it (it answers `VERIFIER_FAULT`, `503`, retryable, instead); for every other kind it is 0, the kind's fixed
length applying. `arweaveOwner` is the owner address of its Arweave upload key (zero without one; VS-44). `endpoints` are
its direct endpoints, `stores` the stores it polls and answers into (`kind` an adapter name, `url` its public address,
`retention` 1 deletable or 2 permanent, VS-39); credentials, and the names of the variables that hold them, never travel in
a descriptor. **Bounds** (checked before the signature, `DESCRIPTOR_INVALID`): the whole document read at most 160 KiB before any decoding (room for a 65,536 B assertion in hex and its framing;
R2-11), its JSON at most 16 KiB without its `sig` (a `webauthn-p256` signer's `sig` is bounded by its own
`maxAssertionLen` and the `UASig` decoder; R1-21); at most 8 endpoints
and 8 stores; each string at most 256 B; every URL `https://` with a host name; `validUntil − validFrom ≤` 30 days;
`maxAssertionLen` at most 65,536 and non-zero only where `signer`'s kind, read from the registry, is
`webauthn-p256`; the `sig` by the bounded `UASig` decoder.

<a id="VS-16"></a>**VS-16 — Where descriptors come from; rollback, revocation, ties.** Any channel: `GET /v1/descriptor` on an
endpoint, release data or a chain profile's service list ([NET-ALL-24](../../decisions.md#net-all-24--chain-profile-carries-chain_uid-and-the-dex-list)
Change); not a store row (C12). Each is self-authenticating; a client never trusts one for its channel. The token names the
verifier on chain; the descriptor only says how to reach it. **The version in
use** is the highest whose `validFrom ≤ now < validUntil`; a higher version whose `validFrom` is still ahead is stored, not
used, and supersedes nothing until its `validFrom`, so a signer rotates without a gap by publishing the next version ahead
of time. **Revocation** is a higher version: a leaked request key is replaced by publishing the next version with
`validFrom` now, and the verifier opens envelopes sealed to a superseded version only for `rotation_grace_secs` (default
900, at least `request_max_secs` plus a poll), counted from the newer version's `validFrom`, or from its publication when
that is later; then it skips them unread (VS-18 step 1). How a client stores and selects descriptors is client side
(pool spec [PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)).

<a id="VS-17"></a>**VS-17 — The request key is the verifier's own.** A KEM key used for nothing else: never a CTR-UA-32 chat
key, never an opening KEM key, never a holder's key, never the verdict signing key or derived from it. Either drawn fresh by
the operator per `keyVersion`, or derived from **`request_key_root`**, a dedicated 32-byte secret of the verifier process
from its OS RNG (named in its configuration by file or variable, never the UA's wallet seed, never a seed that also holds
signing keys; an HSM-held signing key has none to offer anyway): `seed = HKDF-SHA256(ikm = request_key_root, salt =
"scaas.ua.kem.v1", info = "scaas.kem.pqz-verifier-request.1" ‖ signer ‖ chainUid(32) ‖ be64(keyVersion), L = 96)`, the key
pair from the seed as K3-6b's opening key. It lives in the verifier's own infrastructure beside its process, never in a store
or a store function. Rotation is a new `keyVersion`; an old version stays usable for the grace of VS-16. Only a freshly drawn
key can be erased: a derived one is re-derived from the root at will (derivation is for restore, at the price of no forward
secrecy), so an operator that wants an old version's envelopes unreadable after a leak of its process draws each version
fresh and erases it after the grace.

## 5. The checks and the refusals

<a id="VS-18"></a>**VS-18 — Every field checked against the chain, cheapest first, the proof last.** In order; the first
failure answers its code:

| # | Check | Refusal |
|---|---|---|
| 1 | (every sealed row, from a store or on the direct transport) the header names this signer and a key version it holds and has not superseded past the grace (VS-16), length within the bound, `expiresAt` in range and a multiple of 60 | store: skipped, unread; direct: `ENVELOPE_REJECTED` |
| 2 | (every sealed row) open under the header as AAD; the plaintext's length is a bucket (VS-33); the sealed `chainId`, `chainUid`, `expiresAt` and encoding equal the header's | store: dropped, nothing written (VS-35); direct: `ENVELOPE_REJECTED` |
| 3 | length, depth, named fields, encoding (VS-5, VS-7) | `BODY_TOO_LARGE`, `JSON_TOO_DEEP`, `BAD_REQUEST`, `BAD_ENCODING` |
| 4 | `expiresAt`, `verdictValidUntil` against the local clock (VS-4) | `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`, `VALID_UNTIL_RANGE` |
| 5 | `family`, `chainId`, `chainUid`, `registry` equal a served row (VS-19) | `FAMILY_NOT_SERVED`, `CHAIN_MISMATCH`, `FOREIGN_CHAIN_UID`, `FOREIGN_REGISTRY` |
| 6 | `release` listed with `set`; `set`, `proofSystemId`, `op.class` served; a `disclose` request arrived sealed (C9; R11-3) | `UNKNOWN_RELEASE`, `SET_MISMATCH`, `PROOF_SYSTEM`, `OP_NOT_SERVED`, `DISCLOSE_NOT_SEALED` |
| 7 | by the op's header (D-V2, pool PQP-40, PQP-62), no RPC: the debits (ops 1, 2, 7; the pool's step 1): the 640-byte header, word 32 = `proofSystemId`, words 64, 96, 128 and 512 = `chainId`, `token`, `registry`, `chainUid` (so step 10's domain is built from checked values); a disclosure (`PqzCore._discHead`): word 32 = `proofSystemId`, words 64, 96, 128, 160 = `chainId`, `chainUid`, `token`, `registry`; ops 8–14: PQP-40's 192-byte header, word 32 = `proofSystemId`, words 64, 96, 128 = `chainId`, `token`, `chainUid` (no registry word: the registry is the served row's, step 12 checks the token names it); the length one of the set's for the op and its `opTag` (word 0); proof length | `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`, `STATEMENT_HEADER`, `PROOF_TOO_LARGE` |
| 8 | the field VS-3 names for the class is the one present; `subject` is the class's party where the request names it, no RPC: a debit's statement word 160 (`fromUA`); for ops 8–14 the entry's struct decoded from `op.args` (C23), whose `hashStruct` must equal the context word (word 160), then a ragequit's `r.depositor`, a `poolNoteOut`'s struct `relayer` or, where the struct names one, its `recipient`; a party that comes from state (step 2's depositor, step B's and the link's recipient) is compared at step 10 | `BAD_REQUEST`, `STATEMENT_HEADER`, `SUBJECT_MISMATCH` |
| 9 | the subject's quota, read and not charged: a pre-filter only (VS-24) | `SUBJECT_THROTTLED` |
| 10 | **pin one block** (ARCH-POS-15, `rpc_policy`); every later read is at it; where the subject comes from state it is read there first and compared before the authentication (D-V4): a disclosure's owner, step 2's depositor (`poolDeposit(n.depositNo)`), step B's recipient (`poolStepA(nf)`), the link's (the nullifier record); a record that is absent there (the parent not landed) is `POOL_RECORD_MISSING`, before any comparison (R13-3); then the authentication of VS-3 at that block (for `pqzAuth` the op byte from `op.entry`) | `POOL_RECORD_MISSING`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` |
| 11 | freshness: the expiry at or above the pinned block, by entry (D-V2): a debit's statement `validUntilBlock` (word 416), for ops 8–14 the struct's `validUntilBlock` (bound through the context word, step 8); a debit's `sendCounter` (word 352) not below its account's (`pqzAccount`); for ops 8–14 the entry's consumed state at the pinned block (pool PQP-42's views: step 2's deposit record present and still pending, `poolDeposit(n.depositNo)`; an entry spending a nullifier, the withdraws, step A and the ragequit, that nullifier unspent, `poolNullifier(nf)`; step B its step-A record present and not yet completed, `poolStepA(nf)`; the link its record present with `linked == false`, `poolLink(nf)`, pool PQP-29), a consumed one `STATEMENT_STALE` and an absent record (its parent not landed) `POOL_RECORD_MISSING`, before any charge (VS-63; R11-5, R12-4); then the subject quota is checked and charged in one atomic step, once per new `requestId` (a `poolNoteOut` or `poolRagequit` request: after step 15 instead, VS-24) | `STATEMENT_EXPIRED`, `STATEMENT_STALE`, `POOL_RECORD_MISSING`, `SUBJECT_THROTTLED` |
| 12 | the token is a proxy of `release` whose `ChainEnv` names the pinned registry and `chainUid`; `pqzSet()` = `setDigest`; `OFFCHAIN`; for a pool entry of VS-3's map (step 1 included, chosen by `op.entry`, never by class) its pool enabled (`poolConfig()`, pool PQP-62); names `verifier` (this one, or the `msig` of which this signer is the member); the epoch; the token's stored `pqzVerifierShape` equal to the verifier's shape recomputed at that block (`PqzCore.verifierShape`, VS-54: an `msig` member changed elsewhere in its group freezes the token; R11-4); the fee by entry (VS-25) | `NOT_A_TOKEN`, `RELEASE_MISMATCH`, `SET_MISMATCH`, `NOT_OFFCHAIN`, `POOL_DISABLED`, `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`, `VERIFIER_SHAPE_CHANGED`, `FEE_WORD_MISMATCH` |
| 13 | the token's statement view on `op` (for a pool entry the exact call of VS-3's map) rebuilds `statement` exactly | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 14 | every key the statement names passes CTR-PQZ-30 on its scoped record at the token's scope (for the pool: the recipient's `pk_R`, the depositor's `pk_D`, the auditor's `pk_a`); the sink key `pk_pool`, op 1's sink leg (step 1) and op 8's, is recomputed from the token's sink seed (pool PQP-5, PQP-62), never read from a registry record or a proof of possession, and a statement naming another is refused | today's `KEY_*`, `POP_*` codes; `KEY_SINK_MISMATCH` |
| 15 | `pqz-offchain` answers `…01` | `VERDICT_ZERO` |

Then it signs (§3, §8). The codes in today's service keep their meaning; new: `FAMILY_NOT_SERVED`, `SET_MISMATCH`,
`RELEASE_MISMATCH`, `OP_NOT_SERVED`, `PROOF_TOO_LARGE`, `BAD_ENCODING`, `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`,
`VALID_UNTIL_RANGE`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `SUBJECT_THROTTLED`, `STATEMENT_HEADER`,
`STATEMENT_EXPIRED`, `STATEMENT_STALE`, `UNKNOWN_REQUEST` (VS-21), `ENVELOPE_REJECTED` (VS-35), `POOL_DISABLED`,
`KEY_SINK_MISMATCH` (C22), `RESULT_TOO_LARGE` (VS-34), `DISCLOSE_NOT_SEALED` (R11-3), `VERIFIER_SHAPE_CHANGED` (R11-4),
`POOL_RECORD_MISSING` (R12-4), `SLOT_LIMIT` and `DESTINATION_LIMIT` (R19).
A disclosure statement has no `validUntilBlock` or
`sendCounter`: step 11 checks nothing there but charges the quota. Every signed digest is built from the verifier's pinned
values and the chain's answers, never from the request (today's Fable C-1 rule).

<a id="VS-19"></a>**VS-19 — The configuration is a filter.** The service's configuration lists what it serves; anything else
is refused at steps 5 to 7, before any RPC:

```toml
# one served chain per process, as today; a deployment runs one process per chain
family = "evm"
chain_id = 22779
chain_uid = "0x…"
registry = "0x…"
registry_generation = 1
ops = ["transfer", "burn", "refresh", "unwrap", "disclose"]   # pool classes when their relations are served
request_max_secs = 600
valid_max_secs = 3600
subject_per_minute = 30
checks_per_request_minute = 8     # VS-11
rotation_grace_secs = 900          # VS-16
request_key_root_file = "…"        # VS-17, a path; never the secret itself
forwarders = []                    # VS-24: addresses of forwarding hosts, rated apart
[releases]
"0x…" = { set = "n2304-kmax4096" }   # gas-8037's release or later: PqzAuth with proofHash (VS-3)
[[stores]]                         # VS-31; none: direct only
kind = "http"
url = "https://mailbox.example.org"
retention = "deletable"
token_env = "PQZV_MAILBOX_TOKEN"   # the name of the variable holding its credential
```

A served set fixes its proof systems (the set's PQZL id, `PQZL_SPLIT_ID` for opening tokens, the pool's PQZH ids when
served). The signer's descriptor (VS-15) is the public face of this configuration; nothing in it is a secret.

## 6. Transport 1: direct

<a id="VS-20"></a>**VS-20 — Endpoints.** On the service's listener, beside the BUILT probe:

| Route | Body / answer |
|---|---|
| `POST /v1/pqz-verify` | the request (VS-1, unsealed, without `replySecret`; JSON or ABI by `Content-Type`) → `200` the result (VS-10) when it is ready within `sync_wait_ms` (default 2,000), else `202 {requestId, contentHash, status: "pending"}` (the slot, VS-11), sent only once step 10 passed and the run took its place in VS-11's allowance: every refusal up to there is answered in the `POST` itself, so every acknowledged attempt has a retrievable outcome (R4-2, R4-3); the same gate holds for a sealed request's `202` and for a repeat, which joins pending work (VS-22) only after its own step 10 (R5-5); or a sealed request row (VS-32) → `200` its sealed result row (VS-34), `202 {status: "pending"}` with no id in clear, or `400 ENVELOPE_REJECTED` (steps 1-2, VS-35) |
| `GET /v1/pqz-verify/{requestId}` | query `contentHash` (required: VS-11's slot; the `202` names it, and a caller computes it from its own request); → `200` the slot's verdict (a member: its part), `202 pending` while its work runs, its kept refusal object (VS-11) with its status, or `404 UNKNOWN_REQUEST`; also after `expiresAt`, within VS-23's retention; a `disclose` result is never served here (it is kept only under its `resultId`, sealed): this route answers `404 UNKNOWN_REQUEST` for its slot, as for an unknown one (C9; R1-19) |
| `GET /v1/pqz-verify/sealed/{resultId}` | → `200` the sealed result row(s) of a sealed request, `202 pending`, or `404 UNKNOWN_REQUEST` |
| `GET /v1/descriptor` | the signer's current descriptors (VS-15) |
| `GET /v1/health` | `{status, chainId, chainUid, registry, verifier, signer}`; no secret, no endpoint URL; queue figures only on the operator's own listener |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `POST /v1/pqz-verdict` | BUILT, kept (C6; owner 2026-12-01, R11-2): its body `{token, chainId, op, statement, proof, pqzVerifierEpoch}` gains VS-1's `subject`, `pqzAuth`, `poolAuth`, `requestSig`, `verdictValidUntil` and `expiresAt` as optional named fields; a request is admitted only by VS-18 with VS-3's authentication, VS-24's quotas and VS-11's slots, as on `/v1/pqz-verify` (one of those fields missing or not the class's: `BAD_REQUEST`); every disclosure (`verifyTransferAmount`, `op.class` `disclose`) is refused `DISCLOSE_NOT_SEALED` (C9: sealed only, and this route is clear JSON); the fields VS-1 needs and the old body lacks are filled by the service, never by the caller (R12-6, R13-1): before any RPC, `family`, `chainUid` and `registry` from the served row, `op.class` from `op.entry` by VS-3's map (an entry outside it `OP_NOT_SERVED`; `mtxUnshield` is `refresh` when `op.amount` and `op.recipient` are zero and `burn` otherwise, the statement's `opTag` checked to agree at step 7; R14-1), `proofSystemId` from the statement's word 32 and `verifier` the signer's own UA (a single-key signer is its verifier), so steps 3 to 9 run before the pinned block as on `/v1/pqz-verify` (a wrong `chainId` is `CHAIN_MISMATCH` with zero RPC reads), step 6 without its release and set part; after step 10 (so no read precedes the authentication beyond VS-61's) `release` the token proxy's target at the pinned block (listed, else `UNKNOWN_RELEASE`), `set` that release's configured set (step 6's remaining part), `setDigest` the token's `pqzSet()`, and `verifierFee` by entry as VS-25 says: `pqzVerifyConfig().verifierFee` for a debit (ops 1, 2, 7, the pool's step 1), `0` for ops 8–14 (R13-2); steps 11 to 15 then run as for `/v1/pqz-verify`, the slot's `contentHash` computed over the filled request, so a legacy
and a current form of one debit share one slot (R18-5); those filling reads (the proxy target, the release's set,
`pqzSet()`, `pqzVerifyConfig()`) run before slot admission and count against the authenticated run's allowance
(VS-11's `checks_per_request_minute`), so at the cap a legacy repeat is recognised and new content refused
`SLOT_LIMIT` after them with no further work (R19-3); its answer keeps the route's shape `{pqzVerdict, pqzVerdictSig}`
or the error body (VS-10), so only a single-key signer serves it (an `msig` member, whose outcome is a part, answers
`OP_NOT_SERVED`; R12-6). **Build item:** its callers (`scaas-rpc`, the node) move to `/v1/pqz-verify` |

A refusal of a decoded request is the refusal result object (VS-10) as the body, its HTTP status mirroring its code; an error
before a request exists (`BODY_TOO_LARGE` 413, `BODY_TIMEOUT` 408, `JSON_TOO_DEEP`, `BAD_REQUEST`, `BAD_ENCODING` 400,
`RATE_LIMITED` 429, `ENVELOPE_REJECTED` 400) is the error body alone (VS-10). Statuses as today: `RATE_LIMITED`,
`SUBJECT_THROTTLED` 429; `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL` 503; every other refusal 422. **A
`disclose` request is always sent sealed** (C9), on this transport too, and its result comes back only sealed under its
`replySecret`: its amount is never on chain, and a verdict's `statementHash` would let whoever terminates TLS test guessed
amounts. A debit or pool request may be sent either way.

<a id="VS-21"></a>**VS-21 — Fetch by id needs no authentication.** `requestId` is known before inclusion only to whoever
holds the statement and the proof, and after inclusion the verdict is in public calldata anyway; a `resultId` is known only
to the client and the writer. A fetch of an unknown id is `404 UNKNOWN_REQUEST`, the same answer for an id never seen and one
past its retention (VS-23); a request past `expiresAt` takes no new work (VS-4) but its kept results are still fetched
(D-V9).

<a id="VS-22"></a>**VS-22 — Idempotency.** A `POST` repeat is answered by VS-11 with no second proof check. **A request
joins pending work only in its own slot** (VS-11; D-V11, node review ALL-23; R13-5, R14-3, R18): once it passed its own
steps 1 to 10, a request whose `(requestId, contentHash)` names a slot with work in flight joins it and gets `202
pending` (a clear one with that `contentHash`; a sealed one with neither identifier, VS-7; R18-4), its own `expiresAt`
kept for VS-23's retention; a request of other content runs in its
own slot (steps 11 to 14 at its own pinned block, the proof check's answer shared), and no slot's outcome is ever another
slot's answer, whichever finishes last. **A slot keeps each joiner's encoding** and, for a sealed one, its reply address
(`replySecret`, `resultId(w, enc)`), at most four distinct reply destinations per slot (R18-2, R19): a sealed request
naming a fifth is refused `DESTINATION_LIMIT` (direct: in its `POST`; on a store: dropped unanswered, as no row may be
written for it) with no work, and a destination already kept is reused without counting; on completion it writes each
joiner's outcome in that joiner's encoding, sharing the
proof check, so a `RESULT_TOO_LARGE` in one encoding never stands for another joiner's (R12-5). Two
endpoints of one verifier share no state; a client that fails over may make a second endpoint verify again (harmless).

<a id="VS-23"></a>**VS-23 — Storage and retention.** A pending request and a retryable refusal are kept until the latest
`expiresAt` among the requests joined to its slot (VS-22; R6-3), so a joined caller's `GET` answers `202` while the work
runs and then its outcome; a
verdict, a member's part and `VERDICT_ZERO` until `max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400;
D-V9), so a part signed before `expiresAt` and fetched after it is still served; then they are deleted (a result the token
refuses for ever, of a lower epoch, may go first, VS-11). Work started
before `expiresAt` finishes and is kept so (a signer publishes a part it signed in time): **acknowledged work**
(a `202` was answered for it) stays pending until it completes, whatever the joined expiries, and the outcome it
produces is kept at least 600 s after it is written (a retryable refusal too), so every `202` leads to a fetchable
outcome (R11-6). The service's own store is the operator's choice (memory or a local database); a restart may lose
pending requests
(a client sends the request again). The signing log (token, `statementHash`, `proofHash`, `validUntil`, writer), as today, is the
operator's audit record, kept for the operator's period.

<a id="VS-24"></a>**VS-24 — Bounds.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a queue place, the
per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. Added: the expiry window and the **subject
quota** (`subject_per_minute`): read before the authentication (step 9), so a subject over its quota costs no `eth_call`;
**checked and charged in one atomic step** (a counter increment that refuses above the quota, `SUBJECT_THROTTLED`) only
after the authentication passed and the statement is fresh (step 11), once per new `requestId`. Requests in flight are
counted from that step, so a burst of concurrent requests of one subject passes its quota by none; step 9's read is a
cheap pre-filter, never the bound. Another key of a known `requestId` reruns the chain reads only, within VS-11's
`checks_per_request_minute`. Since every authentication binds the proof (VS-6), a party that received the request cannot make
a new `requestId` of it (a ragequit excepted, below), so nobody but the subject's own valid signature over a live
statement and its proof moves its
counter: neither a junk signature naming it nor a replay of a landed op (stale at step 11). **A withdraw's subject signs for
others** (VS-3: a relayer signs the request of whichever client gives it a withdraw), so for `poolNoteOut` the quota is
charged after step 15 passed, not at step 11: a junk proof then charges no one, and a request that passed is answered
even when the charge brings the counter over the quota (the overrun is at most the verification concurrency); its cost is
bounded by the per-address rate, `forwarders`' rate (hosts that forward many clients' requests, listed in VS-19 and
rated apart from one client address), the queue and the concurrency cap (C17). A rate on an
unauthenticated route is a guard against floods, never an authorization. **A ragequit's `poolAuth` binds `r` and
`proofHash`, not the whole statement** (pool §6): a statement body edited outside `r` passes step 10 under the same
signature and differs only at step 13, and a hidden payout's ciphertext fields come from `out`, so a statement can
match step 13 and still fail the signed proof at step 15: for `poolRagequit` the quota is charged only after step 15
passed (R12-1), and VS-11's `checks_per_request_minute` counts its runs per `poolAuth` digest, not per `requestId`: edited
bodies under one signature share one allowance and charge nothing (R11-1).

<a id="VS-25"></a>**VS-25 — The verifier fee's place.** The fee is paid on chain by the token from the statement's fee word
(CTR-PQZ-36), never by this service: no request carries a payment, no endpoint charges. The request's `verifierFee` exists
for the early `FEE_WORD_MISMATCH`, split by entry (D-V3, pool PQP-61, PQP-62): for a debit (ops 1, 2, 7; the pool's
step 1) it must equal the token's configured verifier fee (`pqzVerifyConfig().verifierFee`), the one component of the
statement's fee word the request names; the whole word (its other components: the beneficiary fee, op 7's decoy fee
`M · d`, `PqzCore._common`) is checked only by step 13's rebuild, so a step 1 with a beneficiary fee of 3 and a verifier
fee of 2 carries the word 5 and the wire `2`; for a disclosure and ops 8–14, whose statements have no fee word, it must
be `0` whatever the token's configured fee, else `FEE_WORD_MISMATCH` (R1-5, R2-3). A verifier paid for pool proofs is paid off
chain by whoever requests (pool PQP-61). A verifier whose fee is 0 serves the same.

<a id="VS-26"></a>**VS-26 — Outside this spec.** Client side: pool spec
[PQP-97](2026-11-30-pqz-anonymity-pool.md#PQP-97) (moved 2026-12-01, ARCH-POS-35).

## 7. Transport 2: an external store

<a id="VS-30"></a>**VS-30 — The store is a mailbox, an option.** It keeps request rows until they expire and result rows
until they expire, lists rows by recipient, and nothing else: not a ledger, no ordering guarantee, no authority. A
deployment and a client each choose a list of stores (or none: direct only). No backend is mandatory and core code names
none; an adapter is named by its protocol (`http`, `postgrest`, `arweave`, …) in configuration.

<a id="VS-31"></a>**VS-31 — The store list.** Client and verifier configuration: `[[stores]] kind = "<adapter>"` plus that
adapter's named fields (URLs, `retention`, and the names of environment variables or files holding credentials, never a
secret in the file). **Where a writer answers:**

| Result | The request row's own store | The `arweave` stores its descriptor lists |
|---|---|---|
| a verdict or a part (after step 15) of a debit or pool request | yes | yes |
| a verdict or a part of a `disclose` request | yes (always deletable, VS-39) | **never**: its `statementHash` would let a later holder of a leaked `replySecret` or `replyMaster` test guessed amounts for ever (owner: a disclosure never in a permanent store) |
| a refusal after the authentication (steps 11 to 15, and after step 15 `RESULT_TOO_LARGE` or `VERIFIER_FAULT`, R11-7) | yes, where that store is deletable, as a new row with the next `seq`, never a replacement; at most seven refusal rows per writer and `resultId`, a signed verdict or part winning over every refusal (VS-34; R1-12, R18-3, R19-1) | never |
| a refusal before the authentication (steps 3 to 10) | **never, in no store** | never |

A refusal before the authentication follows from fields anyone can set, so writing it would let a flooder buy permanent or
paid rows with junk envelopes. Which stores a client puts into and reads from is client side (pool spec
[PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96)). A verifier polls every
store in its list. A store's answer is never mixed into another's: rows are bytes, checked by their reader.

<a id="VS-32"></a>**VS-32 — The request row.** A clear header and a sealed body:

```json
{ "kind": "request", "v": 1, "recipient": "0x…", "recipientKeyVersion": "3", "enc": 1,
  "chainId": 22779, "chainUid": "0x…", "expiresAt": "1800000240", "sealed": "0x…" }
```

`sealed` is the wire form (`Sealed::to_wire`: `version ‖ scheme ‖ mlkemCt ‖ x25519Eph ‖ ciphertext`) of `ua-rs seal(kemPk of
recipient@recipientKeyVersion, purpose = "scaas/pqz-verify-request/v1", aad, pt)`, the BUILT seal (ML-KEM-1024 + X25519,
HKDF-SHA256, AES-256-GCM, a fresh key per seal), with `pt` the request for this recipient (VS-1, with its `replySecret`) in
the encoding `enc` names (1 JSON, 2 ABI), framed and padded by VS-33, and

```text
aad = keccak256(abi.encode(bytes32 keccak256("scaas/pqz-verify-request-header/v1"), uint8 v, bytes32 recipient,
      uint64 recipientKeyVersion, uint8 enc, uint256 chainId, bytes32 chainUid, uint64 expiresAt))
```

(the header's decimal strings are the `uint64` values). The seal's overhead is 2 + 1,568 + 32 + 16 = 1,618 B. The row's id is
`envelopeId = keccak256(sealed)` (C4). Each recipient gets its own seal, hence its own `envelopeId`. The header's `expiresAt`
equals the sealed one and is a multiple of 60 (VS-4), so it tells a reader the minute, not the client's clock.

<a id="VS-33"></a>**VS-33 — Padding.** `pt = be32(len(body)) ‖ body ‖ 0x00…` up to the next bucket of {256 KiB, 512 KiB,
1 MiB − 64}; the opener drops (as VS-35) a plaintext whose length is not one of the buckets, a `len` beyond the bucket
and non-zero padding, and decodes
exactly `len` bytes, whatever the encoding and its last byte. A PQZL request falls in the 256 KiB or 512 KiB bucket, a PQZH
one in the 512 KiB (binary) or 1 MiB (JSON) bucket [estimate, VS-5]; the bucket and `enc` tell the store the encoding and
roughly the proof system. A client may pad every request to the largest bucket to hide them, at a bandwidth cost.

<a id="VS-34"></a>**VS-34 — The result row.**

```json
{ "kind": "result", "v": 1, "resultId": "0x…", "writer": "0x…", "seq": 0, "expiresAt": "1800090000", "sealed": "0x…" }
```

`resultId` and `sealed` by VS-12, with `pt = be32(len(body)) ‖ body ‖ 0x00…` padded to 16 KiB (a verdict or part of every
CTR-PQZ-28 kind, a refusal; an ML-DSA-65 part in JSON is ≈ 7.6 KB [estimate]), or to 64 KiB for a larger one (a WebAuthn
assertion with long client data); nothing larger is written or read. `expiresAt` is the writer's write time plus
`result_keep_secs` plus its `valid_max_secs`, rounded up to the hour: independent of `verdictValidUntil` and the request's
expiry, so a public result row does not link to the landed op by its expiry, and never before VS-23's
`max(verdictValidUntil, expiresAt) + result_keep_secs` (both expiries are at most the write time plus `valid_max_secs`;
R1-18). `writer`, `expiresAt` and `v` are unauthenticated hints: a store may change
them, and the reader trusts only what opens and verifies (the writer is bound inside by `resultKey(w)` and the signature).
`writer` is in clear so that a store can refuse a row whose writer is not the credential's owner (VS-37). **Rows are
append-only** (owner 2026-12-01, R19-1): `seq` (`uint32`) starts at 0 and grows by one with each row a writer puts
under one `resultId`, bound in the seal's AAD (VS-12), so a store cannot reorder or relabel rows; a newer outcome of
the slot is a new row, never a replacement; a reader opens every row of that writer under the id and takes a signed
verdict or part if any opens and verifies, whatever its `seq`, else the refusal with the highest `seq`. At most eight
rows per writer and `resultId` (VS-36); a writer puts at most seven refusal rows there, so the eighth stays free for a
signed verdict or part, and writes no further refusal once seven are stored. The same 64 KiB bound holds for a result on the
direct transport, framed or not (`be32(len(body)) ‖ body`, the body in the asked encoding): a writer whose result would
exceed it answers the refusal `RESULT_TOO_LARGE` (`422`, `retryable: true`: the same request asked in the other
encoding may fit) and signs nothing for that encoding (C21).

How a client sizes a request and a result against a path before it counts a signer is client side: pool spec
[PQP-98](2026-11-30-pqz-anonymity-pool.md#PQP-98).

<a id="VS-35"></a>**VS-35 — An envelope that does not open is dropped.** No refusal is written for it (there is no reply
secret to write under) and nothing about it is signalled: ARCH-POS-13's Change on the KEM holds (the sender already knows
whether its envelope is well formed). On the direct transport a sealed row that fails step 1 or 2 is answered
`400 ENVELOPE_REJECTED`, the error body (VS-10), the same answer for every cause, which the Change of 2026-11-13 allows for the
same reason. **The reply boundary** (R11-9): a refusal can be sealed only once the opened plaintext decodes (step 3) to
a request
with a non-zero `replySecret`, a statement and a proof, so that `requestId` and `resultId(w, enc)` exist; a plaintext
that opens and fails step 3 is treated as one that does not open (dropped on a store; `400 ENVELOPE_REJECTED`
direct). An envelope past that boundary that fails a later check gets a refusal result (VS-10), written to a store only as
VS-31's table says (never before the authentication).

<a id="VS-36"></a>**VS-36 — The adapter interface.** Every backend implements, over its own protocol:

```text
put(row) -> Ok(id) | Refused(code)          request: id = envelopeId; result: id = resultId; the store keeps exactly the bytes
get(kind, id, writer?) -> [row]             a request: 0 or 1 row; a result: at most 8 rows of that writer under that id
list(recipient, page?) -> (headers, page?)  every unexpired request header addressed to recipient, at most 256 per page;
                                            `page` a stateless cursor after the last header; a poll reads at most poll_pages_max pages (VS-38)
remove(kind, id) -> Ok | NotSupported       a store that cannot delete answers NotSupported; expiry is then its own
retention() -> deletable | permanent        declared by the adapter's configuration before any put (VS-39)
```

Bounds an adapter enforces on `put`: the decoded `sealed` bytes of a request row within the largest bucket plus 1,618 B
and its header within 512 B, of a result row within 64 KiB + 28 B; the outer body read before any decoding within
`2 · sealed bound + 1 KiB` in JSON (hex doubles the bytes) and `sealed bound + 1 KiB` in ABI (R1-13); `now < expiresAt ≤ now + store_max_secs` (default 93,600 s, at least
`result_keep_secs` + `valid_max_secs` + 3,600, so every result row fits); at most 8 result rows per (`writer`,
`resultId`), so one writer's rows never take another's room (R11-12, R19-1), each `seq` stored once; the backend's own
rate limits;
a request row's id must equal `keccak256(sealed)` where the backend can compute it; refusals `ROW_TOO_LARGE`, `ROW_EXPIRY`,
`ROW_LIMIT`, `ROW_ID`, `STORE_RATE_LIMITED`, `STORE_UNAUTHORIZED`, `WRITER_MISMATCH`. A `list` returns headers only; a
verifier `get`s each body it chooses to open (VS-38). Every reader applies the same size bounds before it decodes a row it
fetched, whatever the store claims.

<a id="VS-37"></a>**VS-37 — Who may write, read and remove what.** Where the backend has credentials:

| Row | `put` | `list` / `get` | `remove` |
|---|---|---|---|
| request | anyone, under the store's rate limits (the verifier authenticates the request inside, VS-3) | its recipient's credential only | its recipient's credential only; the client never removes (expiry does) |
| result | only its `writer`, by the writer's credential (`writer` must be the credential's owner, else `WRITER_MISMATCH`) | anyone holding the `resultId` and naming the writer | its writer's credential only |

A store that cannot authenticate (a public one: Arweave, a chain) keeps any row from anyone and lets anyone list and read;
its readers discard what does not open and verify, and VS-41 says what everyone sees there. **The store's rules are a second
guard, never the only one:** every reader verifies every row's content against the chain (§3). Supabase's row-level security
is one such guard, with policies that let an `anon` role insert request rows only, each verifier's role list and remove only
rows addressed to it and insert result rows naming itself; the service-role key, which bypasses those policies, stays with
the store's operator and never in a verifier or a client.

<a id="VS-38"></a>**VS-38 — Polling, notification, the cost of a flood.** A verifier lists `list(recipient)` every `poll_ms`
(default 2,000) per store and skips unread every header whose `expiresAt` is past or beyond `now + request_max_secs`
(VS-18 step 1, checked on the
header before any body is chosen), and keeps every `envelopeId` it has fetched until the earlier of that row's
`expiresAt` and the fetch time plus `request_max_secs` + 60 s (a small set, whatever the store reports; R11-14), skipping
those. Per poll and per store it fetches at most `poll_rows_max`
bodies (default 32) and `poll_bytes_max` bytes (default 32 MiB), chosen at random among the unseen headers of the pages it
read, not in the store's order, so a flood ahead of an honest row only lowers its chance per poll. **Listing cost:** a poll
reads at most `poll_pages_max` pages (default 8, 2,048 headers), continuing the previous poll's listing from its cursor
(VS-42's stateless
`page`, which never expires) and starting again from the first page only when the listing ended, so every page is
reached over successive polls whatever the poll interval (R11-13) and a flood of N junk rows costs a verifier at most 8
page reads per poll and store, with an
honest row reached within ⌈N / 2,048⌉ polls. The Arweave adapter lists only items of the blocks that can still hold an
unexpired request row (a block-height floor at `now − request_max_secs` less one block interval), never the whole history
of the recipient tag. Requests that came through a
store draw on a chain-read budget of their own (`store_reads_per_minute`, default 120 requests reaching step 10), apart from
the direct path's. A backend's push (a realtime feed, a WebSocket, a Durable Object) may wake a poller early; it is a hint,
always followed by `list` / `get`, and never carries a body that is trusted.

<a id="VS-39"></a>**VS-39 — Expiry, deletion and retention.** Rows carry `expiresAt`; a store that can delete removes them
after it (a scheduled delete, a TTL, a lifecycle rule), and a reader ignores a row past its `expiresAt` whatever the store
returns; the recipient and the writer also call `remove` on what they have used, where supported. Every store entry of a
configuration declares `retention`, before any put: `deletable` or `permanent`. Defaults by adapter: `http`, `postgrest`
deletable; `arweave` and `evm-chain` on a mainnet permanent; a public testnet store that resets or prunes (the ar.io
sandbox, a testnet chain) deletable (owner 2026-11-30). A permanent store keeps sealed rows for ever: allowed for the rows a
deployment and a client accept that for (owner Q6), **never for a `disclose` request**: an adapter whose `retention()`
is permanent refuses a row its caller marks as a
disclosure. That mark is outside the seal, so the verifier enforces the rule itself: a `disclose` request it opens from
a store whose `retention` is permanent is dropped unanswered, as an envelope that does not open (VS-35; R11-3). **A
disclosure's result** follows its request: it is written only to the request row's own (deletable) store or
returned on the direct transport, never to a permanent store.

<a id="VS-40"></a>**VS-40 — Backends.** The research note §5 compares them by every criterion. This spec fixes what each
must satisfy when used:

| Backend (adapter) | Request rows | Result rows | Conditions |
|---|---|---|---|
| a self-hosted mailbox (`http`) | yes | yes | the HTTP mailbox API of VS-42; whoever hosts it states it in its own spec |
| Cloudflare (`http`, a Worker implementing VS-42) | yes | yes | VS-43 (owner Q4: specified first) |
| Supabase (`postgrest`) | yes | yes | tables `request_rows`, `result_rows` with the header columns and `sealed`; indexes on `(recipient, expiresAt, envelopeId)` and `(writer, resultId)`; RLS as VS-37; a scheduled delete; no key and no function that opens or signs (later in detail) |
| Arweave (`arweave`) | an option, never `disclose` | yes | VS-44 (owner Q6, Q8); permanent on mainnet, so a request kept there rests on the hybrid KEM for ever (an accepted cost of that option) |
| a chain, mainnet or testnet (`evm-chain`) | an option, never `disclose` on a mainnet | possible | calldata, events or blobs, never contract state; public, and permanent for calldata and events on a mainnet; a 400 KB request does not fit one transaction under the EIP-7976 floor and 2^24 (research §5) |
| a DHT, IPFS with pinning, a PqChat public topic | later | later | public to whoever has the key; a topic is permanent contract state and unencrypted by design (CTR-CHAT-15), so only sealed rows could go there |

Testnet variants (Arweave, a chain, a public topic) may hold this temporary data (owner 2026-11-30): free or faucet gas, no
availability or retention guarantee, a reset as a natural expiry, and the data public while it exists; requests stay sealed
there as everywhere, and such a store is deletable for VS-39.

<a id="VS-41"></a>**VS-41 — What a store sees.** Per request row: the recipient (hence the verifier and, for a verifier of
one token, that token), its key version, the encoding, the chain, the expiry minute, the bucket and the arrival time; per
result row: the writer, the expiry hour and the time. It never sees a token, a subject, a `requestId`, a statement, a proof,
a verdict or a refusal. It can withhold, delay, reorder, drop and replay rows; it cannot forge, alter or open one. **On a
public backend** (no credentials, VS-37) everyone sees the same and may fetch every sealed body: the request rows' traffic
pattern per recipient becomes public, and a request row there can be deleted by nobody, hidden by a gateway only.

<a id="VS-42"></a>**VS-42 — The `http` mailbox API.** One contract for a self-hosted mailbox and the Cloudflare
Worker. Bodies are rows (VS-32, VS-34) in JSON (`application/json`) or ABI (`application/x-scaas-pqzv-abi`, VS-7), the
answer in the `Accept` encoding (its default as VS-7 says); errors are the error body of VS-10 with the store codes of
VS-36. Credentials are
bearer tokens the mailbox's operator issues per recipient and per writer (`Authorization: Bearer …`); the mailbox keeps only
their SHA-256, never a key that opens or signs anything.

| Route | Credential | Answers |
|---|---|---|
| `PUT /v1/mailbox/request/{envelopeId}` | none (rate-limited per client address) | `201` stored; `200` the same bytes already stored; `400 ROW_ID` (id ≠ `keccak256(sealed)`); `413 ROW_TOO_LARGE`; `422 ROW_EXPIRY`; `429 STORE_RATE_LIMITED` |
| `GET /v1/mailbox/requests?recipient={ua}&page={token}` | the recipient's | `200 {headers: [{envelopeId, recipientKeyVersion, enc, chainId, chainUid, expiresAt, size}], page}` (at most 256, unexpired only; in the order `(expiresAt, envelopeId)`; `page` the last header's `(expiresAt, envelopeId)`, a stateless cursor that does not expire, null at the end); `401`/`403 STORE_UNAUTHORIZED` |
| `GET /v1/mailbox/request/{envelopeId}` | the recipient's | `200` the row; `404 ROW_UNKNOWN` (also once expired) |
| `DELETE /v1/mailbox/request/{envelopeId}` | the recipient's | `204`; `404 ROW_UNKNOWN` |
| `PUT /v1/mailbox/result/{resultId}` | the writer's | `201`; `403 WRITER_MISMATCH`; `409 ROW_LIMIT` (a ninth row, or a `seq` already stored, of that writer under that id); `413`, `422` as above |
| `GET /v1/mailbox/result/{resultId}?writer={ua}` | none | `200 {rows: [row]}` (that writer's, at most 8, unexpired only, in `seq` order); `404 ROW_UNKNOWN` |
| `DELETE /v1/mailbox/result/{resultId}` | the writer's | `204`; `404 ROW_UNKNOWN` |
| `GET /v1/mailbox/requests/wait?recipient={ua}` | the recipient's | optional push hint: a long poll or a WebSocket that says only "new rows"; never a body |

<a id="VS-43"></a>**VS-43 — The Cloudflare adapter (owner Q4, C10).** A Worker implementing VS-42 over one R2 bucket:

- **Keys.** A request row's body at `rid/{envelopeId}` (one object per id: `GET` and `DELETE` by id read and remove it
  directly, and a `PUT` finding it with the same bytes writes the index object again before it answers `200`, so a retry
  after a
  write interrupted between body and index repairs the listing; R12-8), and an empty index object at
  `req/{recipient}/{expiresAt}/{envelopeId}` with the header fields as custom metadata, written after the body and removed
  with it (by `DELETE` and by the expiry Cron), so the listing finds every stored row (R11-15); a result row at
  `res/{writer}/{resultId}/{seq}`, at most eight per writer and id (the Worker refuses a ninth or a `seq` already
  stored, `ROW_LIMIT`). `list` is an
  R2 prefix listing of `req/{recipient}/` with metadata from the cursor (`startAfter`), the Worker dropping keys whose
  `expiresAt` has passed and index objects whose body is gone.
- **Expiry.** Every read and list filters by `expiresAt` (an expired row is never returned); a Cron Trigger deletes expired
  objects hourly; an R2 lifecycle rule deleting objects older than 2 days is the backstop (it acts per day and may lag up to
  24 h [cited, research §5.1], so it is never the expiry itself).
- **Credentials.** The SHA-256 of each recipient's and writer's token in a Worker secret or a KV namespace used for tokens
  only (KV's delay only delays a new token); the Workers rate-limiting binding per client address on `PUT request`.
- **Consistency.** R2 is read-after-write consistent for objects and listings [unconfirmed: Cloudflare's R2 consistency page
  not fetched in this round; to be confirmed before the build]; KV and D1 hold no rows (C10). A Durable Object per recipient
  may serve the push hint, holding no row.
- **Limits.** A row's decoded `sealed` and its outer body per encoding are VS-36's (a JSON request row up to
  2,101,284 B); the Worker stores the row's body as received and sets its body limit from VS-36, not from the decoded size
  (R2-15). A decoded row is at most ≈ 1.05 MB, inside R2's object and the Worker's request limits [cited, research §5.1, for R2's
  5 GiB per PUT].
- **No secret of a verifier** in the Worker, its bindings or its logs: no signing key, no request KEM key, no reply secret.

<a id="VS-44"></a>**VS-44 — Rows on Arweave (owner Q6, Q8).** Each row is an ANS-104 item built and signed by `ua-rs`
([CLI-UAL-64](../../clients/ua-libraries.md#CLI-UAL-64)) with the writer's upload key, never its verdict key; uploaded to a
list of bundlers and read from a list of gateways by `scaas-rpc` ([CLI-RPC-13](../../clients/scaas-rpc.md#CLI-RPC-13)).
Tags: `scaas-pqzv-v = 1`, `scaas-pqzv-kind = result | request`; a result row adds `scaas-pqzv-result-id = resultId`; a request
row (an option, never `disclose`) adds the header's fields as tags (`scaas-pqzv-recipient`, `…-key-version`, `…-enc`,
`…-chain-id`, `…-chain-uid`, `…-expires-at`, `…-envelope-id`). A reader of results queries by the `resultId` tag **and** the
owner `arweaveOwner` from the writer's descriptor (VS-15), so items anyone else posts under that tag are never fetched;
it downloads at most 8 items per (`resultId`, owner), each refused above VS-34's bound by the size the gateway reports and
again after download, and tries to open each. A verifier lists request items by its recipient tag and applies VS-38. On
Arweave `expiresAt` has no effect on retention (VS-39): the reader ignores a row past it.

## 8. `msig` verifiers

<a id="VS-50"></a>**VS-50 — One request, one envelope per member.** For a verifier that is an `msig` (one level, CTR-PQZ-28),
each member it is sent to receives the same request (one `verdictValidUntil`), when sealed with its own `replySecret`
(VS-12), direct
at the member's endpoints or as one sealed row addressed to that member (its descriptor's key, `memberIndex` = its
slot, VS-15), and checks it on its own (VS-51). Which members a client asks is client side (pool spec
[PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96); R12-9).

<a id="VS-51"></a>**VS-51 — A member's part.** A member runs every check of §5 on its own (its own RPC list and policy), then
signs as the registry's `msig` arm verifies a member: over `md = memberDigest(verifier, uaMessage(MSIG, PURPOSE_PQZ_VERDICT,
verdictDigest))` under `PURPOSE_MEMBER` (a derived member: its kind's message; a native member: `UAAuth(member,
PURPOSE_MEMBER, md)` in the registry's domain), where `verdictDigest` is the `PqzVerdict` digest in the token's domain. Its
result is `outcome: "part"` with `part: {index, members: [], sig}`. The member signs nothing else and never another member's
part.

<a id="VS-52"></a>**VS-52 — Outside this spec.** Client side: pool spec
[PQP-99](2026-11-30-pqz-anonymity-pool.md#PQP-99) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-53"></a>**VS-53 — Outside this spec.** Client side: pool spec
[PQP-100](2026-11-30-pqz-anonymity-pool.md#PQP-100) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-54"></a>**VS-54 — Member key rotation.** A member's KEM key rotates by a new descriptor version, with no chain write.
A member's **signing** key does not rotate in place: a derived member's id comes from its key, so a new signing key is a new
member through `updateMsig` ([CTR-UA-44](../../contracts/accounts.md#CTR-UA-44)), which changes the token's frozen
`pqzVerifierShape`: the token then refuses every `OFFCHAIN` check (`PqzVerifierChanged()`) until its owner re-assigns the
verifier through the notice period (CTR-PQZ-28's transfer), and a **fixed** verifier cannot rotate a member without freezing
the token for ever (owner Q5: kept). Operators plan member changes as verifier transfers.

<a id="VS-55"></a>**VS-55 — A store carries the parts.** Each member writes its own result row under its own
`resultId(member)`, sealed under its own `replySecret(member)` (VS-12), so no member reads the part another wrote for this
client, writes under its id, or needs to be online with another. This does not keep k parts from a member: one that
re-sends the request it opened to the others gets parts of its own (VS-12, VS-62).

## 9. Security

<a id="VS-60"></a>**9.1 Custody.** The verdict signing key (and every member's) lives in the verifier's own infrastructure,
an HSM where possible, never in a store, a store function, a Worker or an edge function: a hosted function's secrets are
readable by its operator. So do the request KEM key and its `request_key_root` (VS-17). A store holds no key of anyone; its
credentials only admit writes, lists and removes. A relayer or any forwarder never signs a verdict; the one
request signature a relayer makes is a `poolNoteOut`'s `requestSig` (VS-3).

<a id="VS-61"></a>**9.2 Denial of service.** Before any RPC a verifier spends one body download and one decapsulation (store,
up to `poll_bytes_max` per poll) or one body read (direct) and the checks of §5 steps 1 to 9; then, at the pinned block,
the reads VS-3 names for a subject that comes from state (at most the token's class, a blob or record and
`auditorUAOf`: a disclosure, step 2, step B, the link) and one `requireAuthorized` `eth_call`, before the other chain reads and the proof; under `strict_majority` each read on every
node of the agreeing set. Both draw on the per-address rate, the store-path read budget (VS-38) and the queue (R1-23). Every request expires (VS-4), every row expires (VS-39), every route and
store is bounded (VS-5, VS-24, VS-36, VS-38). A flood of junk envelopes costs the flooder the store's rate limit and costs the
verifier at most VS-38's per-poll bytes and rows; picked at random, honest rows keep a chance per poll. The subject quota
bounds one subject only: a fresh native id is a subject with no registration, so a flood of well-formed requests from fresh
keys is bounded only by the per-address rate (direct), the store-path read budget (VS-38) and the queue; such requests fail at
step 13 or 14 (the key holds no PQZ account). A verifier whose store is flooded is still reached on the
direct transport, to which clients fail over.

<a id="VS-62"></a>**9.3 Privacy.** The verifier learns the public statement and proof (the parties, the token, the op)
before inclusion, as today, plus the request's signature (for a debit the op's `pqzAuth`) and the client's network address on
the direct path. **With `pqzAuth` it holds everything needed to land the op itself** once it has a verdict: a single-key
verifier at once; an `msig` member too, because it can send the request it opened to the other members under reply
secrets of its own and assemble k parts (VS-12; C16, accepted as information). It can land the op itself where the
request carries all the call needs: a debit sent in the direct form (`binding` the direct-mode word, `PqzCore._bindMode`),
whose entry (`mtxConfidentialTransfer[Single][Compact]`, `mtxUnshield`, `mtxUnshieldUnwrap`) takes `op.args`, the proof,
`pqzAuth` and the verdict from any caller; a relayed debit (`binding` the envelope's) also needs the envelope's signature,
which no request carries, so there it can only hand the verdict to a relayer of the client's; a disclosure lands nothing (a
view); a pool class as the pool's spec says. It does so at a time of its choice until `validUntilBlock` or the account's
next debit: the effect is the op the holder signed (T27), so this is information, not a break. A client abandons an op only by making it unlandable: a later debit of the same account (its `sendCounter` moves) or
`validUntilBlock` passing. **A disclosure** also teaches its amount to the verifier and to the RPC nodes on which it calls
the token's `disclosureStatement` view (step 13; all of them under `strict_majority`): an operator that serves `disclose`
lists only nodes it trusts with amounts. The store learns VS-41. **ARCH-POS-13 holds:** the verifier holds no PQZ or Zether
key and decrypts no PQZ or Zether ciphertext; its only decryption is its own KEM decapsulation of envelopes sealed to it,
outside the rule by its Change of 2026-11-13, whose outcome (open or drop) the sender already knows. The client opens only
results sealed under its own reply secrets; a junk row there teaches its writer nothing it did not choose. A permanent store
keeps sealed requests as long as the hybrid KEM holds; disclosure requests (`verifyTransferAmount` is a view, never on chain)
are private only by the seal, so they are always sealed (VS-20) and never put into a permanent store (VS-39).

<a id="VS-63"></a>**9.4 Replay.** A request for one chain, token or registry gets no usable verdict elsewhere: the verdict
binds the token and chain id in its domain, `chainUid` as the salt, `statementHash` (which binds the op, the chain, the
token, the registry, the parties, `validUntilBlock`) and `proofHash`; each verifier refuses by its pinned values first. A
replayed request at the same verifier is answered from VS-11; a replay of a landed op is `STATEMENT_STALE` or
`STATEMENT_EXPIRED` before it charges any quota (VS-24). A replayed result is checked by its reader (epoch, `validUntil`, the
rebuilt digest) and again by the token.

<a id="VS-64"></a>**9.5 Re-signing is harmless.** Two verdicts over the same statement let nothing new happen: the statement
fits one transaction once (`sendCounter`, `validUntilBlock`), and a relayer may already swap one valid verdict for another.

<a id="VS-65"></a>**9.6 Availability.** Lists of endpoints per signer (VS-15), lists of stores (VS-31), lists of RPC endpoints
everywhere (ARCH-POS-15); a member offline costs nothing while the others reach the threshold. A store or a transport can
withhold, delay or drop; it cannot forge, alter, or make a client accept anything (CTR-PQZ-81). The verifier itself can still
refuse or delay (the trust model of spec 3f §2, unchanged).

## 10. Outside this spec

<a id="VS-70"></a>**VS-70 — Outside this spec.** Client side: pool spec
[PQP-101](2026-11-30-pqz-anonymity-pool.md#PQP-101) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-71"></a>**VS-71 — Outside this spec.** Client side: pool spec
[PQP-102](2026-11-30-pqz-anonymity-pool.md#PQP-102) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-72"></a>**VS-72 — Outside this spec.** Client side: pool spec
[PQP-103](2026-11-30-pqz-anonymity-pool.md#PQP-103) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-73"></a>**VS-73 — Outside this spec.** Client side: pool spec
[PQP-104](2026-11-30-pqz-anonymity-pool.md#PQP-104) (moved 2026-12-01, ARCH-POS-35).

<a id="VS-74"></a>**VS-74 — Outside this spec.** Client side: pool spec
[PQP-105](2026-11-30-pqz-anonymity-pool.md#PQP-105) (moved 2026-12-01, ARCH-POS-35).

## 11. Vectors

<a id="VS-80"></a>**VS-80 — Planned, `smartcontracts/vectors/pqz/verify_request.json`.** Written by a forge test (the typed
digests) and by the `ua-rs` vector writer (the derivations, seals with fixed randomness under its test hook), read by `ua-rs`,
clientkeys, `scaas-pqz-verifier`, the node and the Cloudflare Worker (headers, `envelopeId`, the store bounds):

- `requestId` from the `pqz/statement_*.json` rows and their proofs; the same request in JSON and ABI giving the same
  `requestId`, digests and verdict; an ABI form that does not re-encode to itself (`BAD_ENCODING`);
- the `PqzAuth` digest of a statement with `proofHash`, in gas-8037's form (its row written in that round, VS-3), and the
  op byte of each entry; a `PqzVerifyRequest` digest for a withdraw and for a disclosure, typehash pinned like
  `PqzVerdictTypehashIsPinned`;
- `PqzVerifierDescriptor` digests (one endpoint, two stores; a member row); a descriptor over each bound refused;
- the request header AAD with its types; a sealed envelope with fixed randomness, its `envelopeId`, and an edited header that
  fails to open;
- `replySecret`, `resultId` and `resultKey` for two members from one `replyMaster`; a result seal with a fixed nonce;
- the framing and padding of both buckets' edges, a body whose last byte is `0x00`, a `len` past the bucket, a plaintext
  whose length is no bucket; a non-zero value in a slot the class does not name (`BAD_REQUEST`);
- JSON depth: a request with an `msig` member's `pqzAuth` at depth 5 accepted, one level more refused;
- **pool rows** (D-V1 … D-V13): per pool class a request through its verdict on a token whose configured op-1 verifier fee
  is positive (step 1 with that fee in its word, ops 8–14 with wire `verifierFee = 0`, and each op 8–14 request with
  a non-zero `verifierFee` refused `FEE_WORD_MISMATCH`; pool RR-12); step 1's `pqzAuth` digest with op byte 1; a class
  that does not match its entry refused `OP_NOT_SERVED`; a step 2 request signed by the recorded depositor accepted and
  one carrying `poolAuth` refused `BAD_REQUEST`; a step B and a link request signed by the recipient read from the
  step-A and nullifier records accepted, by another UA refused `SUBJECT_MISMATCH`; a pool statement whose context word
  differs from the struct's `hashStruct` refused `STATEMENT_HEADER`; a fixture token whose step-1 and op-8 views return a sink key other than the public
  seed's expansion (authentication and the view's equality both passing): `KEY_SINK_MISMATCH` at step 14, and a mutant
  that skips the seed expansion failing that row (R1-22); the pool spec's §15 swapped-id pair (op 1 built with `poolPsid`, a pool op with the value id),
  each refused by the token (`PqzVerdictMismatch(2)`);
- a descriptor with `maxAssertionLen` (its typehash pinned), one with it non-zero for a non-WebAuthn signer refused; the fixed JSON form of
  each outcome with its framed size, the pool's §10 boundary rows regenerated from it (VS-34);
- the two boundary cases' positives with their negatives (R2-14): at 12:00:10 a signer with `validMaxSecs` 60 and a request
  with `expiresAt = verdictValidUntil = 12:01`, accepted, and at the same `now` and `expiresAt` the same request with
  `verdictValidUntil = 12:02` refused `VALID_UNTIL_RANGE` by that signer (R3-9); a `webauthn-p256` signer whose descriptor carries a 32,288 B assertion discovered, authenticated and used
  end to end, and a descriptor document one byte over 160 KiB refused before decoding;
- slots and allowance (build tests, R3-3, R3-4, R4-3, R4-4): with 31 live slots, a 32nd-content request held at step 10
  whose signature then fails (no slot taken), and an authenticated request taking the remaining slot; 32 epoch-7 slots live, the
  token reassigned at epoch 9, the first epoch-9 request served (an epoch-7 slot dropped once its epoch is final); an older worker pinned
  before the reassignment finishing after an epoch-9 result was kept, that result fetched after `expiresAt`; the
  allowance exhausted and one more authenticated content: `BUSY` in its `POST`, no record kept, and the same through a
deletable mailbox: no result row, the fresh seal after the reset answered (R5-4); two joined `POST`s of one slot expiring
at 12:01 and 12:04 ending in a retryable refusal, one chain-check run, fetched at 12:02 (R5-2, R14-3), and the same with the
work still running at 12:02:
`202`, then the outcome (R6-3); 32 slots live, a higher epoch seen on a branch
later replaced, the original part fetched after `expiresAt` (R5-3); the slow fixtures through clear and sealed `POST`s
with an identical repeat arriving while step 10 blocks (R5-5); a slow step-10 refusal and a
  slow authenticated success: the refusal in the `POST`, the success by `202` and a fetch;
- disclosure arguments (R4-7): a sender disclosure with counter 0 and a
  receiver one with the zero placeholder through both decoders and the five-argument view call (R4-7);
- slots (R18): two requests of one `requestId` differing only in `pqzVerifierEpoch` held in two slots, and a `GET` naming
  a `contentHash` never used answered `404 UNKNOWN_REQUEST`; `contentHash` equal for a request in JSON and in ABI and
  for two copies differing only in `expiresAt`, `replySecret` or the authentication field, and different for a change
  of `verifierFee`, `verdictValidUntil` or a routing field of `op` (VS-11, VS-20); 33 contents of one `requestId`
  live, run once with a valid proof (signed slots mixed with pending work and earlier refusals) and once with a zero
  proof (`VERDICT_ZERO` slots mixed likewise; R19-4, build test): the 33rd refused `SLOT_LIMIT` with zero work after step
  10, a repeat of a live content still answered, and a new content admitted once a slot's retention ends (R18-1); an
  admitted `VERDICT_ZERO`, an earlier `FEE_WORD_MISMATCH` and an unknown `contentHash` under one `requestId` answered
  as their own slots and `404` (R18-1); a completed slot with four destinations replayed with the fourth (served) and
  a fifth (`DESTINATION_LIMIT` direct, no new row on a mailbox) (R19-5, build test); a legacy repeat of a current-route
  slot and a legacy new content at the cap: the filling reads only, then the slot's answer and `SLOT_LIMIT`, zero
  proof checks (R19-3); four sealed callers of one slot with distinct reply secrets each delivered,
  the fifth refused `DESTINATION_LIMIT` with no work (R18-2); two distinct retryable refusals under one `resultId` on a
  mailbox: two rows, `seq` 0 and 1, the reader taking the second; then a verdict row (`seq` 2) taken over both, and a
  store that reorders rows or relabels a `seq` detected (the seal does not open); two slots with one reply secret: two
  `resultId`s (R18-3, R19-1, R19-2); a sealed join answered `202` with neither identifier in JSON and both zero in ABI,
  a clear join with
  both (R18-4, build test); a debit's legacy and current forms at one endpoint in both arrival orders: both
  authenticated, one `contentHash`, one chain-check run and one proof check, each route's answer shape (R18-5, build
  test) (VS-11);
- the old route (owner 2026-12-01, R11-2): `POST /v1/pqz-verdict` in today's body without the authentication fields
  refused `BAD_REQUEST` before any RPC; with a valid `pqzAuth` and the times, a debit's verdict signed and its quota
  charged as on `/v1/pqz-verify`; a `verifyTransferAmount` request refused `DISCLOSE_NOT_SEALED`; `/probe` unchanged;
- D-V11's two service pins (build tests, VS-11, VS-22; R11-16): the same proof, service and `verdictValidUntil` across a
  reassignment A (epoch 7) → B → A (epoch 9) before the epoch-7 verdict's `validUntil`, answered with a fresh epoch-9
  verdict (its signed epoch 9, fetched in the epoch-9 slot); overlapping epoch-7 and epoch-9 requests with the epoch-7
  work finishing last, the epoch-9 verdict fetchable in its own slot and the epoch-7 one never returned for it;
- R11 rows: a ragequit whose statement body differs outside `r`, `poolAuth` valid: refused `STATEMENT_MISMATCH` with
  zero quota charged, and the honest request then served with a quota of one, the edited bodies sharing one allowance
  (R11-1); a clear `disclose` request refused `DISCLOSE_NOT_SEALED` before any RPC; a sealed repeat of a kept disclosure
  under a new `replySecret` whose `requestSig` fails, refused at step 10 with nothing released, and a valid sealed repeat
  answered from the kept proof result; a `disclose` request opened from a permanent store dropped (R11-3); an `msig`
  member whose group changed elsewhere: `VERIFIER_SHAPE_CHANGED` kept as one refusal slot, no part signed (R11-4, R19-4,
  build test); a landed step 2 and a landed
  ragequit at an endpoint with an empty cache: `STATEMENT_STALE`, no charge (R11-5); a `202` whose run ends with
  `STATEMENT_VIEW_REVERTED` after the last joined `expiresAt`: fetched by `GET` within 600 s (R11-6); an acknowledged
  JSON `RESULT_TOO_LARGE` and an ABI verdict of the same slot, each fetched as its own outcome (R11-7); a sealed JSON
  request with `Accept` ABI and the reverse: the inner body, `resultId(w, enc)` and AAD by the sealed `enc`, through
  `POST` and `GET` (R11-8); an envelope that opens with no `replySecret`: dropped on a store, `ENVELOPE_REJECTED` direct
  (R11-9); `SUBJECT_THROTTLED` at step 9 and step 11 both `retryable: true` (R11-10); ABI answers for a pre-object
  error, a sealed `202`, a multirow result and a mailbox listing (R11-11); two writers each storing four rows under one
  `resultId` (R11-12); nine stable pages, eight pages a poll, polls 61 s apart: page nine reached on the second poll
  (R11-13); a header with `expiresAt` a day ahead skipped unread and never cached (R11-14); a request row on the ninth
  page read and deleted directly by id on the Cloudflare adapter (R11-15);
- R12 rows: a hidden-payout ragequit that matches step 13 and fails at step 15: no charge, the valid request then served
  with a quota of one (R12-1); a `202` ending in `STATEMENT_EXPIRED`, fetched on the clear and the sealed route (R12-2); a
  spend seen above the final block: `STATEMENT_STALE` `retryable: true`, and after a reorganisation removing it the same
  request served (R12-3); a link whose record is present with `linked == false` served, one with `linked == true`
  `STATEMENT_STALE`, one with no record `POOL_RECORD_MISSING` (R12-4); a JSON and an ABI request joined in one slot, the
  JSON worker finishing first with `RESULT_TOO_LARGE`: each caller fetches its own outcome with no second `POST` (R12-5);
  an old-route debit with valid `pqzAuth` and times on a verifier serving two releases: the release, set and fee
  filled from chain after step 10 (the verifier UA, the signer's own, before it; the token's configured verifier
  compared at step 12; R14-4) and the verdict signed; the same at an `msig` member: `OP_NOT_SERVED` (R12-6); an
  ABI mailbox `PUT` with no `Accept` refused `ROW_EXPIRY` in ABI, and a sealed `POST`'s `200` as the bare row (R12-7); a
  Worker stopped between body and index, the identical retry answered `200`, then listed, fetched and deleted (R12-8);
- R13 rows: an old-route `requestSig` request (a withdraw's relayer) authenticated with the filled `verifier` and served,
  and an old-route request with a wrong `chainId` refused `CHAIN_MISMATCH` with zero RPC reads (R13-1); an old-route
  ragequit and debit on a token with a positive debit fee, both served (R13-2); a step 2 whose deposit has not landed:
  `POOL_RECORD_MISSING`, then the same signed request served once it lands (R13-3); two histories with the same spent
  nullifier at the head, spent at the final block in one and not in the other: `retryable` `false` and `true` (R13-4);
  overlapping wrong-fee and correct-fee copies of one debit: two slots, the correct caller's verdict after its first `POST`
  (R13-5); `GET /v1/descriptor` with `Accept` ABI answered the JSON document (R13-6); two overlapping sealed requests of
  one slot and one encoding with distinct reply secrets: one proof check, each caller opening its own result under its
  own `resultId` (R13-7, build test);
- R14 rows: on a refresh-only verifier, an old-route `mtxUnshield` with zero `amount` and `recipient` served as
  `refresh` and one with a positive amount refused `OP_NOT_SERVED` as `burn` (R14-1); a wrong-fee and a correct-fee
  clear copy of one debit, slow chain reads, in both arrival orders: each acknowledged `202` with its own
  `contentHash`, each caller's `GET` by its own `contentHash` returning `202` during the overlap and then its own
  outcome (`FEE_WORD_MISMATCH` for the wrong fee, the verdict for the correct one), whichever finishes first or
  polls last; an identical retry after a retryable refusal joining the same slot: one `202`, the `GET` `202` until
  it ends, then its outcome for both callers (R14-2, R15-1, R16-1, R17-1, R17-2 under R18); the passing old-route
  refresh with only the statement tag changed
  to `BURN`: `STATEMENT_HEADER` at step 7 with zero RPC reads (R15-2, build test).

## 12. Open questions for the owner

Only those the rules do not answer:

| # | Question | Proposal |
|---|---|---|
| Q1 | Who signs a pool withdraw's request, which has no UA authority? | **Answered (owner 2026-11-30): as proposed**: the relayer the withdraw's context word binds, or the recipient; never the note's owner (VS-3) |
| Q2 | The subject's request signature (C1) is a second signature beside `pqzAuth`; for an `msig` subject a second round of members. Accept it, or take the op's own `pqzAuth` as the request signature for debits? | **Answered (owner 2026-11-30, replaces C1): reuse the operation's `pqzAuth`** (no second signature; convenient for users and `msig` subjects): the verifier authenticates a debit's request by the `PqzAuth` signature over the statement, as the token will on chain; the proof is not under it, so a statement takes a bounded number of failed proofs and a failure never blocks that statement's honest request; a request with no `pqzAuth` (a pool withdraw) is signed as Q1 says; `PqzAuth` gains `proofHash` in round gas-8037's contract release (owner 2026-11-30), so from that release the one signature binds the proof and the failed-proof bound is only for tokens of earlier releases (VS-3, VS-6). **Amended by Q9 (owner 2026-11-30):** no earlier release is ever deployed, so no failed-proof bound remains |
| Q3 | The request key in an off-chain descriptor (C3), or in an on-chain record (a registry change)? | **Answered (owner 2026-11-30): as proposed**: the request key in the signed off-chain descriptor (C3); no registry change |
| Q4 | Which store adapters to specify in detail first? | **Answered (owner 2026-11-30): Cloudflare first** (the `http` adapter served by a Worker, VS-42, VS-43); the others later (research §5.4) |
| Q5 | Member rotation of an `msig` verifier freezes the token until a transfer through the notice (VS-54). Accept, or a later contract change (the shape without accepted flags, or rotation within an `msig` id)? | **Answered (owner 2026-11-30): keep today's behaviour**: a member change refuses `PqzVerifierChanged()` until the verifier is re-assigned through the notice period (a safety check: the signer set cannot change without the owner and the holders' notice); documented, no contract change |
| Q7 (research note) | Keep hex in the request envelope? | **Answered (owner 2026-11-30): both encodings accepted**: JSON with hex for the byte fields, and a binary encoding of the same named fields; every endpoint and store adapter takes both; a client may use either (VS-7) |
| Q8 (research note) | Results on Arweave, given the cost? | **Answered (owner 2026-11-30): yes**, the decentralised path for results (small, public anyway) (VS-44) |
| Q6 | May a client put a request into a permanent store at all (VS-39, VS-62)? | **Answered (owner 2026-11-30): yes**: a permanent store (Arweave) may hold requests as well as results, an option per deployment and client; the request stays sealed to its verifiers, and its permanence (harvest-now-decrypt-later against the hybrid KEM) is an accepted cost of that option; **except a disclosure request** (disclose-sender / -receiver / -auditor), whose content is never on chain: it never goes to a permanent store (owner 2026-11-30); a public testnet store (one that resets or prunes) does not count as permanent (owner 2026-11-30) (VS-39) |
| Q9 | On a release without `PqzAuth.proofHash`, VS-6 could not fully keep "never blocking": a party that received the same request could post junk proofs of that statement to another member, and the honest proof was then `PROOF_LIMIT` for up to an hour. | **Answered (owner 2026-11-30): no release without `PqzAuth.proofHash` will ever be deployed**: every PQZ token is deployed from round gas-8037's release at the SCaaS testnet reset. The earlier-release path (`pqz_auth`'s old form, the failed-proof bound `PROOF_LIMIT`, `failed_proofs_max`) is removed; every request's authentication binds its proof (`pqzAuth` with `proofHash`, `poolAuth` with the pool struct's `proofHash`, or `PqzVerifyRequest`), and the ordinary rate limits stay (VS-6, VS-24) |
| Q10 | A `disclose` request must be sealed (C9) and a seal holds at most 1 MiB. A subject whose signature object exceeds ≈ 915,000 B in ABI (≈ 190 ML-DSA-87 leaf signatures, ≈ 260 ML-DSA-65, only a two-level `msig` subject; the decoder admits 256) cannot send one [estimate, VS-5]. | **Answered (owner 2026-11-30): accept the refusal** (`REQUEST_TOO_LARGE_FOR_SEAL`) on a chain whose per-transaction cap lets a native ERC-1271 member's signature push a `disclose` request past the seal (cap above ≈ 58 M); the chunked seal stays a later extension |
