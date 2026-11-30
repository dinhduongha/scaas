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
`gas-8037`'s contract release (ARCH-POS-33 on branch `gas-8037`, owner 2026-11-30); a release without it keeps today's
`PqzAuth` and the bound of VS-6. **Scope: EVM**, the only family with `OFFCHAIN` PQZ tokens; a family that gets one takes the
same formats in its own round. Owner 2026-11-30: spec only; no build plan here. The review of 2026-11-30 (Fable, areas A, E
and F) is applied; its controller calls are C7 to C14.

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
10. [Clients, the node, the pool](#10-clients-the-node-the-pool)
11. [Vectors](#11-vectors)
12. [Open questions for the owner](#12-open-questions-for-the-owner)

## 0. Rulings applied; controller calls

**Applied, not reopened:** CTR-PQZ-81 and its Change (two transports, one format in two encodings, named fields; the store an
interface named by no vendor in core code, an option per deployment and per client, a configured list with failover, no
backend mandatory; Cloudflare the first adapter specified in detail; results also on Arweave; a permanent store may hold
requests as an option, never a disclosure request, and a public testnet store that resets or prunes does not count as
permanent; a store or transport withholds or delays, never forges; each result signed by its verifier and checked by the
client; `msig` parts assembled by anyone; the signing key never in the store; requests encrypted to each verifier's KEM key;
a debit's request authenticated by the operation's own `pqzAuth`, which gains `proofHash` in round gas-8037's release, a pool
withdraw's request signed by the relayer its context word binds or by the recipient, never the note's owner; the request key
in a signed off-chain descriptor; requests size-bounded, rate-limited, expiring; request id = hash of (token,
`statementHash`, `proofHash`); a mailbox, not a ledger, as the 2026-11-25 correction says);
[ARCH-POS-13](../../decisions.md#ARCH-POS-13) (no decryption oracle; the KEM is outside it by its Change of 2026-11-13);
[ARCH-POS-15](../../decisions.md#ARCH-POS-15) (lists, failover, strict majority); ARCH-POS-31's Change of 2026-11-30 on
branch `pqz-anonymity` (the pool's PQZH relations are served by `OFFCHAIN` verifiers too); ARCH-POS-33 on branch `gas-8037`
(`PqzAuth.proofHash`); CTR-UA-32's KEM scheme 1; the registry's `msig` verify rule (`UARegistry._msig`,
[CTR-UA-37](../../contracts/accounts.md#CTR-UA-37), [CTR-UA-38](../../contracts/accounts.md#CTR-UA-38)) and its version tag
([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74)); [NODE-JOB-22](../../node/job-api.md#NODE-JOB-22) (the node is keyless
and rebuilds the verdict). The owner's answers to §12's questions are rulings.

**Controller calls** (the simplest choice consistent with the rules; the owner may override):

| # | Call | Why |
|---|---|---|
| C1 | **Replaced by the owner's Q2 answer (2026-11-30).** It was a typed `PqzVerifyRequest` signed by every subject. Now a request is authenticated by the operation's own signature where it has one (VS-3); `PqzVerifyRequest` stays only for the classes with none (a pool withdraw, a disclosure) | Q2 |
| C2 | The request fixes the verdict's `validUntil` (`verdictValidUntil`), always (no `"0"`, C11) | the only field of `PqzVerdict` a verifier chose; `msig` members must sign one digest (research F-1) |
| C3 | A verifier's request KEM key is published in a typed descriptor signed by the verifier UA, or by each `msig` member, off chain (owner Q3: as proposed) | most verifier kinds hold no CTR-UA-32 record (an EOA, `p256`, an `msig` never); a descriptor rotates without a chain write (research F-4) |
| C4 | The store's row key is `envelopeId = keccak256(sealed bytes)`, not `requestId`; `requestId` is sealed | a clear `requestId` links the row to the landed op for anyone (research T-4); CTR-PQZ-81's "blob and its id" holds |
| C5 | Results go to the store under an unlinkable `resultId`, encrypted with a symmetric key from a secret the request carries, **one secret per recipient** (VS-12) | a result is small and may sit in a public store; nothing in it links to the request row or the op; one shared secret would let one `msig` member read, forge refusals for and block the others (review F-2) |
| C6 | `POST /v1/pqz-verdict` (BUILT) stays until the node's fetch moves to `POST /v1/pqz-verify`, then goes to `legacy/` | the node's PQZ job already carries `pqzAuth`, so the move needs no new job field for a debit (VS-71) |
| C7 | The binary encoding is the Solidity ABI encoding of one typed struct per object (VS-7) | every reader already has an ABI codec (contracts, `ua-rs`, alloy, clientkeys); canonical by re-encoding |
| C8 | The failed-proof bound of VS-6: 4 failed checks per (token, `statementHash`) per hour, admission in arrival order | the owner's ruling gives no number; the residual is §12 Q9 |
| C9 | A `disclose` request is always sealed, on the direct transport too, and its result comes back sealed (VS-20) | its content is never on chain; TLS alone would leave it to whatever terminates TLS (review E-7) |
| C10 | The Cloudflare adapter is the `http` mailbox of VS-42 in a Worker over one R2 bucket (VS-43); KV and D1 hold no rows | R2 lists what it holds at once; KV is eventually consistent for up to 60 s across regions [cited, research §5.1] against a 2 s poll |
| C11 | `verdictValidUntil = "0"` is dropped: the client always chooses | one rule for the kept key, the client's rebuild and `msig` members (review A-19, F-11) |
| C12 | No `descriptor` row kind in a store: descriptors come from endpoints, release data and chain profiles (VS-16) | the row had no format, id or reader (review A-20) |
| C13 | Numbers of this round: JSON depth 5; 4 kept verdicts per `requestId`, both expiries multiples of 60; descriptor windows of at most 30 days; a 900 s rotation grace; 8 endpoints and 8 stores per descriptor; result buckets 16 KiB and 64 KiB; 32 rows and 32 MiB fetched per poll per store | each from the bound it serves (VS-5, VS-15, VS-34, VS-38) |
| C14 | A pool deposit's or ragequit's request is authenticated by that entry's own depositor signature, as a debit's by `pqzAuth` | Q2's rule for an operation that carries its own UA signature; the pool's spec names the struct (VS-72) |

## 1. Model and flows

Roles: the **client** (the SDK with `ua-rs`; or a relayer or the node forwarding a client's request), the **verifier** (the
UA the token names, a process under its own operator), an **`msig` member** (a verifier member that verifies and signs its
part on its own), the **store** (a mailbox: keeps and lists bytes, trusted for nothing), the **chain** (read through a list
of RPC endpoints). Two transports carry the same request and result objects.

Direct (VS-20 … VS-26):

```mermaid
sequenceDiagram
  participant C as client (SDK + ua-rs)
  participant R as RPC list
  participant V as verifier (one of its endpoints)
  C->>R: pqzVerifyConfig(), msig structure, descriptor check (VS-26), statement view
  C->>C: build the request with the op's pqzAuth (VS-3), requestId
  C->>V: POST /v1/pqz-verify (named fields; sealed for disclose)
  V->>V: bounds, route filter, expiry, subject quota read (no RPC yet)
  V->>R: pin a block; requireAuthorized(subject, …) eth_call; freshness; token code, config, statement view, keys
  V->>V: pqz-offchain(statement, proof)
  V-->>C: 200 result, or 202 pending
  C->>V: GET /v1/pqz-verify/{requestId} (later, or another endpoint)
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
  C->>R: msigOf(verifier), its version, accepted slots; descriptors (signed), at one block (VS-26)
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
JSON (bytes as `0x` hex, `uint64` values as decimal strings as in NODE-JOB-22, `chainId` a number as today's route) or the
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
| `chainId`, `chainUid` | number, bytes32 | the chain; the verifier's pinned values, the token's `ChainEnv`, statement words 64 and 512 |
| `registry` | address | the UA registry; pinned, the token's `ChainEnv`, statement word 128 |
| `token` | address | statement word 96; an EIP-1167 proxy of `release` |
| `release` | address | the implementation; the proxy's target, listed in the verifier's configuration |
| `set`, `setDigest` | string, bytes32 | the parameter set; the release's configured set; the token's `pqzSet()` ([CTR-PQZ-42](../../contracts/pq-zero-knowledge.md#CTR-PQZ-42)) |
| `proofSystemId` | bytes32 | the token's `proofSystemId()` (or a pool relation's PQZH id); statement word 32 |
| `verifier` | bytes32 | the UA the token names (`pqzVerifyConfig().verifier`) |
| `pqzVerifierEpoch` | number (uint32) | `pqzVerifyConfig()` |
| `op` | object | `class` one of `transfer`, `burn`, `refresh`, `unwrap`, `disclose`, and the pool's `poolNoteIn`, `poolNoteOut`, `poolRagequit` (VS-72); `entry`, `args`, `binding`, `amount`, `recipient`, `unwrap` exactly as today's `op` (README of `scaas-pqz-verifier`); the token's statement view rebuilds `statement` from them |
| `statement`, `proof` | bytes | the public statement and the proof |
| `verifierFee` | decimal string (uint64) | the fee the client built with; the token's current fee, inside the statement's `fee` word |
| `verdictValidUntil` | decimal string (uint64), unix s | the `validUntil` the verdict carries (VS-4); never 0 |
| `expiresAt` | decimal string (uint64), unix s | the request's expiry, a multiple of 60: no work starts after it; the store drops the row after it |
| `subject` | bytes32 | the party that authenticates the request, by class (VS-3) |
| `pqzAuth` | `UASig` | a debit's: the operation's own `pqzAuth`, as the entry carries it (VS-3) |
| `poolAuth` | `UASig` | a pool deposit's step 2 or a ragequit's: the entry's own depositor signature (VS-3, VS-72) |
| `requestSig` | `UASig` | a pool withdraw's or a disclosure's: the subject's signature over `PqzVerifyRequest` (VS-3) |
| `replySecret` | bytes32 | sealed requests only (absent on an unsealed direct request): this recipient's reply secret (VS-12) |

Exactly one of `pqzAuth`, `poolAuth`, `requestSig` is present: the one VS-3 names for `op.class` (else `BAD_REQUEST`). Each
`UASig` uses the node's member-slot shape `{index, members, sig}` and the `msig` version tag in `signature`
([member slots](../../node/job-api.md#member-sig-shape), [version tag](../../node/job-api.md#msig-version-tag)).

<a id="VS-2"></a>**VS-2 — The request id.** `requestId = keccak256(abi.encode(token, statementHash, proofHash))` with
`statementHash = keccak256(statement)` and `proofHash = keccak256(proof)`, the two hashes `PqzVerdict` carries. Always
recomputed by whoever uses it, never read from a request. It is the dedup key of the verifier and the fetch key of the
direct transport. It does not depend on the encoding (VS-7).

<a id="VS-3"></a>**VS-3 — What authenticates a request (owner Q1, Q2).** By `op.class`:

| `op.class` | Field | `subject` (else `SUBJECT_MISMATCH`) | Checked by `eth_call` at the pinned block (a revert is `SUBJECT_SIG_INVALID`) |
|---|---|---|---|
| `transfer`, `burn`, `refresh`, `unwrap` | `pqzAuth` | the statement's `fromUA` (word 160) | `requireAuthorized(subject, PURPOSE_ZETHER_AUTH, authDigest, pqzAuth)` on the token's registry, as the token checks it on chain (`PqzCore._auth`) |
| `poolNoteIn`, `poolRagequit` | `poolAuth` | the depositor UA of the pool's statement | the entry's own typed struct and purpose, from the pool's spec (VS-72, C14) |
| `poolNoteOut` | `requestSig` | the `relayer` of the withdraw's context word (its address as a native id) or its `recipient`; never the note's owner | `requireAuthorized(subject, PURPOSE_PQZ_VERIFY_REQUEST, requestDigest, requestSig)` |
| `disclose` | `requestSig` | the owner of the disclosed kind: `SENDER_S` the entry's sender, `RECEIVER_X` the leg's receiver, `AUDITOR` `auditorUAOf(entryRef)` ([CTR-PQZ-43](../../contracts/pq-zero-knowledge.md#CTR-PQZ-43)), read at the pinned block as today's service reads the leg owner | the same |

**`pqzAuth`.** `authDigest` is the EIP-712 digest of `PqzAuth` in the token's domain (`"SCaaS PqzToken"`, `"1"`, chain id,
token, salt `chainUid`), purpose `PURPOSE_ZETHER_AUTH`, built by the verifier from the statement it holds, never taken from
the request: `hashStruct` = the typehash, the op byte, the 20 statement header words verbatim (`opTag`, `psid`, `chainId`,
`token`, `registry`, `from`, `to`, `beneficiary`, `fee`, `amount`, `recipient`, `sendCounter`, `p`, `validUntilBlock`,
`auditorOn`, `shieldIn`, `chainUid`, `binding`, `salt`, `memoHash`) and `bodyHash = keccak256(statement[640:])`
(`PqzCore.authDigest`). It binds the whole statement, hence the op, the parties, the amounts, the fee word, the chain, the
token, `sendCounter` and `validUntilBlock`. **From round gas-8037's release** the struct also carries `proofHash =
keccak256(proof)` (ARCH-POS-33): the one signature then binds the proof, and a request with another proof fails
authentication. The verifier knows which form a release takes from its configuration (`[releases]`, `pqz_auth = 1` today's
typehash, `2` gas-8037's; VS-19), never from the request; both typehashes are pinned and both have vectors (VS-80).
**`pqzAuth` does not bind** `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`, `expiresAt`, `replySecret` or any routing
field: whoever holds (statement, proof, `pqzAuth`) can ask any verifier for any `verdictValidUntil`. That is harmless by
VS-64 (a verdict lets only the op the holder signed land) and bounded by VS-11's 4 kept verdicts per `requestId`, the
subject quota (VS-24) and, under `pqz_auth = 1`, VS-6.

**`PqzVerifyRequest`** (a pool withdraw, a disclosure: no operation signature exists). Typed EIP-712 in the token's own
domain, as the verdict:

```text
PqzVerifyRequest(bytes32 requestId,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)
```

signed by the subject under `PURPOSE_PQZ_VERIFY_REQUEST = keccak256("scaas.ua.purpose.pqz-verify-request.v1")` as any UA signs
a purpose digest (a native id `UAAuth` in the registry's domain; a derived key its kind's message; an `msig` its members). No
registry change: the registry checks any purpose. It binds the proof through `requestId`, the verifier and both expiries; it
authorizes nothing on chain, it only admits a request. A withdraw's relayer signs it with the key of the address the context
word names (VS-71).

<a id="VS-4"></a>**VS-4 — The verdict's `validUntil` comes from the request (C2, C11).** A verifier signs `PqzVerdict` with
`validUntil = verdictValidUntil` when `now < verdictValidUntil ≤ now + valid_max_secs` (its configuration, 60 to 3,600 s, as
today's `valid_minutes` 1 to 60, and stated in its descriptor); else `VALID_UNTIL_RANGE`. Both values are multiples of 60 (else `BAD_REQUEST`), so one `requestId` has at most 60 values an hour. `expiresAt` is at
most `verdictValidUntil`, and `now < expiresAt ≤ now + request_max_secs` (default 600 s, stated in the descriptor), else
`REQUEST_EXPIRED` or `REQUEST_TOO_LONG`. A client picks one `verdictValidUntil` inside every asked signer's
`validMaxSecs`, drawn at random among the multiples of 60 in `[expiresAt + 60, expiresAt + 600]` where those caps allow,
never a fixed offset of `expiresAt` (VS-34's linkage).

<a id="VS-5"></a>**VS-5 — Bounds of a request.** With `S` the largest served statement, `P` the largest served `MAX_PROOF(id)`
(98,304 B PQZL; 327,680 B PQZH) and `G` the largest signature object: a `UASig` as the node's bounded decoder admits it (two
levels, at most 16 slots at each, no `members` on an inner slot; [member slots](../../node/job-api.md#member-sig-shape)),
each leaf signature at most the longest a kind the registry accepts for that signer produces (ML-DSA-87, 4,627 B, for a PQZ
holder, [CTR-PQZ-12](../../contracts/pq-zero-knowledge.md#CTR-PQZ-12)), so `G ≤ 256 · (4,627 + 141)` ≈ 1.22 MB in ABI
[estimate: 141 B of slot framing per leaf]. `op.args` carries the operation's ciphertext parts once more, at most `S` bytes
(today's `body_limit`). The body limit is then `2·S + P + G + 4 KiB` in the binary form and `2 · (2·S + P + G) + 8 KiB` in
JSON, set at start from the served sets and proof systems, checked before decoding (`BODY_TOO_LARGE`); JSON depth at most 5
below the request object (the request's `UASig` is five containers deep with an `msig` member; `op.args` four), checked
before decoding (`JSON_TOO_DEEP`); the binary form's depth is fixed by its type. The statement's length must be one of the
set's lengths for its op, the proof at most `MAX_PROOF(id)` (`STATEMENT_LENGTH`, `PROOF_TOO_LARGE`).

**What fits a seal** (VS-32: at most 1 MiB − 64 of plaintext). At `n2304-kmax4096` with PQZH served and a single ML-DSA-65
holder: binary ≈ 2 · 83,072 + 327,680 + 3,309 + 4,096 = 501,229 B (the 512 KiB bucket), JSON ≈ 2 · (166,144 + 327,680 +
3,309) + 8,192 = 1,002,458 B (the 1 MiB bucket); with a holder of 16 ML-DSA-65 members (`G` ≈ 55,296 B) JSON is ≈ 1,106,432 B
and only the binary form fits [estimate, the pool's statements not yet specified]. The client seals JSON when it fits the
largest bucket, else the binary form, else (a debit or a pool class) it sends the request unsealed on the direct transport
only; a `disclose` request that fits in neither is refused by the client, `REQUEST_TOO_LARGE_FOR_SEAL` (§12 Q10).

<a id="VS-6"></a>**VS-6 — The failed-proof bound (owner Q2; releases with `pqz_auth = 1`, and pool classes whose operation
signature does not bind the proof).** There a proof is under no signature, so whoever saw the request (a forwarder, another
`msig` member) can send the same statement and `pqzAuth` with junk proofs. Per (token, `statementHash`) a verifier counts
the proof checks that answered `VERDICT_ZERO` for an authenticated request, in a fixed window of 3,600 s
(`failed_proofs_max`, default 4). Once the count is reached, a proof of that statement not yet admitted is refused
`PROOF_LIMIT` (retryable, never kept) until the window ends. **It never blocks the honest request:** proofs are admitted in
arrival order and every proof admitted before the count was reached is checked; a `requestId` already checked is answered by
VS-11 and counted once; and the SDK sends the request to every verifier (or member) itself before it hands the op or the
request to anyone else, so only a party that received the same request can make junk proofs of it. What stays open is
§12 Q9. On a release with `pqz_auth = 2` the bound does not apply: a junk proof fails authentication and costs no proof check.

<a id="VS-7"></a>**VS-7 — The binary encoding (owner Q7, C7).** The same named fields as the JSON form, as the Solidity ABI
encoding (`abi.encode`) of one typed struct per object, the fields in VS-1's order (VS-10's for a result): numbers as
`uint8` / `uint32` / `uint64` / `uint256` by their JSON type, `chainId` `uint256`, addresses `address`, hashes `bytes32`,
strings `string`, byte fields `bytes`, a `UASig` as `IUARegistry.UASig`; an absent optional field as its zero value (empty
`bytes`, zero `bytes32`), the class fixing which is present (VS-1). `op.args` is the entry's own argument struct
(`IPqzToken.sol`, named by `op.entry`) ABI-encoded as the entry's calldata carries it, inside the struct as `bytes`. A reader
decodes strictly: lengths and counts bounded (VS-5) before any allocation, and the bytes re-encoded must equal the input (one
canonical encoding; else `BAD_ENCODING`). Content types: `application/json` and `application/x-scaas-pqzv-abi`; inside a seal
the encoding is the header's `enc` (1 JSON, 2 ABI), bound as associated data (VS-32), and the plaintext is length-prefixed
(VS-33), so no reader guesses. Every endpoint and store adapter takes both; a result is answered in the request's encoding,
or the one `Accept` asks for. `requestId` and every signed digest are over raw bytes and hashes, never over an encoding; the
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

- `outcome: "verdict"`: a single-key verifier's `pqzVerdict` and its `UASig` (`pqzVerdictSig`, the shape NODE-JOB-22 takes
  as `auth`).
- `outcome: "part"`: an `msig` member's `pqzVerdict` and `part`, its `MemberSig` in the node's slot shape
  `{index, members: [], sig}` (§8).
- `outcome: "refusal"`: `refusal: {error, code, detail, retryable}`: NODE-GW-06's error body
  ([NODE-GW-06](../../node/gateway.md#NODE-GW-06): `error` and `code` both the code of §5, `detail` at most 300 characters with no
  URL) and `retryable` (VS-11); never a signature. The same object on both transports (VS-20).

`writer` is the UA that signed (the verifier, or the member). A result is self-authenticating: the client rebuilds
`PqzVerdict` from its own request (token, chain id, the token's `proofSystemId()`, the two hashes, the epoch it read,
`verdictValidUntil`) and accepts it only if equal and if the signature verifies (`requireAuthorized(verifier,
PURPOSE_PQZ_VERDICT, digest, sig)` by `eth_call`, a part as §8). Nothing in a result is trusted for having come from a store
or an endpoint; an unsigned refusal is a hint only (VS-53).

<a id="VS-11"></a>**VS-11 — Which results are kept, and how a repeat is answered.** A verifier keeps a verdict per
`(requestId, verdictValidUntil)` and returns it to a repeat of the pair, verifying nothing again, only while `now <
validUntil` (an expired request is refused at step 4 before any lookup). A request with the same `requestId` and another
`verdictValidUntil` reruns the chain checks and signs anew (re-signing is harmless, §9.5); at most 4 verdicts are kept per `requestId`, the oldest dropped first; the
proof check's answer may be reused, because `pqz-offchain(proofSystemId, statement, proof)` is a pure function of the bytes.
**Refusals are kept only after authentication:** `VERDICT_ZERO` (a function of `(token, statement, proof)` and the served
configuration, reached after every check) is kept per `requestId`, `retryable: false`; a refusal of steps 11 to 14 (chain
state: `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH`, `STATEMENT_*`, `KEY_*`; load: `RPC_UNAVAILABLE`, `BUSY`) is kept per
`(requestId, verdictValidUntil)` until `expiresAt`, `retryable: true`, so that a later fetch answers it, and a new `POST`
checks again. A refusal before authentication (steps 3 to 10) is answered and never kept: it would follow from fields outside
`requestId` that anyone holding the statement and proof could set.

<a id="VS-12"></a>**VS-12 — The reply secret, one per recipient (C5).** A sealed request carries `replySecret`. The client
draws `replyMaster`, 32 bytes from its OS RNG, fresh per request, and keeps it; for each recipient `w` (the verifier, or each
member) the copy sealed to `w` carries only:

```text
replySecret(w) = HKDF-SHA256(ikm = replyMaster, salt = empty, info = "scaas/pqz-verify/reply/v1" ‖ w, L = 32)
resultId(w)    = keccak256("scaas/pqz-verify/result-id/v1" ‖ replySecret(w) ‖ w)
resultKey(w)   = HKDF-SHA256(ikm = replySecret(w), salt = empty, info = "scaas/pqz-verify/result/v1" ‖ w, L = 32)
sealed         = nonce (12 B, OS RNG at every seal) ‖ AES-256-GCM-SIV(resultKey(w), nonce, pt, aad = resultId(w))
```

with `pt` the result in the request's encoding, length-prefixed and padded (VS-34). `w` is the 32-byte UA. AES-256-GCM-SIV
with a random nonce (as `ua-rs` `appkey.rs` already uses) tolerates a writer that writes twice. Only the client and `w` know
`replySecret(w)`: no member can derive another's `resultId` or `resultKey`, read its part or write under its id. The store
sees `resultId(w)`, which links to nothing it holds. The request objects sealed to two members differ in `replySecret` only.

## 4. The verifier's descriptor and request key

<a id="VS-15"></a>**VS-15 — The descriptor (C3).** Each signer (a single verifier UA, or each `msig` member UA) publishes,
per chain, a typed record in the domain (`"SCaaS PqzVerifier"`, `"1"`, chain id, `verifyingContract` = the registry, salt
`chainUid`):

```text
PqzVerifierDescriptor(bytes32 verifier,bytes32 signer,uint16 memberIndex,uint64 keyVersion,bytes32 kemPkHash,uint64 validFrom,uint64 validUntil,uint32 validMaxSecs,uint32 requestMaxSecs,bytes32 arweaveOwner,string[] endpoints,Store[] stores)Store(string kind,string url,uint8 retention)
```

signed by `signer` under `PURPOSE_PQZ_VERIFIER_DESCRIPTOR = keccak256("scaas.ua.purpose.pqz-verifier-descriptor.v1")`,
checked by `requireAuthorized(signer, PURPOSE_PQZ_VERIFIER_DESCRIPTOR, digest, sig)` by `eth_call` (VS-26). Carried as JSON
`{descriptor: {…named fields…, kemPk: {scheme, mlkemEk, x25519}}, sig: UASig}`; `kemPkHash = keccak256(scheme ‖ mlkemEk ‖
x25519)`, CTR-UA-32's scheme 1 (1,601 B). For a single verifier `signer = verifier` and `memberIndex = 0`; for an `msig`,
`signer` is the member in slot `memberIndex` of `msigOf(verifier)`, enabled and accepted. `validMaxSecs` and `requestMaxSecs`
are its VS-4 caps. `arweaveOwner` is the owner address of its Arweave upload key (zero without one; VS-44). `endpoints` are
its direct endpoints, `stores` the stores it polls and answers into (`kind` an adapter name, `url` its public address,
`retention` 1 deletable or 2 permanent, VS-39); credentials, and the names of the variables that hold them, never travel in
a descriptor. **Bounds** (checked before the signature, `DESCRIPTOR_INVALID`): the JSON at most 16 KiB; at most 8 endpoints
and 8 stores; each string at most 256 B; every URL `https://` with a host name; `validUntil − validFrom ≤` 30 days; the `sig`
by the bounded `UASig` decoder.

<a id="VS-16"></a>**VS-16 — Where descriptors come from; rollback, revocation, ties.** Any channel: `GET /v1/descriptor` on an
endpoint, release data or a chain profile's service list ([NET-ALL-24](../../decisions.md#net-all-24--chain-profile-carries-chain_uid-and-the-dex-list)
Change); not a store row (C12). Each is self-authenticating; a client never trusts one for its channel. The token names the
verifier on chain; the descriptor only says how to reach it. A client reads descriptors from at least two channels where it
has them and keeps, per (chain, verifier, signer), the highest `keyVersion` it has seen whose signature verifies: it never
goes back to a lower one while that one is known, and it uses it only while its window holds `now`. Two validly signed
descriptors of one signer with the same `keyVersion` and different content: that signer is refused `DESCRIPTOR_CONFLICT`
until a higher version is seen. **Revocation** is a higher version: a leaked request key is replaced by publishing the next
version, and the verifier opens envelopes sealed to a superseded version only for `rotation_grace_secs` (default 900, at
least `request_max_secs` plus a poll) after it published the next, then skips them unread (VS-18 step 1). A client served
only the old version keeps sealing to it until its `validUntil` at most, and those envelopes are not opened after the grace.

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
| 1 | (store only) the header names this signer and a key version it holds and has not superseded past the grace (VS-16), length within the bound, `expiresAt` in range and a multiple of 60 | skipped, unread |
| 2 | (store only) open under the header as AAD; the sealed `chainId`, `chainUid`, `expiresAt` and encoding equal the header's | dropped, nothing written (VS-35) |
| 3 | length, depth, named fields, encoding (VS-5, VS-7) | `BODY_TOO_LARGE`, `JSON_TOO_DEEP`, `BAD_REQUEST`, `BAD_ENCODING` |
| 4 | `expiresAt`, `verdictValidUntil` against the local clock (VS-4) | `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`, `VALID_UNTIL_RANGE` |
| 5 | `family`, `chainId`, `chainUid`, `registry` equal a served row (VS-19) | `FAMILY_NOT_SERVED`, `CHAIN_MISMATCH`, `FOREIGN_CHAIN_UID`, `FOREIGN_REGISTRY` |
| 6 | `release` listed with `set`; `set`, `proofSystemId`, `op.class` served | `UNKNOWN_RELEASE`, `SET_MISMATCH`, `PROOF_SYSTEM`, `OP_NOT_SERVED` |
| 7 | statement length, word 32 = `proofSystemId`, proof length (no RPC) | `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`, `PROOF_TOO_LARGE` |
| 8 | the field VS-3 names for the class is the one present; `subject` is the class's party where the statement says it (word 160 for a debit) | `BAD_REQUEST`, `SUBJECT_MISMATCH` |
| 9 | the subject's quota, read and not charged (VS-24); where VS-6 applies, the failed-proof bound | `SUBJECT_THROTTLED`, `PROOF_LIMIT` |
| 10 | **pin one block** (ARCH-POS-15, `rpc_policy`); every later read is at it; the authentication of VS-3 at that block (for a disclosure and a withdraw, the subject read there first) | `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` |
| 11 | freshness: the statement's `validUntilBlock` (word 416) at or above the pinned block; a debit's `sendCounter` (word 352) not below its account's (`pqzAccount`); then the subject quota is charged, once per new `requestId` | `STATEMENT_EXPIRED`, `STATEMENT_STALE` |
| 12 | the token is a proxy of `release` whose `ChainEnv` names the pinned registry and `chainUid`; `pqzSet()` = `setDigest`; `OFFCHAIN`; names `verifier` (this one, or the `msig` of which this signer is the member); the epoch; the fee | `NOT_A_TOKEN`, `RELEASE_MISMATCH`, `SET_MISMATCH`, `NOT_OFFCHAIN`, `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH` |
| 13 | the token's statement view on `op` rebuilds `statement` exactly | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 14 | every key the statement names passes CTR-PQZ-30 on its scoped record | today's `KEY_*`, `POP_*` codes |
| 15 | `pqz-offchain` answers `…01` | `VERDICT_ZERO` (counted by VS-6) |

Then it signs (§3, §8). The codes in today's service keep their meaning; new: `FAMILY_NOT_SERVED`, `SET_MISMATCH`,
`RELEASE_MISMATCH`, `OP_NOT_SERVED`, `PROOF_TOO_LARGE`, `BAD_ENCODING`, `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`,
`VALID_UNTIL_RANGE`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `SUBJECT_THROTTLED`, `PROOF_LIMIT`,
`STATEMENT_EXPIRED`, `STATEMENT_STALE`, `UNKNOWN_REQUEST` (VS-21). A disclosure statement has no `validUntilBlock` or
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
failed_proofs_max = 4              # VS-6, per (token, statementHash) per hour
rotation_grace_secs = 900          # VS-16
request_key_root_file = "…"        # VS-17, a path; never the secret itself
forwarders = []                    # VS-71: addresses of forwarding nodes with their own rate
[releases]
"0x…" = { set = "n2304-kmax4096", pqz_auth = 1 }   # 1: today's PqzAuth; 2: gas-8037's, with proofHash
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
| `POST /v1/pqz-verify` | the request (VS-1, unsealed, without `replySecret`; JSON or ABI by `Content-Type`) → `200` the result (VS-10) when it is ready within `sync_wait_ms` (default 2,000), else `202 {requestId, status: "pending"}`; or a sealed request row (VS-32) → `200` its sealed result row (VS-34), or `202 {status: "pending"}` with no id in clear |
| `GET /v1/pqz-verify/{requestId}` | query `verdictValidUntil` (required); → `200` the verdict, `202 pending`, the kept refusal object (VS-11) with its status, or `404 UNKNOWN_REQUEST` |
| `GET /v1/pqz-verify/sealed/{resultId}` | → `200` the sealed result row(s) of a sealed request, `202 pending`, or `404 UNKNOWN_REQUEST` |
| `GET /v1/descriptor` | the signer's current descriptors (VS-15) |
| `GET /v1/health` | `{status, chainId, chainUid, registry, verifier, signer}`; no secret, no endpoint URL; queue figures only on the operator's own listener |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `POST /v1/pqz-verdict` | BUILT; superseded by `/v1/pqz-verify` (C6) |

A refusal of a decoded request is the refusal result object (VS-10) as the body, its HTTP status mirroring its code; an error
before a request exists (`BODY_TOO_LARGE` 413, `BODY_TIMEOUT` 408, `JSON_TOO_DEEP`, `BAD_REQUEST`, `BAD_ENCODING` 400,
`RATE_LIMITED` 429) is NODE-GW-06's body alone. Statuses as today: `RATE_LIMITED`, `SUBJECT_THROTTLED`, `PROOF_LIMIT` 429; `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT` 503; every other refusal 422. **A
`disclose` request is always sent sealed** (C9), on this transport too, and its result comes back only sealed under its
`replySecret`: its amount is never on chain, and a verdict's `statementHash` would let whoever terminates TLS test guessed
amounts. A debit or pool request may be sent either way.

<a id="VS-21"></a>**VS-21 — Fetch by id needs no authentication.** `requestId` is known before inclusion only to whoever
holds the statement and the proof, and after inclusion the verdict is in public calldata anyway; a `resultId` is known only
to the client and the writer. A fetch of an unknown id is `404 UNKNOWN_REQUEST`, the same answer for an id never seen and one
already expired.

<a id="VS-22"></a>**VS-22 — Idempotency.** A `POST` repeat is answered by VS-11 with no second proof check; while the first
is in flight the repeat gets `202 pending`. Two endpoints of one verifier share no state; a client that fails over may make a
second endpoint verify again (harmless).

<a id="VS-23"></a>**VS-23 — Storage and retention.** A pending request and a retryable refusal are kept until `expiresAt`; a
verdict and `VERDICT_ZERO` until `max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400); then they are
deleted. The service's own store is the operator's choice (memory or a local database); a restart may lose pending requests
(the client retries; VS-22). The signing log (token, `statementHash`, `proofHash`, `validUntil`, writer), as today, is the
operator's audit record, kept for the operator's period.

<a id="VS-24"></a>**VS-24 — Bounds.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a queue place, the
per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. Added: the expiry window, VS-6 and the
**subject quota** (`subject_per_minute`): read before the authentication, so a subject over its quota costs no
`eth_call`; charged only after the authentication passed and the statement is fresh (step 11), once per new `requestId`
(another `verdictValidUntil` of a known `requestId` reruns the chain reads only, at most 60 times an hour, VS-4). A party
that received the request can therefore charge the subject's quota only with new proofs: at most `failed_proofs_max` an
hour under VS-6, and never under `pqz_auth = 2`, where a new proof fails authentication.
Nobody but the subject's own valid signature over a live statement moves its counter: neither a junk signature naming it
nor a replay of a landed op (stale at step 11). A rate on an unauthenticated route is a guard against floods, never an
authorization.

<a id="VS-25"></a>**VS-25 — The verifier fee's place.** The fee is paid on chain by the token from the statement's fee word
(CTR-PQZ-36), never by this service: no request carries a payment, no endpoint charges. The request's `verifierFee` exists
for the early `FEE_WORD_MISMATCH`. A verifier whose fee is 0 serves the same.

<a id="VS-26"></a>**VS-26 — Clients take a list; the reads that choose a recipient.** A client reaches a verifier through the
descriptor's `endpoints`, asked in order (failover); the verdict needs no majority, being self-authenticating. **The reads
that decide whom a request is sealed or sent to** (the token's `pqzVerifyConfig().verifier`, an `msig` verifier's structure,
version and accepted slots, and the `requireAuthorized` check of each descriptor) are made at one block on one RPC policy
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): under failover only on nodes the client's operator trusts; with any
discovered node only under the strict-majority option with at least three nodes; and **for a `disclose` request always under
the strict-majority option with at least three nodes**. A read that cannot meet its policy refuses on the client
(`RECIPIENT_UNVERIFIED`; nothing is sealed or sent). The other chain reads (the statement view, the verdict's check) follow
ARCH-POS-15 with the client's RPC list.

## 7. Transport 2: an external store

<a id="VS-30"></a>**VS-30 — The store is a mailbox, an option.** It keeps request rows until they expire and result rows
until they expire, lists rows by recipient, and nothing else: not a ledger, no ordering guarantee, no authority. A
deployment and a client each choose a list of stores (or none: direct only). No backend is mandatory and core code names
none; an adapter is named by its protocol (`http`, `postgrest`, `arweave`, …) in configuration.

<a id="VS-31"></a>**VS-31 — The store list.** Client and verifier configuration: `[[stores]] kind = "<adapter>"` plus that
adapter's named fields (URLs, `retention`, and the names of environment variables or files holding credentials, never a
secret in the file). Per recipient a client puts the envelope into the stores both its own list and the recipient's
descriptor name (matched by `kind` and `url`), the first `store_fanout` reachable of them (default 2); none in common: the
direct transport, else `NO_COMMON_STORE`. It fails over at `store_timeout_ms`. A writer answers into the store the request
row came from, and also into every `arweave` store its descriptor lists; the client reads a writer's results from the stores
it wrote that writer's envelope to and from that writer's `arweave` stores. A verifier polls every store in its list. A
store's answer is never mixed into another's: rows are bytes, checked by their reader.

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
1 MiB − 64}; the opener reads `len`, refuses a `len` beyond the bucket or non-zero padding (dropped as VS-35), and decodes
exactly `len` bytes, whatever the encoding and its last byte. A PQZL request falls in the 256 KiB or 512 KiB bucket, a PQZH
one in the 512 KiB (binary) or 1 MiB (JSON) bucket [estimate, VS-5]; the bucket and `enc` tell the store the encoding and
roughly the proof system. A client may pad every request to the largest bucket to hide them, at a bandwidth cost.

<a id="VS-34"></a>**VS-34 — The result row.**

```json
{ "kind": "result", "v": 1, "resultId": "0x…", "writer": "0x…", "expiresAt": "1800090000", "sealed": "0x…" }
```

`resultId` and `sealed` by VS-12, with `pt = be32(len(body)) ‖ body ‖ 0x00…` padded to 16 KiB (a verdict or part of every
CTR-PQZ-28 kind, a refusal; an ML-DSA-65 part in JSON is ≈ 7.6 KB [estimate]), or to 64 KiB for a larger one (a WebAuthn
assertion with long client data); nothing larger is written or read. `expiresAt` is the writer's write time plus
`result_keep_secs`, rounded up to the hour: independent of `verdictValidUntil` and the request's expiry, so a public result
row does not link to the landed op by its expiry. `writer`, `expiresAt` and `v` are unauthenticated hints: a store may change
them, and the reader trusts only what opens and verifies (the writer is bound inside by `resultKey(w)` and the signature).
`writer` is in clear so that a store can refuse a row whose writer is not the credential's owner (VS-37).

<a id="VS-35"></a>**VS-35 — An envelope that does not open is dropped.** No refusal is written for it (there is no reply
secret to write under) and nothing about it is signalled: ARCH-POS-13's Change on the KEM holds (the sender already knows
whether its envelope is well formed). An envelope that opens and fails a later check gets a refusal result (VS-10).

<a id="VS-36"></a>**VS-36 — The adapter interface.** Every backend implements, over its own protocol:

```text
put(row) -> Ok(id) | Refused(code)          request: id = envelopeId; result: id = resultId; the store keeps exactly the bytes
get(kind, id) -> [row]                      a request: 0 or 1 row; a result id: at most 4 rows (a writer's retries)
list(recipient, page?) -> (headers, page?)  every unexpired request header addressed to recipient, at most 256 per page;
                                            `page` continues one listing only; each poll starts a new listing
remove(kind, id) -> Ok | NotSupported       a store that cannot delete answers NotSupported; expiry is then its own
retention() -> deletable | permanent        declared by the adapter's configuration before any put (VS-39)
```

Bounds an adapter enforces on `put`: a request row within the largest bucket plus 1,618 B and a header of at most 512 B, a
result row within 64 KiB + 28 B plus its header; `now < expiresAt ≤ now + store_max_secs` (default 90,000 s, at least
`result_keep_secs` + 3,600, so every result row fits); at most 4 result rows per `resultId`; the backend's own rate limits;
a request row's id must equal `keccak256(sealed)` where the backend can compute it; refusals `ROW_TOO_LARGE`, `ROW_EXPIRY`,
`ROW_LIMIT`, `ROW_ID`, `STORE_RATE_LIMITED`, `STORE_UNAUTHORIZED`, `WRITER_MISMATCH`. A `list` returns headers only; a
verifier `get`s each body it chooses to open (VS-38). Every reader applies the same size bounds before it decodes a row it
fetched, whatever the store claims.

<a id="VS-37"></a>**VS-37 — Who may write, read and remove what.** Where the backend has credentials:

| Row | `put` | `list` / `get` | `remove` |
|---|---|---|---|
| request | anyone, under the store's rate limits (the verifier authenticates the request inside, VS-3) | its recipient's credential only | its recipient's credential only; the client never removes (expiry does) |
| result | only its `writer`, by the writer's credential (`writer` must be the credential's owner, else `WRITER_MISMATCH`) | anyone holding the `resultId` | its writer's credential only |

A store that cannot authenticate (a public one: Arweave, a chain) keeps any row from anyone and lets anyone list and read;
its readers discard what does not open and verify, and VS-41 says what everyone sees there. **The store's rules are a second
guard, never the only one:** every reader verifies every row's content against the chain (§3). Supabase's row-level security
is one such guard, with policies that let an `anon` role insert request rows only, each verifier's role list and remove only
rows addressed to it and insert result rows naming itself; the service-role key, which bypasses those policies, stays with
the store's operator and never in a verifier or a client.

<a id="VS-38"></a>**VS-38 — Polling, notification, the cost of a flood.** A verifier lists `list(recipient)` every `poll_ms`
(default 2,000) per store and keeps every `envelopeId` it has fetched until that row's `expiresAt` (at most
`request_max_secs` + 60 s of rows: a small set), skipping those. Per poll and per store it fetches at most `poll_rows_max`
bodies (default 32) and `poll_bytes_max` bytes (default 32 MiB), chosen at random among the unseen headers of the listing,
not in the store's order, so a flood ahead of an honest row only lowers its chance per poll. Requests that came through a
store draw on a chain-read budget of their own (`store_reads_per_minute`, default 120 requests reaching step 10), apart from
the direct path's. A client polls `get(result, resultId(w))` every `poll_ms` until a valid verdict or part, or
`verdictValidUntil`. A backend's push (a realtime feed, a WebSocket, a Durable Object) may wake a poller early; it is a hint,
always followed by `list` / `get`, and never carries a body that is trusted.

<a id="VS-39"></a>**VS-39 — Expiry, deletion and retention.** Rows carry `expiresAt`; a store that can delete removes them
after it (a scheduled delete, a TTL, a lifecycle rule), and a reader ignores a row past its `expiresAt` whatever the store
returns; the recipient and the writer also call `remove` on what they have used, where supported. Every store entry of a
configuration declares `retention`, before any put: `deletable` or `permanent`. Defaults by adapter: `http`, `postgrest`
deletable; `arweave` and `evm-chain` on a mainnet permanent; a public testnet store that resets or prunes (the ar.io
sandbox, a testnet chain) deletable (owner 2026-11-30). A store known only from a descriptor counts as permanent unless the
client's own configuration lists it as deletable. A permanent store keeps sealed rows for ever: allowed for the rows a
deployment and a client accept that for (owner Q6), **never for a `disclose` request**: the SDK refuses such a put before
sealing (`DISCLOSE_PERMANENT_STORE`), and an adapter whose `retention()` is permanent refuses a row its caller marks as a
disclosure.

<a id="VS-40"></a>**VS-40 — Backends.** The research note §5 compares them by every criterion. This spec fixes what each
must satisfy when used:

| Backend (adapter) | Request rows | Result rows | Conditions |
|---|---|---|---|
| a self-hosted mailbox, or the node's (`http`) | yes | yes | the HTTP mailbox API of VS-42; a node that hosts it states it in its own spec (the node is open) |
| Cloudflare (`http`, a Worker implementing VS-42) | yes | yes | VS-43 (owner Q4: specified first) |
| Supabase (`postgrest`) | yes | yes | tables `request_rows`, `result_rows` with the header columns and `sealed`; indexes on `(recipient, expiresAt)` and `resultId`; RLS as VS-37; a scheduled delete; no key and no function that opens or signs (later in detail) |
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

<a id="VS-42"></a>**VS-42 — The `http` mailbox API.** One contract for a self-hosted mailbox, the node's and the Cloudflare
Worker. Bodies are rows (VS-32, VS-34) in JSON (`application/json`) or ABI (`application/x-scaas-pqzv-abi`, VS-7), the
answer in the `Accept` encoding (default JSON); errors are NODE-GW-06's body with the store codes of VS-36. Credentials are
bearer tokens the mailbox's operator issues per recipient and per writer (`Authorization: Bearer …`); the mailbox keeps only
their SHA-256, never a key that opens or signs anything.

| Route | Credential | Answers |
|---|---|---|
| `PUT /v1/mailbox/request/{envelopeId}` | none (rate-limited per client address) | `201` stored; `200` the same bytes already stored; `400 ROW_ID` (id ≠ `keccak256(sealed)`); `413 ROW_TOO_LARGE`; `422 ROW_EXPIRY`; `429 STORE_RATE_LIMITED` |
| `GET /v1/mailbox/requests?recipient={ua}&page={token}` | the recipient's | `200 {headers: [{envelopeId, recipientKeyVersion, enc, chainId, chainUid, expiresAt, size}], page}` (at most 256, unexpired only; `page` null at the end, valid for 60 s within one listing); `401`/`403 STORE_UNAUTHORIZED` |
| `GET /v1/mailbox/request/{envelopeId}` | the recipient's | `200` the row; `404 ROW_UNKNOWN` (also once expired) |
| `DELETE /v1/mailbox/request/{envelopeId}` | the recipient's | `204`; `404 ROW_UNKNOWN` |
| `PUT /v1/mailbox/result/{resultId}` | the writer's | `201`; `403 WRITER_MISMATCH`; `409 ROW_LIMIT` (a fifth row); `413`, `422` as above |
| `GET /v1/mailbox/result/{resultId}` | none | `200 {rows: [row]}` (at most 4, unexpired only); `404 ROW_UNKNOWN` |
| `DELETE /v1/mailbox/result/{resultId}` | the writer's | `204`; `404 ROW_UNKNOWN` |
| `GET /v1/mailbox/requests/wait?recipient={ua}` | the recipient's | optional push hint: a long poll or a WebSocket that says only "new rows"; never a body |

<a id="VS-43"></a>**VS-43 — The Cloudflare adapter (owner Q4, C10).** A Worker implementing VS-42 over one R2 bucket:

- **Keys.** A request row at `req/{recipient}/{expiresAt}/{envelopeId}`, its header fields as the object's custom metadata,
  its body the row; a result row at `res/{resultId}/{n}`, `n` 0 to 3 (the Worker refuses a fifth, `ROW_LIMIT`). `list` is an
  R2 prefix listing of `req/{recipient}/` with metadata, the Worker dropping keys whose `expiresAt` has passed.
- **Expiry.** Every read and list filters by `expiresAt` (an expired row is never returned); a Cron Trigger deletes expired
  objects hourly; an R2 lifecycle rule deleting objects older than 2 days is the backstop (it acts per day and may lag up to
  24 h [cited, research §5.1], so it is never the expiry itself).
- **Credentials.** The SHA-256 of each recipient's and writer's token in a Worker secret or a KV namespace used for tokens
  only (KV's delay only delays a new token); the Workers rate-limiting binding per client address on `PUT request`.
- **Consistency.** R2 is read-after-write consistent for objects and listings [unconfirmed: Cloudflare's R2 consistency page
  not fetched in this round; to be confirmed before the build]; KV and D1 hold no rows (C10). A Durable Object per recipient
  may serve the push hint, holding no row.
- **Limits.** A row is at most ≈ 1.05 MB, inside R2's object and the Worker's request limits [cited, research §5.1, for R2's
  5 GiB per PUT].
- **No secret of a verifier** in the Worker, its bindings or its logs: no signing key, no request KEM key, no reply secret.

<a id="VS-44"></a>**VS-44 — Rows on Arweave (owner Q6, Q8).** Each row is an ANS-104 item built and signed by `ua-rs`
([CLI-UAL-64](../../clients/ua-libraries.md#CLI-UAL-64)) with the writer's upload key, never its verdict key; uploaded to a
list of bundlers and read from a list of gateways by `scaas-rpc` ([CLI-RPC-13](../../clients/scaas-rpc.md#CLI-RPC-13)).
Tags: `scaas-pqzv-v = 1`, `scaas-pqzv-kind = result | request`; a result row adds `scaas-pqzv-result-id = resultId`; a request
row (an option, never `disclose`) adds the header's fields as tags (`scaas-pqzv-recipient`, `…-key-version`, `…-enc`,
`…-chain-id`, `…-chain-uid`, `…-expires-at`, `…-envelope-id`). A reader of results queries by the `resultId` tag **and** the
owner `arweaveOwner` from the writer's descriptor (VS-15), so items anyone else posts under that tag are never fetched;
it downloads at most 4 items per (`resultId`, owner), each refused above VS-34's bound by the size the gateway reports and
again after download, and tries to open each. A verifier lists request items by its recipient tag and applies VS-38. On
Arweave `expiresAt` has no effect on retention (VS-39): the reader ignores a row past it.

## 8. `msig` verifiers

<a id="VS-50"></a>**VS-50 — One request, one envelope per member.** For a verifier that is an `msig` (one level, CTR-PQZ-28),
the client reads `msigOf(verifier)`, its version (`msigStateOf(verifier).version`) and its accepted and enabled slots at one
block (VS-26), takes each such member's descriptor (VS-15, `memberIndex` = its slot), and sends the request (one
`verdictValidUntil`, one `replyMaster`, each member its own `replySecret`, VS-12) to each: direct to the member's endpoints,
or one sealed row per member. It may skip members until the expected weight reaches the threshold, and add more after a
timeout.

<a id="VS-51"></a>**VS-51 — A member's part.** A member runs every check of §5 on its own (its own RPC list and policy), then
signs as the registry's `msig` arm verifies a member: over `md = memberDigest(verifier, uaMessage(MSIG, PURPOSE_PQZ_VERDICT,
verdictDigest))` under `PURPOSE_MEMBER` (a derived member: its kind's message; a native member: `UAAuth(member,
PURPOSE_MEMBER, md)` in the registry's domain), where `verdictDigest` is the `PqzVerdict` digest in the token's domain. Its
result is `outcome: "part"` with `part: {index, members: [], sig}`. The member signs nothing else and never another member's
part.

<a id="VS-52"></a>**VS-52 — Assembly by anyone.** A pure function (in `ua-rs`, used by the SDK; any relayer or the node may
run the same): given the `msig`'s structure and version at a block and the parts for one `PqzVerdict`, keep the parts whose
index is an accepted, enabled slot and whose signature verifies, sort by index, take the shortest prefix whose weight reaches
the threshold (the registry fails a part after the threshold), and build `UASig{keyData: "", signature: tag, members:
[parts]}` with `tag` the structure's version tag ([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74): empty at version 0,
else the version as 8 bytes big-endian). The assembler checks the result by `eth_call` of `requireAuthorized(verifier,
PURPOSE_PQZ_VERDICT, verdictDigest, sig)` before use. Parts made for different `verdictValidUntil` never combine (different
digests).

<a id="VS-53"></a>**VS-53 — Fewer than k; refusals.** No verdict exists; the op waits. Until `verdictValidUntil` the client
may ask more members, or the same members on another endpoint or store. After it the parts are useless; the client sends a
new request with a later `verdictValidUntil` (a new pair under VS-11), and members re-check and re-sign. A refusal carries no
signature, so it is a hint: the client reads every row of a member's `resultId` (at most 4), keeps reading until a valid part
or `verdictValidUntil`, and a valid part always wins over a refusal; parts are never mixed with a refusal. A member that only
refuses is reported by its code.

<a id="VS-54"></a>**VS-54 — Member key rotation.** A member's KEM key rotates by a new descriptor version, with no chain write.
A member's **signing** key does not rotate in place: a derived member's id comes from its key, so a new signing key is a new
member through `updateMsig` ([CTR-UA-44](../../contracts/accounts.md#CTR-UA-44)), which changes the token's frozen
`pqzVerifierShape`: the token then refuses every `OFFCHAIN` check (`PqzVerifierChanged()`) until its owner re-assigns the
verifier through the notice period (CTR-PQZ-28's transfer), and a **fixed** verifier cannot rotate a member without freezing
the token for ever (owner Q5: kept). Operators plan member changes as verifier transfers; clients show the stored shape's
members.

<a id="VS-55"></a>**VS-55 — A store carries the parts.** Each member writes its own result row under its own
`resultId(member)`, sealed under its own `replySecret(member)` (VS-12), so no member reads another's part, writes under its
id, or needs to be online with another. A client that dies may restart from its request and `replyMaster`, which the SDK
keeps until the op lands or `expiresAt` passes.

## 9. Security

<a id="VS-60"></a>**9.1 Custody.** The verdict signing key (and every member's) lives in the verifier's own infrastructure,
an HSM where possible, never in a store, a store function, a Worker or an edge function: a hosted function's secrets are
readable by its operator. So do the request KEM key and its `request_key_root` (VS-17). A store holds no key of anyone; its
credentials only admit writes, lists and removes. A relayer or the node forwards, never signs a verdict (NODE-JOB-22); the one
request signature a relayer makes is VS-71's.

<a id="VS-61"></a>**9.2 Denial of service.** Before any RPC a verifier spends one body download and one decapsulation (store,
up to `poll_bytes_max` per poll) or one body read (direct) and the checks of §5 steps 1 to 9; then one `requireAuthorized`
`eth_call` before the chain reads and the proof. Every request expires (VS-4), every row expires (VS-39), every route and
store is bounded (VS-5, VS-24, VS-36, VS-38). A flood of junk envelopes costs the flooder the store's rate limit and costs the
verifier at most VS-38's per-poll bytes and rows; picked at random, honest rows keep a chance per poll. The subject quota
bounds one subject only: a fresh native id is a subject with no registration, so a flood of well-formed requests from fresh
keys is bounded only by the per-address rate (direct), the store-path read budget (VS-38) and the queue; such requests fail at
step 13 or 14 (the key holds no PQZ account). A verifier whose store is flooded is still reached on the
direct transport, to which clients fail over.

<a id="VS-62"></a>**9.3 Privacy.** The verifier learns the public statement and proof (the parties, the token, the op)
before inclusion, as today, plus the request's signature (for a debit the op's `pqzAuth`) and the client's network address on
the direct path. **With `pqzAuth` it holds everything needed to land the op itself** once it has a verdict (a single-key
verifier at once; an `msig` member only with k parts, which VS-12 keeps from it), at a time of its choice until
`validUntilBlock` or the account's next debit: the effect is the op the holder signed (T27), so this is information, not a
break. A client abandons an op only by making it unlandable: a later debit of the same account (its `sendCounter` moves) or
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
fits one transaction once (`sendCounter`, `validUntilBlock`), and a relayer may already swap one valid verdict for another
(NODE-JOB-22).

<a id="VS-65"></a>**9.6 Availability.** Lists of endpoints per signer (VS-26), lists of stores (VS-31), lists of RPC endpoints
everywhere (ARCH-POS-15); a member offline costs nothing while the others reach the threshold. A store or a transport can
withhold, delay or drop; it cannot forge, alter, or make a client accept anything (CTR-PQZ-81). The verifier itself can still
refuse or delay (the trust model of spec 3f §2, unchanged).

## 10. Clients, the node, the pool

<a id="VS-70"></a>**10.1 Clients.** The SDK builds the request from the op it is preparing (the statement, the proof, the op's
`pqzAuth`, the token's config read through `scaas-rpc`), sends it to the verifiers before it hands the op to anyone (VS-6),
keeps `replyMaster` and the request until the op lands or expires, picks endpoints and stores from descriptors and its
configuration (VS-16, VS-26, VS-31, VS-39), checks results and assembles parts. `ua-rs`, the one signer, signs nothing new for
a debit (its `pqzAuth` is the op's, after the proof under gas-8037's release); it signs `PqzVerifyRequest` for a withdraw and
a disclosure (one new purpose in its signing table), seals envelopes (`seal`, BUILT), derives `replySecret`, `resultId` and
`resultKey`, opens results, encodes and decodes both encodings, and runs the assembly of VS-52. clientkeys gets the same
functions for the vectors.

<a id="VS-71"></a>**10.2 The node and relayers.** The node is open: what it guarantees lives in its own spec. What follows
from this spec for it, SPECIFIED for its own round: (a) its verdict fetch (NODE-JOB-22) moves to `POST /v1/pqz-verify`; a
debit's job already carries `pqzAuth`, so the node builds the request from the job and chooses `verdictValidUntil` and
`expiresAt` itself (VS-4); no new job field is needed for a debit; (b) a node may host the `http` mailbox of VS-42, or forward
direct requests, as a service of its own, holding no key; it then applies its own per-client limit, and a verifier may list it
in `forwarders` to rate it apart from one client address (its subject quotas still apply); (c) a node or relayer dials only
endpoints in its own configuration, or a descriptor's URLs through its SSRF guard ([admin-auth.md](../../node/admin-auth.md#mesh-peer-url)),
checked at every dial, with no redirects followed; the SDK too refuses a non-HTTPS URL and a redirect. A relayer may do the
same. Neither signs a verdict. **One request signature is allowed:** for a pool withdraw whose context word names its
address as `relayer`, the key of that address (for the node: the lane key it named there) signs that request's
`PqzVerifyRequest` under `PURPOSE_PQZ_VERIFY_REQUEST` (owner Q1): typed, off chain, it authorizes nothing and gives the key no
contract role.

<a id="VS-72"></a>**10.3 The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-31) the verifier serves the pool's
PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, authenticated by its depositor signature,
`poolAuth`), `poolNoteOut` (the withdraws, `requestSig` by the context word's relayer or recipient), `poolRagequit` (by its
depositor signature, `poolAuth`); `transfer` covers the deposit's step 1 (op 1 to the sink, `pqzAuth`). For `poolNoteOut` the
verifier rebuilds the context word from `op.args` (the `PoolWithdraw` fields), compares it with the statement's, and takes
`relayer` and `recipient` from it (VS-3). Their statement views, lengths, ids and the depositor signature's typed struct come
from the pool's spec, which states whether that struct binds the proof (if not, VS-6 applies); this spec reserves the class
names and applies every rule above. A request is never signed by the note's owner, whose identity the pool hides.

## 11. Vectors

<a id="VS-80"></a>**VS-80 — Planned, `smartcontracts/vectors/pqz/verify_request.json`.** Written by a forge test (the typed
digests) and by the `ua-rs` vector writer (the derivations, seals with fixed randomness under its test hook), read by `ua-rs`,
clientkeys, `scaas-pqz-verifier`, the node and the Cloudflare Worker (headers, `envelopeId`, the store bounds):

- `requestId` from the `pqz/statement_*.json` rows and their proofs; the same request in JSON and ABI giving the same
  `requestId`, digests and verdict; an ABI form that does not re-encode to itself (`BAD_ENCODING`);
- the `PqzAuth` digest of a statement in both forms (`pqz_auth = 1`, and 2 with `proofHash`), typehashes pinned like
  `PqzVerdictTypehashIsPinned`; a `PqzVerifyRequest` digest for a withdraw and for a disclosure;
- `PqzVerifierDescriptor` digests (one endpoint, two stores; a member row); a descriptor over each bound refused;
- the request header AAD with its types; a sealed envelope with fixed randomness, its `envelopeId`, and an edited header that
  fails to open;
- `replySecret`, `resultId` and `resultKey` for two members from one `replyMaster`; a result seal with a fixed nonce;
- the framing and padding of both buckets' edges, a body whose last byte is `0x00`, a `len` past the bucket;
- an `msig` assembly row (three parts out of order, threshold two, the expected `members` list) at version 0 and at version 1
  (the tag `0x0000000000000001`); a part after the threshold dropped; a part at a slot not accepted dropped; parts for two
  `verdictValidUntil` that never combine;
- JSON depth: a request with an `msig` member's `pqzAuth` at depth 5 accepted, one level more refused.

## 12. Open questions for the owner

Only those the rules do not answer:

| # | Question | Proposal |
|---|---|---|
| Q1 | Who signs a pool withdraw's request, which has no UA authority? | **Answered (owner 2026-11-30): as proposed**: the relayer the withdraw's context word binds, or the recipient; never the note's owner (VS-3, VS-71) |
| Q2 | The subject's request signature (C1) is a second signature beside `pqzAuth`; for an `msig` subject a second round of members. Accept it, or take the op's own `pqzAuth` as the request signature for debits? | **Answered (owner 2026-11-30, replaces C1): reuse the operation's `pqzAuth`** (no second signature; convenient for users and `msig` subjects): the verifier authenticates a debit's request by the `PqzAuth` signature over the statement, as the token will on chain; the proof is not under it, so a statement takes a bounded number of failed proofs and a failure never blocks that statement's honest request; a request with no `pqzAuth` (a pool withdraw) is signed as Q1 says; `PqzAuth` gains `proofHash` in round gas-8037's contract release (owner 2026-11-30), so from that release the one signature binds the proof and the failed-proof bound is only for tokens of earlier releases (VS-3, VS-6) |
| Q3 | The request key in an off-chain descriptor (C3), or in an on-chain record (a registry change)? | **Answered (owner 2026-11-30): as proposed**: the request key in the signed off-chain descriptor (C3); no registry change |
| Q4 | Which store adapters to specify in detail first? | **Answered (owner 2026-11-30): Cloudflare first** (the `http` adapter served by a Worker, VS-42, VS-43); the others later (research §5.4) |
| Q5 | Member rotation of an `msig` verifier freezes the token until a transfer through the notice (VS-54). Accept, or a later contract change (the shape without accepted flags, or rotation within an `msig` id)? | **Answered (owner 2026-11-30): keep today's behaviour**: a member change refuses `PqzVerifierChanged()` until the verifier is re-assigned through the notice period (a safety check: the signer set cannot change without the owner and the holders' notice); documented, no contract change |
| Q7 (research note) | Keep hex in the request envelope? | **Answered (owner 2026-11-30): both encodings accepted**: JSON with hex for the byte fields, and a binary encoding of the same named fields; every endpoint and store adapter takes both; a client may use either (VS-7) |
| Q8 (research note) | Results on Arweave, given the cost? | **Answered (owner 2026-11-30): yes**, the decentralised path for results (small, public anyway) (VS-44) |
| Q6 | May a client put a request into a permanent store at all (VS-39, VS-62)? | **Answered (owner 2026-11-30): yes**: a permanent store (Arweave) may hold requests as well as results, an option per deployment and client; the request stays sealed to its verifiers, and its permanence (harvest-now-decrypt-later against the hybrid KEM) is an accepted cost of that option; **except a disclosure request** (disclose-sender / -receiver / -auditor), whose content is never on chain: it never goes to a permanent store (owner 2026-11-30); a public testnet store (one that resets or prunes) does not count as permanent (owner 2026-11-30) (VS-39) |
| Q9 | On a release without `PqzAuth.proofHash`, VS-6 cannot fully keep "never blocking": a party that received the same request (a hostile `msig` member, a forwarder the client chose) can post 4 junk proofs of that statement to another member before that member reads the client's envelope (a store poll is 2 s), and the honest proof is then `PROOF_LIMIT` for up to an hour; the client's only way out is a new op (a new statement, a new `pqzAuth`). From gas-8037's release on the case cannot arise. | Accept for releases before gas-8037 (every chain is test-only today); the alternative, serving those releases on the BUILT `/v1/pqz-verdict` only, drops the store transport for them |
| Q10 | A `disclose` request must be sealed (C9) and a seal holds at most 1 MiB. A subject whose signature object exceeds ≈ 915,000 B in ABI (≈ 190 ML-DSA-87 leaf signatures, ≈ 260 ML-DSA-65, only a two-level `msig` subject; the decoder admits 256) cannot send one [estimate, VS-5]. | Refuse by name (`REQUEST_TOO_LARGE_FOR_SEAL`), no unsealed fallback |
