# Spec: the PQZ verifier as a service (direct and external-store transports, `msig` assembly)

2026-11-30. Status of every section: **SPECIFIED** (nothing built). Everything cryptographic is **UNAUDITED**. It specifies
the owner's ruling [CTR-PQZ-81](../../decisions.md#ctr-pqz-81--the-pqz-verifier-runs-as-a-service-with-two-transports-direct-and-an-external-store-as-a-mailbox) for the off-chain verifier of `OFFCHAIN` PQZ tokens
([CTR-PQZ-28](../../contracts/pq-zero-knowledge.md#CTR-PQZ-28), [CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29),
[CTR-PQZ-30](../../contracts/pq-zero-knowledge.md#CTR-PQZ-30), [CTR-PQZ-36](../../contracts/pq-zero-knowledge.md#CTR-PQZ-36)).
Background, field list, prior art, store backends and costs: the research note
[2026-11-30-pqz-verifier-service.md](../../research/2026-11-30-pqz-verifier-service.md). Rule ids here are local (`VS-n`); a
build round gives them `CTR-PQZ-*` / `CLI-*` / `NODE-*` ids and `decisions.md` entries. **No contract changes:** `PqzVerdict`,
its typehash, the token's `_check` and the registry are untouched; the new signed records are checked off chain through
views that exist today. **Scope: EVM**, the only family with `OFFCHAIN` PQZ tokens; a family that gets one takes the same
formats in its own round. Owner 2026-11-30: spec only; no build plan here.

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

**Applied, not reopened:** CTR-PQZ-81 (two transports, one format, named fields; the store an interface named by no vendor
in core code; a store or transport withholds or delays, never forges; each result signed by its verifier and checked by the
client; `msig` parts assembled by anyone; the signing key never in the store; requests encrypted to each verifier's KEM key;
signed by the subject UA, size-bounded, rate-limited, expiring; request id = hash of (token, `statementHash`, `proofHash`);
lists of endpoints and stores with failover; a mailbox, not a ledger, as the 2026-11-25 correction says);
[ARCH-POS-13](../../decisions.md#ARCH-POS-13) (no decryption oracle; the KEM is outside it by its Change of 2026-11-13);
[ARCH-POS-15](../../decisions.md#ARCH-POS-15) (lists, failover, strict majority); ARCH-POS-31's Change of 2026-11-30 on
branch `pqz-anonymity` (the pool's PQZH relations are served by `OFFCHAIN` verifiers too); CTR-UA-32's KEM scheme 1; the
registry's `msig` verify rule (`UARegistry._msig`, [CTR-UA-37](../../contracts/accounts.md#CTR-UA-37),
[CTR-UA-38](../../contracts/accounts.md#CTR-UA-38)); [NODE-JOB-22](../../node/job-api.md#NODE-JOB-22) (the node is keyless
and rebuilds the verdict). Owner 2026-11-30: the store is an option per deployment and per client, a configured list with
failover; no backend is mandatory; testnets of Arweave, a chain or a public topic may serve this temporary data.

**Controller calls** (the simplest choice consistent with the rules; the owner may override):

| # | Call | Why |
|---|---|---|
| C1 | The subject signs a new typed `PqzVerifyRequest` that binds `requestId` (hence the proof), not the op's `pqzAuth` | CTR-PQZ-81 asks for a signature over the request; one that binds only the statement lets whoever saw it spend the subject's quota with junk proofs (research F-5) |
| C2 | The request fixes the verdict's `validUntil` (`verdictValidUntil`) | the only field of `PqzVerdict` a verifier chose; `msig` members must sign one digest (research F-1) |
| C3 | A verifier's request KEM key is published in a typed descriptor signed by the verifier UA, or by each `msig` member, off chain | most verifier kinds hold no CTR-UA-32 record (an EOA, `p256`, an `msig` never); a descriptor rotates without a chain write (research F-4) |
| C4 | The store's row key is `envelopeId = keccak256(sealed bytes)`, not `requestId`; `requestId` is sealed | a clear `requestId` links the row to the landed op for anyone (research T-4); CTR-PQZ-81's "blob and its id" holds |
| C5 | Results go to the store under an unlinkable `resultId` and encrypted with a symmetric key from a secret the request carries | a result is small and may sit in a public store; nothing in it links to the request row or the op |
| C6 | `POST /v1/pqz-verdict` (BUILT) stays until the node's fetch moves to `POST /v1/pqz-verify`, then goes to `legacy/` | the new route requires the subject's signature; the node needs the job to carry it first (VS-71) |

## 1. Model and flows

Roles: the **client** (the SDK with `ua-rs`; or a relayer or the node forwarding a client's signed request), the
**verifier** (the UA the token names, a process under its own operator), an **`msig` member** (a verifier member that
verifies and signs its part on its own), the **store** (a mailbox: keeps and lists bytes, trusted for nothing), the
**chain** (read through a list of RPC endpoints). Two transports carry the same request and result objects.

Direct (VS-20 … VS-26):

```mermaid
sequenceDiagram
  participant C as client (SDK + ua-rs)
  participant R as RPC list
  participant V as verifier (one of its endpoints)
  C->>R: pqzVerifyConfig(), proofSystemId(), statement view (ARCH-POS-15)
  C->>C: build request, requestId, sign PqzVerifyRequest (subject UA)
  C->>V: POST /v1/pqz-verify (named fields)
  V->>V: bounds, route filter, expiry (no RPC yet)
  V->>R: requireAuthorized(subject, …) eth_call; token code, config, statement view, keys
  V->>V: pqz-offchain(statement, proof)
  V-->>C: 200 result, or 202 pending
  C->>V: GET /v1/pqz-verify/{requestId} (later, or another endpoint)
  C->>R: requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig) eth_call
  C->>C: verdict checked; job or transaction carries it
```

External store, an `msig` verifier with members M1 … Mn (VS-30 … VS-41, VS-50 … VS-55):

```mermaid
sequenceDiagram
  participant C as client
  participant S as stores (list)
  participant M as member Mi (each on its own)
  participant R as RPC list
  C->>R: msigOf(verifier), accepted slots; descriptors (signed)
  C->>C: one request; per member: seal to Mi's descriptor key, header as AAD
  C->>S: put(request row) to each listed store
  M->>S: list(recipient = Mi, after cursor) by polling, or on a push hint
  M->>M: open; same checks as direct; sign its MemberSig part
  M->>S: put(result row under resultId, sealed to the request's reply secret)
  C->>S: get results by resultId for each member
  C->>C: open; check each part; assemble k parts (strictly increasing index, stop at threshold)
  C->>R: requireAuthorized(verifier, …, assembled UASig) eth_call
```

## 2. The request

<a id="VS-1"></a>**VS-1 — The request object, named fields only.** The same object on both transports (JSON; bytes as `0x`
hex, `uint64` times as decimal strings as in NODE-JOB-22, `chainId` a number as today's route). Unknown fields are refused
(`BAD_REQUEST`); nothing is a packed blob beyond the statement, the proof and signatures.

```json
{ "v": 1, "family": "evm", "chainId": 22779, "chainUid": "0x…", "registry": "0x…",
  "token": "0x…", "release": "0x…", "set": "n2304-kmax4096", "setDigest": "0x…", "proofSystemId": "0x…",
  "verifier": "0x…", "pqzVerifierEpoch": 2,
  "op": { "class": "transfer", "entry": "mtxConfidentialTransfer", "args": {…}, "binding": "0x…" },
  "statement": "0x…", "proof": "0x…", "verifierFee": "0",
  "verdictValidUntil": "1800000300", "expiresAt": "1800000600",
  "subject": "0x…", "subjectSig": { "keyData": "0x", "signature": "0x…", "members": [] },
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
| `verdictValidUntil` | decimal string (uint64), unix s | the `validUntil` the verdict carries (VS-4) |
| `expiresAt` | decimal string (uint64), unix s | the request's expiry: no work starts after it; the store drops the row after it |
| `subject`, `subjectSig` | bytes32, `UASig` | the statement's party and its signature over VS-3 |
| `replySecret` | bytes32 | store transport only (absent on the direct transport): the client's fresh random secret for its results (VS-12) |

<a id="VS-2"></a>**VS-2 — The request id.** `requestId = keccak256(abi.encode(token, statementHash, proofHash))` with
`statementHash = keccak256(statement)` and `proofHash = keccak256(proof)`, the two hashes `PqzVerdict` carries. Always
recomputed by whoever uses it, never read from a request. It is the dedup key of the verifier and the fetch key of the
direct transport.

<a id="VS-3"></a>**VS-3 — The subject's signature (C1).** Typed EIP-712 in the token's own domain (`"SCaaS PqzToken"`, `"1"`,
chain id, token, salt `chainUid`), as the verdict:

```text
PqzVerifyRequest(bytes32 requestId,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)
```

signed by the subject UA under `PURPOSE_PQZ_VERIFY_REQUEST = keccak256("scaas.ua.purpose.pqz-verify-request.v1")` as any UA
signs a purpose digest (a native id `UAAuth` in the registry's domain; a derived key its kind's message; an `msig` its
members), and checked by an `eth_call` of `IUARegistry.requireAuthorized(subject, PURPOSE_PQZ_VERIFY_REQUEST, digest,
subjectSig)` on the token's registry (a revert is `SUBJECT_SIG_INVALID`). No registry change: the registry checks any
purpose. The subject is the statement's `fromUA` for a debit; for `disclose` the leg's owner whose disclosure is asked; for
the pool's classes, VS-72. The signature binds the proof through `requestId`, the verifier (a request cannot be spent at
another verifier's quota) and both expiries. It authorizes nothing on chain; it only admits a request.

<a id="VS-4"></a>**VS-4 — The verdict's `validUntil` comes from the request (C2).** A verifier signs `PqzVerdict` with
`validUntil = verdictValidUntil` when `now < verdictValidUntil ≤ now + valid_max_secs` (its configuration, 60 to 3,600 s,
as today's `valid_minutes` 1 to 60); else `VALID_UNTIL_RANGE`. On the direct transport `"0"` lets a single verifier choose
`now + valid_secs` as today; an `msig` member refuses `"0"` (`VALID_UNTIL_RANGE`). `expiresAt` is at most `verdictValidUntil`
when that is non-zero, and `now < expiresAt ≤ now + request_max_secs` (default 600 s), else `REQUEST_EXPIRED` or
`REQUEST_TOO_LONG`.

<a id="VS-5"></a>**VS-5 — Bounds of a request.** The body limit is set at start from the served sets and proof systems: the
largest served statement plus the largest served `MAX_PROOF(id)` (98,304 B PQZL; 327,680 B PQZH), doubled for hex, plus
8 KiB; JSON depth at most 4 below the request object; both checked before decoding (today's rule, `BODY_TOO_LARGE`,
`JSON_TOO_DEEP`). The statement's length must be one of the set's lengths for its op, the proof at most `MAX_PROOF(id)`
(`STATEMENT_LENGTH`, `PROOF_TOO_LARGE`). At most 819,200 B of plaintext at `n2304-kmax4096` with PQZH served
[estimate: 2 · (83,072 + 327,680) + 8,192, the pool's statements not yet specified], under `ua-rs` `seal`'s 1 MiB.

## 3. The result

<a id="VS-10"></a>**VS-10 — The result object.** One of three outcomes, named fields:

```json
{ "v": 1, "requestId": "0x…", "writer": "0x…", "verdictValidUntil": "1800000300",
  "outcome": "verdict",
  "pqzVerdict": { "token": "0x…", "chainId": 22779, "proofSystemId": "0x…", "statementHash": "0x…",
                  "proofHash": "0x…", "pqzVerifierEpoch": 2, "validUntil": "1800000300" },
  "pqzVerdictSig": { "keyData": "0x", "signature": "0x…", "members": [] } }
```

- `outcome: "verdict"`: a single-key verifier's `pqzVerdict` and its `UASig` (`pqzVerdictSig`, the shape NODE-JOB-22 takes
  as `auth`).
- `outcome: "part"`: an `msig` member's `pqzVerdict` and `part: {index, sig}`, its `MemberSig{index, [], sig}` (§8).
- `outcome: "refusal"`: `refusal: {error, detail}`, a named code of §5 and at most 300 characters of detail with no URL
  (as NODE-GW-06's rule), never a signature.

`writer` is the UA that signed (the verifier, or the member). A result is self-authenticating: the client rebuilds
`PqzVerdict` from its own request (token, chain id, the token's `proofSystemId()`, the two hashes, the epoch it read,
`verdictValidUntil`) and accepts it only if equal and if the signature verifies (`requireAuthorized(verifier,
PURPOSE_PQZ_VERDICT, digest, sig)` by `eth_call`, a part as §8). Nothing in a result is trusted for having come from a store
or an endpoint.

<a id="VS-11"></a>**VS-11 — Which results are kept, and how a repeat is answered.** A verifier keeps a result per
`(requestId, verdictValidUntil)`. A repeat of the same pair returns the kept result and verifies nothing again. A request with
the same `requestId` and another `verdictValidUntil` reruns the chain checks and signs anew (re-signing is harmless, §9.5);
the proof check's answer may be reused, because `pqz-offchain(proofSystemId, statement, proof)` is a pure function of the
bytes. A refusal is kept only when it follows from the bytes alone (`VERDICT_ZERO`, `STATEMENT_LENGTH`,
`STATEMENT_PROOF_SYSTEM`, `PROOF_SYSTEM`, `PROOF_TOO_LARGE`, `UNKNOWN_ENTRY`, `BAD_REQUEST`); one that follows from chain state
or load (`EPOCH_MISMATCH`, `FEE_WORD_MISMATCH`, `RPC_UNAVAILABLE`, `BUSY`, …) is answered and not kept, so a retry checks again.

<a id="VS-12"></a>**VS-12 — The reply secret (C5).** On the store transport the request carries `replySecret`, 32 bytes from
the client's OS RNG, fresh per request. For each writer `w` (the verifier, or each member):

```text
resultId(w)  = keccak256("scaas/pqz-verify/result-id/v1" ‖ replySecret ‖ w)
resultKey(w) = HKDF-SHA256(ikm = replySecret, salt = empty, info = "scaas/pqz-verify/result/v1" ‖ w, L = 32)
sealed       = nonce (12 B, OS RNG at every seal) ‖ AES-256-GCM-SIV(resultKey(w), nonce, result JSON, aad = resultId(w))
```

AES-256-GCM-SIV with a random nonce (as `ua-rs` `appkey.rs` already uses) tolerates a writer that writes twice. Only the
client and the writer know `replySecret`; the store sees `resultId`, which links to nothing it holds.

## 4. The verifier's descriptor and request key

<a id="VS-15"></a>**VS-15 — The descriptor (C3).** Each signer (a single verifier UA, or each `msig` member UA) publishes,
per chain, a typed record in the domain (`"SCaaS PqzVerifier"`, `"1"`, chain id, `verifyingContract` = the registry, salt
`chainUid`):

```text
PqzVerifierDescriptor(bytes32 verifier,bytes32 signer,uint16 memberIndex,uint64 keyVersion,bytes32 kemPkHash,uint64 validFrom,uint64 validUntil,string[] endpoints,string[] stores)
```

signed by `signer` under `PURPOSE_PQZ_VERIFIER_DESCRIPTOR = keccak256("scaas.ua.purpose.pqz-verifier-descriptor.v1")`,
checked by `requireAuthorized(signer, PURPOSE_PQZ_VERIFIER_DESCRIPTOR, digest, sig)` by `eth_call`. Carried as JSON
`{descriptor: {…named fields…, kemPk: {scheme, mlkemEk, x25519}}, sig: UASig}`; `kemPkHash = keccak256(scheme ‖ mlkemEk ‖
x25519)`, CTR-UA-32's scheme 1 (1,601 B). For a single verifier `signer = verifier` and `memberIndex = 0`; for an `msig`,
`signer` is the member in slot `memberIndex` of `msigOf(verifier)`, enabled and accepted. `endpoints` are its direct
endpoints (HTTPS URLs), `stores` the store entries it polls (VS-31's configuration form). A client takes, per signer, the
highest `keyVersion` whose window holds `now`.

<a id="VS-16"></a>**VS-16 — Where descriptors come from.** Any channel: `GET /v1/descriptor` on an endpoint, a `descriptor`
row in a store, release data or a chain profile's service list ([NET-ALL-24](../../decisions.md#net-all-24--chain-profile-carries-chain_uid-and-the-dex-list) Change). Each is
self-authenticating; a client never trusts one for its channel. The token names the verifier on chain; the descriptor only
says how to reach it.

<a id="VS-17"></a>**VS-17 — The request key is the verifier's own.** A KEM key used for nothing else: never a CTR-UA-32
chat key, never an opening KEM key, never a holder's key. Drawn fresh by the operator, or derived as K3-6b derives the
opening key, with the label `"scaas.kem.pqz-verifier-request.1" ‖ signer ‖ chainUid(32) ‖ be64(keyVersion)`. It lives in the
verifier's own infrastructure beside its process, never in a store or a store function. Rotation is a new `keyVersion`;
an old version stays readable for its window so that envelopes sealed just before a rotation still open, then is erased.
It is never the verdict signing key and never derived from it.

## 5. The checks and the refusals

<a id="VS-18"></a>**VS-18 — Every field checked against the chain, cheapest first, the proof last.** In order; the first
failure answers its code:

| # | Check | Refusal |
|---|---|---|
| 1 | (store only) the header names this signer and a key version it holds, length within the bound, `expiresAt` in range | skipped, unread |
| 2 | (store only) open under the header as AAD; the sealed `chainId`, `chainUid`, `expiresAt` equal the header's, and the header's `recipient` is the sealed `verifier` or one of its `msig` members | dropped, nothing written (VS-35) |
| 3 | length, depth, named fields (VS-5) | `BODY_TOO_LARGE`, `JSON_TOO_DEEP`, `BAD_REQUEST` |
| 4 | `expiresAt`, `verdictValidUntil` against the local clock (VS-4) | `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`, `VALID_UNTIL_RANGE` |
| 5 | `family`, `chainId`, `chainUid`, `registry` equal a served row (VS-19) | `FAMILY_NOT_SERVED`, `CHAIN_MISMATCH`, `FOREIGN_CHAIN_UID`, `FOREIGN_REGISTRY` |
| 6 | `release` listed with `set`; `set`, `proofSystemId`, `op.class` served | `UNKNOWN_RELEASE`, `SET_MISMATCH`, `PROOF_SYSTEM`, `OP_NOT_SERVED` |
| 7 | statement length, word 32 = `proofSystemId`, proof length (no RPC) | `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`, `PROOF_TOO_LARGE` |
| 8 | `subject` is the statement's party (word 160 for a debit) | `SUBJECT_MISMATCH` |
| 9 | the subject's quota, then `requireAuthorized` on VS-3 | `SUBJECT_THROTTLED`, `SUBJECT_SIG_INVALID` |
| 10 | at one block (ARCH-POS-15, `rpc_policy`): the token is a proxy of `release` whose `ChainEnv` names the pinned registry and `chainUid`; `pqzSet()` = `setDigest`; `OFFCHAIN`; names `verifier` (this one, or the `msig` of which this signer is the member); the epoch; the fee | `NOT_A_TOKEN`, `RELEASE_MISMATCH`, `SET_MISMATCH`, `NOT_OFFCHAIN`, `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH` |
| 11 | the token's statement view on `op` rebuilds `statement` exactly | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 12 | every key the statement names passes CTR-PQZ-30 on its scoped record | today's `KEY_*`, `POP_*` codes |
| 13 | `pqz-offchain` answers `…01` | `VERDICT_ZERO` |

Then it signs (§3, §8). The codes in today's service keep their meaning; new: `FAMILY_NOT_SERVED`, `SET_MISMATCH`,
`RELEASE_MISMATCH`, `OP_NOT_SERVED`, `PROOF_TOO_LARGE`, `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`, `VALID_UNTIL_RANGE`,
`SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `SUBJECT_THROTTLED`, `UNKNOWN_REQUEST` (VS-21). Every signed digest is built
from the verifier's pinned values and the chain's answers, never from the request (today's Fable C-1 rule).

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
[releases]
"0x…" = "n2304-kmax4096"
[[stores]]                       # VS-31; none: direct only
kind = "http"
url = "https://mailbox.example.org"
```

A served set fixes its proof systems (the set's PQZL id, `PQZL_SPLIT_ID` for opening tokens, the pool's PQZH ids when
served). The signer's descriptor (VS-15) is the public face of this configuration; nothing in it is a secret.

## 6. Transport 1: direct

<a id="VS-20"></a>**VS-20 — Endpoints.** On the service's listener, beside the BUILT probe:

| Route | Body / answer |
|---|---|
| `POST /v1/pqz-verify` | the request (VS-1, without `replySecret`) → `200` the result (VS-10) when it is ready within `sync_wait_ms` (default 2,000), else `202 {requestId, status: "pending"}`; a refusal `4xx` / `503` with the code |
| `GET /v1/pqz-verify/{requestId}` | optional query `verdictValidUntil`; → `200` the result, `202 pending`, `404 UNKNOWN_REQUEST`, or the kept refusal (`422`) |
| `GET /v1/descriptor` | the signer's current descriptors (VS-15) |
| `GET /v1/health` | `{status, chainId, chainUid, registry, verifier, signer, queue, inFlight}`; no secret, no endpoint URL |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `POST /v1/pqz-verdict` | BUILT; superseded by `/v1/pqz-verify` (C6) |

Error bodies follow NODE-GW-06's shape (`{"error", "code", "detail"}`); the HTTP status follows the code as today
(`BODY_TOO_LARGE` 413, `BODY_TIMEOUT` 408, `RATE_LIMITED` and `SUBJECT_THROTTLED` 429, `BUSY`, `RPC_UNAVAILABLE`,
`RPC_NO_MAJORITY`, `VERIFIER_FAULT` 503, decode errors 400, every other refusal 422).

<a id="VS-21"></a>**VS-21 — Fetch by id needs no authentication.** `requestId` is known before inclusion only to whoever
holds the statement and the proof, and after inclusion the verdict is in public calldata anyway. A fetch of an unknown id is
`404 UNKNOWN_REQUEST`, the same answer for an id never seen and one already expired.

<a id="VS-22"></a>**VS-22 — Idempotency.** A `POST` repeat is answered by VS-11 with no second proof check; while the first
is in flight the repeat gets `202 pending`. Two endpoints of one verifier share no state; a client that fails over may make a
second endpoint verify again (harmless).

<a id="VS-23"></a>**VS-23 — Storage and retention.** A pending request is kept until `expiresAt`; a result until
`max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400); then both are deleted. The service's own store is the
operator's choice (memory or a local database); a restart may lose pending requests (the client retries; VS-22). The
signing log (token, `statementHash`, `proofHash`, `validUntil`, writer), as today, is the operator's audit record, kept for
the operator's period.

<a id="VS-24"></a>**VS-24 — Bounds.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a queue place, the
per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. Added: the subject quota (`subject_per_minute`,
checked before the signature) and the expiry window. A rate on an unauthenticated route is a guard against floods, never an
authorization.

<a id="VS-25"></a>**VS-25 — The verifier fee's place.** The fee is paid on chain by the token from the statement's fee word
(CTR-PQZ-36), never by this service: no request carries a payment, no endpoint charges. The request's `verifierFee` exists
for the early `FEE_WORD_MISMATCH`. A verifier whose fee is 0 serves the same.

<a id="VS-26"></a>**VS-26 — Clients take a list.** A client reaches a verifier through the descriptor's `endpoints`, asked in
order (failover); the verdict needs no majority, being self-authenticating. The chain reads around it (the token's config,
the `requireAuthorized` checks) follow ARCH-POS-15 with the client's RPC list.

## 7. Transport 2: an external store

<a id="VS-30"></a>**VS-30 — The store is a mailbox, an option.** It keeps request rows until they expire and result rows
until they expire, lists rows by recipient, and nothing else: not a ledger, no ordering guarantee, no authority. A
deployment and a client each choose a list of stores (or none: direct only). No backend is mandatory and core code names
none; an adapter is named by its protocol (`http`, `postgrest`, `arweave`, …) in configuration.

<a id="VS-31"></a>**VS-31 — The store list.** Client and verifier configuration: `[[stores]] kind = "<adapter>"` plus that
adapter's named fields (URLs and the names of environment variables or files holding credentials, never a secret in the
file). A client puts each envelope into the first `store_fanout` reachable stores of its list (default 2), reads results from
every listed store, and fails over at `store_timeout_ms`; a verifier polls every store in its list. A store's answer is never
mixed into another's: rows are bytes, checked by their reader.

<a id="VS-32"></a>**VS-32 — The request row.** A clear header and a sealed body:

```json
{ "kind": "request", "v": 1, "recipient": "0x…", "recipientKeyVersion": "3",
  "chainId": 22779, "chainUid": "0x…", "expiresAt": "1800000600", "sealed": "0x…" }
```

`sealed = ua-rs seal(kemPk of recipient@recipientKeyVersion, purpose = "scaas/pqz-verify-request/v1", aad, pt)`, the BUILT
seal (ML-KEM-1024 + X25519, HKDF-SHA256, AES-256-GCM, a fresh key per seal), with `pt` the request JSON (VS-1, with
`replySecret`) padded to a bucket (VS-33) and `aad = keccak256(abi.encode(keccak256("scaas/pqz-verify-request-header/v1"), v,
recipient, recipientKeyVersion, chainId, chainUid, expiresAt))`. The row's id is `envelopeId = keccak256(sealed)` (C4). The
request JSON is the same for every recipient of one request; each recipient gets its own seal, hence its own `envelopeId`.

<a id="VS-33"></a>**VS-33 — Padding.** `pt = request JSON ‖ 0x00…` up to the next bucket of {256 KiB, 512 KiB, 1 MiB − 64};
the opener strips trailing zeros after the JSON's closing brace. A PQZL request falls in the 256 KiB or 512 KiB bucket, a
PQZH one in the 1 MiB bucket [estimate, VS-5]; a client may pad every request to the largest to hide PQZL from PQZH at a
bandwidth cost.

<a id="VS-34"></a>**VS-34 — The result row.**

```json
{ "kind": "result", "v": 1, "resultId": "0x…", "writer": "0x…", "expiresAt": "1800090300", "sealed": "0x…" }
```

`resultId` and `sealed` by VS-12; `expiresAt = max(verdictValidUntil, request expiresAt) + result_keep_secs`. `writer` is in
clear so that a store can refuse a row whose writer is not the credential's owner (VS-37); the reader checks the signature
inside regardless.

<a id="VS-35"></a>**VS-35 — An envelope that does not open is dropped.** No refusal is written for it (there is no reply
secret to write under) and nothing about it is signalled: ARCH-POS-13's Change on the KEM holds (the sender already knows
whether its envelope is well formed). An envelope that opens and fails a later check gets a refusal result (VS-10).

<a id="VS-36"></a>**VS-36 — The adapter interface.** Every backend implements, over its own protocol:

```text
put(row) -> Ok(id) | Refused(code)            request: id = envelopeId; result: id = resultId; the store keeps exactly the bytes
get(kind, id) -> [row]                        a request: 0 or 1 row; a result id: at most 4 rows (a writer's retries)
list(recipient, after: cursor, limit <= 256)  request headers addressed to recipient, unexpired, in the store's order; cursor opaque
remove(kind, id) -> Ok | NotSupported         a store that cannot delete answers NotSupported; expiry is then its own
```

Bounds an adapter enforces on `put`: the row's size within the largest bucket plus the seal's overhead (1,600 B ciphertext,
16 B tag, the header), `expiresAt ≤ now + store_max_secs`, at most 4 result rows per `resultId`, the backend's own rate
limits; a request row's id must equal `keccak256(sealed)` where the backend can compute it; refusals `ROW_TOO_LARGE`,
`ROW_EXPIRY`, `ROW_LIMIT`, `ROW_ID`, `STORE_RATE_LIMITED`. A `list` returns headers only; a verifier
`get`s each body it chooses to open.

<a id="VS-37"></a>**VS-37 — Who may write what.** A request row: anyone, under the store's rate limits (the verifier
authenticates the request inside, VS-3). A result row: only its `writer`, authenticated by the backend's own credential (an
API key, a role, a signing key per writer); a store that cannot authenticate writers keeps any row and its readers discard
what does not verify. A descriptor row: only its `signer`. **The store's write rules are a second guard, never the only
one:** every reader verifies every row's content against the chain (§3). Supabase's row-level security is one such guard,
with policies that let an `anon` role insert request rows only and each verifier's role insert result rows naming itself;
the service-role key, which bypasses those policies, stays with the store's operator and never in a verifier or a client.

<a id="VS-38"></a>**VS-38 — Polling, notification.** A verifier polls `list(recipient, cursor)` every `poll_ms` (default
2,000) per store; a client polls `get(result, resultId)`. A backend's push (a realtime feed, a WebSocket) may wake a poller
early; it is a hint, always followed by `list` / `get`, and never carries a body that is trusted.

<a id="VS-39"></a>**VS-39 — Expiry and deletion.** Rows carry `expiresAt`; a store that can delete removes them after it
(a scheduled delete, a TTL, a lifecycle rule); the client and the verifier also call `remove` on what they have used, where
supported. A store that cannot delete (a permanent or public one) keeps encrypted rows for ever: allowed only for the rows a
deployment accepts that for (VS-40).

<a id="VS-40"></a>**VS-40 — Backends.** The research note §5 compares them by every criterion. This spec fixes what each
must satisfy when used:

| Backend (adapter) | Request rows | Result rows | Conditions |
|---|---|---|---|
| a self-hosted mailbox, or the node's (`http`) | yes | yes | the HTTP mailbox API of VS-36 (`PUT /v1/mailbox/{kind}/{id}`, `GET …/{kind}/{id}`, `GET /v1/mailbox/requests?recipient=…&after=…`, `DELETE …`); a node that hosts it states it in its own spec (the node is open) |
| Supabase (`postgrest`) | yes | yes | tables `request_rows`, `result_rows` with the header columns and `sealed`; indexes on `(recipient, expiresAt)` and `resultId`; RLS as VS-37; a scheduled delete; no key and no function that opens or signs |
| Cloudflare (`http`, a Worker implementing VS-36) | yes | yes | KV values up to 25 MiB with a TTL, or R2 objects with lifecycle expiry, or a Durable Object per recipient for push; no secret of the verifier in the Worker |
| Arweave (`arweave`) | not by default | yes | results only by default: permanent and public, so a request (a proof under a KEM) would stay for ever (harvest now, decrypt later). Result rows as ANS-104 items built and signed by `ua-rs` ([CLI-UAL-64](../../clients/ua-libraries.md#CLI-UAL-64)) with one tag `scaas-pqzv-result = resultId`, uploaded to a list of bundlers and read from a list of gateways by `scaas-rpc` ([CLI-RPC-13](../../clients/scaas-rpc.md#CLI-RPC-13)); the item key is the writer's upload key, never its verdict key |
| a chain, mainnet or testnet (`evm-chain`) | not by default | possible | calldata, events or blobs, never contract state; public, and permanent for calldata and events; a 400 KB request does not fit one transaction under the EIP-7976 floor and 2^24 (research §5) |
| a DHT, IPFS with pinning, a PqChat public topic | later | later | public to whoever has the key; a topic is permanent contract state and unencrypted by design (CTR-CHAT-15), so only sealed rows could go there |

Testnet variants (Arweave, a chain, a public topic) may hold this temporary data (owner 2026-11-30): free or faucet gas, no
availability or retention guarantee, a reset as a natural expiry, and the data public while it exists; requests stay sealed
there as everywhere.

<a id="VS-41"></a>**VS-41 — What a store sees.** Per request row: the recipient (hence the verifier and, for a verifier of
one token, that token), its key version, the chain, the expiry, the bucket and the arrival time; per result row: the writer,
the expiry and the time. It never sees a token, a subject, a `requestId`, a statement, a proof, a verdict or a refusal. It can
withhold, delay, reorder, drop and replay rows; it cannot forge, alter or open one.

## 8. `msig` verifiers

<a id="VS-50"></a>**VS-50 — One request, one envelope per member.** For a verifier that is an `msig` (one level, CTR-PQZ-28),
the client reads `msigOf(verifier)` and its accepted and enabled slots at one block (ARCH-POS-15), takes each such member's
descriptor (VS-15, `memberIndex` = its slot), and sends the same request (one `verdictValidUntil`, one `replySecret`) to each:
direct to the member's endpoints, or one sealed row per member. It may skip members until the expected weight reaches the
threshold, and add more after a timeout.

<a id="VS-51"></a>**VS-51 — A member's part.** A member runs every check of §5 on its own (its own RPC list and policy), then
signs as the registry's `msig` arm verifies a member: over `md = memberDigest(verifier, uaMessage(MSIG, PURPOSE_PQZ_VERDICT,
verdictDigest))` under `PURPOSE_MEMBER` (a derived member: its kind's message; a native member: `UAAuth(member,
PURPOSE_MEMBER, md)` in the registry's domain), where `verdictDigest` is the `PqzVerdict` digest in the token's domain. Its
result is `outcome: "part"` with `part: {index, sig}`. The member signs nothing else and never another member's part.

<a id="VS-52"></a>**VS-52 — Assembly by anyone.** A pure function (in `ua-rs`, used by the SDK; any relayer or the node may
run the same): given the `msig`'s structure at a block and the parts for one `PqzVerdict`, keep the parts whose index is an
accepted, enabled slot and whose signature verifies, sort by index, take the shortest prefix whose weight reaches the
threshold (the registry fails a part after the threshold), and build `UASig{keyData: "", signature: "", members: [parts]}`.
The assembler checks the result by `eth_call` of `requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, verdictDigest, sig)` before
use. Parts made for different `verdictValidUntil` never combine (different digests).

<a id="VS-53"></a>**VS-53 — Fewer than k.** No verdict exists; the op waits. Until `verdictValidUntil` the client may ask more
members, or the same members on another endpoint or store. After it the parts are useless; the client sends a new request
with a later `verdictValidUntil` (a new pair under VS-11), and members re-check and re-sign. A member that refuses is
reported by its code; parts are never mixed with a refusal.

<a id="VS-54"></a>**VS-54 — Member key rotation.** A member's KEM key rotates by a new descriptor version, with no chain write.
A member's **signing** key does not rotate in place: a derived member's id comes from its key, so a new signing key is a new
member through `updateMsig` ([CTR-UA-44](../../contracts/accounts.md#CTR-UA-44)), which changes the token's frozen
`pqzVerifierShape`: the token then refuses every `OFFCHAIN` check (`PqzVerifierChanged()`) until its owner re-assigns the
verifier through the notice period (CTR-PQZ-28's transfer), and a **fixed** verifier cannot rotate a member without freezing
the token for ever. Operators plan member changes as verifier transfers; clients show the stored shape's members.

<a id="VS-55"></a>**VS-55 — A store carries the parts.** Each member writes its own result row (its `resultId(member)`), so no
member reads another's part and no member needs to be online with another. A client that dies may restart from its
request and `replySecret`, which the SDK keeps until the op lands or `expiresAt` passes.

## 9. Security

<a id="VS-60"></a>**9.1 Custody.** The verdict signing key (and every member's) lives in the verifier's own infrastructure,
an HSM where possible, never in a store, a store function, a Worker or an edge function: a hosted function's secrets are
readable by its operator. So does the request KEM key (VS-17). A store holds no key of anyone; its credentials only admit
writes. A relayer or the node forwards, never signs (NODE-JOB-22).

<a id="VS-61"></a>**9.2 Denial of service.** Before any RPC a verifier spends one decapsulation (store) or one body read
(direct) and the checks of §5 steps 1 to 8; before the chain reads and the proof, the subject quota and one `requireAuthorized`
`eth_call`. Every request expires (VS-4), every row expires (VS-39), every route and store is bounded (VS-5, VS-24, VS-36).
A flood of junk envelopes costs the flooder the store's rate limit and costs the verifier one decapsulation each; a flood of
well-formed requests needs a subject's signature per request and meets that subject's quota.

<a id="VS-62"></a>**9.3 Privacy.** The verifier learns what it learns today: the public statement and proof (the parties,
the token, the op) before inclusion, plus the subject's request signature and the client's network address on the direct
path. The store learns VS-41. **ARCH-POS-13 holds:** the verifier holds no PQZ or Zether key and decrypts no PQZ or Zether
ciphertext; its only decryption is its own KEM decapsulation of envelopes sealed to it, outside the rule by its Change of
2026-11-13, whose outcome (open or drop) the sender already knows. The client opens only results sealed under its own
`replySecret`; a junk row there teaches its writer nothing it did not choose. A permanent store keeps sealed requests as long
as the hybrid KEM holds; disclosure requests (`verifyTransferAmount` is a view, never on chain) are the ones whose content
is private only by the seal, so a client never puts a `disclose` request into a permanent store.

<a id="VS-63"></a>**9.4 Replay.** A request for one chain, token or registry gets no usable verdict elsewhere: the verdict
binds the token and chain id in its domain, `chainUid` as the salt, `statementHash` (which binds the op, the chain, the
token, the registry, the parties, `validUntilBlock`) and `proofHash`; each verifier refuses by its pinned values first. A
replayed request at the same verifier is answered from VS-11. A replayed result is checked by its reader (epoch, `validUntil`,
the rebuilt digest) and again by the token.

<a id="VS-64"></a>**9.5 Re-signing is harmless.** Two verdicts over the same statement let nothing new happen: the statement
fits one transaction once (`sendCounter`, `validUntilBlock`), and a relayer may already swap one valid verdict for another
(NODE-JOB-22).

<a id="VS-65"></a>**9.6 Availability.** Lists of endpoints per signer (VS-26), lists of stores (VS-31), lists of RPC endpoints
everywhere (ARCH-POS-15); a member offline costs nothing while the others reach the threshold. A store or a transport can
withhold, delay or drop; it cannot forge, alter, or make a client accept anything (CTR-PQZ-81). The verifier itself can still
refuse or delay (the trust model of spec 3f §2, unchanged).

## 10. Clients, the node, the pool

<a id="VS-70"></a>**10.1 Clients.** The SDK builds the request from the op it is preparing (the statement, the proof, the
token's config read through `scaas-rpc`), keeps `replySecret` and the request until the op lands or expires, picks endpoints
and stores from descriptors and its configuration, checks results and assembles parts. `ua-rs`, the one signer, signs
`PqzVerifyRequest` (a new purpose in its signing table), seals envelopes (`seal`, BUILT), derives `resultId` and `resultKey`,
opens results, and runs the assembly of VS-52. clientkeys gets the same functions for the vectors.

<a id="VS-71"></a>**10.2 The node and relayers.** The node is open: what it guarantees lives in its own spec. Two things
follow from this spec for it, both SPECIFIED for its own round: (a) its verdict fetch (NODE-JOB-22) moves to `POST
/v1/pqz-verify`, which needs the client's signed request fields, so a PQZ job may carry `pqz_verify_request:
{verdictValidUntil, expiresAt, subjectSig}` beside `pqz_verdict`, and the node builds the rest of the request from the job;
(b) a node may host the `http` mailbox of VS-40, or forward direct requests, as a service of its own, holding no key. A
relayer may do the same. Neither may sign a request or a verdict.

<a id="VS-72"></a>**10.3 The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-31) the verifier serves the pool's
PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, signed by the depositor), `poolNoteOut` (the
withdraws), `poolRagequit` (signed by the depositor); `transfer` covers the deposit's step 1 (op 1 to the sink). Their
statement views, lengths and ids come from the pool's spec; this spec reserves the class names and applies every rule above.
A withdraw has no UA authority by ARCH-POS-31: its request's subject is open (§12 Q1), and a request must never be signed by
the note's owner, whose identity the pool hides.

## 11. Vectors

<a id="VS-80"></a>**VS-80 — Planned, `smartcontracts/vectors/pqz/verify_request.json`.** Written by a forge test (the typed
digests) and by the `ua-rs` vector writer (the derivations), read by `ua-rs`, clientkeys, `scaas-pqz-verifier` and the node:
`requestId` from the `pqz/statement_*.json` rows and their proofs; `PqzVerifyRequest` digests (a direct row with
`verdictValidUntil = 0`, an `msig` row); `PqzVerifierDescriptor` digests (one endpoint, two stores; a member row); the request
header AAD; `resultId` and `resultKey` for two writers from one `replySecret`; the padding buckets; an `msig` assembly row
(three parts out of order, threshold two, the expected `members` list) and a row where a part after the threshold is dropped.
Typehashes pinned like `PqzVerdictTypehashIsPinned`.

## 12. Open questions for the owner

Only those the rules do not answer:

| # | Question | Proposal |
|---|---|---|
| Q1 | Who signs a pool withdraw's request, which has no UA authority? | **Answered (owner 2026-11-30): as proposed**: the relayer the withdraw's context word binds, or the recipient; never the note's owner |
| Q2 | The subject's request signature (C1) is a second signature beside `pqzAuth`; for an `msig` subject a second round of members. Accept it, or take the op's own `pqzAuth` as the request signature for debits? | **Answered (owner 2026-11-30, replaces C1): reuse the operation's `pqzAuth`** (no second signature; convenient for users and `msig` subjects): the verifier authenticates a debit's request by the `PqzAuth` signature over the statement, as the token will on chain; the proof is not under it, so a statement takes a bounded number of failed proofs and a failure never blocks that statement's honest request; a request with no `pqzAuth` (a pool withdraw) is signed as Q1 says; `PqzAuth` gains `proofHash` in round gas-8037's contract release (owner 2026-11-30), so from that release the one signature binds the proof and the failed-proof bound is only for tokens of earlier releases |
| Q3 | The request key in an off-chain descriptor (C3), or in an on-chain record (a registry change)? | **Answered (owner 2026-11-30): as proposed**: the request key in the signed off-chain descriptor (C3); no registry change |
| Q4 | Which store adapters to specify in detail first? | **Answered (owner 2026-11-30): Cloudflare first** (the `http` adapter served by a Worker implementing VS-36, with KV / R2 / a Durable Object as the table above says); the others later (research §5.4) |
| Q5 | Member rotation of an `msig` verifier freezes the token until a transfer through the notice (VS-54). Accept, or a later contract change (the shape without accepted flags, or rotation within an `msig` id)? | **Answered (owner 2026-11-30): keep today's behaviour**: a member change refuses `PqzVerifierChanged()` until the verifier is re-assigned through the notice period (a safety check: the signer set cannot change without the owner and the holders' notice); documented, no contract change |
| Q7 (research note) | Keep hex in the request envelope? | **Answered (owner 2026-11-30): both encodings accepted**: JSON with hex for the byte fields, and a binary encoding of the same named fields; every endpoint and store adapter takes both; a client may use either |
| Q8 (research note) | Results on Arweave, given the cost? | **Answered (owner 2026-11-30): yes**, the decentralised path for results (small, public anyway) |
| Q6 | May a client put a request into a permanent store at all (VS-39, VS-62)? | **Answered (owner 2026-11-30): yes**: a permanent store (Arweave) may hold requests as well as results, an option per deployment and client; the request stays sealed to its verifiers, and its permanence (harvest-now-decrypt-later against the hybrid KEM) is an accepted cost of that option; **except a disclosure request** (disclose-sender / -receiver / -auditor), whose content is never on chain: it never goes to a permanent store (owner 2026-11-30); a public testnet store (one that resets or prunes) does not count as permanent (owner 2026-11-30) |
