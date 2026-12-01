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
(2026-12-01); their controller calls are C18 to C25. **This spec is the reference for the rules the service shares with
the node** ([ARCH-POS-35](../../decisions.md#ARCH-POS-35), owner 2026-12-01): the request and result formats, the
outcomes and their codes, `202` and retry semantics, which refusal is retryable, the request authorization by class
and its renewal (VS-73), a request's lifetime and the use of its results (VS-74), the expected verdict (VS-10) and the
assembly (VS-52) are defined here once; the node's pool rules ([NODE-JOB-34](../../node/job-api.md#NODE-JOB-34) …
[NODE-JOB-36](../../node/job-api.md#NODE-JOB-36), [NODE-STO-11](../../node/store.md#NODE-STO-11)) follow them and state
only the node's own behaviour (its job states, lanes, store and journal).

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
| C8 | **Withdrawn by the owner's Q9 answer (2026-11-30).** It was a failed-proof bound (`PROOF_LIMIT`) for releases without `PqzAuth.proofHash`; none is deployed, so every request's authentication binds its proof and only the ordinary rate limits stay (VS-6) | Q9 |
| C9 | A `disclose` request is always sealed, on the direct transport too, and its result comes back sealed (VS-20) | its content is never on chain; TLS alone would leave it to whatever terminates TLS (review E-7) |
| C10 | The Cloudflare adapter is the `http` mailbox of VS-42 in a Worker over one R2 bucket (VS-43); KV and D1 hold no rows | R2 lists what it holds at once; KV is eventually consistent for up to 60 s across regions [cited, research §5.1] against a 2 s poll |
| C11 | `verdictValidUntil = "0"` is dropped: the client always chooses | one rule for the kept key, the client's rebuild and `msig` members (review A-19, F-11) |
| C12 | No `descriptor` row kind in a store: descriptors come from endpoints, release data and chain profiles (VS-16) | the row had no format, id or reader (review A-20) |
| C13 | Numbers of this round: JSON depth 5; 4 kept verdicts per `requestId` (now 16, C25), both expiries multiples of 60; descriptor windows of at most 30 days; a 900 s rotation grace; 8 endpoints and 8 stores per descriptor; result buckets 16 KiB and 64 KiB; 32 rows and 32 MiB fetched per poll per store, at most 8 listing pages per poll | each from the bound it serves (VS-5, VS-15, VS-34, VS-38) |
| C14 | A ragequit's request is authenticated by that entry's own depositor signature, as a debit's by `pqzAuth`. **Amended 2026-12-01** (pool PQP-63, D-V4): the deposit's step 2 carries no signature (pool owner ruling), so its request is the depositor's `requestSig` (VS-3) | Q2's rule for an operation that carries its own UA signature; the pool's spec names the struct (VS-72) |
| C15 | That depositor struct carries `proofHash = keccak256(proof)`, as `PqzAuth` does from gas-8037's release: a requirement of this spec on the pool's spec (VS-72) | Q9: every request's authentication binds its proof, and no failed-proof bound remains to fall back on |
| C16 | A verifier member that re-sends a request it received to the other members and assembles k parts is stated, and accepted as information (VS-62); the reply secrets keep other things from a member (VS-12) | its effect is only the op the holder signed (T27, VS-64); re-review R-1 found the first round's "a member cannot" (E-16's reject) wrong |
| C17 | The subject quota of a `poolNoteOut` request is charged after the proof check passed (VS-24), not per (relayer, recipient) | one rule for both withdraw subjects; a junk proof then charges no one, and its cost stays under the rate, queue and concurrency bounds (re-review R-6) |
| C18 | A kept result's key is `(requestId, verifier, pqzVerifierEpoch, verdictValidUntil)`: the fields of `PqzVerdict` (and its signer) a request chooses beside the hashes; `GET /v1/pqz-verify/{requestId}` names all three (VS-11, VS-20) | a cache or an in-flight join keyed without the verifier and epoch answers a request with a verdict the token refuses (D-V11, node review ALL-23) |
| C19 | The descriptor field is `maxAssertionLen` (`uint32`): non-zero only for a `webauthn-p256` signer, at most 65,536 (VS-15) | the pool prices a WebAuthn signer at its committed bound (D-V5); 65,536 B is the pool's largest fixture and fits no result path |
| C20 | A result's JSON form is fixed: keys in VS-7's field order, absent fields omitted, separators `", "` and `": "`, numbers and strings as VS-10 says | the pool's §10 framed sizes were computed with these separators, so its boundary pins hold (D-V8) |
| C21 | A writer whose result would not fit VS-34's 64 KiB bucket in the asked encoding answers `RESULT_TOO_LARGE` instead (VS-34) | fail closed by name; the client then asks in the other encoding (D-V7) |
| C22 | New refusals `KEY_SINK_MISMATCH` (a step-1 or step-2 statement whose sink key is not the one recomputed from the token's seed) and `POOL_DISABLED` (a pool class on a token whose pool is off) (VS-18) | PQP-62's duties, each refused by name before the proof |
| C23 | `op.args` of a pool entry holds its statement view's arguments, named in JSON and as the typed tuple of `op.entry` in the binary form (VS-7); for ops 8–14 `op` carries `class`, `entry` and `args` only, step 1 also its `binding` (VS-1, VS-3) | one source for the view call (step 13), the context word (step 8) and the subject (step 10) |
| C24 | The handoff check before a request signature (a wallet verifies a proof it did not make or record) is the SDK's for every class signed by `requestSig`, not only step 2 (VS-73) | one rule: a request signature spends the signer's quota, and a refusal never triggers re-proving (D-V10) |
| C25 | At most 16 signed results kept or in flight per `requestId`, a slot taken after step 12, a lower-epoch result of the token dropped first, refusals kept apart; the rule is VS-11's | a `202` must stay fetchable (R2-4, R3-2 … R4-4); a holder filling the slots delays only the op it holds |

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
  C->>R: pqzVerifyConfig(), msig structure, shape, descriptor check (VS-26); a debit's statement view (a pool entry built locally)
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
| `chainId`, `chainUid` | number, bytes32 | the chain; the verifier's pinned values, the token's `ChainEnv`, the statement's header words by op (VS-18 step 7: a debit's 64 and 512, a disclosure's 64 and 96, a pool relation's 64 and 128) |
| `registry` | address | the UA registry; pinned, the token's `ChainEnv`, the statement's registry word where its header has one (VS-18 step 7: a debit's 128, a disclosure's 160; a pool relation has none) |
| `token` | address | the statement's token word by op (VS-18 step 7: a debit's and a pool relation's 96, a disclosure's 128); an EIP-1167 proxy of `release` |
| `release` | address | the implementation; the proxy's target, listed in the verifier's configuration |
| `set`, `setDigest` | string, bytes32 | the parameter set; the release's configured set; the token's `pqzSet()` ([CTR-PQZ-42](../../contracts/pq-zero-knowledge.md#CTR-PQZ-42)) |
| `proofSystemId` | bytes32 | by entry (VS-3's map): the token's value `proofSystemId()` for every op outside the pool (ops 1, 2 and 7, the disclosures, the pool's step 1), the token's `poolPsid()` for ops 8–14 (pool PQP-61); statement word 32 |
| `verifier` | bytes32 | the UA the token names (`pqzVerifyConfig().verifier`) |
| `pqzVerifierEpoch` | number (uint32) | `pqzVerifyConfig()` |
| `op` | object | `class` one of `transfer`, `burn`, `refresh`, `unwrap`, `disclose`, and the pool's `poolNoteIn`, `poolNoteOut`, `poolRagequit` (VS-72); `entry`, `args`, `binding`, `amount`, `recipient`, `unwrap` as today's `op` (README of `scaas-pqz-verifier`), a disclosure's `args` the seven fields of VS-7 (R4-7); the token's statement view rebuilds `statement` from them. For a pool entry (ops 8–14) `op` carries `class`, `entry` and `args` only, `args` the entry's statement view's arguments by their parameter names, each struct by its field names, as every entry's `args` (pool PQP-61; C23) |
| `statement`, `proof` | bytes | the public statement and the proof |
| `verifierFee` | decimal string (uint64) | the debits (ops 1, 2, 7; the pool's step 1): the token's configured verifier fee the client built with (`pqzVerifyConfig().verifierFee`), one component of the statement's `fee` word; a disclosure and ops 8–14 (no fee word): `0` (VS-25) |
| `verdictValidUntil` | decimal string (uint64), unix s | the `validUntil` the verdict carries (VS-4); never 0 |
| `expiresAt` | decimal string (uint64), unix s | the request's expiry, a multiple of 60: no work starts after it; the store drops the row after it |
| `subject` | bytes32 | the party that authenticates the request, by class (VS-3) |
| `pqzAuth` | `UASig` | a debit's: the operation's own `pqzAuth`, as the entry carries it (VS-3) |
| `poolAuth` | `UASig` | a ragequit's: the entry's own depositor signature (VS-3, VS-72) |
| `requestSig` | `UASig` | a pool deposit's step 2 (the depositor's), a pool withdraw's or a disclosure's: the subject's signature over `PqzVerifyRequest` (VS-3) |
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
word names (VS-71).

<a id="VS-4"></a>**VS-4 — The verdict's `validUntil` comes from the request (C2, C11).** A verifier signs `PqzVerdict` with
`validUntil = verdictValidUntil` when `now < verdictValidUntil ≤ now + valid_max_secs` (its configuration, 60 to 3,600 s, as
today's `valid_minutes` 1 to 60, and stated in its descriptor); else `VALID_UNTIL_RANGE`. Both values are multiples of 60 (else `BAD_REQUEST`), so one `requestId` has at most 60 values an hour. `expiresAt` is at
most `verdictValidUntil`, and `now < expiresAt ≤ now + request_max_secs` (default 600 s, stated in the descriptor), else
`REQUEST_EXPIRED` or `REQUEST_TOO_LONG`. A client picks one `verdictValidUntil` inside every asked signer's
`validMaxSecs`, drawn at random among the multiples of 60 in `[expiresAt + 60, expiresAt + 600]` where those caps allow,
never a fixed offset of `expiresAt` (VS-34's linkage); where those caps leave that range empty (a signer's
`validMaxSecs` of 60 s), it takes the largest multiple of 60 the caps allow at or above `expiresAt`, `verdictValidUntil =
expiresAt` included (R1-20).

<a id="VS-5"></a>**VS-5 — Bounds of a request.** With `S` the largest served statement, `P` the largest served `MAX_PROOF(id)`
(98,304 B PQZL; 327,680 B PQZH) and `G` the largest signature object: a `UASig` as the node's bounded decoder admits it (two
levels, at most 16 slots at each, no `members` on an inner slot; [member slots](../../node/job-api.md#member-sig-shape)),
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
and only the binary form fits [estimate, the pool's statements not yet specified]. The client seals JSON when it fits the
largest bucket, else the binary form, else (a debit or a pool class) it sends the request unsealed on the direct transport
only; a `disclose` request that fits in neither is refused by the client by name, `REQUEST_TOO_LARGE_FOR_SEAL`, with no
unsealed fallback (owner Q10).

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
`eth_call` (and, where the subject comes from state, the reads VS-3 and VS-61 name for it) and no proof check, and only the subject can make a new `requestId` of its statement. There is no per-statement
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
```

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
  as `auth`), the full kind-specific `UASig` the registry checks under `PURPOSE_PQZ_VERDICT`: a `webauthn-p256` verifier's
  carries its 96-byte `keyData` (`x ‖ y ‖ rpIdHash`, from which the registry derives the UA), a native EOA's and a
  registered `mldsa44` / `mldsa65` key's an empty `keyData` (pool §10; D-V7).
- `outcome: "part"`: an `msig` member's `pqzVerdict` and `part`, its `MemberSig` in the node's slot shape
  `{index, members: [], sig}` (§8).
- `outcome: "refusal"`: `refusal: {error, code, detail, retryable}`: NODE-GW-06's error body
  ([NODE-GW-06](../../node/gateway.md#NODE-GW-06): `error` and `code` both the code of §5, `detail` at most 300 characters with no
  URL) and `retryable` (VS-11); never a signature. The same object on both transports (VS-20).

`writer` is the UA that signed (the verifier, or the member). A result is self-authenticating. **The expected verdict**
(one rule for the SDK, the node and any relayer): the client rebuilds `PqzVerdict` from its own request (token, chain id,
the `proofSystemId` by entry, the two hashes, the verifier and epoch it read, `verdictValidUntil`) and accepts a result
only if equal, if the signature verifies (`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)` by
`eth_call`, a part as §8) and, for a `webauthn-p256` signer, if its signature is within the `maxAssertionLen` of the
descriptor the client counted that signer with (VS-15, VS-34; a longer one is dropped, as VS-52 drops a part; R1-16).
The `proofSystemId` by entry (D-V13, pool PQP-61): the token's value `proofSystemId()` for every op outside the pool
(step 1 included), its `poolPsid()` for ops 8–14 (VS-3's map); a verdict built with the other id is refused by the
token (`PqzVerdictMismatch(2)`). A result whose epoch or verifier is not the one the client now reads is never an
answer (VS-11, VS-74). Nothing in a result is trusted for having come from a store or an endpoint; an unsigned refusal
is a hint only (VS-53).

**The JSON form of a result is fixed** (D-V8, C20), so a client computes a framed result's size exactly (VS-34): keys in
the order of VS-7's type strings, a field the outcome does not name omitted, separators `", "` and `": "` and no other
whitespace, `uint64` values as decimal strings and `chainId`, `pqzVerifierEpoch`, `v`, `index` as JSON numbers (decimal,
no sign, no leading zero, no fraction or exponent), bytes as lowercase `0x` hex (`"0x"` when empty), strings in UTF-8
with only the escapes RFC 8259 requires (`\"`, `\\`, and `\u00xx` in lowercase for control characters). A writer
emits exactly this form; a reader accepts any JSON that decodes to the same fields and re-checks sizes on what it
received.

<a id="VS-11"></a>**VS-11 — Which results are kept, and how a repeat is answered.** A result is kept under its **key**
`(requestId, verifier, pqzVerifierEpoch, verdictValidUntil)` (C18): the hashes and every field of `PqzVerdict` the
request chooses, and the UA it is signed for. A verifier keeps a verdict (a member: its part) per key and returns it to
a repeat of that key, verifying nothing again, only while `now < validUntil` (an expired request is refused at step 4
before any lookup). **A kept result answers only its own key** (D-V11): a request whose `verifier` or
`pqzVerifierEpoch` differs from the kept one's (a token reassigned A → B → A with a new epoch, before the old verdict's
`validUntil`) is never answered from it; it runs steps 1 to 14 at a new pinned block, signs the current verdict and makes
it retrievable under its own key. A request with the same `requestId` under another key reruns the chain checks and
signs anew (re-signing is harmless, §9.5). **A signed result is never evicted before its retention (VS-23) while it can
be used**, so a `202` always leads to a fetchable outcome (R1-8, R2-4): at most 16 signed results are kept or in flight
per `requestId`. A key takes its place once step 12 passed (the verifier and epoch read at the pinned block), before
steps 13 to 15, so a request that fails earlier takes none (R3-3); a kept result of the token whose `pqzVerifierEpoch` is below an epoch
read at a final block (the chain's finality rule, as the node's indexer reads it), which the token then refuses for ever
(the epoch only grows on one history), is dropped first (R3-4, R5-3); a higher epoch seen only above the final block
evicts nothing, never a result of the
same or a higher epoch, so a run on an older pinned block evicts nothing newer (R4-4); with 16 left, the new key is
`BUSY`, kept as its refusal (the run was counted). Keys of the current pair differ only in `verdictValidUntil` (C25). Refusals are kept by the rule below,
apart from these 16. **Chain checks per `requestId`** (R1-9, R2-5): at most
`checks_per_request_minute` (default 8) runs past step 10 per `requestId` per minute, every key counted, chain-state
refusals included; a run beyond it is `BUSY`, answered in the `POST` (VS-20) and not kept; on a store path it writes nothing at all (no
result row), and the client's timed fresh seal (VS-74) brings it back once the allowance resets (R5-4). Only an authenticated run counts: a run that fails
step 10 draws on the per-address rate and the store-path read budget only (VS-24, VS-38), so nobody without the
authorization spends the allowance. Filling the keys or the allowance takes the statement, the proof and the
authorization, and delays only the op their holder already holds (VS-62). Only the proof check's answer is reused across keys,
because `pqz-offchain(proofSystemId, statement, proof)` is a pure function of the bytes.
**Refusals are kept only after authentication:** `VERDICT_ZERO` (a function of `(token, statement, proof)` and the served
configuration, reached after every check) is kept per `requestId`, `retryable: false`; a refusal of steps 11 to 14 (chain
state: `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH`, `POOL_DISABLED`, `STATEMENT_*`, `KEY_*`; load:
`RPC_UNAVAILABLE`, `BUSY`; bounded by the authenticated runs below)
is kept per key until `expiresAt`, `retryable: true` (until the latest `expiresAt` among the requests that joined its key, VS-22; R5-2), so that a later fetch answers it, and a new `POST` checks again;
the verdict that check signs replaces the kept refusal of its key (a `GET` then answers the verdict), so a refusal
planted with a wrong `verifierFee` (outside `pqzAuth`) lasts only until the honest request is sent again. A refusal
before authentication (steps 3 to 10) is answered and never kept: it would follow from fields outside `requestId` that
anyone holding the statement and proof could set.

**What a client does with an answer** (one table for every client, the SDK, a relayer and the node; `retryable` in the
refusal object is its first column; R1-10):

| Answer | `retryable` | The client's action |
|---|---|---|
| a valid verdict or part | — | used (VS-10, VS-52); it wins over every refusal of the same key, whenever received |
| `202 pending` | — | fetch later by VS-11's key or `resultId(w)` (VS-74) |
| `RATE_LIMITED`, `SUBJECT_THROTTLED`, `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `404 UNKNOWN_REQUEST` after the signer took the request | `true` | send the same request again, unchanged, after a back-off, while usable and before `expiresAt` (VS-74) |
| `RESULT_TOO_LARGE` | `true` | send the same request again in the other encoding (VS-34); sealed, its results come under that encoding's own `resultId(w, enc)` from the same `replyMaster` (VS-12; R2-8, R3-5) |
| `KEY_RECORD_FULL` (`503`, the verifier's own key-record capacity), `BODY_TIMEOUT` (`408`) | `true` | send the same request again, unchanged, after a back-off or to the signer's next endpoint (R2-6) |
| a chain-state refusal of steps 11 to 14, answered at once or fetched after a `202` (R3-2) | `true` | read the chain again; send the same request again once the client's own reads at a newer block no longer show the refused state; `EPOCH_MISMATCH` or `NOT_THIS_VERIFIER` with a changed configuration: a new request for the current verifier and epoch (VS-74) |
| a refusal of steps 1 to 10 (`BAD_REQUEST`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `REQUEST_EXPIRED`, …) | `false` | never sent again unchanged: the request is wrong; a new request only after the client fixed what it built |
| `VERDICT_ZERO` | `false` | no new request over that proof to that signer; the client keeps fetching results of the key until `verdictValidUntil` (a valid part still wins, VS-53) and never re-proves for this answer alone (VS-73) |

An error answered before a request object exists (VS-20: NODE-GW-06's body, no `retryable`) takes its code's row. A
step-10 `eth_call` that the registry answers `UAVerifyGas` (a starved check, not a refused signature) is
`RPC_UNAVAILABLE`, never `SUBJECT_SIG_INVALID`.
A repeat of a key that arrives sealed under another `replySecret` is answered under that secret, in its own result row
(its own `resultId`, VS-12), within the store bounds of VS-36 and VS-38.

<a id="VS-12"></a>**VS-12 — The reply secret, one per recipient (C5).** A sealed request carries `replySecret`. The client
draws `replyMaster`, 32 bytes from its OS RNG, fresh per request, and keeps it; for each recipient `w` (the verifier, or each
member) the copy sealed to `w` carries only:

```text
replySecret(w) = HKDF-SHA256(ikm = replyMaster, salt = empty, info = "scaas/pqz-verify/reply/v1" ‖ w, L = 32)
resultId(w, enc) = keccak256("scaas/pqz-verify/result-id/v1" ‖ replySecret(w) ‖ w ‖ u8(enc))
resultKey(w)   = HKDF-SHA256(ikm = replySecret(w), salt = empty, info = "scaas/pqz-verify/result/v1" ‖ w, L = 32)
sealed         = nonce (12 B, OS RNG at every seal) ‖ AES-256-GCM-SIV(resultKey(w), nonce, pt, aad = resultId(w, enc))
```

with `pt` the result in the request's encoding, length-prefixed and padded (VS-34), and its `resultId(w, enc)` that
encoding's (`enc` as VS-32: 1 JSON, 2 ABI), so a reader knows each row's decoder from the id it fetched, and one
`replyMaster` serves a request sent in both encodings (R3-5, R3-6). `resultId(w)` elsewhere in this spec names
`resultId(w, enc)` for the request's encoding. `w` is the 32-byte UA. AES-256-GCM-SIV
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
checked by `requireAuthorized(signer, PURPOSE_PQZ_VERIFIER_DESCRIPTOR, digest, sig)` by `eth_call` (VS-26). Carried as JSON
`{descriptor: {…named fields…, kemPk: {scheme, mlkemEk, x25519}}, sig: UASig}`; `kemPkHash = keccak256(scheme ‖ mlkemEk ‖
x25519)`, CTR-UA-32's scheme 1 (1,601 B). For a single verifier `signer = verifier` and `memberIndex = 0`; for an `msig`,
`signer` is the member in slot `memberIndex` of `msigOf(verifier)`, enabled and accepted. `validMaxSecs` and `requestMaxSecs`
are its VS-4 caps. `maxAssertionLen` (D-V5, C19) is, for a `webauthn-p256` signer, the longest canonical encoded
assertion (the leaf `sig` bytes the registry's WebAuthn verifier takes) it signs a verdict or a part with; it never
publishes a verdict or part over it (it answers `VERIFIER_FAULT`, `503`, retryable, instead), and a client counts a
WebAuthn signer only at this bound and only when it is set (pool §10); for every other kind it is 0, the kind's fixed
length applying. `arweaveOwner` is the owner address of its Arweave upload key (zero without one; VS-44). `endpoints` are
its direct endpoints, `stores` the stores it polls and answers into (`kind` an adapter name, `url` its public address,
`retention` 1 deletable or 2 permanent, VS-39); credentials, and the names of the variables that hold them, never travel in
a descriptor. **Bounds** (checked before the signature, `DESCRIPTOR_INVALID`): the whole document read at most 160 KiB before any decoding (room for a 65,536 B assertion in hex and its framing;
R2-11), its JSON at most 16 KiB without its `sig` (a `webauthn-p256` signer's `sig` is bounded by its own
`maxAssertionLen` and the `UASig` decoder; R1-21); at most 8 endpoints
and 8 stores; each string at most 256 B; every URL `https://` with a host name; `validUntil − validFrom ≤` 30 days;
`maxAssertionLen` at most 65,536 and non-zero only where `signer`'s kind, read from the registry at VS-26's block, is
`webauthn-p256`; the `sig` by the bounded `UASig` decoder.

<a id="VS-16"></a>**VS-16 — Where descriptors come from; rollback, revocation, ties.** Any channel: `GET /v1/descriptor` on an
endpoint, release data or a chain profile's service list ([NET-ALL-24](../../decisions.md#net-all-24--chain-profile-carries-chain_uid-and-the-dex-list)
Change); not a store row (C12). Each is self-authenticating; a client never trusts one for its channel. The token names the
verifier on chain; the descriptor only says how to reach it. A client reads descriptors from at least two channels where it
has them and stores, per (chain, verifier, signer), every version it has seen whose signature verifies. **The version in
use** is the highest whose `validFrom ≤ now < validUntil`; a higher version whose `validFrom` is still ahead is stored, not
used, and supersedes nothing until its `validFrom`, so a signer rotates without a gap by publishing the next version ahead
of time. Once a version is in use the client never goes back to a lower one, even if the higher one is later not served
again. Two validly signed descriptors of one signer with the same `keyVersion` and different **typed digests** (a re-signed,
byte-different signature over the same record is no conflict): that signer is refused `DESCRIPTOR_CONFLICT` until a higher
version is in use. **Revocation** is a higher version: a leaked request key is replaced by publishing the next version with
`validFrom` now, and the verifier opens envelopes sealed to a superseded version only for `rotation_grace_secs` (default
900, at least `request_max_secs` plus a poll), counted from the newer version's `validFrom`, or from its publication when
that is later; then it skips them unread (VS-18 step 1). A client served only the old version keeps sealing to it until its
`validUntil` at most, and those envelopes are not opened after the grace.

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
| 6 | `release` listed with `set`; `set`, `proofSystemId`, `op.class` served | `UNKNOWN_RELEASE`, `SET_MISMATCH`, `PROOF_SYSTEM`, `OP_NOT_SERVED` |
| 7 | by the op's header (D-V2, pool PQP-40, PQP-62), no RPC: the debits (ops 1, 2, 7; the pool's step 1): the 640-byte header, word 32 = `proofSystemId`, words 64, 96, 128 and 512 = `chainId`, `token`, `registry`, `chainUid` (so step 10's domain is built from checked values); a disclosure (`PqzCore._discHead`): word 32 = `proofSystemId`, words 64, 96, 128, 160 = `chainId`, `chainUid`, `token`, `registry`; ops 8–14: PQP-40's 192-byte header, word 32 = `proofSystemId`, words 64, 96, 128 = `chainId`, `token`, `chainUid` (no registry word: the registry is the served row's, step 12 checks the token names it); the length one of the set's for the op and its `opTag` (word 0); proof length | `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM`, `STATEMENT_HEADER`, `PROOF_TOO_LARGE` |
| 8 | the field VS-3 names for the class is the one present; `subject` is the class's party where the request names it, no RPC: a debit's statement word 160 (`fromUA`); for ops 8–14 the entry's struct decoded from `op.args` (C23), whose `hashStruct` must equal the context word (word 160), then a ragequit's `r.depositor`, a `poolNoteOut`'s struct `relayer` or, where the struct names one, its `recipient`; a party that comes from state (step 2's depositor, step B's and the link's recipient) is compared at step 10 | `BAD_REQUEST`, `STATEMENT_HEADER`, `SUBJECT_MISMATCH` |
| 9 | the subject's quota, read and not charged: a pre-filter only (VS-24) | `SUBJECT_THROTTLED` |
| 10 | **pin one block** (ARCH-POS-15, `rpc_policy`); every later read is at it; where the subject comes from state it is read there first and compared before the authentication (D-V4): a disclosure's owner, step 2's depositor (`poolDeposit(n.depositNo)`), step B's recipient (`poolStepA(nf)`), the link's (the nullifier record); then the authentication of VS-3 at that block (for `pqzAuth` the op byte from `op.entry`) | `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` |
| 11 | freshness: the expiry at or above the pinned block, by entry (D-V2): a debit's statement `validUntilBlock` (word 416), for ops 8–14 the struct's `validUntilBlock` (bound through the context word, step 8); a debit's `sendCounter` (word 352) not below its account's (`pqzAccount`); then the subject quota is checked and charged in one atomic step, once per new `requestId` (a `poolNoteOut` request: after step 15 instead, VS-24) | `STATEMENT_EXPIRED`, `STATEMENT_STALE`, `SUBJECT_THROTTLED` |
| 12 | the token is a proxy of `release` whose `ChainEnv` names the pinned registry and `chainUid`; `pqzSet()` = `setDigest`; `OFFCHAIN`; for a pool entry of VS-3's map (step 1 included, chosen by `op.entry`, never by class) its pool enabled (`poolConfig()`, pool PQP-62); names `verifier` (this one, or the `msig` of which this signer is the member); the epoch; the fee by entry (VS-25) | `NOT_A_TOKEN`, `RELEASE_MISMATCH`, `SET_MISMATCH`, `NOT_OFFCHAIN`, `POOL_DISABLED`, `NOT_THIS_VERIFIER`, `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH` |
| 13 | the token's statement view on `op` (for a pool entry the exact call of VS-3's map) rebuilds `statement` exactly | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 14 | every key the statement names passes CTR-PQZ-30 on its scoped record at the token's scope (for the pool: the recipient's `pk_R`, the depositor's `pk_D`, the auditor's `pk_a`); the sink key `pk_pool`, op 1's sink leg (step 1) and op 8's, is recomputed from the token's sink seed (pool PQP-5, PQP-62), never read from a registry record or a proof of possession, and a statement naming another is refused | today's `KEY_*`, `POP_*` codes; `KEY_SINK_MISMATCH` |
| 15 | `pqz-offchain` answers `…01` | `VERDICT_ZERO` |

Then it signs (§3, §8). The codes in today's service keep their meaning; new: `FAMILY_NOT_SERVED`, `SET_MISMATCH`,
`RELEASE_MISMATCH`, `OP_NOT_SERVED`, `PROOF_TOO_LARGE`, `BAD_ENCODING`, `REQUEST_EXPIRED`, `REQUEST_TOO_LONG`,
`VALID_UNTIL_RANGE`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `SUBJECT_THROTTLED`, `STATEMENT_HEADER`,
`STATEMENT_EXPIRED`, `STATEMENT_STALE`, `UNKNOWN_REQUEST` (VS-21), `ENVELOPE_REJECTED` (VS-35), `POOL_DISABLED`,
`KEY_SINK_MISMATCH` (C22), `RESULT_TOO_LARGE` (VS-34). A disclosure statement has no `validUntilBlock` or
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
forwarders = []                    # VS-71: addresses of forwarding nodes with their own rate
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
| `POST /v1/pqz-verify` | the request (VS-1, unsealed, without `replySecret`; JSON or ABI by `Content-Type`) → `200` the result (VS-10) when it is ready within `sync_wait_ms` (default 2,000), else `202 {requestId, status: "pending"}`, sent only once step 10 passed and the run took its place in VS-11's allowance: every refusal up to there is answered in the `POST` itself, so every acknowledged attempt has a retrievable outcome (R4-2, R4-3); the same gate holds for a sealed request's `202` and for a repeat, which joins pending work (VS-22) only after its own step 10 (R5-5); or a sealed request row (VS-32) → `200` its sealed result row (VS-34), `202 {status: "pending"}` with no id in clear, or `400 ENVELOPE_REJECTED` (steps 1-2, VS-35) |
| `GET /v1/pqz-verify/{requestId}` | query `verifier`, `pqzVerifierEpoch`, `verdictValidUntil` (all required: VS-11's key); → `200` the verdict (a member: its part), `202 pending`, the kept refusal object (VS-11) with its status, or `404 UNKNOWN_REQUEST`; also after `expiresAt`, within VS-23's retention; a `disclose` result is never served here (it is kept only under its `resultId`, sealed): this route answers `404 UNKNOWN_REQUEST` for its key, as for an unknown one (C9; R1-19) |
| `GET /v1/pqz-verify/sealed/{resultId}` | → `200` the sealed result row(s) of a sealed request, `202 pending`, or `404 UNKNOWN_REQUEST` |
| `GET /v1/descriptor` | the signer's current descriptors (VS-15) |
| `GET /v1/health` | `{status, chainId, chainUid, registry, verifier, signer}`; no secret, no endpoint URL; queue figures only on the operator's own listener |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `POST /v1/pqz-verdict` | BUILT; superseded by `/v1/pqz-verify` (C6) |

A refusal of a decoded request is the refusal result object (VS-10) as the body, its HTTP status mirroring its code; an error
before a request exists (`BODY_TOO_LARGE` 413, `BODY_TIMEOUT` 408, `JSON_TOO_DEEP`, `BAD_REQUEST`, `BAD_ENCODING` 400,
`RATE_LIMITED` 429, `ENVELOPE_REJECTED` 400) is NODE-GW-06's body alone. Statuses as today: `RATE_LIMITED`, `SUBJECT_THROTTLED` 429; `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL` 503; every other refusal 422. **A
`disclose` request is always sent sealed** (C9), on this transport too, and its result comes back only sealed under its
`replySecret`: its amount is never on chain, and a verdict's `statementHash` would let whoever terminates TLS test guessed
amounts. A debit or pool request may be sent either way.

<a id="VS-21"></a>**VS-21 — Fetch by id needs no authentication.** `requestId` is known before inclusion only to whoever
holds the statement and the proof, and after inclusion the verdict is in public calldata anyway; a `resultId` is known only
to the client and the writer. A fetch of an unknown id is `404 UNKNOWN_REQUEST`, the same answer for an id never seen and one
past its retention (VS-23); a request past `expiresAt` takes no new work (VS-4) but its kept results are still fetched
(D-V9, VS-74).

<a id="VS-22"></a>**VS-22 — Idempotency.** A `POST` repeat is answered by VS-11 with no second proof check. **A repeat joins
pending work only under the same key** (VS-11; D-V11, node review ALL-23): while work on that key is in flight the
repeat gets `202 pending` and the work's result is published under that key; a request whose `verifier` or
`pqzVerifierEpoch` differs from the work in flight starts its own work (steps 1 to 14 at its own pinned block, the proof
check's answer shared), and work under another key is never published as its answer, whichever finishes last. Two
endpoints of one verifier share no state; a client that fails over may make a second endpoint verify again (harmless).

<a id="VS-23"></a>**VS-23 — Storage and retention.** A pending request and a retryable refusal are kept until the latest
`expiresAt` among the requests joined to its key (VS-22; R6-3), so a joined caller's `GET` answers `202` while the work
runs and then its outcome; a
verdict, a member's part and `VERDICT_ZERO` until `max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400;
D-V9), so a part signed before `expiresAt` and fetched after it is still served; then they are deleted (a result the token
refuses for ever, of a lower epoch, may go first, VS-11). Work started
before `expiresAt` finishes and is kept so (a signer publishes a part it signed in time). The service's own store is the operator's choice (memory or a local database); a restart may lose pending requests
(the client sends the request again, VS-74). The signing log (token, `statementHash`, `proofHash`, `validUntil`, writer), as today, is the
operator's audit record, kept for the operator's period.

<a id="VS-24"></a>**VS-24 — Bounds.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a queue place, the
per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. Added: the expiry window and the **subject
quota** (`subject_per_minute`): read before the authentication (step 9), so a subject over its quota costs no `eth_call`;
**checked and charged in one atomic step** (a counter increment that refuses above the quota, `SUBJECT_THROTTLED`) only
after the authentication passed and the statement is fresh (step 11), once per new `requestId`. Requests in flight are
counted from that step, so a burst of concurrent requests of one subject passes its quota by none; step 9's read is a
cheap pre-filter, never the bound. Another key of a known `requestId` reruns the chain reads only, within VS-11's
`checks_per_request_minute`. Since every authentication binds the proof (VS-6), a party that received the request cannot make
a new `requestId` of it, so nobody but the subject's own valid signature over a live statement and its proof moves its
counter: neither a junk signature naming it nor a replay of a landed op (stale at step 11). **A withdraw's subject signs for
others** (VS-71: a relayer signs the request of whichever client gives it a withdraw), so for `poolNoteOut` the quota is
charged after step 15 passed, not at step 11: a junk proof then charges no one, and a request that passed is answered
even when the charge brings the counter over the quota (the overrun is at most the verification concurrency); its cost is
bounded by the per-address rate, `forwarders`' rate (VS-71), the queue and the concurrency cap (C17). A rate on an
unauthenticated route is a guard against floods, never an authorization.

<a id="VS-25"></a>**VS-25 — The verifier fee's place.** The fee is paid on chain by the token from the statement's fee word
(CTR-PQZ-36), never by this service: no request carries a payment, no endpoint charges. The request's `verifierFee` exists
for the early `FEE_WORD_MISMATCH`, split by entry (D-V3, pool PQP-61, PQP-62): for a debit (ops 1, 2, 7; the pool's
step 1) it must equal the token's configured verifier fee (`pqzVerifyConfig().verifierFee`), the one component of the
statement's fee word the request names; the whole word (its other components: the beneficiary fee, op 7's decoy fee
`M · d`, `PqzCore._common`) is checked only by step 13's rebuild, so a step 1 with a beneficiary fee of 3 and a verifier
fee of 2 carries the word 5 and the wire `2`; for a disclosure and ops 8–14, whose statements have no fee word, it must
be `0` whatever the token's configured fee, else `FEE_WORD_MISMATCH` (R1-5, R2-3). A verifier paid for pool proofs is paid off
chain by whoever requests (pool PQP-61). A verifier whose fee is 0 serves the same.

<a id="VS-26"></a>**VS-26 — Clients take a list; the reads that choose a recipient.** A client reaches a verifier through the
descriptor's `endpoints`, asked in order (failover); the verdict needs no majority, being self-authenticating. **The reads
that decide whom a request is sealed or sent to** (the token's `pqzVerifyConfig().verifier`, an `msig` verifier's structure,
version and accepted slots, the token's stored verifier shape, and the `requireAuthorized` check of each descriptor) are
made at one block on one RPC policy
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): under failover only on nodes the client's operator trusts; with any
discovered node only under the strict-majority option with at least three nodes; and **for a `disclose` request always under
the strict-majority option with at least three nodes**. A read that cannot meet its policy refuses on the client
(`RECIPIENT_UNVERIFIED`; nothing is sealed or sent). **The shape check** (R1-1): at that block the client recomputes the
verifier's shape as the token does (`PqzCore.verifierShape`, CTR-PQZ-28's frozen shape: a native id's code hash, a derived
key's kind, an `msig`'s structure with each slot's accepted flag and each native member's code hash, from `kindOf`,
`msigOf`, `memberAccepted` and code hashes) and compares it with the token's stored `pqzVerifierShape` (read by
`eth_getStorageAt` at its pinned layout slot, `test/v2/layout/`); a difference means the token refuses every verdict
(`PqzVerifierChanged()`, VS-54), so it is `RECIPIENT_UNVERIFIED` and nothing is sealed or sent, to no member. So a member
accepted after the verifier's assignment never receives a request, a disclosure's included. The other chain reads (the
verdict's check, a debit's statement view) follow ARCH-POS-15 with the client's RPC list. **A pool wallet never calls a
pool statement view** with its own note values: it builds the statement locally (pool PQP-92) and only the verifier, a
relayer or a test calls the views (R1-2).

## 7. Transport 2: an external store

<a id="VS-30"></a>**VS-30 — The store is a mailbox, an option.** It keeps request rows until they expire and result rows
until they expire, lists rows by recipient, and nothing else: not a ledger, no ordering guarantee, no authority. A
deployment and a client each choose a list of stores (or none: direct only). No backend is mandatory and core code names
none; an adapter is named by its protocol (`http`, `postgrest`, `arweave`, …) in configuration.

<a id="VS-31"></a>**VS-31 — The store list.** Client and verifier configuration: `[[stores]] kind = "<adapter>"` plus that
adapter's named fields (URLs, `retention`, and the names of environment variables or files holding credentials, never a
secret in the file). Per recipient a client puts the envelope into the stores both its own list and the recipient's
descriptor name (matched by `kind` and `url`), the first `store_fanout` reachable of them (default 2); none in common: the
direct transport, else `NO_COMMON_STORE`. It fails over at `store_timeout_ms`. **Where a writer answers:**

| Result | The request row's own store | The `arweave` stores its descriptor lists |
|---|---|---|
| a verdict or a part (after step 15) of a debit or pool request | yes | yes |
| a verdict or a part of a `disclose` request | yes (always deletable, VS-39) | **never**: its `statementHash` would let a later holder of a leaked `replySecret` or `replyMaster` test guessed amounts for ever (owner: a disclosure never in a permanent store) |
| a refusal after the authentication (steps 11 to 15) | yes, where that store is deletable, at most one refusal row per `resultId` (a later refusal is not written while one stands), so rows stay free for a verdict or part (R1-12) | never |
| a refusal before the authentication (steps 3 to 10) | **never, in no store** | never |

A refusal before the authentication follows from fields anyone can set, so writing it would let a flooder buy permanent or
paid rows with junk envelopes; the client of such a request sees no result, as for an envelope that does not open (VS-35),
and fails over to the direct transport, where it is answered. The client reads a writer's results from the stores it wrote
that writer's envelope to and, except for a `disclose` request, from that writer's `arweave` stores. A verifier polls every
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
{ "kind": "result", "v": 1, "resultId": "0x…", "writer": "0x…", "expiresAt": "1800090000", "sealed": "0x…" }
```

`resultId` and `sealed` by VS-12, with `pt = be32(len(body)) ‖ body ‖ 0x00…` padded to 16 KiB (a verdict or part of every
CTR-PQZ-28 kind, a refusal; an ML-DSA-65 part in JSON is ≈ 7.6 KB [estimate]), or to 64 KiB for a larger one (a WebAuthn
assertion with long client data); nothing larger is written or read. `expiresAt` is the writer's write time plus
`result_keep_secs` plus its `valid_max_secs`, rounded up to the hour: independent of `verdictValidUntil` and the request's
expiry, so a public result row does not link to the landed op by its expiry, and never before VS-23's
`max(verdictValidUntil, expiresAt) + result_keep_secs` (both expiries are at most the write time plus `valid_max_secs`;
R1-18). `writer`, `expiresAt` and `v` are unauthenticated hints: a store may change
them, and the reader trusts only what opens and verifies (the writer is bound inside by `resultKey(w)` and the signature).
`writer` is in clear so that a store can refuse a row whose writer is not the credential's owner (VS-37). The same 64 KiB bound holds for a result on the
direct transport, framed or not (`be32(len(body)) ‖ body`, the body in the asked encoding): a writer whose result would
exceed it answers the refusal `RESULT_TOO_LARGE` (`422`, `retryable: true`: the same request asked in the other
encoding may fit) and signs nothing for that encoding (C21).

**Transport fit before a signer is counted** (D-V7, pool §10; the SDK's and any relayer's rule). For each signer a
client would count (a single-key verifier, or an `msig` member), it sizes the **outcome that signer returns** at the
request's own field values (chain id, epoch, `verdictValidUntil`, the member's index): a single-key verifier's
`verdict` with its full kind-specific `UASig` (VS-10: a `webauthn-p256` key's 96-byte `keyData` included), a member's
`part` (`MemberSig`, no `keyData`); each at the signer's longest signature (its kind's length, or a WebAuthn signer's
`maxAssertionLen`, VS-15); in JSON by VS-10's fixed form and in ABI by VS-7's types; plus the `be32` prefix. A signer
counts only where at least one path the client can use carries both ways in one encoding the client then sends its
request in (every path takes both, VS-7): the request in the form it travels there (a clear direct `POST` within VS-5's
body limit; a sealed one, on a store or a sealed direct `POST`, padded and sealed by VS-32 and VS-33, within VS-36 and
the backend's own limits, e.g. a chain backend's transaction, VS-40; R3-7) and that framed result within 64 KiB.
**Before the request exists** (the SDK before a deposit's step 1) its size is taken from above: the relation's
`MAX_PROOF` (the pool's generated `max_proof_len(relation, set, matrix)` where the pool gives one), the statement length
of its `(op, opTag)` at the set, `op.args` at the entry's largest form, the authorization at the largest of the
subject's admissible signing lists (`UARegistry._msig`'s predicate, VS-52) with each member at its kind's longest
encoded signature (VS-5: an `slhdsa128s` member 7,856 B), in the chosen encoding with its framing (R4-1). A member whose
kind has no fixed length (a `webauthn-p256` member, a native ERC-1271 member, at any level) counts at the longest
signature the wallet's own signer for it can produce, a bound the wallet then never exceeds when it signs (VS-73;
R5-1); a signing list with a member the wallet cannot bound (a foreign ERC-1271 contract) is not counted, as pool §10
leaves out a signer with no committed bound, and with no countable list the SDK refuses the deposit before step 1 with
zero sends (R6-1). A shorter request can reach more signers, so the SDK applies VS-73's carrier rule (threshold and worst
admissible list within the gas fit, over the signers reached) at every path-limit level any request of its counted lists
can fall in, from the shortest to the longest, and funds step 1 only when every such level fits (R8-1). The node never sizes a request it does not hold: before an attachment it holds the job back as unfit
(NODE-JOB-34) only when no request size could fit at any digest a replacement could take, i.e. for every path limit
`L` among the verifier's members and for each digest (each still-usable one with the slots of parts it holds for it,
VS-74, each slot once, R8-2; a fresh one with none, R9-2), the members whose results fit and whose request paths carry
at least `L`, with those slots, either cannot reach the threshold or put the worst admissible list over the gas fit; it then sizes the request on the attachment's actual bytes and applies the full gas
rule to the members that request reaches (VS-73's carrier checks; R6-2, R7-2). The actual bytes replace the bound once they exist (R3-8). The path is one of the signer's endpoints, or a store both the signer's descriptor and the client's own list
name (VS-31; R1-15, R2-9); a signer with no such path is not counted. Pins: the pool's §10 boundary rows (a member at a 32,416 B bound counted in JSON and at 32,448 B
only in ABI; a single-key `webauthn-p256` verifier at 32,288 B counted in JSON, at 32,320 B only in ABI; a 65,536 B
bound counted in neither), each figure regenerated from this JSON form and each fixture verdict accepted by
`requireAuthorized`.

<a id="VS-35"></a>**VS-35 — An envelope that does not open is dropped.** No refusal is written for it (there is no reply
secret to write under) and nothing about it is signalled: ARCH-POS-13's Change on the KEM holds (the sender already knows
whether its envelope is well formed). On the direct transport a sealed row that fails step 1 or 2 is answered
`400 ENVELOPE_REJECTED`, NODE-GW-06's body, the same answer for every cause, which the Change of 2026-11-13 allows for the
same reason. An envelope that opens and fails a later check gets a refusal result (VS-10), written to a store only as
VS-31's table says (never before the authentication).

<a id="VS-36"></a>**VS-36 — The adapter interface.** Every backend implements, over its own protocol:

```text
put(row) -> Ok(id) | Refused(code)          request: id = envelopeId; result: id = resultId; the store keeps exactly the bytes
get(kind, id) -> [row]                      a request: 0 or 1 row; a result id: at most 4 rows (a writer's retries)
list(recipient, page?) -> (headers, page?)  every unexpired request header addressed to recipient, at most 256 per page;
                                            `page` continues one listing only; a poll reads at most poll_pages_max pages (VS-38)
remove(kind, id) -> Ok | NotSupported       a store that cannot delete answers NotSupported; expiry is then its own
retention() -> deletable | permanent        declared by the adapter's configuration before any put (VS-39)
```

Bounds an adapter enforces on `put`: the decoded `sealed` bytes of a request row within the largest bucket plus 1,618 B
and its header within 512 B, of a result row within 64 KiB + 28 B; the outer body read before any decoding within
`2 · sealed bound + 1 KiB` in JSON (hex doubles the bytes) and `sealed bound + 1 KiB` in ABI (R1-13); `now < expiresAt ≤ now + store_max_secs` (default 93,600 s, at least
`result_keep_secs` + `valid_max_secs` + 3,600, so every result row fits); at most 4 result rows per `resultId`; the backend's own rate limits;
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
bodies (default 32) and `poll_bytes_max` bytes (default 32 MiB), chosen at random among the unseen headers of the pages it
read, not in the store's order, so a flood ahead of an honest row only lowers its chance per poll. **Listing cost:** a poll
reads at most `poll_pages_max` pages (default 8, 2,048 headers), continuing the previous poll's listing where its page
token is still valid and starting again from the first page when the listing ends or the token expired, so every page is
reached over successive polls and a flood of N junk rows costs a verifier at most 8 page reads per poll and store, with an
honest row reached within ⌈N / 2,048⌉ polls. The Arweave adapter lists only items of the blocks that can still hold an
unexpired request row (a block-height floor at `now − request_max_secs` less one block interval), never the whole history
of the recipient tag. Requests that came through a
store draw on a chain-read budget of their own (`store_reads_per_minute`, default 120 requests reaching step 10), apart from
the direct path's. A client polls `get(result, resultId(w))` every `poll_ms` until a valid verdict or part, or
`verdictValidUntil`. A backend's push (a realtime feed, a WebSocket, a Durable Object) may wake a poller early; it is a hint,
always followed by `list` / `get`, and never carries a body that is trusted.

<a id="VS-39"></a>**VS-39 — Expiry, deletion and retention.** Rows carry `expiresAt`; a store that can delete removes them
after it (a scheduled delete, a TTL, a lifecycle rule), and a reader ignores a row past its `expiresAt` whatever the store
returns; the recipient and the writer also call `remove` on what they have used, where supported. Every store entry of a
configuration declares `retention`, before any put: `deletable` or `permanent`. Defaults by adapter: `http`, `postgrest`
deletable; `arweave` and `evm-chain` on a mainnet permanent; a public testnet store that resets or prunes (the ar.io
sandbox, a testnet chain) deletable (owner 2026-11-30). A client puts only into stores its own list names (VS-31), so a
store known only from a descriptor is never written by it. A permanent store keeps sealed rows for ever: allowed for the rows a
deployment and a client accept that for (owner Q6), **never for a `disclose` request**: the SDK refuses such a put before
sealing (`DISCLOSE_PERMANENT_STORE`), and an adapter whose `retention()` is permanent refuses a row its caller marks as a
disclosure. **A disclosure's result** follows its request: it is written only to the request row's own (deletable) store or
returned on the direct transport, never to a permanent store, and the client reads none there (VS-31).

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
index is an accepted, enabled slot, whose signature is within its member's committed bound (a `webauthn-p256` member's
`maxAssertionLen`, VS-15; a part over it is dropped before assembly and another member asked, D-V6) and verifies, keep
one part per slot (a copy delivered on two paths counts once; R1-14), sort by index, take the shortest prefix whose weight reaches the threshold, and build `UASig{keyData: "", signature: tag, members:
[parts]}` with `tag` the structure's version tag ([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74): empty at version 0,
else the version as 8 bytes big-endian). **The predicate** is the ordinary verdict check, `requireAuthorized` through
`UARegistry._msig` ([CTR-UA-07](../../contracts/accounts.md#CTR-UA-07)): members at enabled and accepted slots in strictly
increasing slot order, the weight accumulated before the last member below the threshold, the total at least the
threshold, a member after the threshold refused, **no minimality** (the "every slot necessary" form belongs to stored
portable signatures and `updateMsig`, not to a verdict); the shortest index prefix reaching the threshold always meets
it. The earlier minimality instruction (pool review R4) is withdrawn. The assembler checks the result by `eth_call` of
`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, verdictDigest, sig)` before use. Parts made for different `verdictValidUntil` never combine (different
digests).

<a id="VS-53"></a>**VS-53 — Fewer than k; refusals.** No verdict exists; the op waits. Until `verdictValidUntil` the client
may ask more members, or the same members on another endpoint or store, and keeps collecting parts as VS-74 says, after
`expiresAt` too (D-V9). After `verdictValidUntil` the parts are useless; the client sends a new request with a later
`verdictValidUntil` (a new key under VS-11, its authorization by class, VS-73), and members re-check and re-sign. A
refusal carries no signature, so it is a hint: the client reads every row of a member's `resultId` (at most 4), keeps
reading until a valid part or `verdictValidUntil`, and a valid part always wins over a refusal; parts are never mixed with
a refusal. A member that only refuses is reported by its code. **A refusal never makes a client re-prove** (D-V10): a
signer of a request checks the proof before it signs (VS-73), and a client that receives `VERDICT_ZERO` from a verifier
or a member does not discard its proof for that answer alone.

<a id="VS-54"></a>**VS-54 — Member key rotation.** A member's KEM key rotates by a new descriptor version, with no chain write.
A member's **signing** key does not rotate in place: a derived member's id comes from its key, so a new signing key is a new
member through `updateMsig` ([CTR-UA-44](../../contracts/accounts.md#CTR-UA-44)), which changes the token's frozen
`pqzVerifierShape`: the token then refuses every `OFFCHAIN` check (`PqzVerifierChanged()`) until its owner re-assigns the
verifier through the notice period (CTR-PQZ-28's transfer), and a **fixed** verifier cannot rotate a member without freezing
the token for ever (owner Q5: kept). Operators plan member changes as verifier transfers; clients show the stored shape's
members.

<a id="VS-55"></a>**VS-55 — A store carries the parts.** Each member writes its own result row under its own
`resultId(member)`, sealed under its own `replySecret(member)` (VS-12), so no member reads the part another wrote for this
client, writes under its id, or needs to be online with another. This does not keep k parts from a member: one that
re-sends the request it opened to the others gets parts of its own (VS-12, VS-62). A client that dies may restart from its
request and `replyMaster`, kept as long as VS-74 says (D-V12).

## 9. Security

<a id="VS-60"></a>**9.1 Custody.** The verdict signing key (and every member's) lives in the verifier's own infrastructure,
an HSM where possible, never in a store, a store function, a Worker or an edge function: a hosted function's secrets are
readable by its operator. So do the request KEM key and its `request_key_root` (VS-17). A store holds no key of anyone; its
credentials only admit writes, lists and removes. A relayer or the node forwards, never signs a verdict (NODE-JOB-22); the one
request signature a relayer makes is VS-71's.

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
fits one transaction once (`sendCounter`, `validUntilBlock`), and a relayer may already swap one valid verdict for another
(NODE-JOB-22).

<a id="VS-65"></a>**9.6 Availability.** Lists of endpoints per signer (VS-26), lists of stores (VS-31), lists of RPC endpoints
everywhere (ARCH-POS-15); a member offline costs nothing while the others reach the threshold. A store or a transport can
withhold, delay or drop; it cannot forge, alter, or make a client accept anything (CTR-PQZ-81). The verifier itself can still
refuse or delay (the trust model of spec 3f §2, unchanged).

## 10. Clients, the node, the pool

<a id="VS-70"></a>**10.1 Clients.** The SDK builds the request from the op it is preparing (the statement, the proof, the op's
`pqzAuth`, the token's config read through `scaas-rpc`), sends it to the verifiers before it hands the op to anyone,
keeps `replyMaster`, the request and its verified parts as VS-74 says, picks endpoints and stores from descriptors and its
configuration (VS-16, VS-26, VS-31, VS-39), checks results (VS-10, VS-34's transport fit) and assembles parts. `ua-rs`, the
one signer, signs nothing new for a debit (its `pqzAuth` is the op's, after the proof under gas-8037's release); it signs
`PqzVerifyRequest` for a pool deposit's step 2, a withdraw and a disclosure (one new purpose in its signing table), after
VS-73's check, seals envelopes (`seal`, BUILT), derives `replySecret`, `resultId` and `resultKey`, opens results, encodes
and decodes both encodings, and runs the assembly of VS-52. clientkeys gets the same functions for the vectors.

<a id="VS-71"></a>**10.2 The node and relayers.** The node is open, and for the rules it shares with the service it follows
this spec ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)): VS-10's expected verdict, VS-11's `retryable`, VS-52's assembly,
VS-73's authorization by class and VS-74's lifetime; its own spec states its job states, lanes, store and journal. For it,
SPECIFIED for its own round: (a) its verdict fetch (NODE-JOB-22) moves to `POST /v1/pqz-verify`; for the requests it
authorizes with the job's own `pqzAuth` / `poolAuth` (a debit, step 1, a ragequit) and for its own `poolNoteOut` requests
it builds the request from the job and chooses `verdictValidUntil` and `expiresAt` itself (VS-4); no new job field is
needed for a debit; **a step 2's (`poolNoteIn`) request is never the node's**: it dispatches the depositor's request,
handed to it by the job's submitter, with the depositor's `verdictValidUntil` and `expiresAt` (VS-73; D-V14); (b) a node may host the `http` mailbox of VS-42, or forward
direct requests, as a service of its own, holding no key; it then applies its own per-client limit, and a verifier may list it
in `forwarders` to rate it apart from one client address (its subject quotas still apply); (c) a node or relayer dials only
endpoints in its own configuration, or a descriptor's URLs through its SSRF guard ([admin-auth.md](../../node/admin-auth.md#mesh-peer-url)),
checked at every dial, with no redirects followed; the SDK too refuses a non-HTTPS URL and a redirect. A relayer may do the
same. Neither signs a verdict. **One request signature is allowed:** for a pool withdraw whose context word names its
address as `relayer`, the key of that address (for the node: the lane key it named there) signs that request's
`PqzVerifyRequest` under `PURPOSE_PQZ_VERIFY_REQUEST` (owner Q1): typed, off chain, it authorizes nothing and gives the key no
contract role. Before it signs, it makes VS-73's check, running `pqz-offchain` on a withdraw's proof (its own check, so it
never signs a junk proof a client handed it; the verifier still charges that subject's quota only after the proof check,
VS-24).

<a id="VS-72"></a>**10.3 The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-31) the verifier serves the pool's
PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, which carries no signature: its request is
the depositor's `requestSig`, VS-3; D-V4), `poolNoteOut` (the withdraws, step A, step B and the link, `requestSig` by the
struct's relayer or the recipient), `poolRagequit` (by its depositor signature, `poolAuth`); `transfer` covers the
deposit's step 1 (op 1 to the sink, `pqzAuth`). VS-3's map names each entry's op, class and statement view, VS-18 its
checks by entry. Their lengths and ids and the ragequit's typed struct come from the pool's spec, whose `PqzPoolRagequitAuth`
binds `proofHash` (C15, VS-6); this spec applies every rule above. A request is never signed by the note's owner, whose
identity the pool hides.

<a id="VS-73"></a>**10.4 Request authorization by class, and who renews it** (pool PQP-63, PQP-94; D-V4, D-V10, D-V14).
A request's authorization is VS-3's. A **renewal** (a new request over the same statement and proof, VS-74: a verdict
expired, its epoch or the verifier changed, or the request expired with none held) needs a fresh signature only where
the authorization binds the times:

| Class | A renewal's authorization | Its `verdictValidUntil`, `expiresAt` | Sent by |
|---|---|---|---|
| the debits (`transfer`, `burn`, `refresh`, `unwrap`; the pool's step 1), `poolRagequit` | the operation's own `pqzAuth` / `poolAuth`, unchanged, while the operation is unexpired (it binds the proof, not the times) | the requester's (VS-4) | whoever holds the operation: the SDK, a relayer, the node |
| `disclose` | a fresh `PqzVerifyRequest` by one of VS-3's subjects for its kind | the signer's | the signer (always sealed, VS-20) |
| `poolNoteOut` | a fresh `PqzVerifyRequest` by either authorized subject: the struct's `relayer` (for the node its lane key, VS-71) or the recipient | the signer's | the signer, or whoever it hands the signed request to |
| `poolNoteIn` (step 2) | a fresh `PqzVerifyRequest` by the depositor's signer, on the wallet side only (its wallet or SDK, or a wallet process of an operator), never a relayer's or the node's key ([NODE-GEN-01](../../node/README.md#NODE-GEN-01)) | the depositor's | the depositor's signer, or the step-2 job's submitter it hands the request to |

**Before a `requestSig`** (C24) the signer checks what it signs: the statement equals the one its own builder rebuilds from
the entry's struct (for step 2 a struct naming its own deposit and the leaf it re-derives, pool PQP-91), both hashes
recompute (VS-2), the verifier and epoch equal its own reads (ARCH-POS-15), the times follow VS-4's rule within every
signer it lists, the signature it makes stays within any bound it fixed for its own variable-length members when the
request's path was chosen, and, where it holds that admission decision (the SDK that funded a deposit), the signing
list it assembles is one VS-34 counted: a contribution of a member outside every counted list is not used, so with `[1]`
counted and `[0, 1]` not, the request carries `[1]` (VS-34; R5-1, R7-1); a signer with no admission record instead
assembles an admissible list from the contributions it holds, preferring lists without a member whose length it cannot
bound (R8-3): a standalone disclosure, which it sends itself, one whose actual request fits a path to signers reaching
the threshold; a wallet restored through the pool's handoff (PQP-94) leaves the transport and gas fit to the carrier,
whose checks below run over the actual bytes with the parts it holds, and reuses a handed `verdictValidUntil` still
within VS-4's limits so that those parts count (R9-1); and the proof is known valid: its `proofHash` one it recorded when it proved or verified that statement,
else it runs `pqz-offchain` on the proof against its rebuilt statement first. A proof that fails gets no signature and
the signer proves afresh where it can (a signed request spends the subject's quota at step 11; a refusal is never the
trigger, VS-53).

**A carrier's checks** (a relayer or submitter dispatching a request whose times it did not choose, e.g. the node with
a depositor's request): before the first dispatch, at a block it reads, `verifier` and `pqzVerifierEpoch` equal the
token's current ones; both times are multiples of 60 and `now < expiresAt ≤ verdictValidUntil`; both are within VS-4's
limits of every signer it will ask (`expiresAt ≤ now + requestMaxSecs`, `verdictValidUntil ≤ now + validMaxSecs`, from
their descriptors); then the authentication VS-3 names for the class, with VS-3's subject (step 2's depositor read from
the deposit record): a `requestSig` over the `PqzVerifyRequest` rebuilt from the statement, proof and class it holds,
under `PURPOSE_PQZ_VERIFY_REQUEST`; a `pqzAuth` or `poolAuth` over the statement and proof as VS-3 checks it (an
`eth_call` either way); and the request, at its actual bytes, fits a path to each signer it will ask (VS-34's request
side), else that signer is not asked; the signers it reaches, with the parts already held for the same verdict digest
(VS-74, distinct slots counted once), must reach the threshold with their worst admissible list within the gas fit,
else the request is refused (R6-2, R7-2, R7-3). These are
steps 4, 10 and 12 run early, so a request every signer would refuse is not
dispatched; the carrier never signs, edits or relaxes the request (R1-7).

<a id="VS-74"></a>**10.5 A request's lifetime: delivery, usability, expiry, held results.** One rule for every client
(the SDK, a relayer, the node); a client that holds a verdict may use it whichever request produced it.

- **Delivery.** The client sends the request to each signer it asks (an endpoint, or a sealed row into a store) until
  that signer has taken it: `200`, `202`, or the store accepted the row. Each answer then takes VS-11's action: a
  retryable one (a `404 UNKNOWN_REQUEST` from a signer that had taken it, its restart having lost pending work, VS-23,
  included) sends the same request again while it is usable and before `expiresAt` (a repeat is idempotent, VS-22); a
  transport error fails over (VS-26) under the same conditions. **On a store** a client cannot tell pending work from lost
  work (a missing result row is `ROW_UNKNOWN` either way), and an identical row put again is answered `200` and skipped
  by the poller (VS-38); so every send again through a store (after a retryable refusal row, or where no result row of
  that signer has appeared within `store_resend_secs`, default 60, of its last put) is a fresh seal of the same request (new encapsulation, so a new `envelopeId`; the same
  `replySecret(w)`, so the same `resultId(w, enc)` for the same encoding), at most once per `store_resend_secs` and before `expiresAt` (R1-11, R2-7). A
  verifier answers it from VS-11's kept key without a second proof check.
- **Usable** while its `verifier` and `pqzVerifierEpoch` are the token's current ones (read at each new block the
  client reads) and either `now < expiresAt` or a verdict over it is held (a single verifier's verdict, or verified
  parts reaching the threshold, VS-52) whose `validUntil` and epoch are current.
- **At `expiresAt` with no verdict held** dispatch stops (VS-4 refuses new work), but the client keeps its verified parts
  and keeps fetching delayed results by id (VS-21, within VS-23's retention) for the same verdict digest while that
  digest's `validUntil` and epoch are current, and assembles them with any later part over that digest (parts combine by
  digest, never by request: a replacement with the same `verdictValidUntil` asks for the same digest). Meanwhile it may
  send a replacement request (VS-73 for its authorization). The first usable verdict, over the old digest or a
  replacement's, is used: no signature binds when a result was received (D-V9).
- **A held verdict that expires or whose epoch passes** ends the request's use; a new request follows (VS-73).
- **A change of the token's verifier or epoch**, before the first result or after: the old `(verifier, pqzVerifierEpoch)`'s results and parts are
  discarded, never an answer to a request for the new one (VS-11, VS-22), and a request for the new one is sent.
- **What a client keeps** (D-V12): the request, its `replyMaster` (the input of every `resultId(w)` and `resultKey(w)`) and
  its verified parts, while a verdict over that request can still be used (its `validUntil` and epoch current), not only
  until `expiresAt`, also after a replacement request is sent and across the client's restart; then it drops them. The
  SDK keeps them in its wallet store, the node in its own ([NODE-STO-11](../../node/store.md#NODE-STO-11)).
- **Pins** (each a required build test of the SDK and of the node): a request expiring at 12:02 with `verdictValidUntil`
  12:10, the verifier unavailable until 12:03: no dispatch after 12:02, a replacement sent at 12:03 and answered; a
  verdict obtained at 12:01 used until 12:10; a two-member quorum both signing by 12:01, one part received before 12:02,
  the second fetched at 12:03 from the direct result endpoint, the verdict assembled with no new request signature; the
  same on a mailbox-only path with the client restarted between 12:02 and 12:03, the second part opened from the kept
  `replyMaster`; a signer answering `202`, restarting and answering `404 UNKNOWN_REQUEST` before `expiresAt`: the request
  sent again, one verdict; a verifier switch A (epoch 7) → B (epoch 8) at 12:01 before the first result: the late A
  result discarded, B's verdict used; D-V11's two service pins (VS-11, VS-22): the same proof, service and
  `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9) before the epoch-7 verdict's `validUntil`,
  answered with a fresh epoch-9 verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last,
  the epoch-9 verdict fetchable under its own key and the epoch-7 one never returned for it.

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
- descriptor selection: a higher version whose `validFrom` is ahead stored and not used, then used from its `validFrom`;
- an `msig` assembly row (three parts out of order, threshold two, the expected `members` list) at version 0 and at version 1
  (the tag `0x0000000000000001`); a part after the threshold dropped; a part at a slot not accepted dropped; parts for two
  `verdictValidUntil` that never combine;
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
  each refused by the client's expected verdict (VS-10) and by the token (`PqzVerdictMismatch(2)`);
- a descriptor with `maxAssertionLen` (its typehash pinned), one with it non-zero for a non-WebAuthn signer refused; a
  WebAuthn part one canonical length over its member's bound dropped before assembly (VS-52); the fixed JSON form of
  each outcome with its framed size, the pool's §10 boundary rows regenerated from it (VS-34);
- the two boundary cases' positives with their negatives (R2-14): at 12:00:10 a signer with `validMaxSecs` 60 and the SDK
  choosing `expiresAt = verdictValidUntil = 12:01`, accepted, and at the same `now` and `expiresAt` the same request with
  `verdictValidUntil = 12:02` refused `VALID_UNTIL_RANGE` by that signer (R3-9); a `webauthn-p256` signer whose descriptor carries a 32,288 B assertion discovered, authenticated and used
  end to end, and a descriptor document one byte over 160 KiB refused before decoding;
- slots and allowance (build tests, R3-3, R3-4, R4-3, R4-4): with 15 kept results, a sixteenth request held at step 10
  whose signature then fails, and an authenticated request taking the remaining slot; 16 epoch-7 results kept, the
  token reassigned at epoch 9, the first epoch-9 request served (an epoch-7 result dropped); an older worker pinned
  before the reassignment finishing after an epoch-9 result was kept, that result fetched after `expiresAt`; the
  allowance exhausted and one more authenticated key: `BUSY` in its `POST`, no record kept, and the same through a
deletable mailbox: no result row, the fresh seal after the reset answered (R5-4); two joined `POST`s of one key expiring
at 12:01 and 12:04 ending in a slot `BUSY`, fetched at 12:02 (R5-2), and the same with the work still running at 12:02:
`202`, then the outcome (R6-3); a depositor whose only signing list holds an unboundable ERC-1271 member: zero step-1
sends; the 1,024 B-bounded depositor's attachment accepted and dispatched by the node over the 256 KiB path, and an
attachment over every path refused with zero dispatches (R6-1, R6-2); a threshold-2 depositor with a foreign ERC-1271
member of weight 1 at slot 0 and an `mldsa65` of weight 2 at slot 1, both contributions in hand, only `[1]` counted:
the request carries `[1]` and is dispatched with no second signing round (R7-1); the pool's §10 cap-crossing verifier
(one EOA and seven light `mldsa65` of weight 1, a heavy `mldsa65` of weight 8, threshold 8) with only the heavy member's
path too small for the step-2 request: the SDK funds, the node takes the attachment (no `POOL_QUORUM_UNFIT` before it),
asks the eight reachable members and completes, and the same with that member reachable refused with zero dispatches
(R7-2): the worst-shape budget checks assert 16,651,160 and 16,858,008 at the 234,238 B proof budget, and the completion
asserts the floor of its actual encoded transaction over a valid proof (16,423,832 at the measured 230,686 B proof),
never the budget figure (pool §10; R8-4); nine weight-1 `mldsa65` verifier members on 512 KiB paths and a weight-9
`webauthn-p256` verifier member (`maxAssertionLen` 32,288 B) on a 256 KiB path, threshold 9, a depositor whose own
assertion puts its requests at 256 KiB (1,024 B) or 512 KiB (its 32,288 B bound): the SDK refuses before step 1 (the
256 KiB level reaches the WebAuthn verifier member: 17,146,776 at the 206,248 B proof budget, 369,560 over the
16,777,216 cap), zero sends (R8-1, R9-3); 16,944,024, that list at the measured 203,080 B proof, only in an actual-size
check; an `msig` disclosure with a supplied ERC-1271 contribution that fits a seal, signing a list it assembled from
actual bytes (R8-3); a fresh wallet with no store in common with the verifier and no endpoint, completing through the
handoff over a mailbox only the carrier shares with the verifier, and the two-of-two restart below completed this way
with the handed `verdictValidUntil`, the carrier holding A's part and dispatching to B only (R8-3, R9-1); a two-of-two verifier, A's part persisted, a restart, a replacement
over the same digest whose path reaches only B: sent to B and assembled, and with only `verdictValidUntil` changed
refused `NO_FITTING_PATH` (R7-3, build test); the same with A having no request path at any size: no
`POOL_QUORUM_UNFIT`, the replacement accepted and sent to B only (R8-2, build test); a two-of-three verifier (A a
`webauthn-p256` member at slot 0, B and C EOAs), A's part held, after a restart only B and C with paths and a lane cap
admitting B+C but not A+B: no `POOL_QUORUM_UNFIT` (a fresh digest fits), the same-digest replacement refused
`NO_FITTING_PATH`, a fresh-digest one accepted for B+C (R9-2, build test); 16 slots full, a higher epoch seen on a branch
later replaced, the original part fetched after `expiresAt` (R5-3); the slow fixtures through clear and sealed `POST`s
with an identical repeat arriving while step 10 blocks (R5-5); a two-member `mldsa65` + `webauthn-p256` depositor at
`n2304-kmax4096` whose bounded step-2 request crosses from the 256 KiB to the 512 KiB bucket only with a 32,288 B
assertion: with no fixed bound a 256 KiB-only path not counted (zero step-1 sends), with the wallet's own authenticator
bounded at 1,024 B counted, and a request signature over that bound never made (R5-1); a slow step-10 refusal and a
  slow authenticated success: the refusal in the `POST`, the success by `202` and a fetch;
- request fit (R4-8): the same oversized debit counted on a fitting clear endpoint and refused on a store-only path; a
  depositor `msig` with an `slhdsa128s` member whose bounded step-2 request crosses a path's limit while its response
  fits: that path not counted, and with no other path zero step-1 sends; a sender disclosure with counter 0 and a
  receiver one with the zero placeholder through both decoders and the five-argument view call (R4-7);
- kept-result keys: two keys of one `requestId` differing only in `pqzVerifierEpoch` held apart, and a `GET` naming the
  other epoch answered `404 UNKNOWN_REQUEST` (VS-11, VS-20).

## 12. Open questions for the owner

Only those the rules do not answer:

| # | Question | Proposal |
|---|---|---|
| Q1 | Who signs a pool withdraw's request, which has no UA authority? | **Answered (owner 2026-11-30): as proposed**: the relayer the withdraw's context word binds, or the recipient; never the note's owner (VS-3, VS-71) |
| Q2 | The subject's request signature (C1) is a second signature beside `pqzAuth`; for an `msig` subject a second round of members. Accept it, or take the op's own `pqzAuth` as the request signature for debits? | **Answered (owner 2026-11-30, replaces C1): reuse the operation's `pqzAuth`** (no second signature; convenient for users and `msig` subjects): the verifier authenticates a debit's request by the `PqzAuth` signature over the statement, as the token will on chain; the proof is not under it, so a statement takes a bounded number of failed proofs and a failure never blocks that statement's honest request; a request with no `pqzAuth` (a pool withdraw) is signed as Q1 says; `PqzAuth` gains `proofHash` in round gas-8037's contract release (owner 2026-11-30), so from that release the one signature binds the proof and the failed-proof bound is only for tokens of earlier releases (VS-3, VS-6). **Amended by Q9 (owner 2026-11-30):** no earlier release is ever deployed, so no failed-proof bound remains |
| Q3 | The request key in an off-chain descriptor (C3), or in an on-chain record (a registry change)? | **Answered (owner 2026-11-30): as proposed**: the request key in the signed off-chain descriptor (C3); no registry change |
| Q4 | Which store adapters to specify in detail first? | **Answered (owner 2026-11-30): Cloudflare first** (the `http` adapter served by a Worker, VS-42, VS-43); the others later (research §5.4) |
| Q5 | Member rotation of an `msig` verifier freezes the token until a transfer through the notice (VS-54). Accept, or a later contract change (the shape without accepted flags, or rotation within an `msig` id)? | **Answered (owner 2026-11-30): keep today's behaviour**: a member change refuses `PqzVerifierChanged()` until the verifier is re-assigned through the notice period (a safety check: the signer set cannot change without the owner and the holders' notice); documented, no contract change |
| Q7 (research note) | Keep hex in the request envelope? | **Answered (owner 2026-11-30): both encodings accepted**: JSON with hex for the byte fields, and a binary encoding of the same named fields; every endpoint and store adapter takes both; a client may use either (VS-7) |
| Q8 (research note) | Results on Arweave, given the cost? | **Answered (owner 2026-11-30): yes**, the decentralised path for results (small, public anyway) (VS-44) |
| Q6 | May a client put a request into a permanent store at all (VS-39, VS-62)? | **Answered (owner 2026-11-30): yes**: a permanent store (Arweave) may hold requests as well as results, an option per deployment and client; the request stays sealed to its verifiers, and its permanence (harvest-now-decrypt-later against the hybrid KEM) is an accepted cost of that option; **except a disclosure request** (disclose-sender / -receiver / -auditor), whose content is never on chain: it never goes to a permanent store (owner 2026-11-30); a public testnet store (one that resets or prunes) does not count as permanent (owner 2026-11-30) (VS-39) |
| Q9 | On a release without `PqzAuth.proofHash`, VS-6 could not fully keep "never blocking": a party that received the same request could post junk proofs of that statement to another member, and the honest proof was then `PROOF_LIMIT` for up to an hour. | **Answered (owner 2026-11-30): no release without `PqzAuth.proofHash` will ever be deployed**: every PQZ token is deployed from round gas-8037's release at the SCaaS testnet reset. The earlier-release path (`pqz_auth`'s old form, the failed-proof bound `PROOF_LIMIT`, `failed_proofs_max`) is removed; every request's authentication binds its proof (`pqzAuth` with `proofHash`, `poolAuth` with the pool struct's `proofHash`, or `PqzVerifyRequest`), and the ordinary rate limits stay (VS-6, VS-24) |
| Q10 | A `disclose` request must be sealed (C9) and a seal holds at most 1 MiB. A subject whose signature object exceeds ≈ 915,000 B in ABI (≈ 190 ML-DSA-87 leaf signatures, ≈ 260 ML-DSA-65, only a two-level `msig` subject; the decoder admits 256) cannot send one [estimate, VS-5]. | **Answered (owner 2026-11-30): accept the refusal** (`REQUEST_TOO_LARGE_FOR_SEAL`) on a chain whose per-transaction cap lets a native ERC-1271 member's signature push a `disclose` request past the seal (cap above ≈ 58 M); the chunked seal stays a later extension |
