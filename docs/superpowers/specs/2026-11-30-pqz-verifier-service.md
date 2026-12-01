# Spec: the PQZ verifier as a service (lean)

2026-12-01. Status of every section: **SPECIFIED** (nothing built beyond today's `scaas-pqz-verifier`). Everything
cryptographic is **UNAUDITED**. It specifies [CTR-PQZ-81](../../decisions.md#ctr-pqz-81--the-pqz-verifier-runs-as-a-service-with-two-transports-direct-and-an-external-store-as-a-mailbox) for the off-chain verifier of
`OFFCHAIN` PQZ tokens ([CTR-PQZ-28](../../contracts/pq-zero-knowledge.md#CTR-PQZ-28),
[CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29), [CTR-PQZ-30](../../contracts/pq-zero-knowledge.md#CTR-PQZ-30),
[CTR-PQZ-36](../../contracts/pq-zero-knowledge.md#CTR-PQZ-36)). **Scope: EVM**, the only family with `OFFCHAIN` PQZ tokens;
the service only ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)): what a client chooses, sends, assembles, retries or keeps
is client side, in the pool spec ([PQP-96](2026-11-30-pqz-anonymity-pool.md#PQP-96) … PQP-105). **No contract change.**
It relies on `PqzAuth.proofHash` from round `gas-8037`'s release, the only release ever deployed (owner Q9).

**The lean rewrite** (owner 2026-12-01; the first form, 22 review rounds, is
[history/2026-11-30-pqz-verifier-service-v1.md](../../history/2026-11-30-pqz-verifier-service-v1.md)). The service verifies a
proof and signs the verdict; nothing else. **The contract is the authority:** the service checks only what, unchecked, would
let it sign a verdict the token *accepts* although it is wrong (the subject's authentication as an admission gate, the
statement and its keys, the proof); everything the token refuses by itself (freshness, consumed pool state, the fee, the
verifier's assignment, epoch and shape, the pool's switch) is not pre-checked. Every request is sealed. A store is an
adapter behind one interface. A quota is a hook, none by default. Rule ids keep their old `VS-n` where the rule survives with
the same meaning; a dropped rule keeps a one-line anchor.

**Contents.** [0 Rulings](#0-rulings-applied-controller-calls) · [1 Flow](#1-flow) · [2 Request](#2-the-request) ·
[3 Result and record](#3-the-result-and-the-record) · [4 Request key](#4-the-request-key) · [5 Checks](#5-the-checks) ·
[6 Direct](#6-transport-1-direct) · [7 Mailbox](#7-transport-2-a-mailbox) · [8 `msig`](#8-msig-verifiers) ·
[9 Security](#9-security) · [10 Outside](#10-outside-this-spec) · [11 Pins](#11-pins) · [12 Questions](#12-owner-questions)

## 0. Rulings applied; controller calls

**Applied, not reopened:** CTR-PQZ-81 and its Changes (the lean rewrite of 2026-12-01 included); ARCH-POS-13 (no decryption
oracle; the KEM is outside it by its Change of 2026-11-13); ARCH-POS-15 (RPC lists, failover, strict majority); ARCH-POS-33 on
branch `gas-8037` (`PqzAuth.proofHash`); ARCH-POS-35 (service only); CTR-UA-32 (KEM records); the registry's `msig` rule
([CTR-UA-37](../../contracts/accounts.md#CTR-UA-37), [CTR-UA-38](../../contracts/accounts.md#CTR-UA-38),
[CTR-UA-74](../../contracts/accounts.md#CTR-UA-74)); the owner's answers in §12.

**Controller calls kept** (the owner may override; numbers as in the first form, the others withdrawn by the rewrite):

| # | Call | Why |
|---|---|---|
| C2 | The request fixes the verdict's `validUntil` (`verdictValidUntil`, never 0) | the one `PqzVerdict` field a verifier chose; `msig` members must sign one digest |
| C5 | Results are sealed under a per-recipient reply secret and published under an unlinkable `resultId` (VS-12) | a result may sit in a public store; no member reads or blocks another's |
| C6 | `POST /v1/pqz-verdict` stays, under the owner's R11-2 ruling (VS-20) | the route kept, no second signing path |
| C7 | The binary encoding is the Solidity ABI encoding of one typed struct per object (VS-7) | every reader has an ABI codec; canonical by re-encoding |
| C16 | A member that re-sends a request it opened to the other members and assembles k parts is accepted as information (VS-62) | its effect is only the op the holder signed (VS-64) |
| C18 | A record answers exactly the request it names (VS-11) | D-V11 |
| C20 | A result's JSON form is fixed (VS-10) | D-V8 |
| C23 | `op.args` of a pool entry holds its statement view's arguments (VS-7) | one source for the view call and the subject |

## 1. Flow

```mermaid
sequenceDiagram
  participant C as client
  participant R as RPC list
  participant V as verifier or member (direct, or polling a mailbox)
  C->>R: pqzVerifyConfig().verifier; msigOf for an msig; kemKeyOf(signer) (VS-13)
  C->>C: request (VS-1), requestId (VS-2); per signer w: replySecret(w), seal to w's key
  C->>V: POST /v1/pqz-verify, or put into a mailbox
  V->>V: open, decode, field checks
  V->>R: pin a block; token; subject; requireAuthorized
  V->>V: quota hook; record pending (VS-11)
  V->>R: statement view; keys
  V->>V: pqz-offchain; sign; record final; publish sealed under resultKey(w)
  C->>V: 200 / GET /v1/pqz-verify/{requestId}, or the mailbox at resultId(w)
  C->>C: open, check, assemble k parts for an msig (client side)
```

## 2. The request

<a id="VS-1"></a>**VS-1 — The request, named fields only.** JSON (bytes as `0x` hex, `uint64` values as decimal strings,
`chainId` and `pqzVerifierEpoch` numbers) or the binary form of VS-7. Unknown fields are refused.

```json
{ "v": 1, "chainId": 22779, "token": "0x…", "verifier": "0x…", "pqzVerifierEpoch": 2,
  "op": { "entry": "mtxConfidentialTransfer", "args": {…}, "binding": "0x…" },
  "statement": "0x…", "proof": "0x…", "verdictValidUntil": "1800000420", "expiresAt": "1800000240",
  "subject": "0x…", "pqzAuth": { "keyData": "0x", "signature": "0x…", "members": [] }, "replySecret": "0x…" }
```

| Field | Type | Meaning |
|---|---|---|
| `v` | number | 1 |
| `chainId` | number | the served chain; a `PqzVerdict` field |
| `token` | address | the token; a `PqzVerdict` field |
| `verifier` | bytes32 | the verifier UA the request asks (a single signer, or the `msig` whose member is asked) |
| `pqzVerifierEpoch` | uint32 | the epoch the verdict carries |
| `op` | object | `entry` (VS-3's map), `args`, `binding`, and `amount`, `recipient`, `unwrap` where today's `op` has them (README of `scaas-pqz-verifier`); the token's statement view rebuilds `statement` from them |
| `statement`, `proof` | bytes | the public statement and the proof |
| `verdictValidUntil` | uint64, unix s | the verdict's `validUntil` (VS-4) |
| `expiresAt` | uint64, unix s | no work starts after it (VS-4) |
| `subject` | bytes32 | the party that authenticates the request (VS-3) |
| `pqzAuth` / `poolAuth` / `requestSig` | `UASig` | exactly the one VS-3 names for the entry |
| `replySecret` | bytes32 | this recipient's reply secret, non-zero (VS-12) |

The class follows from `op.entry` (VS-3); the request carries no class, no fee, no set and no proof-system id: the service
reads them from the token (VS-18). A field the entry does not name is absent in JSON and zero in ABI; a non-zero value there
is `BAD_REQUEST`.

<a id="VS-2"></a>**VS-2 — The request id** (owner 2026-12-01). `requestId = keccak256(abi.encode(PqzVerifyRequestWire))`
over VS-7's canonical form with the delivery-only fields zeroed: `replySecret` and the authentication field (`pqzAuth`,
`poolAuth`, `requestSig`); the encoding is no field. Every other field is inside, `expiresAt` included: equal content is one
request, any changed field a new one. Always recomputed by its user, never read from a request.

<a id="VS-3"></a>**VS-3 — What authenticates a request (owner Q1, Q2; D-V1, D-V4).** The entry decides the class, the
authentication field, the subject and the statement view:

| `op.entry` | Op byte | Class | Field | `subject` (else `SUBJECT_MISMATCH`) | Statement view | `proofSystemId` |
|---|---|---|---|---|---|---|
| `mtxConfidentialTransferSingle[Compact]` | 1 | `transfer` | `pqzAuth` | statement word 160 (`fromUA`) | today's | `proofSystemId()` |
| `mtxConfidentialTransfer[Compact]` | 7 | `transfer` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxUnshield` (a burn, a refresh) | 2 | `burn`, `refresh` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxUnshieldUnwrap` | 2 | `unwrap` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxPoolDepositHidden` (step 1) | 1 | `transfer` | `pqzAuth` | the same | `poolDepositHiddenStatement(args.t, args.commitment, args.delivery, op.binding)` | `proofSystemId()` |
| `mtxPoolDepositComplete` (step 2) | 8 | `poolNoteIn` | `requestSig` | the depositor of `poolDeposit(n.depositNo)` at the pinned block | `poolNoteInStatement(n)` | `poolPsid()` |
| `mtxPoolWithdraw` | 9 | `poolNoteOut` | `requestSig` | the struct's `relayer` (its address as a native id) or `recipient`; never the note's owner | `poolWithdrawStatement(w)` | `poolPsid()` |
| `mtxPoolWithdrawStepA` | 9 | `poolNoteOut` | `requestSig` | the same | `poolStepAStatement(w)` | `poolPsid()` |
| `mtxPoolWithdrawHidden` | 10 | `poolNoteOut` | `requestSig` | the same | `poolWithdrawHiddenStatement(w, out)` | `poolPsid()` |
| `mtxPoolWithdrawStepB` | 11 | `poolNoteOut` | `requestSig` | `relayer`, or the recipient of `poolStepA(nf)` at the pinned block | `poolStepBStatement(b, out)` | `poolPsid()` |
| `mtxPoolRagequit` | 12 | `poolRagequit` | `poolAuth` | `r.depositor` | `poolRagequitStatement(r, out)` | `poolPsid()` |
| `mtxPoolLink` | 14 | `poolNoteOut` | `requestSig` | `relayer`, or the recipient of the nullifier record at the pinned block | `poolLinkStatement(l, link)` | `poolPsid()` |
| `verifyTransferAmount` | — | `disclose` | `requestSig` | the owner of the disclosed kind (below) | `disclosureStatement` | `proofSystemId()` |

An entry outside the map is `OP_NOT_SERVED`. A party read from state that is absent at the pinned block is
`SUBJECT_MISMATCH`. **A disclosure's subject**, established without trusting the request: `op.args.subjectRole` 1 (the
sender: accepted when `entryRefOf(chainUid, subject, senderCounter)` equals the `entryRef`), 2 (the leg's receiver, read
from the entry's blob as today's service reads the leg owner) or 3 (`auditorUAOf(entryRef)`); for an entry with no sender
UA (a pool payout), the leg-0 receiver or the auditor.

**Checks**, each an `eth_call` at the pinned block (a revert is `SUBJECT_SIG_INVALID`; a `UAVerifyGas` answer is
`RPC_UNAVAILABLE`):
- `pqzAuth`: `requireAuthorized(subject, PURPOSE_ZETHER_AUTH, authDigest, pqzAuth)`, `authDigest` the token's
  `PqzCore.authDigest` built by the verifier from the statement it holds (the op byte from the map, the 20 header words,
  `bodyHash = keccak256(statement[640:])`, `proofHash = keccak256(proof)`), in the token's domain.
- `poolAuth`: `requireAuthorized(subject, PURPOSE_PQZ_POOL, digest, poolAuth)`, `digest` the typed digest of
  `PqzPoolRagequitAuth(r, proofHash)` in the token's domain, as the token checks it.
- `requestSig`: `requireAuthorized(subject, PURPOSE_PQZ_VERIFY_REQUEST, requestDigest, requestSig)`, `requestDigest` the
  EIP-712 digest in the token's domain of

```text
PqzVerifyRequest(bytes32 requestId,bytes32 statementHash,bytes32 proofHash,bytes32 verifier,bytes32 subject,uint32 pqzVerifierEpoch,uint64 verdictValidUntil,uint64 expiresAt)
```

with `PURPOSE_PQZ_VERIFY_REQUEST = keccak256("scaas.ua.purpose.pqz-verify-request.v1")`. It admits a request and authorizes
nothing on chain. `pqzAuth` and `poolAuth` bind no routing field (verifier, epoch, expiries, reply secret): whoever holds
them can ask any verifier for any `verdictValidUntil`; harmless by VS-64.

<a id="VS-4"></a>**VS-4 — The two expiries.** `now < expiresAt ≤ now + request_max_secs` (default 600) and `expiresAt` a
multiple of 60, else `REQUEST_EXPIRED`; `now < verdictValidUntil ≤ now + valid_max_secs` (configuration, 60 to 3,600 s), else
`VALID_UNTIL_RANGE`. Both caps are service configuration; a client learns them by refusal or from the operator.

<a id="VS-5"></a>**VS-5 — Bounds of a request.** A request is one seal's plaintext: at most 1 MiB − 64. Decoding is strict
and bounded before any allocation: JSON depth at most 5 below the request object; a `UASig` at two levels, at most 16 slots
each, no `members` on an inner slot; the statement's length one of the served set's lengths for the op
(`STATEMENT_LENGTH`); the proof at most `MAX_PROOF(proofSystemId)` (`PROOF_TOO_LARGE`). A request that cannot fit one seal is
refused by its client by name (owner Q10; client side).

<a id="VS-6"></a>**VS-6 — Every request's authentication binds its proof (owner Q9).** `pqzAuth` and `poolAuth` through
their `proofHash`, `requestSig` through `PqzVerifyRequest`'s: a request with another proof fails authentication before any
proof check. No failed-proof bound.

<a id="VS-7"></a>**VS-7 — The encodings (owner Q7, C7).** JSON as VS-1, or `abi.encode` of one typed struct per object:

```text
PqzVerifyRequestWire(uint8 v,uint256 chainId,address token,bytes32 verifier,uint32 pqzVerifierEpoch,Op op,bytes statement,bytes proof,uint64 verdictValidUntil,uint64 expiresAt,bytes32 subject,UASig pqzAuth,UASig poolAuth,UASig requestSig,bytes32 replySecret)
Op(string entry,<Args> args,bytes32 binding,uint256 amount,bytes32 recipient,Unwrap unwrap)
Unwrap(address underlying,bytes32 recipient,uint256 amount,uint256 minOut)
PqzVerifyResultWire(uint8 v,bytes32 requestId,bytes32 writer,uint8 outcome,PqzVerdict pqzVerdict,UASig pqzVerdictSig,MemberSig part,Refusal refusal)
PqzVerdict(address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil)
Refusal(string error,string code,string detail)
RequestRowWire(uint8 v,bytes32 recipient,uint8 enc,uint64 expiresAt,bytes sealed)
ResultRowWire(uint8 v,bytes32 resultId,bytes32 writer,uint64 expiresAt,bytes sealed)
```

`UASig`, `MemberSig`, `InnerSig` and `PqzVerdict` are `IUARegistry`'s and `IPqzToken`'s. `<Args>` is the entry's own argument
tuple (for a pool entry its statement view's arguments without `binding`; for `verifyTransferAmount`
`(bytes32 entryRef,uint256 leg,uint256 amount,uint8 kind,uint64 keyVersion,uint8 subjectRole,uint64 senderCounter)`, the
last two 0 where unused), so the type string is one per entry: a reader decodes `op.entry` at `Op`'s fixed head first, then
the whole object by that entry's type, and re-encodes it; bytes that do not re-encode to themselves are refused. In JSON,
`op.args` is the same tuple by parameter and field names, integers of 64 bits or more as decimal strings. `outcome` is 1
`verdict`, 2 `part`, 3 `refusal`. Content types `application/json` and `application/x-scaas-pqzv-abi`; inside a seal the
row's `enc` (1 JSON, 2 ABI), bound in its associated data. A result is always in its request's encoding: there is no other
form and no fallback (VS-10). Every signed digest is over raw bytes and hashes, never an encoding.

## 3. The result and the record

<a id="VS-10"></a>**VS-10 — The result.**

```json
{"v": 1, "requestId": "0x…", "writer": "0x…", "outcome": "verdict", "pqzVerdict": {"token": "0x…", "chainId": 22779, "proofSystemId": "0x…", "statementHash": "0x…", "proofHash": "0x…", "pqzVerifierEpoch": 2, "validUntil": "1800000420"}, "pqzVerdictSig": {"keyData": "0x", "signature": "0x…", "members": []}}
```

- `verdict`: a single signer's `pqzVerdict` and its full `UASig` under `PURPOSE_PQZ_VERDICT` (a `webauthn-p256` signer's
  with its 96-byte `keyData`; a native EOA's and an `mldsa44` / `mldsa65` key's with empty `keyData`; D-V7).
- `part`: an `msig` member's `pqzVerdict` and `part`, its `MemberSig` `{index, members: [], sig}` (VS-51).
- `refusal`: `{error, code, detail}`, `error` and `code` both the code, `detail` at most 300 characters with no URL; never a
  signature.

**The verdict signed** is `PqzVerdict(token, chainId, proofSystemId, keccak256(statement), keccak256(proof),
pqzVerifierEpoch, verdictValidUntil)` of the request, `proofSystemId` read from the token by entry (VS-3; D-V13): its value
`proofSystemId()` outside the pool and for step 1, `poolPsid()` for ops 8–14. `writer` is the signing UA.
**The JSON form is fixed** (D-V8, C20): keys in VS-7's field order, absent fields omitted, separators `", "` and `": "` and no
other whitespace, `chainId`, `pqzVerifierEpoch`, `v` and `index` as JSON numbers (no sign, no leading zero, no
fraction), `uint64` values as decimal strings, bytes as lowercase `0x` hex (`"0x"` when empty), strings in UTF-8
with only RFC 8259's required escapes (`\u00xx` lowercase). A writer emits exactly this form; a reader accepts any JSON with
the same fields.

<a id="VS-11"></a>**VS-11 — One record per request** (owner 2026-12-01; C18, D-V11). A signer keeps one record per
`requestId` (an `msig` member: per `(requestId, member)`) and is its only writer. It is created `pending` only after the
subject's authentication passed and the quota hook allowed (VS-18 step 5), then made final once: `ok` with the verdict and
its signature (a member: its part), or `refused` with a named code; **a final record never changes**. A record answers
exactly the request it names: its verdict carries that request's `pqzVerifierEpoch` and `verdictValidUntil`; only the proof
check's answer is reused across requests, keyed by `(proofSystemId, statementHash, proofHash)`. **One durable record store
per signer** (owner 2026-12-01): every endpoint of one signer reads and writes it, creating a record only if absent and
finalising it once, so every endpoint gives one answer per `requestId` before and after a restart; a `pending` record whose
work a restart lost is finalised `refused` `VERIFIER_FAULT`. **A repeat** of a `requestId` passes its own steps 1 to 4, then
is answered from the record, checking nothing again; a repeat with a new `replySecret` adds a reply address, **at most four
per record** (owner 2026-12-01), a fifth `REPLY_ADDRESS_LIMIT`. A refusal before the record exists is answered on the direct
transport and kept nowhere.

<a id="VS-12"></a>**VS-12 — Reply secrets (C5).** Each sealed copy carries its recipient `w`'s `replySecret(w)`, 32 bytes,
distinct per recipient (the client derives them as `HKDF-SHA256(ikm = replyMaster, salt = empty, info =
"scaas/pqz-verify/reply/v1" ‖ w, L = 32)` from a fresh `replyMaster`; client side). A result for `w` is

```text
resultId(w)  = keccak256("scaas/pqz-verify/result-id/v4" ‖ replySecret(w) ‖ w ‖ requestId)
resultKey(w) = HKDF-SHA256(ikm = replySecret(w), salt = empty, info = "scaas/pqz-verify/result/v1" ‖ w, L = 32)
sealed       = nonce (12 B, OS RNG) ‖ AES-256-GCM-SIV(resultKey(w), nonce, result, aad = resultId(w))
```

with `result` VS-10's object in the request's encoding, at most 64 KiB, unpadded. `w` is the 32-byte UA. Only the client and
`w` know `replySecret(w)`, so no member reads, forges or blocks another's result, and a store sees an id that links to
nothing it holds. The secrets do not keep the request from a member (VS-62).

## 4. The request key

<a id="VS-13"></a>**VS-13 — The request key is on chain** (owner 2026-12-01; replaces Q3's off-chain descriptor). A
signer's request key is its CTR-UA-32 KEM record, `kemKeyOf(signer)` (the highest stored version, scheme 1, 1,601 B) in the
token's registry: for a single verifier `signer = pqzVerifyConfig().verifier`, for an `msig` each member of
`msigOf(verifier)`. A client reads it at a pinned block through its RPC list (ARCH-POS-15); nothing is signed off chain. The
verifier opens envelopes with the private key of its highest stored version only; an envelope sealed to an older version
does not open (VS-35) and the client reads the key again. A key change is a new version (`setKemKey`, write-once). The
private key lives in the verifier's own infrastructure beside its process, never in a store or a store function; it is the
UA's one KEM key, so a verifier UA that also chats shares it with its chat (the seal's purpose string separates the uses).
**Kinds without a KEM record** (a native EOA, `secp256k1`, `p256`, `webauthn-p256`: CTR-UA-32 admits `mldsa*` and `fndsa*`
holders only, never an `msig`) have no request key on chain: OPEN, §12 Q11.

<a id="VS-15"></a>**VS-15** — dropped in the lean rewrite (2026-12-01), see history: the signed descriptor; the request key
is on chain (VS-13), endpoints and stores are configuration.

<a id="VS-16"></a>**VS-16** — dropped in the lean rewrite (2026-12-01), see history (descriptor channels, rotation, revocation).

<a id="VS-17"></a>**VS-17** — dropped in the lean rewrite (2026-12-01), see history (a dedicated request key and its
`request_key_root`); replaced by VS-13.

## 5. The checks

<a id="VS-18"></a>**VS-18 — The checks, in order; the first failure answers its code.**

| # | Check | Refusal |
|---|---|---|
| 1 | the envelope: its header names this signer, `expiresAt` in VS-4's window, sizes within VS-5 and VS-32; it opens under the current request key (VS-13) with the header as associated data; it decodes strictly (VS-5, VS-7) to a request with a non-zero `replySecret` and the header's `expiresAt` | store: dropped; direct: `ENVELOPE_REJECTED` (VS-35) |
| 2 | `v`; `chainId` served; `verifier` is this signer or the `msig` it is a configured member of; `op.entry` in VS-3's map and served; exactly the field VS-3 names; statement length, proof size (VS-5); the expiries (VS-4) | `BAD_REQUEST`, `CHAIN_MISMATCH`, `NOT_THIS_VERIFIER`, `OP_NOT_SERVED`, `STATEMENT_LENGTH`, `PROOF_TOO_LARGE`, `REQUEST_EXPIRED`, `VALID_UNTIL_RANGE` |
| 3 | pin one block (ARCH-POS-15, `rpc_policy`); every later read is at it; the token is an EIP-1167 proxy of a configured release whose `ChainEnv` names the pinned registry and `chainUid` (as today: the code whose views the next steps trust) | `NOT_A_TOKEN`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY` |
| 4 | the subject is the entry's party (VS-3), read at the pinned block where it comes from state (D-V4), then authenticated (VS-3) | `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` |
| 5 | a known `requestId`: answered from its record (VS-11); else the quota hook (VS-24), then the record created `pending` | `REPLY_ADDRESS_LIMIT`, the hook's code |
| 6 | the statement rebuilt: the entry's statement view (VS-3) on `op` at the pinned block equals `statement` byte for byte (D-V1, D-V2; the fee word, the header, the context word all inside) | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 7 | every key the statement names passes CTR-PQZ-30 on its record at the token's scope (the pool's `pk_R`, `pk_D`, `pk_a` too); the pool's sink key (op 1's sink leg at step 1, op 8) is recomputed from the token's sink seed (pool PQP-5, PQP-62), never read from a record (D-V2) | today's `KEY_*`, `POP_*`; `KEY_SINK_MISMATCH` |
| 8 | `pqz-offchain(proofSystemId by entry, statement, proof)` answers `…01` | `VERDICT_ZERO` |
| 9 | sign (VS-10, VS-51); the result within 64 KiB in the request's encoding | `RESULT_TOO_LARGE` (nothing signed) |

Steps 6 to 9 end in the record's final state; a chain or service failure there finalises it `refused` with its code
(`RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL`). Every signed digest is built from the
verifier's pinned values and the chain's answers, never from the request. **Not checked, the token refuses them itself:**
the statement's `validUntilBlock` and `sendCounter`, a pool entry's consumed or missing record, the fee word against the
configuration, `OFFCHAIN`, the pool switch, whether the token names this verifier, the epoch and the verifier's shape. A
verdict over such a request is signed and useless.

<a id="VS-19"></a>**VS-19 — The configuration is a filter.** One served chain per process: `chain_id`, `chain_uid`,
`registry`, `registry_generation`, the served entries, `[releases]` with their sets (gas-8037's release or later),
`request_max_secs`, `valid_max_secs`, `rpc_urls` and `rpc_policy`, the `msig` this signer is a member of, the record store
and the mailbox adapters with the names (never the values) of their credentials. A request outside it is refused at step 2
or 3. Nothing in it is a secret.

## 6. Transport 1: direct

<a id="VS-20"></a>**VS-20 — Routes.**

| Route | Body → answer |
|---|---|
| `POST /v1/pqz-verify` | a request row (VS-32) → `200` its result row (VS-34) when final within `sync_wait_ms` (default 2,000); `202 {"status": "pending"}` once its record exists; `200` a sealed refusal row for a refusal at steps 2 to 5 (kept nowhere); `400 ENVELOPE_REJECTED` |
| `GET /v1/pqz-verify/{requestId}` | → `202` while `pending`; `200 {"rows": [...]}` the final record's result rows, one per reply address (VS-34); `404 UNKNOWN_REQUEST` for an id never seen or past retention |
| `POST /v1/pqz-verdict` | BUILT, kept (owner R11-2): today's body `{token, chainId, op, statement, proof, pqzVerifierEpoch}` plus `verifier`, `verdictValidUntil`, `expiresAt`, `subject` and the entry's authentication field as named fields, all required (else `BAD_REQUEST`, before any RPC; nothing filled from chain); steps 2 to 9 and the record as above, `requestId` over the same content (`replySecret` zero); it waits for the final record and answers `{pqzVerdict, pqzVerdictSig}` or the error body; `verifyTransferAmount` is refused `DISCLOSE_NOT_SEALED` (clear JSON); an `msig` member answers `OP_NOT_SERVED`. Its callers move to `/v1/pqz-verify` in the build round |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `GET /v1/keys` | optional, informational (owner 2026-12-01): `{"signers": [{"verifier", "signer", "kemKeyVersion", "pqzVerifierEpochs": [...]}]}`, the verifier UAs (and, for a member, its `msig`) this service signs for, their KEM key versions and epochs; nothing on rotation, stores or endpoints; unsigned |

**Keys come from chain.** Every token names its verifier, so a client reads the verifier and its request keys from chain
(VS-13) and never depends on a service route for them: a verifier may run with no service at all, mailbox only.
`GET /v1/keys` is a routing hint only, never trusted over the chain.

Errors before a request exists are the clear error body `{error, code, detail}` (VS-7's `Refusal`): `BODY_TOO_LARGE` 413,
`BODY_TIMEOUT` 408, `RATE_LIMITED` 429, `BUSY` 503, `ENVELOPE_REJECTED` 400, and on the old route today's `JSON_TOO_DEEP`,
`BAD_REQUEST` 400. Every answer to a decoded request on `/v1/pqz-verify` is sealed, so the HTTP status names no outcome.

<a id="VS-21"></a>**VS-21 — Fetch needs no authentication.** A fetch by `requestId` returns sealed rows only their reply
addresses' holders open; a record is fetchable after `expiresAt`, within its retention (D-V9).

<a id="VS-22"></a>**VS-22 — Idempotency.** A repeat is answered from the record (VS-11), at any endpoint of the signer.

<a id="VS-23"></a>**VS-23 — Retention.** A record is kept from its creation; final, until
`max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400; D-V9), then deleted. Acknowledged work always
completes, whatever the request's expiry. The record store is durable (never memory alone).

<a id="VS-24"></a>**VS-24 — Bounds and the quota hook.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a
queue place, a per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. **Quota** is a hook,
`quota(subject, request) -> allow | refuse(code)`, called once per new record after step 4; **default none** (always
`allow`); no figures here. A deployment's hook may check anything it wants (a per-subject count, a payment, freshness): the
service does not check freshness (VS-18), so a per-subject count can be spent by whoever replays a landed op's `pqzAuth` from
calldata.

<a id="VS-25"></a>**VS-25 — The verifier fee.** Paid on chain by the token from the statement's fee word (CTR-PQZ-36); no
request carries a fee or a payment. The fee word is checked only as part of the statement rebuild (step 6), as the token
checks it (D-V3).

<a id="VS-26"></a>**VS-26 — Outside this spec.** Client side: pool spec [PQP-97](2026-11-30-pqz-anonymity-pool.md#PQP-97).

## 7. Transport 2: a mailbox

<a id="VS-30"></a>**VS-30 — The mailbox is an option.** A store keeps request rows and result rows until they expire and
lists request rows by recipient: no ledger, no ordering, no authority. Deployments and clients each choose stores, or none.
Core code names no backend; Cloudflare, Supabase, Arweave or any other is an adapter of VS-36.

<a id="VS-31"></a>**VS-31 — Where a writer publishes.** A final record (VS-11) is published to the store its request was read
from (on the direct transport it is the answer). A refusal before the record exists is never published. Which stores a client
uses is client side (owner Q6: never a permanent store for a disclosure request).

<a id="VS-32"></a>**VS-32 — The request row.** `{v, recipient, enc, expiresAt, sealed}` (VS-7's `RequestRowWire`), `sealed`
the `ua-rs` seal (`Sealed::to_wire`; ML-KEM-1024 + X25519, HKDF-SHA256, AES-256-GCM, a fresh key per seal) to `recipient`'s
request key (VS-13), purpose `"scaas/pqz-verify-request/v1"`, the request (VS-1) for that recipient in encoding `enc` as
plaintext, and

```text
aad = keccak256(abi.encode(keccak256("scaas/pqz-verify-request-header/v1"), uint8 v, bytes32 recipient, uint8 enc, uint64 expiresAt))
```

Its id is `envelopeId = keccak256(sealed)`. One seal per recipient.

<a id="VS-33"></a>**VS-33** — dropped in the lean rewrite (2026-12-01), see history (padding buckets).

<a id="VS-34"></a>**VS-34 — The result row.** `{v, resultId, writer, expiresAt, sealed}` (VS-7's `ResultRowWire`),
`resultId` and `sealed` by VS-12, `expiresAt` the write time plus `result_keep_secs` plus `valid_max_secs`, rounded up to the
hour. `writer` and `expiresAt` are unauthenticated hints for the store; a reader trusts only what opens and verifies. The
result inside is at most 64 KiB (D-V7); the same bound on the direct transport. **Outbox:** the writer commits the final
outcome to its record store first, then publishes a row per reply address, create-if-absent; after a restart it publishes
every final record not yet published before it takes new work.

<a id="VS-35"></a>**VS-35 — An envelope that does not open is dropped.** Nothing is written for it and nothing is
signalled (ARCH-POS-13's Change on the KEM: the sender knows whether its envelope is well formed); a plaintext that opens and
fails to decode (step 1) is the same. On the direct transport the answer is `400 ENVELOPE_REJECTED`, one answer for every cause.

<a id="VS-36"></a>**VS-36 — The store interface.** One interface, every backend an adapter:

```text
putRequest(row) -> ok | refused     id = envelopeId; anyone may put
listRequests(recipient) -> [(envelopeId, expiresAt)]
getRequest(envelopeId) -> row?
deleteRequest(envelopeId)
putResult(row) -> ok | refused      id = (writer, resultId); create-if-absent
getResult(writer, resultId) -> row?
deleteResult(writer, resultId)
```

**What an adapter guarantees:** it keeps the bytes it was given; it refuses a request row whose decoded `sealed` exceeds
1 MiB + 1,618 B or a result row whose `sealed` exceeds 64 KiB + 28 B (the body read before any decoding), and a row whose
`expiresAt` is past; it never returns a row past its `expiresAt` and deletes it after, where the backend can delete (a
backend that cannot is permanent, and says so in its configuration); where it has credentials, only the recipient lists and
deletes its request rows and only the writer puts and deletes its result rows. It may withhold, delay or drop; every reader
bounds what it fetches by the same sizes and trusts only what opens and verifies. A verifier processes each `envelopeId`
once (it deletes the row, or keeps the id until its `expiresAt`).

<a id="VS-37"></a>**VS-37** — dropped in the lean rewrite (2026-12-01), see history (credentials per row; now one sentence of VS-36).

<a id="VS-38"></a>**VS-38** — dropped in the lean rewrite (2026-12-01), see history (poll budgets, cursors, seen-id caps).

<a id="VS-39"></a>**VS-39** — dropped in the lean rewrite (2026-12-01), see history (expiry and retention per backend; now VS-36).

<a id="VS-40"></a>**VS-40** — dropped in the lean rewrite (2026-12-01), see history (backends table).

<a id="VS-41"></a>**VS-41** — dropped in the lean rewrite (2026-12-01), see history (what a store sees; now VS-62).

<a id="VS-42"></a>**VS-42** — dropped in the lean rewrite (2026-12-01), see history (the `http` mailbox API).

<a id="VS-43"></a>**VS-43** — dropped in the lean rewrite (2026-12-01), see history (the Cloudflare adapter).

<a id="VS-44"></a>**VS-44** — dropped in the lean rewrite (2026-12-01), see history (rows on Arweave).

## 8. `msig` verifiers

<a id="VS-50"></a>**VS-50 — Each member is a single verifier.** For an `msig` verifier (one level, CTR-PQZ-28) each member
asked gets the same request content, sealed to its own request key (VS-13) with its own `replySecret`, direct or by mailbox,
and runs §5 on its own: its own RPC list, record store and records.

<a id="VS-51"></a>**VS-51 — A member's part.** It signs as the registry's `msig` arm verifies a member: over
`md = memberDigest(verifier, uaMessage(MSIG, PURPOSE_PQZ_VERDICT, verdictDigest))` under `PURPOSE_MEMBER` (a derived member:
its kind's message; a native member: `UAAuth(member, PURPOSE_MEMBER, md)` in the registry's domain), `verdictDigest` the
`PqzVerdict` digest in the token's domain; the result is `part: {index, members: [], sig}`. It signs nothing else. The client
assembles k parts (client side: pool spec PQP-99).

<a id="VS-52"></a>**VS-52 — Outside this spec.** Client side: pool spec [PQP-99](2026-11-30-pqz-anonymity-pool.md#PQP-99).

<a id="VS-53"></a>**VS-53 — Outside this spec.** Client side: pool spec [PQP-100](2026-11-30-pqz-anonymity-pool.md#PQP-100).

<a id="VS-54"></a>**VS-54 — Member keys.** A member's request key changes by a new KEM version (VS-13). A member's signing key
does not rotate in place: a new key is a new member through `updateMsig`
([CTR-UA-44](../../contracts/accounts.md#CTR-UA-44)), which changes the token's frozen `pqzVerifierShape`, and the token
refuses every `OFFCHAIN` check until the verifier is re-assigned through the notice period (owner Q5: kept).

<a id="VS-55"></a>**VS-55 — Parts in a mailbox.** Each member publishes under its own `resultId(member)` (VS-12, VS-34); no
member needs another online.

## 9. Security

<a id="VS-60"></a>**9.1 Custody.** The verdict signing key and the request KEM key of every signer live in its own
infrastructure (an HSM where possible), never in a store, a store function, a Worker or an edge function. A store holds no
key; its credentials only admit writes, lists and deletes. A relayer never signs a verdict; its one request signature is a
`poolNoteOut`'s `requestSig`.

<a id="VS-61"></a>**9.2 Denial of service.** Before any RPC a verifier spends one body read or fetch, one decapsulation and
the field checks; then one pinned block, the token check, the subject reads and one `requireAuthorized`. A record needs a
valid authentication. With no freshness check a holder of a landed op's authorization (calldata is public) can open records
for it, one per distinct content: bounded by the expiry windows, the per-address rate, the queue and the quota hook; the
proof check is reused by `(proofSystemId, statementHash, proofHash)`, so such records cost chain reads, not proof checks. A
flood of junk envelopes costs the store's rate limit and one failed decapsulation each; a verifier whose store is flooded is
still reached direct.

<a id="VS-62"></a>**9.3 Privacy.** The verifier learns the statement and proof before inclusion, as today, the request's
signature and, direct, the client's address. **With `pqzAuth` it can land the op itself** once it has a verdict (a member
too, by re-sending the request to the other members under reply secrets of its own and assembling k parts; C16): the effect
is the op the holder signed (T27), so this is information. A disclosure teaches its amount to the verifier and to the RPC
nodes that serve its `disclosureStatement` call: an operator that serves it lists only nodes it trusts with amounts. Every
request is sealed and every answer to it is sealed, so TLS terminators and stores see neither. **A store sees** per request
row the recipient, the encoding, the expiry minute, the size and the arrival time; per result row the writer and timing;
never a token, a subject, a `requestId`, a statement, a proof or an outcome. **ARCH-POS-13 holds:** the verifier holds no PQZ
or Zether key and decrypts no PQZ or Zether ciphertext; its one decryption is its own KEM decapsulation of envelopes sealed
to it, whose outcome the sender already knows. A permanent store keeps sealed rows as long as the hybrid KEM holds (owner Q6).

<a id="VS-63"></a>**9.4 Replay.** A verdict binds the token and chain in its domain, `statementHash` (the op, the parties,
`validUntilBlock`) and `proofHash`; it is useless on another chain, token or statement, and the token refuses a stale one. A
replayed request is answered from its record.

<a id="VS-64"></a>**9.5 Re-signing is harmless.** Two verdicts over one statement let nothing new happen: the statement lands
once (`sendCounter`, `validUntilBlock`, the pool's consumed state), checked by the token.

<a id="VS-65"></a>**9.6 Availability.** Lists of endpoints and stores (client configuration, or the operator's published
list: a wrong URL yields no signature), lists of RPC nodes everywhere (ARCH-POS-15); a member offline costs nothing while the
others reach the threshold. A store or transport withholds or delays, never forges (CTR-PQZ-81).

## 10. Outside this spec

<a id="VS-70"></a>**VS-70 — Outside this spec.** Client side: pool spec [PQP-101](2026-11-30-pqz-anonymity-pool.md#PQP-101).

<a id="VS-71"></a>**VS-71 — Outside this spec.** Client side: pool spec [PQP-102](2026-11-30-pqz-anonymity-pool.md#PQP-102).

<a id="VS-72"></a>**VS-72 — Outside this spec.** Client side: pool spec [PQP-103](2026-11-30-pqz-anonymity-pool.md#PQP-103).

<a id="VS-73"></a>**VS-73 — Outside this spec.** Client side: pool spec [PQP-104](2026-11-30-pqz-anonymity-pool.md#PQP-104).

<a id="VS-74"></a>**VS-74 — Outside this spec.** Client side: pool spec [PQP-105](2026-11-30-pqz-anonymity-pool.md#PQP-105).

## 11. Pins

<a id="VS-80"></a>**VS-80 — Planned: `smartcontracts/vectors/pqz/verify_request.json` and the service's build tests.**

- `requestId`: equal in JSON and ABI and for copies differing only in `replySecret` or the authentication field; different
  for a change of `expiresAt`, `verdictValidUntil`, `pqzVerifierEpoch`, `verifier` or a field of `op`; an ABI form that does
  not re-encode to itself refused.
- Digests: `PqzAuth` with `proofHash` in gas-8037's form (that round's row) and each entry's op byte; `PqzVerifyRequest`
  for a withdraw and a disclosure, its typehash pinned; `PqzPoolRagequitAuth`.
- Seals: the request AAD; a sealed request with fixed randomness, its `envelopeId`, an edited header that fails to open; an
  envelope sealed to an older KEM version dropped and `ENVELOPE_REJECTED` direct; `replySecret`, `resultId`, `resultKey`
  for two members; a result seal with a fixed nonce.
- Decoding: JSON depth 5 accepted, 6 refused; a non-zero slot the entry does not name `BAD_REQUEST`.
- Pool (D-V1 … D-V4, D-V13): per pool entry a request through its verdict; step 1's `pqzAuth` with op byte 1; step 2 signed
  by the recorded depositor accepted and one carrying `poolAuth` refused; step B and the link signed by the recorded
  recipient accepted, by another UA `SUBJECT_MISMATCH`, with no record `SUBJECT_MISMATCH`; a statement differing from the
  view (the fee word, the context word) `STATEMENT_MISMATCH`; a fixture token whose sink key is not the seed's expansion
  `KEY_SINK_MISMATCH`, and a mutant that skips the expansion failing that row; the swapped-id pair refused by the token
  (`PqzVerdictMismatch(2)`).
- Results (D-V7, D-V8): the fixed JSON form of each outcome and its size; a result over 64 KiB `RESULT_TOO_LARGE`, nothing
  signed.
- Records (VS-11, VS-23, VS-34): `202`, `pending`, `ok`; a repeat answered from the record after its own step 4; four reply
  addresses served, a fifth `REPLY_ADDRESS_LIMIT`; two endpoints of one signer racing a refusal and a verdict: one final
  record; a lost `pending` record `VERIFIER_FAULT` after a restart; a writer stopped between commit and publication
  publishing after the restart; retention to `max(verdictValidUntil, expiresAt) + result_keep_secs`, then `404`; a refusal
  at step 4 kept nowhere.
- D-V11: two requests over one proof and `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9): each its
  own record and verdict at its own epoch; the epoch-7 verdict never returned for the epoch-9 request.
- The quota hook: a refusing hook refuses with its code and creates no record; the default creates every record.
- The old route: a body without the required fields `BAD_REQUEST` before any RPC; a debit's verdict with every field;
  `verifyTransferAmount` `DISCLOSE_NOT_SEALED`; an `msig` member `OP_NOT_SERVED`; `/probe` unchanged.

**The pool's service rows** (pool PQP-95):

| Row | Where now |
|---|---|
| D-V1 | VS-3's map |
| D-V2 | VS-18 steps 6 (the statement by entry, its header, context word and fee word inside the rebuild) and 7 (the sink key); the freshness and consumed-state parts dropped: the contract enforces |
| D-V3 | dropped: the contract enforces (the fee word, checked only by the rebuild, VS-25); no `verifierFee` field |
| D-V4 | VS-3, VS-18 step 4 |
| D-V5 | dropped with the descriptor: the per-signer `maxAssertionLen` has no place; a `webauthn-p256` signer has no on-chain request key (Q11), and every result is bounded by VS-34's 64 KiB |
| D-V6 | client side (pool spec PQP-99) |
| D-V7 | VS-10, VS-34 (64 KiB, unpadded, no length prefix); the fit is client side (PQP-98) |
| D-V8 | VS-10 (the fixed JSON form) |
| D-V9 | VS-21, VS-23 |
| D-V10 | client side (pool spec PQP-100, PQP-104) |
| D-V11 | VS-11 (the record answers its own request) |
| D-V12 | client side (pool spec PQP-101, PQP-105); VS-12's `replySecret(w)` |
| D-V13 | VS-3, VS-10 (`proofSystemId` by entry) |
| D-V14 | client side (pool spec PQP-102) |

## 12. Owner questions

| # | Question | Answer |
|---|---|---|
| Q1 | Who signs a pool withdraw's request? | owner 2026-11-30: the relayer its context word binds, or the recipient; never the note's owner (VS-3) |
| Q2 | A second request signature beside `pqzAuth`? | owner 2026-11-30: no; the operation's own `pqzAuth` (VS-3) |
| Q3 | The request key off chain or on chain? | owner 2026-11-30: a signed off-chain descriptor; **replaced** (owner 2026-12-01): on chain, the verifier's registered key (VS-13) |
| Q4 | Which store adapter first? | owner 2026-11-30: Cloudflare; **superseded** (owner 2026-12-01): adapters are not specified per backend (VS-36) |
| Q5 | `msig` member rotation freezes the token | owner 2026-11-30: keep (VS-54) |
| Q6 | A request in a permanent store? | owner 2026-11-30: allowed as an option, never a disclosure request; a resetting testnet store is not permanent (client side) |
| Q7 | Hex in the envelope? | owner 2026-11-30: both encodings, JSON and ABI (VS-7) |
| Q8 | Results on Arweave? | owner 2026-11-30: yes, as a store adapter (VS-31: a record goes where its request was read) |
| Q9 | Releases without `PqzAuth.proofHash`? | owner 2026-11-30: never deployed (VS-6) |
| Q10 | A request too large for one seal | owner 2026-11-30: refused by name, client side (VS-5); a chunked seal is a later extension |
| Q11 | **OPEN.** `kemKeyOf` exists only for `mldsa*` / `fndsa*` holders; a native EOA, `secp256k1`, `p256` or `webauthn-p256` verifier or member (all accepted by CTR-PQZ-28; today's built verifier is a k256 EOA) has no on-chain request key, and every request is sealed, so it can serve only the old clear route | options: (a) accept: `OFFCHAIN` verifiers and members that take `/v1/pqz-verify` or a mailbox are `mldsa44` / `mldsa65`; (b) a registry change admitting a KEM record for those kinds (`setKemKey` signed by the kind's own key); (c) a token field naming a request key (a contract change); (d) keep a signed off-chain key record for those kinds only |
