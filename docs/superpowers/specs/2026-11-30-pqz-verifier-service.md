# Spec: the PQZ verifier as a service (lean)

2026-12-01. Status (2026-12-28): **BUILT, UNAUDITED** on branch `verifier-lean` for every rule that carries no tag of
its own: the lean routes, the nine checks, the record store and the key claims, the mailbox, an `msig` member's part
and the pool entries, and what a signer keeps (the plan's Tasks 0 to 16, 18, 19 and 21 to 25; the tests by file:
VS-0080). **SPECIFIED:** the old route's authenticated form (VS-0020; the plan's Task 17) and what a line below marks
so. The round's review and its CI matrix (the plan's Task 20) have not run. Everything cryptographic is
**UNAUDITED**. It specifies [CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md) for the off-chain verifier of
`OFFCHAIN` PQZ tokens ([CTR-PQZ-0028](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0028),
[CTR-PQZ-0029](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0029), [CTR-PQZ-0030](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0030),
[CTR-PQZ-0036](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0036)). **Scope: EVM**, the only family with `OFFCHAIN` PQZ tokens;
the service only ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)): what a client chooses, sends, assembles, retries or keeps
is client side, in the anonymity spec ([PQP-0096](2026-11-30-pqz-anonymity-sdk.md#PQP-0096) … PQP-0105). **No contract change.**
It relies on `PqzAuth.proofHash` from round `gas-8037`'s release, the only release ever deployed (owner Q9).

**The lean rewrite** (owner 2026-12-01; the first form, 22 review rounds, is
[history/2026-11-30-pqz-verifier-service-v1.md](../../history/2026-11-30-pqz-verifier-service-v1.md)). The service verifies a
proof and signs the verdict; nothing else. **The contract is the authority:** the service checks only what, unchecked, would
let it sign a verdict the token *accepts* although it is wrong (the subject's authentication as an admission gate, the
statement and its keys, the proof); everything the token refuses by itself (freshness, consumed pool state, the fee, the
verifier's assignment, epoch and shape, the pool's switch) is not pre-checked. **No encryption** (owner 2026-12-01): requests
and results are plain named fields, since everything a request carries goes on chain anyway; a store or a transport can
withhold or delay, never forge (the verdict is signed and checked by the token). A store is an adapter behind one interface.
A quota is a hook, none by default. Rule ids keep their old `VS-n` where the rule survives with the same meaning; a dropped
rule keeps a one-line anchor.

**Contents.** [0 Rulings](#0-rulings-applied-controller-calls) · [1 Flow](#1-flow) · [2 Request](#2-the-request) ·
[3 Result and record](#3-the-result-and-the-record) · [4 Keys](#4-keys) · [5 Checks](#5-the-checks) ·
[6 Direct](#6-transport-1-direct) · [7 Mailbox](#7-transport-2-a-mailbox) · [8 `msig`](#8-msig-verifiers) ·
[9 Security](#9-security) · [10 Outside](#10-outside-this-spec) · [11 Pins](#11-pins) · [12 Questions](#12-owner-questions)

## 0. Rulings applied; controller calls

**Applied, not reopened:** CTR-PQZ-0081 and its Changes (the lean rewrite and the plain requests of 2026-12-01 included);
ARCH-POS-0013 (no decryption oracle); ARCH-POS-0015 (RPC lists, failover, strict majority); ARCH-POS-0033 on branch `gas-8037`
(`PqzAuth.proofHash`); ARCH-POS-0035 (service only); the registry's `msig` rule
([CTR-UA-0037](../../contracts/accounts.md#CTR-UA-0037), [CTR-UA-0038](../../contracts/accounts.md#CTR-UA-0038),
[CTR-UA-0074](../../contracts/accounts.md#CTR-UA-0074)); CTR-PQZ-0081's Change of 2026-12-03 (the verdict at submit; a store may be
public; a disclosure never goes on a store); the owner's answers in §12.

**Controller calls kept** (the owner may override; numbers as in the first form, the others withdrawn by the rewrite):

| # | Call | Why |
|---|---|---|
| C2 | The request fixes the verdict's `validUntil` (`verdictValidUntil`, never 0) | the one `PqzVerdict` field a verifier chose; `msig` members must sign one digest |
| C6 | `POST /v1/pqz-verdict` stays, under the owner's R11-2 ruling (VS-0020) | the route kept, no second signing path |
| C7 | The binary encoding is the Solidity ABI encoding of one typed struct per object (VS-0007) | every reader has an ABI codec; canonical by re-encoding |
| C16 | Anyone holding a request (a member, a relayer, a store) may send it to the other members and assemble k parts (VS-0062) | its effect is only the op the holder signed (VS-0064) |
| C18 | A record answers exactly the request it names (VS-0011) | D-V11 |
| C20 | A result's JSON form is fixed (VS-0010) | D-V8 |
| C23 | `op.args` of a pool entry holds its statement view's arguments (VS-0007) | one source for the view call and the subject |

## 1. Flow

```mermaid
sequenceDiagram
  participant C as client
  participant R as RPC list
  participant V as verifier or member (direct, or reading a mailbox)
  C->>R: pqzVerifyConfig().verifier; msigOf for an msig
  C->>C: request (VS-0001), requestId (VS-0002)
  C->>V: POST /v1/pqz-verify, or put into a mailbox
  V->>V: bounds, decode, field checks
  V->>R: pin a block; token; subject; requireAuthorized
  V->>V: record pending (VS-0011); quota hook
  V->>R: statement view; keys
  V->>V: pqz-offchain; sign; record final; publish
  C->>V: 200 / GET /v1/pqz-verify/{requestId}, or the mailbox
  C->>C: check the signature; assemble k parts for an msig (client side)
```

## 2. The request

<a id="VS-0001"></a>**VS-0001 — The request, named fields only, plain.** JSON (bytes as `0x` hex, `uint64` values as decimal
strings, `chainId` and `pqzVerifierEpoch` numbers) or the binary form of VS-0007. Unknown fields are refused.

```json
{ "v": 1, "chainId": 22779, "token": "0x…", "verifier": "0x…", "pqzVerifierEpoch": 2,
  "op": { "entry": "mtxConfidentialTransfer", "args": {…}, "binding": "0x…",
          "auditorUA": "0x…", "auditorKeyVersion": "3", "auditorCheck": 1 },
  "statement": "0x…", "proof": "0x…", "verdictValidUntil": "1800000420", "expiresAt": "1800000240",
  "subject": "0x…", "pqzAuth": { "keyData": "0x", "signature": "0x…", "members": [] } }
```

| Field | Type | Meaning |
|---|---|---|
| `v` | number | 1 |
| `chainId` | number | the served chain; a `PqzVerdict` field |
| `token` | address | the token; a `PqzVerdict` field |
| `verifier` | bytes32 | the verifier UA the request asks (a single signer, or the `msig` whose member is asked) |
| `pqzVerifierEpoch` | uint32 | the epoch the verdict carries |
| `op` | object | `entry` (VS-0003's map), `args`, `binding`, and `amount`, `recipient`, `unwrap` where today's `op` has them (README of `scaas-pqz-verifier`), `binding` always present for a debit and step 1, zero in a direct call; for a payment (op 1, op 7, op 16) also `auditorUA` (bytes32), `auditorKeyVersion` (uint64) and `auditorCheck` (0, 1 or 2), the auditor the sender names, all three required, and refused on any other entry ([the Change of 2026-12-26](#vs-payment-auditor)); the token's statement view rebuilds `statement` from them |
| `statement`, `proof` | bytes | the public statement and the proof |
| `verdictValidUntil` | uint64, unix s | the verdict's `validUntil` (VS-0004) |
| `expiresAt` | uint64, unix s | no work starts after it (VS-0004) |
| `subject` | bytes32 | the party that authenticates the request (VS-0003) |
| `pqzAuth` / `poolAuth` / `requestSig` | `UASig` | exactly the one VS-0003 names for the entry |

The class follows from `op.entry` (VS-0003); the request carries no class, no fee, no set and no proof-system id: the class comes
from the entry (VS-0003), the set from the configured release (VS-0019, VS-0018 step 3), the proof-system id from the token by entry
(VS-0003), and the fee only inside the rebuilt statement (VS-0025). A field the entry does not name is absent in JSON and zero in ABI; a non-zero value there
is `BAD_REQUEST`.

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S3-3; BUILT `f956fe126`):
a JSON name is given once.** A body in which any object gives one name twice is `BAD_REQUEST`, at every depth (the
request, `op`, `op.args`, a struct within it, a leg of a list), whichever value comes last and however the name is
spelled (an escaped spelling is the same name), before the named fields are read and before any chain read. Before it
the typed decoding already refused a name repeated in the request itself or in `op`; in `op.args` and below the last
value was read, so two readers of one body could take two meanings. `POST /v1/pqz-verdict` and its probe; the lean
routes take the rule with their decoding (SPECIFIED). Test (`name_given_twice_is_refused`): a taxed payment's request
is signed as given; the first name of the request, of `op`, of `op.args` and of a struct within it given again, plain
and escaped, with the same last value, is refused; so is a leg of op 7 naming two UAs.

<a id="VS-0002"></a>**VS-0002 — The request id** (owner 2026-12-01). `requestId = keccak256(abi.encode(PqzVerifyRequestWire))`
over VS-0007's canonical form with the authentication field (`pqzAuth`, `poolAuth`, `requestSig`) zeroed; the encoding is no
field. Every other field is inside, `expiresAt` included: equal content is one request, any changed field a new one. Always
recomputed by its user, never read from a request.

<a id="VS-0003"></a>**VS-0003 — What authenticates a request (owner Q1, Q2; D-V1, D-V4).** The entry decides the class, the
authentication field, the subject, the statement view and the op byte:

| `op.entry` | Op byte | Class | Field | `subject` (else `SUBJECT_MISMATCH`) | Statement view | `proofSystemId` |
|---|---|---|---|---|---|---|
| `mtxConfidentialTransferSingle[Compact]` | 1 | `transfer` | `pqzAuth` | statement word 160 (`fromUA`) | today's | `proofSystemId()` |
| `mtxConfidentialTransfer[Compact]` | 7 | `transfer` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxConfidentialPayWithTax` (the Change of 2026-12-22, below) | 16 | `transfer` | `pqzAuth`, checked as `PqzTaxAuth` | the same | `taxStatement` on `op.args` and `op.binding` | `proofSystemIdTax()` (the token's tax id of its opening flag), never `proofSystemId()` |
| `mtxUnshield` (a burn, a refresh) | 2 | `burn`, `refresh` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxUnshieldUnwrap` | 2 | `unwrap` | `pqzAuth` | the same | today's | `proofSystemId()` |
| `mtxPoolDepositHidden` (step 1) | 1 | `transfer` | `pqzAuth` | the same | `poolDepositHiddenStatement(args.t, args.commitment, args.delivery, op.binding)` | `proofSystemId()` |
| `mtxPoolDepositComplete` (step 2) | 8 | `poolNoteIn` | `requestSig` | the depositor of `poolDeposit(n.depositNo)` at the pinned block | `poolNoteInStatement(n)` | `poolPsid()` |
| `mtxPoolWithdraw` | 9 | `poolNoteOut` | `requestSig` | the struct's `relayer` (its address as a native id) or `recipient`; never the note's owner | `poolWithdrawStatement(w)` | `poolPsid()` |
| `mtxPoolWithdrawStepA` | 9 | `poolNoteOut` | `requestSig` | the same | `poolStepAStatement(w)` | `poolPsid()` |
| `mtxPoolWithdrawHidden` | 10 | `poolNoteOut` | `requestSig` | the same | `poolWithdrawHiddenStatement(w, out)` | `poolPsid()` |
| `mtxPoolWithdrawStepB` | 11 | `poolNoteOut` | `requestSig` | `relayer`, or the recipient of `poolStepA(nf)` at the pinned block | `poolStepBStatement(b, out)` | `poolPsid()` |
| `mtxPoolRagequit` | 12 | `poolRagequit` | `poolAuth` | `r.depositor` | `poolRagequitStatement(r, out)` | `poolPsid()` |
| `mtxPoolLink` | 14 | `poolNoteOut` | `requestSig` | `relayer`, or the recipient the link pays at the pinned block: of a step A `poolStepA(nf).recipient`, of any other spend `poolNullifier(nf).recipient` (the token leaves a step A's `poolNullifier(nf).recipient` zero and its link check reads the step-A record) | `poolLinkStatement(l, link)` | `poolPsid()` |
| `mtxPoolPayWithTax` (the Change of 2026-12-22, below) | 17 | `poolNoteOut` | `requestSig` | `relayer`, or the recipient of `poolStepA(nf)` at the pinned block | `poolPayWithTaxStatement(b, out)` | `poolTaxPsid()` |
| `verifyTransferAmount` | 4 (`kind` 0), 5 (`kind` 1, 2) | `disclose` | `requestSig` | the owner of the disclosed kind (below) | `disclosureStatement` | `proofSystemId()` |

**Change (owner 2026-12-22; BUILT, UNAUDITED: the plan's Tasks 13 and 14, `lean_pool_map.rs`, `lean_pool_checks.rs`;
the row stands in the table since 2026-12-27).** The map gains the row of the taxed pool payout: entry `mtxPoolPayWithTax`, op
byte 17, class `poolNoteOut`, `requestSig`, subject `relayer` or the recipient of `poolStepA(nf)` at the pinned block,
view `poolPayWithTaxStatement(b, out)`, `proofSystemId` `poolTaxPsid()`; VS-0018 step 7 runs on every key the
statement names (the payee's, the tax account's, the fee payee's, the auditor's). A disclosure of a leg of such an
entry takes as subject the owner of the selected leg, found by the blob record (`pool`, `feeShared`, `other`), or the
entry's auditor, in place of the pool payout's "leg-0 receiver"
([PPX-0063](2026-12-22-pqz-pool-taxed-payment.md#PPX-0063)).

The op byte is the first byte of the token's proof buffer `u8(op) ‖ be32(len) ‖ statement ‖ proof` (`PqzCore._buffer`): it
enters `authDigest` and frames the proof check (VS-0018 step 8). A known entry the configuration does not serve is
`OP_NOT_SERVED`; an entry outside the map has no type to decode by and is `UNKNOWN_ENTRY` (VS-0007). A party read from state that
is absent at the pinned block is `SUBJECT_MISMATCH`. **A disclosure's subject**, established without trusting the request:
`op.args.subjectRole` 1 (the sender: accepted when `entryRefOf(chainUid, subject, senderCounter)` equals the `entryRef`), 2
(the leg's receiver, read from the entry's blob by the token's own layout: `rOf` and `_legOf`, an opening token's `P(u_f)`
and sealed openings excluded) or 3 (the entry's auditor `auditorUAOf(entryRef)`, accepted only when the entry carries the
auditor copies, read from its blob as `_legOf` reads them: an opt-out entry has no auditor subject); for an entry with no
sender UA (a pool payout), the leg-0 receiver or, where it has the copies, the auditor. **The role must fit the kind**
(else `SUBJECT_MISMATCH`): on a token without the opening, `kind` 0 (`SENDER_S`) takes role 1, `kind` 1 (`RECEIVER_X`) role 2,
`kind` 2 (`AUDITOR`) role 3; on an opening token, whose one kind `SENDER_S` any holder of `seed_leg` proves
(CTR-PQZ-0037's Change), `kind` 0 takes any of the three roles.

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
nothing on chain. `pqzAuth` and `poolAuth` bind no routing field (verifier, epoch, expiries): whoever holds them can ask any
verifier for any `verdictValidUntil`; harmless by VS-0064.

**Change (2026-12-22; the taxed confidential payment,
[PTX-0030](2026-12-22-pqz-taxed-payment.md#PTX-0030) to [PTX-0033](2026-12-22-pqz-taxed-payment.md#PTX-0033);
BUILT, UNAUDITED: the `tax_*` tests of `lean_subject.rs`, `lean_checks.rs`, `lean_admission.rs` and
`lean_mailbox.rs`): the admission of `mtxConfidentialPayWithTax`, complete.** The row above, and
for this entry alone:

- **Authentication.** The field is the buyer's `pqzAuth`, the subject statement word 160 (`fromUA`). The check is
  `requireAuthorized(subject, PURPOSE_PQZ_TAX_AUTH, taxAuthDigest, pqzAuth)` with
  `PURPOSE_PQZ_TAX_AUTH = keccak256("scaas.ua.purpose.pqz-tax-auth.v1")`: never `PURPOSE_ZETHER_AUTH` and never
  `PqzAuth`'s digest. `taxAuthDigest` is the token's typed digest of `PqzTaxAuth`
  ([PTX-0032](2026-12-22-pqz-taxed-payment.md#PTX-0032)), built by the verifier from what it holds: the op byte
  16, the 20 header words `statement[0:640]`, the twelve block words `statement[640:1024]` under their names,
  `taxClass` from `op.args.taxClass`, `bodyHash = keccak256(statement[1024:])` and `proofHash = keccak256(proof)`,
  in the token's domain. A `pqzAuth` made as `PqzAuth` (the other purpose, a body from byte 640) is
  `SUBJECT_SIG_INVALID`.
- **`op`.** `op.args` is the argument struct of PTX-0031 by its field names; `op.binding` as for op 1; `amount`,
  `recipient` and `unwrap` absent. The entry takes no seller's request (the tax spec's PTX-0015): the strict
  decode refuses any field the struct does not name (`BAD_REQUEST`).
- **Lengths** (VS-0005; VS-0018 steps 2 and 3). The statement's length is one of the eight of `R_TX_TAX` at a
  served set, `1,024 + PK·(5 + 2F + A + S) + 128·(4 + F + A·(2 + F))` (at `n2304-kmax4096`: 93,696, 112,128,
  112,384, 130,688, 130,816, 149,120, 149,504 and 167,936 B), and at step 3 one of the four of the token's opening
  flag at its release's set; else `STATEMENT_LENGTH`. The proof is at most PQZL's `MAX_PROOF`. `body_limit` does
  not move: the largest taxed statement is under the largest op 7 statement of its set (at `n2304-kmax4096`
  167,936 against 260,992 B, op 7 at `M = 8` with the auditor), and `op.args` is under one statement's bytes.
  `op.args` holds calldata objects, in 64-bit lanes, not the packed stored form: a `u` is `PK` bytes and a `v`
  128 B (there 18,432 B and 128 B), so the largest, form `(1,1,1)`, is three `u`, seven `v` and five openings of
  1,648 B, 64,432 B, and about 66 KB with the words, the reference and the ABI framing, against a statement of
  167,936 B.
- **Ids, and where each refusal falls.** Statement word 0 is the op tag of PTX-0021 and word 1 is `PQZL_TAX_ID`
  or `PQZL_TAX_SPLIT_ID`, for this entry and for no other; the verdict is signed with the token's tax id, never
  with `proofSystemId()`. The length is checked before the id at each step:
  - *step 2* (no release known yet): after the length check, word 1 is one of the two tax ids of a served set,
    else `STATEMENT_PROOF_SYSTEM`; for every other entry word 1 is none of the tax ids, by the same code;
  - *step 3* (the release pinned): after the length check against the token's opening flag, word 1 equals the
    token's tax id of that flag, read from its tax-id view at the pinned block, else `PROOF_SYSTEM`.

  So a whole op 1 statement sent under this entry is `STATEMENT_LENGTH` and never reaches an id check: no op 1
  length is a taxed length (at `n2304-kmax4096` its unaudited, unsplit form is 74,752 B against 93,696 B for the
  shortest taxed one). `STATEMENT_PROOF_SYSTEM` is reached by a statement of a taxed length whose word 1 alone
  is `PQZL_ID`, and `PROOF_SYSTEM` by a statement of a length of the token's opening flag whose word 1 alone is
  the other tax id. A whole statement of the other flag is `STATEMENT_LENGTH` at step 3.
- **Depth** (VS-0005, unchanged). The `pqzAuth` of an `msig` buyer with a member `msig` is five containers below
  the request object, six in a mailbox row: the bounds every debit's `pqzAuth` has. `op.args` reaches three (an
  opening).
- **Keys** (VS-0018 step 7). Every key the statement names: the sender's at `args.keyVersion`; the payee's, the
  tax account's and, with a fee leg, the fee payee's at their current versions; with `auditorOn` the auditor's.
- **Both transports.** The direct routes (`POST /v1/pqz-verify` in JSON and in ABI, and the kept
  `POST /v1/pqz-verdict`) and a mailbox request row, with `signedForm` for the enveloped form, admit the entry by
  these same checks. A row on a public store shows the payment's ciphertexts before it lands, as every debit's
  row does (CTR-PQZ-0081's Change of 2026-12-03); what a builder checks before it releases them is
  [PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) and PTX-0033 step 3.
- **A disclosure of a leg of a taxed entry** stays `verifyTransferAmount` under `proofSystemId()`. Its role-2
  subject and its key's owner are found by the blob record (`taxedEntry(entryRef)`, PTX-0034), not by `rOf` and
  `_legOf`: leg 0 the `payee`, leg 1 the `taxAccount`, leg 2 the `feePayee` when the record has `feeLeg`. A leg
  the record does not have is `SUBJECT_MISMATCH` at step 4 for role 2, and `STATEMENT_VIEW_REVERTED` at step 6
  for the other roles. **Role 3 on a taxed entry is established from the record as well**, before the
  authentication: the record's `auditorOn` must be set and the subject must be the record's `auditorUA`, the
  auditor of the landing, else `SUBJECT_MISMATCH`; step 7 takes the `AUDITOR` key at the record's
  `auditorEpoch`. The rule above for the built entries (the copies read as `_legOf` reads them, the UA from
  `auditorUAOf(entryRef)`) is not applied to a taxed entry: `_legOf` cannot parse its blob, and
  `auditorUAOf` alone returns epoch 0's auditor for an entry that opted out.
- **What landing needs: nothing beside the request and its verdict.** The token checks no seller's request
  ([PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015)), so whoever holds the request, for the signed form
  its `signedForm`, and a verdict can land the payment, as VS-0032 and VS-0062 say of every debit, within the
  relayer restriction of the signed form's envelope: one signed with `MODE_RESTRICT_RELAYER` is landed by the
  relayer it names and by no one else (`MetaTxUnauthorizedRelayer`), on this entry as on every built debit.

**Change (2026-12-25; auditor by sender, [ABS-0010](2026-12-24-auditor-by-sender.md#ABS-0010) and
[ABS-0012](2026-12-24-auditor-by-sender.md#ABS-0012); BUILT on the lean routes and the kept route, UNAUDITED): a payment names its auditor in three fields of `op`.** The signed payment carries
`auditorUA`, `auditorKeyVersion` and `auditorCheck` since ABS-0010, and ABS-0012 asks them of the verifier service as
named inputs; the request of VS-0001 had no field for them. For the entries of op 1, op 7 and op 16
(`mtxConfidentialTransferSingle[Compact]`, `mtxConfidentialTransfer[Compact]`, `mtxConfidentialPayWithTax`), and for no
other entry:

- **Fields.** `op.auditorUA` (bytes32, the auditor the sender names), `op.auditorKeyVersion` (uint64, that auditor's key
  version the sender encrypted to) and `op.auditorCheck` (uint8: 0 no check, 1 the sender's auditor, 2 the recipient's;
  [ABS-0015](2026-12-24-auditor-by-sender.md#ABS-0015)). All three are required; a payment without the auditor copy
  states them as 0, as the token takes them. One of them missing is `BAD_REQUEST`; `auditorCheck` above 2 is
  `BAD_REQUEST` (no state lifts it). On any other entry their presence is `BAD_REQUEST` (VS-0001). In the binary form they are
  inside a payment's `<Args>` ([the Change of 2026-12-26](#vs-payment-auditor)), so inside `requestId` (VS-0002): a
  request that names another auditor is another request.
- **The digests.** `authDigest` is the token's typed digest of `PqzAuth` and `taxAuthDigest` of `PqzTaxAuth`; both
  structs end, after `proofHash`, with the words `bytes32 auditorUA`, `uint64 auditorKeyVersion`, `uint8 auditorCheck`
  (ABS-0010). The verifier takes these three words from `op` and everything before them as stated above (the op byte
  from the map, the header words, for op 16 the block words and `taxClass`, `bodyHash`, `proofHash`). A `pqzAuth`
  signed over other values of the three is `SUBJECT_SIG_INVALID`. `poolAuth` and `requestDigest` do not change: no pool
  entry names an auditor ([ABS-0009](2026-12-24-auditor-by-sender.md#ABS-0009)).
- **The statement** (VS-0018 step 6). The token's statement view takes the three fields beside `op.args` and
  `op.binding` (`transferSingleStatement`, `transferStatement` and the taxed statement view, each
  `(t, auditorUA, auditorKeyVersion, auditorCheck, binding)`) and holds them against the chain as the landing does. A
  refusal there is the contract's, answered by name with the contract's error and its words (public state only):
  `AUDITOR_REFUSED` for `AuditorNotListed` and `AuditorNotAssigned` (the list or the assignment may flip back: ask
  again), `AUDITOR_KEY_MOVED` for `AuditorKeyMoved` (final only when `signedVersion` is below `currentVersion`); any
  other revert stays `STATEMENT_VIEW_REVERTED`. The statement's format does not change: the auditor's key is bound through
  `bodyHash`.
- **The key** (VS-0018 step 7). With `auditorOn` the auditor's key that passes CTR-PQZ-0030 is the **named**
  auditor's record at `auditorKeyVersion`, at the token's scope: never the key of the token's `auditorUA()` of the
  current epoch. A pool entry and a disclosure are unchanged (the token's shared auditor of the recorded epoch; the
  entry's auditor, `auditorUAOf(entryRef)`).
- **The code.** The kept route `POST /v1/pqz-verdict` of the reference service takes the same three names in `op` and
  applies the statement and key rules above (BUILT, UNAUDITED; its README). The request of VS-0001 and VS-0007, the
  digests the service builds for `pqzAuth` and both transports of this spec: BUILT, UNAUDITED (`lean_wire.rs`,
  `lean_ids.rs`, `src/auth.rs`'s unit tests, `lean_subject.rs`, `lean_checks.rs`).

<a id="VS-0004"></a>**VS-0004 — The two expiries.** `now < expiresAt ≤ now + request_max_secs` (default 600) and `expiresAt` a
multiple of 60, else `REQUEST_EXPIRED`; `now < verdictValidUntil ≤ now + valid_max_secs` (configuration, 60 to 3,600 s), else
`VALID_UNTIL_RANGE`. Both caps are service configuration; a client learns them by refusal or from the operator.

<a id="VS-0005"></a>**VS-0005 — Bounds of a request.** Every body (a direct request, a mailbox row) is read within a byte limit
before any parsing: `body_limit`, set at start from the served sets' largest statement `S`, the served proof systems'
largest `MAX_PROOF` `P` and the largest signature object `G = 4,064 + 256 · (128 + pad32(sig_max))`, `2·S + P + G + 4 KiB` in ABI and
twice that plus 8 KiB in JSON (`BODY_TOO_LARGE`, today's bound widened by `G`); a mailbox row adds 1 KiB and, for `signedForm`, 256 B + `G` in ABI and twice that in JSON (one `UAEnvelope` and one `UASig` at VS-0005's maxima). JSON depth is
checked on the raw bytes before materialising (at most 5 below the request object, 6 below the row's object in a mailbox
row; a scan that counts every container, the outermost object too, compares 6 and 7; `JSON_TOO_DEEP`).
Decoding is strict and bounded before any allocation: a `UASig` at two levels, at most 16 slots each, no `members` on an
inner slot, `keyData` at most 256 B (the registry's largest, a `bls12381-minsig` key), a version tag at most 8 B
(CTR-UA-0074) and each leaf signature at most `sig_max` (configuration, at least the longest fixed-length signature of a kind
the served registry accepts, `slhdsa128s` 7,856 B; a longer WebAuthn assertion or native ERC-1271 signature is
`BAD_REQUEST`). `G` is the `UASig` ABI layout at those maxima, `pad32` rounding up to a word: per leaf an `InnerSig` of
`128 + pad32(sig_max)` B (its array offset, head and `bytes` length), 16 leaves under each of 16 `MemberSig`s (each 224 B of
head, array length and version tag), and the outer `UASig`'s head, 256 B `keyData`, version tag and `members` length. Before the release is known (VS-0018 step 2) the
statement's length is one of the served sets' lengths for the op and the proof at most `P`; at step 3, the token's release
known, the length is one of that set's for the op (`STATEMENT_LENGTH`) and the proof at most `MAX_PROOF` of the entry's proof
system (`PROOF_TOO_LARGE`).

**Change (controller call 2026-12-27; owner: no, the owner may override; Codex catch-up row S3-2; BUILT
`b631e7afe`): the kept route holds the proof's size at admission.** `POST /v1/pqz-verdict` refuses
a proof above `MAX_PROOF_PQZL` (98,304 B, the same at every set) with `PROOF_TOO_LARGE` before any chain read, for
every entry it serves: VS-0018 step 2's proof size check, held on the kept route as on the lean ones. Before it
admission checked the statement's length and id alone, so an oversized proof cost the pinned block's reads and was
refused later under another name; `body_limit` bounds its size and no valid verdict follows. One more refusal code on
the kept route. Test: a proof of exactly the bound is taken; one byte above is `PROOF_TOO_LARGE` with zero chain
requests, for op 16 and for one other entry; a mutant that checks after the reads is killed by the request count.

<a id="VS-0006"></a>**VS-0006 — Every request's authentication binds its proof (owner Q9).** `pqzAuth` and `poolAuth` through
their `proofHash`, `requestSig` through `PqzVerifyRequest`'s: a request with another proof fails authentication before any
proof check. No failed-proof bound.

<a id="VS-0007"></a>**VS-0007 — The encodings (owner Q7, C7).** JSON as VS-0001, or `abi.encode` of one typed struct per object:

```text
PqzVerifyRequestWire(uint8 v,uint256 chainId,address token,bytes32 verifier,uint32 pqzVerifierEpoch,Op op,bytes statement,bytes proof,uint64 verdictValidUntil,uint64 expiresAt,bytes32 subject,UASig pqzAuth,UASig poolAuth,UASig requestSig)
Op(string entry,<Args> args,bytes32 binding,uint256 amount,bytes32 recipient,Unwrap unwrap)
Unwrap(address underlying,bytes32 recipient,uint256 amount,uint256 minOut)
PqzVerifyResultWire(uint8 v,bytes32 requestId,bytes32 writer,uint8 outcome,PqzVerdict pqzVerdict,UASig pqzVerdictSig,MemberSig part,Refusal refusal)
PqzVerdict(address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil)
Refusal(string error,string code,string detail)
RequestRowWire(uint8 v,bytes32 verifier,uint64 expiresAt,PqzVerifyRequestWire request,SignedForm signedForm)
SignedForm(UAEnvelope envelope,UASig auth)
UAEnvelope(bytes32 from,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)
ResultRowWire(uint8 v,bytes32 requestId,bytes32 writer,uint64 expiresAt,PqzVerifyResultWire result)
```

`UASig`, `MemberSig`, `InnerSig` and `PqzVerdict` are `IUARegistry`'s and `IPqzToken`'s. `<Args>` is the entry's own
argument tuple (for a burn its argument struct itself; for a payment and for a pool entry the statement view's
arguments without `binding`, a payment's being `(PqzTransferArgs t,bytes32 auditorUA,uint64 auditorKeyVersion,uint8
auditorCheck)`, the same with `PqzMultiArgs` and `PqzPayWithTaxArgs`, [the Change of 2026-12-26](#vs-payment-auditor);
for `verifyTransferAmount` `(bytes32 entryRef,uint256 leg,uint256 amount,uint8 kind,uint64 keyVersion,uint8
subjectRole,uint64 senderCounter)`, the last two 0 where unused), so the type string is one per entry: a reader
decodes `op.entry` at `Op`'s fixed head first, then the whole object by that entry's type, and re-encodes it; an
unknown entry is `UNKNOWN_ENTRY`, and bytes that do not re-encode to themselves are `BAD_REQUEST`. In JSON, `op.args`
is the same tuple by parameter and field names (a payment alone differs: `op.args` is `t` itself and the three auditor
fields are `op`'s own); every integer of 64 bits or more, in `op.args` and outside it (`op.amount`,
`op.unwrap.amount`, `op.unwrap.minOut`, the `uint64` fields of VS-0001), is a decimal string, so no reader loses a bit
above 2^53; the one exception is `chainId`, a JSON number in requests and results (a served chain's id is at most 2^53
− 1, else the service refuses to start) (the old route alone also takes today's spellings, VS-0020). `outcome` is 1
`verdict`, 2 `part`, 3 `refusal`. Content types `application/json` and `application/x-scaas-pqzv-abi`; a mailbox row
is one object in one of them, its `request` or `result` nested by its named fields (a JSON object, an ABI tuple),
never as bytes, and a store keeps its content type with it. Every signed digest is over raw bytes and hashes, never an
encoding.

<a id="vs-payment-auditor"></a>**Change (2026-12-26, controller call; owner: no, the owner may override; the lean routes
BUILT as the kept route's JSON, UNAUDITED): a payment's auditor is in its `<Args>`, so in `requestId`.** A
payment (op 1, op 7, op 16: `mtxConfidentialTransferSingle[Compact]`, `mtxConfidentialTransfer[Compact]`,
`mtxConfidentialPayWithTax`) names `auditorUA`, `auditorKeyVersion` and `auditorCheck`
([ABS-0010](2026-12-24-auditor-by-sender.md#ABS-0010), [ABS-0015](2026-12-24-auditor-by-sender.md#ABS-0015)), and its
statement view takes them: `transferSingleStatement`, `transferStatement` and `taxStatement` are each
`(t, auditorUA, auditorKeyVersion, auditorCheck, binding)`. The statement's bytes do not state the three words (the
auditor's key is bound through `bodyHash`; the words are signed in `PqzAuth` and `PqzTaxAuth`), and the ABI form had
no place for them: two payments that differed only in the auditor had one `requestId`, so one record answered both
(VS-0011).

- **JSON, as built.** The three are fields of `op` beside `args`, as `POST /v1/pqz-verdict` takes them: all three
  present for a payment (a payment without the auditor copy states them as 0), one missing `BAD_REQUEST`; on any
  other entry their presence is `BAD_REQUEST`. On the lean routes `auditorKeyVersion` is a decimal string and
  `auditorCheck` a number. A check above 2 is `BAD_REQUEST` on every route, the kept one too, before any chain read:
  no state lifts it (ABS-0015; Codex catch-up row S3-4: this sentence left it to the token's view on the kept route,
  which the code never did).
- **ABI.** A payment's `<Args>` is its statement view's argument tuple without `binding`, as a pool entry's:
  `(PqzTransferArgs t,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)` for op 1, the same with
  `PqzMultiArgs` for op 7 and `PqzPayWithTaxArgs` for op 16. `Op` itself does not change, so no other entry has a
  place for the three. `requestId` (VS-0002) is over this form: a request that names another auditor, another key
  version or another check is another request.
- **Every other input, checked against the statement views** (`smartcontracts/evm/src/pqz`, 2026-12-26): a burn's
  `(b, amount, recipient, binding)` and an unwrap's `(b, x, binding)` are `op.args`, `op.amount`, `op.recipient`,
  `op.unwrap`, `op.binding`; the disclosure's five arguments and every pool view's arguments are `<Args>`; a hidden
  deposit's `(t, commitment, delivery, binding)` names no auditor
  ([ABS-0009](2026-12-24-auditor-by-sender.md#ABS-0009)). With every top-level field but the authentication, all of
  them are in the id; the auditor was the one input outside it. A mailbox row's `signedForm` stays outside by VS-0032.
- **Pins** (VS-0080): `request_id_moves_with_each_auditor_field`, `payment_request_rows_agree`,
  `payment_without_an_auditor_field_is_bad_request`, `auditor_field_on_another_entry_is_bad_request`.

## 3. The result and the record

<a id="VS-0010"></a>**VS-0010 — The result.**

```json
{"v": 1, "requestId": "0x…", "writer": "0x…", "outcome": "verdict", "pqzVerdict": {"token": "0x…", "chainId": 22779, "proofSystemId": "0x…", "statementHash": "0x…", "proofHash": "0x…", "pqzVerifierEpoch": 2, "validUntil": "1800000420"}, "pqzVerdictSig": {"keyData": "0x", "signature": "0x…", "members": []}}
```

- `verdict`: a single signer's `pqzVerdict` and its full `UASig` under `PURPOSE_PQZ_VERDICT` (a `webauthn-p256`
  signer's with its 96-byte `keyData`; a native EOA's and an `mldsa44` / `mldsa65` key's with empty `keyData`; D-V7).
  These are the forms a reader of a `UASig` meets; the service's own signers are VS-0014's, `mldsa65` the default, as
  built.
- `part`: an `msig` member's `pqzVerdict` and `part`, its `MemberSig` `{index, members: [], sig}` (VS-0051).
- `refusal`: `{error, code, detail}`, `error` and `code` both the code, `detail` at most 300 characters with no URL; never a
  signature, so a refusal read from a store is a hint only.

A field the outcome does not name is absent in JSON and zero or empty in ABI (a zero `PqzVerdict` for a refusal, an empty
`UASig` or `MemberSig`, an empty `Refusal`), so each outcome has one ABI form and one size; a non-zero value there is not
canonical and a reader refuses the result.

**The verdict signed** is `PqzVerdict` with exactly these sources: `token` and `chainId` the request's, equal to the
pinned values (VS-0018 steps 2 and 3); `proofSystemId` read from the token by entry (VS-0003; D-V13: `proofSystemId()`
outside the pool and for step 1, `poolPsid()` for ops 8–12 and 14, `poolTaxPsid()` for op 17, and for op 16 the
token's tax id of its opening flag from its tax-id view, VS-0003's Change of 2026-12-22; a disclosure of a leg of a
taxed entry stays under `proofSystemId()`); `statementHash = keccak256` of the statement rebuilt at step 6; `proofHash
= keccak256(proof)` of the proof checked at step 8; `pqzVerifierEpoch` and `validUntil = verdictValidUntil` the
request's. `writer` is the signing UA. **The JSON form is fixed** (D-V8, C20): keys in VS-0007's field order, absent
fields omitted, separators `", "` and `": "` and no other whitespace, `chainId`, `pqzVerifierEpoch`, `v` and `index`
as JSON numbers (no sign, no leading zero, no fraction), `uint64` values as decimal strings, bytes as lowercase `0x`
hex (`"0x"` when empty), strings in UTF-8 with only RFC 8259's required escapes (`\u00xx` lowercase). A writer emits
exactly this form; a reader accepts any JSON with the same fields.

<a id="VS-0011"></a>**VS-0011 — One record per request** (owner 2026-12-01; C18, D-V11). A signer keeps one record per
`requestId` (an `msig` member: per `(requestId, member)`) and is its only writer. It is created `pending` only after the
subject's authentication passed (VS-0018 step 5), then made final once: `ok` with the verdict and its signature (a member: its
part), or `refused` with a named code; **a final record never changes**. **One encoding per request** (owner 2026-12-01,
CTR-PQZ-0081): a record takes the encoding of the copy that created it; its 64 KiB bound (step 9) applies in that encoding, and
every final answer and row of the record is in it (every reader takes both, VS-0007), except the old route's JSON projection
(VS-0020); a pending answer is always the JSON `{"status": "pending"}`. A record answers exactly the request it names: its verdict carries that request's `pqzVerifierEpoch` and
`verdictValidUntil`; only the proof check's answer is reused across requests, keyed by `(proofSystemId, op byte, statementHash,
proofHash)`. **One durable record store per signer** (owner 2026-12-01): every endpoint of one signer reads and writes it,
creating a record only if absent and finalising it once, so every endpoint gives one answer per `requestId` before and after
a restart; a `pending` record whose work a restart lost is finalised `refused` `VERIFIER_FAULT`. The record store defines no lease or
heartbeat, so which `pending` records a restart lost is not a rule here: a build test (VS-0080, R29-4) pins that a restarting
endpoint never finalises work another live endpoint of the signer is still doing. The same store holds the
signer's key-ownership claims (step 7): every key that passes, proven or not, is claimed as `(pqzKeyHash, UA, version)`
atomically, claim-or-compare, before the signer signs, and kept as long as the signer serves the registry generation,
independently of any record's retention. The claim store's capacity is operator configuration (`key_claims_max`); at
capacity a request naming a new key is refused `KEY_RECORD_FULL` (a key already claimed still passes); nothing is evicted and
a restart frees nothing: the operator grows the store. A claim holds no key bytes; the keys and proofs a signer keeps
beside its records and claims, under bounds of their own, are VS-0027's, and no claim or record is ever dropped to make
room for one. **A repeat** of a `requestId` passes its own steps 1 to 4, then is answered
from the record, checking nothing again. A refusal before the record exists is answered on the direct transport and kept
nowhere.

<a id="VS-0012"></a>**VS-0012** — dropped (owner 2026-12-01: no encryption), see history (reply secrets, `resultId`,
`resultKey`).

## 4. Keys

<a id="VS-0013"></a>**VS-0013** — dropped (owner 2026-12-01: no encryption): there is no request key; a request is plain named
fields (VS-0001). A verifier's only key is its verdict signing key, named on chain by the token (`pqzVerifyConfig().verifier`,
for an `msig` `msigOf`).

<a id="VS-0014"></a>**VS-0014 — The verdict key is post-quantum** (owner 2026-12-16, a Change of
[CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md); **BUILT** on branch `verifier-pq-sign`, **UNAUDITED**; plan
[2026-12-16-verifier-pq-sign](../plans/2026-12-16-verifier-pq-sign.md); tests:  `scaas-pqz-verifier` (`pq_key.rs`, `secret_file.rs`, `seed_file.rs`, `normal_mode.rs`, `usable.rs`, `verdict_fixture.rs`; opt-in `anvil.rs` `mldsa65_verdict_lands_on_anvil`, `verifier_ua_usable_before_it_serves`), `ua-rs` `tests/mldsa_signer.rs`, `scaas-sdk` `confidential_pqz.rs` `verdict_of_a_stored_key`, `scaas-rpc` `tests/node.rs`; the
per-shape gas below measured, Q10, by the Docker plan's Part C on the stock Nethermind copy). The `mldsa65` verdict fixture
(`scaas-pqz-verifier/tests/fixtures/verdict-mldsa65.json`, read by the service and the SDK) becomes a row of
`smartcontracts/vectors/pqz/verdict_wire.json` with the [lean service plan](../plans/2026-12-09-pqz-verifier-service.md)'s
Task 1 (the file) and Task 16 (its lean rows); until then only the opt-in anvil test ties it to Solidity.

- **Kind.** A verifier UA's default kind is `mldsa65`. The service signs the verdict's `UASig` under
  `PURPOSE_PQZ_VERDICT` through `ua-rs`, which signs every SCaaS kind; the service holds no signing code of its own
  for it. The `UASig` is VS-0010's: empty `keyData`, the ML-DSA signature, no `members`. **BUILT**, UNAUDITED (the lean
  service plan's Task 12, `lean_msig.rs`): an `msig` member's part follows the same rule for the member's own key.
- **What the contract accepts** (`PqzCore`, the verifier's shape; no contract change here). The verifier kinds are
  the contract's, [CTR-PQZ-0028](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0028)'s table; `mldsa65` is one of
  them as built, and the default. The owner's ruling of 2026-12-16 widens the contract's list (`fndsa512`,
  `fndsa1024`, `slhdsa128s`, a cached `mldsa87` within a 2^24 bound) by a separate contract Change on `pqz-pool-l2`.
  The service signs with the kinds it has a signer for: `mldsa44` and `mldsa65` (and `secp256k1` only under its
  setting, below); any other kind, in the contract's list or not, is a named refusal at start until a signer for it
  exists. The
  token's check is the registry's `requireAuthorized`: on a chain whose `mldsa65` verifier has no precompile it runs
  on the UA's cached expanded key (the registry's cache, [CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023)),
  which `register` itself requires there.
- **Registration is not the service's.** Before a token names a derived verifier UA, on a chain whose verifier for
  the kind has no precompile every part of its expanded key is cached, and then the UA is registered (the registry
  accepts no other order). Those writes are signed by a wallet that holds the same key (any `ua-rs` signer from the
  same seed); the service signs verdicts and nothing else. **At start, once,** the service reads its own UA's record,
  by its RPC policy as a request's reads ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): the first node that
  answers under failover, the reads a majority agrees at one block under strict majority), and refuses to start
  unless the UA is registered with this key and, where the registry checks it with the cache, its expanded key is stored
  at the generation holding the record (`UAStore.cacheAt`): where the verifier `requireAuthorized` uses has no
  precompile (the holding generation's), or, for a kind verify-only at the pinned registry, where that registry's
  verifier has key form 1 (`KEY_FORM()`, CTR-UA-0060); the refusal names the UA id and the kind (both public). On a chain only
  "not registered" can be the cause: a configured kind other than the key's derives another id (`uaOf(kind, pk)`)
  with no record, the same refusal; the other answers (another key, no cached key, a record of another kind) are a
  lying node's, refused the same way. The `secp256k1` control reads no record: a keystore of another kind read as
  `secp256k1` is not detected at start; it signs as a native UA of its own, its verdicts and ordinary probes only for a
  token that names that UA (a token meant for the post-quantum UA gets `NOT_THIS_VERIFIER`; a proposal probe signs
  the fixed probe statement whatever verifier the token names, as for every kind), and its start line prints its UA for the operator's
  compare against the token's verifier.
- **Key sources, exactly one per run.** (a) The keystore with its password, the password from a variable or from
  the file a `…_FILE` variable names; the keystore holds the 32-byte ML-DSA seed of this key only, never the BIP-39
  entropy, and the configuration names the kind. (b) A BIP-39 seed of 24 words read from a secret file a `…_MNEMONIC_FILE`
  variable names; the key is derived through `ua-rs` by the UA PQ rule (`HKDF-SHA256(BIP-39 seed,
  "scaas.ua.pq.v1", kind tag ‖ u32 account ‖ u32 index)`,
  [signers](../../clients/signers-clientkeys.md)), so it is the key a wallet derives from that seed; the configuration
  names the kind, the account and the index, account 0 and index 0 by default, with an empty BIP-39 passphrase. A
  seed in a plain variable is accepted only under an explicit local-test setting and refused otherwise; that setting
  and the one below are keys of the configuration file, never environment variables. Two sources named, a
  bad checksum, a word count other than 24, or a file missing, empty or above its bound is a named refusal at
  start; so is a password file or a seed file with any group or other permission bit, checked before the read (a
  controller call of the [Docker plan](../plans/2026-12-16-node-verifier-docker.md), its P20; the owner may
  override it); no error or log line carries a word of the seed or a byte of the password.
- **The seed is the verifier's own.** It is made for this role and used for nothing else; it is never a person's
  wallet seed, and never the node's lane mnemonic.
- **A non-post-quantum key is refused in normal mode.** `secp256k1` (today's native key) stays for local tests and
  as the control of the tests; the service starts with it only under an explicit setting, and says so in its start
  line.
- **Gas.** On a chain without the ML-DSA precompile the verdict's signature is checked in software on the cached
  key ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md); the generation-1 cap for `mldsa65` is 5,950,000 gas,
  measured 5.80 M). The per-verdict gas of a debit there is measured per shape (Q10, by the Docker plan's Part C on the stock
  Nethermind copy, `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-gas.txt`: direct (an `mldsa65` holder, the `mldsa65` verifier) 13.6 M regular + 21.6 M state; relayed (a classical envelope signer, an `mldsa65` holder, the `mldsa65` verifier) 13.9 M regular + 21.2 M state; both fit 2^24 regular gas, and their sums (35.2 M, 35.1 M) were included under the copy's 200 M block gas limit: a chain includes them only with a block gas limit above the sum (EIP-8037); the `fndsa512` and
  `slhdsa128s` verifier shapes PENDING the `pqz-pool-l2` change), named by its signer kinds, and a
  debit with its verdict must fit the transaction cap (2^24 regular gas); a shape that does not fit goes to the owner
  with its numbers. One does not, by arithmetic: a relayed debit whose envelope signer, holder and verifier are all
  `mldsa65` checks 3 × 5,950,000 = 17,850,000 at the caps (17.4 M measured), above 16,777,216, beside
  [CTR-UA-0023](../../contracts/accounts.md#mldsa-cache-known-limits)'s two known limits. Owner 2026-12-16: it is a
  known limit; a post-quantum holder relays through a classical envelope signer, as the cached `mldsa87` rollover
  row of [CTR-UA-0016](../../contracts/accounts.md#CTR-UA-0016) already says (with a classical envelope signer, or
  directly, an `mldsa65` holder and verifier are about 11.9 M). The shapes with a cheaper verifier (`fndsa512`,
  `slhdsa128s`) are measured when the contract Change on `pqz-pool-l2` that widens the verifier kinds lands.
- **Callers.** A verdict of a stored-key kind carries empty `keyData`; a caller checks it against the key in the
  registry record. The node passes the verifier's `UASig` through. The SDK's reader takes a stored-key kind's key from
  the record, requires the answer's `keyData` empty and attaches it empty (the native-id and derived `secp256k1` paths
  unchanged).
  Under `strict_majority` a replica with a wrong but well-formed signature can be the returned median: an accepted
  liveness limit, stated once in [scaas-rpc's list of verifiers](../../clients/scaas-rpc.md) (§7).
  A strict-majority client compares a probe's answers by their content only, never by their signature bytes (owner
  2026-12-16): an ML-DSA signature is randomized, so honest replicas with one key differ. The content is what a
  verdict's compare takes, the `pqzVerdict` fields without `validUntil` (each verifier sets it from its own clock),
  and the group's answer with the median `validUntil` is returned. An answer counts only if its `pqzVerdict` is an
  object with every field of the `PqzVerdict` type (§2) present and readable as its type; any other 2xx answer is
  malformed and never a vote, so answers without `pqzVerdict`, or holding only its `validUntil`, never agree as empty
  content.

<a id="VS-0015"></a>**VS-0015** — dropped in the lean rewrite (2026-12-01), see history: the signed descriptor; endpoints and
stores are configuration.

<a id="VS-0016"></a>**VS-0016** — dropped in the lean rewrite (2026-12-01), see history (descriptor channels, rotation, revocation).

<a id="VS-0017"></a>**VS-0017** — dropped in the lean rewrite (2026-12-01), see history (a dedicated request key).

## 5. The checks

<a id="VS-0018"></a>**VS-0018 — The checks, in order; the first failure answers its code.**

| # | Check | Refusal |
|---|---|---|
| 1 | the body within `body_limit`, JSON depth on the raw bytes, then a strict decode (VS-0005, VS-0007); a mailbox row's `verifier` and `expiresAt` equal the request's | `BODY_TOO_LARGE`, `JSON_TOO_DEEP`, `BAD_REQUEST`, `UNKNOWN_ENTRY` (an entry outside the map, VS-0020) (a mailbox row: skipped) |
| 2 | `v`; `chainId` served; `verifier` is this signer or the `msig` it is a configured member of; `op.entry` served; exactly the field VS-0003 names; statement length and proof size against every served set (VS-0005); the expiries (VS-0004) | `BAD_REQUEST`, `CHAIN_MISMATCH`, `NOT_THIS_VERIFIER`, `OP_NOT_SERVED`, `STATEMENT_LENGTH`, `STATEMENT_PROOF_SYSTEM` (op 16: VS-0003's Change of 2026-12-22), `PROOF_TOO_LARGE`, `REQUEST_EXPIRED`, `VALID_UNTIL_RANGE` |
| 3 | pin one block (ARCH-POS-0015, `rpc_policy`); every later read is at it; the token is an EIP-1167 proxy of a configured release whose `ChainEnv` names the pinned registry and `chainUid` (as today: the code whose views the next steps trust); the statement length and proof size against the release's set and the entry's proof system (VS-0005) | `NOT_A_TOKEN`, `UNKNOWN_RELEASE`, `FOREIGN_REGISTRY`, `FOREIGN_CHAIN_UID` (today's codes), `STATEMENT_LENGTH`, `PROOF_SYSTEM` (op 16: VS-0003's Change of 2026-12-22), `PROOF_TOO_LARGE`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY` |
| 4 | the subject is the entry's party (VS-0003), read at the pinned block where it comes from state (D-V4), then authenticated (VS-0003) | `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID` |
| 5 | a known `requestId`: answered from its record (VS-0011); else the record is created `pending` (create-if-absent, one winner across the signer's endpoints), and only the creator calls the quota hook once (VS-0024); a refusal by the hook finalises the record | the hook's code |
| 6 | the statement rebuilt: the entry's statement view (VS-0003) on `op` at the pinned block equals `statement` byte for byte (D-V1, D-V2; the fee word, the header, the context word all inside) | `STATEMENT_VIEW_REVERTED`, `STATEMENT_MISMATCH` |
| 7 | every key the statement names passes CTR-PQZ-0030 on its record at the token's scope (the pool's `pk_R`, `pk_D`, `pk_a` too; a disclosure's `AUDITOR` key at the entry's auditor epoch, `auditorUAOf(entryRef)`, as the token reads it); for step A (`mtxPoolWithdrawStepA`, whose op 9 statement names no recipient key) also the keys its step B will name: the recipient's current scoped key and, where the token carries the auditor copy, the current scoped key of the auditor of the token's auditor epoch at the pinned block (the epoch step A records; pool PQP-0028), so a step A whose step B could get no verdict **at the pinned block** gets none either; a rotation after that block, before step A lands or after, is step B's own wait (pool PQP-0028; review of 2026-12-13, S-4, re-review R-3); **the linked withdraw likewise** (2026-12-27): `mtxPoolWithdraw` with a non-zero `linkCommit` spends the note and pays only when `mtxPoolLink` lands, and only the link's statement names the auditor's key, so before such a withdraw gets a verdict the current scoped key of the token's `auditorUA()` at the pinned block passes this check too, with no further read. **Uniqueness** (no other UA and no other version holds the same `pqzKeyHash`), both checks for every key whatever its record: a nonzero `keyOwner(pqzKeyHash)` at the pinned block must name this UA (a proven record requires it to), and every key that passes is claimed in the signer's record store (VS-0011) atomically, claim-or-compare on `(pqzKeyHash, UA, version)`, before step 9 signs, so two overlapping requests at adjacent blocks (one before, one after the key was proven for another UA) never both pass; a key stored `CHECKED_NONE` (another set's scoped key, or a chain without the `0x0142` verifier: CTR-PQZ-0030's "not chain-readable" and its Change of 2026-11-15) has only that claim; the claims are the signer's own, which other signers do not see (VS-0050); the pool's sink key (op 1's sink leg at step 1, op 8) is recomputed from the chain's sink seed (one key per chain and parameter set) (pool PQP-0005, PQP-0062), never read from a record (D-V2) | today's `KEY_*`, `POP_*`, `KEY_RECORD_FULL`; `KEY_SINK_MISMATCH` |
| 8 | `pqz-offchain` over the token's framing `u8(op) ‖ be32(len) ‖ statement ‖ proof`, the op byte and `proofSystemId` by entry (VS-0003), answers `…01` | `VERDICT_ZERO` |
| 9 | sign (VS-0010, VS-0051), then measure the result in the record's encoding (VS-0011): over 64 KiB (a long WebAuthn assertion is known only after signing), the record is finalised `RESULT_TOO_LARGE` and the signature discarded, never kept, returned or published | `RESULT_TOO_LARGE` |

Steps 5 to 9 end in the record's final state; a chain or service failure there finalises it `refused` with its code
(`RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`). RPC failover (ARCH-POS-0015) after step 5 re-runs the reads on the
next node inside the creator's own run (a new pinned block, the subject's reads and authentication again); it never
re-enters step 5 as a repeat, so the creator finishes its own record and the hook is not called again. **Not checked, the token refuses them itself:** the statement's
`validUntilBlock` and `sendCounter`, a pool entry's consumed or missing record, the fee word against the configuration,
`OFFCHAIN`, the pool switch, whether the token names this verifier, the epoch and the verifier's shape. A verdict over such a
request is signed and useless.

<a id="VS-0019"></a>**VS-0019 — The configuration is a filter.** One served chain per process: `chain_id`,
`chain_uid`, `registry`, `registry_generation`, the served entries, `[releases]` with their sets (gas-8037's release
or later), `request_max_secs`, `valid_max_secs`, `sig_max`, `list_max`, `key_claims_max`, `sync_wait_ms`,
`result_keep_secs`, the quota hook, today's `BODY_TIMEOUT`, per-address rate, queue and concurrency, `rpc_urls` and
`rpc_policy`, the `msig` this signer is a member of, the signing key by reference (a keystore path and the name of its
password variable, or an HSM handle; the key's kind and its other sources: VS-0014), the record store and the mailbox
adapters with the names (never the values) of their credentials, `poll_ms`, and what the signer keeps (VS-0027:
`keep_signing_keys`, `keep_pqz_keys`, `keep_kem_keys`, `keep_proofs`, `keep_keys_bytes`, `keep_proofs_bytes`, each
with a default). A request outside it is refused at
step 2 or 3. Nothing in it is a secret. **`poll_ms`** (controller call 2026-12-27; owner: no, the owner may override)
is the pause between two passes of a signer over one store, default 2,000: a pass lists the store's request rows once
and processes them (VS-0036), and the next pass of that store starts `poll_ms` after the last one ended. Each store
has its own loop, so a store that does not answer delays only its own rows, and nothing lists between two passes. A
direct request cannot be the trigger, since a client that uses only the mailbox makes none. The records' own work (the
outbox's outstanding destinations of VS-0034, the `pending` bound and the retention of VS-0023) runs in a pass of its
own at the same pause, with or without a mailbox.

## 6. Transport 1: direct

<a id="VS-0020"></a>**VS-0020 — Routes.**

| Route | Body → answer |
|---|---|
| `POST /v1/pqz-verify` | the request (VS-0001) → `200` the result (VS-0010) once the record is final within `sync_wait_ms` (default 2,000), its outcome inside; `202 {"status": "pending"}` (JSON, whatever the request's encoding) while its record is `pending`; a refusal at steps 1 to 4 (no record) as the error body |
| `GET /v1/pqz-verify/{requestId}` | → `202 {"status": "pending"}` (JSON) while `pending`; `200` the final record's result; `404 UNKNOWN_REQUEST` for an id never seen or past retention |
| `POST /v1/pqz-verdict` | the route BUILT, its authenticated form SPECIFIED; kept (owner R11-2): today's body `{token, chainId, op, statement, proof, pqzVerifierEpoch}` (JSON; `v` absent and taken as 1, and today's spellings of integers, JSON numbers (`p`, `keyVersion`) and `0x` hex quantities (`validUntilBlock` as today's `U256`), taken as their typed values at this route, so its `requestId` equals that of the same request on `/v1/pqz-verify`) plus `verifier`, `verdictValidUntil`, `expiresAt`, `subject` and the entry's authentication field as named fields, and for `verifyTransferAmount` `op.args.subjectRole` and `op.args.senderCounter` (VS-0003, VS-0007; `senderCounter` required for role 1, 0 or absent for roles 2 and 3), all required (else `BAD_REQUEST`, before any RPC; nothing filled from chain, the sender's counter included); steps 1 to 9 and the record as above; it waits for the final record and answers `{pqzVerdict, pqzVerdictSig}` in today's serialization (the built `Signed` object: its field names and scalar forms, `validUntil` a JSON number) or the error body, always in JSON whatever the record's encoding (owner 2026-12-01: the record holds named fields, JSON or ABI is presentation only, and the signature is over typed fields); a single signer only (an `msig` member, whose outcome is a part, answers `OP_NOT_SERVED`). For a token whose transactions may carry the hash alone it follows [VS-0081](#VS-0081) as the other routes do: the proof is held before the verdict is signed, and `kept` and, when it is false, `keptReason` are the last fields of its JSON, for such a token only. Its callers move to `/v1/pqz-verify` in the build round |
| `POST /v1/pqz-verdict/probe` | BUILT, unchanged |
| `GET /v1/keys` | optional (owner 2026-12-01): the keys this service can sign with |
| `GET /v1/pqz-link-proof/{token}/{linkKey}/{proofHash}` | → `200` the kept proof of a pool link; `404 UNKNOWN_LINK_PROOF` for none (VS-0027) |
| `GET /v1/pqz-keeping`, `GET /v1/pqz-kept-proof/{token}/{recordKey}/{proofHash}`, `POST /v1/pqz-kept-proof` | BUILT, UNAUDITED ([VS-0081](#VS-0081)): what is kept and for how long, unsigned; a kept proof by the state key of its record; the second hand-over |

A result is answered in its record's encoding (VS-0011). On `/v1/pqz-verify` a final record is `200`, its outcome
inside. A refusal before a record exists, and on the old route also a final `refused` record, is the error body
`{error, code, detail}` (VS-0007's `Refusal`), its status as today: `BODY_TOO_LARGE` 413, `BODY_TIMEOUT` 408,
`RATE_LIMITED` 429, `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `KEY_RECORD_FULL` 503,
`JSON_TOO_DEEP`, `BAD_REQUEST`, `UNKNOWN_ENTRY` 400, every other 422. **One name for an entry outside the map**
(2026-12-27): `UNKNOWN_ENTRY`, on every route and in both encodings, as the built route answers it; `BAD_REQUEST` is a
body that cannot be read.

<a id="VS-0021"></a>**VS-0021 — Fetch needs no authentication.** A record is fetched by `requestId`, also after `expiresAt`,
within its retention (D-V9).

<a id="VS-0022"></a>**VS-0022 — Idempotency.** A repeat is answered from the record (VS-0011), at any endpoint of the signer.

<a id="VS-0023"></a>**VS-0023 — Retention.** A record is kept from its creation; final, until
`max(verdictValidUntil, expiresAt) + result_keep_secs` (default 86,400; D-V9), then deleted. Acknowledged work always
completes, whatever the request's expiry. A record still `pending` at `max(verdictValidUntil, expiresAt)`, when no work on
it can still be useful (its creating endpoint never returned), is finalised `refused` `VERIFIER_FAULT` by any endpoint of
the signer, and its retention runs from there. The record store is durable (never memory alone).

<a id="VS-0024"></a>**VS-0024 — Bounds and the quota hook.** Today's bounds stay: the body read within `BODY_TIMEOUT` before a
queue place, a per-address rate, a bounded queue (`BUSY`), bounded verification concurrency. **Quota** is a hook,
`quota(subject, request, requestId) -> allow | refuse(code)`, called at most once per record, by the endpoint that created it
(step 5), with the `requestId` it computed so a counting hook can be idempotent across a crash (a record lost to a crash
before the call is finalised `VERIFIER_FAULT` with no call); a refusal's `code` is a name of at most 64 characters from
`A`–`Z`, `0`–`9` and `_`, and any other hook output finalises the record `VERIFIER_FAULT`; **default none** (always `allow`); no
figures here. A deployment's hook may check anything it wants (a per-subject count, a payment, freshness): the service does
not check freshness (VS-0018), so a per-subject count can be spent by whoever replays a landed op's `pqzAuth` from calldata.

<a id="VS-0025"></a>**VS-0025 — The verifier fee.** Paid on chain by the token from the statement's fee word (CTR-PQZ-0036); no
request carries a fee or a payment. The fee word is checked only as part of the statement rebuild (step 6), as the token
checks it (D-V3).

<a id="VS-0026"></a>**VS-0026 — Outside this spec.** Client side: anonymity spec [PQP-0097](2026-11-30-pqz-anonymity-sdk.md#PQP-0097).

<a id="VS-0027"></a>**VS-0027 — What a signer keeps: public keys and checked proofs** (owner 2026-12-28, which reverses
"`link_keep`, off by default" of 2026-12-27; BUILT, UNAUDITED: the plan's Tasks 21 to 25, `d4eee3374`, `3fd6d1e3a`,
`d6b453cfd`, `bab2b210b`, `b5d977364`, `src/kept.rs`; tests `lean_keep.rs`, `lean_link_store.rs`. As built beside the
text below: every kept key's id ends with the chain's uid, since a scoped key's proof is over a message that names the
chain and another chain under the same addresses may give the same record; a kept PQZ key's id also holds whether a
majority or one node gave the reads it passed by, its record's pointer and `pqzPopHash`, so a version stored again
stands beside the first and a key that passed under one policy is no hit under the other; a lookup waits at most 1 s
for the store and is then a miss; an item of an entry other than the link holds the operation as the request has it (its `binding` with it); no route reaches the registry's own key).

**The rule** (owner 2026-12-28). By default a signer keeps, durably or as a cache, for the UAs it serves:

1. the UA and its public signing key;
2. the UA's public PQZ encryption key;
3. the proofs it checked;
4. the UA's public KEM key.

The operator may switch each of the four off. A signer may lose or drop anything it keeps, and nothing in a contract or
in a client relies on any of it (owner 2026-12-27, which stands): what is kept, and whether it is lost, is the
operator's own matter, and none is a normal answer wherever an item is asked for. A proof, and only a proof, may live
outside state ([ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)); a key that is kept here is a copy of what state
holds.

**How the rule is carried out: controller calls** (2026-12-28; owner: no, the owner may override each).

- **Public data only.** A kept key is a public key; no secret key, seed, opening or password is kept, read or asked for.
  Nothing kept is decrypted and nothing kept opens a ciphertext ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md),
  VS-0060, VS-0062). A kept proof is the proof of a request whose arguments go on chain whole.
- **A UA the signer serves** is a UA that a request whose record became final `ok` (a member: its part) names openly:
  the request's `subject`, and every UA whose PQZ key step 7 checked for it, which are the UAs the statement's header
  names and the UAs the token's own records name at the pinned block. Where the sentences of this point differ, this
  one decides, as the code has it (2026-12-29): every UA whose PQZ key step 7 checked is served, a pool request's
  included. A UA is never guessed. A pool request does not
  name its recipient: no envelope, ciphertext, payment reference or KEM version of a request is read to find a UA, and a
  pool request serves a UA only where its own `subject` field, or a record of the token that step 4 or step 7 reads at
  the pinned block, names it.
- **No kept item joins a request and a UA.** A kept key holds no `requestId`, no entry, no proof hash and nothing else
  of the request that named its UA; a kept proof holds no subject and no UA beyond those its call's arguments spell.
  Keys and proofs are counted and dropped in two orders of their own, so the place of an item of one tells nothing of an
  item of the other. That holds for the rows; the two tables share one SQLite file, whose page order is not hidden
  from whoever reads the file, the operator. The operator sees a whole request while it serves it (VS-0062); this point is about what stays at
  rest.
- **What is kept never decides.** Which version of a key is current, whether a key is proven, whose it is, a token's
  scope, the subject's authentication and the statement are read from the chain at the pinned block as before (VS-0018).
  The store only supplies the fact that bytes in hand were checked once, and those bytes are named by a hash computed
  from the bytes in hand, never from the item. A fault of the store, a missing item, a dropped item or a wrong item
  changes no verdict and delays none.

| Kept | The item | Its key | Where its bytes come from | What a hit spares |
|---|---|---|---|---|
| signing key (1) | the UA's kind and the key the registry stores for it | `(UA, registry, keccak256(key))` | `kindOf(ua)` and `keyOf(ua)`, read for keeping (below); a kind that stores no key (`keyOf` empty) has no item | nothing: the subject's authentication is the registry's own `requireAuthorized` on every request (step 4), which no kept key replaces |
| PQZ encryption key (2) | the key's bytes (`PK_BYTES`), the pointer and the `pqzPopHash` of its record as read when it passed CTR-PQZ-0030 | `(UA, scope, version, pqzKeyHash)`; the scope is the token, zero for the shared record, or the registry for the registry's own key | the bytes step 7 already holds, from the statement or from its own read at the pinned block; no read is added | the reads and the check named below, never the read of the version's record |
| checked proof (3) | chain id, token, entry, the call's named arguments, the proof | `(token, the state key of the record that names the proof's hash or zero, proofHash)` | the request | no read and no check (the answer cache of a proof check is VS-0011's and is not this store) |
| KEM key (4) | scheme and key of one stored version | `(UA, registry, family or none, version, the record's hash)` | `kemKeyOf(ua)`, and `paymentKemLatest` with `paymentKemAt` for the PQZ pool's family, read for keeping (below) | nothing: a KEM key takes no part in a proof or in its check |

- **The KEM key speeds up no check.** A payer seals the delivery record of a payment to the payee's KEM key, and a
  reader of state opens it with the matching secret key, which a verifier never holds. No statement names a KEM key and
  no step of VS-0018 reads one for a verdict, so keeping it makes no request faster. The kept records are the registry's
  KEM record of the highest stored version and, where the release lists the PQZ pool's payment family
  (`paymentKemFamilies`, family 2), the payment record of that family published last; the Zether pool's family is not
  this service's. The hash in the key is the word the registry's own rule gives: `kemRecordHash(ua, version, kem)` for
  the registry's record, `kemPkHash` of `paymentKemAt` for a payment record.
- **Older versions stay.** An item is never overwritten: another version of a UA's key, or another key at the same
  version in another scope, is another item beside the first.
- **What a hit of a kept PQZ key spares, and the one read it never spares.** A kept item records a fact about bytes: a
  valid proof of possession of exactly this key, for this UA, scope and version, was seen. It does not say that the
  chain at the pinned block holds this key at this version: an item on disk outlives a reorganisation and a test chain
  that was reset. Read in the code, for every kind of key (a token's scoped key, the shared record, the registry's own
  key, a payment's auditor copy of a past epoch, the kept route): nothing else that is read at the pinned block says so.
  `keyOwner` passes with zero and names no version; the current version is a number; the statement view, which runs on
  the lean routes and on the kept route alike, is the token's word on the bytes and not the registry's word on a
  version. Only the read of the version's record says it, and where the service fetches a key the statement does not
  carry, that same read is the one that fetched it. **So the record of the version (`pqzScopedKeyAt`, `pqzKeyAt`) is
  read on every request, under either policy, for every kind of key.** A hit is an item under exactly the `(UA, scope,
  version, pqzKeyHash)` of the key in hand **whose record at the pinned block gives a non-zero pointer and the same
  pointer and `pqzPopHash` as the item holds**; the proof-of-possession hash commits to the proof that was checked,
  which verifies for one key only. The pointer's code is not read on a hit, so a chain whose record gives the same
  pointer and the same hash over other key bytes is not told apart by this read; there the token's statement view of
  step 6, which builds from the stored bytes, still refuses a statement that names the kept key. A record that is
  absent, or that gives another pointer or another hash, is no hit, and the request goes through every read and check as
  without an item, to the same refusal (`KEY_NOT_STORED`, `KEY_MISMATCH`, `POP_NOT_STORED`, `POP_HASH`, `POP_INVALID`).
  Under `rpc_policy` `failover` a hit spares, for that key: the read of its pointer's code, the read of its proof of
  possession (`pqzScopedPopOf`, `pqzPopOf`), the reads that build the proof's message (`pqzKeySigOf`, `kindOf`,
  `registrationOf`, the digest views, `uaMessage`) and the R_REG check itself. **Never spared, under either policy:**
  the version's record; `keyOwner(pqzKeyHash)` at the pinned block with its refusal `KEY_OWNED_ELSEWHERE`; the
  claim-or-compare of VS-0011; the reads that say which key the statement must name (the token's statement view of step
  6, the current version, the auditor's epoch); the token and its scope (step 3); the subject and its authentication
  (step 4). **Under `strict_majority` a hit spares no read on the lean routes:** every node's reads are compared whole,
  so a hit in the middle of them would leave some out; only the R_REG check itself is spared, on the kept route too.
  The gap of the first build (a hit from memory returned before the record was read) is closed with the plan's Task
  23: the memory and the kept item are both keyed on the record as read at the pinned block. An item is never
  overwritten, so after a chain reset at the same uid with another pointer the check runs again at each restart. An item is
  kept for a key that passed and, on the lean routes, was claimed (VS-0011); dropping an item drops no claim and costs
  the spared reads and one check on the next request. With `keep_pqz_keys` off the fact is held in memory alone, under
  the same rule.
- **Reads made only to keep** (the signing key and the KEM key; nothing else needs one). Once a record is final `ok`,
  for each UA the request served, the signer reads the views of the table at the request's pinned block, named by its
  hash, under the configured `rpc_policy` and never mixing nodes within one UA's reads; under `strict_majority` an item
  is kept only where a strict majority gave the same bytes. No answer, fetch, result row or other request waits for such
  a read; one that fails keeps nothing and is not repeated for that request. **When they are made again:** an endpoint
  reads a served UA's views if it has not read them since it started or in the last 24 hours. That time is held in the
  endpoint's memory only, never in the store, and there is no setting for it; the memory is bounded, and a UA that fell
  out of it is read again, so the bound costs reads and never skips one. A key or a version the registry holds that is
  not kept yet becomes another item beside the old one; bytes that are kept already write nothing. An item says "the
  registry held this for the UA at a block this signer pinned", never "this is its current key".
- **Proofs: which, and by which key.** One item for each request whose record became final `ok` and whose entry is not
  the disclosure: the chain id, the token, the entry, the call's named arguments and the proof. No authentication field,
  subject, `requestId`, verdict, network address or time is in it. **The disclosure (`verifyTransferAmount`) is never
  kept:** its request holds a plain amount and never lands (VS-0030, VS-0062).

| Entry | The word of state that names the proof's hash | Kept under | Served |
|---|---|---|---|
| `mtxPoolLink` | `proofHash` of the link's record, which an `OFFCHAIN` token writes when the link lands ([PFS-0031](2026-12-27-payment-from-state.md#PFS-0031)) | `(token, linkKey, proofHash)`, `linkKey` the state key of the link's record as the token computes it from the nullifier | by the route below |
| every other entry of VS-0003 but the disclosure | none: no contract keeps a word of the proof; its hash stands only in the landed call (the proof itself, the verdict, `PqzAuth.proofHash`), which is calldata | `(token, zero, proofHash)` | by no route: nobody can name such an item from state, and whoever holds the calldata holds the proof. Once every proof landing writes its hash to state ([CTR-PQZ-0083](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0083), SPECIFIED), state names it on every token and a route serves it by `(token, the record's state key, proofHash)` ([VS-0081](#VS-0081), BUILT, UNAUDITED) |

- **The route of a kept link proof stays as built:** `GET /v1/pqz-link-proof/{token}/{linkKey}/{proofHash}`. `200` the
  item, `abi.encode` of `PqzPoolLinkProofWire(uint256 chainId,address token,PqzPoolLinkOpen l,PqzPoolLink link,bytes
  proof)`, the arguments of `mtxPoolLink` by their names (VS-0007's rules); `404 UNKNOWN_LINK_PROOF` for none:
  `keep_proofs` off, the item never kept, dropped or lost. None is a normal answer. No authentication (VS-0021); the
  route is rate limited as the other routes (VS-0024), reads no chain, checks no proof and signs nothing. The form of an
  item that no route serves is no wire and is pinned nowhere.
- **No route serves a kept key.** A key's bytes prove nothing to a reader until it has read state itself: which version
  is current, and the hash or the owner the registry gives for the bytes; with those reads made, the bytes come from the
  same node. No reader of such a route is named in any spec. And asking a verifier for a recipient's key right before a
  pool payment would tell the verifier, and whoever sees its traffic, who is about to be paid, which the pool hides.
  Kept keys are for the signer's own check (the PQZ key) and the operator's own copy (the signing key, the KEM key).
- **Settings, each with a default, none required:** `keep_signing_keys`, `keep_pqz_keys`, `keep_kem_keys` and
  `keep_proofs`, each on by default; `keep_keys_bytes`, default 268,435,456 (256 MiB), the most bytes of all kept keys
  together; `keep_proofs_bytes`, default 4,294,967,296 (4 GiB), the most bytes of all kept proofs together. A service
  that named none of them starts and keeps. The settings `link_keep`, `link_keep_bytes` and `link_keep_secs` are gone,
  and a configuration that names one does not start, as for any unknown name (nothing is live with value, so nothing is
  migrated). There is no age bound any more: an item holds no time, and the oldest item leaves when room is needed.
- **The defaults, by arithmetic** (no measurement). A proof is at most `MAX_PROOF_PQZL` = 98,304 B for a debit's lattice
  proof at every set, and `MAX_PROOF_PQZH` = 327,680 B for the other proof system and for a pool proof at the three sets
  that have a pool. An item's arguments are taken as at most 99,456 B, the longest debit statement (a split transfer); a
  pool call's arguments are bounded by VS-0005's body bound and are not computed here. So an item is taken as at most
  327,680 + 99,456 + 4,096 = 431,232 B, and one with a lattice proof as 98,304 + 99,456 + 4,096 = 201,856 B. 4 GiB holds
  at least 9,959 of the first and 21,277 of the second. For keys: a PQZ key is 16,384 B (`PK_BYTES`), a KEM record 1,601
  B, a signing key taken as 2,592 B (an ML-DSA-87 key); a UA with one PQZ key, two KEM records and a signing key is
  16,384 + 2 · 1,601 + 2,592 = 22,178 B, and 256 MiB holds 12,103 such UAs. A UA with keys in several scopes or versions
  takes one PQZ item more for each.
- **Bounds.** The kept items stand in the record store's file (VS-0011), in tables of their own, and each bound counts
  its items' own bytes. They never crowd out a record, a key claim, a result row or an outstanding destination: none of
  those is counted in either bound, and none is ever dropped, refused or delayed for a kept item. **A full store drops
  its oldest items**, in the order they were kept, until the new one fits; an item larger than its whole bound is not
  kept. Two endpoints of one signer count the room in the statement that inserts, so they never both take the last of
  it.
- **Stated** where the operator publishes its endpoints (VS-0065): which of the four are on, nothing more. No backup, no
  warning, no guarantee.
- **A reader trusts no item:** it verifies a fetched link proof against words of current state before it uses its own
  key, so a wrong item, another link's or none costs availability only (CTR-PQZ-0081). **VS-0023 is unchanged** for
  every record, result and row; an item is a copy held apart.
- *Build tests (with VS-0080's).* Proofs: an `ok` record of every entry but the disclosure leaves one item with the
  request's arguments and proof byte for byte; a `refused` one, a disclosure's, and any with `keep_proofs` off leave
  none; a link's item is fetched by its key and another entry's item is not served by the link's route; two valid
  requests of one link with different proofs are both kept, each under its hash; a full store drops its oldest item and
  keeps the new one, and no record, claim or verdict differs; no item holds the request's authentication, subject or
  `requestId` (scanned in the stored bytes); a fetch makes no RPC call, no proof check and no signature (counted) and is
  `RATE_LIMITED` above the rate. PQZ keys: after a restart a request naming a kept key makes, under `failover`, the read
  of the version's record and none of the spared reads and no R_REG check (counted) and the same verdict; under
  `strict_majority` it makes every read and no R_REG check; in both `keyOwner` is read and a key another UA owns is
  refused although an item is kept; **an item is kept and the record at the pinned block is absent, or gives another
  pointer, or another `pqzPopHash`: each is refused by the code the same request gets without an item, for a scoped key,
  the shared record, the registry's own key, an auditor's copy and on the kept route, from the kept item and from memory
  alike**; an item whose bytes differ from the key in hand is no hit; a dropped item brings the reads and the check back
  and drops no claim; `KEY_RECORD_FULL` stands with room left for kept keys, and a full key bound refuses no key.
  Signing and KEM keys: one item for the subject and for each UA of step 7, under the hash the table names; the views
  are read again by an endpoint that has not read them since it started or for 24 hours (the test's clock), and not
  before; a rotated KEM key or a new version leaves a second item beside the first, unchanged bytes leave the store's
  bytes as they were, and no time stands in a stored item (scanned); a request refused before its record is final keeps
  nothing; a node that fails the keeping read leaves the verdict and its answer time as they are (the answer is given
  before the read ends); a pool request keeps no item naming a UA that neither its `subject` nor a token record of steps
  4 and 7 names, and no kept key holds a `requestId` or a proof hash (scanned). Settings: a configuration naming none of
  the six starts and keeps all four; each switch off keeps none of its kind and changes nothing else; a configuration
  naming `link_keep` does not start.

## 7. Transport 2: a mailbox

<a id="VS-0030"></a>**VS-0030 — The mailbox is an option.** A store keeps request rows and result rows until they
expire and lists request rows by verifier: no ledger, no ordering, no authority. Deployments and clients each choose
stores, or none. Core code names no backend; Cloudflare, Supabase, Arweave or any other is an adapter of VS-0036. **A
store may be public** (owner 2026-12-03; BUILT, UNAUDITED): any party may read and list request rows (`listRequests`,
`getRequest`) and read result rows (`getResult(writer, requestId)`: a carrier knows the writer, the token's verifier,
and recomputes the id from the row); credentials on a public store restrict deletes and the writes of results only;
putting a request takes none (VS-0036). Nothing in a row is secret; a request row holds an operation's authentication,
and what that exposes is stated once, in [CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md)'s Change of 2026-12-03. The
service's duties do not change with a store's visibility: it verifies and signs exactly as for a direct request
(VS-0018), and trusts nothing a store says. **No disclosure in a mailbox** (owner 2026-12-03): a signer skips a
request row whose `op.entry` is `verifyTransferAmount`, as a row it cannot decode: no record, no work, no result row;
a single verifier may delete it (VS-0036). A disclosure is served on the direct transport only, and its record's only
destination is the direct answer (VS-0031).

<a id="VS-0031"></a>**VS-0031 — Where a writer publishes.** Each admitted copy of a request (the first, or a repeat) names one
destination: the direct answer, or the store it was read from. The destination is added to the
record durably when the copy is admitted; once the record is final, a result row is published to every store destination
(VS-0034). A refusal before the record exists is never published.

<a id="VS-0032"></a>**VS-0032 — The request row.** `{v, verifier, expiresAt, request}` (VS-0007's `RequestRowWire`), in one encoding: the
request (VS-0001) nested by its named fields, its `verifier` and `expiresAt` copied so a store can list and expire it. Its id is
`rowId = keccak256` of the row's bytes as put. One row serves every member of an `msig` verifier. Its `v` is 1; a reader skips a row of
another outer version, as a row it cannot decode.
**`signedForm`, optional** (controller call, the owner may override; BUILT, UNAUDITED: `lean_wire.rs`,
`lean_mailbox.rs`): a request row whose entry
authenticates by `pqzAuth` and whose request is of the signed form may carry `signedForm: {envelope, auth}`, the
`UAEnvelope` and its `UASig` (`MetaTxLib.UAEnvelope`'s eight fields by name; in JSON the four `uint256` fields decimal
strings, `mode` a number). It is absent in JSON and all zero in ABI on every other row; a row that is not canonical in
this is one a reader cannot decode, and is skipped. It is outside `request`, so outside `requestId` (VS-0002), and inside
`rowId`. **The service uses nothing of it**: it decodes it within the row's bounds (VS-0005) as part of the typed row,
checks nothing in it and binds no result to it. **The envelope of a signed form put on a store signs the empty
`accHint`**: the envelope's signature covers the hint's hash, so the hint is a signed field, and the row carries none
because there is none to carry. The rest of the signed operation is in `request` (`op.entry`, `op.args` with its
`ownTag` and `keyVersion`, `proof`, `pqzAuth`).

<a id="VS-0033"></a>**VS-0033** — dropped in the lean rewrite (2026-12-01), see history (padding buckets).

<a id="VS-0034"></a>**VS-0034 — The result row.** `{v, requestId, writer, expiresAt, result}` (VS-0007's `ResultRowWire`), `v` 1 (a reader
skips a row of another outer version), keyed
by `(writer, requestId)`, in the record's encoding (VS-0011), `result` VS-0010's object nested by its named fields, at most 64 KiB measured in the record's encoding (D-V7; the same bound on `/v1/pqz-verify`; the old route's JSON
projection of a record an ABI copy created may exceed it and is answered whole, VS-0020), `expiresAt` the record's retention end (VS-0023) rounded up to the hour. A reader trusts only a verdict or a part
whose signature it checks; a refusal row is a hint. **Outbox:** the writer commits the final outcome to its record store
first, then publishes one row per store destination of the record (VS-0031), create-if-absent, marking each destination done
in the record store; after a restart it resumes every outstanding destination in the background, and an unavailable store
delays only its own rows, never admission or the direct transport.

<a id="VS-0035"></a>**VS-0035** — dropped (owner 2026-12-01: no encryption), see history (envelopes that do not open).

<a id="VS-0036"></a>**VS-0036 — The store interface.** One interface, every backend an adapter:

```text
putRequest(row) -> ok | refused     id = rowId; anyone may put
listRequests(verifier) -> [(rowId, expiresAt)]
getRequest(rowId) -> row?
deleteRequest(rowId)
putResult(row) -> ok | refused      id = (writer, requestId); create-if-absent
getResult(writer, requestId) -> [row]
deleteResult(writer, requestId)
```

**What an adapter guarantees:** it keeps the bytes it was given with their content type; it reads a row within a byte
bound before parsing it (a request row within VS-0005's row bound, a result row 64 KiB + 1 KiB; its JSON depth, every
container counted and the row's own object among them, at most 7 for a request row, which is VS-0005's five below
the request object, the request and the row, and at most 6 for a result row)
and refuses a row past its `expiresAt`, and a request row whose `expiresAt` is further ahead than `request_max_secs`
(the store's configured window, at or above the deployment's), never listing one; it never returns a row past its
`expiresAt` and deletes it after, where the backend can delete (a backend that cannot is permanent, and says so in its
configuration); where it has credentials, only a signer of the verifier deletes its request rows and only the writer
puts and deletes its result rows (create-if-absent); **reading and listing take no credential** (controller call
2026-12-27; owner: no, the owner may override): nothing in a row is secret (VS-0030), and a rule that only some may
list would rest on the store's word, which no client and no signer can check, so every party treats every row as
public on every store; an operator may keep its store off the public network, and nobody relies on that;
**`putRequest` is the one write without a credential, by name:** a client the store's operator never met must be able
to leave a request, so what bounds a stranger's writes is the row's byte bound, the window on its `expiresAt` and
`list_max` rows a listing, never an identity; a credential belongs to an adapter's handle, not to a call; a backend
that cannot authenticate writers keeps every row put under a key and `getResult` returns them as a collection reply
(below), so junk rows under a key can hide the writer's row until it expires, as a withholding store can; the direct
fetch is unaffected. It may withhold, delay or drop. Every reader bounds what it fetches by the same sizes and
VS-0005, and trusts only what verifies. **A collection reply** (`listRequests`, a multi-row `getResult`) is read
incrementally, one element at a time within its own bound, at most `list_max` elements per call (configuration), its
bytes, framing and whitespace included, counted against `list_max` times the element bound plus 1 KiB (a
`listRequests` element, `(rowId, expiresAt)`, at most 160 B; a `getResult` element a result row's bound, or for an
ABI row twice that and 4 B, the bound a `getResult` reply is counted with). **Every row under the key has a form in a multi-row `getResult`** (controller call
2026-12-28; owner: no, the owner may override; BUILT in `scaas-rpc`, `f440519ea`): the reply is a JSON array, and an element is the row
itself where the row is JSON (an object, its bytes as put) and a JSON string where the row is ABI, `0x` and the
row's bytes in lowercase hex, nothing else in the string. A reader tells the two by the element's first byte, decodes
a string within the ABI row's bound and reads the result as VS-0034 has it, in either encoding; an element that is
neither, or a string that is not that hex, is skipped as a row it cannot decode. An adapter leaves no row out for
its encoding: a row is absent from a reply only where it has expired, was deleted, or lies beyond `list_max`, so a
reply with no row a reader can verify means "nothing yet" as it does on a store that withholds (the direct
transport is unaffected), never "the writer published in the other encoding". The string is the carriage of one
stored document of another content type, kept with its bytes as the adapter must keep them; it is no field of a
row, and inside a row nothing is carried as bytes (VS-0007). A single-row reply is that row as put, with its
content type. Any backend that returns the bytes and the content type it was given can serve this: no second call
and no row id of a result. Not taken: a reply that names the rows it left out and a call to fetch each (a new call
and an id for a result row, and two requests where one serves). Rows beyond
`list_max` wait for earlier ones to expire or be deleted, and the direct transport is unaffected. A signer processes a row
once per store while its mark on `(store, rowId)` is live, the mark kept until the earlier of the row's `expiresAt`
and the mark's creation plus `request_max_secs` (a row whose `expiresAt` lies beyond that window fails VS-0004 anyway)
(a byte-identical row in a second store is a repeat that adds that store as a destination, VS-0031); it deletes a
processed row only when the request's `verifier` is itself, never a row of an `msig` verifier, which serves every
member until it expires; a single verifier may also delete a listed row naming it that it skipped or refused.

<a id="VS-0037"></a>**VS-0037** — dropped in the lean rewrite (2026-12-01), see history (credentials per row; now one sentence of VS-0036).

<a id="VS-0038"></a>**VS-0038** — dropped in the lean rewrite (2026-12-01), see history (poll budgets, cursors, seen-id caps).

<a id="VS-0039"></a>**VS-0039** — dropped in the lean rewrite (2026-12-01), see history (expiry and retention per backend; now VS-0036).

<a id="VS-0040"></a>**VS-0040** — dropped in the lean rewrite (2026-12-01), see history (backends table).

<a id="VS-0041"></a>**VS-0041** — dropped in the lean rewrite (2026-12-01), see history (what a store sees; now VS-0062).

<a id="VS-0042"></a>**VS-0042** — dropped in the lean rewrite (2026-12-01), see history (the `http` mailbox API).

<a id="VS-0043"></a>**VS-0043** — dropped in the lean rewrite (2026-12-01), see history (the Cloudflare adapter).

<a id="VS-0044"></a>**VS-0044** — dropped in the lean rewrite (2026-12-01), see history (rows on Arweave).

## 8. `msig` verifiers

<a id="VS-0050"></a>**VS-0050 — Each member is a single verifier.** For an `msig` verifier (one level, CTR-PQZ-0028) each member
asked gets the same request, direct at its endpoints or through one mailbox row naming the `msig` verifier (VS-0032) (a mailbox row
never for a disclosure, VS-0030), and runs
§5 on its own: its own RPC list, record store and records. **Threshold rule** (R25-1): the uniqueness of a key the chain
does not index rests on each member's own claims (VS-0018 step 7), so an `msig` verifier serving such keys uses a threshold
above half the total weight of its enabled, accepted members: any two quorums then share a member, whose claim refuses the
second UA. Below that, two disjoint quorums can each approve one such key for a different UA, and the token accepts both.
**Accepted risk** (owner 2026-12-01): an `msig` verifier is as safe as its honest majority; a colluding majority, or a common
member that equivocates, is a single verifier cheating, and the verifier is the party the token's issuer chose to trust. The
threshold rule does not survive a verifier transfer (CTR-PQZ-0028): the new verifier's members hold none of the old claims.

<a id="VS-0051"></a>**VS-0051 — A member's part.** It signs as the registry's `msig` arm verifies a member: over
`md = memberDigest(verifier, uaMessage(MSIG, PURPOSE_PQZ_VERDICT, verdictDigest))` under `PURPOSE_MEMBER` (a derived member:
its kind's message; a native member: `UAAuth(member, PURPOSE_MEMBER, md)` in the domain of the registry that holds the
`msig`, which for an `msig` of generation 1 checked through generation 2 (CTR-UA-0060's forwarding) is generation 1's), `verdictDigest` the
`PqzVerdict` digest in the token's domain; the result is `part: {index, members: [], sig}`. It signs nothing else. The client
assembles k parts (client side: pool spec PQP-0099).

<a id="VS-0052"></a>**VS-0052 — Outside this spec.** Client side: anonymity spec [PQP-0099](2026-11-30-pqz-anonymity-sdk.md#PQP-0099).

<a id="VS-0053"></a>**VS-0053 — Outside this spec.** Client side: anonymity spec [PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100).

<a id="VS-0054"></a>**VS-0054 — Member keys.** A member's signing key does not rotate in place: a new key is a new member through
`updateMsig` ([CTR-UA-0044](../../contracts/accounts.md#CTR-UA-0044)), which changes the token's frozen `pqzVerifierShape`, and
the token refuses every `OFFCHAIN` check until the verifier is re-assigned through the notice period; a **fixed** verifier
cannot be re-assigned, so its token stays frozen for ever (owner Q5: kept). Operators plan member changes as verifier
transfers.

<a id="VS-0055"></a>**VS-0055 — Parts in a mailbox.** Each member publishes its own result rows under `(member, requestId)`
(VS-0034); no member needs another online.

## 9. Security

<a id="VS-0060"></a>**9.1 Custody.** The verdict signing key of every signer lives in its own infrastructure (an HSM
where possible), never in a store, a store function, a Worker or an edge function. A store holds no key; its
credentials only admit the deletes and the result writes of VS-0036: reading and listing need none, and neither does
putting a request. A relayer never signs a verdict; its one request signature is a `poolNoteOut`'s `requestSig`.

<a id="VS-0061"></a>**9.2 Denial of service.** Before any RPC a verifier spends one bounded body read and the field checks;
then one pinned block, the token check, the subject reads and one `requireAuthorized`. A record needs a valid
authentication. With no freshness check a holder of a landed op's authorization (calldata is public) can open records for it,
one per distinct content: bounded by the expiry windows, the per-address rate, the queue and the quota hook; the proof check
is reused by `(proofSystemId, op byte, statementHash, proofHash)`, so such records cost chain reads, not proof checks. A store flood
costs the store's rate limit; a verifier whose store is flooded is still reached direct.

<a id="VS-0062"></a>**9.3 Privacy.** Requests and results are plain (owner 2026-12-01). Everything a debit's or a pool op's request carries goes on chain
with its call data. A disclosure's does not: `verifyTransferAmount` is a view, nothing of it is recorded, and its
`amount` is a cleartext field of the request, of the statement and of the call. So a disclosure request goes on no
store (owner 2026-12-03, VS-0030) and is seen by the verifier asked, its RPC nodes and a TLS terminator only. The
verifier, its RPC nodes, a store holding a request row (never a disclosure's) and a TLS terminator see the whole request (statement, proof,
`op.args`, the authentication) and its timing before inclusion; whoever fetches a result by `requestId` sees the outcome:
the verdict's fields (the statement and proof by their hashes) and signature, or a refusal's code, which never reaches the
chain. **Whoever holds a request with
`pqzAuth` and the form's authentication can land the op** once it has a verdict (a direct form: the request itself; a
signed form: the request's `signedForm` envelope and signature too, VS-0032, which a request may omit: without them a
holder of the request and a verdict cannot submit it; with an envelope that names a relayer,
`MODE_RESTRICT_RELAYER`, only that relayer can) (a member or anyone else by sending it to the other members and assembling k
parts; C16): the effect is the op the holder signed (T27), so this is information. **What stays at rest** beyond the records is VS-0027's: public keys and checked proofs, never a disclosure's request,
and no item that joins a request and a UA. **ARCH-POS-0013 holds:** the verifier holds
no PQZ or Zether key and decrypts nothing.

**What the verifier learns, by operation** (2026-12-29; SPECIFIED as the text the clients show, [CLI-TUI-0035](../../decisions/CLI-TUI-0035.md)
point 7; each row read against the entry's own struct in `PqzPoolTypes.sol` and VS-0003's map, not from a run). The
verifier, its RPC nodes, a TLS terminator and a store that holds the request row see the whole request before
inclusion, with the time and the network address it came from. "Later public" is what the landed call shows to
everyone.

| Operation | The UA that asks (VS-0003) | Named in the clear | Hidden from the verifier too | Learned beyond the landed call |
|---|---|---|---|---|
| plain transfer, taxed payment | the sender | the sender, the receivers, the tax's parties, terms and `payId`, the auditor, the fee; later public | the amounts | the operation before it lands, and one that never lands |
| burn, unwrap, refresh | the sender | the sender, the recipient, the public amount (a refresh: none); later public | the remaining balance | the same |
| public deposit | nobody: it has no proof and no request | | | nothing |
| roll-over (the public one, and the holder-signed one of an opening token) | nobody: it has no proof, no request and no verdict (no row in VS-0003) | | | nothing |
| hidden deposit, step 1 | the depositor | the depositor, the commitment, the delivery; later public | the amount, the note | the same as the first row |
| hidden deposit, step 2 | the depositor | the deposit's number and the leaf; later public | the amount, the note | the same |
| public withdraw | the relayer, or the recipient | the recipient, the amount, the nullifier, `relayer`, `feeRecipient`, the fees, the root and the association root, the change leaf, the memo word, the delivery, the link's commitment; later public | which deposit the note came from, the change's value | the same; and the address may join it to a deposit (below) |
| step A | the relayer, or the recipient | as the public withdraw, with the commitment `cw` and its memo word in place of the amount, and `feeB`; later public | the amount; which deposit; the change's value | the same |
| step B | the relayer, or the recipient of the step-A record | the nullifier, the recipient's key version, `relayer`, `feeRecipient`, the payout's ciphertexts and, on an opening token, its sealed openings; later public | the amount | the same |
| taxed pool payment | the relayer, or the recipient of the step-A record | the nullifier, `relayer`, `feeRecipient`, the tax account, the fee payee, the key versions, the class, the rule's words and `payId`, which joins the payment to its invoice, the legs' ciphertexts, the envelopes or the sealed reference; later public | the amounts | the same |
| link | the relayer, or the recipient the link pays | the nullifier, the link's hash, `relayer`, `feeRecipient`, the auditor's ciphertext; later public | what the ciphertext holds | the same |
| ragequit | the depositor | the depositor, the deposit's number, the leaf's index, the nullifier, the payout's kind, the key version and, where it is public, the amount, where it is hidden its ciphertexts and on an opening token its sealed openings; later public | the value of a hidden payout | the same |
| disclosure (`verifyTransferAmount`) | by `subjectRole`: the sender, the leg's receiver or the entry's auditor | the entry, the leg and **the amount** | | **everything: a disclosure never lands**, so the verifier, its RPC nodes and a TLS terminator, and nobody else, learn the amount |

**One network address can join a deposit and a spend.** Which deposit a note came from is hidden in the request's
bytes only. A depositor sends step 1 and step 2 under its own UA from its device; if the same device later sends the
request of a spend of that note, the one address joins the two, whatever the proof hides. Nothing new is built
against it; what exists: a relayer asks in the spender's place (the request's subject is then the relayer), or the
request goes by a store, which the verifier reads without learning who put the row, while the store's operator sees
the address instead. A client's review of a spend says which of the three holds for it. In every row the verifier
holds no key that opens a ciphertext and decrypts nothing ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).

**"Hidden" on a token of its own key without the opening.** There the column "hidden from the verifier too" holds
only while the verifier has not recovered the holder's key of that token: a dishonest or compromised verifier can
recover it from the holder's public reactions, and then reads that holder's amounts on that token
([CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037); the exposure the holder accepts per token,
[PQP-0142](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142)). A client that shows a row of this table for such a token
shows this condition with it, and never "hidden" alone beside the acceptance. On a token with the opening and on a
`PRECOMPILE` token the column holds as written.

<a id="VS-0063"></a>**9.4 Replay.** A verdict binds the token and chain in its domain, `statementHash` (the op, the parties, and for a
debit or a pool op its `validUntilBlock`; a disclosure statement has none, its time limit is the verdict's `validUntil`) and
`proofHash`; it is useless on another chain, token or statement, and the token refuses a stale one. A
replayed request is answered from its record.

<a id="VS-0064"></a>**9.5 Re-signing is harmless.** Two verdicts over one statement let nothing new happen: a state-changing op
lands once (`sendCounter`, `validUntilBlock`, the pool's consumed state), checked by the token. A disclosure verdict answers
`verifyTransferAmount`, a view that records nothing, for its bound statement and proof as often as asked while it is valid.

<a id="VS-0065"></a>**9.6 Availability.** Lists of endpoints and stores (client configuration, or the operator's published
list), lists of RPC nodes everywhere (ARCH-POS-0015); a member offline costs nothing while the others reach the threshold. A
store or transport withholds or delays, never forges a verdict (CTR-PQZ-0081).

<a id="VS-0081"></a>**VS-0081 — A token whose transactions may carry the proof's hash alone
([CTR-PQZ-0082](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0082), owner 2026-12-30).** BUILT in `scaas-pqz-verifier`, UNAUDITED. The routes, the answer's two fields and the alphabet of
`keptReason`, the state keys, the named block of a hand-over, the hourly log line, the finality setting, the old
route's part and what uses an hourly try are controller calls of 2027-01-02 (owner: no, the owner may override). A request is the same for a `PROOF` and a `HASH` token: it carries the whole proof, and the service checks it
as VS-0018 says. Three things are added for a `HASH` token, read from `pqzProofCarry()` at the pinned block. A transaction of such a
token may still carry the proof (the second ruling of 2026-12-30); the service cannot know at signing whether it
will, and need not keep what the chain carries, but by default it keeps every checked proof all the same (owner
2026-12-28).

1. **The proof is held before the verdict is signed.** The service signs only over a proof it has in hand and has
   verified; it never signs over a hash it was given. Where `keep_proofs` is on, the kept item is committed to the
   store before the record becomes final `ok`, so no verdict of a `HASH` token is published whose proof the service
   meant to keep and has not stored. The old route `POST /v1/pqz-verdict` follows the same rule: it reads the
   token's setting, holds the proof before it signs, and ends its JSON with `kept` and, when it is false,
   `keptReason`, for a `HASH` token only; its answer for a `PROOF` token stays byte for byte.
2. **What it keeps and for how long is stated, and the software's default holds a landed item for that time.** The statement is the answer of
   `GET /v1/pqz-keeping`: `keepProofs`, whether checked proofs are kept, and `keepProofsSecs`, the shortest time the
   operator states it keeps one (seconds; 0 means no statement). It is unsigned: the signed descriptor was dropped
   (VS-0015), and no new signing purpose is made for it. It is the operator's word and no check of any contract; VS-0027's rule stands, that a service may lose or drop what it keeps
   and that none is a normal answer. What changes is who is exposed: where a landing of a `HASH` token carried no proof the chain has no copy, so a
   reader of CTR-PQZ-0082's point 5 that cannot do without the proof depends on this store or on the holder (accepted
   by the owner 2026-12-30). A client shows the statement before a signature
   ([PQP-0171](2026-11-30-pqz-anonymity-sdk.md#PQP-0171)).
   **The default of the software, no duty of an operator** (controller calls 2026-12-30; VS-0027's "a full store drops
   its oldest items" changes for a `HASH` token's items only). **A full store never stops a token:** the service
   checks and signs as always, and where it kept nothing its answer says so: `kept: false` with `keptReason`, `PROOF_STORE_FULL`, or
   `PROOFS_NOT_KEPT` where `keep_proofs` is off (a reason, never a refusal); `kept: true` otherwise. A `keptReason` is 1 to 64
   characters of `A` to `Z`, `0` to `9` and `_`; a client reads an answer with any other as no answer. The two are in the
   answer of a `HASH` token's verdict or part only: in JSON the last fields, `kept` and, when it is false, `keptReason`;
   in ABI a second result struct with the two at its end. A `PROOF` token's answer stays byte for byte. The client
   shows that before it submits and keeps its own copy (PQP-0171).
   - **Landed items.** Before it drops an item of a `HASH` token for room, the service reads the word of state that
     would name it (CTR-PQZ-0082 point 3) and notes on the item that it landed and when. A landed item leaves only
     after the stated time since its landing, or by the operator's own act; it is never dropped for an unlanded one.
   - **Unlanded items** stand in a bounded share of the bound (`keep_proofs_unlanded_share`, default one eighth). One
     is held while its verdict is still valid and is the first to leave after; inside the share, when all are still
     valid, a new one is not kept (`kept: false`) and none is pushed out. So a flood of valid requests that never
     land, which cost their sender no fee, pushes out neither a landed proof nor an honest item between its verdict
     and its landing.
   - **A share per token** (`keep_proofs_token_share`, default one quarter of the bound): one token's landings, cheap
     ones bought on purpose included, fill at most that share; then that token's new items are not kept, and every
     token is still signed for. A share is a cap on one token and no reserved room: with a quarter each, the shares
     of five or more tokens overlap, and four filled ones leave a fifth with `kept: false`. That is a degraded
     answer, shown to the client, never a stop.
   - **The second hand-over.** After the landing the client asks whether the item is kept (the route of point 3) and,
     if it is not, hands over again the request as it was sent (its canonical content with the call's named
     arguments, VS-0007) and the proof, by `POST /v1/pqz-kept-proof`, in either encoding. The request's own
     authentication is not checked, and the route asks for none: only a preimage of a landed hash is taken. In this order:
     the body is within the size bound of a request of that entry and the proof within the id's `MAX_PROOF`, else
     refused; `keccak256(proof)` is computed; only then one read of the record's word at a final block (the setting below), and the
     hand-over goes on only when the hash is that word, inside the token's share, rate limited as the other routes.
     **The arguments are checked before anything is kept**, since the hash in state covers the proof alone and a
     true proof beside wrong arguments would be a kept item that no reader can verify. The check is a comparison,
     not a proof verification: the service recomputes the request's id from the handed content and keeps the item
     only when its own record of that id is final `ok` with this `proofHash`, which says that these are the
     arguments it checked this proof against. That costs one hash and one lookup, so wrong arguments buy no work and
     may be tried without limit, and they never close the door to the right ones. Where the service holds no such
     record (its retention passed, or another signer of an earlier epoch gave the verdict) it verifies the proof
     against the statement of the handed arguments, rebuilt as a reader rebuilds a past statement. No state names
     the landing's block, so the client names a block before the landing: the token's statement view at that block
     must build the handed statement, and only then is the proof verified. A block past the final head, or one the
     node cannot answer, is not taken, by name, and counts as no failed verification. A block the client chose is
     safe: the proof's hash was held to the word of state first, and the proof verifies for this one statement and
     no other, so a wrong block gives a statement the proof does not pass. Failed
     verifications are bounded per landed hash and time (default four an hour), a later right hand-over is taken
     when the hour has passed, and a success is never bounded. Only a proof that was checked uses one of the
     hourly tries: a hand-over refused before the proof is verified (arguments that do not build the statement at
     the named block, a block not taken, a fault of the service) uses none. **A kept item is never replaced:** a hand-over for a
     hash that is kept is answered as kept and changes nothing. A handed proof that is valid for the statement but
     has another hash than state's is not taken here (the reader keeps it itself, CTR-PQZ-0082 point 3).
   - **Before full:** the service has no metrics door. Each hour it writes to its log the bytes used per token and
     for unlanded items against their shares, with a warning from 80 % of a share; the sizing rule is in
     [ops](../../node/ops.md#pqz-verifier). With a stated time of 0 nothing is held.
   - **The final block is a setting.** Every read of this rule that says final (the word of state of a hand-over,
     the note that an item landed, the final head a named block must not pass) takes the service's `finality`
     setting, in the node's two modes and words: `finality = { mode = "tag" }`, the default, the nodes'
     `finalized` block; or `finality = { mode = "depth", depth = N }`, the head less N blocks, for a chain whose
     nodes answer no `finalized` block. The mode never changes silently: under `tag` a node that gives no
     `finalized` block is a failed read, by name, and no depth is assumed; under `depth` the tag is not asked.
3. **A kept proof is served by the hash state holds, on every token.** Every proof landing leaves
   `proofHash` in a word of state (CTR-PQZ-0083), so VS-0027's table row "by no route" does not hold for it:
   `GET /v1/pqz-kept-proof/{token}/{recordKey}/{proofHash}` answers the one key of VS-0027's table, `(token, the state
   key of the record that names the hash, proofHash)`, as the link's built route does, with the item, or none. The
   state key is `keccak256(abi.encode(nf))` for a nullifier's record, a step A's record and a link's record,
   `keccak256(abi.encode(ua, counter))` for a debit's record, and the deposit's number as a word for a hidden deposit's
   second step. One nullifier's three records have one state key; the hash tells their items apart, and the reader
   knows which record it read the hash from. The item's bytes as kept today are its pinned wire form (chain id, token,
   entry, the call's named arguments, the proof). The link's own route stays, and a link's item is served by it.
   No authentication, rate limited, no chain read, no check, nothing signed, as the link's route. The reader compares
   the hash with state and verifies the proof itself; verification, not the hash, is what accepts a proof
   (CTR-PQZ-0082 point 3). **Privacy:** asking for a kept proof tells the verifier, and whoever sees its traffic,
   which payment a reader (a second auditor, the auditor, a cosigner) looks at and when; on a `PROOF` token any node
   serves the calldata. A reader that minds asks the holder or the payer first.

A proof is a public object and travels in clear as before; that "everything a request carries goes on chain anyway"
(the Change of 2026-12-01 that withdrew request encryption) no longer holds for the proof of a `HASH` token, and
nothing follows from it: the proof opens no ciphertext and no key ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).
Tests: a `HASH` request with `keep_proofs` on whose store write fails gets no `ok` record; `GET /v1/pqz-keeping` answers the two
fields, unsigned, and 0 where nothing is stated; `kept` and `keptReason` are in a `HASH` token's answer in both
encodings and `PROOFS_NOT_KEPT` with `keep_proofs` off; a state key of each of the five landings of CTR-PQZ-0083's
table finds its item; with no record, a hand-over that names a block past the final head is refused by name and is
not counted among the failed verifications, and one with a block whose statement is not the handed one is not kept;
the log has the hourly line and the warning from 80 %; under `finality` `depth` with nodes that answer no `finalized` block a landed item is noted and a hand-over taken, and under `tag` the same nodes give a failed read by name (both sides); the old route holds a `HASH` token's proof before it signs and answers `kept`, with a store write that fails nothing signed, and a `PROOF` token's answer there unchanged; wrong arguments at a named block, any number in an hour, leave the four tries whole; a `keptReason` outside its alphabet or length is not read; the route answers a kept item by its key and none for an unknown hash; the full store still signs: with
no room left a `HASH` request gets its verdict with `kept: false` and `PROOF_STORE_FULL` (control: with room, `kept:
true`); the flood between verdict and landing: an honest unlanded item with a valid verdict is still served after the
unlanded share was filled, and a landed item inside its time after any flood; one token's landings fill its share and
another token's item is still kept while fewer than four shares are full; with four full a fifth token gets its verdict
with `kept: false`; the second hand-over: an item that was not kept is taken after its landing when
its hash is state's and its request is the one of the service's `ok` record, and refused when the hash is not state's or
nothing landed, with no chain read for a body over its bound or a proof over its limit; the true proof with one
argument changed is not kept and costs no proof verification, any number of times, and the right hand-over after it
is kept (both sides); with no record, the fifth wrong hand-over of an hour is refused unverified and a right one is
taken in the next hour; a hand-over for a kept hash changes nothing; a
`PROOF` token's request, record and kept item unchanged byte for byte.

## 10. Outside this spec

<a id="VS-0070"></a>**VS-0070 — Outside this spec.** Client side: anonymity spec [PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101).

<a id="VS-0071"></a>**VS-0071 — Outside this spec.** Client side: anonymity spec [PQP-0102](2026-11-30-pqz-anonymity-sdk.md#PQP-0102).

<a id="VS-0072"></a>**VS-0072 — Outside this spec.** Client side: anonymity spec [PQP-0103](2026-11-30-pqz-anonymity-sdk.md#PQP-0103).

<a id="VS-0073"></a>**VS-0073 — Outside this spec.** Client side: anonymity spec [PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104).

<a id="VS-0074"></a>**VS-0074 — Outside this spec.** Client side: anonymity spec [PQP-0105](2026-11-30-pqz-anonymity-sdk.md#PQP-0105).

## 11. Pins

<a id="VS-0080"></a>**VS-0080 — `smartcontracts/vectors/pqz/verify_request.json` and the service's build tests**
(BUILT, UNAUDITED, at `verifier-lean` `0b8f6e2a3`; a bullet of a rule that is SPECIFIED is a test still to write:
the old route's authenticated form).

**The build tests, by file** (`scaas-pqz-verifier/tests/`; each bullet below is a test of the file its subject
names here; the mutants are `runs/mutants/pqz-verifier-service/<task>.py`).

| File | What it holds | Rules |
|---|---|---|
| `lean_wire.rs` | the request in both encodings, strictly; one result form per outcome; a mailbox's request row | VS-0001, VS-0007, VS-0010 |
| `lean_bounds.rs` | a body's byte limit and nesting before anything is parsed; the `UASig`'s maxima | VS-0005 |
| `lean_ids.rs`, the unit tests of `src/auth.rs` | `requestId` in both encodings, the reader of `verify_request.json`; the digests against the vector files | VS-0002, VS-0003, VS-0006 |
| `lean_admission.rs` | the configuration as a filter; step 2 with no chain read | VS-0004, VS-0019 |
| `lean_records.rs` | the durable record store and the key claims, each rule on two handles of one store | VS-0011, VS-0023 |
| `lean_subject.rs` | steps 3 and 4: the pinned block, the token, the entry's party and its signature; the taxed payment's admission | VS-0003, VS-0006, ARCH-POS-0015 |
| `lean_checks.rs`, `lean_failover.rs` | steps 5 to 9: the record and its one creator, the quota, the statement, the keys, the proof, the signature; a node failing after admission | VS-0010, VS-0011, VS-0018, VS-0024, VS-0025 |
| `lean_routes.rs` | `POST /v1/pqz-verify` and `GET /v1/pqz-verify/{requestId}` | VS-0020 to VS-0024 |
| `no_oracle.rs` | never a decryption oracle; custody | ARCH-POS-0013, VS-0060, VS-0062 |
| `lean_mailbox.rs` | the signer's mailbox, rows in and results out; the store conformance suite is `scaas-rpc`'s `tests/verify_store.rs` | VS-0030 to VS-0036 |
| `lean_msig.rs` | a member's part, and that a member signs nothing else | VS-0050, VS-0051, VS-0055 |
| `lean_pool_map.rs`, `lean_pool_checks.rs` | the pool entries in VS-0003's map; who may ask by the token's records, `poolAuth`, the sink key, every key of the statement (no pool at `n2816-kmax65536`) | VS-0003, VS-0018, "Pool" below |
| `lean_link_store.rs` | the kept proof of a pool link and its route | VS-0027 |
| `lean_keep.rs` | what a signer keeps by default: which request leaves which item, what an item holds, the bounds, the switches; no record, claim or verdict depends on it | VS-0027 |
| `anvil.rs` (opt-in, local) | the service against a real `OFFCHAIN` token: every entry through its verdict | "Pool" and the rows that need a registry and a token |
| `service.rs`, `bounds.rs`, `keystore.rs`, `verdict_key.rs`, `pq_key.rs`, `secret_file.rs`, `seed_file.rs`, `normal_mode.rs`, `usable.rs`, `verdict_fixture.rs` | the kept route and the verdict keys | VS-0014, VS-0020's old route |
| the tests of `src/wire.rs` | `verdict_wire.json`, written and compared | the verdict wire fixture, VWF-0001 to VWF-0005, VWF-0012 |


- **One file, one writer** (controller call 2026-12-27; owner: no, the owner may override): `clientkeys`' vector
  script writes `verify_request.json`. The service writes no row of it: it reads the file, recomputes every
  `requestId` and digest of its rows and refuses a row that differs, as `ua-rs` does. A row this rule lists and the
  file lacks is added by that writer.
- **The known answers, by file** (as built, 2026-12-27). `verify_request.json` holds three payment rows (ops 1, 7,
  16): the request, `requestId` and the ABI form, with the three auditor fields; it holds no digest. The ids and ABI
  bytes of all 17 entries, the burns and the disclosure included, are `verifyWire` of
  `vectors/pqz-pool/<set>/typed-signer.json`, and `requestDigest` of a withdraw and of a disclosure its
  `verifyRequests`. `PqzAuth` for ops 1, 2 and 7, the auditor's words included, is `auth_digest` of
  `vectors/pqz/<set>/statement_transfer.json`, `statement_burn.json` and `statement_transfer_multi.json`. `PqzTaxAuth`
  is `ops.PqzTaxAuth` of `vectors/typed/typed_ops.json`. So every digest below has a known answer in a file that
  exists, and the rows named below as "in the file" are these, wherever they stand.
- `requestId`: equal in JSON and ABI and for copies differing only in the authentication field; different for a change of
  `expiresAt`, `verdictValidUntil`, `pqzVerifierEpoch`, `verifier` or a field of `op`; an ABI form that does not re-encode to
  itself, `BAD_REQUEST`, and an unknown `op.entry`, `UNKNOWN_ENTRY`; a known entry the configuration does not serve `OP_NOT_SERVED`.
- A payment's auditor ([the Change of 2026-12-26](#vs-payment-auditor)): two requests of one payment that differ in
  one of `auditorUA`, `auditorKeyVersion`, `auditorCheck` have different ids, for each field and each of op 1, op 7
  and op 16, in JSON and in ABI (`request_id_moves_with_each_auditor_field`); one shared row per op in the file, its
  named fields, JSON body, ABI bytes and `requestId`, read by `clientkeys`, `ua-rs` and the service, each
  recomputing the id (`payment_request_rows_agree`); a payment with one of the three absent, and another entry with
  one present, `BAD_REQUEST`.
- Digests: `PqzAuth` with `proofHash` in gas-8037's form (that round's row) and each entry's op byte; `PqzVerifyRequest`
  for a withdraw and a disclosure, its typehash pinned; `PqzPoolRagequitAuth`.
- Authentication: a request admitted, then the same with only the proof changed refused `SUBJECT_SIG_INVALID` with no proof
  check and no record; a repeat of a known `requestId` with an invalid authentication refused `SUBJECT_SIG_INVALID` and not
  answered from the record; per pool entry, a valid authentication over an invalid proof `VERDICT_ZERO`, nothing signed; a
  changed statement with a valid authentication over it refused `STATEMENT_MISMATCH` at step 6.
- The taxed payment (VS-0003's Change of 2026-12-22). **`tax_request_admission`:** a correct request per form
  `(S, F, A)` is admitted and answered with a verdict under the token's tax id; then one change each, beside that
  control: `pqzAuth` signed as `PqzAuth` under `PURPOSE_ZETHER_AUTH`, and a `PqzTaxAuth` whose signer took
  `bodyHash` from byte 640 (`SUBJECT_SIG_INVALID`, no proof check, no record); one block word, and
  `op.args.taxClass`, changed after signing (`SUBJECT_SIG_INVALID`); a length that is no taxed length,
  and a whole op 1 statement under this entry (`STATEMENT_LENGTH` for both: the length is checked first); word 1
  alone changed to `PQZL_ID` in a statement of a correct taxed length (`STATEMENT_PROOF_SYSTEM`); word 1
  alone changed to the other tax id (`PROOF_SYSTEM`, against the pinned token), and a whole split-form
  statement for a token without the opening (`STATEMENT_LENGTH` at step 3); a field the struct does not
  name in `op.args` (`BAD_REQUEST`); the verdict of a payment signed under the
  rule of VS-0010 for the built ops, `proofSystemId()`, is refused by the token `PqzVerdictMismatch` (the tax
  spec's `test_verdict_taxId`), so the service's verdict for this entry carries the tax id and a mutant that
  signs `proofSystemId()` turns the control red at landing. Mutants: a service that checks this
  entry with `PqzAuth`'s digest turns the control red; one that leaves `taxClass` out of the digest, and one whose
  key list is op 1's, each turns its case red. **`tax_request_largest`:** the largest encoded request at the
  served set (form `(1,1,1)` with the reference, a proof of `MAX_PROOF`, an `msig` buyer at the depth bound) is
  admitted in JSON and in ABI under the unchanged `body_limit`, and the same body padded to one byte over it is
  `BODY_TOO_LARGE`; the test measures the encoded `op.args` and asserts it is above 64,432 B, the figure of this entry's
  Change in calldata lanes: it pins that figure against the real encoding and kills no mutant (the service holds
  no size estimator; its limit is on the body's actual length). **`tax_disclose_auditor_by_record`** (the tax spec's §6.2): an audited and an opt-out taxed entry
  with the same `auditorUAOf` answer, role 3, the opening token's kind 0 included: a verdict for the first,
  `SUBJECT_MISMATCH` for the second. **`tax_row_lands`** (anvil, an `OFFCHAIN` token with two live classes, one mailbox row
  with `signedForm`, its envelope signed unbound, and its one verdict): a third party that holds only the row and the verdict lands the
  payment in the class the buyer signed; the same row without `signedForm` cannot be submitted; a row whose
  envelope was signed with `MODE_RESTRICT_RELAYER` for relayer A: a third party B is `MetaTxUnauthorizedRelayer`
  with nothing moved, and A lands it with the same verdict; a mutant token that ignores the mode bit lets B land.
  **`tax_request_auth_both_transports`:** a buyer that is an `msig`
  with a member `msig` (depth 5), through `POST /v1/pqz-verify` in JSON and in ABI and through a mailbox request
  row (depth 6; with and without `signedForm`): admitted, one record, the verdict answered or published; one level
  deeper is `JSON_TOO_DEEP` on the direct route and a skipped row in the mailbox; the control is the same payment
  by a single-key buyer on each transport.
- Bounds: JSON depth 5 accepted, 6 refused before materialising (a mailbox row: 6 and 7); a body one byte over `body_limit`
  refused before parsing; a mailbox row with a small `request` and an outer body over its bound refused before parsing; the
  largest admitted `UASig` (256 leaves of `sig_max`) accepted and one byte over refused; a non-zero slot the entry does not
  name `BAD_REQUEST`; with two releases of two sets served, a burn statement of each set's length passing step 2 and the
  other set's length refused `STATEMENT_LENGTH` at step 3; `listRequests` with `list_max` + 1 small valid rows read one at a
  time, `list_max` processed; a `listRequests` and a `getResult` reply with whitespace before the first element past the
  reply's byte bound refused before any element is materialised (build test, R26-9); `G` pinned at `sig_max` 7,857 (not
  word-aligned): a step-1 decoder test: the largest `UASig` field (16 × 16 leaves, 256 B `keyData`, version tags) whose nested payload is
  exactly `G` B (a standalone `abi.encode(UASig)` adds a 32 B offset) decoded, one byte of leaf over `sig_max` refused, and
  an authenticated nested `msig` positive with empty `keyData`; a public withdraw signed by a `bls12381-minsig` recipient (256 B `keyData`) accepted.
- Step 3: a token naming another registry `FOREIGN_REGISTRY`, an unlisted release `UNKNOWN_RELEASE`.
- Disclosure: a `kind` 0 and a `kind` 1 proof each verified through op byte 4 and 5 (on an opening token a receiver proving
  `SENDER_S` through 4); a receiver-authenticated disclosure on an opening token (its blob carrying `P(u_f)`); an audited and
  an opt-out entry with the same `auditorUAOf` answer: role 3 accepted for the first, `SUBJECT_MISMATCH` for the second; an
  `AUDITOR` disclosure of a pre-rotation entry checked after an auditor rotation, accepted; on a token without the
  opening, a valid `AUDITOR` proof submitted by its auditor (role 3) accepted and by the entry's sender (role 1)
  `SUBJECT_MISMATCH`; on an opening token a receiver's `SENDER_S` (role 2) accepted.
- Pool (D-V1 … D-V4, D-V13): per pool entry a request through its verdict; step 1's `pqzAuth` with op byte 1; step 2
  signed by the recorded depositor accepted and one carrying `poolAuth` refused; step B and the link signed by the
  recorded recipient accepted, by another UA `SUBJECT_MISMATCH`, with no record `SUBJECT_MISMATCH`; a statement
  differing from the view (the fee word, the context word) `STATEMENT_MISMATCH`; a fixture token whose sink key is not
  the seed's expansion `KEY_SINK_MISMATCH`, and a mutant that skips the expansion failing that row; the swapped-id
  pair refused by the token (`PqzVerdictMismatch(2)`); step A on an `OFFCHAIN` token whose recipient's current scoped
  key is stored `CHECKED_NONE` with an `R_REG` proof that fails: refused `POP_INVALID` (the built code of a failed
  `R_REG`), zero verdicts, and the same step A with a valid recipient key signed (the control); the same pair for the
  epoch auditor's key; a mutant that checks only the statement's keys for op 9 failing the first row (S-4);
  `mtxPoolWithdraw` with a non-zero `linkCommit` on a token whose auditor's current scoped key fails `R_REG`:
  `POP_INVALID`, zero verdicts, beside the same withdraw with a valid auditor key signed, and the mutant
  `linked-withdraw-skips-the-auditors-key` failing the first. The guarantee is at the pinned block (re-review R-3): a
  step A signed while the recipient's key was valid, then the recipient rotated to a version whose `R_REG` fails: the
  request for step B at the new version refused `POP_INVALID`, zero verdicts, the earlier step A verdict unchanged (a
  verdict is never withdrawn); after a further rotation to a valid key, step B's request signed.
- Results (D-V7, D-V8): the fixed JSON form of each outcome and its size; a result that fits 64 KiB in ABI and not in JSON:
  signed for an ABI request, `RESULT_TOO_LARGE` for a JSON one, its signature discarded and never kept, returned or published; a JSON copy then an ABI copy of one
  request, and the reverse: one record in the first copy's encoding, every answer and row in it.
- Results, ABI (R28-4): one canonical ABI result per outcome; a member result with a non-zero inactive `pqzVerdictSig`
  refused by the reader.
- Collections (R28-3): a `listRequests` reply at exactly `list_max · 160 B + 1 KiB` with framing read, one byte over refused;
  under the aggregate limit, a 160 B listing element accepted and the same with one more byte of interior whitespace
  refused (build test, R29-7).
- Errors and strict JSON (build tests, R30-3, R30-4): an ABI request refused at step 2 and at step 4 answered with the JSON
  error body; `BAD_REQUEST` for a duplicate key, a present inactive field (zero or not, e.g. an empty `poolAuth` on a
  debit, `"amount": "0"` on a transfer), a JSON number that is not a plain non-negative integer (`22779.0`, `2.2779e4`)
  and a decimal string not matching `0|[1-9][0-9]*` (`"007"`, `"+5"`), each against its valid twin.
- Pending bound (build test, R30-5): a record whose creating endpoint never returns, `pending` at
  `max(verdictValidUntil, expiresAt)`: finalised `VERIFIER_FAULT` by another endpoint, then kept for `result_keep_secs`.
- Mailbox (R30-1): `list_max` junk rows naming an `msig` verifier with `expiresAt` a year ahead refused at `putRequest`;
  `list_max` junk rows naming a single verifier, then one valid row: the junk deleted, the valid row processed.
- Key claims (R30-2): a full claim store refuses a new key `KEY_RECORD_FULL` and still passes a claimed one, after a
  restart too.
- Negatives (R30-8): `expiresAt` not a multiple of 60 and one second past `now + request_max_secs` `REQUEST_EXPIRED`;
  `verdictValidUntil` at `now` and at `now + valid_max_secs + 1` `VALID_UNTIL_RANGE`; `CHAIN_MISMATCH`; `NOT_THIS_VERIFIER`
  for a single signer and for an `msig` the signer is no member of; a public withdraw signed by a UA that is neither its
  `relayer` nor its `recipient` `SUBJECT_MISMATCH`; a role-1 disclosure with a wrong `senderCounter` `SUBJECT_MISMATCH`; a
  single transfer's `pqzAuth` signed over op byte 7 `SUBJECT_SIG_INVALID`; one statement and proof asked under two entries with
  different op bytes never sharing a proof-check answer (R30-9).
- Wire (R29-1 … R29-3): a burn and an unwrap with `op.amount`, `op.unwrap.amount` and `op.unwrap.minOut` as decimal strings
  above 2^53 giving their ABI `requestId`, and a JSON number there `BAD_REQUEST`; an ABI request pending past
  `sync_wait_ms`: `POST` and `GET` answer JSON `{"status": "pending"}`, the final answer ABI; a request row and a result row
  of `v` 1 processed, their twins differing only in the outer `v` skipped.
- Records (build tests): endpoint A paused after its one hook call, endpoint B of the same signer restarted on the shared
  store: the record stays `pending` until A finishes and both endpoints answer the same verdict; a lost creator's record
  `VERIFIER_FAULT` as the control (R29-4); a writer stopped after the store accepted a result row and before marking the
  destination done: on restart the identical row's re-publication counts as delivered, one copy, the destination cleared
  (R29-5).
- RPC (build tests): after admission, an undecodable statement-view return from the first node and a valid one from the
  second: whole-read failover, one final verdict, one hook call (R28-5); under `strict_majority`, one endpoint accepting the
  subject and two agreeing on a rejection: `SUBJECT_SIG_INVALID`, `GET` `404`, zero hook calls, zero signatures, and an
  agreeing acceptance as the positive control (R28-6); under `strict_majority` at one block hash, endpoints A and B agreeing
  on the admission reads and B and C on the later reads: `RPC_NO_MAJORITY`, zero signatures, and two endpoints agreeing
  across both as the positive control (build test, R29-6).
- Records (VS-0011, VS-0023, VS-0034): `202`, `pending`, `ok`; a repeat answered from the record after its own step 4; two
  endpoints of one signer racing a refusal and a verdict: one final record; two simultaneous copies at two endpoints with a
  counting hook: one record, one hook call; a lost `pending` record `VERIFIER_FAULT` after a restart; a writer stopped
  between commit and publication publishing after the restart; a repeat through a second store admitted, the writer stopped
  before publishing it, the row published after the restart; one unavailable store while a direct request is served;
  retention to `max(verdictValidUntil, expiresAt) + result_keep_secs` with `expiresAt` after `verdictValidUntil`, the
  mailbox row served to that end, then `404`; a refusal at step 4 kept nowhere; a creator stopped after `pending` and before
  the hook call: `VERIFIER_FAULT` after the restart, zero hook calls (build test, R25-12); a transport failure at the
  statement read after admission and a healthy second RPC node: the creator finishes its own record on the second node, one
  final record, one hook call (build test, R27-5); a row with `expiresAt` a year ahead refused at VS-0004 and its processed mark
  gone after `request_max_secs` (R27-2).
- Mailbox: an `msig` row read by two required members polling in sequence: both parts published, the row not deleted; a
  single verifier's row deleted after processing; byte-identical rows in stores A and B: one proof check, a result row in
  each; a JSON and an ABI row of one request: two `rowId`s, one record.
- Key ownership (CTR-PQZ-0030): a proven key whose `keyOwner` names another UA refused by its `KEY_*` code at every member;
  one key proven for UA A in one PQZ home and stored `CHECKED_NONE` for UA B in another, asked in both orders and with B's
  local claim made before A's record was proven: the second UA refused at one signer; overlapping requests for A (pinned
  after the key was proven for A) and B (pinned one block earlier, `keyOwner` zero), in both completion orders: at most one
  verdict (R27-1);
  one `CHECKED_NONE` scoped key under two UAs in two requests at two endpoints of one signer, and again across a restart: the
  second refused; a 3-of-5 `msig` (weights 1): two quorums asked for the two UAs share a member, the second never reaching
  three parts.
- `msig` (VS-0051): a member's part accepted by the registry's `requireAuthorized` in an assembled `UASig`, and the same part
  signed under another purpose refused; a native member of a generation-1 `msig` checked through generation 2, its
  `UAAuth` in generation 1's domain accepted and in generation 2's refused.
- D-V11: two requests over one proof and `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9): each its
  own record and verdict at its own epoch; with the epoch-7 work finishing after the epoch-9 work, the epoch-7 verdict never
  returned for the epoch-9 request.
- The quota hook: a refusing hook finalises the record with its code; the default admits every record; a hook returning a
  33 KiB or lower-case code finalises the record `VERIFIER_FAULT` (build test, R26-10).
- The old route: a body without the required fields `BAD_REQUEST` before any RPC; the documented body without `v`: the
  same `requestId` as its `/v1/pqz-verify` equivalent; today's `mtxUnshield` fixture with JSON numbers for `p` and
  `keyVersion`, and today's Anvil transfer with `validUntilBlock` as a `0x` quantity, each with the authentication added:
  the same `requestId` as the canonical request (R28-1); a JSON-created and an ABI-created record through today's typed
  success assertions (`validUntil` read as a JSON number, R28-2); a record an ABI copy created,
  answered on this route in JSON, a verdict and a final refusal; an ABI-created `ok` record with a 34 KiB WebAuthn assertion
  whose JSON projection exceeds 64 KiB, answered whole in JSON with the original signature (build test, R27-4); today's
  disclosure fixture with `subjectRole` and `senderCounter` and the authentication added: the same `requestId` as the
  canonical request, and without `subjectRole`, or without `senderCounter` for role 1, `BAD_REQUEST` before any RPC (R27-3); a debit's verdict and a disclosure's with every field; a final
  `VERIFIER_FAULT` answered 503; an `msig` member `OP_NOT_SERVED`; `/probe` unchanged.

**The pool's service rows** (pool PQP-0095):

| Row | Where now |
|---|---|
| D-V1 | VS-0003's map |
| D-V2 | VS-0018 steps 6 (the statement by entry, its header, context word and fee word inside the rebuild) and 7 (the sink key); the freshness and consumed-state parts dropped: the contract enforces |
| D-V3 | dropped: the contract enforces (the fee word, checked only by the rebuild, VS-0025); no `verifierFee` field |
| D-V4 | VS-0003, VS-0018 step 4 |
| D-V5 | dropped with the descriptor: no per-signer `maxAssertionLen`; every result is bounded by VS-0034's 64 KiB in its record's encoding, every input signature by VS-0005's `sig_max` |
| D-V6 | client side (pool spec PQP-0099) |
| D-V7 | VS-0010, VS-0011, VS-0034 (64 KiB in the record's encoding, unpadded, no length prefix); the fit is client side (PQP-0098) |
| D-V8 | VS-0010 (the fixed JSON form) |
| D-V9 | VS-0021, VS-0023 |
| D-V10 | client side (pool spec PQP-0100, PQP-0104) |
| D-V11 | VS-0011 (the record answers its own request) |
| D-V12 | client side (pool spec PQP-0101, PQP-0105); with no reply secrets, the client keeps the request and its parts |
| D-V13 | VS-0003, VS-0010 (`proofSystemId` by entry) |
| D-V14 | client side (pool spec PQP-0102) |

## 12. Owner questions

| # | Question | Answer |
|---|---|---|
| Q1 | Who signs a pool withdraw's request? | owner 2026-11-30: the relayer its context word binds, or the recipient; never the note's owner (VS-0003) |
| Q2 | A second request signature beside `pqzAuth`? | owner 2026-11-30: no; the operation's own `pqzAuth` (VS-0003) |
| Q3 | The request key off chain or on chain? | owner 2026-11-30: a signed off-chain descriptor; **replaced** (owner 2026-12-01): no request key, requests are plain |
| Q4 | Which store adapter first? | owner 2026-11-30: Cloudflare; **superseded** (owner 2026-12-01): adapters are not specified per backend (VS-0036) |
| Q5 | `msig` member rotation freezes the token | owner 2026-11-30: keep (VS-0054) |
| Q6 | A request in a permanent store? | owner 2026-11-30: allowed as an option. Its exception for disclosure requests was called moot on 2026-12-01 ("requests are plain and go on chain anyway"); that is false for a disclosure, a view that records nothing. **Owner 2026-12-03:** a disclosure request goes on no store, permanent or not (VS-0030) |
| Q7 | The encodings of a request and a result? | owner 2026-11-30: both encodings, JSON and ABI (VS-0007) |
| Q8 | Results on Arweave? | owner 2026-11-30: yes, as a store adapter (VS-0031: a record goes where its request was read) |
| Q9 | Releases without `PqzAuth.proofHash`? | owner 2026-11-30: never deployed (VS-0006) |
| Q10 | A disclosure request too large for one seal | **moot** (owner 2026-12-01: no seal); a request is bounded by `body_limit` (VS-0005) |
