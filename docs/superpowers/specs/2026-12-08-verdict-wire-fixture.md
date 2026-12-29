# Spec: one fixture for the verdict exchange (the verifier service, the SDK, the node)

2026-12-08. Status: VWF-0001 to VWF-0008 are **BUILT** for today's two routes (PQZ pool L4 Task 1: the generator and its
check `scaas-pqz-verifier/src/wire.rs`, the SDK's and `scaas-rpc`'s readers, the SDK's verifier double); VWF-0009, VWF-0010
(the node) are **SPECIFIED**; of VWF-0012 the file holds the lean routes' rows of the entries a `requestSig` authenticates (its `lean` section, written by
`scaas-pqz-verifier/src/lean.rs` over clientkeys' and forge's known answers) and `scaas-rpc` reads them, the routes themselves
not built: the round that builds them answers these rows. A `503` error body is read by `scaas-rpc` as an endpoint that did
not answer, its status kept, and not as `NodeRefused` (VWF-0007; the client's failover rule). Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Proposal S5 of the
[specs README](README.md#specs-still-to-write-l1-to-l4); reviewed twice by Fable (2026-12-08); revision 3 is not
reviewed again. PQZ only: Zether has no verifier service. The exchange is EVM-shaped today (`token` a 20-byte
address, `chainId`, `uint256` quantities); the other chain families are PLANNED.

**Layer.** Across every layer: a side service (the verifier service), a side service (the node) and L4 (the SDK with
`scaas-rpc`). It is an input of the operation lifecycle spec (proposal S3).

**What this spec is, and is not.** The wire format of the exchange is defined by the verifier-service spec and by the
service's code, and only there ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md): "That API is the shared wire
protocol; the node calls it as a client, as the SDK and relayers do"). **This spec defines no field, no type, no code
and no status of the exchange.** It defines one file that pins what the service reads and writes, who writes that
file, and what each of the two clients must prove against it. Each party's rule binds that party only (§4, §5, §6);
none states what another party does. The spec and the code differed in one status until 2026-12-27: `UNKNOWN_ENTRY` is
`400` in code (`scaas-pqz-verifier/src/http.rs`), and [VS-0020](2026-11-30-pqz-verifier-service.md#VS-0020) had it
under "every other 422"; VS-0020 names it 400 since. The file's header `statusDifference` still records the old
difference and is dropped when the file is next generated (the service's plan, Task 1). The file records what the code
answers; such a difference is a finding against one of the two and is corrected in the verifier-service spec or the
service in the build round, never in the file.

**Depends on.**

| Below or beside | State |
|---|---|
| [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) (the lean service; `VS-n`) | reviewed: Fable (2026-11-30); Fable and Codex R1 to R24 (2026-12-01); merged. Not built. The core L0 audit left VS-0030 against VS-0036 open (who may list rows on a public store); this spec does not touch a store |
| [attested-verify](2026-11-06-attested-verify.md) (today's `scaas-pqz-verifier`, the built route) | reviewed by Fable and Codex (2026-11-06); built |
| [core L2 index](2026-12-05-core-l2.md), its §1.7 (the verdict check on the contract side) | written; **review pending** |
| [refusal parity](2026-12-08-refusal-parity.md) (its RFP-0001, for the must-refuse rows) | written 2026-12-08; **review pending** |
| [job-api](../../node/job-api.md#NODE-JOB-0022), [scaas-rpc](../../clients/scaas-rpc.md), [scaas-sdk](../../clients/scaas-sdk.md#CLI-SDK-0010) | component docs, rules only |

**Rule ids.** `VWF-n`, local to this spec. When built, each rule moves to its party's own document: §4 to the
verifier-service spec's pins (its §11, a new `VS-n`), §5 to [scaas-rpc](../../clients/scaas-rpc.md) and
[scaas-sdk](../../clients/scaas-sdk.md), §6 to [job-api](../../node/job-api.md). The cross-layer index (proposal S7)
takes §3 as a section.

**Contents.** [1 Why](#1-why) · [2 The exchange today](#2-the-exchange-today) · [3 The file](#3-the-file) ·
[4 The service: it writes the file](#4-the-service-it-writes-the-file) ·
[5 The SDK: it reads the file](#5-the-sdk-it-reads-the-file) · [6 The node: it reads the file](#6-the-node-it-reads-the-file) ·
[7 A change of the wire](#7-a-change-of-the-wire) · [8 Tests that can fail](#8-tests-that-can-fail) ·
[9 Out of scope](#9-out-of-scope) · [10 Open, for the owner](#10-open-for-the-owner)

**Revision 2 (2026-12-08).** After the Fable review of S3 to S6 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: C-1 (rows are bodies that decode; the three
refusals after the decode are outside the file), C-2 (one named source file for the answers; no key-signer answer
until the service writes one), C-3 (the generator aborts when a named case does not come out as named), C-4 (an
error body pins the code, the status and the keys, not `detail`'s text), C-5 (the header names the one status where
spec and code differ), C-6 (one canonical row per meaning plus VS-0020's alternates), C-7 (§9: a client's bound on
an answer), D-3 (the file's refusal lists join the refusal-parity table), D-4 (the exchange is EVM-shaped), F-1 (the
answers' signer is a public test key).

**Revision 3 (2026-12-08).** After the second Fable review. Rows fixed: R2-C-1 (VWF-0001, VWF-0004: `CHAIN_MISMATCH`
is refused before the entry lookup, not after the decode path; the generator passes over it), R2-C-2 (the
alternates are no longer "VS-0020's": VWF-0003 names the one alternate row, `binding` absent).

## 1. Why

Core L0 audit, 2026-12-05, Codex G-3 (the same as its E-2 and E-3; P2, confirmed by a fresh Fable): the SDK and the
reference verifier disagreed on both halves of the exchange.

| Half | The SDK | The service (`scaas-pqz-verifier`) |
|---|---|---|
| Request, `op.args.p` and `op.args.keyVersion` | sent decimal strings | decodes JSON numbers (`u64` fields of the entry's argument struct) |
| Answer, `pqzVerdict.chainId` | accepted a JSON number or a decimal string | writes a `0x` hex quantity (its `uint256`) |

The SDK's tests passed: its fake verifier accepted what the SDK sent and answered what the SDK expected. The fix
(`48aebbc9c`, test `verdict_wire_as_the_verifier_reads_it` in `clients/scaas-sdk/tests/confidential_pqz.rs`) pins the
two points by hand, in the SDK's own test, against forms someone read from the service's source. That closes the two
points and leaves the cause: each client pins the exchange against its own fake. The next field that changes in the
service is caught by nothing.

## 2. The exchange today

**BUILT** (`dev` at `ff4fe85ce`). Three parties, one route.

| Party | Code | What it does on the wire |
|---|---|---|
| The service | `scaas-pqz-verifier/src/lib.rs` (`VerdictRequest`, `Op`, `ProbeRequest`, `Signed`, `WireSig`, `Refusal`), `src/http.rs` (routes, statuses) | reads `POST /v1/pqz-verdict` and `POST /v1/pqz-verdict/probe` bodies with unknown fields refused; writes `{pqzVerdict, pqzVerdictSig}` or the error body `{error, detail}` with its status |
| The SDK | `clients/scaas-rpc/src/node.rs` (the verifier client, `VERDICT_ROUTE`, `PROBE_ROUTE`); `clients/scaas-sdk/src/confidential/verdict.rs` (the request, the answer's check) | writes the request; reads the answer and checks it before it attaches it |
| The node | `scaas-node/src/pqz.rs` (`fill`, `fetch`, `ask`, `serves`) | writes the request and the probe; of the answer reads `pqzVerdict.pqzVerifierEpoch`, `pqzVerdict.validUntil` and `pqzVerdictSig` |

What pins it today:

- `smartcontracts/vectors/pqz/<set>/verdict.json`, written by forge (`PqzVerdictVectors.t.sol`): the `PqzVerdict`
  typed data, its digests and a native verifier's signature. Read by the service (`tests/service.rs`
  `verdict_vectors`), the node (`pqz.rs` `pqz_verdict_vectors_digest`), `ua-rs` (`tests/wallet_typed.rs`) and
  `clientkeys` (`test/pqz-verdict.test.js`). It pins **what is signed**, not what is sent.
- The service's own tests (`scaas-pqz-verifier/tests/service.rs`, `bounds.rs`).
- The SDK's fake verifier (`clients/scaas-sdk/tests/common/fake_chain.rs`) and the hand-built answers of
  `tests/confidential_pqz.rs`.
- The node's in-file fake endpoint (`scaas-node/src/pqz.rs`, its tests), which answers a partial `pqzVerdict`.

**SPECIFIED, not built:** the lean service's route `POST /v1/pqz-verify`, its result, its mailbox rows and its
planned vectors ([VS-0080](2026-11-30-pqz-verifier-service.md#VS-0080), `smartcontracts/vectors/pqz/verify_request.json`).

## 3. The file

<a id="VWF-0001"></a>**VWF-0001 — One file holds the exchange as the service reads and writes it.**
`smartcontracts/vectors/pqz/verdict_wire.json`, one file for every parameter set and every configuration. Its rows
go through the service's decode path only (VWF-0004: the body decode, the entry lookup, the entry's argument
struct), where no proof is verified, no set-specific length is compared and no configured value is read, so the
statement and proof fields hold short fixed bytes. Three refusals `Service::verdict` makes before its first chain
read are **outside the file**, because each depends on the build's set or on the configuration: `CHAIN_MISMATCH`
(the configured chain), which the service checks after the body decode and **before** the entry lookup, so the
file's path passes over it; and, after the path, `STATEMENT_LENGTH` (the set's statement lengths) and
`STATEMENT_PROOF_SYSTEM` (the set's PQZL id). So is the body-size bound, which is per set (`body_limit()`). A row of
the file is therefore a body that decodes, not a request the service would answer with a verdict; and a
request-refusal row sent to a running service of another chain answers `CHAIN_MISMATCH`, not the row's code.
It is a vectors
file as every other: written by its generator, read in place, never edited by hand
([vectors README](../../../smartcontracts/vectors/README.md)). SPECIFIED.

<a id="VWF-0002"></a>**VWF-0002 — What a row holds.** Named fields only.

| Section | One row is | It holds |
|---|---|---|
| Requests | one body that decodes on a route | the route; the request's meaning as named typed values (`chainId`, `token`, `pqzVerifierEpoch`, the entry, each argument by name; integers as decimal strings, bytes as `0x` hex); the JSON body |
| Request refusals | one body the decode path refuses | the route; the JSON body; the outcome as [RFP-0001](2026-12-08-refusal-parity.md#RFP-0001) asks, in two fields: the service's `error` code and its HTTP status; and the request row it differs from, with the one difference named |
| Answers | one answer the service writes | the route; the answer's meaning as named typed values (every `PqzVerdict` field, the signature's `keyData`, `signature`, `members`); the body **as the exact text the service wrote** |
| Error bodies | one refusal the service writes | the code, the status and the body's keys (`error`, `detail`). `detail` is a string; its text is not in the file and no reader compares it: it is free text (a JSON library's message, a peer's address), and a row never holds a message text ([RFP-0002](2026-12-08-refusal-parity.md#RFP-0002)) |

Several request rows may share one meaning: one canonical row, plus the alternate rows VWF-0003 names, a closed
list, not "every form the decoder happens to take".

The answer rows carry the signature of forge's known answers, made with the vectors' published test key under the
SCaaS testnet's `chainId`. The file is no trust anchor: its `verifierUA` is a test value.

The file's refusal lists get their lines in the table of
[RFP-0008](2026-12-08-refusal-parity.md#RFP-0008) in the commit that adds the generator. SPECIFIED.

<a id="VWF-0003"></a>**VWF-0003 — What the rows cover.** Every route the service serves; on the verdict route every
entry of the service's own entry table (each proof-carrying entry, direct and signed form, and
`verifyTransferAmount`), with the optional members of `op` each present once (`amount` and `recipient`, `unwrap`), and one alternate row:
`binding` absent (the one member of `Op` the built decoder defaults); the probe with and without `proposal`. For answers: the one signer form the service writes today, a native signer
with empty `keyData` (`key_data: Bytes::new()` is the only form in code); a key signer's answer joins the file when
the service writes one. For request refusals: an unknown top-level field, an
unknown field inside `op`, each integer field of §1 in the form the service does not take, a missing required field,
an unknown entry, a body over the depth bound. These are the named cases VWF-0004's generator must produce. The
file states its own counts per section; a reader asserts them. SPECIFIED.

## 4. The service: it writes the file

<a id="VWF-0004"></a>**VWF-0004 — The file is generated from the service's own code.** A binary or test of the crate
`scaas-pqz-verifier` writes `verdict_wire.json` and, with `--check`, regenerates it and compares byte for byte (as
`pqz-vectors --check` does for `pqz/`). It uses the service's own types and functions and nothing else:

- a request row's body is decoded by the steps of the HTTP door's path that read no configuration (the body decode
  with unknown fields refused, the entry lookup, the entry's argument struct; the chain check that sits between the
  first two is passed over, VWF-0001), and the row's named typed values are read back
  from the decoded request, never typed in beside it;
- a request-refusal row's code and status are what that same path answered;
- an answer row's text is the output of the service's own serializer for a verdict and a signature taken from a row
  of `smartcontracts/vectors/pqz/n2304-kmax4096/verdict.json` (forge's known answers; the only `verdict.json` in the
  tree), read by that path whatever the build's set, so no signing key is needed to write the file and the file is
  the same at every set;
- an error-body row's code, status and keys are the HTTP door's output for that code.

The generator holds no second description of the wire. Its list of cases is VWF-0003's, and it **aborts** when one
of them does not come out as named: a body VWF-0003 names as refused that decodes, a refusal with another code or
status, an answer form it cannot write. It never answers such a case by leaving the row and its count out: a
regenerating commit would otherwise remove the evidence of the regression together with the row. CI runs `--check`
in the service's job. SPECIFIED.

<a id="VWF-0005"></a>**VWF-0005 — The service's tests read the file back.** One test of the service decodes every
request row and compares the decoded values with the row's, refuses every refusal row with the row's code and status,
serialises every answer row to the row's text, and writes every error-body row's code with the row's status and
keys. It asserts each section's count. This is the positive control of the generator: a generator that wrote rows
the service's decode path does not take fails here. SPECIFIED.

## 5. The SDK: it reads the file

<a id="VWF-0006"></a>**VWF-0006 — The SDK's request equals a request row.** For every request row of the verdict
route whose entry the SDK builds, a test of `scaas-sdk` builds the SDK's request from the row's named typed values,
through the code `submit` uses (`confidential/verdict.rs`), and asserts that the body it would send, parsed as JSON,
equals the body of one request row with that meaning: the same keys at every level, each value of the same JSON type
and equal. `scaas-rpc`'s verifier client sends that body byte for byte as given (it already does: "serialised once
and sent byte for byte"). A row whose entry the SDK does not build is counted and named as not built, never skipped
in silence. SPECIFIED.

<a id="VWF-0007"></a>**VWF-0007 — The SDK reads every answer row to the row's values.** For every answer row, the
SDK's answer reader takes the row's text and yields the row's named typed values (`chainId` as the number, each hash,
the epoch, `validUntil`, the signature's parts). Every error-body row is read as a refusal with the row's code
(`scaas-rpc`: `NodeRefused` by its `error`). The checks the SDK makes on a verdict after reading it (the signer, the
epoch, the hashes, the time) are the SDK's own rules
([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)) with their own tests; this rule is only that the reading is
right. SPECIFIED.

<a id="VWF-0008"></a>**VWF-0008 — The SDK's fake verifier answers from the file.** A test double of the verifier in
the SDK's and `scaas-rpc`'s tests accepts a request only if it equals a request row (VWF-0006's comparison) and
answers with an answer row's text, or with an error body of an error-body row's code, status and keys, with only
the values a test must vary replaced (the hashes, the epoch, `validUntil`, the signature; an error body's `detail`).
No test writes an answer's shape by hand. SPECIFIED.

## 6. The node: it reads the file

<a id="VWF-0009"></a>**VWF-0009 — The node's request equals a request row.** For every request row whose entry the
node fills a verdict for, and for the probe rows, a test of `scaas-node` builds the node's request from the row's
named typed values through the code the lane uses (`pqz.rs`), and asserts equality with one request row of that
meaning, as VWF-0006 states it for the SDK. SPECIFIED.

<a id="VWF-0010"></a>**VWF-0010 — The node reads every answer row; its fake endpoint answers from the file.** For
every answer row, the node's reader yields the row's `pqzVerifierEpoch`, `validUntil` and signature parts. Every
error-body row is read as the refusal the node's rules name for it
([NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)); which job state follows is the node's rule, not this one. The
node's test endpoint answers with rows' text, as VWF-0008 states it for the SDK. SPECIFIED.

## 7. A change of the wire

<a id="VWF-0011"></a>**VWF-0011 — The service changes first; the file carries the change to both clients.** A change
of a field, a type, a code or a status is made in the service, by its own rule in the verifier-service spec. The
file is regenerated in the same commit (VWF-0004's `--check` fails otherwise). The SDK's and the node's readers then
fail until each follows; the three land together (AGENTS.md "Clients and vectors": byte formats change everywhere at
once). No client changes its side of the exchange without a row that asks for it. SPECIFIED.

<a id="VWF-0012"></a>**VWF-0012 — The lean service's routes join the same file's rules.** When `POST /v1/pqz-verify`
and its result ([VS-0001](2026-11-30-pqz-verifier-service.md#VS-0001),
[VS-0010](2026-11-30-pqz-verifier-service.md#VS-0010)) are built, their rows are written by the same generator under
VWF-0002 to VWF-0005 and read under VWF-0006 to VWF-0010, in both encodings
([VS-0007](2026-11-30-pqz-verifier-service.md#VS-0007)). The semantic vectors that
[VS-0080](2026-11-30-pqz-verifier-service.md#VS-0080) plans (`requestId`, digests, authentication) stay that rule's;
this spec adds no second file for them and does not restate them. SPECIFIED. The file holds op 17's
request row, `payWithTax/relayer` ([PPX-0063](2026-12-22-pqz-pool-taxed-payment.md#PPX-0063); 2026-12-26, BUILT).

## 8. Tests that can fail

Each is shown red once, through `scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), in the
round that builds the rule. The two rows of §1 are the positive controls.

| What is changed, one at a time | Must go red |
|---|---|
| The SDK sends `op.args.p` as a decimal string | VWF-0006 |
| The SDK's answer reader takes `chainId` only as a JSON number | VWF-0007 |
| The node sends one extra top-level field | VWF-0009 |
| The node's answer reader takes `validUntil` only as a string | VWF-0010 |
| The service's request struct renames one field, the file not regenerated | VWF-0004's `--check` |
| The service's answer serializer writes `validUntil` as a string, the file regenerated | VWF-0007 and VWF-0010 (both clients) |
| The service drops `deny_unknown_fields` from `Op`, the file regenerated | the generator aborts: the "unknown field inside `op`" case decodes (VWF-0004) |
| One request row is removed from a scratch copy of the file | each reader's count assertion |
| The SDK's fake verifier accepts any body | a VWF-0008 test that sends a refused row's body and expects the row's code |

## 9. Out of scope

- **The job's `pqz_verdict` sub-object** between the SDK and the node
  ([NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)). That is the node's job API, another exchange. The same class
  of fault can live there (the SDK's test above also checks that the job carries `p` as a string); a fixture for the
  job API is the node's to specify.
- **What a client does with an answer**: which signer it asks, failover and `strict_majority`, the median
  `validUntil`, retries, expiry, the commitment point. The SDK's rules and the lifecycle spec (proposal S3); for the
  pools, [PQP-0096](2026-11-30-pqz-anonymity-sdk.md#PQP-0096) to PQP-0105.
- **The service's checks outside the decode path**: the chain, statement-length and proof-system refusals and the
  body-size bound (VWF-0001), then everything from its first chain read on (the statement rebuild, the keys, the
  proof). The service's own tests.
- **A client's bound on an answer.** The file holds only what the service writes, so no row makes a client refuse an
  answer that is too large or too deep. Those bounds are each client's own rule with its own tests: `ANSWER_MAX` and
  the depth bound in `clients/scaas-rpc/src/node.rs`, `max_response_bytes` in `scaas-node/src/pqz.rs`.
- **What is signed**: `pqz/<set>/verdict.json`, unchanged.
- **The mailbox transport** and a store's rows: not built; VWF-0012 covers them when they are.

## 10. Open, for the owner

1. **Reading ARCH-POS-0035.** This spec reads "neither spec defines the other's behaviour" as allowing one file that
   the service generates and the node reads: the file pins the shared wire protocol, and §6 asks of the node only
   that its client code agrees with it. If the owner reads the ruling as also forbidding a node test that depends on
   a file the service writes, §6 falls away and the node pins the exchange in `docs/node/` by its own means.
2. **Where the built rules live.** The header proposes that each party's rule moves to that party's own document
   when built (a `VS-n` in the verifier-service spec, a `CLI-RPC` or `CLI-SDK` rule, a `NODE-JOB` rule). The
   alternative is one cross-layer rule in the index of proposal S7 that all three link.
