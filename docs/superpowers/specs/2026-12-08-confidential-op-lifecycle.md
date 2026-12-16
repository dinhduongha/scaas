# Spec: the lifecycle of one confidential operation, with a verdict (the SDK)

2026-12-08. Each section and rule names its status: **BUILT** where code and tests exist on `dev` at `ff4fe85ce`
(checked by path and test name; no test was run to write this page), else **SPECIFIED**. Everything cryptographic is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Proposal S3 of the
[specs README](README.md#specs-still-to-write-l1-to-l4); reviewed four times by Fable; revision 5 is final: the owner cancelled the Codex review (2026-12-08). Zether ≠ PQZ: every row says which one it is about.

**Layer.** L4, the SDK (`clients/scaas-sdk`, through `clients/scaas-rpc` and the `ua-rs` facades).

**Depends on.**

| Below or beside | State |
|---|---|
| [core L0 index](2026-12-02-core-l0.md) | reviewed and audited (2026-12-02, 2026-12-05) |
| [core L1 index](2026-12-05-core-l1.md), [core L2 index](2026-12-05-core-l2.md) | written; **review pending** |
| [ua-rs-sign](2026-11-05-ua-rs-sign.md), [no-decryption-oracle](2026-11-06-no-decryption-oracle.md) (L3) | reviewed by Fable and Codex |
| [scaas-sdk spec](2026-11-17-scaas-sdk.md), [scaas-rpc spec](2026-11-17-scaas-rpc.md) (L4) | reviewed by Fable |
| [verdict wire fixture](2026-12-08-verdict-wire-fixture.md) (proposal S5, this spec's input for the exchange) | written 2026-12-08; **review pending** |
| [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) (the lean service) | reviewed; not built |
| [refusal parity](2026-12-08-refusal-parity.md) (proposal S6) | written 2026-12-08; **review pending** |

It closes only after the L1 and L2 indexes, S5 and S6 are reviewed clean
([ARCH-POS-0022](../../review.md#ARCH-POS-0022)).

**What this spec is.** The rules of a confidential operation are in
[scaas-sdk.md](../../clients/scaas-sdk.md): [CLI-SDK-0008](../../clients/scaas-sdk.md#CLI-SDK-0008) (prepare, review),
[CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009) (quote, write ahead, send),
[CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010) (the order of a decrypting operation, the verdict, the
commitment) and [CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018) (an operation ends on a chain fact). They
win over this page. They are written as running text, rule by rule; no page shows the operation as one machine, and
the core L0 audit found about ten P2 faults in the transitions between those rules (§1). This spec:

1. draws the machine those rules and the code make today (§3, §4, §5: a model with a pointer per transition, no new
   rule);
2. adds the rules the machine still lacks (§6, ids `OPL-n`, all SPECIFIED).

**Rule ids.** `OPL-n`, local to this spec. When built, each moves into
[scaas-sdk.md](../../clients/scaas-sdk.md) under a `CLI-SDK` id with its `docs/decisions/<ID>.md` entry.

**Contents.** [1 Why](#1-why) · [2 Scope](#2-scope) · [3 States](#3-states) · [4 Steps](#4-steps) ·
[5 Calls by state](#5-calls-by-state) · [6 Rules the machine lacks](#6-rules-the-machine-lacks) ·
[7 Tests that can fail](#7-tests-that-can-fail) · [8 Out of scope](#8-out-of-scope) ·
[9 Open, for the owner](#9-open-for-the-owner) · [10 Owner rulings](#10-owner-rulings)

**Revision 2 (2026-12-08).** After the Fable review of S3 to S6 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: B-2 (OPL-0005: a Pending row is not sent while
another row of its lane and nonce is committed), B-3 (the state Committed for an `at-request` row, written not
droppable at step 7; its crash row), B-4 (the state Imported; OPL-0009 for a Pending row at an export), B-5 (a Ready
row whose new verdict is refused: its cell, and its reason in OPL-0008), B-6 (OPL-0008: what has left for a Pending
row), B-7 (OPL-0004 and §9 point 3: the replacement waits behind the earlier payer transaction), B-9 (OPL-0003: the
inequality, and what a lying head can cause), B-10 (the third cause of Pending), B-11 (only a Pending row can be
dropped), B-12 (OPL-0007: the classes the review-quote tests run), D-1 (CLI-SDK-0010's "next `submit`" is behind
the code), D-2 (OPL-0007 takes BCF-0003's set of outcomes once that is ruled).

**Revision 3 (2026-12-08).** After the second Fable review. Rows fixed: R2-B-1 (OPL-0005 (a) holds by the order of
submission: the later row of a lane and nonce wins, the earlier one is held, also when both are Pending; its §7
row), R2-B-2 (the held row's clause in §5's `resume` and `resend` cells; `resend` answers `Argument`), R2-B-3
(OPL-0009's title says Pending; its closing sentence, untrue of a row refused at simulation, is removed).

**Revision 4 (2026-12-08).** After the third Fable review, its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)) and an owner ruling of 2026-12-08 (§10). Row fixed: R3-B-2. The
hold of OPL-0005 (a) and its order record are removed: the `submit` that writes a row removes the Pending rows of
its lane and nonce in the same write, and a removed row is never sent. §5's `submit` cell and §7's two rows follow;
the "Held" clauses of §5 and revision 3's two §7 rows are gone.

**Revision 5 (2026-12-08).** After the fourth Fable review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: R4-B-1 (OPL-0005 (a) says what a lane is; §10's
sentence and one §7 control row follow), R4-B-2 (§5's `drop_unsent` cell says the guard against a call in flight is
not built; its §7 row covers `drop_unsent`), R4-B-5 (§6's opening sentence; the diagram's second exit of Pending),
R4-B-6 (a controller call: the ruling of §10 covers `hand_off` too; §10 states what happens to an operation submitted
after the Pending row was sent).

## 1. Why

The core L0 audit of 2026-12-05 (Fable and Codex, areas D, E and G) found these in the SDK's handling of one `OFFCHAIN`
PQZ debit. All are fixed in code; each was a transition no rule described.

| Finding | The transition that had no rule |
|---|---|
| G-1, D-2 | `submit` after a refused verdict answered an error and no id, but kept the signed row; a later `resume` sent it with no holder action; no call could drop it |
| D-1, G-2, Codex G-5 | a later attach signed the payer's transaction with the old quote's payer nonce |
| E-1, Codex G-4 | after the attach the verdict request was gone: an expired verdict could not be fetched again without a new prepare and signature |
| Codex G-2, D-4 | a path change while the verdict was pending ran a signed quote: the signed operation reached an RPC before any verdict; an explicit `resend` skipped the attach and answered success with nothing sent |
| Codex D-5 | a pending row's deadline was judged by the device's clock, and `validUntilBlock` was ignored |
| D-7, Codex D-10 | `hand_off` took a confidential debit that the importer refuses |
| Codex G-1, D-1 | the review quote of a successful preview made requests a refused preview did not |
| Codex D-7 | the reads of a verdict request were marked as reads that feed a decryption |

## 2. Scope

**In.** One confidential operation of the core tokens on an EVM chain, from `prepare` to its terminal state:

| Class | Operations | Decrypts in `prepare` | Verdict |
|---|---|---|---|
| Zether debit | transfer, multi-recipient transfer, unshield, unshield-unwrap | yes | none |
| PQZ debit, `PRECOMPILE` token | the six PQZ debits | yes | none (the precompile verifies on chain) |
| PQZ debit, `OFFCHAIN` token | the six PQZ debits | yes | **yes** |
| Confidential, without a proof of the holder's | shield, wrap-shield, roll-over, `mtxPrepareAcc` | no | none |

**Not in.** The anonymity pools: their client behaviour toward the verifier service is
[PQP-0096](2026-11-30-pqz-anonymity-sdk.md#PQP-0096) to PQP-0105 and the
[Zether pool's SDK spec](2026-11-30-zether-anonymity-sdk.md); OPL-0001 says what their build takes from this page.
The other chain families (PLANNED). A disclosure (`verifyTransferAmount`): the SDK has no disclosure call
([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010), "A disclosure"). The node's handling of a job
([job-api](../../node/job-api.md#NODE-JOB-0022)).

## 3. States

**BUILT** (`clients/scaas-sdk/src/op/state.rs` `Row`, `src/events.rs` `InFlight`, `src/op/submit.rs`, `src/op/follow.rs`), except the state Committed, which is SPECIFIED. An operation is in exactly
one of these. "Row" is the operation's row in the SDK's state item `sdk.state` (public data only).

| State | Where it lives | Row `state` / detail | Means |
|---|---|---|---|
| **Prepared** | the SDK's table, in memory | no row | built, reviewable, quotable; nothing signed |
| **Pending** | row | `signed` / `VerdictPending` | `OFFCHAIN` debit, `at-send` only: signed and written ahead, no verdict attached. No signed byte has left the SDK |
| **Committed** (SPECIFIED, [OPL-0005](#OPL-0005)) | row | the plan names the detail | `OFFCHAIN` debit, `at-request` only: signed and written ahead, no verdict attached; the authenticated request (it carries `pqzAuth`) has left or is about to. Past its commitment point: never dropped |
| **Ready** | row | `signed` / `Signed` | signed and written ahead; for an `OFFCHAIN` debit its checked verdict is attached. Not known to be sent |
| **Refused at simulation** | row | `signed` / `SimRefused` | a self-relay whose simulation refused it; never broadcast by this SDK |
| **Sent** | row | `sent` / `Queued`, `Sent`, `TxIncluded`, `GivenUpByEveryNode`, `BroadcastRejected`, `TxFinalFailed`, `TxReplaced` | the signed bytes went to a gateway or an endpoint at least once |
| **Imported** | row | `imported` / `Imported` | came with an imported profile ([CLI-UPR-0018](../../clients/scaas-sdk.md#CLI-UPR-0018)): every row of the export that was not Ended. Its stored state only: never read on the chain or sent until the holder's word, `Op::follow_imported`, which makes it Sent |
| **Ended** | row, kept for the retention time | `landed`, `reverted`, `consumed`, `expired` | a chain fact ended it ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) |

```mermaid
stateDiagram-v2
  [*] --> Prepared: prepare
  Prepared --> Prepared: quote (no row, no signature)
  Prepared --> Ready: submit (sign, write ahead); no verdict needed
  Prepared --> Pending: submit on an OFFCHAIN token (sign, write ahead)
  Pending --> Ready: verdict asked, checked, attached
  Pending --> Pending: verdict refused or unreachable
  Pending --> [*]: drop_unsent (row removed)
  Pending --> [*]: a later submit or hand_off on its lane and nonce (row removed, SPECIFIED)
  Ready --> Sent: send
  Ready --> RefusedAtSimulation: self-relay simulation refused
  RefusedAtSimulation --> Sent: resend, simulation passes
  Sent --> Sent: resend (same operation)
  Ready --> Ready: verdict expired or of a past epoch, asked and attached again
  Ready --> Ready: verdict expired, the new request refused (not sent)
  Prepared --> Committed: submit, at-request (SPECIFIED)
  Committed --> Ready: verdict asked, checked, attached
  Committed --> Ended: chain fact
  Imported --> Sent: follow_imported (the holder's word)
  Sent --> Ended: chain fact
  Ready --> Ended: chain fact
  Pending --> Ended: chain fact (expired, or the lane's nonce spent)
  RefusedAtSimulation --> Ended: chain fact
```

## 4. Steps

**BUILT** unless a cell says SPECIFIED. One row per step, in order. "Leaves the device" names every request of the
step and who receives it. The pointers are to [scaas-sdk.md](../../clients/scaas-sdk.md) and to the tests of
`clients/scaas-sdk/tests/confidential_pqz.rs` (PQZ) and `tests/confidential.rs` (Zether).

| # | Step (call) | What the SDK does | Leaves the device | Signature made | Payer nonce | Rule; test |
|---|---|---|---|---|---|---|
| 1 | **prepare** (`prepare_<op>`) | reads the fixed word set at one final block, the lane nonce, the head's time and the review quote's public inputs; **then** calls the facade, which decrypts and proves; then builds the operation offline | reads to the chain profile's endpoints, marked as feeding a decryption; **nothing after the facade's prove call**, on success or refusal | none | none read | CLI-SDK-0010 "Order of a decrypting operation"; `prepare_requests_equal_for_every_outcome` |
| 2 | **review** | the prepared value lists every field with its source; an `OFFCHAIN` debit shows `commitment` | nothing | none | none | CLI-SDK-0008; CLI-SDK-0010 "The review field `commitment`" |
| 3 | **quote** (`Op::quote`) | decrypting operation: computed from step 1's inputs, the L1 figure locally. Operation without decryption: reads freshness, the gateways, the payer | decrypting: **nothing**. Without decryption: public reads | none ("the quote never makes or sends a signature") | decrypting: the session's floor is shown, no read. Without decryption: the endpoints' pending nonce, never below the session's floor | CLI-SDK-0009; CLI-SDK-0010 "The review quote sends nothing either"; `review_quote_requests_equal_for_every_outcome` |
| 4 | **confirm** | the app shows the review and the quote and takes the holder's word; in the SDK the confirmation **is** the call of `submit` with that quote | nothing | none | none | CLI-SDK-0009 "the user confirms it"; the CLI's `confirm_op` |
| 5 | **submit: checks** | the quote's path and caps; freshness by the chain's head; the gateways; the final block; an earlier operation of the same message on the lane answers with its id | public reads of the send's own standing | none | — | CLI-SDK-0009 |
| 6 | **submit: sign** | signs exactly the prepared value under its `ua-rs` check: the holder's `pqzAuth` or owner statement, then the envelope | nothing | the holder's, once | — | CLI-SDK-0008 |
| 7 | **submit: write ahead** | writes the row (`signed`); an `OFFCHAIN` debit's row keeps the verdict request, the signatures and the quote for the row's life | a decrypting self-relay: one public read of the payer's code and nonce, **after** the confirmation and before the write. Nothing signed; a signature made before a failed write never leaves | the payer's transaction of a self-relay without a verdict, before the write | without decryption: the quote's. Decrypting, no verdict: the one read here. With a verdict: none yet (step 9) | CLI-SDK-0009 "Write ahead"; `decrypting_self_relay_payer_checked_at_submit` |
| 8 | **verdict request** (`OFFCHAIN` only) | reads the token's verifier state; asks a verifier the chain profile lists | plain public reads; the request body `{token, chainId, op, statement, proof, pqzVerifierEpoch}` to the verifier. It carries no `pqzAuth`: its receiver cannot land the operation. **SPECIFIED:** the authenticated request, direct or on a store | none | — | CLI-SDK-0010 "The verdict … belongs to `submit`"; `offchain_verdict_asked_at_submit`, `verdict_reads_are_plain`; the exchange: [verdict wire fixture](2026-12-08-verdict-wire-fixture.md) |
| 9 | **check and attach** | checks the answer (signer and shape, epoch, `statementHash`, `proofHash`, `validUntil`); attaches it; rebuilds the job and the calldata; keeps the verdict beside the request | nothing | the **payer's** transaction of a self-relay, signed here over the new calldata. No holder signature | fresh: the endpoints' pending nonce, never below the session's floor; the floor moves | `verdict_checked_before_attach`, `deferred_self_relay_takes_a_fresh_payer_nonce` |
| 10 | **send** | self-relay: simulates the signed calldata, then broadcasts. Gateway: posts the same body to the gateways chosen | the signed operation: **the commitment point** of an `at-send` operation | none | a refused simulation of a row never broadcast gives its nonce back | CLI-SDK-0009; CLI-SDK-0010 "What has left the client" |
| 11 | **follow** | reads the chain profile's final block for the executed event, the lane's nonce, the deadline | public reads | none | — | CLI-SDK-0018 |

**The verdict refused or unreachable at step 8 or 9.** `submit` still answers the row's id; the row is **Pending**;
`Op::refusal` names why; nothing was sent to a node (`verdict_unreachable_sends_nothing`,
`refused_verdict_answers_the_row_and_drops`). A third cause gives the same state: the payer's transaction refused at
the attach (`PreparedStale`: the quote's fee cap is below the chain's base fee). Each `resume` then asks a verdict
and stops at the same point; the exit is a `resend` on the same path with a new quote.

**An expired verdict.** Before every send of a row that holds a verdict request, the SDK checks that the attached
verdict still holds: its `validUntil` not past and its epoch equal to the token's at the final block. If not, it asks
and attaches again as steps 8 and 9, **with no new holder signature**: `pqzAuth` binds the statement and the proof,
never the verdict (`expired_verdict_fetched_again_gateway`, `expired_verdict_fetched_again_self_relay`,
`stale_epoch_verdict_fetched_again`).

**The commitment point** ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010),
[CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md)). An operation is a public commitment once what can land it has left.

| `commitment` | Transport of the verdict request | The point | Status |
|---|---|---|---|
| `at-send` | today's request, without `pqzAuth` | step 10 | BUILT |
| `at-request` | the authenticated request (it carries `pqzAuth`), direct or on a store | step 8; the row is written Committed at step 7, before the request leaves ([OPL-0005](#OPL-0005)) | SPECIFIED |

Before the point a Pending row can be dropped (§5); a Ready row cannot (it is not known to be unsent). After it, a refused verdict does not mean the operation cannot land: the
row stays in flight until a chain fact ends it.

## 5. Calls by state

**BUILT** (`src/op/submit.rs`, `src/op/handoff.rs`), for a confidential operation. A cell names the outcome; a name
in code font is the error answered, with nothing written or sent.

| Call | Prepared | Pending | Ready | Refused at simulation | Sent | Ended |
|---|---|---|---|---|---|---|
| `quote` | a quote | — | — | — | — | — |
| `submit` | signs, writes, goes on; the Pending rows of its lane and nonce are removed in that write (OPL-0005 (a), SPECIFIED) | `PreparedUnknown` (the prepared value was taken) | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` |
| `hand_off` | `Argument`: a confidential kind is never handed off | — | — | — | — | — |
| `resume` | — | asks the verdict again while the row is unexpired **by the chain's head**; attached, it is sent; else it stays Pending | sent (its verdict checked first). Its verdict expired and the new request refused: not sent, it stays Ready, and **nothing is recorded** (OPL-0008 changes that) | not sent | not sent | — |
| `resend`, same path | — | asks again; still none: `VerdictRefused` | sent (its verdict checked first); its verdict expired and the new request refused: `VerdictRefused` | simulated and sent again; `PreparedStale` if a later write of the payer took its given-back nonce | the same operation sent again (its verdict checked first) | `Argument` |
| `resend`, other path | — | `Argument`: a row waiting for its verdict keeps its path | re-quoted for the new path, the quote kept; a self-relay's transaction signed again | as Ready | as Ready | `Argument` |
| `drop_unsent` | — | the row is removed (BUILT); a call that held it in memory does not write or send it afterwards (OPL-0005 (a), SPECIFIED: not built, a `resume`, `resend` or `submit` in flight can today write it again and send it) | `Argument` | `Argument` | `Argument` | `Argument` |
| cancel of the lane's nonce (its own operation) | — | allowed; the row ends `consumed` | the same | the same | the same | — |
| `revise` (SPECIFIED; a pool withdraw that carries a chosen change, [PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093), [ZAP-0059](2026-11-30-zether-anonymity-sdk.md#ZAP-0059); re-review 7, L6-15; re-review 8, Z-25, Z-27, L6-22, L6-23) | — | — (an unsigned pool entry is Ready once proved and written ahead, OPL-0001's Change of 2026-12-09, so is never Pending; for a relayer-bound PQZ withdraw handed to the gateway without a verdict, the `OFFCHAIN` verdict is the bound relayer's, asked after intake, [PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170), not a state of the SDK's operation) | no job of the operation read `dead`, no attempt landed and a relayer of the list holds no live job of it: the next attempt with the caller's revised change or payout, an operation object quoted, confirmed and submitted in the same group; every relayer of the list holding a live job of it ([ZAP-0060](2026-11-30-zether-anonymity-sdk.md#ZAP-0060), [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)): `NoFreeRelayer`, zero proofs and zero posts, the kept choice unchanged; else `Argument`. Its `submit` checks the same again: a job read `dead` or an attempt landed since gives `Argument`, zero posts, the kept choice unchanged and no attempt added | as Ready | as Ready | `Argument` |

Tests: `pending_verdict_path_change_refused`, `path_change_persists_the_quote`,
`hand_off_of_a_confidential_debit_refused`, `pending_verdict_expiry_by_the_chain_head`,
`refused_verdict_answers_the_row_and_drops`. `resume` is the app's call (the CLI's `op resume`); the SDK runs no
loop of its own.

Two states have no column of their own:

- **Imported** (BUILT): `follow_imported` makes the row Sent and reads and sends nothing; before it, `resend` and
  `drop_unsent` answer `Argument`, `revise` answers `Argument` with zero reads, proofs and sends, and `resume` passes
  the row by; after it, `revise` on an operation whose sealed chosen change is absent (an export carries none) is
  `Argument` too (re-review 8, P4-34, L6-23). After
  `follow_imported` the row is in the Sent column, with one difference: a `resend` that self-relays a gateway
  operation needs `Op::resend_imported` (`ConfirmationMissing` otherwise).
- **Committed** (SPECIFIED, OPL-0005): every cell is Pending's, except `drop_unsent`: `Argument`.

CLI-SDK-0010 says a refused or unreachable verdict "is asked again at the next `submit` or resume". That sentence is
behind the code: a second `submit` of the prepared value is `PreparedUnknown`; only `resume` and `resend` ask again.
It is corrected when these rules move into [scaas-sdk.md](../../clients/scaas-sdk.md).

**Crash recovery.** **BUILT** for the rows marked with a test; the others follow from the code and have no test of
their own (OPL-0006).

| The process stops | On disk | The next `resume` |
|---|---|---|
| before the write ahead (steps 5, 6) | nothing | nothing: the prepared value and its signature are gone; nothing left the SDK |
| after the write, before the verdict is asked or answered | Pending | asks the verdict; attaches; sends |
| the same, an `at-request` row (SPECIFIED) | Committed | asks the verdict, the same request; attaches; sends. `drop_unsent` refuses it whether or not the request had left |
| after the attach in memory, before the row is written again | Pending | asks again, the same request; attaches; sends |
| after the attached row is written, before the send | Ready | checks the verdict still holds, else asks again; sends (Codex G-4) |
| after a send, before the row is written `sent` | Ready | sends the same bytes once more |
| after the row is written `sent` | Sent | nothing; only the user's `resend` sends it again |

## 6. Rules the machine lacks

All **SPECIFIED**: none is built, and none is an owner ruling but OPL-0005 (a) (§10). They are this spec's proposals
for the next change.

<a id="OPL-0001"></a>**OPL-0001 — One machine for every confidential operation.** Every confidential operation of
the SDK is in exactly one state of §3, and every public call on it is a cell of §5. A new operation class (the pool
operations of [PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116) and of the Zether pool's SDK spec, a disclosure, a
signed roll-over) names its states from §3 and adds its columns to §4 and its row to §2 before it is built; it adds
no private state beside the row and no call that sends outside §5. A class that needs a state §3 does not have
changes this page first.

**Change (owner 2026-12-09): a pool operation's rows.** A pool operation is not one row. Each attempt (each signed
build; for an unsigned pool entry, each proved build with its relayer, fee and block bound) and each transaction of
the operation is one row, in a state of §3 as it stands. The rows of one operation carry the same group id, a public
field of the row; that field is all this page gains, and no state is added. An unsigned pool entry has no lane: it
is Ready once proved and written ahead, and its lane, nonce, `drop_unsent` and cancel cells are "—"
([PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116): a direct call, no lane nonce of the user's, no cancel; the
controller's reading of the ruling). The one to three transactions of a PQZ pool operation,
and both attempts of the Zether pool's relayer failover (ZAP-0059), are rows of one group. A second step that waits
for a chain fact is signed only once that fact is final (ZAP-0077's Change of the same day), so no row is signed and
held.

<a id="OPL-0002"></a>**OPL-0002 — A call in a state that has no cell is refused by name.** A call on an operation in
a state for which §5 shows "—" answers a named error and writes and sends nothing. The table is the test: one test
per cell that is not "—", and one per "—" cell that a caller can reach, each asserting the outcome and the number of
requests made (zero for a refusal).

<a id="OPL-0003"></a>**OPL-0003 — Every deadline of a row is judged by the chain.** An envelope's `validUntil` and
`validUntilBlock` are already judged by the chain's head (`fresh`, `live`; Codex D-5). The attached verdict's
`validUntil` is not: `verdict_holds` and the attach's check compare it with the SDK's clock
(`clients/scaas-sdk/src/op/submit.rs`, `src/confidential/verdict.rs`). The contract compares it with the block's
time. The SDK judges a verdict's `validUntil` against the head's timestamp it read for that step: the verdict holds while
`validUntil ≥ head time + margin`, the margin from its configuration (a `Limits` value; the plan fixes its default;
never a figure read from the answering endpoint). The block that includes the transaction is later than the head,
so the margin is added to the head's time, never taken from it. A device clock that is behind then no longer sends
a verdict the contract refuses, and one that is ahead no longer asks for a new verdict it does not need. The head's
time comes from the chain profile's endpoints ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); one that lies
about it can make the SDK send a verdict the contract refuses (a cost) or ask for a new one without need, never
make an operation land that should not.

**Change (owner 2026-12-09):** the margin's default is 180 s.

<a id="OPL-0004"></a>**OPL-0004 — The payer's nonce, one rule per step.** The payer's transaction of a self-relay
takes its nonce at these points and no other:

| When the payer's transaction is signed | Nonce |
|---|---|
| `submit`, an operation without decryption | the quote's (read by the quote: pending, never below the session's floor) |
| `submit`, a decrypting operation without a verdict | read at `submit`, after the confirmation (the quote showed the floor, without a read) |
| every attach of an `OFFCHAIN` debit: the first, one after an expired or stale verdict, one after a path change to self-relay | fresh at the attach, the floor moved by the signing |
| `resend` of a row refused at simulation whose nonce was given back and taken since | none: `PreparedStale` |

These are today's behaviours, gathered ([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009) holds the first and
the last; the module doc of `submit.rs` the others). The rule added: **a row never keeps a payer transaction whose
calldata is not the row's calldata.** After every attach the stored transaction is the one signed over the attached
calldata, and the previous one is not sent again by this SDK. **Known cost:** a previous transaction already
broadcast with an expired verdict may still be mined; it reverts and its payer pays its gas. And the order: every
attach takes the payer's **pending** nonce, so while the previous transaction (payer nonce N) is still in the pool
the replacement is signed at N+1 and cannot be mined before N is mined or replaced; with N underpriced it waits
behind it. The operation is not lost by that: the row can be resent on the other path (§5), and any relayer may land
the signed operation. The operation lands at most once: the lane's nonce is the contract's.

<a id="OPL-0005"></a>**OPL-0005 — After the commitment point, the lane's nonce is held; before it, nothing is.** From
an operation's commitment point until a chain fact ends it, the SDK prepares no other operation on its lane and nonce
(CLI-SDK-0010 states this as a controller call, SPECIFIED). This rule adds the two edges. (a) Before the point, a
Pending `at-send` row holds nothing: `drop_unsent` ends it, and the holder may prepare another operation on that lane
and nonce while it is Pending. A lane is what the nonce view is read with: the chain, the contract, `from` and `batch`
(and `target`, where the view takes one); an operation without a lane removes no row. The call that writes that
operation's row (`submit`, or `hand_off` of a public operation) removes the Pending rows of its lane and nonce in the
same write, as `drop_unsent` does, and a removed row is never sent: a call that held it in memory writes and sends it
only if it is still in the store. Two Pending rows of one lane and nonce never exist. (b) An
`at-request` row is never Pending. `commitment` is decided in `prepare` from the configuration alone, so the row is
written ahead at step 7 already in the state Committed (§3), before the authenticated request leaves; no
interruption then leaves a droppable row for an operation a verifier or a store can land.

<a id="OPL-0006"></a>**OPL-0006 — Each interruption point has a test.** For each row of §5's crash table, a test
stops the SDK at that point (a store that fails the next write, or a fresh `Sdk` over the same store), calls
`resume`, and asserts the requests made and the row's state. The built tests cover a row cut before its send and a
Pending row; the rows "after the attach in memory" and "after a send, before the row is written `sent`" have none.
The `at-request` row's test comes with its build: stopped after the write ahead, the row is Committed and
`drop_unsent` answers `Argument`.

<a id="OPL-0007"></a>**OPL-0007 — The request trace is equal for every outcome, per class and per step.** The paired
trace comparison (a covered and an uncovered debit make the same requests) is required for every class of §2 that
decrypts, at both steps that could tell: `prepare` (step 1) and the review quote (step 3). For `prepare` it exists
for the PQZ debits and for the Zether transfer, multi-recipient transfer and unwrap forms
(`prepare_requests_equal_for_every_outcome`, `zether_prepare_requests_equal_for_every_outcome`; the multi-recipient
and unwrap rows were added at `afb013dca`, `runs/2026-12-05-core-l0-afix-mutants.txt`). For the review quote,
`zether_review_quote_requests_equal_for_every_outcome` runs the four Zether debits (transfer, unshield,
unshield-unwrap, multi-recipient transfer), and `review_quote_requests_equal_for_every_outcome` runs four of the six
PQZ debits (op 1, op 7, an unshield and an unshield-unwrap, on a `PRECOMPILE` and an `OFFCHAIN` token); the rule
is that each class of §2 that decrypts is a row of both, so the two other PQZ debits are missing. The pair compared
today is a covered and an uncovered debit; once [BCF-0003](2026-12-08-before-confirmation.md#BCF-0003) is ruled, the
set of outcomes compared is that rule's (each refusal of the facade), stated there and not here. CLI-SDK-0010 still says the Zether multi-recipient transfer
"has no such paired comparison yet": that sentence is behind the code and is corrected with this rule.

**Change (owner 2026-12-09): which pool operations decrypt in `prepare`.** Every pool `prepare` that proves over a
note the wallet received is a class "that decrypts" for this rule and for
[BCF-0001](2026-12-08-before-confirmation.md#BCF-0001): a withdraw of either form and each of its steps, a ragequit
and the cooperative exit's proof, and the hidden deposit. Each takes §2's order, the request-free quote and the
paired traces at both steps. A pool wallet's scan stays outside, as S4's §7 puts it.

<a id="OPL-0008"></a>**OPL-0008 — What the holder sees in each state.** The operation's public state carries, for a
Pending row: that nothing that can land it has left (its statement and proof went to the verifier asked), the
reason's code (`Op::refusal`), the deadline by which it expires, and that `drop_unsent` ends it. For a Ready row
whose attached verdict expired and whose new request was refused: the reason's code, recorded at `resume` as it is
for a Pending row (today `resume` records nothing for it and the row reads as signed, with no reason); the row stays
Ready. For a row past its commitment point: that it may still land until its deadline or until its
nonce is spent, whatever a verifier or a node answered. Every front-end shows these from the SDK's state and adds no
wording of its own that says "failed" for a row that is not Ended
([CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009): "no caller reads a send error as not paid").

<a id="OPL-0009"></a>**OPL-0009 — An export carries no Pending row.** A Pending row is not written
into a profile export ([CLI-UPR-0018](../../clients/scaas-sdk.md#CLI-UPR-0018) rules what an export holds). Today
the export marks it `imported` with its verdict request; on the other device `follow_imported` makes it Sent although
no signed byte ever left, `drop_unsent` then refuses it, and a `resend` sends it for the first time, also after the
first device dropped it. Each of those steps needs the holder's word on the second device, so nothing is sent
unattended; the fault is that the row's state there is false.

## 7. Tests that can fail

Each new test of §6 is shown red once through `scripts/mutant_guard.py`
([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)). The audit's own mutants for the built transitions are in
`runs/2026-12-05-core-l0-afix-mutants.txt`.

| Changed, one at a time | Must go red |
|---|---|
| `verdict_holds` compares with the device's clock, the device set behind the chain | OPL-0003's test: a verdict past the head's time is sent |
| `drop_unsent` accepts a Ready row | OPL-0002's cell test |
| `resend` on another path accepts a Pending row | `pending_verdict_path_change_refused` (built) |
| the attach keeps the row's previous payer transaction | OPL-0004's test: the stored transaction's calldata equals the row's |
| one request is added after a successful proof of the Zether multi-recipient transfer | OPL-0007 |
| `resume` after a stop between the attach and the write sends without asking | OPL-0006 |
| a `prepare` on the lane and nonce of a row past its commitment point succeeds | OPL-0005 |
| a `submit` or a `hand_off` on a lane and nonce leaves an earlier Pending row of it | OPL-0005 (a) |
| a `submit` removes a Pending row of another chain or contract with equal `from`, `batch` and `nonce` | OPL-0005 (a) |
| a `resume` holding a Pending row writes or sends it after a `submit` or a `drop_unsent` removed it | OPL-0005 (a) |
| an `at-request` row is written Pending at step 7 | OPL-0005 (b), OPL-0006: `drop_unsent` removes it |
| an export keeps a Pending row | OPL-0009 |
| `resume` records nothing for a Ready row whose new verdict request is refused | OPL-0008 |

## 8. Out of scope

- The wire of the verdict exchange: the [verdict wire fixture](2026-12-08-verdict-wire-fixture.md) and the
  [verifier-service spec](2026-11-30-pqz-verifier-service.md).
- What may leave the device before the confirmation, as one rule over every layer: proposal S4. §4's column "Leaves
  the device" reports what CLI-SDK-0010 already rules for steps 1 to 3.
- Which verifier is asked, failover, `strict_majority` and the median `validUntil`: CLI-SDK-0010 and
  [scaas-rpc](../../clients/scaas-rpc.md).
- Gas figures and caps: CLI-SDK-0009.
- A `bls12381-multi` group or an `msig` as the holder of a confidential debit: PLANNED in CLI-SDK-0009 and
  CLI-SDK-0010; not modelled here.

## 9. Open, for the owner

1. **The controller calls inside CLI-SDK-0010.** The review field `commitment` and "no other operation is prepared
   on a committed nonce" are recorded there as controller calls the owner may override. OPL-0005 builds on the
   second. If the owner overrides it, OPL-0005 falls with it.
2. **A Pending row and time.** A Pending row is retried at every `resume` until its envelope's deadline by the
   chain's head. The holder chose that deadline when it signed. This spec keeps that and adds no shorter limit of the
   SDK's own. The owner may want one (for example: a Pending row older than a configured age is only retried by an
   explicit `resend`).
3. **The known cost of OPL-0004** (a broadcast transaction with an expired verdict may be mined and revert, at the
   payer's cost). The alternative is to sign the replacement at the same payer nonce with a higher fee when the row
   is Sent, so only one of the two can be mined, and the replacement does not wait behind an underpriced earlier
   transaction as it does today (OPL-0004); it adds a fee rule this spec does not propose.

## 10. Owner rulings

Owner, 2026-12-08, on OPL-0005 (a). It binds now; SPECIFIED, not built.

1. **A `submit` on a lane and nonce that holds a Pending row drops that row.** When the holder submits an operation B
   on a lane and nonce that holds a Pending row A, A is removed in the write that stores B's row, and A is never
   sent.

Controller call, 2026-12-08 (the owner may override it): the ruling covers every call that writes a new row on a lane
and nonce, `submit` and `hand_off`.

What follows from the code today, and is no new rule: `prepare` takes the lane's nonce from the contract's view and
reads no row of the SDK, and `batch` is a field of the caller's request. So while A is Pending, a second debit on the
same `batch` is prepared at A's nonce, and its `submit` drops A; on the same chain and contract, only another `batch`
is another lane. The operation list shows it: A's row is gone and B's is there. A retry of the same message is
unchanged: it answers A's id and writes nothing. When B is prepared while A is Pending and submitted after A was
sent, nothing is removed and both are sent: one lands, the other ends `consumed`, a self-relay's payer pays for the
failed transaction, and no funds are lost.
