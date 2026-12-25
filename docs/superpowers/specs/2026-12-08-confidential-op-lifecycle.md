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

**Revision 6 (2026-12-22): the Zether pool's classes.** OPL-0001 asks a new class to add its row to §2, its
columns to §4 and its cells to §5 before it is built. This revision adds them for the Zether anonymity pool, from
[ZAP-0077](2026-11-30-zether-anonymity-sdk.md#ZAP-0077), [ZAP-0059](2026-11-30-zether-anonymity-sdk.md#ZAP-0059), [ZAP-0060](2026-11-30-zether-anonymity-sdk.md#ZAP-0060) and
[ZAP-0084](2026-11-30-zether-anonymity-contract.md#ZAP-0084), with the owner's rulings of 2026-12-09 (the Changes under OPL-0001, OPL-0007 and
ZAP-0077). It adds no rule and no state; the one field the page gains is the group id (§3). Where those sources are
silent, the cell says so and §9 point 4 lists it. Nothing of the PQZ pool is added.

**Revision 7 (2026-12-22).** After the Fable review of revision 6 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: 1 (§5 gains the next attempt's cells; `resume`'s
Sent cell), 2 (§4: what each row of a group ends on), 3 and 7 (the registry writes end `landed`, `reverted` or
`consumed`, never `expired`; the Ended values per class in §3), 4 (§5's `resend`: the two paths are gateway and
self-relay; another gateway is the same path), 5 (a pool row's `relayer_bound` is false), 6 (the direct
exclusion's states as built), 8 (the cooperative exit signs at `submit`), 9 (the hold's silence names `aspSeq` and
the request's `seq`), 10 (hidden sets). A controller call of the L4 plan answers one silence of §9 point 4.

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
| Zether pool: public deposit | `zether_anon_deposit_public` | no | none |
| Zether pool: hidden deposit | `zether_anon_deposit_hidden` | yes | none |
| Zether pool: withdraw | `zether_anon_withdraw` (legs `PUBLIC` and `ZETHER`) | yes | none |
| Zether pool: hidden-amount withdraw | `zether_anon_withdraw_hidden` | yes | none |
| Zether pool: ragequit | `zether_anon_ragequit` | yes | none |
| Zether pool: cooperative exit | `zether_anon_ragequit_prove` (the note's owner), `zether_anon_ragequit_sign` (the depositor) | `…_prove`: yes. `…_sign`: no | none |
| Zether pool: ASP root | `admin::zether_anon_set_asp_root` | no | none |
| Zether pool: exclusion, direct | `admin::zether_anon_exclude`, a native holder | no | none |
| Zether pool: exclusion, relayed | `admin::zether_anon_exclude`, by the router | no | none |
| Zether pool: payment KEM version | `zether_anon_publish_kem` | no | none |
| Zether pool: published request | `zether_anon_publish_request` | no | none |

**The Zether pool's classes** (SPECIFIED; revision 6). The named call is the class's `prepare` and answers the
prepared value (the L4 plan's controller call 8). "Decrypts" is the owner's ruling under
[OPL-0007](#OPL-0007): every pool `prepare` that proves over a note the wallet received, and the hidden deposit.
No Zether class has a verdict: the token's verifiers check each proof on chain, so no class is ever Pending or
Committed (§3), and steps 8 and 9 of §4 do not exist for them. A lane is what the class's counter view is read with
([OPL-0005](#OPL-0005)); "none" means the entry carries no counter of the user's.

| Class | Entry; who sends it ([ZAP-0084](2026-11-30-zether-anonymity-contract.md#ZAP-0084)) | Signature | Lane (the counter view and what it is read with) | Rows of one operation | States of §3 |
|---|---|---|---|---|---|
| public deposit | `mtxPoolDepositPublic`; anyone, fee 0 | the depositor's | `poolNonce(ua)`: the chain, the token, the depositor's UA ([ZAP-0017](2026-11-30-zether-anonymity-contract.md#ZAP-0017)). No `from` or `batch` | one | Prepared, Ready, Sent, Imported, Ended |
| hidden deposit | `mtxPoolDepositHidden`; anyone; relayer-bound (its transfer pays `t.beneficiaryUA`) | the depositor's | the transfer's `sendCounter`: the chain, the token, the depositor's Zether account. Every Zether debit of that account advances the same counter ([ZAP-0077](2026-11-30-zether-anonymity-sdk.md#ZAP-0077), "Consumed") | one per attempt: each build for another relayer is re-signed at the same `sendCounter` with a fresh `t.salt` ([ZAP-0059](2026-11-30-zether-anonymity-sdk.md#ZAP-0059)) | Prepared, Ready, Sent, Imported, Ended |
| withdraw, hidden-amount withdraw | `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`; anyone; relayer-bound (`ctx` binds `relayer` and `fee`) | none: the proof is the authority | none ([OPL-0001](#OPL-0001)'s Change). One nullifier per note: at most one attempt lands | one per attempt: each proved build with its relayer, fee and block bound (another relayer, a stale root, a revision; ZAP-0059, [ZAP-0060](2026-11-30-zether-anonymity-sdk.md#ZAP-0060)) | Prepared, Ready, Refused at simulation (a self-relay only), Sent, Imported, Ended |
| ragequit | `mtxPoolRagequit`; anyone, fee 0 | the depositor's (over the statement and `proofHash`, [ZAP-0022](2026-11-30-zether-anonymity-contract.md#ZAP-0022)) | none: the signed struct carries no counter; the nullifier is single-use | one | Prepared, Ready, Sent, Imported, Ended |
| cooperative exit | the same entry, built by the depositor's wallet from the owner's handoff | the depositor's, at the `submit` of the value `…_sign` prepared (§4 step 6); `HandoffMismatch` is answered at that prepare, before anything is signed | none, as the ragequit | `…_prove` writes no row (below); one row, created when `…_sign` is submitted | `…_sign`: as the ragequit |
| ASP root | `mtxPoolSetAspRoot`; anyone, fee 0 | `aspUA`'s | `aspSeq`: the chain, the token; the entry's `seq` is `aspSeq + 1` ([ZAP-0026](2026-11-30-zether-anonymity-contract.md#ZAP-0026)). The counter is the token's | one | Prepared, Ready, Sent, Imported, Ended |
| exclusion, direct | `poolExclude`; a native holder of bit 5 | none of a UA: the native key signs the transaction | none of a UA: the native account's transaction nonce (the [SDK's native send](2026-11-17-scaas-sdk.md#85-native-keys-and-evm-sends)) | one per signed build: a rebuild after `AssociationPathStale` is confirmed and signed again (ZAP-0077's issuer row) | as built for a native send: Prepared, Ready (the row `signed`), Sent (`sent`), Imported, Ended by `tx_state` (`clients/scaas-sdk/src/op/follow.rs` `native_state`) |
| exclusion, relayed | the router's `mtxZetherPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)) | the holder's, over the router op | the router's lane, as every router op: `mtxNonceFor(target, …)` ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) | one per signed build, as the direct form | Prepared, Ready, Refused at simulation (a self-relay), Sent, Imported, Ended |
| payment KEM version | the registry's `setPaymentKemKey`, a standalone registry write; self-relayed from a native payer to `holderOf(ua)` (ZAP-0077) | the UA's record signature | none: the record's version is single-use (`UAKemVersion`) | one per write. A first receive is up to three writes (version 1, the dedicated version, the request), each its own row | Prepared, Ready, Refused at simulation, Sent, Imported, Ended |
| published request | the registry's `setPaymentRequest`, a standalone registry write, sent the same way | the UA's record signature | the registry's request count for the UA and the token: the record's `seq` is taken from it (ZAP-0077's row) | one per write. A republication under a new KEM version is its own row | Prepared, Ready, Refused at simulation, Sent, Imported, Ended |

- **Attempts and steps share a group id** (OPL-0001's Change, owner 2026-12-09; §3). The operation's public state
  is read over its group by ZAP-0077: landed when one attempt lands (the result names the matching attempt or
  attempts), expired when each attempt has; an earlier attempt stays live until it lands, is consumed or expires
  at its own block bound.
- **No row is signed and held for a chain fact** (owner 2026-12-09; ZAP-0077's Change (a)). A later step that waits
  for a record (the dedicated version after version 1, the request after its version, a republication after the new
  version) is prepared and signed only once that record has landed at a final block; its row is created then, in
  the same group. Until then the step has no row and is shown as pending. What the SDK keeps to know that the step
  is owed is not a row and not a state of this page: ZAP-0078's owed-step record keeps it (§9 point 4).
- **`zether_anon_ragequit_prove` writes no row.** It is a `prepare` that decrypts (the reads first, then the
  facade's proof, nothing after: step 1) and whose output is the handoff, not a prepared value: it signs nothing,
  sends nothing and has no `submit`. `zether_anon_ragequit_sign` proves nothing and opens no note: it checks the
  handoff with the public verifier and builds the entry from it alone (ZAP-0077's ragequit row). The ruling of
  2026-12-09 names the exit's proof only; nothing says `…_sign` decrypts.
- **"Relayer-bound" here is the pool's binding, not the row's built flag.** A withdraw's `ctx` and a hidden
  deposit's transfer bind who is paid, so a node sends only the job that pays it and the entry goes to one
  relayer's gateway (ZAP-0059); the sender stays free (ZAP-0084). The built row field `relayer_bound` says that an
  envelope binds its sender; a pool entry has no envelope, and its row's `relayer_bound` is false.
- **A hidden set's pool operations are session-only** ([ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078),
  [CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004)): nothing of them is written to disk, they are dropped
  at lock, and those still in flight are listed then. "Written ahead" and §5's crash rows do not hold for them, and
  a sent attempt can still land after its row is gone.
- **The exclusion is a governance action** outside the pool's gateway rule (ZAP-0077); it is in this table because
  its call is the pool's. The payment KEM entries carried inside a UA registration are the account module's
  registration ([ZAP-0077](2026-11-30-zether-anonymity-sdk.md#ZAP-0077)'s registration rows), not a class of this page.

**Not in.** The PQZ anonymity pool: its client behaviour toward the verifier service is
[PQP-0096](2026-11-30-pqz-anonymity-sdk.md#PQP-0096) to PQP-0105, and its rows are added by its own L4 plan. The
Zether pool's calls that send nothing (the scans, a payment request's issuance, the opening calls, custody, the
view keys, the auditor's scan): they are not operations. OPL-0001 says what a pool's build takes from this page.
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

**The group id** (SPECIFIED; [OPL-0001](#OPL-0001)'s Change, owner 2026-12-09). A row carries a group id, a public
field. The rows of one pool operation (its attempts, and the writes of a sequence of steps) carry the same one; an
operation of one row is a group of one. It is the only field this page gains for the pools, and it is no state:
each row is in a state of this table on its own. The field's name is the L4 plan's (its controller call 12). A
Zether pool row is never Pending and never Committed (§2). The Ended values a row of each class can take (§4 gives
the fact behind each):

| Class | Ended values |
|---|---|
| both deposits, both withdraws, the ragequit, the cooperative exit | `landed`, `consumed`, `expired` |
| ASP root | `landed`, `consumed`, `expired`; a post shown "sequence passed" is stored `consumed` ([ZAP-0077](2026-11-30-zether-anonymity-sdk.md#ZAP-0077)) |
| exclusion, relayed | `landed`, `consumed`, `expired` (CLI-SDK-0018) |
| exclusion, direct | `landed`, `reverted`, `consumed` (a native send: `tx_state`) |
| payment KEM version, published request | `landed`, `reverted`, `consumed`; never `expired`: a registry write has no block bound |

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

**The Zether pool's classes** (SPECIFIED; revision 6; the tests are the L4 plan's Task 28 and the tasks of each
call). Steps 2 (review), 4 (confirm) and 5 (submit: checks) are the table's for every class. No class has steps 8
and 9. The commitment point of every class is step 10: nothing that can land the entry leaves before it. A cell
names what differs from the table and its rule.

| Class | 1 prepare | 3 quote | 6 sign | 7 write ahead; the payer's transaction | 10 send | 11 follow: the row ends on |
|---|---|---|---|---|---|---|
| public deposit | no decryption: public reads, none keyed by a note ([ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056)) | public reads (CLI-SDK-0009) | the depositor's, once (below the table) | row written Ready; no payer transaction | `POST /v1/op` to the gateways whose verified announce lists the entry in `fee0_entries` ([ZAP-0089](2026-12-08-zether-anonymity-node.md#ZAP-0089)); none: `SubmitPathNone`, zero sends (ZAP-0077) | landed: its label in the `poolDeposits` pages and `leaves[leafIndex]` the leaf it built. Consumed: the label there with another leaf, or absent with `poolNonce(ua)` past the build's. Expired: `validUntilBlock` below a final block, the record absent |
| hidden deposit | decrypts: the table's order, nothing after the facade's proof ([OPL-0007](#OPL-0007)'s Change; CLI-SDK-0010) | nothing leaves (OPL-0007's Change) | the depositor's, once per attempt (below the table) | row written Ready; no payer transaction | to its relayer's gateway only; never the same bytes to another gateway (ZAP-0059) | as the public deposit, the counter the account's `sendCounter`; expired at the earlier of the entry's `validUntilBlock` and `t.validUntilBlock` |
| withdraw, hidden-amount withdraw | decrypts and proves, as the hidden deposit; the roots read at the head ([ZAP-0060](2026-11-30-zether-anonymity-sdk.md#ZAP-0060)) | nothing leaves; the token fee is the relayer's schedule's, shown at the confirmation (ZAP-0077, "A withdraw's token fee") | none: nothing is signed by the holder; the proof of step 1 is the authority (ZAP-0084) | row written Ready once proved (OPL-0001's Change). A self-relay: the payer's transaction, its nonce read here, after the confirmation ([OPL-0004](#OPL-0004)'s row for a decrypting operation without a verdict) | to its relayer's gateway only. A self-relay only on the user's explicit choice, after the display names the link (ZAP-0059) | per row. `landed`: the nullifier in the `poolSpends` pages with kind 1 or 3 and this attempt's values (ZAP-0077; the result says `payout: proven` or `unproven`). `consumed`: the nullifier there with other values (another attempt of the group, another operation, another device of the seed) or with kind 2 (a `CREATOR` depositor's ragequit: shown revoked). `expired`: this attempt's `validUntilBlock` below a final block, the nullifier unspent |
| ragequit | decrypts and proves, as the withdraw | nothing leaves | the depositor's, once | row written Ready; no payer transaction | as the public deposit (`fee0_entries`) | landed: its nullifier with kind 2. Consumed: the nullifier there with another kind. Expired: as the withdraw |
| cooperative exit | `…_prove`: decrypts and proves, returns the handoff, ends there. `…_sign`: no decryption; public reads and the local check, `HandoffMismatch` before any signature | `…_sign`: public reads | at `submit`: the depositor's, once | as the ragequit | as the ragequit | as the ragequit |
| ASP root | no decryption; public reads | public reads | `aspUA`'s, once | row written Ready; no payer transaction | as the public deposit (`fee0_entries`, for this token) | landed: the ring slot of its `seq` holds its root while `seq ≤ aspSeq < seq + 30`. Consumed: that slot holds another root in the same range. `aspSeq < seq`: not landed yet, the row stays Sent. `aspSeq ≥ seq + 30`: ended, shown **sequence passed** (ZAP-0077). Expired: `validUntilBlock` below a final block with `aspSeq < seq` |
| exclusion, direct | no decryption; the `siblings` from state by the tree call | public reads | the native key signs the transaction | the native send's | the native transaction | only a decisive `tx_state` of that transaction: final success `landed`, final revert `reverted` (another holder's exclusion first: `LabelExcluded`), replacement `consumed`. The label's `excluded` flag alone decides nothing (ZAP-0077) |
| exclusion, relayed | as the direct form | public reads | the holder's, once per signed build; after `AssociationPathStale` the rebuilt entry is shown and confirmed again before it is signed again | as a router op (CLI-SDK-0009); a self-relay's payer nonce is the quote's (OPL-0004's row for an operation without decryption) | the `admin` module's path for relayed router ops (CTR-GOV-0034); none: `SubmitPathNone` | CLI-SDK-0018's facts: the router's executed event, its lane's nonce, the deadline |
| payment KEM version, published request | no decryption; public reads; the dedication checks before any send (ZAP-0077's rows) | public reads; no request made before the confirmation carries a signature (ZAP-0077's registration row, of `setPaymentKemKey`) | the UA's record signature, once | row written Ready; the payer's transaction, its nonce the quote's (OPL-0004's row for an operation without decryption) | self-relayed from a native payer to `holderOf(ua)`; no gateway route takes it; no payer: `SubmitPathNone`, zero sends and zero posts (ZAP-0077) | the registration row's reads (ZAP-0077; `src/op/follow.rs` `registry_state`). `landed`: the record present on a decisive read at a final block, whoever sent it. `reverted`: the payer's transaction final and failed with the record absent at a final block at or after the receipt's. `consumed`: the payer's transaction replaced with the record absent; for a published request also the token's count past its `seq` with another record at that `seq` (ZAP-0077's row calls the request dead). Never `expired` |

**A deposit's signature** (public and hidden; pre-merge review of L4, 2026-12-25). `ua-rs` builds and signs a deposit in one
call over the confirmed terms ([ZAP-0075](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0075)), so the signature is made by the
build, not at `submit`. It stays in the prepared value: shown to no one, in no request and in no row before `submit`
([BCF-0002](2026-12-08-before-confirmation.md#BCF-0002)), and dropped with a declined review. The ragequit, the cooperative
exit and the ASP root are signed at `submit`.

**The rows of one group** (a withdraw's or a hidden deposit's attempts; ZAP-0059, ZAP-0077). One read ends them
together: the row of each attempt the landed record matches is `landed`, every other row of the group is `consumed`
at that read, and the group is read `landed`. A kind-1 record cannot tell apart two attempts built for two
relayers at one fee: both rows are `landed`, the result names both and says the relayer paid is not known from
state (ZAP-0077, "Attempts the record cannot tell apart"). With no record, each row is `expired` at its own block
bound, and the group only when each row is.

Every fact of the last column is read at the chain profile's final block from the ordered pages and the own-UA
counters the wallet already reads, never by a read keyed by the note (ZAP-0077, "When an operation ends"). A
gateway's job status is a hint ([ZAP-0091](2026-12-08-zether-anonymity-node.md#ZAP-0091)): it changes what is shown and ends no row, a job read
`dead` included (ZAP-0060). **No pool operation has a cancel** (ZAP-0077): a sent row is shown as live until one of
its facts ends it, never as cancelled or failed.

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

**The Zether pool's classes** (SPECIFIED; revision 6; one test per cell by [OPL-0002](#OPL-0002), the L4 plan's Task
28). The table above holds for a pool row; this one gives each call's cell for the classes of §2. There is no
Pending column: no class is ever Pending or Committed. "Self-relayable" is a class with a self-relay: either
withdraw on the user's choice, the relayed exclusion, the two registry writes. The direct exclusion is a native
send: its row is `signed`, then `sent`, and the Ready, Sent and Ended cells below hold for it, its one path the
native transaction.

| Call | Prepared | Ready | Refused at simulation (self-relayable only) | Sent | Ended |
|---|---|---|---|---|---|
| `quote` | a quote; of a class that decrypts, with no request (§4) | — | — | — | — |
| `submit` | signs (a withdraw: nothing to sign), writes the row Ready with its group id, goes on to the send. It removes no row: only a Pending row is removed by [OPL-0005](#OPL-0005) (a), a Pending row is an `OFFCHAIN` PQZ debit's, and a lane names its contract | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` |
| `hand_off` | `Argument`: a pool entry is a direct call with no envelope to hand off (ZAP-0084); the relayed exclusion (a router op, with a target) and the registry writes are not among the token rows the importer takes, so `hand_off` refuses them as built | — | — | — | — |
| `resume` | — | sent: a proved attempt is a Ready row, which `resume` sends (ZAP-0060) | not sent | not sent; nothing is built or posted because of a job's status (ZAP-0060) | — |
| `resend`, same path | — | sent | simulated and sent again; `PreparedStale` if a later write of the payer took its given-back nonce | the same bytes again. A withdraw or a hidden deposit on the gateway path: to its relayer's gateway only; to another gateway `Argument` (the next relayer is the next attempt, below). A fee-0 entry: to any gateway that lists it in `fee0_entries` | `Argument` |
| `resend`, other path (the paths are the gateway and a self-relay) | — | a withdraw, gateway to self-relay: only on the user's explicit choice after the display names the link; re-quoted for that payer, the payer's transaction alone signed, the stored call bytes, proof, relayer and fee unchanged (ZAP-0059). A withdraw, self-relay to the gateway: the same call bytes to its bound relayer's gateway, when the row holds the gateway body; else `Argument`. A path the class does not have (§9 point 4): `Argument`, zero sends | as Ready | as Ready | `Argument` |
| `drop_unsent` | — | `Argument`: only a Pending row can be dropped | `Argument` | `Argument` | `Argument` |
| cancel of the lane's nonce | — | — for every pool entry: none has a lane nonce of the user's, and no pool operation has a cancel (ZAP-0077). The relayed exclusion alone keeps the table's cell, on the router's lane (CLI-SDK-0018, whose facts ZAP-0077 keeps for it) | the same | the same | — |
| `revise` | — | either withdraw: the row above. Every other class: `Argument` | as Ready | as Ready | `Argument` |
| the next attempt (a call of the page's; its name is the build's, §9 point 4) | — | either withdraw or a hidden deposit, after a relayer's refusal, a timeout or a stale-root answer, while no job of the operation has read `dead` and no attempt has landed: one attempt for the next relayer of the list that holds no live job of the operation, a new row of the same group. A withdraw: `ctx` bound to that relayer and its fee, a new proof against the newest roots, from the terms kept with the operation. A hidden deposit: re-signed at the same `sendCounter` with a fresh `t.salt`. A new fee is shown and confirmed again, unless the first confirmation covered the whole list at one fee; the attempt is sent once built, never held (ZAP-0059, ZAP-0060). No such relayer: `NoFreeRelayer`, zero proofs and posts. A job of the operation read `dead`, or an attempt landed: `Argument`, nothing built; a further attempt is the caller's new call, a new operation and group (ZAP-0060). A chosen change the new fee does not leave: `Argument` before any proof (`revise`). Every other class: `Argument` | as Ready | as Ready | `Argument` |

An Imported pool row is as the list below says; its `resend` to a self-relay takes `Op::resend_imported`, naming
the displayed contract. OPL-0005's hold after the commitment point is stated for a lane and nonce: an attempt of
the same group is the same operation and is not held (ZAP-0059 signs a hidden deposit's next attempt at the same
`sendCounter`), and a withdraw and a ragequit have no lane. Whether the hold binds another operation on a
deposit's counter is not stated (§9 point 4).

Of the crash table below, a pool row can reach the first row (nothing on disk: the prepared value, a proof with
it, is gone) and the last three (Ready, Ready, Sent); the rows of a verdict cannot occur.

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

4. **Where the sources of revision 6 are silent** (the Zether pool's classes). The page states each and adds no
   rule for it.
   - **The lane of a signed pool entry.** ZAP-0077 says a pool entry has "no lane nonce of the user's"; a public
     deposit is checked against `poolNonce(ua)` and a hidden deposit against the account's `sendCounter`, and
     ZAP-0077 reads both to decide Consumed. §2 names those counter views as the class's lane in OPL-0005's sense
     and keeps ZAP-0077's consequence (no cancel). Whether OPL-0005's hold after the commitment point stops the
     SDK from preparing another operation on that counter (a second public deposit, a plain Zether transfer of the
     account) is ruled nowhere; the same holds for the ASP's `aspSeq` and for a published request's `seq`.
   - **A path a class does not have.** ZAP-0077 gives the fee-0 entries and the hidden deposit the gateway door
     only, the registry writes a self-relay only, and ZAP-0059 allows a self-relay for either withdraw. No rule
     names the error a `resend` answers when it asks such a row for the other path. A controller call of the L4
     plan (2026-12-22; the owner may override it), not a rule of a spec: `Argument`, zero sends. A first `submit`
     with no path stays `SubmitPathNone` (ZAP-0077).
   - **The call that builds the next attempt.** ZAP-0059 and ZAP-0060 say what the SDK builds after a refusal, a
     timeout or a stale root, and when it builds nothing; neither names the call. §5 gives its cells; its name
     and its home are the build's (the L4 plan's controller call 1).
   - **The relayed exclusion's cancel.** ZAP-0077 says "no pool operation has a cancel" and, in the next sentence,
     that the relayed exclusion keeps CLI-SDK-0018's facts (the router's event and nonce). §5 reads the first as
     said of pool entries and leaves the router lane's cancel as CLI-SDK-0018 has it.
   - **An ASP root shown "sequence passed": closed.** [ZAP-0077](2026-11-30-zether-anonymity-sdk.md#ZAP-0077)
     (2026-12-22) names its stored value: `consumed`, or `landed` where a final read holds the event of its own root.
   - **A published request's end.** ZAP-0077's "When an operation ends" lists a payment KEM version and not a
     published request; the request's own row says pending "until it lands or is dead (the token's count passed
     its `seq`)". §4 takes that row and stores that end as `consumed`.
   - **A step that is owed and not yet signed: closed** (owner 2026-12-09, 2026-12-22). It has no row. The owed-step record of
     [ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078) (Change of 2026-12-22) keeps it, and after a restart it is
     signed only on a new confirmation.
   - **`zether_anon_ragequit_prove`.** No rule gives it a state. §2 reads ZAP-0077's output column: it returns
     the handoff and writes no row.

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
