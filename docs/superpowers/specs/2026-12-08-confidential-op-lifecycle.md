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
2. adds the rules the machine lacked (§6, ids `OPL-n`): OPL-0002 to OPL-0009 are BUILT for the token debits
   ([scaas-sdk.md](../../clients/scaas-sdk.md#CLI-SDK-0010)) but for the wasm32 pause of OPL-0007; OPL-0001, the state
   Committed, the pools' classes and OPL-0010 are SPECIFIED.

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

**Revision 8 (2026-12-25): the PQZ pool's classes.** (Revisions 6 and 7 are the Zether pool's classes, written by
its own round.) [OPL-0001](#OPL-0001) asks a new class to add its row to §2, its columns to §4 and its cells to §5
before it is built. This revision adds them for the PQZ anonymity pool, as Task 26, Step 1 of its
[L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md) asks, from
[PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116), [PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091),
[PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092), [PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093),
[PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101), [PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104) and
[PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124), with the owner's rulings of 2026-12-09 (the Changes under
OPL-0001, OPL-0007 and PQP-0116). It adds no rule and no state; the one field the page gains is the group id (§3).
Where those sources are silent or do not agree, §9 point P lists it (answered in revision 9).
Nothing of the Zether pool is added. Zether ≠ PQZ: the two pools' rows are never one row.

**Revision 9 (2026-12-25).** After the Fable review of revision 8 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: F1 (every open cell of §3, §4 and §5 has its
outcome), F2 (a ragequit on an `OFFCHAIN` token is Committed and never droppable; §3's Committed row names it), F3
(where a case is shared with the Zether pool's rows of revision 7 the value is revision 7's: the registry writes'
ends, `relayer_bound`, `hand_off`, the router lane's cancel; the two exclusions stay two router entries), F4 (a
public deposit's `consumed`), F5 (attempts of a continuation the state cannot tell apart), F6 (the next attempt is
a `prepare` that decrypts), F7 (a published request's `seq` in the hold), F8 (a first receive's writes), F9 (an
exclusion's rows), F10 (a hidden set's sent attempts); after the fix check: N1 (a public deposit and an ASP root take the
lane's cancel), N2 (the gates of a self-relay), N3 to N5 (wording). §9 point P is closed: it holds the eleven answers, two of
them controller calls of 2026-12-25 for the PQZ pool, which the owner may override.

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
| PQZ pool: hidden deposit | `pqz_anon_deposit_hidden` (step 1, then step 2), `pqz_anon_deposit_complete` (step 2 alone) | yes, each step ([OPL-0007](#OPL-0007)'s Change names the hidden deposit; step 2's recovery opens the creator memo of a deposit to another owner, [PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091)) | `PRECOMPILE` token: none. `OFFCHAIN` token: **yes**, each step |
| PQZ pool: public deposit | `pqz_anon_deposit_public` | no | none: the entry has no proof |
| PQZ pool: withdraw | `pqz_anon_withdraw` (the forms public, merged hidden and two-step; its transactions a withdraw or a step A, a step B, the link) | yes, each transaction | `PRECOMPILE`: none. `OFFCHAIN`: **yes**; for a relayer-bound entry it is the bound relayer's, not the SDK's |
| PQZ pool: ragequit | `pqz_anon_ragequit` | yes | `PRECOMPILE`: none. `OFFCHAIN`: **yes** |
| PQZ pool: cooperative exit | `pqz_anon_ragequit_prove` (the note's owner), `pqz_anon_ragequit_sign` (the depositor) | `…_prove`: yes. `…_sign`: no | as the ragequit, for the entry `…_sign` builds |
| PQZ pool: ASP root | `admin::pqz_anon_post_asp_root` | no | none |
| PQZ pool: exclusion, direct | `admin::pqz_anon_exclude`, a native holder | no | none |
| PQZ pool: exclusion, relayed | `admin::pqz_anon_exclude`, by the router | no | none |
| PQZ pool: payment KEM version | `pqz_anon_publish_kem`; the first receive's writes | no | none |
| PQZ pool: published request | `pqz_anon_publish_request`; its republication | no | none |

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

**The PQZ pool's classes** (SPECIFIED; revision 8). The classes are the calls of
[PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116) that send. The named call is the class's `prepare` and answers
the prepared value (the [L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md)'s controller call 12). "Decrypts" is the
owner's ruling under [OPL-0007](#OPL-0007): every pool `prepare` that proves over a note the wallet received, and the
hidden deposit. The entries, who may send each and their allow-list class are
[PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)'s; their wire rows are
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)'s. A lane is what the class's nonce view is read with
([OPL-0005](#OPL-0005)); "none" means the entry carries no nonce of the user's.

| Class, transaction | Entry; who sends it | Signature | Lane | Rows of one operation | States of §3 |
|---|---|---|---|---|---|
| hidden deposit, step 1 | `mtxPoolDepositHidden`, as its `UAEnvelope` twin only (PQP-0116; [PQP-0020](2026-11-30-pqz-anonymity-contract.md#PQP-0020)) | the depositor's: `pqzAuth`, then the envelope | the envelope's UA nonce `(from, batch, nonce)`, as a PQZ debit | one, in the deposit's group | those of the PQZ debit of its token kind (the rows above): on an `OFFCHAIN` token Pending or Committed by its `commitment` |
| hidden deposit, step 2 | `mtxPoolDepositComplete`, a direct call by anyone; at a gateway's door that lists step 2 for the token, through a job-API submitter, or by self-relay from a native payer ([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091)) | none: the entry is unsigned. On an `OFFCHAIN` token the depositor's signer signs its `poolNoteIn` request ([PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104)), which is no signature of the entry | none | one per proved build, in the deposit's group: step 1's when the store holds that row, else a group of one (a fresh install). A verdict renewed over the same proof is the same row; step 2 is proved again only when its struct expired or a proof-bound input changed (PQP-0091) | Prepared (the operation's prepared value; `pqz_anon_deposit_complete` answers one of its own, quoted and confirmed), Ready once proved and written ahead ([OPL-0001](#OPL-0001)'s Change), Refused at simulation (a self-relay only), Sent, Imported, Ended. Never Pending, never Committed |
| withdraw: a first spend (the public withdraw, the merged hidden withdraw, step A) | `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `mtxPoolWithdrawStepA`; a direct call, with `relayer ≠ 0` only from that address (PQP-0124) | none: the proof is the authority | none. One nullifier per note: at most one attempt lands ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)) | one per attempt: each proved build with its relayer, fee and block bound (the next relayer, a rebuild on a stale root, a revision, a self-relay; PQP-0093, [PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)) | as step 2 |
| withdraw: a continuation (step B, the link) | `mtxPoolWithdrawStepB`, `mtxPoolLink`; as a first spend; with `relayer = 0` anyone may send it (PQP-0093, "A committed fee below every quote") | none | none | one per proved build, in the group of its first spend. It is an obligation of the spending wallet, proved and sent again until it lands ([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091), "Two traversals") | as step 2 |
| ragequit | `mtxPoolRagequit`, a direct call by anyone; one of the signed direct entries' paths (PQP-0116: a gateway that lists it in `fee0_entries`, a job-API submitter, a self-relay from a native payer) | the depositor's `poolAuth`, in its arguments | none: its struct carries no nonce; the nullifier is single-use | one | Prepared, Ready, Refused at simulation (a self-relay only), Sent, Imported, Ended. On an `OFFCHAIN` token also Committed: written so at step 7, before its request leaves ([OPL-0005](#OPL-0005) (b)); never Pending |
| cooperative exit | the same entry, built by the depositor's wallet from the owner's handoff | the depositor's, at the `submit` of the value `…_sign` prepared (§4 step 6); `HandoffMismatch` is answered at that prepare, before anything is signed (PQP-0116) | none, as the ragequit | `…_prove` writes no row (below); one row, created when `…_sign` is submitted | `…_sign`: as the ragequit |
| public deposit | `mtxPoolDepositPublic`, a direct call by anyone; the signed direct entries' paths | the depositor's `poolAuth` | the UA nonce `(depositor, batch, nonce)`: its struct carries `batch` and `nonce` of the UA ledger's nonce map (PQP-0124), a lane in OPL-0005's sense. PQP-0116's "no lane nonce of the user's" holds for the unsigned entries (§9 point P, answer 2) | one | Prepared, Ready, Refused at simulation (a self-relay only), Sent, Imported, Ended |
| ASP root | `mtxPoolPostAspRoot`, a direct call by anyone; the signed direct entries' paths | `aspUA`'s `auth` | as the public deposit: `(aspUA, batch, nonce)` ([PQP-0038](2026-11-30-pqz-anonymity-contract.md#PQP-0038)) | one | as the public deposit |
| exclusion, direct | `poolExclude`; a native holder of bit 5 ([PQP-0037](2026-11-30-pqz-anonymity-contract.md#PQP-0037)) | none of a UA: the native key signs the transaction | none of a UA: the native account's transaction nonce (the [SDK's native send](2026-11-17-scaas-sdk.md#85-native-keys-and-evm-sends)) | one per signed build: a rebuild after its `path` went stale is confirmed and signed again | those of a native send, as built |
| exclusion, relayed | the router's `mtxPqzPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), the PQZ pool's own router entry: the Zether pool's is `mtxZetherPoolExclude`, and only the class, a router op, is common to them | the holder's, over the router op | the router's lane, as every router op ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) | one per signed build, as the direct form | those of a router op: Prepared, Ready, Refused at simulation (a self-relay), Sent, Imported, Ended |
| payment KEM version | the registry's `setPaymentKemKey`, a standalone registry write: self-relayed from a native payer to `holderOf(ua)`; no gateway route takes it (PQP-0116) | the UA's record signature | none: a version is used once (`UAKemVersion`) | one per write. A first receive is up to three writes (version 1, the dedicated version, the request), each a row of its own in one group | Prepared, Ready, Refused at simulation, Sent, Imported, Ended |
| published request | the registry's `setPaymentRequest`, sent the same way | the UA's record signature | the registry's request count for the UA and the token: the record's `seq` is taken from it (PQP-0116) | one per write. A republication under a new KEM version is a row of its own in the group of that version's write | as the payment KEM version |

- **One operation, one group** (OPL-0001's Change, owner 2026-12-09; §3). A hidden deposit's two steps, a
  withdraw's one to three transactions with every attempt of each, and the writes of a first receive or of a late
  dedication carry one group id. The operation's public state is read over its group: a multi-transaction step is
  one operation that ends only on chain facts (PQP-0116), and an earlier attempt stays live until it lands, is
  consumed or expires at its own block bound (PQP-0093).
- **No row is signed and held for a chain fact** (owner 2026-12-09; OPL-0001's Change). A later write that waits
  for a record (the dedicated version after version 1, the request after its version, a republication after the
  new version) is signed and sent only once that record has landed, final by the chain's rule (PQP-0116's rows);
  its row is created then, in the same group. Until then it has no row and is shown as pending. What tells the SDK
  that such a write is owed is the owed-step record of [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117): no row and no state of this
  page; after a restart the owed write is confirmed again before it is signed (owner 2026-12-22, there).
- **Nothing is proved ahead and held either** (PQP-0092, PQP-0101): the SDK builds no attempt for a relayer it
  does not then send it to, and none because a job read `dead`.
- **`pqz_anon_ragequit_prove` writes no row.** It is a `prepare` that decrypts (the reads first, then the facade's
  proof, nothing after: step 1 of §4) and whose output is the handoff, not a prepared value: it signs nothing,
  sends nothing and has no `submit`. `pqz_anon_ragequit_sign` proves nothing and opens no note: it checks the
  handoff by the contract-equivalent public check and builds the entry from it alone (PQP-0116's ragequit row).
  The ruling of 2026-12-09 names the exit's proof only; nothing says `…_sign` decrypts. `…_prove` stays a class
  of this table, with no state: OPL-0007's paired traces and
  [BCF-0001](2026-12-08-before-confirmation.md#BCF-0001) bind its `prepare`.
- **A relayer-bound entry** is a withdraw transaction whose `ctx` binds its relayer
  ([PQP-0026](2026-11-30-pqz-anonymity-contract.md#PQP-0026)): the token takes it from that address only, and its
  bytes go to that relayer's gateway only (PQP-0093). The built row field `relayer_bound` says that an envelope binds
  its sender; a pool entry but step 1 (the PQZ debit's envelope, with that debit's value) has no envelope, and its
  row's `relayer_bound` is false, a relayer-bound entry's too.
- **The verdict on an `OFFCHAIN` token** is asked by whoever's signer authorizes the request (PQP-0101, PQP-0104):
  the SDK for step 1 and a ragequit (the operation's own `pqzAuth` or `poolAuth`) and for step 2 (the depositor's
  signer); the bound relayer for a relayer-bound withdraw transaction, which the SDK hands over without a verdict
  ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170)): that verdict is no state of the SDK's operation (§5,
  `revise`). A withdraw transaction the user's own account sends (a self-relay, or an exit of "a committed fee
  below every quote") takes a request signed as PQP-0093 says; its row is Ready from the write ahead (§4).
- **A hidden set's pool operations are session-only** ([CLI-SDK-0004](../../clients/scaas-sdk.md#CLI-SDK-0004);
  the L4 plan's Task 6): their rows live in the session alone and are listed to the holder at lock. "Written
  ahead" and §5's crash rows do not hold for them; a sent attempt can still land after its row is gone, and a
  continuation that is owed is found again by the scan (PQP-0092).
- **The exclusion is a governance action**, in this table because its call is the pool's. The payment KEM entries
  carried inside a UA registration are the account module's registration (PQP-0116's registration row), not a
  class of this page.

**Not in.** The two pools' calls that send nothing. The Zether pool's: the scans, a payment request's issuance, the
opening calls, custody, the view keys, the auditor's scan. The PQZ pool's: availability,
the scans, a payment request's issuance (a first receive's writes are operations: the payment KEM version's and the published request's rows above), the dedications, the opening calls, `pqz_anon_request_auth`, custody, the
view keys, the auditor's calls, the read of a published request. They are not operations. The PQZ pool's client
behaviour toward the verifier service, which stays [PQP-0096](2026-11-30-pqz-anonymity-sdk.md#PQP-0096) to
PQP-0105. OPL-0001 says what a pool's build takes from this page.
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
| **Committed** (SPECIFIED, [OPL-0005](#OPL-0005)) | row | the plan names the detail | `OFFCHAIN` debit, `at-request` only (and a PQZ pool ragequit on an `OFFCHAIN` token, whose request always carries its `poolAuth`: revision 9, below): signed and written ahead, no verdict attached; the authenticated request (it carries `pqzAuth`) has left or is about to. Past its commitment point: never dropped |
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

**The group id; the PQZ pool's rows** (SPECIFIED; [OPL-0001](#OPL-0001)'s Change, owner 2026-12-09; revision 8). A
row carries a group id, a public field that holds nothing of a note. The rows of one pool operation (its
transactions, and the attempts of each) carry the same one; an operation of one row is a group of one. It is the
only field this page gains for the pools, and it is no state: each row is in a state of this table on its own. The
field's name is the plan's (the PQZ pool's [L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md), controller call 14).
Of the PQZ pool's rows two can wait for a verdict in a state of their own. A step 1 on an `OFFCHAIN` token is
Pending or Committed, as the PQZ debit it is. A ragequit on an `OFFCHAIN` token (the cooperative exit's entry too)
is **Committed**, never Pending: its request carries the proof and the operation's own `poolAuth`
([PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101), [PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104)), so whoever receives it can land the entry; by
[OPL-0005](#OPL-0005) (b) the row is written Committed at step 7, before the request leaves, and is never dropped.
No other PQZ pool row is Pending or Committed: an unsigned entry is Ready from its write ahead, also while the SDK
asks its verdict (OPL-0001's Change; the clause "its checked verdict is attached" of Ready is said of a debit). The
Ended values a row of each class can take (§4 gives the fact behind each):

| PQZ pool class | Ended values |
|---|---|
| hidden deposit, step 1 | the PQZ debit's ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)) |
| step 2, a first spend, the ragequit, the cooperative exit, the public deposit, the ASP root | `landed`, `consumed`, `expired` ([PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116), "When an operation ends") |
| a continuation (step B, the link) | `landed`, `expired` |
| exclusion, relayed | `landed`, `consumed`, `expired` (CLI-SDK-0018) |
| exclusion, direct | the native send's: `landed`, `reverted`, `consumed` |
| payment KEM version, published request | `landed`, `reverted`, `consumed`; never `expired`: a registry write has no block bound (the values of PQP-0116's registration row, one row for both KEM families) |

```mermaid
stateDiagram-v2
  [*] --> Prepared: prepare
  Prepared --> Prepared: quote (no row, no signature)
  Prepared --> Ready: submit (sign, write ahead); no verdict needed
  Prepared --> Pending: submit on an OFFCHAIN token (sign, write ahead)
  Pending --> Ready: verdict asked, checked, attached
  Pending --> Pending: verdict refused or unreachable
  Pending --> [*]: drop_unsent (row removed)
  Pending --> [*]: a later submit or hand_off on its lane and nonce (row removed)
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
| 7 | **submit: write ahead** | writes the row (`signed`); an `OFFCHAIN` debit's row keeps the verdict request, the signatures and the quote for the row's life | a decrypting self-relay: one public read of the payer's code and nonce, **after** the confirmation and before the write. Nothing signed; a signature made before a failed write never leaves. An L1 data fee priced before the write is asked over public bytes of the signed calldata's length, never over the signed bytes (review row SO-4; BUILT, `no_signature_leaves_for_the_l1_fee`). Stated exception, as built: a `Linea` chain profile's estimate runs the call and answers no fee for one that reverts, so the signed call goes to its endpoint before the row is written; closing it takes the row written before the pricing, an item of its own that no plan holds yet | the payer's transaction of a self-relay without a verdict, before the write | without decryption: the quote's. Decrypting, no verdict: the one read here. With a verdict: none yet (step 9) | CLI-SDK-0009 "Write ahead"; `decrypting_self_relay_payer_checked_at_submit` |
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

**A pool row names every own account that sent it** (review row S-13; controller call 2026-12-26; BUILT,
UNAUDITED; review rows AL-4 and AL-10, and the builder's five points, accepted by the controller the same day). The
row keeps one record per own account a transaction of the entry went out from (`tried`), with the highest nonce
such a transaction carried: a later nonce of the same account settles its earlier ones. A row keeps one
transaction's bytes, the last sender's, so the nonce is what still names an earlier account's transaction. The
record is written after the simulation and right before the broadcast: a transaction refused at its simulation
leaves none. No record means that nothing went out so far, not that nothing will: a row on the self path that is
still `signed` holds its relayer, because its first send is still to come (a `submit` under way or a `resume` sends
it), unless its last simulation was refused or its nonce is past at a final block without it (`TxReplaced`: another
transaction took it); an imported row with no record holds unless its stored detail is
`SimRefused` or `TxReplaced`, since the store it came from may still send it (review rows S-1, R-1). A row with a record holds the same
way while a transaction it carries is still to be sent: signed again at a further nonce and still `Signed`, with no
record of its payer at that nonce or above, it holds its relayer, because its recorded nonces may all be past while
the new transaction is not out yet (as built, `db5e34481`; taken as the rule by the controller, 2026-12-26: it errs
towards holding). A record is never cleared, and a later copy of the row
keeps every record either copy holds, for one account the higher nonce. A relayer the row holds (ZAP-0060) is free
again only when every recorded nonce is past at a final block, or at the first final block past the row's
`validUntilBlock`. That takes the place of the row's own words on its last transaction (final and failed,
replaced, refused at its simulation) and covers a stop after a broadcast. A nonce read with no answer, or one
that is not decisive under the majority option, holds. **The nonces are read at a block no later than the one
the row's own state is read at:** read after it, a transaction that lands between the two reads has its nonce
past while its row still looks live, and the relayer would be freed beside a payment that landed. Sent from one
account, moved to a gateway and then sent from a second, the row stays held while the first account's nonce
still stands, whatever became of the second's transaction. A row without the field is unknown, and held to that
block bound, only if it carries a transaction of an own account; a row that no own account sent and that waits for no
first send is not held by this rule. A new row starts with an empty list: absent and empty stay apart. Known limit:
after a failover another
endpoint may see two accounts of one client asked for together. *Tests:* `pool_relayer_held_by_first_account` (two
own accounts, the first's transaction pending: `NoFreeRelayer` after the second's failed and is final, and after a
restart; a nonce read with no answer: held; controls: the first's nonce past at a final block, and the block
bound passed: free; one account that sent twice has one record, the higher nonce; a row copied from a held copy
keeps both records; a transaction refused at its simulation leaves no record);
`pool_relayer_nonces_read_before_the_row` (a transaction of the first account lands between the nonce read and
the row's read: the nonce read still shows it standing, so the relayer is held in that call, and the next call
finds the row landed; with the two reads in the other order the relayer would be free while the row looks live).

**The PQZ pool's classes** (SPECIFIED; revision 8; the tests are the [L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md)'s
Task 26 and the task of each call). Steps 2 (review), 4 (confirm) and 5 (submit: checks) are the table's for every
class. A cell names what differs from the table and its rule; "8, 9" is empty on a `PRECOMPILE` token, where the
precompile verifies on chain, and for a class without a proof.

| Class, transaction | 1 prepare | 3 quote | 6 sign; 7 write ahead | 8, 9 the verdict (`OFFCHAIN` only) | 10 send | 11 follow: the row ends on ([PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116), "When an operation ends") |
|---|---|---|---|---|---|---|
| hidden deposit, step 1 | decrypts: the table's order, nothing after the facade's proof ([OPL-0007](#OPL-0007)'s Change). Before it: step 2 priced, a step-2 path required, the payee's request checked; a refusal sends nothing ([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091)) | nothing leaves (OPL-0007's Change) | as a PQZ debit: `pqzAuth`, then the envelope; the row written as the PQZ debit's. The hash of each delivery is kept with the operation before the send (the plan's Task 27) | the table's steps 8 and 9: the request is authorized by the operation's own `pqzAuth` ([PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104)) | as a PQZ debit; the `UAEnvelope` twin only | CLI-SDK-0018's facts (the envelope's event and UA nonce); its landing is also read from state: the deposit record whose `commitment` and salt are its own |
| hidden deposit, step 2 | proved once step 1's record is read and `depositNo` taken from it (PQP-0091); in `pqz_anon_deposit_complete` from the retained proof or from the seed and state (`poolRecover`). A `prepare` that decrypts: the table's order, nothing after the facade's call | priced before step 1, at the verifier's maximum proof length (PQP-0091). `pqz_anon_deposit_complete`: a quote of its own, with no request | nothing signed; row written Ready once proved, its `proofHash` recorded with the statement. A self-relay: the payer's transaction | the depositor's signer signs the `poolNoteIn` request after PQP-0104's check; the SDK asks and attaches the verdict, and the entry carries it ([PQP-0170](2026-12-08-pqz-anonymity-node.md#PQP-0170)). Renewed over the same proof; at a submitter or at a gateway's door as PQP-0091 says. The row is Ready meanwhile; its commitment point is step 8 | on the path chosen before step 1 (PQP-0091); retried with no deadline at the app's calls (the plan's controller call 3) | `landed`: the deposit's completion entry and its leaf. `consumed`: that record written by another operation. `expired`: its struct's `validUntilBlock` below a final block's number, the record absent |
| withdraw: a first spend | decrypts and proves, the table's order. Before the facade: the relayers and fees collected from the announces of the SDK's gateways, every mandatory continuation priced (PQP-0116's Change (a); the plan's Task 30) | nothing leaves: it reads the collected announces and issues no request (PQP-0116's Change (a)) | nothing signed: the proof of step 1 is the authority. Row written Ready once proved. A self-relay: the payer's transaction, its nonce read here, after the confirmation ([OPL-0004](#OPL-0004)'s row for a decrypting operation without a verdict) | relayer-bound: none in the SDK; handed over without a verdict, the bound relayer checks the proof at intake and obtains the verdict ([PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101), PQP-0170). Sent by the user's own account: the request signed as PQP-0093 says, the verdict asked and attached by the SDK before the send; the row is Ready meanwhile, its commitment point step 8 | to its relayer's gateway only, never the same bytes to another gateway. A self-relay only on the user's explicit choice, after the display names the link ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)) | per row. `landed`: its nullifier in the `poolSpends` pages with its event (1; 3 for step A), `leaves[changeIndex]` the change leaf it proved, the record's `salt` this attempt's, its `w` as the record holds it (0 for a hidden payout), `fee` and, where held, the recipient this attempt's. `consumed`: the nullifier there with another salt (another attempt of the group, another device), or with event 2 (a `CREATOR` depositor's ragequit: shown revoked, never paid). `expired`: this attempt's `validUntilBlock` below a final block's number, the record absent |
| withdraw: a continuation | as a first spend, over the recorded obligation; built with a `validUntilBlock` at least `release_margin_blocks` past its parent's (PQP-0116's Change (a); [NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032)) | as a first spend; `feeB` and `feeL` are fixed at the first spend (PQP-0093) | as a first spend | as a first spend; a dependent child's verdict only once its parent's record is canonical (PQP-0101) | as a first spend. With `relayer = 0`, from the recipient's own account or one the user names, after the display, never unasked (PQP-0093) | `landed`: its spend log entry (event 5 for step B, 4 for the link). Two live attempts of one continuation carry its record's salt and the fixed `feeB` or `feeL`, and the spend log holds the key and the event only: every attempt of it is then `landed`, and the result says the relayer paid is not known from state. `expired`: as a first spend; the obligation stays and is proved again ([PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)) |
| ragequit | decrypts and proves, the table's order; priced with the depositor's key class and the quorum first (`AnonExitUnfit`, PQP-0116) | nothing leaves | the depositor's `poolAuth`, once; row written Ready, on an `OFFCHAIN` token Committed. A self-relay: the payer's transaction, its nonce by OPL-0004's rows | the request is authorized by the operation's own `poolAuth` (PQP-0104); the SDK asks before it hands the entry to anyone (PQP-0101). The row is Committed meanwhile, its commitment point step 8; `resume` asks again | the signed direct entries' paths (PQP-0116); none: `SubmitPathNone`, zero sends | `landed`: its nullifier with event 2 and its own salt. `consumed`: the nullifier spent by another operation. `expired`: as a first spend |
| cooperative exit | `…_prove`: decrypts and proves, returns the handoff, ends there. `…_sign`: no decryption; public reads and the local check, `HandoffMismatch` before any signature | `…_sign`: public reads | at `submit`: the depositor's, once | as the ragequit | as the ragequit | as the ragequit |
| public deposit | no decryption: public reads; the payee's request checked (PQP-0116) | public reads (CLI-SDK-0009) | the depositor's `poolAuth`, once; row written Ready. A self-relay: the payer's transaction, its nonce the quote's (OPL-0004's row for an operation without decryption) | — | the signed direct entries' paths; none: `SubmitPathNone`, zero sends | `landed`: the depositor's UA nonce used, with its record. `consumed`: its UA nonce used with the record absent (another operation of the depositor on that nonce; PQP-0116's general wording does not fit a signed deposit, a text fix owed there). `expired`: `validUntilBlock` below a final block's number, the record absent |
| ASP root | no decryption; public reads, `aspSeq` among them | public reads | `aspUA`'s, once; as the public deposit | — | as the public deposit | `landed`: `aspUA`'s UA nonce used and its root in `poolAspRoots()` at a ring sequence above the `aspSeq` read when the post was built (an equal root pushed there by another post of `aspUA` too). `consumed`: the nonce used and the root not there at such a sequence, shown "not in the current window" or "root in the window by an earlier post". `expired`: as the public deposit |
| exclusion, direct | no decryption; public reads, the entry's `path` from state | public reads | the native key signs the transaction; the native send's row | — | the native transaction | the native send's facts. The deposit's `excluded` flag settles nothing; another holder's exclusion first: `Reverted` (`PoolAlreadyExcluded`) |
| exclusion, relayed | as the direct form | public reads | the holder's, over the router op; as a router op (CLI-SDK-0009) | — | as a router op ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)) | CLI-SDK-0018's facts: the router's event and nonce |
| payment KEM version, published request | no decryption; public reads; the dedication checks before any send (PQP-0116's rows) | public reads | the UA's record signature, once, only when the record it waits for has landed (§2); row written Ready; the payer's transaction, its nonce the quote's | — | self-relayed from a native payer to `holderOf(ua)`; no payer: `SubmitPathNone`, zero sends and zero posts (PQP-0116) | as PQP-0116's registration row. `landed`: the record present on a decisive read at a final block, whoever sent it. `reverted`: the payer's transaction final and failed, the record absent at a final block at or after the receipt's. `consumed`: the payer's transaction replaced with the record absent; for a published request also the token's count past its `seq` with another record there (PQP-0116 calls that request dead). Never `expired` |

Every fact of the last column is read at the chain profile's final block from the ordered pages the wallet already
reads, never by a read keyed by the note (PQP-0116, PQP-0092). One read ends the rows of a group together: the
attempt whose values the record holds is `landed`, the other attempts on that nullifier `consumed`; with no record,
each row is `expired` at its own block bound, and the operation only when each is. A gateway's job status is a
hint ([PQP-0131](2026-12-08-pqz-anonymity-node.md#PQP-0131)): it changes what is shown and ends no row, no operation
and no obligation, a job read `dead` included (PQP-0092). **No pool entry without a lane has a cancel** (PQP-0116): a sent row
is shown as live until one of its facts ends it, never as cancelled or failed. **The commitment point** of step 1 is
the PQZ debit's (below); of a signed entry without a verdict (a public deposit, an ASP root, a ragequit on a
`PRECOMPILE` token) and of a relayer-bound withdraw transaction it is step 10; of an entry whose request the SDK
sends to a verifier (step 2, a ragequit and a self-sent withdraw transaction on an `OFFCHAIN` token) it is step 8:
that request carries all that lands the entry (the definition below). Of these only the ragequit has a signed row
to protect, and it is Committed (§3); the unsigned ones are Ready and `drop_unsent` refuses them already (§5).
[OPL-0008](#OPL-0008) shows such a Ready row by its Ready clause (the reason's code recorded at `resume`, the row
stays Ready) and by its clause for a row past its commitment point.

**The verdict refused or unreachable at step 8 or 9.** `submit` still answers the row's id; the row is **Pending**;
`Op::refusal` names why; nothing was sent to a node (`verdict_unreachable_sends_nothing`,
`refused_verdict_answers_the_row_and_drops`). A third cause gives the same state: the payer's transaction refused at
the attach (`PreparedStale`: the quote's fee cap is below the chain's base fee). Each `resume` then asks a verdict
and stops at the same point; the exit is a `resend` on the same path with a new quote.

**A statement the token no longer builds** (`StatementMoved`; BUILT, UNAUDITED; [PQP-0100](2026-11-30-pqz-anonymity-sdk.md#PQP-0100)'s
row for `STATEMENT_VIEW_REVERTED` and `STATEMENT_MISMATCH`). After such a refusal the SDK reads the token's statement
view again at a final block, by the operation's own arguments. Equal to the proved statement: a new request. Another
statement, or a revert: the row's refusal is `StatementMoved`, with the revert's words where there is one, and it is
final for the row: no verifier is asked again for it and nothing more of it is put or posted. A burn, a pool deposit
and a ragequit show it and end at their own validity. A PQZ payment's row with it opens its nonce to the existing
rebuild, as a moved auditor key does ([OPL-0005](#OPL-0005); `op/row.rs` `refused`); no other kind's row does.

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
| `submit` | signs, writes, goes on; the Pending rows of its lane and nonce are removed in that write (OPL-0005 (a), BUILT) | `PreparedUnknown` (the prepared value was taken) | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` |
| `hand_off` | `Argument`: a confidential kind is never handed off | — | — | — | — | — |
| `resume` | — | asks the verdict again while the row is unexpired **by the chain's head**; attached, it is sent; else it stays Pending | sent (its verdict checked first). Its verdict expired and the new request refused: not sent, it stays Ready, and **nothing is recorded** (OPL-0008 changes that) | not sent | not sent | — |
| `resend`, same path | — | asks again; still none: `VerdictRefused` | sent (its verdict checked first); its verdict expired and the new request refused: `VerdictRefused` | simulated and sent again; `PreparedStale` if a later write of the payer took its given-back nonce | the same operation sent again (its verdict checked first) | `Argument` |
| `resend`, other path | — | `Argument`: a row waiting for its verdict keeps its path | re-quoted for the new path, the quote kept; a self-relay's transaction signed again | as Ready | as Ready | `Argument` |
| `drop_unsent` | — | the row is removed (BUILT); a call that held it in memory does not write or send it afterwards (OPL-0005 (a), BUILT) | `Argument` | `Argument` | `Argument` | `Argument` |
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
| the next attempt (a call of the page's; its name is the build's, §9 point 4) | — | either withdraw or a hidden deposit, after a relayer's refusal, a timeout or a stale-root answer, while no job of the operation has read `dead` and no attempt has landed: one attempt for the next relayer of the list that holds no live job of the operation and no attempt of it that can still land (one it refused at its intake holds it until that attempt expires or a root of its proof leaves the window: ZAP-0060's Change of 2026-12-28), a new row of the same group. A withdraw: `ctx` bound to that relayer and its fee, a new proof against the newest roots, from the terms kept with the operation. A hidden deposit: re-signed at the same `sendCounter` with a fresh `t.salt`. A new fee is shown and confirmed again, unless the first confirmation covered the whole list at one fee; the attempt is sent once built, never held (ZAP-0059, ZAP-0060). No such relayer: `NoFreeRelayer`, zero proofs and posts. A job of the operation read `dead`, or an attempt landed: `Argument`, nothing built; a further attempt is the caller's new call, a new operation and group (ZAP-0060). A chosen change the new fee does not leave: `Argument` before any proof (`revise`). Every other class: `Argument` | as Ready | as Ready | `Argument` |

An Imported pool row is as the list below says; its `resend` to a self-relay takes `Op::resend_imported`, naming
the displayed contract. OPL-0005's hold after the commitment point is stated for a lane and nonce: an attempt of
the same group is the same operation and is not held (ZAP-0059 signs a hidden deposit's next attempt at the same
`sendCounter`), and a withdraw and a ragequit have no lane. Whether the hold binds another operation on a
deposit's counter is not stated (§9 point 4).

Of the crash table below, a pool row can reach the first row (nothing on disk: the prepared value, a proof with
it, is gone) and the last three (Ready, Ready, Sent); the rows of a verdict cannot occur.

**The PQZ pool's classes** (SPECIFIED; revision 8; one test per cell by [OPL-0002](#OPL-0002), the
[L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md)'s Task 26). The table above holds for a pool row; this one gives
each call's cell for the classes of §2. The column Pending is step 1's on an `OFFCHAIN` token and no other
class's. A Committed row (step 1 `at-request`; a ragequit on an `OFFCHAIN` token) takes Pending's cells, except
`drop_unsent`: `Argument`, as the list above says. "Refused at simulation" is a self-relay's. The direct exclusion
is a native send: its row is `signed`, then `sent`, and the Ready, Sent and Ended cells hold for it, its one path
the native transaction. A relayer-bound row is one whose entry names `relayer ≠ 0`: the cells below turn on
that field of the entry, never on the row field `relayer_bound`, which is false for it (§2).

| Call | Prepared | Pending (step 1, `OFFCHAIN`) | Ready | Refused at simulation | Sent | Ended |
|---|---|---|---|---|---|---|
| `quote` | a quote; of a class that decrypts, with no request (§4) | — | — | — | — | — |
| `submit` | signs what the class signs (§4; an unsigned entry: nothing), writes the row with its group id, goes on to the send. Step 1, a public deposit and an ASP root: the table's cell, each on its UA lane; the Pending rows of that `(ua, batch, nonce)` are removed in the write (OPL-0005 (a)). Every other class has no lane and removes no row | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` | `PreparedUnknown` |
| `hand_off` | `Argument` for every pool class, the table's cell: a confidential kind is never handed off. A job-API submitter is a path of `submit` and `resend` ([PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116)), not a call | — | — | — | — | — |
| `resume` | — | the table's cell | sent; a step 2 on an `OFFCHAIN` token after its verdict is asked, or renewed over the same proof (PQP-0091) | not sent | not sent; nothing is proved or posted because of a job's status ([PQP-0092](2026-11-30-pqz-anonymity-sdk.md#PQP-0092)). A step 2 that waits as `POOL_REQUEST_AUTH`: PQP-0091's renewal, at its submitter or at the gateway's door (the plan's controller call 3) | — |
| `resend`, same path | — | the table's cell | sent | simulated and sent again; `PreparedStale` if a later write of the payer took its given-back nonce | the same bytes again. A relayer-bound row: to its relayer's gateway only ([PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)); to another gateway `Argument`, zero sends (another gateway is the same path; controller call 2026-12-25, §9 point P). A signed direct entry: to any gateway that lists it in `fee0_entries` (PQP-0116) | `Argument` |
| `resend`, other path (the paths are a gateway, a job-API submitter and a self-relay) | — | the table's cell | step 1: the table's cell. A relayer-bound row: `Argument`, zero sends: the token takes the entry from its relayer's address only ([PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)), so a self-relay is a build of its own, made by the next attempt's call below (controller call 2026-12-25, §9 point P). A step B or a link built with `relayer = 0`: its stored bytes, from the account PQP-0093 allows, after the display. A signed direct entry or a step 2: the same bytes on another of its class's paths. A path the class does not have: `Argument`, zero sends (the same controller call) | as Ready | as Ready | `Argument` |
| `drop_unsent` | — | the row is removed, the table's cell | `Argument`. For an unsigned entry [OPL-0001](#OPL-0001)'s Change writes this cell "—", which OPL-0002 answers by a named error; the plan's Task 26 names `Argument` | `Argument` | `Argument` | `Argument` |
| cancel of the lane's nonce | — | step 1: the table's cell. A Committed ragequit: "—", as Ready | step 1, a public deposit, an ASP root and the relayed exclusion: the table's cell, each on its own lane: allowed, and the row ends `consumed` (CLI-SDK-0018; a public deposit's and an ASP root's `(batch, nonce)` is consumed from the UA ledger's nonce map as every UA signature's, [PQP-0024](2026-11-30-pqz-anonymity-contract.md#PQP-0024) for a deposit, [PQP-0038](2026-11-30-pqz-anonymity-contract.md#PQP-0038) for an ASP root, which is §4's `consumed`: the nonce used with the record absent). An entry without a lane (step 2, every withdraw transaction, a ragequit, the registry writes): "—", answered as `drop_unsent`'s cell (OPL-0001's Change; PQP-0116's "no pool operation has a cancel" is said of these) | the same | the same | — |
| `revise` | — | — | a withdraw: the table's row, and the next attempt's row below. Every other class: `Argument` | as Ready | as Ready | `Argument` |
| the next attempt: `revise` with the terms kept ([PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101) has `Op::revise` answer for it) | — | — | a `prepare` that decrypts: §4 step 1's order and [OPL-0007](#OPL-0007)'s paired traces hold for every such build. A first spend, after a relayer's refusal or a timeout, or on a stale root, in an operation none of whose jobs has read `dead`: one attempt for the next relayer of the list that holds no attempt of the operation which can still land (one it refused at its intake holds it until that attempt's last block has passed at a final block: [PQP-0093](2026-11-30-pqz-anonymity-sdk.md#PQP-0093)'s rule of 2026-12-28, one with ZAP-0060; BUILT, UNAUDITED, `77e0cc64c`), a new row of the group, with a fresh salt, `ctx` bound to that relayer and its fee and a new proof at the newest root, from the terms and the request kept with the operation; a dependent child built again from the new parent's bound and that relayer's `release_margin_blocks`. A step B or a link: with its record's salt ([PQP-0064](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)). A new fee is shown and confirmed again unless the first confirmation covered the whole list at one fee; a chosen change the new fee does not leave: `Argument` before any proof (`revise`). On an `OFFCHAIN` token an attempt that waits at its relayer holds its nullifier's claim there: the next attempt is for another relayer, and with none nothing is built, zero proofs and zero posts (`revise` answers `NoFreeRelayer`). Once a job of the operation has read `dead`: no further attempt of its first spend by the SDK; one more is the caller's new call, a new operation and group (PQP-0092, PQP-0093, PQP-0101). A self-relay: the same call with the user's own address as `relayer` and fee 0, only on the user's explicit choice after the display names the link (PQP-0093; controller call 2026-12-25, §9 point P). The self-relay takes the row's other gates (a job of the operation read `dead`, or an attempt landed: `Argument`, nothing built, by PQP-0092 and PQP-0093), but the user's own address is no relayer of the list: `NoFreeRelayer` is not answered for it, and it is built while listed relayers hold live jobs of the operation (the same controller call: no rule decides it; one nullifier, so at most one attempt lands, and a self-sent transaction that loses reverts at its payer's cost, which the display says). Every other class: `Argument` | as Ready | as Ready | `Argument` |

An Imported pool row is as the list above says. [OPL-0005](#OPL-0005)'s hold after the commitment point is stated
for a lane and nonce: step 1 holds its UA lane as the PQZ debit it is, an entry without a lane holds nothing, and
an attempt of the same group is the same operation. A public deposit and an ASP root hold their `(ua, batch,
nonce)` from step 10: the SDK prepares no other operation on that nonce until a chain fact ends the row; another
nonce of the batch is free. A published request's `seq` is held the same way.

Of the crash table below, step 1 can reach every row, and a ragequit on an `OFFCHAIN` token the Committed row
and the rows after it. Any other pool row can reach the first row (nothing on disk: the prepared value, a proof
with it, is gone) and the last three (Ready, Ready, Sent); a step 2 written Ready before its verdict is attached
is the first of those three, and `resume` asks, attaches and sends (PQP-0091: step 2 is retried with no deadline).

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

Built as far as the head of this page says; none is an owner ruling but OPL-0005 (a) (§10). They were this spec's
proposals.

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

**Change (controller call 2026-12-29, the owner may override; SPECIFIED; as built `live` reads `/args/validUntilBlock`
alone, and a row whose proof's last block passed stays in flight until its envelope's `validUntil`).** (1) **The last
block is read from the operation's own message, for every class**: in the arguments of a debit, of a hidden
deposit's step 1 and of the first write of a scoped key's registration (`setPqzScopedKey`); at the top of the struct of a public deposit, a step 2, a withdraw, a step A, a step B, a link
and a taxed pool payout; in the signed operation of a ragequit. A row of a class whose place is not known to the
reader is a fault by name, never "no last block". (2) **A row ends at the earliest of its deadlines, by two thresholds.** Where an operation holds a proof with a
last block and an envelope with a `validUntil`: **(a) by the head, nothing new leaves**: once the head's number is
no longer before the last block (as `live` judges it today), no verifier is asked, no signer of a handoff is asked
for a signature and nothing is sent, since a transaction made now cannot be included in time; **(b) by a final
block, the row ends**: only once a final block is past the last block, and the operation is not found landed at
it, the row leaves the in-flight state, by the same rule that ends it at the envelope's `validUntil`, and its lane
is free. Between the two the row is in flight and is watched: what was sent before (a) may still land, so it is
never reported ended or dead there. Before (a), `resume` first fetches a result by the request's id from every
path the row was sent on and only then asks. Tests: per class, three positions of one row: the head one block
before the last block (asked); the head at it and no final block past it (nothing asked, nothing sent, the row in
flight, and a transaction sent earlier that lands in that window is taken as landed); a final block past it
(ended, the lane free); a burn whose proof's last block is before its envelope's `validUntil` ended by (b), not at
the envelope's time; a class whose message keeps the block elsewhere than the reader looks is red in a test over
every class. Mutants: the block read at one fixed place; the row held to the envelope's time; `resume` asking
between (a) and (b); the row ended at (a).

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
only if it is still in the store. Two Pending rows of one lane and nonce never exist. A taxed payment's `submit`
makes its compares in that same write ([OPL-0010](#OPL-0010), 3 and 8). (b) An
`at-request` row is never Pending. `commitment` is decided in `prepare` from the configuration alone, so the row is
written ahead at step 7 already in the state Committed (§3), before the authenticated request leaves; no
interruption then leaves a droppable row for an operation a verifier or a store can land.

**Change (controller call, 2026-12-26; owner: no, the owner may override; BUILT with the L4 round's PR 2,
UNAUDITED): `commitment` is decided from the configuration and the token's verifier.** Where the chain profile names a
signer path ([PQP-0097's Change](2026-11-30-pqz-anonymity-sdk.md#pqz-signers)), `prepare` of an `OFFCHAIN`
operation whose own signature authenticates its request reads the token's verifier, with its other public
reads and before the facade is called, to tell whether a signer of that verifier has a path: `at-request` if
one has, else `at-send`. No request goes to a signer, and a read that fails fails `prepare`. Where the profile
names no path, nothing is read. The value is still fixed before step 7, so (b) stands.

**Change (controller call, 2026-12-25; owner: no, the owner may override; BUILT, UNAUDITED: on Zether with its L4
branch, the SDK's `zether_rebuild_*` tests, on PQZ with the PQZ L4 round's PR 2, branch `pqz-pool-l4-draft`, the
SDK's `pqz_rebuild_*` tests; the legs' rule of 2026-12-27 in condition (1) is SPECIFIED):
a rebuild after a refusal the token names is an attempt of the same operation.**
[ABS-0007](2026-12-24-auditor-by-sender.md#ABS-0007) has the sender read and prove again on the same nonce after the
token refused the auditor it signed (that spec's §7 "SDK", §8 item 16), and the taxed payments build again a payment
whose terms moved ([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005),
[PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) "Once per payment"). A rebuild that names the refused operation
is another attempt of it, not another operation: a row of its own in that operation's group (OPL-0001's Change of
2026-12-09, "the rows of one operation carry the same group id", so far used by the pools alone), so the hold above
does not refuse it. Every other `prepare` on that lane and nonce stays refused. Its conditions, on both families: (1)
**The payment stays, its terms may move.** Fixed: the chain, the contract, `from`, `batch`, the nonce, the payees,
what each is owed before tax and fee, and `payId`. **The legs stay, and a rebuild tells nobody which leg is real**
(controller call 2026-12-27 on review row C3-1 of the PQZ L4 round's PR 2; for Zether and PQZ alike; as built each
family draws again for a decoy the token would refuse now, and PQZ refuses for a decoy alone): a rebuild keeps the
first attempt's legs, payees and decoys, in their order; it reads no decoy list and draws nothing again. If any
kept leg can no longer stand (it is the token's auditor now; on Zether under flag 2 its auditor is another), the
rebuild is refused, `PreparedStale`, before any proof, and its requests are the same whichever leg that is. No
outcome and no request of a rebuild depends on whether a kept leg is a payee or a decoy. Reason: a node that
states one leg to be the auditor, or leaves it out of a list, would otherwise read from "drawn again or not" which
leg is the payee. Test: each kept leg in turn, a payee and a decoy, made the auditor (on Zether under flag 2, given
another auditor): `PreparedStale`, zero proofs, the request traces equal; mutant: a decoy drawn again. Free: the
auditor's words (the auditor, on PQZ its key version, the
check flag), the tax terms, the tax account and the tax amount, the fee, the relayer, the proof, the ciphertexts and
`validUntil`; a changed amount the payer pays, relayer or tax account is shown and confirmed again before anything is
signed. The fixed part is compared through a keyed tag that stands in each attempt's own row under a fresh random
prefix, so that two tags of one payment show no tie (controller call 2026-12-26); it is never read back from a
ciphertext, which would be a decryption; the tag's key is separated by domain, one label a family
(`"scaas/zether/v1/payment-tag"` under a Zether key, `"scaas/pqz/v1/payment-tag"` under a PQZ key), and the tag is
never sent. **The nonce is the envelope's.** Every taxed payment from a balance that the SDK builds goes under an envelope, a
Zether one as `UAZetherPayWithTax` (the pool's has none: its note stands in the nonce's place,
[OPL-0010](#OPL-0010) (2b)), so a direct payment has no lifecycle here and this Change has no subject
there today. A direct Zether balance payment has no envelope nonce: where one is given a lifecycle, `sendCounter`
stands for the nonce. Every further attempt carries the `sendCounter` of the first while that counter is the
account's, so at most one of them lands. An earlier attempt is decided only at a final block
([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)): `sendCounter` or `accSeq` is past the attempt's own
there, or the block is past its `validUntilBlock`. A payment at a later counter is built only after every earlier
attempt is so decided and none landed (SPECIFIED, nothing built; review row R2-20). (2) It opens only after a refusal the token names for that operation that spent neither the nonce nor a
counter: ABS-0007's three (`AuditorKeyMoved` is PQZ's alone), and those after which the taxed payments build again,
each under its rule's own limits: on Zether ZTX-0005's refresh rule and its retries from the kept record (the names
are [ZTX-0022](2026-12-22-zether-taxed-payment.md#ZTX-0022)'s, `StaleSendCounter` among them), on PQZ PTX-0043's
([PTX-0009](2026-12-22-pqz-taxed-payment.md#PTX-0009)'s names). Zero sends lie in between; an answer that is pending,
lost or unnamed opens nothing. (3) The earlier attempt stays followed in its own row and is never reported dead before
its `validUntil` passed or the nonce is spent, and which attempt landed is read from the chain
([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)): a spent nonce alone does not say one did, a cancelled nonce
lands neither. (4) One rebuild is open at a time, and no verdict and no request of the earlier attempt is used for the
new one. (a) stands and comes first: a Pending row that a verifier refused by one of these names has sent no signed
byte, holds nothing and is removed by the next `submit`; it is no earlier attempt of this Change.

**Change (controller call, 2026-12-27; owner: no, the owner may override; BUILT, UNAUDITED: `clients/scaas-sdk`
`src/confidential/hold.rs` and the tests named below, in `tests/confidential.rs` for Zether and
`tests/confidential_pqz.rs` for PQZ, the hidden deposit's in `src/confidential/pool_deposit_tests.rs`; the PQZ half of
`a_retry_a_rebuild_and_a_cancel_pass_the_hold` has a retry and a cancel alone, as no PQZ request of the SDK names an
operation it rebuilds): the hold is the account's, and it is found by the state the proof is made over.** Before it,
at `1fb3756e8`, the hold was found by one equality: the lane's nonce, read in the pending state, against a row's
nonce. An own confidential operation at nonce `n` that waited in the pool, or was mined and not yet in the final
block, made that read answer `n + 1`. No row was found, and a second operation was proved over the final block's
state, which did not hold the first; it landed after the first, was refused, and its gas was lost. (1) **The rule.**
`prepare` of a confidential operation answers `LaneCommitted`, before anything is decrypted or proved, while an own
confidential row of the same account that holds it by (6) is past its commitment point and no chain fact has ended it
([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018), at the final block). Such a row's nonce is at or above its
lane's nonce in the block the account's state is read at; a row below it is one that a chain fact ends, and it is
followed to that end before the answer. A row that a follow does not decide (an imported one, an endpoint without an
answer) stops holding once its nonce or its deadline is passed in the final block that the new proof's words are read
at, read from the same source. A roll-over that its owner sends directly has no meta-transaction nonce: it is ended by
its own transaction (its receipt in the final block, or the payer account's transaction nonce there above its own),
else by its last block; `accSeq` or `rolled` having moved is the last fallback only, because another person's
roll-over moves it too. (2) **The account, not the lane.** The account is the chain, the contract and `from`; a
roll-over's is the UA it rolls (each one of a batch), taken from its message, not `from`. `batch` does not narrow it:
the proof is bound to the account's own words, which no batch divides. Read in the contracts: a Zether debit proves
over `accSeq` and `sendCounter` of `acct[from]` and is `StaleSendCounter` after another debit, `StaleAccSeq` after a
roll-over (`ZetherLib._checkSeqs`); a PQZ debit's statement takes `sendCounter[from]`, one per UA, and the settled
account from state (`PqzCore`), so a debit proved before another landed does not verify. A held operation in another
batch makes the same stale proof. (3) **The class** is the one the hold has today, the debits of both families and the
confidential calls without a proof, and one more: **a pool's hidden deposit**, which debits the account under its
`sendCounter`. "No lane" is true of the Zether pool's alone: its signed struct carries that counter and no nonce, so
its mark is the counter in place of a nonce (built for the Zether pool, where no such check stands). The PQZ pool's
step 1 (`mtxPoolDepositHidden`) is signed on its UA's lane as a PQZ debit is (§3's table), and that lane's nonce ends
its hold (built: `src/confidential/pqz_pool/hidden.rs`, test `a_hidden_deposit_holds_and_is_held` of
`tests/confidential_pqz_pool.rs`). Each holds and is held as any debit is (6). A pool's withdraw and ragequit keep
their own check by the note. Which member holds which is (6). (4) **What stands.** The nonce an operation signs is
read as today, in the pending state. An operation that is not confidential is built as today, at that nonce. Today's
refusal by equal nonce stands for the whole class, a shield included: two operations at one signed nonce of one lane
land at most once. "Held by nothing" in (6) speaks of the account's words alone. The exceptions stand: the row's own
retry (the same message), a rebuild that names the refused operation (the Change of 2026-12-25) and a cancel. (a)
stands: a Pending row holds nothing. (5) **What it does not see:** an operation of the account that another wallet
sent is no row here, and the contract's refusal stays its guard. (6) **Which pair holds.** A row holds a preparation
only where one of the two would make the other's proof or signature stale. Read in the contracts at `1fb3756e8`, for
each member of the class: (a) the words of the account that its landing changes; (b) the words that its proof or its
signature is made over. A held row holds a preparation when the row's (a) meets the preparation's (b). Where no nonce
orders the two (they are on different lanes, or one of them has none), it holds also when the preparation's (a) meets
the row's (b): the preparation could land first, and the row's proof would be lost. Every other pair is built side by
side, and a pair that the contracts do not settle holds. | Family | Member | (a) its landing changes | (b) it is made
over | |---|---|---|---| | Zether | a debit: a transfer of any form, a taxed payment, an unshield, a pool's hidden
deposit | `sendCounter`, the settled `acc` | `accSeq`, `sendCounter`, `acc` (the proof) | | Zether | `mtxRollOver`,
`mtxRollOverBatch` | `accSeq` and `acc`, with a credit pending; else nothing | nothing | | Zether |
`mtxRollOverSigned` | the same | `accSeq` (the signature); `expectedPendingSeq` stays good with a credit more | |
Zether | `mtxShield`, `mtxWrapShield` | `pending` and `pendingSeq` of the UA credited | nothing | | PQZ | a debit, the
same forms | `sendCounter`, `acc`, `rolled = floor = p` | `sendCounter`, `T` at its `p` (the proof) | | PQZ |
`mtxRollOver` | `rolled`, by up to `ROLL_MAX`, and `floor` behind it; `T` stays | nothing | | PQZ |
`mtxRollOverSigned` | the same, `rollSeq`, and a skip mark, which takes its credit out of `T` | `rollSeq`, `rolled`,
the entries' hash (the signature) | | PQZ | `mtxShield`, `mtxWrapShield` | one pending entry more, or the TRIVIAL tail
of the landing block | nothing | | PQZ | `mtxPrepareAcc` | the marks of the `acc` slots, not `T` | nothing | Zether
has no `mtxPrepareAcc`, and no member of the class changes a key version (a PQZ debit names its own, and an older
version stays debitable). So: **a debit and a debit** hold each other. **A held roll-over holds a debit:** on Zether
by `accSeq` (`StaleAccSeq`); on PQZ the contract rebuilds the same `T`
([CTR-PQZ-0008](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0008)), but its range rule refuses a debit whose `p` lies
more than `INLINE_MAX` (16; 10 for op 7 under PQZH) below the new `rolled` (`PendingRange`, `InlineTooFar`; above the
old one, when a reorganisation undoes a roll-over the debit was proved after), and one roll-over takes up to
`ROLL_MAX` entries (32 to 80 by set), so the contracts do not settle the pair; a signed one that marks a skip changes
`T` itself. **A held debit holds a signed PQZ roll-over** (`rolled` is signed) **and any roll-over on another lane;**
on the debit's own lane a Zether roll-over of either form and a public PQZ one are built beside it and land after it.
A held roll-over holds a signed roll-over (`accSeq`; `rollSeq` and `rolled`) and, on its own lane, no public one. **A
shield and a `wrapShield` hold nothing and are held by nothing,** to the account's own UA too: the credit goes to
`pending`, over which no proof is made. A PQZ shield merges only into a TRIVIAL entry of its own landing block, which
no proof made on an earlier block has in its window (`PqzCore._trivial`), and a signed Zether roll-over's
`expectedPendingSeq` passes with a credit more. A roll-over that anyone sends after the shield is that roll-over's,
and no row here (5). **`mtxPrepareAcc` holds nothing and is held by nothing:** it marks the slots that the first
roll-over rewrites; a roll-over needs it landed (`AccNotPrepared`), which the lane's nonce orders and which costs no
proof. (7) **Asked again at `submit`.** `submit` asks the hold in its checks (§4, step 5), from the store alone, by
the table of (6): an operation of the account that passed its commitment point since the `prepare` and holds this one
answers `PreparedStale`, nothing signed, nothing sent. The row's own retry, the named rebuild and a cancel are exempt.
Residual, stated: another operation of the account that passes its commitment point between this one's step 5 and its
step 10, or while a written row waits for the restart's send, is not seen; the contract refuses the later one and its
gas is lost, never funds. A refusal after the signature would remove a written row, against the write-ahead rule, to
save gas in a race of two submits. **Cost:** two operations of one account that hold each other by (6) are a final
block apart, whatever their batch, which is what the rule above already meant for one lane; a shield, a first use and
the other pairs of (6) wait for nothing. **Tests,** on the SDK's fake chain with the pending, the latest and the final
state told apart, per family: `a_pooled_confidential_operation_holds_its_account` (the first at nonce `n` in the pool:
the second's `prepare` is `LaneCommitted`, nothing decrypted, no proof started);
`a_mined_operation_holds_until_the_final_block` (the same with the first mined above the final block, and its control:
once the final block holds it, the second is built at `n + 1` over the new state);
`an_operation_in_another_batch_holds_the_account`; `another_account_or_contract_is_not_held` (the control, each
alone); `a_hidden_pool_deposit_holds_and_is_held` (both ways); `a_retry_a_rebuild_and_a_cancel_pass_the_hold`;
`a_public_operation_is_built_beside_a_held_one`; and one on a local chain, the first part of
`e2e_zether_hold_on_anvil` (`tests/e2e.rs`, ignored: it needs anvil): a second `Sdk` over an empty store, which has no
row of the first, proves over the same final state while the first waits, and the token refuses its operation
(`StaleSendCounter` on Zether), which shows what the hold prevents and what (5) leaves. For (6), one pair that runs
side by side in each family, prepared both ways and landed on a local chain in both orders, neither refused: on Zether
the second part of `e2e_zether_hold_on_anvil` (a shield to the account's own UA beside a held debit), on PQZ the end
of `e2e_pqz_debit_on_a_node` (`tests/e2e.rs`, ignored: it needs a local node with the PQZ precompile; `mtxPrepareAcc`
and a shield to the account's own UA). Their controls: `a_held_roll_over_holds_a_debit` (both families; beside it one
contract test, a PQZ debit whose `p` a roll-over that lands before it passes by more than `INLINE_MAX` is
`PendingRange`) and `a_roll_over_is_held_from_another_lane_only` (a debit is held: a Zether roll-over or a public PQZ
one on its lane is built, one in another batch is `LaneCommitted`); and `a_roll_over_holds_the_account_it_rolls` (a
store that rolls another UA's account: that UA's debit is `LaneCommitted`, a debit of `from`'s own account is built).
For (7), `two_prepared_before_either_is_submitted`: two debits of one account are prepared, the first is submitted,
and the second's `submit` is `PreparedStale` with no signature made and no request; its control, a shield prepared
second, is sent. **Mutants:** `hold-by-equal-nonce` (the compare of today), `hold-by-lane` (the batch compared again),
`hold-ended-at-the-head` (a row taken as ended by a receipt above the final block), `hold-after-the-proof` (the
refusal moved behind the decryption), `hidden-deposit-outside-the-hold`, `hold-refuses-its-own-retry`,
`hold-over-another-account`, each killed by the test of its name above; and for (6) `shield-holds-the-account` (the
class taken by prefix, as today; killed by the two side-by-side tests), `roll-over-holds-nothing` (killed by
`a_held_roll_over_holds_a_debit`) `other-lane-roll-over-built` (killed by
`a_roll_over_is_held_from_another_lane_only`) and `roll-over-account-from-the-sender` (killed by
`a_roll_over_holds_the_account_it_rolls`), and for (7) `hold-not-asked-at-submit` (killed by
`two_prepared_before_either_is_submitted`).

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

**Change (controller call 2026-12-26, review row R4-17; owner: no, the owner may override): the Zether taxed
payment is such a class too**, from a balance and from the pool: its `prepare` and its review quote make
the same requests whether or not the balance or the note covers the payment. Its rows in the two paired tests are
not written yet (`zpool_tax_read_trace` compares the pool's reviews alone).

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
**A Committed row is exported** (2026-12-26; BUILT, `clients/scaas-profile/src/export.rs` with
`export_carries_no_pending_row`; UNAUDITED): a row whose request is `at-request` is Committed and not Pending
([OPL-0005](#OPL-0005) (b)): what lands it may have left the device, so the other device needs the row to follow
it.

<a id="OPL-0010"></a>**OPL-0010 — A taxed payment is bound by its rows; its kept record is no evidence** (controller
call 2026-12-26; owner: no, the owner may override; SPECIFIED; both families: the Zether balance and pool routes, the
PQZ balance route, and the PQZ pool's with its build). The record a wallet keeps of a taxed payment
([ZTX-0005](2026-12-22-zether-taxed-payment.md#ZTX-0005), [PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043) "Once per
payment") saves a read and holds what the person confirmed. It can be lost, dropped or written by two calls at once, so
it never says whether a payment was made: the payment's operation rows say it, and after a row is pruned its stub.
**Guarantee:** under one seed and on one store a payment, which is one payee and one caller's id (1), is paid at most
once, and never from a build the person did not confirm, across retries, restarts, routes, accounts, calls made at the
same time and other processes on the same store, within the limits stated at the end. Zether ≠ PQZ: a Zether payment and
a PQZ payment of one id are two payments, each under its family's name.

1. **One keyed name for a payment.** The wallet names a payment by a keyed name of the payee's UA and the caller's id:
   the family's keyed store name ([ZAP-0074](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)'s form, on PQZ
   [PQP-0112](2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)'s), under a key of the seed alone and with an input kind of
   its own. **An id is unique over one payee under one seed:** two sellers' number 1001 are two payments, and one id to
   one payee is one payment whatever the chain, the token, the route or the paying account. So the name is equal for the
   balance and the pool route and for every account, chain and token of the seed, it differs for another payee and under
   another seed, and no id gives the name of another stored item. Without the seed it tells nothing of the id, which may
   be the seller's number, nor of the payee. Every call that names a payment by its id names its payee with it, PQZ's
   re-read and confirmation among them. Every row of a taxed payment carries the name, a public field as the group id is
   (§3); the record is kept under it; the stub holds it. The sealed record names the payment's keyed name inside the
   seal, on both routes, so a record moved under another name is refused as one that does not open. The id and an
   unkeyed hash of it stand nowhere in the store: in no row, record name, stub or sealed record. No family is excepted:
   PQZ's name is keyed and its record, which holds the payee and the terms, is sealed, as Zether's are; neither waits
   for a later round.
2. **The rows decide, at the review and at the prepare.** Of the rows and the stub of the name: (a) *one landed* (a row
   Ended `landed`, or a stub that says so): the payment is made. Zether answers `PaymentLanded`; PQZ answers `PayIdPaid`
   until the person confirms. `PayIdPaid` names the landed operations and, beside them, each operation of the payment
   whose own lane and nonce is spent and is not a landed one's (c): that one must be confirmed too, since nobody can say
   that it was not paid, so a confirmation of the landed ones alone opens no further build. "Nonce" here, in (4) and
   in (8) is the lane with the number, as [OPL-0005](#OPL-0005) compares them (chain, contract, account, batch and
   target), never the number alone: two accounts may both be at 5. A stub of the payment that says landed or nonce
   spent is always named too, by its payment name, also beside operations still kept: it holds no lane and nonce, so
   it excuses no kept operation, and a pruned landing is not lost from the answer once a spent operation is named
   (controller calls 2026-12-26; review rows T-1, T-2; review
   row S-2). For this payment that confirmation speaks only of what the chain decided: it opens
   nothing while an attempt of it may still land; what it says of another payment of the reference is (8). (b) *One may
   still land* (a row past its commitment point that the chain has not decided (4):
   every row not Ended, an `imported` one included, one whose simulation was refused included, since its signed bytes
   went to an endpoint, and a `reverted` one until the chain decided it; a Pending row has sent no signed byte and binds
   nothing, OPL-0005 (a)): only a further attempt of that payment is built. From a Zether balance that is its rebuild on
   that row's lane and nonce (the envelope's, as its (1) says), under [OPL-0005](#OPL-0005)'s Change; from the pool, a build that spends the same note,
   the rows' nullifier compared. The other route, another account and another note are refused, `LaneCommitted`. On PQZ
   the rebuild of OPL-0005's Change is not built: until it is, while a row may land, every prepare of the payment is
   `LaneCommitted`, with the person's confirmation or without, on the same lane and values too; the row's own bytes may
   be sent again. The cost until then: such a payment waits for its deadline, or its nonce is cancelled and the payment
   is made under a new id. Its reference is fixed: a review that names another one is refused by name and writes
   nothing, so the kept reference of a payment that may land is never replaced. **Only the chain ends an attempt**
   ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)), on both routes: a refusal that a gateway, a relayer or a
   simulation reports ends no row and no payment, whatever it names, because the signed job may be kept and landed
   later. Such a refusal can make a read (ZTX-0005) and, on a balance, open a rebuild (OPL-0005's Change). Where a new
   read changes nothing of the refused values, the review answers with `warning.live` (the operation that may land, with
   its last block or time) and a prepare of those values is `LaneCommitted`; whether one landed is looked at first. A
   refusal that stands lasts no longer than its attempts: `TaxRefusalStands` is never answered while one may land; once
   every attempt is decided and none landed, a prepare of the refused values answers it until the next review, which
   reads anew, and the payment may then be built again. Until the chain decided that the attempt cannot land, a further
   attempt keeps the same nonce (balance) or the same note (pool). (c) *All decided, none landed.* An attempt that
   **expired** spent nothing and binds nothing. **Consumed** means two things. *On a balance, in both families:* the
   lane's nonce is past the attempt's own and no executed event read carries its digest. The same bytes sent by anyone
   carry that digest and read as landed; but a node that no longer serves the logs gives the same answer, so the end is
   not proven. A payment with such an attempt answers `PaymentNonceSpent`, from a balance and from the pool, on Zether
   and on PQZ, and a new payment of it is never made silently. *On the pool:* the note's spend record, read from state,
   differs from the attempt's own in a public field, so another call is proven to have spent the note. Such an attempt
   binds nothing, as an expired one: it refuses only the reuse of its note. So with nothing landed, nothing that may
   land and no balance attempt consumed, the payment may be paid anew on either route. Rows and stub answer the same,
   before and after the prune (4).
3. **Nothing is written at the prepare; every write compares.** A `prepare` writes no row, record or stub. In both
   families the review writes the kept record (on PQZ `pqz_tax_fit` is the review), and a `prepare` takes the kept
   record alone: without one PQZ answers `TaxReadUnconfirmed`. The `submit` that writes the row (§4, step 7) writes it
   only if the rows of the name, each by its operation and how it ended (it may still land, it landed, its nonce
   was spent, it spent nothing), and the stub are those the `prepare` read, else
   `PreparedStale`, with nothing written and nothing sent. A row's state is not compared: signed to sent, or a
   post that ended while the next attempt was proven, makes no prepare stale. A row's display detail is not
   compared either, since the submit
   itself moves it. The balance route's record, as the build took it, goes in that same write. The pool route's record
   is put in the pool's store just before it; a stop between the two leaves a record that no row names, and it binds
   nothing. These are two stores and so two writes: where the second is refused or never made, the same build submitted
   again passes, because the pool store's compare accepts the record the call loaded and also the record this same build
   wrote, opened and compared. Every other write of a record (a review's, a new read's), on both routes, is made only if
   the stored record is the one the call loaded, else `PreparedStale` with nothing written. Each compare and its write
   are one operation under the store's lock: it holds between two calls, across a restart and between two processes on
   the same store. The compare of a reference's other payments (8) is part of the `submit`'s one compare and write,
   never a lookup made before it.
4. **What is kept.** A taxed row is pruned only after the chain decided it (it landed, or it can never land: a block
   whose own time is past its deadline, or its nonce or nullifier spent without its own landing) and its retention time
   passed; a row the chain has not decided, or whose end could not be read, is never pruned, whatever its age. **A
   failed transaction decides nothing for a taxed payment.** A revert spends neither the nonce nor the nullifier, and
   whoever holds the bytes may send them again. The SDK keeps a taxed payment whose transaction failed and is final in
   flight (`TxFinalFailed`; [CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018): not a failed operation), so only a
   stored or an imported row can say `reverted`. For such a row the state read asks the chain again and the row becomes
   landed, consumed or expired; it shows `reverted` until then, so past its deadline the operation shows `expired`.
   Until then it is a row that may still land, and it is never pruned on the revert alone. A pruned row leaves its stub
   for good: the name, the reference's keyed name where the payment carried one (8) and, in one byte, how the
   payment ended: landed; a balance nonce spent, the end not proven; or
   nothing spent by it, which is an expiry and a note spent by another call alike (2c). Landed wins over the other two,
   and the spent nonce over the third. **"Landed wins" is true of attempts that share one lane and nonce,** where the
   landing is what spent it. An attempt of the same payment on another lane or nonce, spent with its end not proven, is
   not answered by that landing: while its row is kept it is named beside the landed ones (2a). The stub has one byte
   and one name for the whole payment, so after the prune the landing stands for all of its pruned attempts: the spent
   one's operation is named no more, and the payment is handed back by its one payment name, which is named whenever
   the stub says landed or nonce spent (2a). That is a stated limit. **A stub holds the reference name of every
   attempt that landed or whose nonce was spent** (review row T-3): a payment paid anew may carry another reference
   (an invoice issued again has a fresh salt), so two such attempts leave two names, since nobody can say which was
   paid, and the reference of a spent attempt still warns (8) after a landing was pruned beside it. An attempt that
   spent nothing leaves none. A stronger end replaces the byte and drops no name of an attempt that landed or was
   spent: at worst the stub warns once too often. So a stub answers what its rows would have
   answered, and no
   answer says more than
   is known. **A decided row is small:** once the chain decided it, a row drops its proof, its ciphertexts and its
   calldata, and keeps what the display of the operation and this rule need; a row that may still land keeps every byte
   a resend needs. The record of a payment with a row that may still land is never dropped; any other record may be, at
   the cost of one read (5). The kept records are bounded by their count (64) and by their bytes (2 MiB) in the
   item every row shares: past either, others give way, first those of no row, then those whose operations are
   all decided, never one of an operation that may still land. The bound is the state item's own size, 16 MiB: at 45
   bytes a stub, the estimate of its
   stored form, that is 16,777,216 / 45, about 372,800 payments were nothing else in the item (computed from the
   lengths, not measured; a stub with a reference name, 8, is about 32 bytes longer: at 77 bytes, about 217,900),
   and fewer beside its rows and records, whose sizes the plan measures for each family and
   route. Stubs never leave. A store that cannot take what a payment will write refuses, `StateFull`, before anything is
   proven, nothing is dropped to make room, and a write that fails sends nothing; a full item refuses every write of the
   state, not a taxed payment's alone.
5. **A lost record** (one that does not open, was moved or was dropped). It is read again and the person confirms it, as
   ZTX-0005's refresh rule and PTX-0043 say, and the review says that the record was lost (`warning.record`). The rows
   still bind the payment (2). What the lost record held of an attempt is gone with it, the reference's salt and the
   statement of a refused proof among it: an attempt that may still land is waited for, and no rebuild of it is made
   from a balance.
6. **The review checks the invoice itself.** A payment by invoice takes the invoice as it was issued, the seller's
   signature with it or none, and the review verifies it before any read
   ([PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015), ZTX-0003: `QrSignatureInvalid` and nothing built; an unsigned
   one is shown as unsigned). No field a caller hands over says that a signature is valid, and the invoice a seller's
   own call returns claims no check.
7. **An export and an import.** An export carries the names, the rows and the stubs, with `sdk.state`
   ([CLI-UPR-0018](../../clients/scaas-sdk.md#CLI-UPR-0018)). An import always makes a new profile, so the importing
   store starts empty and no import meets a name its store already holds: the rows that may land become `imported`, the
   rows and the stubs are kept, the records are dropped (each a lost record, 5), and the name binds as before (2). An
   import into an existing profile, should one ever be allowed, needs a rule first that moves a payment's state only
   forward.
8. **A paid reference outlives its row** (controller call 2026-12-26; review row R2-23; BUILT, UNAUDITED). The
   wallet warns before it pays a reference that another of its payments paid
   ([PTX-0015](2026-12-22-pqz-taxed-payment.md#PTX-0015), the Zether spec's §6.5): PQZ answers `PayIdPaid` until
   the person confirms, Zether's review carries `warning.paid`. The rows answer it while they are kept. PQZ's kept
   record holds no reference, and a kept record may be dropped (4, 5), so after the prune the stub answers. **Every
   row of a taxed payment that carries a reference** (`payId` other than 0) **holds the reference's keyed name**:
   the family's keyed store name (1) of the chain's `chainUid`, the token and `payId`, under a key of the seed
   alone and with an input kind of its own, so that it is no payment's name. It is written with the row, as the
   payment's name is, and the prune moves it into the stub, which needs no key. `payId` and an unkeyed hash of it
   stand in no stub: without the seed a stub ties the store to no payment on chain. **The warning is answered**
   when a row or a stub of another payment's name holds the reference's name and that payment landed, has a balance
   nonce spent with its end not proven (2c: nobody can say that it was not paid), or, for a row, may still land.
   Only a payment that spent nothing warns of nothing (review row AL-1; the built lookups take landed and may land
   alone, and follow).
   **The submit compares the reference too** (review row AL-2 and the builder's ten points, accepted by the
   controller on 2026-12-26; in the code of both families today, and the first item of the round after Zether
   L4). The lookup is made at the review, and the row is written at the `submit`; between the two, the proving
   time, another payment of the reference may have been submitted. Of two payments prepared on one reference the
   second is told before anything of it is sent, also from two accounts, from two notes, and from a balance and a
   note.
   - *What the prepare keeps.* The set of the other payments, by payment name, that warn for this chain, token
     and `payId`. It comes from the same load of the store as the rows of the payment's own name (3), so it is the
     set the shown warning was made from, and it goes with the prepared payment to its `submit`.
   - *What warns.* As above: landed, a balance nonce spent, or a row that may still land; a stub by its two ends
     that warn. A row that waits for its verdict counts here though it has sent nothing, since `resume` sends it
     later with no second compare (no taxed payment is such a row today). A payment without a reference (`payId`
     0) has no compare.
   - *What the submit compares.* Inside its one compare and write (3), at the store's state that write is made
     on, a conflict loading and comparing anew: it writes only if every other payment that warns now was in the
     prepare's set; else `PreparedStale`, with nothing written and nothing sent. That is "none new", not equality
     and not the rows' states: a payment already shown that lands, is rebuilt, is pruned or expires in between
     does not make a confirmed payment stale. The payment's own name is not counted: (3) compares it.
   - *Any route and any account of the token.* PQZ's built lookup keeps to the balance entry; that limit goes
     before the PQZ pool's taxed payment is built, and a hidden set's rows are then left out there as Zether
     leaves them out.
   - *The confirmation is read at the prepare alone.* Zether's is the word over the shown fields, `warning.paid`
     among them; PQZ's is the answer to `PayIdPaid`. A `submit` takes no confirmation and never waives the
     compare: after `PreparedStale` the person reviews again, sees the warning, that the reference landed or that
     a payment of it is under way, and confirms.
   - *The warning names the payments.* A warning that is one fixed sentence gives the same word to confirm for
     one earlier payment and for two (Zether's `warning.paid`, as built). It names each payment that warns, by
     its operations' ids as `warning.live` does, so the word changes with the set. On PQZ the confirmation is no
     yes or no (ruled 2026-12-26): `PayIdPaid` names the operations, as the review (`pqz_tax_fit`) does, the
     caller hands back the ids it was shown, and the prepare answers `PayIdPaid` again, naming them, when one
     that warns is not among those handed back. That holds for the payment's own landed operation (2a), for its
     own operation whose lane and nonce is spent and is not a landed one's (2a), and for another payment of its
     reference. A stub has no operation id (4): one that says landed or nonce spent is named by its payment name,
     which the stub holds, also beside operations still kept, and handed back so. The two differ in form, an
     operation id being a UUID and a payment name `pqz:` or `zether:` with 32 hex digits, so neither is taken for
     the other.
   - *Hidden sets.* A hidden set's review sees the main rows too, and its row is written to its session. Its
     `submit` compares its own set and the main rows, under the main store's lock, and writes the session
     inside it. A hidden set is another seed, so no keyed name of its own equals a main row's or a main stub's:
     against the main rows it compares by the `payId` those rows hold, also once the keyed name is built. A main
     payment of which only a stub is left is not seen by a hidden set: a stated limit. The other way stays a
     limit too: a main payment is never told of a hidden one (ZAP-0078).
   **The lookup is over the whole store,** whatever the account, the UA and the route that paid: a payment made
   from a note held under another UA of the seed is found by its row or its stub, though its record lies in that
   UA's pool store, which this review does not open. A hidden set's rows and stubs answer in that set alone
   ([ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)): a main review is never warned by them. Equal
   reference names in two stubs show whoever reads a stolen store that two payments carried one reference on one
   token of one chain, and no more: without the seed the name gives neither the `payId` nor the token. Until they are
   pruned, the rows show more than their stubs will (review row F-6). The
   warning ends no payment and frees nothing, and the person's
   confirmation opens the build as before. An export carries the reference's name with its stub (7). The limits
   hold for it as stated: a lost state, another seed, a hidden set after its lock and another store know nothing
   of the reference. A row written without the name leaves a stub without it.

**Limits, stated.** (i) The whole of `sdk.state` lost: the rows and the stubs are gone. A pool payment keeps its record
in the pool's store, which still names its note; a balance payment has nothing left, and a retry of its id is a new
payment. (ii) The same id under another seed has another name: nothing ties the two. (iii) A hidden set writes nothing
about itself ([ZAP-0078](2026-11-30-zether-anonymity-sdk.md#ZAP-0078)): its rows, records and stubs last for its
session, its attempts in flight are listed at its lock, and after the lock nothing binds its ids. (iv) **The guarantee
is per store.** A second device restored from the seed, a profile imported from an export taken earlier, and a store put
back from an older copy lack the rows of what was sent elsewhere or since: a retry of such a payment there, from a
balance on the next nonce, can pay it again. The SDK cannot see it. The user is told so at a restore and at an import:
what another store sent is not known here, and a payment begun there is paid here only after it was seen, there or by
the payee, not to have landed and to be past its deadline.

**Tests** (on each route of each family the property covers; each with its positive control, and §7's rows shown red
once). `taxpay_two_prepares_one_payment`: two prepares of one id, both confirmed, the second `submit` is `PreparedStale`
with zero sends; the same for two first attempts on two `batch` values, for a balance and a pool build both prepared,
for an earlier attempt that expired between the prepare and the submit, for a review that ends after a `submit`, and
with two SDK instances on one store; a row that went from signed to sent, and one whose post ended, since the
prepare does not make it stale; a row whose display detail alone moved does not make it stale.
`taxpay_prepare_writes_nothing`: the store is byte-equal after a prepare on each route and family; a PQZ prepare without
a kept record is `TaxReadUnconfirmed`, and after `pqz_tax_fit` it builds. `taxpay_retry_after_prune`: a landed payment
whose row passed its retention answers `PaymentLanded` (PQZ: `PayIdPaid`) from its stub, also after more records were
kept than the store holds; a row not decided, and one whose read failed, are still there at any age; each of the stub's
three ends answers what its rows answered before the prune. `taxpay_lost_record_rows_bind`: the record deleted, changed
in one byte and exchanged with another payment's, each with an attempt sent: from a balance `LaneCommitted` while it may
land and `PaymentLanded` once it landed, never a build on another nonce; from the pool another note refused and the same
note built; the review carries `warning.record`. `taxpay_reference_fixed`: with an attempt refused by name, a review of
another number is refused and the stored record is byte-equal after it; the first number given again, the rebuild opens,
across a restart. `taxpay_one_id_one_route`: while a balance attempt may land, the pool's review of the id and another
account's are `LaneCommitted`, and the reverse. `taxpay_name_keyed`, on Zether and on PQZ: no row, record name, stub or
export holds the id or its hash, and no kept record stands in clear (Zether's `payNo` and reference salt, PQZ's payee
and terms; a clear write as control); the name is equal on both routes, for another token and chain and after a restore
from the seed, and differs under another seed. `taxpay_id_is_per_payee`: one id landed to one payee, the same id to
another payee is reviewed, built and lands; the same id to the first payee on another token answers `PaymentLanded`;
PQZ's re-read and confirmation of the id with another payee find no payment. `taxpay_full_store`: at the store's bound a
payment is refused `StateFull` with zero proofs and zero sends, on each route and family, no row, record or stub was
dropped, and the write of an operation that is no taxed payment is `StateFull` too; a pool build refused so at its
submit is submitted again once there is room, and lands. `taxpay_decided_row_is_small`: a row that landed, expired or
was consumed holds no proof, ciphertext or calldata byte, its display and the answers of this rule are those of before;
a row that may land is resent byte-equal. `taxpay_hidden_set_writes_nothing`: a hidden set's taxed payment leaves no
name, record or stub in the store. `taxpay_reported_refusal_ends_nothing`: a gateway that keeps a valid job answers a
refusal for it, by its job's reason and by the caller's report; the new read changes nothing: the review carries
`warning.live` with the operation and its last block or time, the prepare is `LaneCommitted`, the row is not Ended, and
a build from another note (pool) and one on another nonce (balance) are refused; once the gateway lands the job the id
answers `PaymentLanded`. `taxpay_standing_refusal_ends`: a refusal that stands, by a gateway's word and by the caller's
report; once every attempt is decided and none landed, the next review reads anew and the payment is built and lands,
across a restart; a landed attempt is `PaymentLanded` and never `TaxRefusalStands`. `taxpay_pqz_live_binds`: on PQZ,
with an attempt sent, one whose simulation was refused and an `imported` one, every prepare of the payment is
`LaneCommitted`: with the person's confirmation, on another `batch`, from another account, and on the same lane and
values; the row's own bytes are sent again byte-equal; after the landing the id is `PayIdPaid` and the confirmed retry
is built; after the expiry the payment is built anew. `taxpay_consumed_two_meanings`: a balance attempt whose nonce
another call spent, on Zether and on PQZ: `PaymentNonceSpent` at the review and at the prepare, from a balance, from the
pool and on another `batch`, never `Argument` and never a build; a pool attempt whose note another withdraw spent: the
payment is built anew from another note and from a balance; each the same after the prune.
`taxpay_guarantee_is_per_store`: a second store restored from the seed holds no row of a payment sent from the first,
shows the notice of limit (iv), and binds its own payments as the first does. `taxpay_reverted_row_binds`: an attempt
whose transaction failed and is final stays in flight (`TxFinalFailed`); a stored row and an imported one that say
`reverted` are still there at any age and refuse another note and another nonce; the same bytes sent again land and the
id answers `PaymentLanded`; read past a block whose time is after its deadline, the row is `expired`.
`taxpay_import_moves_forward`: after an import, a `landed` row and a stub that says landed each answer `PaymentLanded`,
and an `imported` row beside a stub of an expiry of the same name is `LaneCommitted` until it is followed and read; the
import brought no record, and the review carries `warning.record`. `taxpay_invoice_checked_by_review`: an invoice with
`to` changed and a caller's word that it is valid is `QrSignatureInvalid` before any read.
`taxpay_paid_reference_after_prune`, on each route of each family: a payment with a reference lands under one id;
a second id with that reference is warned of (PQZ `PayIdPaid`, Zether `warning.paid`) while the row is kept, after
the prune, across a restart, after an export and its import, and with the kept record dropped; the same when the
first payment was made from another account of the seed and, on a pool route, from a note held under another UA
of the seed; a first payment that ended `consumed` on a balance warns as well, row and stub. One id
paid under a first reference that expired and then under a second that landed, both rows pruned: a new id is warned
of for the second reference and not for the first; two attempts of one id on one spent nonce under two
references, both pruned: a new id is warned of for each. Controls: a fresh reference, a first payment whose stub says
nothing was spent and a payment without a reference warn of nothing, and the confirmed second payment is built and
lands. The reference's name of one `payId` differs under two seeds and is equal for two accounts of one seed, and
no stub holds `payId`. A hidden set's payment warns no main review. The tests that hold it, by their own names:
`tax_warns_paid_pay_id_after_the_prune` (PQZ, from a balance), `ztax_warns_paid_pay_id_and_changed_account` (Zether,
from a balance, across a restart), `zpool_tax_cross_route_pay_id_warning` (Zether, a note and a balance, each first),
`a_pruned_payment_keeps_the_references_it_paid` (two references under one id), `import_keeps_what_was_paid` (the import),
`taxpay_reference_name_keyed` (the name), `tax_warns_reference_paid_from_another_account` (PQZ) and
`ztax_warns_reference_paid_from_another_account` (Zether) for a first payment from another account of the seed,
`zpool_tax_warns_reference_paid_under_another_ua` for one from a note under another UA of it.
`taxpay_reference_compared_at_submit`, in each family: two ids of one reference, both prepared before either is
submitted: the second `submit` is `PreparedStale` with zero sends; on two accounts, on two notes, on a balance and
a note, and with two SDK instances on one store. Controls: after a new review with the confirmation the second
goes through; another reference passes; the first payment landing between the second's confirmed prepare and its
`submit` does not make it stale, nor does its rebuild, its prune or its expiry. The warning names its payments:
Zether's word to confirm differs for one earlier payment and for two; on PQZ a confirmation that hands back one
id of two is `PayIdPaid` naming the other, and one that hands back both builds; a payment known by its stub
alone is named and handed back by its payment name. A hidden set's `submit` is `PreparedStale` when a main
payment of its reference was submitted since its prepare, so a hidden payment does not land beside a main one
unwarned, also once the keyed name is built; a main `submit` is not, for a hidden one, and a hidden set does not
see a main payment of which only a stub is left (the limits).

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
| the `submit` of a taxed payment writes its row without comparing the rows of the payment's name | OPL-0010: two prepares of one id both land |
| a taxed row is pruned without a stub, or before the chain decided it | OPL-0010: a retry after the retention time pays again |
| a record that does not open is read as a payment never built | OPL-0010: a retry is built from another note, or on another nonce |
| a review that names another reference writes it over the kept one | OPL-0010: the first payment's rebuild is refused |
| a payment's name is its id, or an unkeyed hash of it | OPL-0010: the id is found in `sdk.state` by trying |
| a refusal that a gateway reports ends the row, or frees its note or its nonce | OPL-0010: the kept job lands beside a second attempt |
| an import drops the stubs, or a row's name | OPL-0010: a landed id is paid again in the imported profile |
| a stub keeps only whether the payment landed | OPL-0010: an expired payment's stub answers `PaymentNonceSpent` |
| a `reverted` taxed row counts as decided, or is pruned on the revert alone | OPL-0010: the same bytes sent again land beside a second attempt |
| `TaxRefusalStands` is answered while an attempt may still land | OPL-0010: the review carries no `warning.live` |
| the payee is left out of a payment's name | OPL-0010: a second seller's equal number answers `PaymentLanded` |
| the token or the chain enters a payment's name | OPL-0010: an id paid in one token is paid again in another |
| on PQZ a row whose simulation was refused is not counted, or the person's confirmation opens a build while one may land | OPL-0010: `taxpay_pqz_live_binds`, two payments of one id |
| a consumed balance attempt binds nothing, or a pool attempt whose note another call spent answers `PaymentNonceSpent` | OPL-0010: `taxpay_consumed_two_meanings` |
| a consumed attempt of the other route or of another `batch` answers `Argument` | OPL-0010: `taxpay_consumed_two_meanings` |
| a standing refusal is never cleared | OPL-0010: `taxpay_standing_refusal_ends` |
| the submit compares operations and landed bits only, or the display detail too | OPL-0010: an attempt expired since the prepare passes; a build's own submit is `PreparedStale` |
| a PQZ prepare writes the record, or reads without a kept one | OPL-0010: `taxpay_prepare_writes_nothing` |
| the pool store's compare refuses the record its own build wrote | OPL-0010: `taxpay_full_store`, the build submitted again is `PreparedStale` |
| PQZ's re-read or confirmation names a payment by its id alone | OPL-0010: `taxpay_id_is_per_payee` |
| a stub is dropped to make room, or only a taxed write is refused at the bound | OPL-0010: `taxpay_full_store` |
| a decided row keeps its proof, or a row that may land drops its calldata | OPL-0010: `taxpay_decided_row_is_small` |
| the PQZ name is the id, or the PQZ record is kept in clear | OPL-0010: `taxpay_name_keyed` on PQZ |
| a stub keeps no reference name, or the lookup reads the rows and the kept records alone | OPL-0010 (8): after the prune a paid reference is paid again unwarned |
| the reference's name is `payId`, an unkeyed hash of it, or the payment's name | OPL-0010 (8): `payId` is found in a stub; a second id with the reference is not warned of |
| the lookup is narrowed to the paying account, UA or route | OPL-0010 (8): a reference paid from a note of another UA is paid again unwarned |
| a payment whose balance nonce was spent warns of nothing for its reference | OPL-0010 (8): a second id of that reference is paid unwarned |
| the `submit` compares the rows of its own name alone | OPL-0010 (8): two ids of one reference, both prepared, both land |
| the reference's compare is a lookup before the write, outside the one compare and write | OPL-0010 (8): `taxpay_reference_compared_at_submit` with two SDK instances on one store, both land |
| the payment's own name is counted among the other payments | OPL-0010 (8): a rebuild of the payment itself is `PreparedStale` |
| the compare is equality of the two sets | OPL-0010 (8): the first payment landing, pruned or expired since the confirmed prepare makes the second stale |
| the warning does not name its payments | OPL-0010 (8): one word confirms one earlier payment and two |
| PQZ's handed-back ids are not compared with those that warn | OPL-0010 (8): a confirmation of one earlier payment builds beside two |
| a hidden set's `submit` compares its own set alone, or the main rows by a keyed name of its own seed | OPL-0010 (8): a hidden payment lands beside a main one of its reference, unwarned |
| a stub keeps the reference name of its first row | OPL-0010 (8): the landed payment's reference is paid again unwarned after the prune |
| a stub keeps one reference name of two attempts on one spent nonce | OPL-0010 (4, 8): the other attempt's reference is paid again unwarned |
| the `submit` compares the rows' states | OPL-0010 (3): a row that went from signed to sent since the prepare makes the build stale |
| a kept record of an operation that may still land gives way to the count or the byte bound | OPL-0010 (4): a rebuild of that payment reads anew what the person confirmed |
| `resume` records nothing for a Ready row whose new verdict request is refused | OPL-0008 |
| `tried` keeps the last own account only, or an account without its nonce | §4, "A pool row names every own account that sent it": `pool_relayer_held_by_first_account`, the relayer is free while the first account's transaction may land |
| the relayer is freed on the row's own word of its last transaction (final and failed, replaced, refused at its simulation) while a recorded nonce still stands, or on a nonce read with no answer | §4, the same: `pool_relayer_held_by_first_account` |
| the recorded nonces are read after the row's own state | §4, the same: `pool_relayer_nonces_read_before_the_row`, the relayer is freed beside a transaction that landed between the two reads |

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

**P. Where the sources of revision 8 were silent or did not agree: closed** (revision 9; the PQZ pool's classes).
None needed an owner ruling. Each answer is a reading of the rule named, but 5 (the self-relay) and 6, which are
controller calls of 2026-12-25 for the PQZ pool, recorded in its
[L4 plan](../plans/2026-12-09-pqz-anonymity-l4.md) (controller call 15); the owner may override them.

1. **Step 2 decrypts.** [OPL-0007](#OPL-0007)'s Change names the hidden deposit, the operation; its recovery opens
   the creator memo of a deposit to another owner ([PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091)). Step 2 takes §4's order and the
   paired traces.
2. **A public deposit and an ASP root are on a UA lane.** [OPL-0005](#OPL-0005) defines a lane by its nonce view;
   their structs carry `batch` and `nonce` of the UA ledger's nonce map
   ([PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)). OPL-0005 (a)'s removal and the hold both apply on
   that `(ua, batch, nonce)`. [PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116)'s "no lane nonce of the user's" is true of the unsigned
   entries: a wording fix owed there.
3. **A ragequit on an `OFFCHAIN` token is Committed** (the cooperative exit's entry too), by OPL-0005 (b): its
   request carries `poolAuth` ([PQP-0101](2026-11-30-pqz-anonymity-sdk.md#PQP-0101), [PQP-0104](2026-11-30-pqz-anonymity-sdk.md#PQP-0104)). Never Pending;
   `drop_unsent`: `Argument`.
4. **An unsigned entry whose verdict the SDK asks is Ready** from its write ahead ([OPL-0001](#OPL-0001)'s
   Change). Its commitment point is step 8 (§4's definition). [OPL-0008](#OPL-0008): the Ready clause and the
   clause for a row past its commitment point.
5. **The calls.** The next attempt is `revise` with the kept terms (PQP-0101). **Controller call:** a self-relay
   of a relayer-bound row is that same call with the user's own address, never a `resend`, which answers
   `Argument`; it keeps the `dead` and landed gates and is not refused `NoFreeRelayer` (§5). A job-API submitter is a path of `submit` and `resend` (PQP-0116), not a call; `hand_off` is
   `Argument` for every pool class.
6. **Two errors. Controller call:** a `resend` of a relayer-bound row to another gateway, and a `resend` that
   asks a row for a path its class does not have, answer `Argument` with zero sends. A first `submit` with no
   path stays `SubmitPathNone` (PQP-0116).
7. **The cancel cells of step 1 and of the relayed exclusion are the table's**, each on its lane
   ([CLI-SDK-0018](../../clients/scaas-sdk.md#CLI-SDK-0018)), and so are a public deposit's and an ASP root's, on
   the UA lane of answer 2 (fix check N1): the cancel ends the row `consumed`. PQP-0116's "no pool operation has a
   cancel" is said of an unsigned entry handed to a relayer; only an entry without a lane has "—".
8. **The two registry writes end** `landed`, `reverted` or `consumed`, never `expired`: PQP-0116 makes the
   registration one row for both KEM families and sends its standalone writes the same way (§4).
9. **A write that is owed and not yet signed** has no row; [PQP-0117](2026-11-30-pqz-anonymity-sdk.md#PQP-0117)'s owed-step record keeps
   it, and after a restart it is signed only on a new confirmation (owner 2026-12-22, there).
10. **`pqz_anon_deposit_complete`** answers a prepared value with a quote and a confirmation of its own (PQP-0116's
    opening sentence; the plan's controller call 12), request-free by answer 1. Its row carries step 1's group
    when the store holds that row, else a group of one (§3).
11. **`pqz_anon_ragequit_prove`** has no state and writes no row. It stays a class of §2: OPL-0007 and
    [BCF-0001](2026-12-08-before-confirmation.md#BCF-0001) bind its `prepare`.

Owed outside this page, text only: PQP-0116's three wordings ("no lane nonce of the user's", answer 2; a public
deposit's `consumed`, §4; "no pool operation has a cancel", answer 7); PQP-0093's "the generic `resend` …
included" among a self-relay's forms, which the controller call of answer 5 makes `Argument` for a relayer-bound
row. The L4 plan's Task 34 lists step 2 and the next attempt's build among the classes whose traces it compares.

Note for the Zether pool's rows (revision 7, on its own branch; nothing of it is changed here): its cancel cell
gives "—" to every pool entry on the premise that none has a lane nonce of the user's. Answer 2's reading (a
signed entry whose counter view is a lane) removes that premise for a signed deposit and an ASP root there too;
that cell is for the Zether round to check against its own rules (ZAP-0077, its counters).

Designed on 2026-12-26 (review row R2-23): **a paid reference once its row is pruned** is [OPL-0010](#OPL-0010)'s
point 8, the reference's keyed name in the row and in the stub. It also answers for a payment made from a note
held under another UA of the seed. BUILT, UNAUDITED.

## 10. Owner rulings

Owner, 2026-12-08, on OPL-0005 (a). It binds now; BUILT.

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
