# Spec: what may leave the device before the holder confirms a confidential operation

2026-12-08. **A proposal for the owner to rule. It is not a ruling.** Each part names its status: **BUILT** where an
owner ruling and code exist on `dev` at `ff4fe85ce` (§2), **SPECIFIED** for the two owner rulings of §9,
**PROPOSED** for the rest of what this spec adds (§4). Everything
cryptographic is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Proposal S4 of the
[specs README](README.md#specs-still-to-write-l1-to-l4); reviewed four times by Fable; revision 5 is final: the owner cancelled the Codex review (2026-12-08). The rule is one for Zether and for PQZ; where a
row is about one of them it says which.

**Layer.** L4, the SDK, and every layer above it that stands between a preview and the holder's confirmation: the app
cores (L5), the CLI and the bindings (L6), the clients (L7).

**Depends on.**

| Below or beside | State |
|---|---|
| [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) (never a decryption oracle), [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) | owner rulings |
| [CLI-UAL-0030](../../clients/ua-libraries.md#CLI-UAL-0030) to CLI-UAL-0037 (the reading layer's seven requirements) | owner 2026-11-06; SPECIFIED there, BUILT in the SDK by CLI-SDK-0010 |
| [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010) and its Changes of 2026-12-03 and 2026-12-05 | owner rulings; BUILT, UNAUDITED |
| [no-decryption-oracle](2026-11-06-no-decryption-oracle.md) (L3) | reviewed by Fable and Codex |
| [core L1 index](2026-12-05-core-l1.md), [core L2 index](2026-12-05-core-l2.md) | written; **review pending** |
| [operation lifecycle](2026-12-08-confidential-op-lifecycle.md) (proposal S3: the steps this spec speaks about) | written 2026-12-08; **review pending** |

**The draft ruling** is [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md), recorded `status: open`, `owner: no`. Until
the owner rules it, only §2 and the two rulings of §9 bind. If the owner rules it, the rule moves into
[scaas-sdk.md](../../clients/scaas-sdk.md) at that id and the layers above link it.

**Rule ids.** `BCF-n`, local to this spec: the parts of the draft ruling.

**Contents.** [1 Why](#1-why) · [2 What is ruled and built today](#2-what-is-ruled-and-built-today) ·
[3 Terms](#3-terms) · [4 The proposal](#4-the-proposal) · [5 What leaves, by step](#5-what-leaves-by-step) ·
[6 Tests that can fail](#6-tests-that-can-fail) · [7 Out of scope](#7-out-of-scope) ·
[8 Open, for the owner](#8-open-for-the-owner) · [9 Owner rulings](#9-owner-rulings)

**Revision 2 (2026-12-08).** After the Fable review of S3 to S6 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: B-1 (§3: a standing word is the holder's
confirmation given ahead; §8 point 6 names it for the owner), B-8 (BCF-0006 states where its sentence on scheduled
reads holds; the fake-clock test in §6; the wasm32 fact in §8 point 7), B-13 (§7: a group holder is not modelled).
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md) is unchanged: its five points are still §8's points 1 to 5.

**Revision 3 (2026-12-08).** After the second Fable review (R2-B-4) and two owner rulings of 2026-12-08 (§9), which
close what revision 2 listed as §8 points 6 and 7: a standing word is the holder's confirmation, accepted for
decrypting operations; on wasm32 the watch is paused for the whole preview. §3, BCF-0002 item 3, BCF-0006 and §6
follow them (§6 gains the wasm32 fake-clock test). [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md) is aligned: its
point 2 and its standing-word sentence carry the two rulings; the entry itself stays open, with §8's five points.

**Revision 4 (2026-12-08).** After the third Fable review and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: R3-B-1 (BCF-0006 names the calls that end the
wasm32 pause; §6's wasm32 row asserts its three cases), R3-B-3 (§9 point 1 loses a clause the ruling does not
hold), R3-B-4 (the statuses in the header and at §4; [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md) says which of
its sentences are owner rulings), R3-B-5 (BCF-0006 points at BCF-0004 for a layer's own timers).

**Revision 5 (2026-12-08).** After the fourth Fable review. Rows fixed: R4-B-3 (§6's mutant for a pause that ends at
`prepare`'s return), R4-B-4 (BCF-0006: the call that ends a preview does nothing when none is paused).

## 1. Why

Core L0 audit, 2026-12-05, Codex G-1 and D-1 (adjudicated P2 with Fable G-1): a `prepare` of a confidential debit
decrypts the holder's balance and proves. A refused preview (the balance does not cover the debit) made no further
request. A successful preview was then quoted for review, and the quote read the chain's head and the lane's nonce
and, on a chain profile with an L1 fee, sent the proof-bearing calldata to an RPC to price it. The CLI quoted
automatically after every successful `prepare`. An RPC could tell the two outcomes apart **before the holder
confirmed anything, and also when the holder then cancelled**. For whoever chose the ciphertext the holder decrypted,
that one bit per query is the decryption oracle ARCH-POS-0013 forbids: 288 crafted queries recover a PQZ key at
`n2304-kmax4096`.

The fix is ruled and built (§2). It is written as a Change inside CLI-SDK-0010, about the SDK's review quote. The
same fault can be made again one layer up, by any code that runs between a preview and the confirmation: a client
that looks up a price when a preview succeeds, an app core that syncs a draft, a crash reporter that sends the
refusal's code. No rule names those layers. This spec proposes one.

## 2. What is ruled and built today

**BUILT** (owner rulings; code and tests on `dev`). This spec restates none of it; the sources win.

| Rule | What it says | Where it is pinned |
|---|---|---|
| [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md) | Nothing decrypts a ciphertext someone else chose and lets that party learn anything about the result: the plaintext, success or failure, an error code, timing, **or a later action that depends on it** | — |
| [CLI-UAL-0037](../../clients/ua-libraries.md#CLI-UAL-0037) | No result, failure, error code, result-dependent timing, follow-up read or log line that depends on a decryption goes back to the source | the reading layer's code |
| [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010), order (owner 2026-12-03) | In `prepare` every request comes before the facade's prove call; after it `prepare` sends nothing, on success or refusal | `prepare_requests_equal_for_every_outcome`, `zether_prepare_requests_equal_for_every_outcome`; the source scan `confidential/mod.rs` `order` |
| CLI-SDK-0010, the review quote (owner 2026-12-05) | The quote of a decrypting operation makes no request: its public inputs are read in `prepare` before the decryption, the L1 figure is computed locally, and `submit` checks freshness, the gateways and the payer after the confirmation. A refused preview and a successful preview cancelled at confirm give the same request trace | `review_quote_requests_equal_for_every_outcome`, `zether_review_quote_requests_equal_for_every_outcome`, `decrypting_self_relay_payer_checked_at_submit` |
| CLI-SDK-0010, the verdict (owner 2026-12-03) | The verdict of an `OFFCHAIN` PQZ token is read, asked, checked and attached in `submit`, after the confirmation | `offchain_verdict_asked_at_submit` |
| [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009) (owner 2026-11-18) | The quote never makes or sends a signature; nothing signed leaves before its row is written | `clients/scaas-sdk/src/op/tests.rs` |

The audit's ruling for G-1 also names the CLI ("PQZ and Zether, SDK and CLI"). The CLI's automatic quote now goes
through the SDK's quote, which makes no request for a decrypting operation. This page found no trace test at the
CLI's own level (`clients/scaas-cli/tests/`); §6 asks for one.

## 3. Terms

- **Preview.** The facade call inside `prepare` that decrypts with a PQZ or a Zether key and proves, and everything
  computed from its result: success or refusal, the refusal's code, the balance, the statement, the proof, the new
  ciphertexts, the calldata, and any size, hash or duration of these.
- **Confirmation.** The holder's word on the review and the quote shown to it. In the SDK it is the call of `submit`
  with that quote ([operation lifecycle](2026-12-08-confidential-op-lifecycle.md), step 4). A standing word (the
  CLI's `--yes`, which answers the confirm for a script; a program of the holder's that calls `submit` after every
  successful preview) is the holder's confirmation given ahead (owner 2026-12-08, §9 point 1): the send that
  follows has the standing BCF-0007 states.
- **Before the confirmation.** From the start of `prepare` until `submit` is called for that prepared value. If it
  is never called (the holder cancels, the review times out, the app closes or crashes, the device restarts), the
  time before the confirmation never ends for that preview.
- **A request.** Anything that leaves the process for another party: a call to an RPC endpoint, a gateway, a
  verifier, a store or an indexer; a message to a peer or a chat server; a call to any other service a client uses
  (prices, names, analytics, crash reports, remote logs, push, a backup or sync target).
- **Depends on the preview.** Two previews that differ only in the decryption's result (the same request by the
  holder, the same configuration, the same chain state at the block read) would differ in whether the request is
  made, how many are made, in what order, to whom, with what content or size, or at what time relative to the
  preview's end.

## 4. The proposal

**PROPOSED**, but for BCF-0006's wasm32 sentences (SPECIFIED, §9 point 2); the draft ruling is
[CLI-SDK-0038](../../decisions/CLI-SDK-0038.md). BCF-0001 and BCF-0003 say for
every layer what §2 already rules for the SDK's `prepare` and quote. BCF-0002, BCF-0004, BCF-0005 and BCF-0006 go
beyond the words of §2's rules; §8 lists exactly where.

<a id="BCF-0001"></a>**BCF-0001 — Before the confirmation, no request depends on the preview.** In every layer,
for every operation whose `prepare` decrypts with a PQZ or a Zether key: the tokens' debits today, a disclosure and
the pools' operations when they are built. "Every layer" is the `ua-rs` facades (which make no request at all), the
SDK, the app cores, the CLI, each binding and the application that links it, and the clients.

**Change (owner 2026-12-09), ruled and binding now:** among the pools' operations, every `prepare` that proves over a
note the wallet received (a withdraw, a ragequit, the hidden deposit) is such an operation;
[OPL-0007](2026-12-08-confidential-op-lifecycle.md#OPL-0007)'s Change of the same day lists them.

<a id="BCF-0002"></a>**BCF-0002 — What may leave before the confirmation.** Only these, and each is fixed before the
preview starts:

1. the reads that feed the decryption: the fixed word set at one final block, from the chain profile's sources, as
   the seven requirements state them;
2. public reads chosen from the holder's request and the configuration alone and made before the facade is called:
   the lane's nonce, the head, the review quote's public inputs, the recipients' and the auditor's registered keys,
   the decoy draw's fixed word set;
3. reads on a fixed schedule that started before the preview and does not change with its outcome (the watch;
   BCF-0006).

Never, before the confirmation: a signature; the statement, the proof, a ciphertext the facade built, the calldata,
or anything computed from them (a size, a hash, a gas estimate asked of an endpoint, an L1 price asked of an
endpoint); the preview's outcome or its code; **the plaintext amount, the balance or the memo, in any form, to
anyone**. The recipient's UA does leave, in item 2, to the sources the holder chose
([CLI-UAL-0038](../../clients/ua-libraries.md#CLI-UAL-0038): the source's residual is the holder's chosen trust).

<a id="BCF-0003"></a>**BCF-0003 — One request trace for every outcome.** For one request by the holder, these give
the same multiset of requests (destination, method, parameters), up to the order a random draw fixes before any
read: a preview the facade refuses, for each of its refusals; a successful preview the holder cancels; a successful
preview never answered (a timeout, the app closed); a successful preview whose quote is shown and cancelled.

<a id="BCF-0004"></a>**BCF-0004 — The layers above the SDK add nothing between the preview and the confirmation.**
An app core, the CLI, a binding's application or a client that calls `prepare` for a decrypting operation makes no
request of its own that the preview's return starts, stops, delays or changes, until the holder confirms. What it
wants to show at the review (a price, a name, a contact, a fee in another unit) it fetches before it calls `prepare`,
from the request alone, or after the confirmation. It reports a refused preview to the holder on the device only. A
service that receives client telemetry, crash reports or logs receives nothing that names or depends on a preview.

<a id="BCF-0005"></a>**BCF-0005 — A preview that is not confirmed leaves nothing, ever.** A prepared value that is
cancelled, timed out or lost is dropped from memory. Nothing about it is written to a store that leaves the device
(a sync target, a backup, an export, a chat message, a draft on a server), then or later. The SDK already writes an
operation's row only in `submit`; this rule binds the layers above to the same.

<a id="BCF-0006"></a>**BCF-0006 — Time.** The proof takes seconds when a preview succeeds and a refusal returns at
once. That difference stays on the device: no request is scheduled relative to the preview's end. A request the
holder causes next (another `prepare`, a balance read) is the holder's act; a request a program causes next is
BCF-0004's. Scheduled reads keep a schedule the preview's outcome does not change (BCF-0002 item 3). Natively the
proof must not hold back a read that falls due while it runs; that holds today, since the prove call runs off the
executor (`spawn_blocking` in the SDK's `heavy`); §6 asks for the test. On wasm32 the proof runs on the page's one
thread, which also drives the watch (`heavy` calls the job in place), so a read due during a successful preview
would be late and one during a refused preview would not. There the watch is paused for the whole preview, whatever
its outcome, until the holder confirms or cancels, so the read schedule depends only on the holder's action; no
worker is required (owner 2026-12-08, §9 point 2; SPECIFIED, not built). The pause ends only at a call the
application makes on the holder's act: `submit`, or one call that ends a preview without sending, which also
acknowledges a refused preview (the plan names it); that call does nothing when no preview is paused, so an
application makes it after every `prepare` error. It never ends at `prepare`'s return, at the prepared value's
expiry or on a timer. A layer above the SDK that runs timer-driven requests of its own on that thread is bound by
BCF-0004 ("delays").

<a id="BCF-0007"></a>**BCF-0007 — After the confirmation.** What `submit` sends has the send's own standing: it
happens only for an operation the holder confirmed and tells a party no more than the send that follows, that an
operation exists ([CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)). This spec adds nothing after the
confirmation; the steps are the [operation lifecycle](2026-12-08-confidential-op-lifecycle.md)'s.

## 5. What leaves, by step

For a decrypting operation. Steps as in the [operation lifecycle](2026-12-08-confidential-op-lifecycle.md), §4.

| Step | Leaves the device | To | Depends on the preview | Status |
|---|---|---|---|---|
| The client gathers what the review will show (prices, names) | the client's own lookups, from the request alone | the client's services | no: the preview has not started | PROPOSED (BCF-0004) |
| `prepare`, before the facade call | the fixed word set; the lane's nonce, the head, the quote's public inputs; the keys' word set | the chain profile's sources | no | BUILT |
| `prepare`, the facade call and after | nothing | — | — | BUILT |
| review, quote | nothing | — | — | BUILT (SDK); PROPOSED for the layers above |
| cancel, timeout, close, crash | nothing, then or later | — | — | BUILT (SDK: no row before `submit`); PROPOSED above (BCF-0005) |
| **confirmation** | | | | |
| `submit` and after | freshness, gateways, payer; a verdict request; the signed operation | endpoints, a verifier, gateways | they exist only for a confirmed operation | BUILT; outside this spec (BCF-0007) |

## 6. Tests that can fail

| Layer | Test | Status |
|---|---|---|
| SDK, `prepare` | the paired request traces of a covered and an uncovered debit, per class | BUILT (§2) |
| SDK, review quote | the paired traces of a refused preview and a successful preview cancelled at confirm | BUILT (§2) |
| SDK, source | no request follows a decrypting facade call in one function (`confidential/mod.rs`, `order`) | BUILT |
| CLI | the same paired traces through the CLI's commands, answered `n` at the confirm, on the SDK's fake chain | PROPOSED |
| An app core or a client that calls `prepare` for a decrypting operation | the same paired traces at that layer's own boundary, every outward client of the layer replaced by a recorder | PROPOSED; written with the layer (L5 to L7 are frames today) |
| BCF-0005 | after a cancelled preview, the profile's stores and every export hold nothing of it | PROPOSED |
| BCF-0006, SDK | on a fake clock, a watch read that falls due inside a successful preview is issued at its scheduled time, as it is inside a refused one | PROPOSED (native) |
| BCF-0006, SDK on wasm32 | on a fake clock, with watch reads falling due throughout: three cases. A refused preview not acknowledged and a successful preview not answered: no watch read is issued in either, past the prepared value's expiry. Then each acknowledged: the reads resume. It fails when the wasm32 watch reads during a preview, or resumes at `prepare`'s return, at the expiry or on a timer | SPECIFIED (owner 2026-12-08, §9 point 2); not built |

Each proposed test is shown red once, through `scripts/mutant_guard.py`
([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)): one request added after a successful preview at that layer (a
price lookup, a log line to a recorder, a draft written to a syncing store); for the wasm32 row, the pause removed, and
the pause ended at `prepare`'s return for a refused preview.
The positive control for the class is
the audit's own: the quote's `fresh` read made again for a decrypting operation
(`runs/2026-12-05-core-l0-afix-mutants.txt`, the G-1 rows).

## 7. Out of scope

- **Operations that do not decrypt.** A public operation's quote makes public reads and may send its unsigned
  calldata to an endpoint for a gas or an L1 figure (CLI-SDK-0009; owner 2026-11-18: no signature). No decryption
  result exists there, and this spec does not change it.
- **Reads outside an operation**: a balance read, the watch, a pool wallet's scan. The seven requirements rule them
  (CLI-UAL-0030 to CLI-UAL-0037); for the pools, their SDK specs' wallet-privacy sections.
- **KEM decapsulations** (chat keys, opening keys): outside ARCH-POS-0013 by its Change of 2026-11-13.
- **An own-key `OFFCHAIN` token without the sealed opening**: ARCH-POS-0013's one exception stays as ruled; "returning
  or signalling a decryption result to an outside source" is forbidden there too, so this proposal applies unchanged.
- **After the confirmation**: the operation lifecycle spec.
- **A group as the holder** (`msig`, `bls12381-multi`) of a confidential debit: PLANNED in CLI-SDK-0009 and
  CLI-SDK-0010 and not modelled here, as in the operation lifecycle spec; whether a preview may be shown to
  co-signers before the confirmation is for that work.

## 8. Open, for the owner

The ruling asked for is [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md). ARCH-POS-0013 ("a later action that depends
on it") and CLI-UAL-0037 already carry most of it. These are the points where the draft goes beyond their words, each
for the owner to accept, change or strike:

1. **Every party, not only the source.** ARCH-POS-0013 and CLI-UAL-0037 speak of the party that chose the ciphertext
   and of "the source". BCF-0001 and BCF-0004 forbid a preview-dependent request to **any** party (a price service,
   an analytics server), because a client cannot know who colludes with a source and because the rule is then
   checkable by one trace test. The narrower reading would allow such requests to parties that are not chain
   sources.
2. **Every layer.** CLI-SDK-0010 binds the SDK. BCF-0004 binds the app cores, the CLI, the bindings' applications and
   the clients, and asks each for its own trace test (§6). A third-party application over a binding is bound only by
   documentation; the SDK cannot enforce it.
3. **Forever, for a preview not confirmed** (BCF-0005): no draft, sync or export of a cancelled preview, later
   included.
4. **The plaintext amount, the balance and the memo never leave, in any form** (BCF-0002). This is wider than the
   oracle rule: it is about the holder's privacy toward a client's own services, not about key recovery. A client
   that wants to show the amount in another currency then fetches the rate, never sends the amount.
5. **Whether this is one new entry or a Change of CLI-SDK-0010.** The draft is a new id so the layers above the SDK
   can link one rule. The owner may prefer a further Change inside CLI-SDK-0010.

## 9. Owner rulings

Owner, 2026-12-08, on the two points revision 2 listed as §8 points 6 and 7. They bind now; the rest of §4 stays
PROPOSED until the owner rules [CLI-SDK-0038](../../decisions/CLI-SDK-0038.md) itself.

1. **A standing word is the holder's confirmation.** A standing word (the CLI's `--yes`, which answers the confirm
   for a script; a program that calls `submit` after each successful preview) is the holder's confirmation given
   ahead. It is accepted for decrypting operations. The send that follows has the standing BCF-0007 states.
2. **On wasm32 the watch is paused for the whole preview.** From the start of the preview until the holder confirms
   or cancels, the wasm32 build issues no watch read, whatever the preview's outcome. The read schedule then depends
   only on the holder's action, never on the decryption's result. The wasm32 build is not required to prove in a
   worker. SPECIFIED, not built; its test is §6's wasm32 row.
