# Zether anonymity: the node (a side service)

2026-12-08. **Status:** SPECIFIED; nothing here is built (the one built part is named in §2). Everything cryptographic is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Reviewed three times by Fable (2026-12-08); revision 4 is final: the owner cancelled the Codex review (2026-12-08). The overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the pool's rulings and its table of every layer.
Zether ≠ PQZ: the PQZ pool's node part is its own spec,
[2026-12-08-pqz-anonymity-node.md](2026-12-08-pqz-anonymity-node.md). The two differ in substance. Every Zether proof is
verified on chain, so this pool has no verdict, no verifier service, no second step, no dependent job and no
attachment route; a withdraw's `relayer` names who is paid, not who may send.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [zether-anonymity-contract](2026-11-30-zether-anonymity-contract.md) (L2) | the entries and their relay table (ZAP-0084), the typed structs and digests (ZAP-0019, ZAP-0085), the views (ZAP-0066), the errors | Fable clean 2026-12-02; **the Codex pass on the per-layer spec is pending** |
| [zether-anonymity-sdk](2026-11-30-zether-anonymity-sdk.md) (L4) | what a wallet sends to a door and reads back (ZAP-0059, ZAP-0060, ZAP-0077, ZAP-0078) | Fable clean 2026-12-02; **not reviewed by Codex** |
| `docs/node/`, the pool rules of [job-api.md §5.4](../../node/job-api.md#pool-jobs) | every rule §2 lists | merged as SPECIFIED |

- **Takes from below:** the pool token's entries, views and errors; the chain through the node's RPC list
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)).
- **Offers:** to a wallet's SDK the gateway door and its announce (§3); to a server-side client the job API, the pool
  read route and the feeds (§2, §4).
- **Build when:** the pool's contract layer is merged and reviewed clean, and the durable EVM door is built (`/v1/op`
  items as `~gateway` jobs, [gateway.md](../../node/gateway.md#NODE-GW-0003)'s Transitional note: today that door is not
  journaled; owner 2026-12-25: the round builds it itself, first,
  [NODE-GW-0011](../../node/gateway.md#NODE-GW-0011)). The round runs beside L3 and L4 and ends
  before the L4 build's relay tasks (ZAP-0071).

**Contents.** [0 Rulings](#0-rulings-applied) · [1 Where the rules live](#1-where-the-rules-live) ·
[2 The rules, by area](#2-the-rules-by-area) · [3 The door of a wallet](#3-the-door-of-a-wallet) ·
[4 Reads and feed rows](#4-reads-and-feed-rows) · [5 Settings](#5-settings) ·
[6 Operations and threats](#6-operations-and-threats) · [7 Build order and tests](#7-build-order-and-tests) ·
[8 Owner rulings and what stays open](#8-owner-rulings-2026-12-08-and-what-stays-open)

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: N-1 (the durable EVM door, in "Build when" and §7),
N-5 (ZAP-0089, ZAP-0093: `fee_min` by the entry's state), N-11 (b) (ZAP-0094: the finality time), N-12 (ZAP-0092: no
mode check, the unkeyed scalars), N-13 (ZAP-0093: `pool_work_per_minute` is the namespace's), E-2 (ZAP-0095's first
row), F-1 (c) (ZAP-0090: what a withdraw's id covers), D-2 (ZAP-0089: `/v1/info`; §8 item 7), D-3 (the Contents link,
the controller calls now ruled). No rule id is added.

**Revision 3 (2026-12-08).** After the second Fable review and its verification (ARCH-POS-0037). Rows fixed: R2-1
(ZAP-0093: a pool fee whose payee is unset is refused at validation), R2-2 as the verifier corrected it (ZAP-0089:
`relayer` is the native id of `fee_recipient`, a withdraw's payee only), the hidden deposit's payee (ZAP-0089: fee 0 until §8's
item 6 is settled), R2-4 (ZAP-0089: an entry that is no fee token announces no minimum;
ZAP-0093 cites the resolution, no list). §8's questions 6 and 7 leave as controller calls; item 6 is new. No rule id is added.

**Revision 4 (2026-12-08).** After the third Fable review and its verification (ARCH-POS-0037), and the owner's ruling
of §8 item 6. Rows fixed: R3-1 (ZAP-0093: revision 3's refusal at validation is replaced by one read at the announce
and the intake), R3-2, R3-3 and R3-5 (ZAP-0089, §2, §8: the hidden deposit is charged like a withdraw, its
`t.beneficiaryUA` the listed `relayer`; revision 3's fee 0 for it is gone), R3-4 (§2's Payment row marked amended),
R3-8 (ZAP-0089: `relayer` when `fee_recipient` is unset). No rule id is added.

**Change (owner 2026-12-13).** One rule with the PQZ design's door for its signed direct entries (Codex L3L4 E-4 on
the PQZ specs): ZAP-0120 is added, a signed entry's signature checked at door A before any proof work; §0, ZAP-0095,
§7 item 7 and §8 follow it.

**Change (2026-12-13, round-2 reread).** Row Z2-1, verified (ARCH-POS-0037): ZAP-0120's check of a kind the node cannot
verify itself moves to NODE-GW-0003's budget step and takes a work unit; a cheap kind stays checked at no unit. ZAP-0095's
row and ZAP-0120's pins follow it.

## 0. Rulings applied

Applied, not reopened:

- [ARCH-POS-0035](../../decisions/ARCH-POS-0035.md): the node is specified in `docs/node/`; client, wallet and pool
  behaviour is the pool spec's.
- [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md): no decryption oracle. The node holds no key that opens a
  ciphertext and never a subject's Zether key ([NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)); every read of a pool
  job is of public state.
- [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): every read goes to a list of nodes; a write sends the same signed
  bytes.
- [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) and [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md): the pool is
  never turned off in the node for a missing precompile; the gas fit is regular gas against the transaction cap and
  regular + state against the block.
- Owner 2026-12-01 (ZAP-0084): every pool entry is a direct call; none is on `mtxSelectors()` or `_uaAllowed`.
- Owner 2026-12-01 (lean): the contract is the authority; no pre-check of what the token enforces. The node
  pre-checked no Zether signature (controller call 69 of the anonymity specs,
  [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003)); since the owner's ruling of 2026-12-13 door A checks a signed
  entry's signature before any proof work (ZAP-0120).
- Owner rulings 2026-12-04: a relay fee is an operator rate in a fee file
  ([NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037)).

Controller calls this spec made, each ruled by the owner on 2026-12-08 as proposed (§8): the identity of a door-A
pool job (ZAP-0090); the keyed views are not served (ZAP-0092).

## 1. Where the rules live

<a id="ZAP-0088"></a>**ZAP-0088 — One home per rule.** The node's pool rules are defined in `docs/node/` and keep their
ids and anchors. This spec is the design record of the node's pool round for the Zether pool: §2 points to those rules
and defines none; §3 to §6 state what the round adds or amends, each rule naming the node rule it changes. An amendment
is written into `docs/node/` with its `docs/decisions/` entry as the round's first task, after this spec's review. Until
then the `docs/node/` text stands as merged, and nothing is built from a part an amendment replaces.

## 2. The rules, by area

Status of every row: **SPECIFIED**, nothing built, except the last row.

| Area | Rule | What it holds for the Zether pool | Pool rule it serves |
|---|---|---|---|
| Wire rows | [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030), "Zether pool rows" | six rows: the hidden deposit, the public deposit, the two withdraws, the ragequit, the ASP root, the exclusion through the router; each a direct `call` on the pool token but the last | ZAP-0057, ZAP-0084 |
| Named fields, the two bounds, admission, work budget, simulation | NODE-JOB-0030 | bytes built from named fields; `HEX_ARGS_REFUSED`; a `first_spend` claim by the nullifier for a withdraw and a ragequit; `POOL_ROOT_STALE` for `UnknownRoot` and `UnknownAspRoot` | ZAP-0057, ZAP-0060 |
| Payment | NODE-JOB-0030 | a withdraw only when `relayer` is the native id of this node's `fee_recipient` and `fee` is at or above its quote; a hidden deposit only when `t.beneficiaryUA` is that id and its inner fee is at or above its quote; the other signed rows at fee 0 | ZAP-0057; amended by §3 (ZAP-0089) |
| Settlement of a journaled job | [NODE-JOB-0030, settlement](../../node/job-api.md#pool-settlement) | a journaled pool job changes state only when its outer nonce is final | ZAP-0057 ("never `dead` while the transaction may land") |
| Waiting, `POOL_REPROVE`, consumption | [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031) | only `POOL_ROOT_STALE` and `POOL_WORK_BUDGET` arise; the consumption read of each row (a nullifier, `poolNonce`, `sendCounter`, `aspSeq`) | ZAP-0057, ZAP-0078 |
| The gateway door | [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), [NODE-GW-0005](../../node/gateway.md#NODE-GW-0005) | the withdraws and the four signed entries at `POST /v1/op`; the announce | ZAP-0059, ZAP-0077; amended by §3 |
| Lanes | [NODE-LANE-0004](../../node/submit-lanes.md#NODE-LANE-0004), [NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009) | the gap-filler; the consumption read before any bump; a withdraw sent from any lane | ZAP-0084 |
| Recovery | [RB-04](../../node/runbooks.md#rb-04-foreign-nonce), [NODE-RUN-0003](../../node/runbooks.md#NODE-RUN-0003) | an unexplained winner at a pool nonce | — |
| The token's configuration in a create job | [ops.md](../../node/ops.md) (its job-shape note) | `conf.zetherPool` is a named object in `mtxCreateToken` | ZAP-0001. **BUILT** (`scaas-node/src/typed.rs`), UNAUDITED |

**Not in this pool.** [NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032) to
[NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) (dependent jobs, scoped-key checks, verdicts, the attachment route)
and the request and verdict tables of [NODE-STO-0011](../../node/store.md#NODE-STO-0011) are the PQZ pool's. A Zether pool
job uses of NODE-STO-0011 only `valid_until_block`, `pool_spend_claim` (class `first_spend`) and `pool_nonce_tx`. The
node's Zether rows never copy the PQZ lane binding: `relayer` binds no sender (ZAP-0084).

**Two readers, two doors.** A wallet's SDK reads the chain itself through its own node list (ZAP-0078) and submits at
the gateway door: it has no job API key ([NODE-ADM-0006](../../node/admin-auth.md#NODE-ADM-0006)). The job API and the
pool read route serve server-side clients.

## 3. The door of a wallet

What `docs/node/` leaves open for a wallet that submits at door A. Each rule amends
[NODE-GW-0003](../../node/gateway.md#NODE-GW-0003) or [NODE-GW-0005](../../node/gateway.md#NODE-GW-0005).

<a id="ZAP-0089"></a>**ZAP-0089 — The announce names what a wallet must bind.** Status: **SPECIFIED**. A withdraw's
context word binds its `relayer` and `fee` (ZAP-0019), and a hidden deposit's transfer pays `t.beneficiaryUA`, so a
wallet needs the payee and the rates before it proves or signs (ZAP-0059). `GET /v1/gateway` lists them per chain,
under `pool_tokens`, one object per pool token the gateway serves:

| Field | Type | Meaning |
|---|---|---|
| `token` | address | the pool token |
| `design` | string | `"zether"` |
| `relayer` | bytes32 | the native id of the chain's `fee_recipient` (the address left-zero-padded to 32 bytes, [accounts.md](../../contracts/accounts.md)): the value of a withdraw's `relayer` and of a hidden deposit's `t.beneficiaryUA`; 32 zero bytes when `fee_recipient` is unset (then only an entry whose `fee_min` is `"0"` is taken, ZAP-0093) |
| `fee_min` | object | `{"withdraw", "withdraw_hidden", "deposit_hidden"}`, decimal strings in token units, one named minimum per priced entry (controller call 302, 2026-12-14; owner: no, the owner may override; the Codex full read of that day, B-21: the two withdraws resolve through their own `functions` entries, so one `withdraw` could not state both): the least `fee` of a public-amount withdraw, the least `fee` of a hidden-amount withdraw and the least inner fee of a hidden deposit's transfer the intake takes, each by the state of the entry's fee rule as [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037) resolves it: `"0"` where no fee is charged; the fixed minimum; for a converted entry the least fee that meets the entry's current quote, a value that moves. An entry that is no fee token (`enabled = false`) has no minimum: none is announced for it |
| `fee0_entries` | array of string | the fee-0 signed entries this gateway takes (the public deposit, the ragequit, the ASP root), as NODE-GW-0003 already lists them |

`GET /v1/info` answers the same values; [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) lists there the PQZ pool's
names only, so this rule amends it too, with `relayer`, `withdraw`, `withdraw_hidden` and `deposit_hidden`. Both read one source. The
announce is what the intake applies when it answers, not a promise. An unsigned job, or a hidden deposit, at fee 0 stays under
[NODE-GW-0001](../../node/gateway.md#NODE-GW-0001)'s fee-0 rule. Nothing authenticates it beyond the gateway's
transport, and nothing needs to: a wrong one costs the wallet a refused job, never funds (the token pays only the
`relayer` the proof binds and the beneficiary the depositor signed).
Pins: a pool token listed with every field, `relayer` equal to the chain's `fee_recipient` left-zero-padded; a withdraw
naming the listed `relayer` at `fee_min.withdraw` queued and sent from any lane; one naming another payee, or a fee
below the rate, refused `POOL_FEE_BELOW_QUOTE`, zero sends; a hidden deposit naming the listed `relayer` as `t.beneficiaryUA` at
`fee_min.deposit_hidden` queued; another beneficiary or a lower inner fee refused `POOL_FEE_BELOW_QUOTE`; a fee file that
prices the two withdraws apart (fixed minima 2 and 5): `withdraw` "2" and `withdraw_hidden` "5" announced, a
hidden-amount withdraw at 2 refused `POOL_FEE_BELOW_QUOTE` and at 5 queued, a public-amount one at 2 queued; one of the
two entries no fee token: its key absent, the other announced.

**Change (owner 2026-12-25).** An entry that is no fee token keeps no `fee_min` key, and the absent key no longer says
that the entry is not taken: the intake takes it at fee 0, as a fee-0 entry under NODE-GW-0001's fee-0 rule, and refuses
only a fee above 0 in it (`POOL_FEE_NOT_TAKEN`). `fee0_entries` therefore also names a priced entry in that state
wherever the gateway's fee-0 rule takes it. On a `public` chain a fee-0 entry stays refused until sponsor policies
exist. The rule and its table are [NODE-JOB-0030 "Payment"](../../node/job-api.md#pool-fee-rule); the door's side is
[NODE-GW-0003](../../node/gateway.md#pool-door-fee). The other absent key, a rule that charges on a chain whose
`fee_recipient` is unset, is a different case and takes nothing (ZAP-0093).

<a id="ZAP-0090"></a>**ZAP-0090 — The identity of a door-A pool job.** Status: **SPECIFIED** (owner 2026-12-08, §8 item 2). A
pool entry is a `call` job, and a `call` job has no node digest
([NODE-JOB-0013](../../node/job-api.md#NODE-JOB-0013)), so door A's `intent_id` is undefined for it today. Every Zether
pool entry has a typed digest in the token's domain, pinned by the contract (ZAP-0085), and the door's in-flight key is
already "the typed digest, computed locally" for a signed entry. So for a pool entry posted at door A, `intent_id` is:

| Entry | `intent_id` |
|---|---|
| `mtxPoolWithdraw`, `mtxPoolWithdrawHidden` | the EIP-712 digest of its context struct (`ZetherPoolWithdrawCtx`, `ZetherPoolWithdrawHiddenCtx`; ZAP-0019, ZAP-0061), all 32 bytes, before the reduction that makes `ctx` |
| `mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolRagequit`, `mtxPoolSetAspRoot` | the typed digest its `auth` signs |

The node computes it from the named fields; a client value that differs is `400 BAD_PAYLOAD`. So the id is known to
the wallet before it posts; a withdraw proved again against a newer root has another id, and the claim of
NODE-JOB-0030 still lets only one withdraw of a nullifier be live. The id is the job's origin key in `~gateway`. A post
whose id names a stored row answers `200` with that row's state; a row `dead` is followed by a first post at the next
origin generation: [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)'s rule for a proof-carrying PQZ entry, which
this rule extends to the pool entries, signed or not. NODE-JOB-0022 stays the one rule of when a door-A post takes
the next generation, and every clause of `docs/node/` that names that moment is amended with it (ZAP-0088; fix
re-reads 5 and 6, Z-R23, Z-R28): NODE-JOB-0022's own "Other kinds keep generation 0";
[NODE-JOB-0004](../../node/job-api.md#NODE-JOB-0004)'s sentence "`generation` increments on operator requeue, or on
door A's re-post of a `dead` PQZ debit" (the idempotency key unchanged); the `origin.generation` row of
`docs/node/job-api.md`'s field table; and `docs/node/gateway.md`'s sentence "For a proof-carrying PQZ entry whose
highest-generation row is `dead` …" at the durable EVM door (the family door's copy stands: no pool entry is posted
there). The last three then name no kind and point to NODE-JOB-0022; an operator requeue's increment is unchanged.
A withdraw's id
does not cover its proof bytes (a signed entry's does: its struct holds the proofs' hashes), and a second post under
a stored id is never compared with the stored body and never replaces it.
Pins: one withdraw posted twice, `202` then `200` with one job; a second proof of the same nullifier, another id,
refused `POOL_NOT_ADMITTED: pending` while the first is live; a client `intent_id` that differs refused; each digest
equal to the pool vectors' row for the same fields (`smartcontracts/vectors/zether-pool/`).

<a id="ZAP-0091"></a>**ZAP-0091 — The status a wallet reads.** Status: **SPECIFIED**. For a pool row
`GET /v1/intents/{intent_id}` adds `reason`: the waiting reason while `queued` (`POOL_ROOT_STALE`,
`POOL_WORK_BUDGET`), the error of a terminal row (`POOL_REPROVE`, a contract error by name), absent otherwise. The
status is a hint to the wallet: an operation ends only on chain facts (ZAP-0078), and on `POOL_ROOT_STALE` the SDK
proves again only when its own root read confirms it (ZAP-0060). A wrong status changes what is shown, never what is
spent. **The wallet asks it only of a gateway the job was given:** a row names each gateway before the post to it,
and the status is asked of those alone. A self-relayed row, a post that stopped at the announce and a gateway that
lists the entry later are never asked: the question carries the job's id from the client's address to a party
that did not have it (review rows S3-1, S-12; as built in the SDK, `65c53bc45`, UNAUDITED).
Pin: a queued withdraw under `POOL_ROOT_STALE` read with that reason; a `dead` one with `POOL_REPROVE`.

<a id="ZAP-0120"></a>**ZAP-0120 — A signed entry's signature is checked at door A before any proof work.** Status:
**SPECIFIED** (owner 2026-12-13; one rule with the PQZ design's
[PQP-0169](2026-12-08-pqz-anonymity-node.md#PQP-0169)). Amends [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003),
whose "the node pre-checks no Zether signature" (controller call 69) it replaces. The rest of the PQZ rule already holds
here: door A takes the four signed entries (`mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolRagequit`,
`mtxPoolSetAspRoot`; [ZAP-0084](2026-11-30-zether-anonymity-contract.md#ZAP-0084): direct calls, no envelope) as `call`
jobs; the public deposit, the ragequit and the ASP root pay no relayer and are under
[NODE-GW-0001](../../node/gateway.md#NODE-GW-0001)'s fee-0 rule (a `private` chain takes them, a `public` one only under
a matching sponsor policy), announced per token in `fee0_entries` (ZAP-0089); their `intent_id` is the typed digest
their `auth` signs (ZAP-0090). The rule: the node checks `auth` over that digest as the token does,
`requireAuthorized(ua, PURPOSE_ZETHER_POOL, digest, auth)`, by the path of the
[UA record cache](../../node/gateway.md#ua-cache), at the step that path's cost decides. A cheap kind is checked in the
node right after the named fields are parsed and bounded (`HEX_ARGS_REFUSED`): no unit of the work budget is reserved
and nothing is simulated for it. Any other kind (every PQ kind, `msig`, ERC-1271) is checked by a simulated call of the
registry's check, at NODE-GW-0003's budget step: after the payment, fee-0 and admission checks, the unit is reserved
(none left: `QUOTA`, nothing simulated), then the simulated registry check runs, then the intake simulation on that same
unit. A failure is `BAD_SIGNATURE`, zero sends, and no intake simulation runs for it. The rest of NODE-GW-0003's order
follows unchanged.
Pins: each of the four signed entries with a wrong `auth` on a cheap-kind UA refused `BAD_SIGNATURE` with no work unit
spent and no simulated call, the same entry correctly signed queued (the positive control); one wrong `auth` on an
`mldsa65` UA refused `BAD_SIGNATURE` with one unit spent, and the same entry refused `QUOTA` with nothing simulated when
no unit is left; the same entry with a correct `auth` on that `mldsa65` UA queued with exactly one unit spent (the
registry check and the intake simulation share it); a public deposit, a ragequit and an ASP root queued on a `private`
chain at fee 0 and refused on a `public` one without a sponsor policy.

## 4. Reads and feed rows

<a id="ZAP-0092"></a>**ZAP-0092 — The Zether pool's views and events through the node.** Status: **SPECIFIED**
(owner 2026-12-08, §8 item 3, for the keyed views). ZAP-0057 requires the indexer to serve the pool's views from state, by page,
never from logs alone; [indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows) states that for the PQZ pool only.
Amends that section with a Zether part:

- **The route** is the same one, `GET /v1/pool/{chain_key}/{token}/{view}?from=&count=&block_hash=&read_id=` (scope
  `read`, a token of the namespace's subset), on a Zether pool token with ZAP-0066's views: the ordered pages
  `poolLeaves`, `poolDeposits`, `poolSpends` and `poolDeliveries` (`count ≤ 100`), and the root views `poolRoots`,
  `poolAssocRoots` (`CHAIN_DERIVED`) and `poolAspRoots` (`NAMED_ASP`), without `from` and `count`. The node adds no mode check: for a view of the
  other mode it passes on what the token answers (the contract is the authority). ZAP-0066's unkeyed scalars
  (`poolOn`, `poolConfig`, `poolSink`, `poolId`, `poolNextIndex`, `poolDepositCount`, `poolDeliveryCount`) are not
  served by this route, as on the PQZ pool's.
- **One source per read**, the block pinned, `read_id`, the cap of open reads and the two `409` answers are the
  route's, unchanged. Every page feeds a decapsulation, an acceptance or a recovery (ZAP-0056), so the node's RPC
  policy applies in full ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)): a discovered node only under the
  strict-majority option with at least three nodes.
- **Answers carry named fields** as ZAP-0066 returns them (a nullifier record as `kind`, `changeIndex`, `amount`,
  `fee`); the node never unpacks storage.
- **The keyed views** (`poolNullifier`, `poolDeposit`, `poolNonce`, `poolAuditorLink`, `poolCredit`) are not served:
  the node reads `poolNullifier` and `poolNonce` itself as consumption reads, and a client that asks by its own
  nullifier or label tells the node which note is its own (ZAP-0056). ZAP-0057's "the keyed records" is read so.
- **Feed rows.** The pool's events are rows of the events feed, delivered only when final
  ([NODE-GEN-0008](../../node/README.md#NODE-GEN-0008)), each with the named fields of its event. A row is a hint to read
  the pages; no balance, set or root is ever built from rows alone.

Pins: the route's pins run on a Zether pool token (a three-page `poolSpends` read across a branch change refused
`409`; the first page's upstream lost: `409 READ_SOURCE_LOST`); `poolAspRoots` on a `CHAIN_DERIVED` token answered with
what the token answers, the node adding no check; `poolNullifier` asked on the route: refused, zero upstream reads.

## 5. Settings

<a id="ZAP-0093"></a>**ZAP-0093 — The pool's settings and their authority.** Status: **SPECIFIED**. The pool rules name
settings that [store.md](../../node/store.md)'s schema and configuration tables do not hold yet. Each follows the
configuration authority already ruled ([NODE-STO-0003](../../node/store.md#NODE-STO-0003)).

| Setting | Where | Default | Rule that reads it |
|---|---|---|---|
| `pool_max_valid_for_secs` | the chain's row | 2,592,000 | [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) |
| `pool_work_per_minute` | the namespace's row, `~gateway`'s included | 6 | NODE-JOB-0030 |
| the rates behind `fee_min` | the fee file, the token's `functions` entries for the two withdraws and the hidden deposit | — | [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037) |

The chain's row serves both pools of a chain, which differ only by token; `pool_work_per_minute` is the namespace's,
one budget for every chain and both pools the namespace uses. The pool entries resolve as every function does
(NODE-JOB-0037's resolution). The pool round needs NODE-JOB-0037's per-function entries enforced for the pool entries
(PLANNED there). `pool_release_margin_blocks` is the PQZ pool's and is not read here. A pool entry that resolves to a charge on a chain whose
`fee_recipient` is unset is not taken: no `fee_min` is announced for it and the intake refuses it
`POOL_FEE_BELOW_QUOTE`, zero sends: `relayer == 0` allows only `fee == 0` (`FeeWithoutRelayer`), and a zero
`t.beneficiaryUA` is paid nothing.
Pin: `default` `charge = true`, `fee_recipient` unset, the pool token registered after start: no `fee_min` for the
entry, the withdraw refused `POOL_FEE_BELOW_QUOTE` before the simulation, zero sends.

**Change (owner 2026-12-25).** The refusal above stays, for this case only: the rule charges and nothing can be paid to this
node, so every fee is refused `POOL_FEE_BELOW_QUOTE`, a fee of 0 included. An entry whose rule is no fee token
(`enabled = false`) is the other case with no announced minimum: it is taken at fee 0 and refused with a fee above 0,
`POOL_FEE_NOT_TAKEN` (ZAP-0089). [NODE-JOB-0030's table](../../node/job-api.md#pool-fee-rule) holds both rows and the pin
that keeps them apart. Of this rule's settings the pool round builds what is read from `node.toml`, the fee file and the
SQLite store; the validation "by the admin route" waits for the admin API's own round (§8).

## 6. Operations and threats

<a id="ZAP-0094"></a>**ZAP-0094 — What an operator sees.** Status: **SPECIFIED**. Metrics, on the node's Prometheus
endpoint ([ops.md](../../node/ops.md#metrics)), labelled by chain and token, never by a nullifier, a label or a UA: pool
jobs by state and waiting reason; claims held; work units spent and jobs held back for the budget; journaled pool
nonces awaiting settlement, and the oldest one's age. Alerts: a journaled pool nonce unsettled for longer than the
chain's finality time (no setting: what its finality rule, `finality_mode` and `finality_depth`, takes at the chain's
block time) plus `stuck_after_secs`; a lane not leasing for an unexplained winner. Logs carry the job's `uid`
and `intent_id`, never a proof or a signature.

<a id="ZAP-0095"></a>**ZAP-0095 — Threats and where each is answered.** Status: **SPECIFIED**; the rows go into
[threat-model.md](../../node/threat-model.md) with the round.

| Threat | Control |
|---|---|
| Junk proofs at an unauthenticated door | the namespace's work budget, reserved before the intake simulation; the payee and fee checks first, which cost no proof work (NODE-GW-0003's order). The budget bounds the node's proof work, not the door's availability: a door held at `QUOTA` is answered by the reverse proxy's per-IP limit and by the wallet's next relayer (ZAP-0059) |
| A junk signed entry | its `auth` checked before any proof work: no unit for a cheap kind, one unit otherwise (ZAP-0120) |
| A stranger's job blocking a holder's | one live job holds a nullifier's claim; door A simulates a job before it inserts it, and the job API takes it from a keyed namespace only (NODE-JOB-0030) |
| The window passing a queued withdraw | a queued withdraw of a lane is ordered before that lane's newer inserts (NODE-JOB-0030; ZAP-0060); a root that left the window is `POOL_ROOT_STALE`, never `dead` by itself |
| A lying RPC node | the settlement's reads are agreed by the finality quorum; a failed or split read settles nothing (NODE-JOB-0030) |
| The node as an observer | it sees a withdraw's recipient, leg, amount and the sender's network address before the chain does (ZAP-0052's stated leaks); it learns nothing the transaction will not publish, and holds no key |
| The node withholding or delaying | it can; it cannot alter or forge: a withdraw is bound by its proof, a signed entry by its signature. A wallet builds again for another relayer (ZAP-0059) |
| Another relayer taking the fee | `relayer` binds no sender, so anyone may send a withdraw's bytes, and the fee still goes to the `relayer` the proof binds; the node takes at intake only a job that pays it |
| A decryption oracle | none exists: the node decrypts nothing and its answers depend on public state only ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)) |
| Oversized or deep input | every pool decode bounded by length and depth before allocation (NODE-JOB-0030) |

## 7. Build order and tests

Required properties and their tests; a plan turns them into tasks. Nothing merges with a red node suite or e2e
(AGENTS.md "Verify"). The Zether pool's round shares the PQZ pool's store migration and settlement code where both
are built; each pool has its own rows, tests and end-to-end runs.

1. **Amend `docs/node/`** as §3 to §6 state, each with its `docs/decisions/` entry (ZAP-0088).
2. **Rows and bytes.** `typed.rs` rows and `guard.rs` per-kind rules for every entry of ZAP-0084, equal to the
   contract's table and `selector_audit/` in both directions; `mtxZetherPoolExclude` as a router dispatch row. Tests:
   one wire row per entry built from named fields and simulated on a local chain; a hex form refused; an over-long and
   an over-deep body refused before allocation; the allow-list comparison failing when one side gains a row (a
   mutant); each typed digest equal to the pool vectors' row.
3. **Store migration:** `valid_until_block`, `pool_spend_claim`, `pool_nonce_tx` (NODE-STO-0011), on SQLite, PostgreSQL
   and MySQL.
4. **Admission, waiting, consumption** (NODE-JOB-0030, NODE-JOB-0031): NODE-JOB-0030's Zether pins (a withdraw sent
   from a lane whose address is not `relayer` landing; the hidden deposit's `auth` refused by simulation when signed by
   another UA).
5. **Settlement** (NODE-JOB-0030) with the pins that name no verdict; each negative pin has its positive control, and
   a mutant that settles at the head instead of a final block must fail one of them.
6. **The durable EVM door:** `/v1/op` items as journaled `~gateway` jobs with their origin key, `intent_id` and
   `GET /v1/intents/{id}` row (gateway.md's Transitional note). It is `docs/node/`'s to specify; door A's pool rules
   rest on it.
7. **Door A** (NODE-GW-0003, ZAP-0089 to ZAP-0091, ZAP-0120), then the read route and feed rows (ZAP-0092).
8. **Operations** (ZAP-0093, ZAP-0094).
9. **End to end**, local only: a hidden deposit, a public deposit, a withdraw on each leg, a hidden-amount withdraw, a
   ragequit, an ASP root, an exclusion through the router, through door A and through the job API; a relayer failover
   (the first gateway refusing, the wallet's second build landing at the second).

## 8. Owner rulings (2026-12-08) and what stays open

Ruled by the owner on 2026-12-08, as proposed:
1. **Amending `docs/node/`** (ZAP-0088): the merged node text stays in force until this spec is reviewed clean; the
   amendments are then written into `docs/node/`, with their `docs/decisions/` entries, as the round's first task.
2. **The door-A identity** (ZAP-0090): the entry's typed digest.
3. **The keyed views** (ZAP-0092): not served by the node, as for the PQZ pool (ZAP-0057's "the keyed records" read
   narrowly).

Still open:
4. **Private submission of an exclusion** stays PLANNED (ZAP-0058). It is not in this round unless the owner puts it
   there.
5. **The Codex pass.** This spec depends on the contract spec, whose Codex pass is pending; a change there to an entry,
   a typed struct or a view moves §2's rows and ZAP-0090's digests. What a root view answers on a token of the other
   mode is the contract spec's to state (ZAP-0066); it does not say yet.

Ruled by the owner on 2026-12-08:
6. **The hidden deposit's payee.** The Zether confidential fee's beneficiary takes any UA, the native id of an address
   included; `ZetherLib._innerFee`'s check that the beneficiary is a registered Zether UA is dropped, a Change in the
   Zether contract spec, built on `zether-pool-l2`. So a hidden deposit's `t.beneficiaryUA` is a withdraw's `relayer`,
   the native id of `fee_recipient`, and the entry is charged like the others (ZAP-0089).

Ruled by the owner on 2026-12-13 (one rule with the PQZ design's PQP-0169): **a signed entry at door A** (ZAP-0120):
its signature checked before any proof work, replacing controller call 69's "no pre-check"; the door, the fee-0 rule and
the announce were already this design's.

Ruled by the owner on 2026-12-25 (the two open points both node plans shared):
- **What the pool round builds of the node parts that are SPECIFIED and not built.** The durable EVM door only
  ([NODE-GW-0011](../../node/gateway.md#NODE-GW-0011)), inside the round, as its first shared part. The job API (its
  listener, the pool read route, `GET /v1/info`), `GET /v1/gateway`, the admin API, the PostgreSQL
  and MySQL backends, sponsor policies and the events feed are each a round of their own. What this spec states on them
  stays SPECIFIED; the pool round closes without it, and the tests of §7 that need one of them stay open until that
  part's round: the store migration on PostgreSQL and MySQL, every run "through the job API", the announce's pins, the
  feed rows and the read route, the admin route's validation, a fee-0 entry taken on a `public` chain.
- **An entry whose fee rule is no fee token** (ZAP-0089, ZAP-0093): taken at fee 0 under the fee-0 rule; only a fee in
  that token is refused. On a `public` chain a fee-0 entry stays refused until sponsor policies exist.

Controller calls (2026-12-08), made from the rules in force; not owner rulings:
- **A door held at `QUOTA`** (ZAP-0095's first row): no stronger guarantee for one gateway; the wallet's next relayer
  (ZAP-0059) is the answer.
- **`relayer` and `fee_recipient`** (ZAP-0089): a withdraw's `relayer` and a hidden deposit's
  `t.beneficiaryUA` are the native id of the chain's `fee_recipient`, pinned equal; the token takes a native id in
  both (ZAP-0020; item 6) and the node has one payee per chain.
