# PQZ anonymity: the node (a side service)

2026-12-08. **Status:** SPECIFIED; nothing here is built (the one built part is named in §2). Everything cryptographic is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Reviewed three times by Fable (2026-12-08); revision 4 is final: the owner cancelled the Codex review (2026-12-08). The overview,
[2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the pool's rulings and its table of every layer. PQZ ≠
Zether: the Zether pool's node part is its own spec,
[2026-12-08-zether-anonymity-node.md](2026-12-08-zether-anonymity-node.md).

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-contract](2026-11-30-pqz-anonymity-contract.md) (L2) | the entries and their relay table (PQP-0124), the views and events (PQP-0042), the errors | Fable clean 2026-12-02; **the Codex pass on the per-layer spec is pending** |
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | what a wallet sends to a door and reads back (PQP-0091, PQP-0093, PQP-0116, PQP-0117) | Fable clean 2026-12-02; **not reviewed by Codex** |
| [pqz-verifier-service](2026-11-30-pqz-verifier-service.md) (a side service) | its wire API, which the node calls as a client | Fable, Codex (2026-12-01), merged; no plan, not built |
| `docs/node/`, the pool rules of [job-api.md §5.4](../../node/job-api.md#pool-jobs) | every rule §2 lists | merged as SPECIFIED; written before the verifier service's lean rewrite (§4) |

- **Takes from below:** the pool token's entries, views and errors; the chain through the node's RPC list
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); the verifier service's API.
- **Offers:** to a wallet's SDK the gateway door and its announce (§3); to a server-side client the job API, the
  attachment route, the pool read route and the feeds (§2).
- **Build when:** the pool's contract layer is merged and reviewed clean (the bytes, selectors and views are then
  fixed), and the durable EVM door is built (`/v1/op` items as `~gateway` jobs,
  [gateway.md](../../node/gateway.md#NODE-GW-0003)'s Transitional note: today that door is not journaled; owner
  2026-12-25: the round builds it itself, first, [NODE-GW-0011](../../node/gateway.md#NODE-GW-0011)). The round runs beside L3 and L4 and ends before the L4 build's relay tasks (PQP-0107).

**Contents.** [0 Rulings](#0-rulings-applied) · [1 Where the rules live](#1-where-the-rules-live) ·
[2 The rules, by area](#2-the-rules-by-area) · [3 The door of a wallet](#3-the-door-of-a-wallet) ·
[4 Verdicts](#4-verdicts-against-the-lean-verifier-service) · [5 Settings](#5-settings) ·
[6 Operations and threats](#6-operations-and-threats) · [7 Build order and tests](#7-build-order-and-tests) ·
[8 Owner rulings and what stays open](#8-owner-rulings-2026-12-08-and-what-stays-open)

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: N-1 (the durable EVM door, in "Build when" and §7),
N-2, N-3 and N-6 (PQP-0133: where the refusal sits, what the announce keeps, a configuration change), N-4 (PQP-0133:
the bound is per element), N-5 (PQP-0128, PQP-0135: `fee_min` by the entry's state), N-7 (PQP-0130 names the rules it
amends), N-8 (§4: the citations that move), N-9 (PQP-0133, PQP-0135: `[pqz_verifier]` in the toml-only list, `sig_max`
dropped), N-11 (b) (PQP-0136: the finality time), E-1 (PQP-0134: a refusal from a store), E-2 and E-3 (PQP-0137's
rows), F-1 (a) and (b) (PQP-0129), D-1 (§8: a required change to L4), D-3 (the Contents link, the controller calls
now ruled, §8 item 6). No rule id is added.

**Revision 3 (2026-12-08).** After the second Fable review and its verification (ARCH-POS-0037). Rows fixed: R2-1
(PQP-0135: a pool fee with `fee_recipient` unset is refused at validation), R2-3 (PQP-0133: the configuration is held
for every `OFFCHAIN` pool token served), R2-4 (PQP-0128: an entry that is no fee token announces no minimum; PQP-0135
cites the resolution, no list), R2-5 (PQP-0133: a signer reached only through stores), R2-7 (PQP-0128: the `/v1/info`
amendment named; the pin). §8's questions 7 and 8 leave as controller calls. No rule id is added.

**Revision 4 (2026-12-08).** After the third Fable review and its verification (ARCH-POS-0037). Rows fixed: R3-1
(PQP-0135: revision 3's refusal at validation is replaced by one read at the announce and the intake), R3-7 (PQP-0128:
the wallet binds the native id of `fee_recipient`). No rule id is added.

**Change (owner 2026-12-13).** After the Codex review of L3 and L4 (row E-4): PQP-0169 is added, door A takes the
signed direct pool entries; PQP-0128's `fee0_entries`, §2's gateway row, PQP-0137's threats, §7 items 9 and 11 and §8
follow it.

**Change (2026-12-13, round 2).** After the Codex re-review of the L3 and L4 fixes and its verification
(ARCH-POS-0037), row P-3: PQP-0170 is added, the order of the proof check, the first verdict and the simulation for a
`poolNoteOut` entry that arrives at door A without a verdict; §2's gateway row, PQP-0137's claim row, §7 item 9 and §8
follow it.

**Change (2026-12-13, round-2 reread).** Rows Z2-1 and P2-2, verified (ARCH-POS-0037): PQP-0169's check of a signer
the node cannot verify itself moves to NODE-GW-0003's budget step and takes a work unit, a cheap kind stays checked at
no unit (PQP-0137's row and PQP-0169's pins follow it); PQP-0170 states the claim an `OFFCHAIN` withdraw past its root
window keeps.

## 0. Rulings applied

Applied, not reopened:

- [ARCH-POS-0035](../../decisions/ARCH-POS-0035.md): the node and the verifier service are specified separately. The
  node's rules live in `docs/node/`; where one names a `VS-n` rule it names the wire protocol the node calls as a
  client, never its own definition. Client, wallet and pool behaviour is the pool spec's.
- [ARCH-POS-0013](../../decisions/ARCH-POS-0013.md): no decryption oracle. The node holds no key that opens a
  ciphertext and decrypts nothing ([NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)); every read of a pool job is of
  public state.
- [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): every read goes to a list of nodes; a write sends the same signed
  bytes.
- [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) and [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md): a missing
  precompile never turns the pool off in the node; the gas fit is regular gas against the transaction cap and regular
  + state against the block.
- [ARCH-POS-0039](../../decisions/ARCH-POS-0039.md): the node and the verifier service are side services, outside the
  layers.
- Owner 2026-11-30: no state-machine change in the contract for a job that cannot land; the obligation stays in
  state and a new job with a fresh proof completes it ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)).
- Owner 2026-12-01 (lean): compute only what is needed; the contract is the authority; no pre-check of what the token
  enforces.
- Owner rulings 2026-12-04: a relay fee is an operator rate in a fee file
  ([NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037)).

Controller calls this spec made, each ruled by the owner on 2026-12-08 as proposed (§8): the identity of a door-A
pool job (PQP-0129); a fresh verdict posted again at door A (PQP-0130); a verifier the node's configuration cannot
reach (PQP-0133).

## 1. Where the rules live

<a id="PQP-0127"></a>**PQP-0127 — One home per rule.** The node's pool rules are defined in `docs/node/` and keep their
ids and anchors. This spec is the design record of the node's pool round for the PQZ pool: §2 points to those rules and
defines none; §3 to §6 state what the round adds or amends, each rule naming the node rule it changes. An amendment is
written into `docs/node/` with its `docs/decisions/` entry as the round's first task, after this spec's review. Until
then the `docs/node/` text stands as merged, and nothing is built from a part an amendment replaces.

## 2. The rules, by area

Status of every row: **SPECIFIED**, nothing built, except the last row.

| Area | Rule | What it holds | Pool rule it serves |
|---|---|---|---|
| Wire rows, named fields, the two bounds, payment of unsigned jobs, admission, work budget, simulation | [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) | one wire row per entry, built from named fields; `HEX_ARGS_REFUSED`; a claim per operation; `POOL_FEE_BELOW_QUOTE` | PQP-0094, PQP-0124 |
| Settlement of a journaled job | [NODE-JOB-0030, settlement](../../node/job-api.md#pool-settlement) | a journaled pool job changes state only when its outer nonce is final; every hash kept; answers by state | PQP-0094 ("never `dead` while the transaction may land") |
| Waiting reasons, `POOL_REPROVE`, consumption | [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031) | a job waits `queued` under a named reason; `dead` only on final evidence; `consumed` by its own record | PQP-0091, PQP-0095 (D-N1, D-N6) |
| Dependent jobs | [NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032) | step A, link and step B accepted as one group and released in order; the fee-deferred parent's checks | PQP-0094 (dependent jobs) |
| Scoped-key checks | [NODE-JOB-0033](../../node/job-api.md#NODE-JOB-0033) | ownership read from state at both checkpoints; the cache bound to a canonical checkpoint | PQP-0095 (D-N7) |
| Verdicts | [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) | request by class, the proof-system id by entry, renewal, the gas fit | PQP-0095 (D-N9, D-V14); amended by §4 |
| A depositor's request attached to a step 2 | [NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035), [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) | `POST /v1/jobs/{uid}/request-auth`; when an attachment is usable | PQP-0095 (D-N1 to D-N5); amended by §4 |
| Store | [NODE-STO-0011](../../node/store.md#NODE-STO-0011) | the block bound, the claim, the group, the requests and the held verdicts | PQP-0095 (D-N8); amended by §4 |
| The gateway door | [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), [NODE-GW-0005](../../node/gateway.md#NODE-GW-0005) | the unsigned pool entries at `POST /v1/op` (and the signed direct ones, PQP-0169; a `poolNoteOut` entry without a verdict, PQP-0170); the announce | PQP-0091, PQP-0093; amended by §3 |
| Feed rows and the read route | [indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows) | the pool's events as final rows; `GET /v1/pool/{chain_key}/{token}/{view}`, one source per read | PQP-0092 |
| Lanes | [NODE-LANE-0004](../../node/submit-lanes.md#NODE-LANE-0004), [NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009) | the gap-filler; the consumption read before any bump | PQP-0094 |
| Recovery | [RB-04](../../node/runbooks.md#rb-04-foreign-nonce), [NODE-RUN-0003](../../node/runbooks.md#NODE-RUN-0003) | an unexplained winner at a pool nonce; `lane accept-nonce --confirm-winner` | — |
| The token's configuration in a create job | [ops.md](../../node/ops.md) (its job-shape note) | `conf.pqzPool` and `conf.zetherPool` are named objects in `mtxCreateToken` | PQP-0001. **BUILT** (`scaas-node/src/typed.rs`), UNAUDITED |

**Two readers, two doors.** A wallet's SDK reads the chain itself through its own node list (PQP-0092, PQP-0117) and
submits at the gateway door: it has no job API key ([NODE-ADM-0006](../../node/admin-auth.md#NODE-ADM-0006)). The job
API, the attachment route and the pool read route serve server-side clients.

**PQP-0106's proposals** (the overview's record of node text dropped under ARCH-POS-0035). The items resting on path
size levels, `NO_FITTING_PATH`, committed part bounds and sealed-result retrieval stay withdrawn with those mechanisms.
What remains of them is §4: PQP-0131 to PQP-0134 replace that record for the node's round.

## 3. The door of a wallet

What `docs/node/` leaves open for a wallet that submits at door A. Each rule amends
[NODE-GW-0003](../../node/gateway.md#NODE-GW-0003) or [NODE-GW-0005](../../node/gateway.md#NODE-GW-0005); PQP-0130 names
the others it amends.

<a id="PQP-0128"></a>**PQP-0128 — The announce names what a wallet must bind.** Status: **SPECIFIED**. A withdraw's
proof binds its `relayer` and its fee (PQP-0026), so a wallet needs both before it proves. `GET /v1/gateway` lists them
per chain, under `pool_tokens`, one object per pool token the gateway serves:

| Field | Type | Meaning |
|---|---|---|
| `token` | address | the pool token |
| `design` | string | `"pqz"` |
| `relayers` | array of address | this chain's lane addresses; a relayer-bound entry names one of them, and the node sends the job from that lane ([NODE-JOB-0008](../../node/job-api.md#NODE-JOB-0008)) |
| `fee_min` | object | `{"fee", "feeHidden", "feeA", "feeB", "feeL"}`, decimal strings in token units, one named minimum per priced entry (controller call 302, 2026-12-14; owner: no, the owner may override; the twin of the Zether design's Codex full read B-21: three entries carry a `fee` and each resolves through its own `functions` entry): `fee` the least `fee` of `mtxPoolWithdraw`, `feeHidden` of `mtxPoolWithdrawHidden`, `feeA` of `mtxPoolWithdrawStepA`, `feeB` step B's and `feeL` the link's: the least the intake takes for each, by the state of the entry's fee rule as [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037) resolves it: `"0"` where no fee is charged; the fixed minimum; for a converted entry the least fee that meets the entry's current quote, a value that moves. An entry that is no fee token (`enabled = false`) has no minimum: none is announced for it |
| `release_margin_blocks` | number | `pool_release_margin_blocks` ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032)) |
| `fee0_entries` | array of string | the fee-0 entries this gateway takes: step 2, as NODE-GW-0003 already lists it, and the ragequit, the public deposit and the ASP root (PQP-0169) |

The chain's `fee_recipient` is the field the announce already has; a wallet binds its native id (the address
left-zero-padded to 32 bytes, [accounts.md](../../contracts/accounts.md)) as `feeRecipient`. `GET /v1/info` answers the same values:
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) lists there the three minimum fees and the release margin only, so
this rule amends it too, with `feeHidden`, `feeA`, `relayers` and `fee0_entries`. Both read one source. The announce is what the intake applies when
it answers, not a promise: a job is priced at its intake and at each later check NODE-JOB-0030 names. Nothing
authenticates the announce beyond the gateway's transport, and nothing needs to: a wrong one costs the wallet a refused
job, never funds (the token pays only the `relayer` and the recipient the proof binds). An unsigned job at fee 0 stays
under [NODE-GW-0001](../../node/gateway.md#NODE-GW-0001)'s fee-0 rule.
Pins: a pool token listed with every field of a reachable token (PQP-0133); a withdraw bound to a listed lane at `fee_min.fee` queued; the same after
the fee file's rate was raised refused `POOL_FEE_BELOW_QUOTE`, the announce showing the new rate; a fee file that prices the public withdraw at 2 and
the hidden one at 5: `fee` "2" and `feeHidden` "5" announced, a hidden withdraw at 2 refused `POOL_FEE_BELOW_QUOTE` and
at 5 queued, a public one at 2 queued, and the same pair for step A (`feeA`) on a second fixture, a token of the
two-step form (a token has one hidden-withdraw form, PQP-0003).

**Change (owner 2026-12-25).** An entry that is no fee token keeps no `fee_min` key, and the absent key no longer says
that the entry is not taken: the intake takes it at fee 0, as a fee-0 entry under NODE-GW-0001's fee-0 rule, and refuses
only a fee above 0 in it (`POOL_FEE_NOT_TAKEN`). `fee0_entries` therefore also names a priced entry in that state
wherever the gateway's fee-0 rule takes it. On a `public` chain a fee-0 entry stays refused until sponsor policies
exist. The rule and its table are [NODE-JOB-0030 "Payment"](../../node/job-api.md#pool-fee-rule); the door's side is
[NODE-GW-0003](../../node/gateway.md#pool-door-fee). The other absent key, a rule that charges on a chain whose
`fee_recipient` is unset, is a different case and takes nothing (PQP-0135).

<a id="PQP-0129"></a>**PQP-0129 — The identity of a door-A pool job.** Status: **SPECIFIED** (owner 2026-12-08, §8 item 2). An
unsigned pool entry is a `call` job, and a `call` job has no node digest
([NODE-JOB-0013](../../node/job-api.md#NODE-JOB-0013)), so door A's `intent_id` is undefined for it today. For a pool
entry posted at door A:

`intent_id = keccak256(abi.encode(chainUid, token, keccak256(calldata)))`

with `calldata` the call the node builds from the entry's named fields, its verdict argument (`pqzVerdict`, a `PqzSignedVerdict`, the last argument of every proof-carrying entry)
zero-valued: every field zero, every `bytes` empty, on a `PRECOMPILE` token as on an `OFFCHAIN` one. The id has no type
tag: it differs from a signed entry's typed digest only by its preimage's length (96 B against 66 B). The node
computes it; a client value that differs is `400 BAD_PAYLOAD`. So: the id is known to the wallet before it posts; a
verdict renewed over the same proof keeps the id; two proofs of one operation have two ids, and the claim of
NODE-JOB-0030 still lets only one of them be live. The id is the job's origin key in `~gateway`. A post whose id names a
stored row answers `200` with that row's state (PQP-0130 for the one exception); a row `dead` is followed by a first
post at the next origin generation: [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)'s rule, which the staged
amendment extends to every pool entry of both designs; [ZAP-0090](2026-12-08-zether-anonymity-node.md#ZAP-0090) names
the clauses of `docs/node/` amended with it (PQP-0127; fix re-read 6, P-R35, P-R37).
A dependent group answers one `intent_id` per member, in chain order. Step 1 keeps its envelope's typed digest
(NODE-JOB-0030's row): this rule's formula is for the entries that carry no signer; its answer to a post under a
stored id is the signed entries' too (PQP-0169).
Pins: one withdraw posted twice, `202` then `200` with one job; the same proof with another verdict, the same id; a
second proof of the same nullifier, another id, refused `POOL_NOT_ADMITTED: pending` while the first is live; a client
`intent_id` that differs refused; the id of an entry on a `PRECOMPILE` token (the empty verdict) pinned too.

<a id="PQP-0130"></a>**PQP-0130 — A step 2 at door A takes a fresh verdict by a second post.** Status: **SPECIFIED**
(owner 2026-12-08, §8 item 3). Amends NODE-GW-0003 and, with it, [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)
(what `POOL_REQUEST_AUTH` waits for), [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) (how a waiting step 2
resumes) and the answers by state of [NODE-JOB-0030](../../node/job-api.md#pool-settlement). On an `OFFCHAIN` token the node never renews a step 2's verdict (it holds no key of the
depositor), and no namespace of the wallet exists to attach a request
([NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035)); NODE-GW-0003 says the SDK posts again, and does not say what the
node does with the row it holds. The rule: a post whose `intent_id` names a `~gateway` step 2 that is `queued` under
`POOL_REQUEST_AUTH`, carrying a `pqz_verdict`, is simulated with that verdict (one unit of the namespace's work
budget). Passing, the verdict replaces the held one in the same transaction that clears the reason, and the answer is
`200` with the row's state. Failing, the answer is the simulation's refusal by name and the row is unchanged. In every
other state of a live row the post is answered `200` with the stored state and nothing changes (a journaled job is
settled by its nonce only, [NODE-JOB-0030](../../node/job-api.md#pool-settlement)); a `dead` row is PQP-0129's first
post (fix re-read 5, P-R29). The token checks the verdict; the node adds no check
of its own. The wallet obtained the verdict itself from the verifier (PQP-0101), so nothing secret passes the door.
Pins: a door-A step 2 whose verdict expired while queued: `POOL_REQUEST_AUTH`; the same proof posted with a fresh
verdict: `200`, leased and sent; with a verdict of another epoch: the token's refusal by name, the row still waiting;
posted while the job is `broadcast`: `200`, zero changes.

<a id="PQP-0131"></a>**PQP-0131 — The status a wallet reads.** Status: **SPECIFIED**. For a pool row
`GET /v1/intents/{intent_id}` adds `reason`: the waiting reason while `queued`
([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)'s names), the error of a terminal row (`POOL_REPROVE`,
`POOL_PARENT_FAILED`, a contract error by name), absent otherwise. The SDK shows a pending note "waiting with a named
node reason" (PQP-0117) and has no other source for the name. The status is a hint to the wallet: an operation ends
only on chain facts (PQP-0116), so a wrong status changes what is shown, never what is spent.
Pin: a queued withdraw under `POOL_ROOT_STALE` read with that reason; a `dead` one with `POOL_REPROVE`.

<a id="PQP-0169"></a>**PQP-0169 — Door A takes the signed direct entries.** Status: **SPECIFIED** (owner 2026-12-13; Codex
L3L4 E-4). Amends [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003), whose sentence that the PQZ design's signed pool
entries stay jobs of a namespace with the grant, "the PQZ ones" having "their `UAEnvelope` twins on the ordinary signed
door", holds for step 1 only. The ragequit (`mtxPoolRagequit`), the public deposit (`mtxPoolDepositPublic`) and the ASP
root (`mtxPoolPostAspRoot`) are direct calls with the signature in their arguments and no envelope twin
([PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124)); the exclusion is not one of them (the router's
`mtxPqzPoolExclude`, PQP-0124's row). Every state-changing write is relayable, with a fee of 0 too (AGENTS.md), so on a
registered pool token door A takes these three entries as `call` jobs in `~gateway`, on
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)'s wire rows:

- **The signature before any proof work.** The node rebuilds the entry's typed digest from the named fields and checks
  its signature (`poolAuth`; the ASP root's `auth`) as the token does,
  `requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, sig)`, by the path of the
  [UA record cache](../../node/gateway.md#ua-cache), at the step that path's cost decides. A signer of a cheap kind is
  checked in the node right after the named fields are parsed and bounded (`HEX_ARGS_REFUSED`): no unit of the work
  budget is reserved and nothing is simulated for it. A signer of any other kind (every PQ kind, `msig`, ERC-1271) is
  checked by a simulated call of the registry's check at NODE-GW-0003's budget step: after the fee-0, announce and
  admission checks, the unit is reserved (none left: `QUOTA`, nothing simulated), then the simulated registry check
  runs, then the intake simulation on that same unit. A failure is `BAD_SIGNATURE`, zero sends, and no intake simulation
  runs for it. It is the one check of what the token enforces that this door makes for these entries (an exception to
  §0's lean rule, by the same ruling). The rest of NODE-GW-0003's order follows unchanged.
- **Fee 0.** None of the three pays a relayer (no struct has a fee field), so each is under
  [NODE-GW-0001](../../node/gateway.md#NODE-GW-0001)'s fee-0 rule, as step 2 is: a `private` chain takes it, a `public`
  one only under a matching sponsor policy.
- **The announce.** `fee0_entries` (PQP-0128) lists per pool token which of the three this gateway takes, as it lists
  step 2; an entry it does not list is refused at this door, zero sends.
- **The identity.** The job's `intent_id` is the typed digest its signature signs, computed by the node from the named
  fields (a client value that differs is `400 BAD_PAYLOAD`), as for the Zether design's signed entries
  ([ZAP-0090](2026-12-08-zether-anonymity-node.md#ZAP-0090)); PQP-0129's formula stays for the entries that carry no
  signer. A post whose id names a stored row is answered as PQP-0129 states for every pool entry and never
  replaces a stored body (fix re-reads 6 and 7, P-R35, P-R42).

Pins: a ragequit, a public deposit and an ASP root each queued on a `private` chain at fee 0 and refused on a `public`
one without a sponsor policy; a public deposit of an `mldsa65` UA whose job ended `dead` before its block bound, its UA nonce unused,
posted again with the same fields: the same `intent_id`, a first post, inserted at the next origin generation and
sent, and posted while its row is live: `200`, one job (P-R35); a ragequit and a public deposit each with a wrong signature from a cheap-kind UA
refused `BAD_SIGNATURE` with no work unit spent and no simulated call, the same entry correctly signed by that UA
passing the node's signature check and refused by the intake simulation, `SIMULATION_REVERT` with the refusal that
entry reaches first (the contract spec's §6: the public deposit the holder refusal, `UAPqzHolder`; the ragequit
`PoolNotDepositor()`, PQP-0030, since no deposit record names a cheap-kind depositor); the positive control of the
cheap check: a cheap kind holds no PQZ key, CTR-PQZ-0012, so no cheap-kind entry is ever queued; the queued control is
the `mldsa65` row below; review of 2026-12-13, S-9 and its re-review). The ASP root names no signer: its signer is the
token's `aspUA`, which must be a CTR-PQZ-0012 holder (PQP-0002, PQP-0038), so no cheap-kind signature reaches its
door (re-review R2-3); its rows below run with an eligible `mldsa65` `aspUA` configured, the wrong signature made by
another UA, and the cheap-kind check of its digest is a unit test of the node's signature check. Each of the three with a
wrong signature for an `mldsa65` signer refused `BAD_SIGNATURE` with one unit spent, and the same entry refused `QUOTA` with
nothing simulated when no unit is left; the same entry correctly signed by that `mldsa65` UA queued at exactly one
unit, the simulated registry check and the intake simulation both on it; an entry the announce does not list refused;
`intent_id` equal to the digest the token builds for the same fields (its pinned typehashes).

<a id="PQP-0170"></a>**PQP-0170 — A `poolNoteOut` entry at door A arrives without a verdict: the node's proof check at
intake, the first verdict and the simulation at the first lease.** Status: **SPECIFIED** (controller call 2026-12-13,
§8; Codex L3L4 round 2, P-3). Amends [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003) in two sentences: "A PQZ entry
on an `OFFCHAIN` token carries its `pqz_verdict`" holds only for an entry whose request its own signer authorizes (step
2, PQP-0130; the ragequit, PQP-0169), and the intake order's "the simulation; the queue" does not hold for the entry
below. A withdraw, a hidden withdraw, a step A, a step B and a link are of class `poolNoteOut`: the request is signed
by the lane key the entry's `relayer` names ([NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034), "Renewal by
class"), which no wallet holds, so the SDK hands the entry over without a verdict (PQP-0101), and on an `OFFCHAIN`
token nothing simulates before one exists. For such an entry on an `OFFCHAIN` token, carrying no `pqz_verdict`:

- **At intake.** NODE-GW-0003's order is unchanged up to the work budget: the named fields, the payment, the
  admission, PQP-0133's reachability check, the unit reserved (`QUOTA` with none left). Then, in place of the
  simulation and on that unit, the node's own check of the proof: `pqz-offchain`, with the entry's op and
  `poolPsid()`, over the statement the token's view returns for the named fields at the block the intake reads. It is
  the check NODE-JOB-0034 puts before the lane key signs a `poolNoteOut` request. A proof that fails, or a view that
  reverts, is refused `422 POOL_NOT_ADMITTED: proof`, with zero queued and no request signed. A proof that passes is
  queued and answered `202`. The intake reads no other state for the simulation it does not run (§0's lean rule): what
  the token would refuse beyond the admission is found by the simulation below.
- **At the job's first lease**, in this order: (1) the first verdict request, signed by the lane key, its
  `pool_request_auth` row written before the dispatch (PQP-0132); the intake's check stands for the one before the
  signature when the statement the view returns at the request's block equals the one the intake checked, else it
  runs again, a unit; (2) the verdict, accepted by PQP-0132's rule and assembled as NODE-JOB-0034 states; (3) the
  simulation with that verdict, the one NODE-GW-0003 puts at intake and here the job's first; (4) the broadcast.
  Nothing is sent without a verdict that passed (3). What (3) refuses is
  [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)'s by name with
  [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)'s waits: a root that left the window is `POOL_ROOT_STALE` on the
  queued job, read by the wallet as PQP-0131's `reason`, not an intake answer. While no verdict has come the job waits
  as PQP-0134 says. A check that fails after intake (the statement moved) is NODE-JOB-0031's: the job waits under
  `POOL_INPUT_STALE` and is `dead` with `POOL_REPROVE` only on final evidence.
- **An entry that carries a `pqz_verdict`** (a recipient's own `poolNoteOut` request, PQP-0104) keeps NODE-GW-0003's
  order: it is simulated with that verdict at intake, and the node checks no proof for it there. So does every entry
  on a `PRECOMPILE` token, with the empty verdict.
- **A dependent group** ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032)) arrives in one body, `op` the parent and
  `children` in chain order, read within the group cap. Every member's named fields, payment and admission and the
  reachability check come first; then the parent alone takes the intake's unit and proof check. A child takes none at
  intake: its statement reads the record its parent writes (the pending link record, the step-A record), which no
  block holds yet. The group is inserted all or none, each child under `POOL_PARENT_PENDING`. A child's proof check,
  its first verdict request and its simulation run at its release, in the order (1) to (4), at a pinned block that
  holds its parent's record at a canonical block (NODE-JOB-0032's Release); a child's check that fails there is
  NODE-JOB-0032's "state at release no longer matches the child's proof". A fee-deferred parent's link keeps
  NODE-JOB-0032's op-14 check before the parent's broadcast, against the statement the parent would create; at the
  link's release that check stands for (1)'s when the view's statement equals the one it checked.
- **The claim a queued first spend holds (a stated limit).** A first spend queued here holds its `first_spend` claim
  ([NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)) from intake. A withdraw whose association root left the window
  is answered `202` and then waits under `POOL_ROOT_STALE`, which [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)
  ends only at either bound, since an association root may return; until then a re-proved attempt of the same note at
  this gateway is refused `422 POOL_NOT_ADMITTED: pending`. On a `PRECOMPILE` token, or for an entry carrying a verdict,
  the same withdraw is refused at intake and holds no claim, so the re-proved attempt can go at once. The wallet builds
  the next attempt for another relayer, or builds nothing (PQP-0101, PQP-0093; once this job reads `dead`, a new
  attempt is the caller's new call, PQP-0092).

Pins: an `OFFCHAIN` withdraw posted with no verdict: `202`, one unit and zero simulations at intake, then one request
signed by the lane key, the verdict, one simulation and the send, in that order, with one proof verify in all when the
statement did not move; the same with one proof byte changed: `422 POOL_NOT_ADMITTED: proof`, zero rows, zero requests
(a mutant that skips the intake check queues it); a signer answering `202` first: zero simulations and zero sends
until its result is fetched; a withdraw with a valid proof whose root left the window: `202`, then `POOL_ROOT_STALE` at
its first lease, zero sends (NODE-GW-0003's pin "refused `POOL_ROOT_STALE` with zero queued" stays for a `PRECOMPILE`
token and for an entry carrying a verdict); the same withdraw re-proved against a root in the window and posted to the
same gateway while the first waits: `422 POOL_NOT_ADMITTED: pending`, zero rows, and queued once the first ends at its
bound (the control: on a `PRECOMPILE` token the re-proved attempt is queued at once); a withdraw carrying a recipient's verdict: simulated at intake, no proof
check; **the grouped body**: a step A, its link and its step B in one body on an `OFFCHAIN` link token, none carrying
a verdict (NODE-JOB-0032's largest group): `202` with three `intent_id`s in chain order (PQP-0129), one unit taken at
intake, zero requests for a child before its parent's record is canonical, each child's request built at a block that
holds that record, the three sent in order; the same body with the parent's proof changed: refused whole, zero rows;
with the link's proof changed: accepted, then `POOL_PAIR_REFUSED` by the op-14 check, zero parent sends.

## 4. Verdicts against the lean verifier service

[NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) to [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) and
[NODE-STO-0011](../../node/store.md#NODE-STO-0011) were written against the verifier service's first form. Its lean
rewrite (owner 2026-12-01) dropped the sealed form, the reply secrets, the signed descriptor and the `retryable` mark;
those rules still name them. This section realigns them. Where they cite a `VS-` rule the service spec now marks
"Outside this spec" (VS-0070 to VS-0074) or has dropped, the citation moves to the rule the service spec points to;
NODE-JOB-0035's "from their descriptors" leaves with the descriptor. What they say about classes, renewal by class, the
proof-system id by entry, the gas fit, the waiting reasons and the settlement is unchanged.

<a id="PQP-0132"></a>**PQP-0132 — Plain requests, two transports, one id.** Status: **SPECIFIED**. Amends NODE-JOB-0034
("Transport"), NODE-JOB-0036 and NODE-STO-0011.

- A pool job's verdict request is the service's plain request (VS-0001), sent to a signer's endpoint
  (`POST /v1/pqz-verify`, VS-0020) or put as a request row into a store the node's configuration names (VS-0032). There
  is no sealed form: every mention of one, of `reply_master`, `resultId` and `resultKey` leaves the node's rules.
- A result is fetched by `requestId` (`GET /v1/pqz-verify/{requestId}`) or from a store by `(writer, requestId)`
  (VS-0034, VS-0036). The node recomputes `requestId` itself (VS-0002) and never reads it from an answer.
- `pool_request_auth` drops `sealed` and `reply_master`. Its `signers` column keeps, per asked signer, the endpoints
  and stores the request went to and the delivery state. The row and the job's retained statement and proof are all a
  restarted node needs to fetch a result; nothing else is "retrieval material".
- A result is accepted only when the `PqzVerdict` the node rebuilt from its own request equals the result's and the
  signature verifies by the registry's check (NODE-JOB-0034's construction). A refusal carries no signature and is a
  hint: a valid verdict or part always wins over it, whenever it arrives.
- The twelve debits keep today's `POST /v1/pqz-verdict` ([ops.md](../../node/ops.md#pqz-verifier); BUILT,
  `scaas-node/src/pqz.rs`); no pool entry is fetched there.

Pins: NODE-STO-0011's mailbox pin run on a plain store (a restart between the request's expiry and the second part's
arrival, the verdict assembled from `(writer, requestId)` rows); a result whose `requestId` field differs from the
recomputed one dropped; a store returning a refusal row and then a valid part: the part used.

<a id="PQP-0133"></a>**PQP-0133 — Signers from the chain, paths from the configuration.** Status: **SPECIFIED**
(owner 2026-12-08, §8 item 4). Amends NODE-JOB-0034 ("Transport") and NODE-JOB-0035 ("Checks").

- **Who signs** comes from the chain at the block the node reads: the token's `pqzVerifyConfig().verifier` and, for an
  `msig` verifier, its structure, version and accepted slots.
- **Where to ask** comes from `node.toml` only ([NODE-STO-0003](../../node/store.md#NODE-STO-0003)): `[pqz_verifier]`
  names, per verifier or member UA, its `endpoints` and `stores` and its caps `request_max_secs` and `valid_max_secs`. The
  amendment adds `[pqz_verifier]`, paths and caps, to NODE-STO-0003's toml-only list. Today's `[pqz_verifier] endpoints`
  (BUILT) stays the path of a single-signer verifier, and its `max_response_bytes` the bound of the debits' route only. No URL read from
  the chain, from a job or from an answer is ever dialled, and no redirect is followed. The sentence of NODE-JOB-0034
  about descriptor URLs from the chain leaves with the descriptor.
- **Bounds.** A result is read within 66,560 B (the service's 64 KiB result plus 1 KiB of framing) and JSON depth
  6, checked on the raw bytes before any parse; a longer or deeper one is an answer that did not arrive. The bound is
  per element: a store reply of several rows is read as [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022)'s store
  reply is. The amendment goes into NODE-JOB-0034.
- **The times of an attached request** (NODE-JOB-0035's `TIME_BEYOND_SIGNER_LIMIT`) are checked against the configured
  caps of every signer the node will ask. A signer with no configured cap is asked without that check; its own refusal
  (`REQUEST_EXPIRED`, `VALID_UNTIL_RANGE`) then makes the attachment unusable at that signer. A signer reached only
  through stores returns no refusal the node acts on (PQP-0134): only its configured caps shorten the times, and a
  request it refuses for its times waits to the job's block bound.
- **A verifier the configuration cannot reach.** When the configured paths reach signers below the verifier's
  threshold, the node cannot obtain a verdict. A pool job that needs one from the node (every `OFFCHAIN` entry but a
  step 2 that carries a usable verdict) is refused at intake `422 PQZ_VERIFIER_UNREACHABLE`, zero sends. The refusal
  is a check of a new insertion only, in the intake's step 8: an identical retry is answered first with its job and
  `uid` ([NODE-JOB-0004](../../node/job-api.md#NODE-JOB-0004)). It reads the token's verifier configuration, which the
  node holds for every `OFFCHAIN` pool token it serves and rereads at each new block (as NODE-JOB-0034 does for a waiting
  job), never a fresh RPC at the job API's intake; at door A it sits
  before the simulation. A job already queued when a rotation or a configuration change makes its verifier unreachable
  waits and is retried as for a verifier that is down; it is never `dead` for it. Such a token stays in the announce
  with its `fee0_entries`, and with empty `relayers` and no `fee_min`.

Pins: an `msig` verifier of threshold 2 with one member configured: a withdraw refused at intake, and with the second
member configured, taken (the positive control); a member URL present only in chain data never dialled; a body of
66,561 B dropped unparsed; a store reply of two rows, one of them junk: the valid part used.

<a id="PQP-0134"></a>**PQP-0134 — What the node does with each answer.** Status: **SPECIFIED**. Amends NODE-JOB-0036
("Delivery and holding"), which named `retryable`. The node's own table, by what the answer shows:

| The answer | The node's action |
|---|---|
| a valid verdict or part | persisted, then used; it wins over every refusal for the same verdict digest |
| `202`, or a store accepted the row | fetch later by `requestId`, also after `expiresAt`, while the verdict digest's `validUntil` and epoch are current |
| no record was made (`RATE_LIMITED`, `BUSY`, `BODY_TIMEOUT`, an RPC failure before the signer took the request; `404 UNKNOWN_REQUEST` on a fetch) | the same request again, unchanged, after a back-off or at the signer's next endpoint, before `expiresAt` |
| this endpoint does not serve the request (`CHAIN_MISMATCH`, `NOT_THIS_VERIFIER`, `OP_NOT_SERVED`, a release or registry it does not know) | the signer's next configured endpoint; none left: that signer is not reached |
| the times are outside the signer's caps | a request of a class the node authorizes: a new one with shorter times; a step 2's attachment: unusable at that signer |
| a final refusal the signer keeps for a fault it names (an RPC or service fault, a full key record, its quota) | a class the node authorizes: a new request (another `expiresAt`) after a back-off, or another member; a step 2's attachment: another member, else the job returns to `POOL_REQUEST_AUTH` |
| the request is wrong, a key the statement names fails, or the proof does not verify | no new request over that statement and proof to that signer; other members are still fetched until `validUntil`; the job is never `dead` for an answer |

The node asks a signer for nothing the token refuses by itself, and no answer of the service ends a job: a job ends by
its bounds, its consumption or final chain evidence ([NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031)). Through a
store, a missing result row is no answer: where none appears within 60 s of the put and the signer has an endpoint, the
same request goes to that endpoint. A refusal read from a store selects no row of the table and is a missing result
row; only a refusal on the direct transport of a configured endpoint selects the last five rows. **An exhausted
attachment** (round-2 review P-4; amends NODE-JOB-0036's "Usable"): when rows 5 to 7 leave a step 2's attachment
with too few members still able to answer to reach the threshold, the attachment stops being usable at once, before
its `expiresAt`: the job returns to `POOL_REQUEST_AUTH` and a replacement attachment is taken, not `409`; a valid part
that arrives later for the old attachment still wins (the first row) and is used while its verdict digest's
`validUntil` and epoch are current.
Pins: a threshold-2 step 2 whose second member refuses by the sixth row with one member left that already refused:
`POOL_REQUEST_AUTH` and a replacement accepted before the old `expiresAt` (`200`, not `409`); the positive control, enough
members still able to answer to reach the threshold with the parts held (threshold 2: one part held and one member
still able to answer): the replacement `409`; a store row `VERDICT_ZERO` for a proof the token accepts, the signer's endpoint up: the verdict fetched from the
endpoint, the job sent; NODE-JOB-0036's pins with "a kept refusal marked `retryable`" read as the sixth row; a signer answering
`VERDICT_ZERO` for a proof the token accepts and a second member signing: the verdict assembled, the job sent; every
member refusing: the job waiting, never `dead`, ended by its block bound at a final block; NODE-JOB-0036's pin "a signer
answering `202`, restarting and then answering `404 UNKNOWN_REQUEST`" reads: the signer's durable record survives its
restart (VS-0023) and is finalised `refused VERIFIER_FAULT`, the sixth row; `404` stays the answer for an id never taken
or past retention (the third row).

## 5. Settings

<a id="PQP-0135"></a>**PQP-0135 — The pool's settings and their authority.** Status: **SPECIFIED**. The pool rules name
settings that [store.md](../../node/store.md)'s schema and configuration tables do not hold yet. Each follows the
configuration authority already ruled ([NODE-STO-0003](../../node/store.md#NODE-STO-0003)): dial targets and secrets in
`node.toml`, a signer's caps beside its paths (PQP-0133), the rest in the store through the admin API.

| Setting | Where | Default | Rule that reads it |
|---|---|---|---|
| `pool_max_valid_for_secs` | the chain's row | 2,592,000 | [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030) |
| `pool_work_per_minute` | the namespace's row, `~gateway`'s included | 6 | NODE-JOB-0030 |
| `pool_release_margin_blocks` | the chain's row | none: a chain with a pool token must set it | [NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032) |
| the rates behind `fee_min` | the fee file, the token's `functions` entries for the pool's three withdraw entries (the withdraw, the hidden withdraw, step A), step B and the link | — | [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037) |
| the signers' paths and caps | `node.toml` `[pqz_verifier]` | — | PQP-0133 |

The pool entries resolve as every function does (NODE-JOB-0037's resolution). The pool round needs NODE-JOB-0037's per-function entries enforced for the pool entries (PLANNED
there). The configuration is validated at start and by the admin route as every other row is: a chain serving a pool token without
`pool_release_margin_blocks` is refused, never defaulted. A pool entry that resolves to a charge on a chain whose `fee_recipient` is
unset is not taken: no `fee_min` is announced for it and the intake refuses it `POOL_FEE_BELOW_QUOTE`, zero sends: the
pool token pays no fee to recipient 0 (`PoolFeeRecipient()`), and the node names no lane in its place.
Pin: `default` `charge = true`, `fee_recipient` unset, the pool token registered after start: no `fee_min` for the
entry, the withdraw refused `POOL_FEE_BELOW_QUOTE` before the simulation, zero sends.

**Change (owner 2026-12-25).** The refusal above stays, for this case only: the rule charges and nothing can be paid to this
node, so every fee is refused `POOL_FEE_BELOW_QUOTE`, a fee of 0 included. An entry whose rule is no fee token
(`enabled = false`) is the other case with no announced minimum: it is taken at fee 0 and refused with a fee above 0,
`POOL_FEE_NOT_TAKEN` (PQP-0128). [NODE-JOB-0030's table](../../node/job-api.md#pool-fee-rule) holds both rows and the pin
that keeps them apart. Of this rule's settings the pool round builds what is read from `node.toml`, the fee file and the
SQLite store; the validation "by the admin route" waits for the admin API's own round (§8).

## 6. Operations and threats

<a id="PQP-0136"></a>**PQP-0136 — What an operator sees.** Status: **SPECIFIED**. Metrics, on the node's Prometheus
endpoint ([ops.md](../../node/ops.md#metrics)), labelled by chain and token, never by a nullifier, a deposit number or a
UA: pool jobs by state and waiting reason; claims held; work units spent and jobs held back for the budget; verdict
requests by outcome class (PQP-0134's rows); journaled pool nonces awaiting settlement, and the oldest one's age. Alerts:
a journaled pool nonce unsettled for longer than the chain's finality time (no setting: what its finality rule,
`finality_mode` and `finality_depth`, takes at the chain's block time) plus `stuck_after_secs`; a lane not leasing
for an unexplained winner; any job under `POOL_QUORUM_UNFIT`. Logs carry the job's `uid` and `intent_id`, never a proof,
a verdict signature or a request signature.

<a id="PQP-0137"></a>**PQP-0137 — Threats and where each is answered.** Status: **SPECIFIED**; the rows go into
[threat-model.md](../../node/threat-model.md) with the round.

| Threat | Control |
|---|---|
| Junk proofs at an unauthenticated door | the namespace's work budget, reserved before any verify; the fee and relayer checks first, which cost no proof work (NODE-GW-0003's order). The budget bounds the node's proof work, not the door's availability: a door held at `QUOTA` is answered by the reverse proxy's per-IP limit and by the wallet's next relayer (PQP-0093) |
| A junk signed entry | its signature checked before any proof work: no unit for a cheap kind, one unit otherwise (PQP-0169) |
| A stranger's job blocking a holder's | one live job holds a first spend's claim: door A simulates a job before it inserts it (a `poolNoteOut` entry without a verdict on an `OFFCHAIN` token: checks its proof, PQP-0170), and the job API takes it from a keyed namespace only; a continuation claims nothing at intake, so a junk one never blocks a valid one (NODE-JOB-0030) |
| A lying or slow verifier | a verdict is checked against the rebuilt `PqzVerdict` and the registry; the token checks it again; a refusal is a hint (PQP-0132, PQP-0134) |
| A lying RPC node | the settlement's reads are agreed by the finality quorum; a failed or split read settles nothing (NODE-JOB-0030) |
| The node as an observer | it sees a withdraw's recipient and, on a public withdraw, its amount before the chain does, and the submitter's network address and timing, which no transaction publishes (transport metadata of the gateway that receives the entry); of the entry's own fields it learns nothing the transaction will not publish, and holds no key (PQP-0093's stated leaks). A request row put into a store (PQP-0132) shows the statement and proof to that store's readers before the transaction exists; the operator chooses the stores (PQP-0133) |
| The node withholding or delaying | it can; it cannot alter or forge: every unsigned entry is bound by its proof, every signed one by its signature. A wallet builds again for another relayer (PQP-0093) |
| A decryption oracle | none exists: the node decrypts nothing and its answers depend on public state only ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)) |
| Server-side request forgery through verifier paths | no URL from the chain, a job or an answer is dialled (PQP-0133) |
| Oversized or deep input | every pool decode bounded by length and depth before allocation (NODE-JOB-0030); the group cap of NODE-JOB-0032; PQP-0133's result bound |

## 7. Build order and tests

Required properties and their tests; a plan turns them into tasks. Nothing merges with a red node suite or e2e
(AGENTS.md "Verify").

1. **Amend `docs/node/`** as §3 to §6 state, each with its `docs/decisions/` entry (PQP-0127).
2. **Rows and bytes.** `typed.rs` rows and `guard.rs` per-kind rules for every entry of PQP-0124, equal to the
   contract's lists and `selector_audit/` in both directions. Tests: one wire row per entry built from named fields and
   simulated on a local chain; a hex form refused; an over-long and an over-deep body refused before allocation; the
   allow-list comparison failing when one side gains a row (a mutant).
3. **Store migration** (NODE-STO-0011 as amended by PQP-0132) on SQLite, PostgreSQL and MySQL. Test: the block bound at
   `2^63` and above `2^64` stored and compared.
4. **Admission, waiting, consumption** (NODE-JOB-0030, NODE-JOB-0031) with their pins.
5. **Settlement** (NODE-JOB-0030) with its pins; each negative pin has its positive control, and a mutant that settles
   at the head instead of a final block must fail one of them.
6. **Dependent groups and key checks** (NODE-JOB-0032, NODE-JOB-0033).
7. **Verdicts** (NODE-JOB-0034 to NODE-JOB-0036 as amended by §4) against a local verifier service; until the lean
   service is built, against a test double that speaks its wire format from the service's own fixture.
8. **The durable EVM door:** `/v1/op` items as journaled `~gateway` jobs with their origin key, `intent_id` and
   `GET /v1/intents/{id}` row (gateway.md's Transitional note). It is `docs/node/`'s to specify; door A's pool rules
   rest on it.
9. **Door A** (NODE-GW-0003, PQP-0128 to PQP-0131, PQP-0169, PQP-0170) and the read route and feed rows.
10. **Operations** (PQP-0135, PQP-0136); the runbook steps of RB-04 exercised on a local chain.
11. **End to end**, local only: a hidden deposit with its step 2, a public withdraw, a two-step withdraw with its link,
    a ragequit, a public deposit and an ASP root, on a `PRECOMPILE` token and on an `OFFCHAIN` one, through door A
    (step 2 and the signed direct entries under PQP-0169's fee-0 rule) and through the job API.

The verdict wire format is read from one fixture generated from the service, the same file the SDK reads; a node test
that hand-writes a verdict body is a defect.

## 8. Owner rulings (2026-12-08) and what stays open

Ruled by the owner on 2026-12-08, as proposed:
1. **Amending `docs/node/`** (PQP-0127): the merged node text stays in force until this spec is reviewed clean; the
   amendments are then written into `docs/node/`, with their `docs/decisions/` entries, as the round's first task.
2. **The door-A identity** (PQP-0129): the id over the call without its verdict.
3. **A fresh verdict by a second post** (PQP-0130): door A takes a verdict, never a request authorization, from a wallet.
4. **A verifier the node cannot reach** (PQP-0133): refused at intake as `PQZ_VERIFIER_UNREACHABLE`, no new waiting
   reason.

Ruled by the owner on 2026-12-13: **the signed direct entries at door A** (PQP-0169; Codex L3L4 E-4): door A takes the
ragequit, the public deposit and the ASP root as `call` jobs, their signature checked before any proof work, under the
fee-0 rule, announced per token in `fee0_entries`. The L4 side is [PQP-0116](2026-11-30-pqz-anonymity-sdk.md#PQP-0116)'s
paragraph on the paths of the signed direct entries.

Ruled by the owner on 2026-12-25 (the two open points both node plans shared):
- **What the pool round builds of the node parts that are SPECIFIED and not built.** The durable EVM door only
  ([NODE-GW-0011](../../node/gateway.md#NODE-GW-0011)), inside the round, as its first shared part. The job API (its
  listener, the attachment route, the pool read route, `GET /v1/info`), `GET /v1/gateway`, the admin API, the PostgreSQL
  and MySQL backends, sponsor policies and the events feed are each a round of their own. What this spec states on them
  stays SPECIFIED; the pool round closes without it, and the tests of §7 that need one of them stay open until that
  part's round: the store migration on PostgreSQL and MySQL, every run "through the job API", the announce's pins, the
  feed rows and the read route, the admin route's validation, a fee-0 entry taken on a `public` chain.
- **An entry whose fee rule is no fee token** (PQP-0128, PQP-0135): taken at fee 0 under the fee-0 rule; only a fee in
  that token is refused. On a `public` chain a fee-0 entry stays refused until sponsor policies exist.

Required below, before the L4 plan (written 2026-12-08):
- **PQP-0091 (L4) gains the door-A renewal path.** PQP-0091 had one renewal path, a fresh request returned to a
  submitter that attaches it. At door A there is none: under `POOL_REQUEST_AUTH` the wallet obtains a verdict itself
  (PQP-0101) and posts the same entry again (PQP-0130), reading the `reason` of PQP-0131 (PQP-0117). It is written in
  the L4 spec as [PQP-0091](2026-11-30-pqz-anonymity-sdk.md#PQP-0091)'s Change of 2026-12-08.

Still open:
5. **The withheld exclusion** stays PLANNED (PQP-0094: a submit option that keeps a governance exclusion from gossip
   until it is included). It is not in this round unless the owner puts it there.
6. **The Codex pass.** This spec depends on the contract spec, whose Codex pass is pending; a change there to an entry,
   a view or an error moves §2's rows and the node rules behind them. PQP-0129's definition does not move: the id is
   over the call's bytes, whatever its fields.

Controller calls (2026-12-08), made from the rules in force; not owner rulings (the first one 2026-12-13):
- **A `poolNoteOut` entry without a verdict at door A** (PQP-0170; Codex L3L4 round 2, P-3): the node checks the
  proof itself at intake in place of the simulation and refuses a failing one `POOL_NOT_ADMITTED: proof`; the first
  verdict is requested and the simulation run at the job's first lease, a child's after its parent's record is
  canonical. Not taken: holding the intake's answer until a verdict comes (a signer may answer `202`, and an `msig`
  verifier's parts arrive apart), and a state read at intake in place of the simulation (§0's lean rule).
- **A door held at `QUOTA`** (PQP-0137's first row): no stronger guarantee for one gateway; the wallet's next relayer
  (PQP-0093) is the answer.
- **An attachment while the verifier is unreachable** (PQP-0133): accepted, as for a verifier that is down; no refusal
  at the attach.
