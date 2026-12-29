# Zether anonymity, the node (a side service) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09). The spec is SPECIFIED; of what it names only the token's configuration
in a create job is built. Everything cryptographic this plan touches is **UNAUDITED** until an AI audit round covers
it at its commit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Zether ≠ PQZ: this is the classical Zether
pool's node round. Every Zether proof is verified on chain, so this plan has no verdict, no verifier service, no
second step, no dependent job and no attachment route, and a withdraw's `relayer` names who is paid, not who may
send. The PQZ pool's node round has its own plan,
[2026-12-09-pqz-anonymity-node.md](2026-12-09-pqz-anonymity-node.md), and the two share only the parts named in
[§ Shared parts](#shared-parts-one-binary).

**Goal:** build, in `scaas-node`, what `docs/node/` states for a Zether pool job and what the node spec adds or
amends: first the amendments in `docs/node/` (ZAP-0088), then the six wire rows of ZAP-0084 built from named
fields, the store's pool tables, admission, waiting and consumption, the settlement of a journaled job, the door of
a wallet (ZAP-0089 … ZAP-0091), the pool's views and feed rows through the node (ZAP-0092), the settings and what
an operator sees (ZAP-0093, ZAP-0094), and the local end-to-end runs with a relayer failover.

**What it does not build:** no contract file (L2), no `ua-rs` or SDK file (L3, L4), nothing of the PQZ pool's rows,
groups, key checks or verdicts ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032) …
[NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036) and the request and verdict tables of
[NODE-STO-0011](../../node/store.md#NODE-STO-0011) are the PQZ pool's), no lane binding of `relayer`, no check of a
Zether signature (the token and the intake simulation decide) but a signed entry's `auth` at door A
([ZAP-0120](../specs/2026-12-08-zether-anonymity-node.md#ZAP-0120)), no decryption of anything
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)), no check of what the token enforces (owner 2026-12-01), no
mesh path for a pool job, the private submission of an exclusion (PLANNED, the spec's §8 item 4).

**Architecture:** a new module `scaas-node/src/pool/` beside the code it uses: the typed rows and the bounded
decodes of `src/typed.rs`, the per-kind rules of `src/guard.rs` and its `selector_audit()` reader, the store's
`Backend` (`src/store/`), the gateway (`src/gateway.rs`: `post_op`, `get_intent`, the `~gateway` origin key), the
lanes (`src/submit.rs`, `src/nonce.rs`, `src/finality.rs`, `src/external_pull.rs`'s `OwnQueue`), the configuration
and the fee file (`src/config.rs`), the metrics (`src/admin.rs`), the indexer (`src/indexer.rs`, `src/abi.rs`).
Reuse comes first: a task that can call what is there adds no second copy.

**Tech stack:** Rust 1.100.1, alloy 2.6, sqlx (SQLite); Foundry 1.9.0 and anvil for the local runs; Python 3
stdlib (the mutant runner).

**Spec (the authority):** [the Zether pool's node spec](../specs/2026-12-08-zether-anonymity-node.md), revision 4,
final (ZAP-0088 … ZAP-0095). Read with it: `docs/node/` as merged
([job-api.md §5.4](../../node/job-api.md#pool-jobs), its "Zether pool rows"; [gateway.md](../../node/gateway.md),
[store.md](../../node/store.md), [submit-lanes.md](../../node/submit-lanes.md),
[indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows), [ops.md](../../node/ops.md),
[runbooks.md](../../node/runbooks.md), [threat-model.md](../../node/threat-model.md)); the
[contract spec](../specs/2026-11-30-zether-anonymity-contract.md) (ZAP-0084, ZAP-0085, ZAP-0019, ZAP-0066, the
errors) and its plan `2026-12-05-zether-anonymity-l2.md` (on branch `zether-pool-l2` until it merges), with
CTR-ZTH-0005's Change of 2026-12-08 as on that branch at `e5723d018`: the confidential fee's beneficiary is under
CTR-ZTH-0051's unshield recipient rule, so it takes the native id of an address; the
[SDK spec](../specs/2026-11-30-zether-anonymity-sdk.md) (ZAP-0059, ZAP-0060, ZAP-0077, ZAP-0078) and its plan
[2026-12-09-zether-anonymity-l4.md](2026-12-09-zether-anonymity-l4.md) for the wallet's side of the door; the
[operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3) for what a wallet does at its send
step. The verdict wire fixture (S5) is PQZ's and is not read. The specs are not reopened here: a task cites a rule
by id and does not restate it. Where a spec is silent or contradicts another text the plan lists the point
([§ Open points for the owner](#open-points-for-the-owner)) and decides nothing.

**Rulings applied:** owner 2026-12-09, ruling 1, no layer starts before the one below is merged and reviewed
clean: this round starts when L2 is. Owner 2026-12-08 (the spec's §8 item 6): a hidden deposit's `t.beneficiaryUA`
is a withdraw's `relayer`, the native id of the chain's `fee_recipient`, and the entry is charged like a withdraw.

**Branch:** `zether-pool-node`, its own worktree from `dev` once L2 is in it (`scripts/vendor.sh link <main
checkout> core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>`
after `git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the
owner says so.

## Prerequisites: what the round waits for

The spec's "Build when": the pool's contract layer merged and reviewed clean, and the durable EVM door built. State
on 2026-12-09: L2 Tasks 1–11 and 13–17 are done on `zether-pool-l2`, Tasks 18–35 pending; L3 and L4 have plans and
no task started. **No task starts before L2 is merged into `dev` and reviewed clean** (ruling 1).

### From L2 (the L2 plan, by its task numbers)

| L2 output | L2 task | Read here by |
|---|---|---|
| `conf.zetherPool` in `mtxCreateToken`; the router's `mtxZetherPoolExclude` and its `gov_router` row in `typed.rs` (BUILT, in `dev`, the PQZ pool's L2 Part S) | — | 2, 12 |
| the typed structs, their type strings and pins | 16 | 2, 7 |
| the entries `mtxPoolDepositPublic`, `mtxPoolDepositHidden`, `mtxPoolWithdraw`, `mtxPoolRagequit`, `mtxPoolWithdrawHidden`, `mtxPoolSetAspRoot`, `poolExclude`, each with its errors by name | 17 … 24 | 2 … 8, 12 |
| the token against the merged router | 25 | 2, 12 |
| the ordered pages, the relay table and the ABI; `selector_audit/` | 26 | 0, 2, 9 |
| the deploy and link scripts (the local runs' token) | 31 | 12 |
| the gas rows | 32 | 3 |
| the inner fee's beneficiary under CTR-ZTH-0051's rule | 35 | 3, 6, 8 |
| L2 merged into `dev` and reviewed clean | 34 | every task |

### The node parts that are SPECIFIED and not built

[Open point 1](#open-points-for-the-owner) lists them with the tag each carries in this plan.

### Proofs the tests need

A test that lands an entry, or whose simulation must pass, needs a real proof and, for a signed entry, a real
Zether signature, bound to the test chain, the test token and the payee the node announces. The node makes no
proof and holds no Zether key. Task 0 records the source that exists at the entry: L3's `ua-rs` calls (when L3 is
merged), `clients/zether-prover` where it covers the entry, or rows of `smartcontracts/vectors/zether-pool/`
generated for the node's fixed test payee. With none, the steps that land an entry wait for L3; the refusal tests
(a junk proof or signature refused by the simulation, but a signed entry's `auth` at door A, ZAP-0120) do not wait.

### L4 and this round

L4 builds its client against the fake gateway (the L4 plan's controller call 7; its Tasks 18 and 34). The round
that lands second runs the gateway path against a built node:
[Task 13](#task-13-l4s-door-steps-against-the-built-node) lists the steps.

**Entry.** Task 0's first step records the merge SHA of L2 in `dev` and its clean review; without them the plan
does not start.

## Global Constraints

- AGENTS.md in full; "Node", "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `forge`, `anvil`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop, no `anvil` left running.
- **No timing by an agent.** No gas or time is calibrated by a task of this plan; a pin asserts a figure a spec
  gives.
- **The contract is the authority; the node pre-checks nothing the token enforces** (owner 2026-12-01). The node
  pre-checks no kind of a beneficiary (CTR-ZTH-0005's Change of 2026-12-08: that rule is the contract's), and no
  Zether signature but a signed entry's `auth` at door A before any proof work
  ([ZAP-0120](../specs/2026-12-08-zether-anonymity-node.md#ZAP-0120), owner 2026-12-13). The only refusals of the node's own are the ones `docs/node/` and the spec name.
- **No decryption oracle** (ARCH-POS-0013; [NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)): the node holds no key
  that opens a ciphertext and never a subject's Zether key; every answer depends on public state only. The keyed
  views are not served (ZAP-0092).
- **`relayer` binds no sender** (ZAP-0084): no Zether row copies the PQZ pool's lane binding; a withdraw leaves
  from any lane.
- **Allow-lists equal the contract's, per kind, both directions:** the `typed.rs` `TYPED` / `PLAIN` rows and the
  `guard.rs` per-kind rules against `mtxSelectors`, `_uaAllowed` and `selector_audit/`. No Zether pool entry is on
  `mtxSelectors()` or `_uaAllowed`. A task that adds or moves a row runs **G-lists**.
- **Explicit parameters:** every pool call is built by the node from named fields; a hex or packed form is
  `HEX_ARGS_REFUSED`; the only `bytes` are a proof, a ciphertext, a key, a signature.
- **Every untrusted decode is bounded by length and by depth** before any allocation: a job body, an RPC answer.
  A stack overflow aborts the whole node.
- **Never `dead` while a transaction may land:** a journaled job changes state only at its settlement, at a final
  block.
- **Every RPC consumer takes a list of nodes** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); a write sends the
  same signed bytes; a read that feeds a decryption uses a discovered node only under the majority option with at
  least three nodes (the pool read route, ZAP-0092).
- **Byte formats move everywhere at once:** this plan generates no vector file. Each typed digest the node computes
  equals the row of `smartcontracts/vectors/zether-pool/` for the same fields; a digest with no row stops the task,
  and the row is added by that list's generator with every reader in one commit.
- **The node is open:** no consumer or client-specific name in code, tests or docs; a guarantee of the node is
  stated in `docs/node/`.
- `node.example.toml` and `node.fee.example.toml` hold no secret.
- **A job shape change gets a note for operators** in [ops.md](../../node/ops.md)'s job-shape table, in the commit
  that makes it.
- **No new dependency.** A task that needs one stops and reports it.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing. "Zero sends" is counted on the test chain's
  write counter, beside a control that sends.
- **Mutants:** one runner, `scaas-node/runs/2026-12-09-zether-pool-node-mutants.py`, through
  `scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md); the shape of
  `scaas-node/runs/2026-11-12-fix2-node-mutants.py`), a list per task chosen by `ZPN_TASK=<n>` (`SH-<n>` for a
  shared part), record `scaas-node/runs/2026-12-09-zether-pool-node-<n>-mutants.txt`. Each mutant names its killing
  test; "killed elsewhere" is a survivor. The task's commit is made first, the mutants run against that SHA, and a
  last commit holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): names of types,
  functions, files and tests are the build's unless a rule fixes them (the routes, the JSON fields, the refusal
  codes, the table and column names of NODE-STO-0011).
- **Who writes what** (ARCH-POS-0036): Fable writes Task 1 and any later amendment; a fresh Fable agent reviews
  it; Opus builds the code tasks from this plan. A finding is verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and the round rule (owner 2026-11-18): a task runs its own tests, its mutants and
every pin it moves; the full matrix runs once, at the round's end, on CI. No PQZ gate applies.

- **G-node:** `cd scaas-node && ../scripts/capped cargo test <the task's filter>`, then
  `../scripts/capped cargo clippy --all-targets -- -D warnings`.
- **G-lists:** `cd scaas-node && ../scripts/capped cargo test allow_lists_equal_the_selector_audit_both_directions`
  and the Zether-kind test beside it.
- **G-e2e:** `cd scaas-node && ../scripts/capped cargo test --test <file> -- --ignored <filter>`, only in the
  steps that name it, alone in its capped slot; the test starts and stops its own anvil.
- **G-fmt:** `scripts/format.sh --check` before every commit that adds a file.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`,
  `python3 scripts/test_docs_check.py`.
- **The whole node suite** (`cargo test` with no filter) needs 6 GB and runs alone: it is not a task gate. It runs
  on CI at the round's end (Task 15); a local run only when no other job runs, after asking the owner.

## Review Focus

1. **A job ended while its transaction may land.** Any state change of a journaled job outside its settlement; a
   settlement read at the head: SH-4, Task 5.
2. **Two withdraws of one nullifier in flight.** A claim taken late, released early or lost across a restart: SH-3,
   Task 4.
3. **A job this node is not paid for.** A withdraw or a hidden deposit taken with another payee, a lower fee, or a
   payee compared in another form than the native id: Tasks 3, 6, 8.
4. **A copy of the PQZ lane binding.** Any Zether row that refuses or delays a withdraw for the lane it leaves
   from: Tasks 2, 3.
5. **Proof work before the cheap checks.** A simulation before the payee, fee and budget checks at an
   unauthenticated door: SH-8, Task 8.
6. **A read that tells the node whose note it is.** A keyed view served; a page read from a second source inside
   one logical read: SH-9, Task 9.
7. **A check the token already makes.** A Zether signature, a beneficiary's kind or a pool mode checked by the
   node, but a signed entry's `auth` at door A (ZAP-0120, Task 8): every task.
8. **A digest that differs from the wallet's.** An `intent_id` not equal to the vectors' row: Task 7.

## File Structure

`N/` is `scaas-node/src/`, `M/` is `scaas-node/migrations/`, `T/` is `scaas-node/tests/`, `D/` is `docs/node/`.

| File | What it holds | Tasks |
|---|---|---|
| `D/*.md`, `docs/decisions/<ID>.md` | the amendments | 1, 14 |
| `N/pool/` (new): the shared files | the parts of [§ Shared parts](#shared-parts-one-binary) | SH-3 … SH-11 |
| `N/pool/` (new): the Zether pool's file | its six rows, payee check, digests, consumption reads, views | 2 … 10 |
| `N/typed.rs`, `N/guard.rs` | the pool rows and rules (whatever the both-ways tests ask) | 2 |
| `M/sqlite/` | the shared migration | SH-2 |
| `N/store/{mod,sqlite,tests}.rs` | the pool calls of `Backend` | SH-2 … SH-4 |
| `N/gateway.rs` | the durable door, the announce, the pool intake, the status | SH-1, SH-7, SH-8, 6 … 8 |
| `N/submit.rs`, `N/nonce.rs`, `N/finality.rs`, `N/external_pull.rs` | the lease, the journal, the settlement's hooks | SH-1, SH-3, SH-4, 3 … 5 |
| `N/config.rs`, `scaas-node/node.example.toml`, `scaas-node/node.fee.example.toml` | the pool settings; the pool entries' fee tables | SH-2, SH-6, 11 |
| `N/admin.rs` | the metrics | SH-11 |
| `N/indexer.rs`, `N/abi.rs` | the pool's events and views | SH-9, 9 |
| `T/e2e_pool.rs` (new, shared), `T/e2e_zether_pool.rs` (new) | the ignored local runs | SH-4, SH-5, 12 |
| `scaas-node/runs/` | the mutant runner, its lists and records; the run summaries | every task |

## Controller calls (the owner may override each)

1. **The shared parts land on the branch of the round that comes first** and reach `dev` with it; the second round
   is cut from `dev` after that. A second round that starts earlier stops at its first shared task (2026-12-09).
2. **This pool adds no migration of its own:** it uses of NODE-STO-0011 only what SH-2 holds (`valid_until_block`,
   `pool_spend_claim` class `first_spend`, `pool_nonce_tx`), as the spec's §2 says.
3. **The relayer failover's run uses two node processes on one anvil,** each with its own `fee_recipient` and
   store, and two builds of the withdraw (the spec's §7 item 9).

## Shared parts (one binary)

<!-- This section is the same text in the PQZ pool's and the Zether pool's node plan. An edit to one is made in both. -->

`scaas-node` is one binary, and the two pools' node rules share most of [NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030),
the settlement, the store, the door and the routes. Each part below is **built once by whichever node round comes
first** (the PQZ pool's or the Zether pool's), as commits `pool-node SH-<n>: …` on that round's branch. The round that
comes second finds the part in `dev`, runs the part's tests with its own pool's rows (the task of its plan that names
the part says which) and adds no second copy. A shared part holds nothing of one pool: where the two pools differ, the
part takes the difference as a row of a table each pool fills (its entries, its payee check, its consumption reads, its
identity, its views), and that row is the pool's own task. PQZ ≠ Zether: no shared part names a verdict, a verifier, a
dependent job, a lane binding, a Zether signature or a typed digest.

**Entry of every shared task.** Step 0 reads `dev`: when the part's commits are there, the task is the check (its
tests green with this pool's rows) and nothing else. A round that needs a shared part the other round is still
building stops at that task and reports it; it does not build a second copy on its own branch.

Paths: `N/` is `scaas-node/src/`, `M/` is `scaas-node/migrations/`, `D/` is `docs/node/`. New files are named by the
build unless a line below fixes the name; the module `N/pool/` is new, with one file per part and one per pool.

| Part | What it is | Node rule | Step tags it carries |
|---|---|---|---|
| SH-D | the amendments' text common to both pools, inside each plan's Task 1 | the rules amended | — |
| SH-1 | the durable EVM door | [NODE-GW-0011](../../node/gateway.md#NODE-GW-0011), [NODE-GEN-0002](../../node/README.md#NODE-GEN-0002), [NODE-GEN-0004](../../node/README.md#NODE-GEN-0004) | — |
| SH-2 | the store migration: the block bound, the claim, the nonce's hashes, two settings | [NODE-STO-0011](../../node/store.md#NODE-STO-0011) | (backends) |
| SH-3 | the pool job's core: two bounds, admission, waiting, consumption, work budget, simulation | NODE-JOB-0030, [NODE-JOB-0031](../../node/job-api.md#NODE-JOB-0031) | — |
| SH-4 | the settlement of a journaled pool job | [NODE-JOB-0030, settlement](../../node/job-api.md#pool-settlement), [NODE-LANE-0004](../../node/submit-lanes.md#NODE-LANE-0004), [NODE-LANE-0009](../../node/submit-lanes.md#NODE-LANE-0009) | (job API) for a cancel |
| SH-5 | recovery: an unexplained winner, `lane accept-nonce --confirm-winner` | [RB-04](../../node/runbooks.md#rb-04-foreign-nonce), [NODE-RUN-0003](../../node/runbooks.md#NODE-RUN-0003) | — |
| SH-6 | the price of a pool entry | [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037), [NODE-JOB-0030 "Payment"](../../node/job-api.md#pool-fee-rule) | — |
| SH-7 | the announce's `pool_tokens` | [NODE-GW-0005](../../node/gateway.md#NODE-GW-0005) | (announce), (job API) for `GET /v1/info`: every step |
| SH-8 | door A's pool intake and the status's `reason` | NODE-GW-0003, [NODE-GW-0001](../../node/gateway.md#NODE-GW-0001) | (sponsor) |
| SH-9 | the pool read route and the feed rows | [indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows) | (job API), (feed) |
| SH-10 | the job API's door for pool jobs | NODE-JOB-0030, [NODE-JOB-0009](../../node/job-api.md#NODE-JOB-0009), [NODE-JOB-0004](../../node/job-api.md#NODE-JOB-0004) | (job API) |
| SH-11 | what an operator sees: metrics, alerts, logs | [ops.md](../../node/ops.md#metrics) | — |

**Step tags.** A step tagged **(job API)**, **(announce)**, **(admin API)**, **(backends)**, **(sponsor)** or
**(feed)** rests on a part of the node that `docs/node/` marks SPECIFIED and the code does not hold on 2026-12-09
(the table of [open point 1](#open-points-for-the-owner)). Owner 2026-12-25 (that point, closed): each such part is a
round of its own. A tagged step is not built in the pool round: it stays unchecked under its tag, the round closes
without it, and the test it names stays open until the part's round. Every other step of its task is built now, and
no test of an untagged step may need a tagged part. The durable EVM door carries no tag: it is SH-1, inside the round.

### SH-D: the amendments common to both pools

Written by Fable inside Task 1 of whichever round comes first; the second round's Task 1 adds only its own pool's rows
and sentences to the same places. Each line is one amendment with the Change it puts into the amended rule's
`docs/decisions/<ID>.md` entry (`scripts/decisions_split.py` keeps the index).

| Where | What is written | From |
|---|---|---|
| `D/gateway.md` NODE-GW-0005 | `GET /v1/gateway` lists, per chain, `pool_tokens`: one object per pool token the gateway serves, with `token`, `design`, `fee_min`, `fee0_entries` and the design's own fields; the announce is what the intake applies when it answers; nothing authenticates it beyond the transport | PQP-0128, ZAP-0089 |
| `D/job-api.md` NODE-JOB-0030 "Payment" | `GET /v1/info` answers the same values from the same source | PQP-0128, ZAP-0089 |
| `D/gateway.md` NODE-GW-0003 | a door-A pool job's `intent_id` is computed by the node, by the design's own formula; a client value that differs is `400 BAD_PAYLOAD`; the id is the origin key in `~gateway`; a post under a stored id answers `200` with the row's state; a `dead` row is followed by a first post at the next origin generation, by NODE-JOB-0022 as the next row amends it | PQP-0129, ZAP-0090 |
| `D/job-api.md` NODE-JOB-0022, and each clause that names when `origin.generation` increments at door A | NODE-JOB-0022 is the one rule: for a row `dead`, its first post at the next origin generation holds for every door-A pool entry of both designs, signed or not, beside the proof-carrying PQZ entry, and its "Other kinds keep generation 0" excepts them. Each other clause then names no kind and points to NODE-JOB-0022: NODE-JOB-0004's sentence "`generation` increments on operator requeue, or on door A's re-post of a `dead` PQZ debit" (the idempotency key unchanged); the `origin.generation` row of the field table; `D/gateway.md`'s sentence "For a proof-carrying PQZ entry whose highest-generation row is `dead` …" at the durable EVM door (the family door's copy stands: no pool entry is posted there). An operator requeue's increment is unchanged | PQP-0129, PQP-0169, ZAP-0090 |
| `D/gateway.md`, the row of `GET /v1/intents/{intent_id}` | a pool row adds `reason` | PQP-0131, ZAP-0091 |
| `D/store.md` §4 and §6 | `pool_max_valid_for_secs` in the chain's row (default 2,592,000), `pool_work_per_minute` in the namespace's row, `~gateway`'s included (default 6) | PQP-0135, ZAP-0093 |
| `D/job-api.md` NODE-JOB-0030 "Payment", NODE-JOB-0037's status line | the pool entries resolve as every function does, and that resolution is enforced for them with the pool round; a pool entry that resolves to a charge on a chain whose `fee_recipient` is unset announces no `fee_min` and is refused `POOL_FEE_BELOW_QUOTE`; an entry that is no fee token is taken at fee 0 and refused with a fee above 0, `POOL_FEE_NOT_TAKEN` (written 2026-12-25: [the table](../../node/job-api.md#pool-fee-rule), owner 2026-12-25) | PQP-0135, ZAP-0093 |
| `D/ops.md` §4, §8, §10 | the pool metrics, labelled by chain and token only; the alert on a journaled pool nonce unsettled past the chain's finality time plus `stuck_after_secs`; the alert on a lane not leasing for an unexplained winner; what a log line carries and never carries | PQP-0136, ZAP-0094 |
| `D/threat-model.md` §2 | the rows both specs hold: junk proofs at an unauthenticated door; a stranger's job blocking a holder's; a lying RPC node; the node as an observer; the node withholding or delaying; a decryption oracle; oversized or deep input | PQP-0137, ZAP-0095 |
| `D/gateway.md`, the Transitional note of the EVM doors | written 2026-12-25: [NODE-GW-0011](../../node/gateway.md#NODE-GW-0011), what is stored and under which key, the commit before the answer, deduplication, the bound of the queue, the journal, a restart, expiry and cancel, the routes that change (open point 1, its first row) | the specs' §7 |

**Written on 2026-12-25** (by document, before any pool code; each amended section stays SPECIFIED): the rows of
NODE-GW-0003's `intent_id`, of NODE-JOB-0022, of `GET /v1/intents/{intent_id}`, of `D/store.md`, of the payment table, of
`D/ops.md`, of `D/threat-model.md` and of the durable EVM door. **Not written, with the part they belong to** (owner
2026-12-25, a round of its own each): the first row, `pool_tokens` on `GET /v1/gateway` (announce); the second row,
`GET /v1/info` (job API); in the `D/store.md` row the settings' edit and validation through the admin API (admin API).
The review of the written text by a fresh Fable agent (Task 1's Step 4) is still owed.

### SH-1: the durable EVM door

**Files:** Modify `N/gateway.rs` (`post_op`, `post_ua_metatx`, `enqueue`, `get_intent`, `gateway_origin`),
`N/external_pull.rs` (`OwnQueue`, `GATEWAY_NAMESPACE`), `N/submit.rs`, `N/adapter.rs` (the family lanes' round: the
expiry step in front of the breaker's gate, the read past skipped rows), `N/main.rs`, `N/store/mod.rs` and
`N/store/sqlite.rs` (the queue query, the expired rows, the cap per chain, the hashes of a nonce, the attempt count);
the in-memory feed that is replaced moves
to `scaas-node/legacy/` (backup, not delete); Test in those modules, `N/store/tests.rs` and `scaas-node/tests/e2e.rs`.

**After SH-2** (review of 2026-12-25, S-1): the built `job.kind` check refuses `ua_metatx`, the doors' main kind, so the
door is built on schema version 5, which SH-2's migration makes.

**Reuses:** the family door of plan T28: `post_ops` writes a `~gateway` row by `Backend::accept` under its origin key,
the family's lanes take those rows through `OwnQueue` by the same calls as the pull path, and `get_intent` answers
them. The EVM door becomes that, not a second mechanism.

**Required properties** ([NODE-GW-0011](../../node/gateway.md#NODE-GW-0011), the authority: each bullet below is one of
its paragraphs, and a property it states that is not repeated here is required too):
- an item of `POST /v1/op` or `POST /v1/ua-metatx` that passes its checks is a `~gateway` job row, the row the job API
  holds for the same payload, committed before the `202`; its origin key is its typed digest, which is its
  `intent_id` (a `PqChat` topic record: its call key); a store that does not commit answers `503 SUBMIT_BUSY`
  with nothing queued;
- a second post of the same item is answered `200` with the stored state, looked up before anything is simulated, a
  terminal row included; a `dead` row of the kinds [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022) names (as SH-D
  amends it) is that rule's generation decision, SH-8;
- one live job per digest and chain ([NODE-GEN-0004](../../node/README.md#NODE-GEN-0004)), across the door, a pulled
  job and a restart;
- the queue is bounded by `~gateway`'s `max_live_jobs`, counted per chain: at the cap `429 QUOTA`, nothing inserted,
  and another chain's door stays open; the store's live `~gateway` rows are at most that cap times the configured
  chains; the built `/v1/ops` door takes the same count;
- the lease ([its paragraph](../../node/gateway.md#door-lease)): a lane is offered only rows it may send (the hint,
  the hold and the deadline in the store's query); rows are offered by their last entry into `queued`, then `uid`, so
  a row put back goes behind the rows that entered before it; a row whose digest or call key is in flight is skipped
  before the claim, with no write, and the lane reads past it; at lease the consumption read comes first;
- the expiry step: each round, whatever its breaker and its room in flight, a lane ends the expired `queued` rows it
  may lease, after the consumption read, taken at the latest block
  ([NODE-LANE-0009](../../node/submit-lanes.md#expiry-deadline): `dead` "expired before submit" when that block is
  past the deadline the row's bytes sign, else `dead` `SEND_WINDOW_CLOSED` with the signed deadline named, or that
  the bytes sign none; no row waits for a deadline or for a block past it; the read refused, the row is held under
  `EXPIRY_UNREAD` with the time of its next check, 60 s ahead, and skipped until then), and **through
  a lease** (`queued → leased → consumed` or `dead`): the store's
  transition table and `tests/api/transitions.json` do not change; rows that stay unreadable do not hold the step (of
  *k* expired rows each is read within ⌈*k* / window⌉ rounds); a row with no consumption read, or whose work cannot be
  built, ends `dead` with no read;
- the attempt count ([NODE-LANE-0014](../../node/submit-lanes.md#NODE-LANE-0014)): `attempt_count` grows at
  `leased → signed` only; the uncounted put-back (`Fields::uncounted`, the `attempt_count − 1` write) leaves the store
  with it, and the tests that pin the old figures move, old → new in the commit;
- two posts of one digest with different bytes leave one row, the second answered `200`; an item bound to a relayer is
  simulated at intake from the lane its hint names;
- a `queued` or `leased` row past `valid_until` is `dead` ("expired before submit"); a `signed` or `broadcast` row is
  never `dead` by the clock and leaves that state for `queued` only by a receipt at its outer nonce
  ([in flight](../../node/gateway.md#door-in-flight)): its own transaction's receipt settles it, only the gap-filler's
  puts it back, and from the gap-filler's row on only gap-fillers are sent at the nonce; no gateway route cancels a row;
- every hash at a door row's outer nonce (the first, each replacement, the gap-filler) is a `pool_nonce_tx` row
  committed before that hash is sent; at start the lane tracks all of them, and a journaled row whose transaction the
  chain does not show is gap-filled and waits for the receipt, never requeued at start; a used nonce with no receipt
  is read nonce first, then every kept hash's receipt again at the same node; still none, a row with a consumption
  read is `consumed` when spent and `queued` when not, a row with none `consumed` with kind `unknown` and the hashes
  sent, none dropped unreported;
- the EVM lane takes these rows by the store's `queued → leased` step under its lane label, reports by the store's
  transitions and recovers its live rows at start; nothing is broadcast without a committed `signed` row holding the
  lane, the outer nonce and the transaction hash (NODE-GEN-0002);
- `GET /v1/intents/{intent_id}` answers an EVM door row as it answers a family one; a row of another origin, an
  unknown id and an expired one are `404`;
- a pulled job (the legacy pull path) is handled as before.

- [ ] **Step 0:** the entry check above. Open point 1's first row is ruled (owner 2026-12-25): the pool round builds
  this part, from NODE-GW-0011 as written; nothing else waits.
- [ ] **Step 1: Write the failing tests:** `evm_door_item_is_a_gateway_row_before_202`;
  `evm_door_item_survives_a_restart_before_broadcast` (today the item is lost: the red);
  `evm_door_second_post_answers_200_one_row` with `…_of_a_mined_row_answers_200_zero_simulations`;
  `evm_door_at_the_live_job_cap_answers_quota_nothing_inserted`; `evm_door_store_failure_answers_503_nothing_queued`;
  `expired_queued_row_is_dead_a_signed_one_is_queued_only_at_its_gap_filler`; `evm_door_digest_live_once_across_door_and_pull`;
  `evm_lane_journals_in_the_store_before_send`; `intents_route_answers_an_evm_door_row` beside
  `…_404_for_a_job_of_another_origin`; `pulled_job_unchanged`; the lease:
  `row_hinted_to_another_lane_is_not_offered`; `ten_waiting_rows_do_not_hold_the_window` (a window of rows put back
  under a named refusal, one more inserted after: the window's rows are offered once more, then the new row is leased,
  in the round after next; ordered by `uid` alone it is never leased); `put_back_row_goes_behind_older_entries`;
  `row_with_its_digest_in_flight_is_skipped_and_read_past`;
  `expired_row_never_leased_ends_dead_or_consumed` (a spent nonce `consumed` through a lease, an unreadable one left
  `queued` with no write; `tests/api/transitions.json` byte-identical);
  `expired_row_is_judged_on_the_latest_block` (the node's clock past `valid_until`, the chain's newest block not
  past the signed deadline, unspent: `dead` `SEND_WINDOW_CLOSED` naming it, at once and with one read; the newest
  block past it, unspent: `dead` "expired before submit"; spent in either: `consumed`);
  `row_past_its_own_valid_until_ends_with_the_signed_deadline_named` (a named entry whose envelope outlives the
  row's `valid_until`: zero sends, `dead` `SEND_WINDOW_CLOSED` naming the envelope's time, the row not held; a
  `validUntilBlock` the same, on the block's number); `row_without_a_signed_deadline_ends_send_window_closed` (never
  "expired before submit"; the reason says the bytes sign none); `held_rows_beyond_the_window_do_not_hold_a_fresh_row`
  (rows under `EXPIRY_UNREAD`); `used_nonce_without_a_receipt_is_never_dropped` (with and without a consumption read);
  `expiry_step_runs_with_the_breaker_open_and_no_room` (the EVM lane and a family lane);
  `unreadable_expired_rows_do_not_hold_the_expiry_step` (a window of unreadable rows, one readable behind them: it ends
  within two rounds); `expired_row_without_a_consumption_read_or_buildable_work_is_dead`;
  `refused_re_fill_then_first_transaction_mined_gives_mined` (the row `broadcast` in between) beside
  `…_then_the_gap_filler_mined_gives_queued`; `replaced_row_after_a_restart_settles_by_its_first_hash` (H1 replaced by
  H2, restart, H1 mined: `mined` with H1; H1 reverted: the consumption read, then `reverted` or `consumed`; a `PqChat`
  record: `reverted`, never left `broadcast`); `signed_row_unseen_at_start_is_gap_filled_and_waits`;
  `attempt_is_counted_at_signed_only` (five put-backs with zero sends: `attempt_count` 0);
  `consumption_is_read_before_the_deadline_and_the_simulation`; `one_chain_at_its_cap_leaves_another_chain_open` (the EVM door) and
  `ops_door_cap_is_per_chain` (the built `/v1/ops` door: a family chain at its cap answers `429 QUOTA`, another
  chain's post is taken; before this build the cap was the namespace's over all chains);
  `same_digest_other_bytes_racing_one_row_second_200`; `bound_item_is_simulated_from_its_hinted_lane`.
- [ ] **Steps 2–4:** red; implement; `cd scaas-node && ../scripts/capped cargo test gateway::` then
  `external_pull::`, `submit::`, `store::`; clippy.
- [ ] **Step 5:** the door's e2e, alone: `../scripts/capped cargo test --test e2e -- --ignored` with the filter of
  the tests that post at `/v1/op` and `/v1/ua-metatx`; each still lands.
- [ ] **Step 6: Mutants:** `door-202-before-commit`; `door-second-post-new-row`; `lane-send-before-journal`;
  `intents-serves-foreign-origin`; `door-insert-past-the-cap`; `signed-row-dead-by-the-clock`;
  `queue-query-without-the-hint`; `queue-ordered-by-uid`; `expired-row-dead-without-the-consumption-read`;
  `cap-counted-over-all-chains`; `expiry-step-behind-the-breaker`; `row-queued-before-the-gap-filler-receipt`;
  `replacement-hash-not-kept`; `attempt-counted-at-lease`; `expiry-read-by-the-node-clock`; `row-held-for-a-deadline`;
    `no-deadline-row-dead-as-expired`; `held-row-in-the-window`; `used-nonce-row-dropped-unreported`; each killed by its test.
- [ ] **Step 6a:** the note for clients and operators in `D/ops.md` §14, written by the code's writer with this
  commit: `202` gains `intent_id`; a repeat is `200` with the row's state, a `dead` or `reverted` row included, until
  the row is purged; a wallet whose row ended so signs again; `429 QUOTA` is per chain, on `/v1/ops` too, and the
  store's bound is the cap times the configured chains. With the same commit the writer brings `D/job-api.md`'s lines
  on the attempt count to the built form: the states table's lease row (`attempt_count + 1`) and its put-back row, and
  the two notes that a put-back writes `attempt_count − 1` (at NODE-JOB-0022's "Attempts" and at the direct
  public-wraps job).
- [ ] **Step 7: Commit** `pool-node SH-1: the durable EVM door`.

### SH-2: the store migration

**Files:** Create `M/sqlite/<next number>_pool.sql`; Modify `N/store/mod.rs`, `N/store/sqlite.rs`; Test
`N/store/tests.rs`.

**Required properties** (NODE-STO-0011, the parts both pools use; its SQL is the authority for names and keys; and
[store.md](../../node/store.md#door-store)'s for the doors' rows). The migration is schema version 5 and is built
before SH-1:
- `job.kind` also admits `ua_metatx` and `pqz_call`, and the digest check reads
  `(digest IS NULL) = (kind IN ('call', 'pqz_call', 'tombstone'))`; `job` is rebuilt once, in this migration, with the
  column below; a `ua_metatx` row with its digest is inserted and one without is refused;
- `job.valid_until_block`, 32 bytes big-endian, NULL for every job that has no block bound; compared bytewise as a
  number;
- `pool_spend_claim` and `pool_nonce_tx` as the rule writes them, `restore_epoch` taken from the store's identity
  (`mark_restored`); `pool_nonce_tx` holds the hashes of every journaled EVM door row, not of pool jobs alone (SH-1
  writes them; the name is kept, NODE-STO-0011 and both pool specs use it);
- the index of the door's queue order (the chain, the namespace, `queued`, the time of the row's last entry into
  `queued`, `uid`) is created with the rebuilt `job`; that time is `job.updated_at`
  ([store.md](../../node/store.md#door-store) says why it serves and when it would not);
- `chain.pool_max_valid_for_secs` (default 2,592,000) and `namespace.pool_work_per_minute` (default 6, `~gateway`
  included), imported from `node.toml` at start as every row of [NODE-STO-0003](../../node/store.md#NODE-STO-0003)
  is; **(admin API)** the same two validated by the admin route;
- the migration applies to a store of today's schema that holds jobs; those rows read back unchanged, their bound
  NULL;
- **(backends)** the same migration on PostgreSQL and MySQL.

The tables only one pool uses are that pool's own migration, in its own plan.

- [ ] **Step 1: Write the failing tests:** `block_bound_2_pow_63_and_above_2_pow_64_stored_and_compared` (the rule's
  pin); `claim_second_insert_refused_by_constraint` beside `…_another_class_or_token_inserted`;
  `nonce_tx_rows_keep_every_hash_and_kind`; `migration_on_a_populated_store_keeps_rows` (with `job`'s indexes present after it, the queue order's among them);
  `ua_metatx_row_inserted_with_its_digest_refused_without`;
  `pool_settings_default_and_imported`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test store::`; clippy.
- [ ] **Step 5: Mutants:** `bound-as-signed-integer` (killed by the `2^63` test); `claim-key-without-class`;
  `nonce-tx-key-without-hash`.
- [ ] **Step 6: Commit** `pool-node SH-2: the pool store migration (NODE-STO-0011)`.

### SH-3: the pool job's core

**Files:** Create `N/pool/mod.rs`; Modify `N/store/{mod,sqlite}.rs`, `N/submit.rs` (the lease), `N/lib.rs`; Test in
`N/pool/` and `N/store/tests.rs`.

**Required properties**, each the named part of NODE-JOB-0030 or NODE-JOB-0031, with that part's pins that name
neither a verdict nor a dependent job as its tests:
- **Bytes:** every pool decode is bounded by length and by depth before any allocation; a hex or packed form is
  `HEX_ARGS_REFUSED`.
- **Two bounds:** the block bound and the time bound are kept apart, neither converted into the other; the first
  to pass ends the job, each by its own name; the time bound is at most `pool_max_valid_for_secs` ahead.
- **Admission:** a first spend's claim is inserted in the insert transaction, after the idempotency lookup, store
  only, no RPC; a claim another live job holds refuses the new job `422 POOL_NOT_ADMITTED: pending`, classified by
  the constraint; the claim survives a restart and is released in the transaction that makes its job terminal.
  **Admission after acceptance:** at lease, read at the pinned block, never from an HTTP answer.
- **Waiting:** a job that waits is `queued` with `last_error` its reason and is never leased while the reason
  holds; the reason is rechecked at each new block the node reads; the order of the reasons is the rule's.
- **`POOL_REPROVE`** only on final evidence; a root that left its window is `POOL_ROOT_STALE`, never `dead` by
  itself.
- **Consumption:** a job whose own record is written is `consumed`; which record that is comes from the pool's row.
- **Work budget:** one counter per namespace in the store's owner process; units reserved before the work starts
  and returned to the minute they were reserved in; a job short of units waits under `POOL_WORK_BUDGET`, no attempt
  counted.
- **Simulation:** every pool job is simulated before any send; a revert is refused by its contract name;
  `UnknownRoot` and `UnknownAspRoot` are `POOL_ROOT_STALE`. A queued withdraw of a lane is ordered before that
  lane's newer inserts.

- [ ] **Step 1: Write the failing tests**, one per pin of the two rules that this part covers, each negative beside
  its positive control; among them `block_bound_first_and_time_bound_first_each_by_its_own_name`;
  `second_first_spend_of_a_nullifier_refused_pending` with `…_taken_after_the_first_is_terminal`;
  `claim_survives_restart`; `job_under_a_reason_is_never_leased` with `…_leased_once_the_reason_clears`;
  `root_out_of_window_waits_never_dead`; `reprove_only_at_a_final_block`; `own_record_written_is_consumed`;
  `budget_reserved_before_work_and_returned_to_its_minute`; `short_of_units_waits_no_attempt_counted`;
  `over_long_and_over_deep_body_refused_before_allocation`; `hex_form_refused`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::` and `store::`; clippy.
- [ ] **Step 5: Mutants:** `dead-on-head-evidence`; `claim-released-before-terminal`; `budget-reserved-after-work`;
  `root-stale-as-dead`; `time-bound-converted-to-blocks`; `lease-under-a-reason`; `depth-bound-after-parse`.
- [ ] **Step 6: Commit** `pool-node SH-3: the pool job's core (NODE-JOB-0030, NODE-JOB-0031)`.

### SH-4: the settlement of a journaled pool job

**Files:** Create `N/pool/settle.rs`; Modify `N/submit.rs`, `N/nonce.rs`, `N/finality.rs`, `N/store/{mod,sqlite}.rs`;
Test in `N/pool/`, and ignored tests in a new `scaas-node/tests/e2e_pool.rs`.

**Required properties:** the four numbered parts of the settlement rule, as written there: (1) only the settlement
changes a journaled job; (2) every path goes through one step, each stuck round making the job's consumption read
first and deciding nothing when that read fails; an operation replacement only when the lane's count equals the
nonce; the decision that only a gap-filler follows is the gap-filler's row, written when it is made; the winner is
the transaction at the lane's nonce in a final block; the settlement's reads are agreed by `finality_quorum`
endpoints at one final block hash, and a disagreement or a failed read settles nothing; (3) every hash is stored
with its kind before it is sent; (4) a cancel is answered by the job's state **(job API)**. The gap-filler is
NODE-LANE-0004's; the consumption read before any bump is NODE-LANE-0009's.

- [ ] **Step 1: Write the failing tests:** the rule's pins that name neither a verdict, a step 2, a link nor a step
  B, each negative beside its positive control: a receipt at the head and its block reorged out, the job unchanged
  until a final block; a gap-filler final and the bounds live, `queued` with the claim released; a gap-filler final
  past the block bound, `dead` with `POOL_REPROVE`; a reverted original with no consumption, `reverted`, its receipt
  and cost kept; both bounds passed, each order; the endpoints agreeing on the final block and differing on the
  hash at the nonce, nothing settled; a restart that finds an old operation hash the winner, `mined`; a backup
  restored over a later replacement, nothing settled until SH-5's adoption; the consumption read failing on a
  stuck round, no bump and no gap-filler that round; a replacement deferred while the lane's count is below its
  nonce.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::settle` and `submit::`; clippy.
- [ ] **Step 5:** the e2e on a local chain, alone: `../scripts/capped cargo test --test e2e_pool -- --ignored
  settle`: a reorg before finality, and a stuck nonce ended by its gap-filler.
- [ ] **Step 6: Mutants:** `settle-at-the-head` (the specs' required mutant: it must fail one of the pins above);
  `hash-not-kept-before-send`; `bump-without-consumption-read`; `gap-filler-row-after-send`;
  `quorum-of-one-endpoint`; `replacement-below-the-lane-count`.
- [ ] **Step 7: Commit** `pool-node SH-4: the settlement of a journaled pool job (NODE-JOB-0030)`.

### SH-5: recovery

**Files:** Modify `N/main.rs` (the subcommand, beside `store restored`), `N/pool/settle.rs`, `N/submit.rs`; Test in
those modules and `scaas-node/tests/e2e_pool.rs`.

**Required properties** (RB-04, NODE-RUN-0003, the settlement rule's "unexplained use of the lane key"): a winner
whose hash the store does not keep settles nothing, and its lane does not lease; `lane accept-nonce
--confirm-winner` adopts a reviewed hash, in RB-04's order; once adopted the job settles by that winner and its
claim is released; zero leases on the lane until then.

- [ ] **Step 1: Write the failing tests:** `unkept_winner_settles_nothing_and_stops_the_lane`;
  `self_send_of_the_lane_key_is_unexplained`; `accept_nonce_adopts_then_the_job_settles` with
  `…_refused_without_confirm_winner`; `lane_leases_nothing_until_adopted`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::settle`; clippy.
- [ ] **Step 5:** RB-04's steps exercised on a local chain, alone (`--test e2e_pool -- --ignored rb04`); the
  record `step | commit | rc | counts`.
- [ ] **Step 6: Mutants:** `unkept-winner-settles`; `accept-nonce-without-confirm`.
- [ ] **Step 7: Commit** `pool-node SH-5: an unexplained winner and its adoption (RB-04, NODE-RUN-0003)`.

### SH-6: the price of a pool entry

**Files:** Create `N/pool/fee.rs`; Modify `N/config.rs` (the fee file's tables are loaded by `load_fee_file`; this
part reads them, it adds no key); Test in `N/pool/`.

**Required properties** (NODE-JOB-0037's resolution; PQP-0135 and ZAP-0093's last paragraph): a pool entry's price
is resolved as every function's is: the function's entry under the token, the token's table, the function's entry
under `default`, `default`, the built-in rule; the three states give the minimum the intake takes: `0` where no fee
is charged, the fixed minimum, and for a converted entry the least fee that meets the entry's current quote; an
entry that is no fee token has no minimum and is taken at fee 0 only: a fee above 0 in it is refused
`POOL_FEE_NOT_TAKEN` (owner 2026-12-25, open point 2 closed); a pool entry that resolves to a charge on a chain whose
`fee_recipient` is unset is not taken: refused `POOL_FEE_BELOW_QUOTE` before the simulation, a fee of 0 included, zero
sends; the two refusals are never given one for the other ([the table](../../node/job-api.md#pool-fee-rule) is the
authority for every state); this one source is what the intake reads now and what the announce will read (SH-7).
Which field of an entry is its fee and who its payee must be is the pool's row.

- [ ] **Step 1: Write the failing tests:** `pool_entry_resolved_in_the_five_steps`; `three_states_three_minimums`;
  `no_fee_token_has_no_minimum`; `no_fee_token_at_fee_0_taken_above_0_refused_not_taken_zero_sends` (the table's
  pin) beside `charge_with_fee_recipient_unset_refused_below_quote_at_fee_0_too` (the control that keeps the two
  cases apart); `charge_with_fee_recipient_unset_refused_before_simulation_zero_sends` (the specs' pin: `default`
  `charge = true`, the pool token registered after start) beside `…_set_taken`;
  `rate_raised_then_the_same_fee_refused`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::fee` and `config::`; clippy.
- [ ] **Step 5: Mutants:** `price-from-default-only`; `unset-recipient-charged-entry-taken`;
  `no-fee-token-refused-at-fee-0`; `no-fee-token-fee-taken`; `not-taken-answered-below-quote`.
  **(announce)** `announce-and-intake-two-sources`, with SH-7.
- [ ] **Step 6: Commit** `pool-node SH-6: the price of a pool entry (NODE-JOB-0037)`.

### SH-7: the announce's `pool_tokens`

**Files:** Modify `N/gateway.rs`; Test there.

**Not built in the pool round** (owner 2026-12-25, open point 1 closed): `GET /v1/gateway` and `GET /v1/info` are
rounds of their own, so every step below is tagged and stays unchecked. What the round builds of the announce's
content is its source: SH-6's minimum per entry and SH-8's fee-0 rule, which the intake applies; the announce, when
its round serves it, reads them and adds no rule.

**Required properties:** **(announce)** `GET /v1/gateway` is served; per chain it carries the chain's
`fee_recipient` and `pool_tokens`, one object per pool token this gateway serves, with `token`, `design`, `fee_min`
from SH-6 and `fee0_entries`; the design's other fields are the pool's row; a pool token registered after start
appears without a restart; the body is what the intake applies at that moment. **(job API)** `GET /v1/info` answers
the same values from the same source.

- [ ] **Step 0:** **(announce)** the route's own round has served `GET /v1/gateway`; until then nothing below starts.
- [ ] **Step 1: Write the failing tests:** `announce_lists_a_pool_token_with_every_common_field`;
  `announce_follows_the_fee_file`; `token_registered_after_start_is_listed`; `no_fee_min_for_an_entry_not_taken`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test gateway::`; clippy.
- [ ] **Step 5: Mutants:** `announce-from-a-second-source`; `announce-lists-an-unserved-token`.
- [ ] **Step 6: Commit** `pool-node SH-7: the announce's pool tokens (NODE-GW-0005)`.

### SH-8: door A's pool intake and the status's `reason`

**Files:** Create `N/pool/door.rs`; Modify `N/gateway.rs` (`post_op`, `get_intent`); Test in both.

**Required properties** (NODE-GW-0003's "Unsigned pool entries at door A", its checks in its order, as amended):
the named fields parsed and bounded; the job pays this node (the pool's payee check, SH-6's minimum), a fee-0 entry
under NODE-GW-0001's fee-0 rule (a `private` chain takes it; a `public` one refuses it `FEE_ZERO_NOT_SPONSORED`,
**(sponsor)** unless a sponsor policy matches; a priced entry whose rule is no fee token is such a fee-0 entry at fee
0, owner 2026-12-25); admission; one unit of `~gateway`'s work budget reserved for the intake simulation, none
left `QUOTA` with nothing simulated; the simulation, a revert refused by name; the queue. The `intent_id` is
computed by the node from the pool's formula; a client value that differs is `400 BAD_PAYLOAD`; the id is the
origin key; a post under a stored id answers `200` with that row's state, is never compared with the stored body
and never replaces it (the one exception is a pool's own rule, in its plan); a `dead` row is followed by a first
post at the next origin generation (NODE-JOB-0022, as SH-D amends it), signed entry or not. `GET /v1/intents/{intent_id}` adds `reason` for a pool row: the waiting reason
while `queued`, the error of a terminal row, absent otherwise. The answers follow the gateway's error contract
([NODE-GW-0006](../../node/gateway.md#NODE-GW-0006)). A pool job is never on the mesh. The node adds no check of what
the token enforces.

- [ ] **Step 1: Write the failing tests:** `door_checks_run_in_the_rules_order` (a body that fails two checks is
  refused by the earlier one, for each neighbouring pair); `fee_checks_cost_no_proof_work`;
  `budget_spent_next_entry_quota_no_simulation` with `…_taken_in_the_next_minute`;
  `root_out_of_window_refused_at_the_door_zero_queued`; `fee0_entry_taken_on_private_refused_on_public`;
  `client_intent_id_that_differs_refused`; `posted_twice_202_then_200_one_job`;
  `second_post_never_replaces_the_stored_body`; `dead_row_then_first_post_at_the_next_generation`;
  `status_reason_while_queued_and_when_terminal_absent_otherwise`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::door` and `gateway::`; clippy.
- [ ] **Step 5: Mutants:** `simulation-before-the-fee-check`; `budget-unit-after-simulation`;
  `intent-id-from-the-client`; `second-post-replaces`; `reason-on-a-row-of-another-kind`.
- [ ] **Step 6: Commit** `pool-node SH-8: door A's pool intake (NODE-GW-0003)`.

### SH-9: the pool read route and the feed rows

**Files:** Create `N/pool/read.rs`; Modify `N/indexer.rs`, `N/abi.rs`; Test in those modules.

**Required properties** (indexer-feeds.md's pool section): **(job API)** `GET /v1/pool/{chain_key}/{token}/{view}`
under scope `read` for a token of the namespace's subset; the block pinned by `block_hash` or the head; one source
per logical read under a `read_id` the node never issues again; at most 64 open reads per namespace; the two `409`
answers; the node's RPC policy in full ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): a discovered node only
under the strict-majority option with at least three nodes); answers carry the view's named fields and the node
never unpacks storage; a view outside the pool's list is refused with zero upstream reads. **(feed)** the pool's
events are rows of the events feed, delivered only when final, each with its event's named fields. Which views and
events a pool has is its row.

- [ ] **Step 1: Write the failing tests:** the route's pins (a three-page read across a branch change refused
  `409`; the first page's upstream lost, `409 READ_SOURCE_LOST`); `second_page_served_only_from_the_first_pages_source`;
  `sixty_fifth_open_read_drops_the_oldest`; `discovered_node_refused_without_the_majority_option`;
  `unlisted_view_refused_zero_upstream_reads`; `event_row_only_when_final`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::read` and `indexer::`; clippy.
- [ ] **Step 5: Mutants:** `page-from-a-second-upstream`; `read-id-reissued`; `event-row-at-the-head`.
- [ ] **Step 6: Commit** `pool-node SH-9: the pool read route and feed rows`.

### SH-10: the job API's door for pool jobs

Every step is **(job API)**.

**Files:** as the job API's listener names them when it is built; Modify `N/pool/door.rs` so that both doors run
one intake; Test in `N/pool/`.

**Required properties:** a pool `call` row is taken from a namespace that holds `allow_call` (NODE-JOB-0009), by
the same checks as SH-8 without the door's fee-0 rule; the claim is inserted in the intake's step 8 after the
idempotency lookup, so an identical retry is answered first with its job and `uid` (NODE-JOB-0004); a cancel is
answered by the job's state ([the answers by state](../../node/job-api.md#pool-answers)); a hex form is
`HEX_ARGS_REFUSED`.

- [ ] **Step 1: Write the failing tests:** `pool_call_needs_allow_call`; `identical_retry_answered_before_the_claim`;
  `cancel_of_a_journaled_job_too_late_nothing_changed` with `…_of_a_queued_one_cancelled`.
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test pool::`; clippy.
- [ ] **Step 5: Mutants:** `claim-before-the-idempotency-lookup`; `cancel-changes-a-journaled-job`.
- [ ] **Step 6: Commit** `pool-node SH-10: pool jobs on the job API`.

### SH-11: what an operator sees

**Files:** Modify `N/admin.rs` (`render`, the readings), `N/pool/mod.rs`; Test there.

**Required properties** (PQP-0136, ZAP-0094, the part both hold): on the Prometheus endpoint, labelled by chain and
token and never by a nullifier, a deposit number, a label or a UA: pool jobs by state and waiting reason; claims
held; work units spent and jobs held back for the budget; journaled pool nonces awaiting settlement and the oldest
one's age. The two alerts' conditions can be computed from these and the chain's finality rule and
`stuck_after_secs` (no new setting). A log line of a pool job carries its `uid` and `intent_id` and never a proof
or a signature.

- [ ] **Step 1: Write the failing tests:** `pool_metrics_rendered_with_chain_and_token_labels_only`;
  `no_metric_label_holds_a_nullifier_or_a_ua` (a scan of the rendered text against the test's own job fields);
  `oldest_unsettled_nonce_age_moves_and_clears`; `log_line_of_a_pool_job_holds_no_proof_or_signature` (the captured
  log searched for the test's proof and signature bytes).
- [ ] **Steps 2–4:** red; implement; `../scripts/capped cargo test admin::` and `pool::`; clippy.
- [ ] **Step 5: Mutants:** `metric-labelled-by-nullifier`; `proof-in-a-log-line`.
- [ ] **Step 6: Commit** `pool-node SH-11: pool metrics and logs`.

## Part A — entry and the amendments

### Task 0: The entry gate and the inventory

**Who:** Opus (an inventory). **Files:** Create `scaas-node/runs/2026-12-09-zether-pool-node-entry.txt`.

- [ ] **Step 1:** record the merge SHA of L2 in `dev` (its Task 35 included) and the review that found it clean;
  without them, stop.
- [ ] **Step 2:** for each row of open point 1's table, record what `docs/node/` and the code hold at the entry
  commit, and the owner's ruling on that row; a tag with no ruling stays a wait.
- [ ] **Step 3:** G-lists at the entry commit: green, with every entry of ZAP-0084 in `selector_audit/` under its
  class. Record whether the node's both-ways tests already ask for a Zether pool row (the contract round moves the
  node rows its tests read); a row missing on the contract's side is reported to L2's round, not added here.
- [ ] **Step 4:** record which shared parts are in `dev` (the other round's commits `pool-node SH-<n>`), which file
  of `smartcontracts/vectors/zether-pool/` holds each typed digest of ZAP-0090's table, and the source of the
  tests' proofs and signatures.
- [ ] **Step 5:** the baseline: G-node with the filters `typed::`, `guard::`, `gateway::`, `store::`, the counts
  recorded. Commit `zether-pool node T0: the entry record`.

### Task 1: The amendments in `docs/node/` (ZAP-0088)

**Who:** Fable writes; a fresh Fable agent reviews; each P0–P2 is verified before it is fixed (ARCH-POS-0037).
**No node code is written before this task is committed and its review is clean,** and nothing is built from a part
an amendment replaces.

**Files:** Modify `D/job-api.md`, `D/gateway.md`, `D/indexer-feeds.md`, `D/store.md`, `D/ops.md`,
`D/threat-model.md`; the `docs/decisions/<ID>.md` entry of every rule amended; `docs/decisions.md` through
`scripts/decisions_split.py`.

| Rule of the spec | Amends | What is written |
|---|---|---|
| SH-D | as its table says | the text common to both pools, if the PQZ round has not written it |
| ZAP-0089 | NODE-GW-0005; NODE-JOB-0030 "Payment" | the Zether object of `pool_tokens`: `relayer` (the native id of the chain's `fee_recipient`, 32 zero bytes when it is unset), `fee_min` as `{withdraw, withdraw_hidden, deposit_hidden}` (controller call 302), `fee0_entries`; a withdraw's `relayer` and a hidden deposit's `t.beneficiaryUA` are that id; `GET /v1/info` gains `relayer`, `withdraw`, `withdraw_hidden` and `deposit_hidden`; the pins |
| ZAP-0090 | NODE-GW-0003; a note at [NODE-JOB-0013](../../node/job-api.md#NODE-JOB-0013) | the table of the six entries' digests; a withdraw's id does not cover its proof bytes; a second post never compared with the stored body; the pins |
| ZAP-0091 | `D/gateway.md`, the row of `GET /v1/intents/{intent_id}` | `reason`: `POOL_ROOT_STALE`, `POOL_WORK_BUDGET`, and the terminal errors |
| ZAP-0092 | `D/indexer-feeds.md`, its pool section | a Zether part: the route on a Zether pool token with ZAP-0066's ordered pages and root views; no mode check; the unkeyed scalars and the keyed views not served; the feed rows; the pins |
| ZAP-0093 | `D/store.md` §4, §6; NODE-JOB-0030; NODE-JOB-0037's status line | SH-D's rows; `pool_release_margin_blocks` is not read for a Zether pool job; the fee file's `functions` entries for the two withdraws and the hidden deposit |
| ZAP-0094 | `D/ops.md` §4, §8, §10 | SH-D's text; nothing of this pool's own |
| ZAP-0095 | `D/threat-model.md` §2 | beside SH-D's: a junk signed entry; the window passing a queued withdraw; another relayer taking the fee |
| ZAP-0120 | NODE-GW-0003 ("the node pre-checks no Zether signature", controller call 69) | a signed entry's `auth` checked at door A over the typed digest, as the token does, by the UA record cache's path, before any proof work: a cheap kind after the parse, no work unit and nothing simulated; any other kind at the budget step, the unit reserved (`QUOTA` when none is left, nothing simulated), the simulated registry check, then the intake simulation on that unit (`BAD_SIGNATURE`, zero sends); the pins (owner 2026-12-13; round-2 reread Z2-1) |

**Written on 2026-12-25** (each with the Change in its rule's `docs/decisions/` entry): ZAP-0090, ZAP-0091 and ZAP-0120
in `D/gateway.md` (NODE-GW-0003: [the id](../../node/gateway.md#pool-door-id),
[the status](../../node/gateway.md#pool-door-status), [the signed entries](../../node/gateway.md#pool-door-signed));
ZAP-0093 in `D/store.md`; ZAP-0094 in `D/ops.md`; ZAP-0095 in `D/threat-model.md`; SH-D as its note says. **Not
written:** ZAP-0089 (the announce object and `GET /v1/info`: the announce and the job API are rounds of their own, owner
2026-12-25; what the intake applies of it is [the payment table](../../node/job-api.md#pool-fee-rule)); ZAP-0092 (the
pool read route is a job API route and its rows are the events feed's: both rounds of their own). Step 4, the review,
is still owed.

`D/submit-lanes.md`: no rule of the spec's §3 to §6 amends it; the task checks that its two pool rules
(NODE-LANE-0004, NODE-LANE-0009) still agree with the amended job-api.md text ("a withdraw sent from any lane")
and changes nothing else. Every amended section keeps the status **SPECIFIED**; the BUILT tags are Task 14's.

- [ ] **Step 1: The failing checks** (a script of the task, not committed): no text of `D/` holds `pool_tokens`,
  `deposit_hidden` or the door-A id of a Zether entry; `D/indexer-feeds.md`'s pool section names no Zether view.
  Each is found missing today.
- [ ] **Step 2:** write the amendments, each with the Change in its rule's `docs/decisions/` entry; run
  `scripts/decisions_split.py`; every pin of ZAP-0089 … ZAP-0093 stands as a pin in the rule it amends.
- [ ] **Step 3:** the checks of Step 1 pass; G-docs.
- [ ] **Step 4:** the review by a fresh Fable agent (skill `scaas-review`; the report in
  `scratchpad/zether-pool-node-docs-review-<YYYYMMDD-HHMM>/`); verification; fixes; again until no P0–P2 is open.
- [ ] **Step 5: Commit** `docs(node): the Zether pool's amendments (ZAP-0088 … ZAP-0095, ZAP-0120)`.

Closes: ZAP-0088; the text of ZAP-0089 … ZAP-0095 and ZAP-0120.

## Part B — the frame

**SH-1** (the durable EVM door) and **SH-2** (the store migration) come here: as
[§ Shared parts](#shared-parts-one-binary) defines them, built once by whichever node round comes first.

### Task 2: The six wire rows and their bytes (NODE-JOB-0030 "Zether pool rows", "Bytes"; ZAP-0084)

**Files:** Create the Zether pool's file in `N/pool/`; Modify `N/typed.rs`, `N/guard.rs` only where G-lists asks;
Test in those modules and `T/e2e_zether_pool.rs`.

**Required properties:** one wire row per entry of NODE-JOB-0030's Zether table, each with its job kind and target,
its authorization, its proof fields, its block bound and its consumption read: the hidden deposit, the public
deposit, the two withdraws, the ragequit and the ASP root as direct `call` rows on the pool token, none carrying a
verdict; the exclusion only as the router's `ua_metatx` dispatch row `mtxZetherPoolExclude`, never a token row,
its `valid_until_block` NULL. The hidden deposit's block bound is the earlier of the entry's `validUntilBlock` and
`t.validUntilBlock`. Every call is built by the node from the entry's named fields, the signed entries' signature
passed as given and not checked. No row is on `mtxSelectors()` or `_uaAllowed`; none is batchable; none is on the
mesh. The rows equal the contract's table and `selector_audit/`, per kind, both directions.

- [ ] **Step 1: Write the failing tests:** `one_wire_row_per_zether_pool_entry` (the rule's table against the rows,
  both ways); `each_row_built_from_named_fields`; `hex_or_packed_form_refused` (`HEX_ARGS_REFUSED`, per row);
  `over_long_and_over_deep_body_refused_before_allocation` (per row); `exclusion_only_through_the_router`;
  `hidden_deposit_bound_is_the_earlier_of_the_two`; `no_row_carries_a_verdict_field`;
  `no_zether_pool_selector_on_mtx_selectors_or_ua_allowed`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `typed::`, `guard::`); G-lists.
- [ ] **Step 5:** each row simulated on a local chain: G-e2e (`--test e2e_zether_pool -- --ignored rows`).
- [ ] **Step 6: Mutants** (`ZPN_TASK=2`): `node-pool-row-missing` and `node-pool-row-extra`, each killed by the
  both-ways test (the spec's required mutant: the comparison fails when one side gains a row);
  `hex-form-accepted`; `exclude-as-a-token-row`; `hidden-deposit-bound-the-later`; `depth-bound-dropped`.
- [ ] **Step 7: Commit** `zether-pool node T2: the six wire rows (NODE-JOB-0030)`.

## Part C — jobs

**SH-3** (the pool job's core) and **SH-6** (the price of a pool entry) come here, built once by whichever node
round comes first. In a round that comes second, this plan's Task 3 and Task 4 run SH-3's and SH-6's tests with the
Zether rows.

### Task 3: Who is paid; any lane sends (NODE-JOB-0030 "Payment", its Zether sentence; ZAP-0089; ZAP-0084)

**Files:** Modify the Zether pool's file, `N/pool/fee.rs` (the Zether row of SH-6's table), `N/submit.rs`; Test
there.

**Required properties:** a withdraw is taken only when its `relayer` is the native id of this node's
`fee_recipient` (the address left-zero-padded to 32 bytes) and its `fee` is at or above its quote; a hidden deposit
only when its `t.beneficiaryUA` is that id and the transfer's inner fee is at or above its quote; otherwise
`POOL_FEE_BELOW_QUOTE`, zero sends. The public deposit, the ragequit and the ASP root pay nothing. A withdraw
leaves from any lane: no check compares `relayer` with a lane's address. With `fee_recipient` unset the payee is
32 zero bytes and only an entry whose minimum is `"0"` is taken (SH-6). The node checks neither the kind of the
beneficiary nor a Zether signature: the token and the simulation decide, but a signed entry's `auth` at door A
(ZAP-0120, Task 8).

- [ ] **Step 1: Write the failing tests:** NODE-JOB-0030's two Zether pins (a withdraw sent from a lane whose
  address is not `relayer` landing; the hidden deposit's `auth` refused by simulation when signed by another UA, a
  pin of the job API's path only: at door A ZAP-0120 checks it first, Task 8);
  ZAP-0089's pins for the intake (a withdraw naming the listed `relayer` at the minimum queued and sent from any
  lane; one naming another payee, or a fee below the rate, refused `POOL_FEE_BELOW_QUOTE`, zero sends; a hidden
  deposit naming the listed `relayer` as `t.beneficiaryUA` at the minimum queued; another beneficiary or a lower
  inner fee refused); `payee_compared_as_the_32_byte_native_id` (the address in its 20-byte form refused);
  `fee0_signed_rows_name_no_payee`; `unset_fee_recipient_takes_only_a_zero_minimum`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `submit::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=3`): `payee-is-a-lane-address`; `withdraw-held-for-its-relayers-lane`;
  `hidden-deposit-any-beneficiary-taken`; `inner-fee-not-compared`; `payee-compared-on-20-bytes`.
- [ ] **Step 6: Commit** `zether-pool node T3: payment, any lane`.

### Task 4: Admission, waiting and consumption on the Zether rows (NODE-JOB-0030, NODE-JOB-0031)

**Files:** Modify the Zether pool's file (the Zether rows of SH-3's table); Test there.

**Required properties:** a `first_spend` claim by the nullifier for a withdraw, a hidden-amount withdraw and a
ragequit, one class; the other rows claim nothing. Of NODE-JOB-0031's reasons only `POOL_ROOT_STALE` (for
`UnknownRoot` and `UnknownAspRoot`) and `POOL_WORK_BUDGET` arise. The consumption read of each row: the
depositor's `sendCounter` past `t.sendCounter`; `poolNonce(depositor)` past `nonce`; `poolNullifier(nf)`; the
pool's `aspSeq` at or past `seq`; the router op's nonce. A queued withdraw of a lane is ordered before that lane's
newer inserts (ZAP-0060); a root that left the window is `POOL_ROOT_STALE`, never `dead` by itself.

- [ ] **Step 1: Write the failing tests:** `withdraw_and_ragequit_of_one_nullifier_one_live` beside
  `…_after_the_first_is_terminal`; `public_deposit_claims_nothing`; one consumption test per row, each beside a
  control whose record is not yet written; `asp_root_consumed_at_a_later_seq_too`;
  `queued_withdraw_ordered_before_the_lanes_newer_inserts`; `root_out_of_the_window_waits`;
  `no_other_waiting_reason_arises` (every Zether row driven through SH-3's reasons).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=4`): `ragequit-claims-another-class`; `asp-root-consumed-only-at-an-equal-seq`;
  `send-counter-read-at-equal`; `withdraw-ordered-after-newer-inserts`.
- [ ] **Step 6: Commit** `zether-pool node T4: admission, waiting, consumption`.

## Part D — settlement

**SH-4** (the settlement) and **SH-5** (recovery) come here, built once by whichever node round comes first.

### Task 5: The settlement's pins on the Zether rows (NODE-JOB-0030, settlement)

**Files:** Test in `N/pool/` and `T/e2e_zether_pool.rs`; Modify `N/pool/settle.rs` only where a pin asks.

**Required properties:** the settlement rule holds for each Zether row: a journaled withdraw, hidden deposit,
public deposit, ragequit and ASP root change state only when their outer nonce is final; the claim of a withdraw
or a ragequit is released when the job is terminal.

- [ ] **Step 1: Write the failing tests:** the settlement's pins that name no verdict (the spec's §7 item 5), run
  on a withdraw and on a hidden deposit, each negative beside its positive control: a receipt at the head reorged
  out; a gap-filler final with the nullifier unspent and the bounds live, `queued`; with the nullifier spent by
  another sender's transaction, `consumed`; past the block bound, `dead` with `POOL_REPROVE`; a withdraw whose
  association root is evicted while journaled, at settlement `queued` under `POOL_ROOT_STALE`; two public deposits
  of one depositor at consecutive nonces, the second's replacement deferred.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::settle`).
- [ ] **Step 5:** G-e2e (`--test e2e_zether_pool -- --ignored settle`): a withdraw reorged before finality; a stuck
  withdraw ended by its gap-filler.
- [ ] **Step 6: Mutants** (`ZPN_TASK=5`): `settle-at-the-head` run again on these pins (the spec's required
  mutant); `claim-released-at-the-head`.
- [ ] **Step 7: Commit** `zether-pool node T5: the settlement on the Zether rows`.

## Part E — the door of a wallet

**SH-7** (the announce's `pool_tokens`) and **SH-8** (door A's pool intake and the status's `reason`) come here,
built once by whichever node round comes first.

### Task 6: The announce names what a wallet must bind (ZAP-0089)

**Files:** Modify `N/gateway.rs`, the Zether pool's file; Test there.

**In the pool round** (owner 2026-12-25, open point 1 closed): every step that serves or reads `GET /v1/gateway` is
**(announce)** and waits for that route's own round, with SH-7. Built now, through SH-6 and SH-8 with this pool's
row: the minimum of each priced entry and the intake's answer to it (the "refused" and "queued" halves of the tests
below, and the fee-rule table of [NODE-JOB-0030](../../node/job-api.md#pool-fee-rule)); the "announced" and "listed"
halves stay open.

**Required properties:** the Zether object of `pool_tokens` carries `design` `"zether"`, `relayer` as a `bytes32`
(the native id of the chain's `fee_recipient`; 32 zero bytes when it is unset), `fee_min` as
`{withdraw, withdraw_hidden, deposit_hidden}` in decimal strings (controller call 302, the note below), and
`fee0_entries` (the public deposit, the ragequit, the ASP root, where this gateway takes them). **(job API)**
`GET /v1/info` gains `relayer`, `withdraw`, `withdraw_hidden` and `deposit_hidden`, from the same source.

**Added (spec fix of 2026-12-14, controller call 302; the Codex full read, B-21).** ZAP-0089: `fee_min` is `{withdraw, withdraw_hidden, deposit_hidden}`,
one named minimum per priced entry, and `GET /v1/info` gains `withdraw_hidden` too. Test:
`fee_min_names_each_withdraw_entry` (the two withdraws priced apart at 2 and 5: both announced; a hidden-amount
withdraw at 2 refused `POOL_FEE_BELOW_QUOTE`, at 5 queued; a public-amount one at 2 queued). Mutant:
`announce-one-withdraw-minimum`, killed by it.

- [ ] **Step 1: Write the failing tests:** ZAP-0089's announce pin (a pool token listed with every field, `relayer`
  equal to the chain's `fee_recipient` left-zero-padded); `relayer_is_32_zero_bytes_when_fee_recipient_is_unset`;
  `fee_min_follows_the_fee_file`; `no_lane_address_in_the_zether_object`.
- [ ] **Steps 2–4:** red; implement; G-node (`gateway::`, `pool::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=6`): `relayer-announced-as-a-lane`; `relayer-right-padded`;
  `withdraw-and-deposit-hidden-swapped`.
- [ ] **Step 6: Commit** `zether-pool node T6: the announce (ZAP-0089)`.

### Task 7: The identity of a door-A pool job (ZAP-0090)

**Files:** Modify the Zether pool's file, `N/pool/door.rs`; Test there.

**Required properties:** ZAP-0090's table: for the two withdraws the EIP-712 digest of the context struct, all 32
bytes, before the reduction that makes `ctx`; for the four signed entries the typed digest their `auth` signs; in
the token's domain; computed by the node from the named fields. A withdraw's id does not cover its proof bytes.
Each digest equals the pool vectors' row for the same fields.

- [ ] **Step 1: Write the failing tests:** ZAP-0090's pins: one withdraw posted twice, `202` then `200` with one
  job; a second proof of the same nullifier against a newer root, another id, refused
  `POOL_NOT_ADMITTED: pending` while the first is live; a client `intent_id` that differs refused; each of the six
  digests equal to its row of `smartcontracts/vectors/zether-pool/`; `withdraw_id_is_the_unreduced_digest`;
  `same_withdraw_fields_other_proof_bytes_same_id_stored_body_kept`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=7`): `id-is-the-reduced-ctx`; `id-in-another-domain`;
  `id-of-a-withdraw-covers-the-proof`; `id-from-the-client`.
- [ ] **Step 6: Commit** `zether-pool node T7: the door-A identity (ZAP-0090)`.

### Task 8: The Zether entries at door A and the status (NODE-GW-0003; ZAP-0091)

**Files:** Modify `N/pool/door.rs`, `N/gateway.rs`; Test there.

**Required properties:** `POST /v1/op` takes, on a Zether pool token, the two withdraws and the four signed
entries as `call` jobs in `~gateway` through SH-8's intake with the Zether rows of Tasks 2, 3 and 7: the hidden
deposit as a paying entry, the public deposit, the ragequit and the ASP root under NODE-GW-0001's fee-0 rule. The
exclusion is not taken at the door (a job of a namespace). A signed entry's `auth` is checked over the typed digest as the token does, by the UA record cache's path
([ZAP-0120](../specs/2026-12-08-zether-anonymity-node.md#ZAP-0120), owner 2026-12-13, restated after the round-2
reread, Z2-1): a cheap kind right after its named fields are parsed and bounded, with no work unit reserved and
nothing simulated; any other kind (every PQ kind, `msig`, ERC-1271) at SH-8's budget step, after the payment, fee-0
and admission checks: the unit reserved (none left: `QUOTA`, nothing simulated), the simulated registry check, then
the intake simulation on that same unit. A wrong one is `BAD_SIGNATURE`, zero sends, no intake simulation; a correctly
signed junk entry is refused by the intake simulation, at one unit of the work budget. `GET /v1/intents/{intent_id}`
answers `reason`: `POOL_ROOT_STALE` or `POOL_WORK_BUDGET` while queued, `POOL_REPROVE` or a contract error by name
when terminal. S3's send step posts a relayer-bound entry to its relayer only and a fee-0 signed entry to every
gateway a wallet chose: the same signed bytes at two gateways end as one landing and one `consumed`.

- [ ] **Step 1: Write the failing tests:** NODE-GW-0003's Zether pin (a withdraw whose `relayer` is this node's fee
  recipient queued and one naming another refused); ZAP-0091's pin (a queued withdraw under `POOL_ROOT_STALE` read
  with that reason; a `dead` one with `POOL_REPROVE`); `junk_signed_entry_refused_by_simulation_one_unit` (correctly signed); ZAP-0120's pins (each of the four
  signed entries with a wrong `auth` on a cheap-kind UA refused `BAD_SIGNATURE` with no work unit spent and no
  simulated call, the same entry correctly signed queued as the control;
  `wrong_auth_on_mldsa65_ua_costs_one_unit` (`BAD_SIGNATURE`, one unit spent);
  `wrong_auth_on_mldsa65_ua_at_budget_0_is_quota` (`QUOTA`, nothing simulated);
  `correct_auth_on_mldsa65_ua_queued_at_one_unit` (queued, exactly one unit spent));
  `fee0_signed_entry_taken_on_private_refused_on_public`; `exclusion_not_taken_at_the_door`;
  `same_public_deposit_at_two_nodes_one_lands_one_consumed`;
  `signed_entry_reposted_after_dead_is_a_first_post` (a public deposit whose job ended `dead` before its block
  bound, its UA nonce unused, posted again with the same fields: the same `intent_id`, inserted at the next origin
  generation and sent; posted while its row is live, `200` and one job, the control; fix re-read 7, Z-R34).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::door`, `gateway::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=8`): `fee0-entry-on-public-taken-without-a-policy`;
  `exclusion-taken-at-the-door`; `reason-absent-on-a-terminal-row`; `consumed-reported-dead`;
  `signed-entry-simulated-before-its-auth` (ZAP-0120); `non-cheap-auth-check-takes-no-unit` (ZAP-0120);
  `dead-signed-row-answered-200` (ZAP-0090).
- [ ] **Step 6: Commit** `zether-pool node T8: the Zether entries at door A (ZAP-0091, ZAP-0120)`.

## Part F — reads, the job API, operations

**SH-9** (the pool read route and the feed rows), **SH-10** (the job API's door for pool jobs) and **SH-11** (what
an operator sees) come here, built once by whichever node round comes first.

### Task 9: The Zether pool's views and events through the node (ZAP-0092)

**Files:** Modify `N/pool/read.rs` (the Zether row of SH-9's table), `N/indexer.rs`, `N/abi.rs`; Test there.

**Required properties:** ZAP-0092's five bullets: the route on a Zether pool token with the ordered pages
`poolLeaves`, `poolDeposits`, `poolSpends`, `poolDeliveries` (`count ≤ 100`) and the root views `poolRoots`,
`poolAssocRoots`, `poolAspRoots`, **(job API)**; no mode check by the node: for a view of the other mode it passes
on what the token answers; the unkeyed scalars and the keyed views (`poolNullifier`, `poolDeposit`, `poolNonce`,
`poolAuditorLink`, `poolCredit`) not served; answers with the named fields ZAP-0066 returns, storage never
unpacked; the pool's events as feed rows, only when final, **(feed)**. The events' decoding and its tests carry no
tag.

- [ ] **Step 1: Write the failing tests:** ZAP-0092's pins (the route's pins on a Zether pool token; `poolAspRoots`
  on a `CHAIN_DERIVED` token answered with what the token answers, the node adding no check; `poolNullifier` asked
  on the route refused, zero upstream reads); `every_zether_pool_event_decoded_to_named_fields` (against the
  contract's ABI, both ways); `nullifier_record_answered_as_kind_change_index_amount_fee`;
  `unkeyed_scalar_not_served`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::read`, `indexer::`, `abi::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=9`): `keyed-view-served`; `mode-checked-by-the-node`; `event-field-renamed`.
- [ ] **Step 6: Commit** `zether-pool node T9: views and events (ZAP-0092)`.

### Task 10: The Zether rows on the job API

Every step is **(job API)**.

**Required properties:** each `call` row of Task 2 taken from a namespace through SH-10; the exclusion as a
`ua_metatx` job on the chain's `GovernanceRouter` from a namespace with the grant; `GET /v1/info` as Task 6
states. The four signed entries reach door A too (Task 8, ZAP-0120: their `auth` checked there before any proof
work); ZAP-0120 changes nothing of their rows here.

- [ ] **Step 1: tests:** one job per row accepted from a namespace with `allow_call` and refused without it;
  `exclusion_through_the_router_from_a_namespace`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=10`): `pool-call-without-allow-call-taken`.
- [ ] **Step 6: Commit** `zether-pool node T10: the Zether rows on the job API`.

### Task 11: The Zether pool's settings (ZAP-0093, ZAP-0094)

**Files:** Modify `scaas-node/node.example.toml`, `scaas-node/node.fee.example.toml`; Test in `N/config.rs`,
`N/pool/`.

**Required properties:** ZAP-0093's table read at the places it names (SH-2, SH-6); a Zether pool job reads no
`pool_release_margin_blocks`, and a chain that serves only Zether pool tokens starts without it; the fee example
shows the `functions` entries of the two withdraws and the hidden deposit, keyed by their canonical signatures as
NODE-JOB-0037 checks them at load. ZAP-0094 is SH-11's in full.

- [ ] **Step 1: tests:** `chain_with_only_a_zether_pool_token_needs_no_release_margin`;
  `fee_example_loads_and_its_pool_functions_resolve`; ZAP-0093's pin, run with the Zether withdraw (SH-6's test
  with this pool's row).
- [ ] **Steps 2–4:** red; implement; G-node (`config::`, `pool::`).
- [ ] **Step 5: Mutants** (`ZPN_TASK=11`): `zether-job-waits-for-the-release-margin`.
- [ ] **Step 6: Commit** `zether-pool node T11: settings (ZAP-0093)`.

## Part G — the runs, the docs, the round end

### Task 12: The local end-to-end (what CI does not run)

**Files:** Modify `T/e2e_zether_pool.rs` (ignored tests); Create
`scaas-node/runs/<date>-zether-pool-node-e2e-summary.txt`.

**Waits for:** every task above that carries no open tag; L2's Task 31 (the deploy and link scripts); the proofs'
source (Prerequisites).

**Required properties** (the spec's §7 item 9), on anvil, each run ended on its chain fact and through
`GET /v1/intents/{intent_id}`: a hidden deposit, a public deposit, a withdraw on each leg, a hidden-amount
withdraw, a ragequit, an ASP root, through door A; **(job API)** the same through the job API and an exclusion
through the router; a relayer failover: the first gateway refusing, the second build of the withdraw (bound to the
second node's `relayer`) landing at the second node. The token is created by a job with `conf.zetherPool` set (the
built row of `typed.rs`).

- [ ] **Step 1:** write the ignored tests; the runner prints a short line per run (start, ok N/M, FAIL), full
  output in a git-ignored log.
- [ ] **Step 2:** run them alone: G-e2e, 6 GB, no other heavy job beside it; ask the owner before the run if other
  sessions are busy. No timing is read from the run.
- [ ] **Step 3:** record `step | commit | rc | counts`; commit `zether-pool node T12: local e2e`.

### Task 13: L4's door steps against the built node

**Waits for:** L4 merged; this round's Tasks 6 … 8. If L4 lands after this round, L4's own round runs these steps
(the L4 plan's controller call 7) and this task records only that.

From `clients/scaas-sdk`, against a local node of this branch in place of the fake gateway:

| L4 task | What runs | What it shows here |
|---|---|---|
| 18 | its tests of the announce, the post and the status, with the node answering | ZAP-0089 … ZAP-0091 from the wallet's side; the `intent_id` the SDK computes equals the node's |
| 21 | the hidden deposit with the announced `relayer` as `t.beneficiaryUA` | CTR-ZTH-0005's Change; the entry charged like a withdraw |
| 28 | another relayer after a refusal | the failover of Task 12 from the wallet's side |
| 34 | the local end-to-end's gateway path (in place of its self-relay) | the spec's §7 item 9 |

- [ ] **Step 1:** run each; a difference between the fake gateway's answer and the node's is a finding: report
  which side departs from `docs/node/`, fix nothing in the SDK here.
- [ ] **Step 2:** record `step | commit | rc | counts`; commit `zether-pool node T13: L4's door steps`.

### Task 14: Docs and status tags

**Who:** Fable for any text beyond a tag. **Files:** `D/*.md`, `docs/decisions/`, the spec's status line,
`docs/superpowers/specs/README.md`, `scaas-node/README.md`, `TODO.md` and `COMPLETED.md` with the commit that
closes the round.

- [ ] **Step 1:** each amended section whose code and tests exist becomes **BUILT**, UNAUDITED, with its commit;
  each section whose steps still wait keeps **SPECIFIED** and names the wait; the job-shape table of `D/ops.md`
  gains the operators' note for every new or changed job shape.
- [ ] **Step 2:** G-docs; commit `docs(node): the Zether pool's node round, status tags`.

### Task 15: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** G-fmt over every language; every mutant record present and without a survivor.
- [ ] **Step 2: The review** (skill `scaas-review`, every dimension of [docs/review.md](../../review.md)): one area
  for the node, a cross-layer area (contract, node, SDK: the rows, the digests, the announce, the payee), a
  cryptography area (the typed digests and what the node leaves to the token) and an adversarial area; a fresh
  Fable agent, then Codex for the cryptography area; each P0–P2 verified before it is fixed; again until none is
  open.
- [ ] **Step 3: The matrix on CI,** on the final tree: `gh workflow run ci.yml --ref zether-pool-node -f
  full=ci-full` (the whole node suite runs there: it needs 6 GB alone and is not run beside other jobs on the
  machine). The machine runs only what CI does not: Task 12's runs and SH-4's and SH-5's e2e, again on the final
  tree.
- [ ] **Step 4:** the secret scan of the outgoing diff, read; then stop: push and merge are the owner's.

## Execution notes

- **Order.** Task 0, then Task 1 and its review. Then SH-2, then SH-1 (the door's rows need SH-2's schema). Task 2 after
  SH-1. SH-3 → SH-6 → Task 3 → Task 4. SH-4 → SH-5 → Task 5. SH-8 → Task 7 → Task 8 (SH-7 and the announce half of Task 6 wait for the announce's own
  round, owner 2026-12-25; SH-8 does not wait for them). SH-9 → Task 9;
  SH-10 → Task 10; SH-11 → Task 11. Part G last.
- **In parallel** (one worktree each, or `git commit --only` in one): SH-2 first, then SH-1; {SH-4 → SH-5} beside
  {SH-6 → Task 3} once SH-3 is in; {SH-9, Task 9} and {SH-11, Task 11} beside Part E. Two tasks that edit
  `N/gateway.rs`, `N/submit.rs` or `N/store/sqlite.rs` do not run in parallel.
- **One capped slot per work tree.** The whole node suite is CI's.
- A task that finds a rule it cannot follow as stated stops and adds it to the open points; it does not choose.
  A task that needs a change in a contract, `ua-rs` or the SDK stops likewise.
- **A change of an entry, a typed struct or a view by the contract spec's pending Codex pass** (the spec's §8
  item 5) moves Task 2's rows and Task 7's digests.

## Out of scope, with the reason

| What | Why |
|---|---|
| verdicts, a verifier service, dependent jobs, scoped-key checks, the attachment route | the PQZ pool's; every Zether proof is verified on chain |
| a lane binding of `relayer` | ZAP-0084: `relayer` is the fee's payee only |
| the private submission of an exclusion | PLANNED (ZAP-0058); the spec's §8 item 4 |
| the keyed views through the node | ZAP-0092, owner 2026-12-08 |
| a mesh path for a pool job | NODE-JOB-0030: never on the mesh |
| the other chain families | the pool is an EVM token property today; a family's node rows come with that family's pool round |
| gas or timing calibration | the owner's runs |

## The spec's own open items (listed, not decided)

- §8 item 4: the private submission of an exclusion stays PLANNED; not in this round unless the owner puts it there.
- §8 item 5: the contract spec's Codex pass is pending; a change there moves the rows of the spec's §2 and
  ZAP-0090's digests. What a root view answers on a token of the other mode is the contract spec's to state
  (ZAP-0066) and it does not say yet; Task 9's test asserts only that the node passes on the token's answer.

## Open points for the owner

1. **Closed (owner 2026-12-25): reading (a), with the durable EVM door inside the round.** Of the parts in the table
   below the pool round builds the first row only, as SH-1, from [NODE-GW-0011](../../node/gateway.md#NODE-GW-0011).
   The job API, `GET /v1/gateway`, the admin API, the PostgreSQL and MySQL backends, sponsor policies and the events
   feed are each a round of their own: the steps tagged with them are not built here, the pool round closes without
   them, and the specs' tests that need them stay open until then ([§ Step tags](#shared-parts-one-binary)). The
   point as it stood: **The node parts the pool rules rest on that are SPECIFIED and not built** (PQP-0127 and
   ZAP-0088; each spec's "Build when" and §7). The same table in both node plans:

   | Part of the node | `docs/node/` today | The code on 2026-12-09 | What rests on it here | Tag |
   |---|---|---|---|---|
   | the durable EVM door | [gateway.md](../../node/gateway.md#NODE-GW-0003)'s Transitional note: SPECIFIED | `POST /v1/op` and `POST /v1/ua-metatx` feed an in-memory queue (`scaas-node/src/gateway.rs`, `enqueue`); only `POST /v1/ops` writes `~gateway` rows | SH-1, and through it every job at door A | none: SH-1 |
   | the job API: its listener, namespaces and keys, the intake's steps, the lease, the cancel, `GET /v1/info` | [job-api.md](../../node/job-api.md): SPECIFIED, "the built path is the legacy pull adapter" | `[api]` is read and checked; no listener | SH-9, SH-10, the cancel of SH-4, every test "through the job API" | (job API) |
   | `GET /v1/gateway` | gateway.md's status line: SPECIFIED | no route | SH-7 | (announce) |
   | the admin API | [README.md](../../node/README.md#roles): SPECIFIED | health, readiness and metrics only | "validated … by the admin route" (PQP-0135, ZAP-0093) | (admin API) |
   | the PostgreSQL and MySQL backends | [store.md](../../node/store.md#backends) | `scaas-node/src/store/sqlite.rs` only | each spec's §7 store item, "on SQLite, PostgreSQL and MySQL" | (backends) |
   | sponsor policies | [NODE-GW-0003](../../node/gateway.md#NODE-GW-0003): "not built" | none | a fee-0 pool entry taken on a `public` chain | (sponsor) |
   | the events feed | README.md's roles: the feed SPECIFIED | the indexer writes to the legacy client sink | the pool's feed rows | (feed) |

   Reading (a): each part is a round of its own, ahead of the steps that carry its tag; those steps wait, the pool
   round closes without them, and the specs' tests that need them stay open until then. Reading (b): the pool round
   builds each part as far as its tagged steps use it, Fable first writing into `docs/node/` what the part's text
   lacks. For the first row the specs say both: "Build when … the durable EVM door is built" names it a prerequisite,
   and §7 lists it as an item of the round's build order "that is `docs/node/`'s to specify"; this plan has it as
   SH-1.
2. **Closed (owner 2026-12-25): reading (b).** The entry is taken at fee 0 under the fee-0 rule, and only a fee in
   that token is refused (`POOL_FEE_NOT_TAKEN`); on a `public` chain a fee-0 entry stays refused until sponsor
   policies exist (NODE-GW-0003). The refusal for an unset `fee_recipient` stays `POOL_FEE_BELOW_QUOTE`: a different
   case, a rule that charges where nothing can be paid, so there a fee of 0 is refused too. The rule is
   [NODE-JOB-0030's table](../../node/job-api.md#pool-fee-rule); the specs carry it as Changes of PQP-0128, PQP-0135,
   ZAP-0089 and ZAP-0093; SH-6 builds the intake's answer and SH-8 the fee-0 rule. The point as it stood: **A pool
   entry whose fee rule is no fee token** (PQP-0128 and ZAP-0089: "no minimum: none is announced for it";
   [NODE-JOB-0037](../../node/job-api.md#NODE-JOB-0037), whose enforcement of `enabled` is PLANNED). Reading (a): the
   intake does not take the entry as a paying job and refuses it `POOL_FEE_BELOW_QUOTE`, as PQP-0135 and ZAP-0093
   state it for an unset `fee_recipient`. Reading (b): the entry is taken at fee 0 under the fee-0 rule, and only a
   fee in that token is refused. SH-6 and SH-7 build "no minimum announced" and wait for this before they build the
   intake's answer.
## Appendix: every rule of the node spec, and its task

| Rule | Task | Note |
|---|---|---|
| ZAP-0088 | 1 | the amendments first; nothing built from a replaced part |
| §2, wire rows | 2 | six rows; the exclusion through the router |
| §2, named fields, the two bounds, admission, work budget, simulation (NODE-JOB-0030) | SH-3, 2, 4 | |
| §2, payment | SH-6, 3 | amended by ZAP-0089 |
| §2, settlement | SH-4, 5 | |
| §2, waiting, `POOL_REPROVE`, consumption (NODE-JOB-0031) | SH-3, 4 | |
| §2, the gateway door (NODE-GW-0003, NODE-GW-0005) | SH-1, SH-7, SH-8, 6 … 8 | |
| §2, lanes (NODE-LANE-0004, NODE-LANE-0009) | SH-4, 3 | a withdraw from any lane |
| §2, recovery (RB-04, NODE-RUN-0003) | SH-5 | |
| §2, the token's configuration in a create job | — | BUILT; read by Task 12 |
| §2, "Not in this pool" | — | out of scope |
| ZAP-0089 | SH-7, 3, 6 | |
| ZAP-0090 | SH-8, 7 | |
| ZAP-0091 | SH-8, 8 | |
| ZAP-0092 | SH-9, 9 | (job API), (feed) |
| ZAP-0093 | SH-2, SH-6, 11 | |
| ZAP-0094 | SH-11 | |
| ZAP-0095 | 1 | the rows into `threat-model.md`; each control built by the task of its rule |
| ZAP-0120 | 1, 8, 10 | owner 2026-12-13 |
| §7 items 1 … 9 | 1; 2; SH-2; SH-3, 4; SH-4, 5; SH-1; SH-8, 6 … 8, SH-9, 9; SH-11, 11; 12 | in the spec's order |
| §8 item 6, CTR-ZTH-0005's Change of 2026-12-08 | 3, 6, 13 | the node's `relayer` = `t.beneficiaryUA` = the native id of `fee_recipient` |
