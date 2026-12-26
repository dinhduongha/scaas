# PQZ anonymity, the node (a side service) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-09). The spec is SPECIFIED; of what it names only the token's configuration
in a create job is built. Everything cryptographic this plan touches is **UNAUDITED** until an AI audit round covers
it at its commit ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). PQZ ≠ Zether: this is the PQZ pool's node
round; the Zether pool's node round has its own plan,
[2026-12-09-zether-anonymity-node.md](2026-12-09-zether-anonymity-node.md), and the two share only the parts named
in [§ Shared parts](#shared-parts-one-binary).

**Goal:** build, in `scaas-node`, what `docs/node/` states for a PQZ pool job and what the node spec adds or amends:
first the amendments in `docs/node/` (PQP-0127), then one wire row per entry of PQP-0124 built from named fields,
the store's pool tables, admission, waiting and consumption, the settlement of a journaled job, dependent groups and
the scoped-key checks, the verdicts against the lean verifier service (PQP-0132 … PQP-0134), the door of a wallet
(PQP-0128 … PQP-0131), the pool read route and feed rows, the settings and what an operator sees (PQP-0135,
PQP-0136), and the local end-to-end runs.

**What it does not build:** no contract file (L2), no `ua-rs` or SDK file (L3, L4), nothing of the verifier service
(its own round; the node is its client, [ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)), nothing of the Zether
pool's rows, no decryption of anything ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)), no check of what the
token enforces (owner 2026-12-01), no mesh path for a pool job, the withheld exclusion (PLANNED, the spec's §8
item 5).

**Architecture:** a new module `scaas-node/src/pool/` beside the code it uses: the typed rows and the bounded
decodes of `src/typed.rs`, the per-kind rules of `src/guard.rs` and its `selector_audit()` reader, the store's
`Backend` (`src/store/`), the gateway (`src/gateway.rs`: `post_op`, `get_intent`, the `~gateway` origin key), the
lanes (`src/submit.rs`, `src/nonce.rs`, `src/finality.rs`, `src/external_pull.rs`'s `OwnQueue`), the verifier client
the twelve debits use today (`src/pqz.rs`), the configuration and the fee file (`src/config.rs`), the metrics
(`src/admin.rs`), the indexer (`src/indexer.rs`, `src/abi.rs`). Reuse comes first: a task that can call what is
there adds no second copy.

**Tech stack:** Rust 1.100.1, alloy 2.6, sqlx (SQLite); Foundry 1.9.0 and anvil for the local runs on an `OFFCHAIN`
token; a local Nethermind copy with the PQZ plugin for the runs on a `PRECOMPILE` token (the one L4's Task 36 uses);
Python 3 stdlib (the mutant runner).

**Spec (the authority):** [the PQZ pool's node spec](../specs/2026-12-08-pqz-anonymity-node.md), revision 4, final
(PQP-0127 … PQP-0137). Read with it: `docs/node/` as merged ([job-api.md §5.4](../../node/job-api.md#pool-jobs),
[gateway.md](../../node/gateway.md), [store.md](../../node/store.md), [submit-lanes.md](../../node/submit-lanes.md),
[indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows), [ops.md](../../node/ops.md),
[runbooks.md](../../node/runbooks.md), [threat-model.md](../../node/threat-model.md)); the
[contract spec](../specs/2026-11-30-pqz-anonymity-contract.md) (PQP-0124, PQP-0042, the errors) and its plan
[2026-12-05-pqz-anonymity-l2.md](2026-12-05-pqz-anonymity-l2.md); the [SDK spec](../specs/2026-11-30-pqz-anonymity-sdk.md)
(PQP-0091, PQP-0093, PQP-0116, PQP-0117) and its plan [2026-12-09-pqz-anonymity-l4.md](2026-12-09-pqz-anonymity-l4.md)
for the wallet's side of each door; the [verifier service](../specs/2026-11-30-pqz-verifier-service.md) for the wire
the node calls (VS-0001, VS-0002, VS-0020, VS-0032, VS-0034, VS-0036), by name, never restated; the
[verdict wire fixture](../specs/2026-12-08-verdict-wire-fixture.md) (S5: VWF-0009, VWF-0010); the
[operation lifecycle](../specs/2026-12-08-confidential-op-lifecycle.md) (S3) for what a wallet does at its send
step. The specs are not reopened here: a task cites a rule by id and does not restate it. Where a spec is silent or
contradicts another text the plan lists the point ([§ Open points for the owner](#open-points-for-the-owner)) and
decides nothing.

**Rulings applied (owner 2026-12-09):** ruling 1, no layer starts before the one below is merged and reviewed
clean: this round starts when L2 is; ruling 14, the `OFFCHAIN` and verifier parts wait for the verifier-service
round, the `PRECOMPILE` parts do not: [Part F](#part-f--verdicts-waits-for-the-verifier-service-round) waits;
ruling 15, the SDK reads the relayer and the fee from the gateway's announce (PQP-0128): Task 9 serves them.

**Branch:** `pqz-pool-node`, its own worktree from `dev` once L2 is in it (`scripts/vendor.sh link <main checkout>
core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only -- <paths>` after
`git diff --cached --name-only`, the session's attribution lines, no `Signed-off-by`. No push, no merge: the owner
says so.

## Prerequisites: what the round waits for

The spec's "Build when": the pool's contract layer merged and reviewed clean, and the durable EVM door built. State
on 2026-12-09: the L2 plan's tasks are being built on `pqz-pool-l2`; L3 and L4 have plans and no task started; the
verifier service has a spec and no plan. **No task starts before L2 is merged into `dev` and reviewed clean**
(ruling 1).

### From L2 (the [L2 plan](2026-12-05-pqz-anonymity-l2.md), by its task numbers)

| L2 output | L2 task | Read here by |
|---|---|---|
| the router's `mtxPqzPoolExclude` and its `gov_router` row in `typed.rs` (BUILT, in `dev`) | 2 | 2 |
| `conf.pqzPool` in `mtxCreateToken` (BUILT, in `dev`) | 3 | 22 |
| the payment KEM record's registry rows (BUILT, in `dev`) | 25 | — |
| the typed structs and `ctx`; the two verification paths | 8, 9 | 2, 13 |
| the entries: step 1, step 2, the public deposit, the withdraw, the hidden withdraw, the two-step withdraw, the link, the ragequit, the exclusion, the ASP root, each with its errors by name | 10 … 19 | 2 … 11, 22 |
| the views, the ordered pages, the events | 21 | 2, 5, 6, 19 |
| the relay table; `selector_audit/` and the node rows its both-ways tests read (`typed.rs` `TYPED` / `PLAIN`, `guard.rs`) | 22 | 0, 2 |
| the `OFFCHAIN` token and the opening token, every entry | 24 | Part F, 22 |
| the gas pins and rows | 26 | 4, 15 |
| the deploy scripts (the local runs' token) | 27 | 22 |
| L2 merged into `dev` and reviewed clean | 28 | every task |

### From the verifier-service round and S5

The lean service (`POST /v1/pqz-verify`, `GET /v1/pqz-verify/{requestId}`, the store interface) is SPECIFIED and has
no plan; `smartcontracts/vectors/pqz/verdict_wire.json` (VWF-0001) is generated from the service's own code
(VWF-0004) and does not exist yet. Part F waits for both. Today's `POST /v1/pqz-verdict` path of the twelve debits
(`scaas-node/src/pqz.rs`, BUILT) is not changed by this plan and no pool entry is fetched there (PQP-0132).

### The node parts that are SPECIFIED and not built

[Open point 1](#open-points-for-the-owner) lists them with the tag each carries in this plan.

### Proofs the tests need

A test that lands an entry, or whose simulation must pass, needs a real proof bound to the test chain, the test
token and, for a relayer-bound entry, the test lane's address. The node makes no proof. Task 0 records the source
that exists at the entry: L3's `ua-rs` calls (when L3 is merged), or rows the contract round's generator writes for
the node's fixed test lane. With neither, the steps that land an entry wait for L3; the refusal tests (a junk
proof refused by name) do not wait.

### L4 and this round

L4 builds its client against the SDK's fake gateway (`clients/scaas-sdk/tests/common/fake_http.rs`; the L4 plan's
controller call 10) and marks **(door)** every step that needs a built node. The round that lands second runs
those steps: [Task 23](#task-23-l4s-door-steps-against-the-built-node) lists them.

**Entry.** Task 0's first step records the merge SHA of L2 in `dev` and its clean review; without them the plan
does not start.

## Global Constraints

- AGENTS.md in full; "Node", "Security", "Machine" and "Verify" above all.
- Heavy commands (`cargo`, `forge`, `anvil`) through `scripts/capped`, foreground, never inside `timeout`; no
  background shell, no `sleep` loop, no `anvil` left running; Docker (the Nethermind copy) capped with `--memory`.
- **No timing by an agent.** No gas or time is calibrated by a task of this plan; a pin asserts a figure a spec
  gives.
- **The contract is the authority; the node pre-checks nothing the token enforces** (owner 2026-12-01). A task that
  finds itself writing a check the token already makes stops. The only refusals of the node's own are the ones
  `docs/node/` and the spec name.
- **No decryption oracle** (ARCH-POS-0013; [NODE-GEN-0001](../../node/README.md#NODE-GEN-0001)): the node holds no key
  that opens a ciphertext, and every answer depends on public state only.
- **Allow-lists equal the contract's, per kind, both directions:** the `typed.rs` `TYPED` / `PLAIN` rows and the
  `guard.rs` per-kind rules against `mtxSelectors`, `_uaAllowed` and `selector_audit/`. A task that adds or moves a
  row runs **G-lists**.
- **Explicit parameters:** every pool call is built by the node from named fields; a hex or packed form is
  `HEX_ARGS_REFUSED`; the only `bytes` are a proof, a ciphertext, a key, a signature.
- **Every untrusted decode is bounded by length and by depth** before any allocation: a job body, a group, a
  verifier's answer, a store reply, an RPC answer. A stack overflow aborts the whole node.
- **Never `dead` while a transaction may land:** a journaled job changes state only at its settlement, at a final
  block.
- **Every RPC consumer takes a list of nodes** ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)); a write sends the
  same signed bytes. No URL read from the chain, a job or an answer is ever dialled.
- **The node is open:** no consumer or client-specific name in code, tests or docs; a guarantee of the node is
  stated in `docs/node/`.
- `node.example.toml` holds no secret: names of env vars, files or keystores only.
- **A job shape change gets a note for operators** in [ops.md](../../node/ops.md)'s job-shape table, in the commit
  that makes it.
- **No new dependency** but the one a rule names (`pqz-offchain`, Task 7). A task that needs another stops and
  reports it.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. No machine or temp path in a
  committed file. Full output in git-ignored `.log`; committed summaries are `step | commit | rc | counts`.
- **Red first:** each test is written and run before its code and must fail with the failure the task names; each
  negative has a positive control beside it and changes one thing. "Zero sends" is counted on the test chain's
  write counter, beside a control that sends.
- **Mutants:** one runner, `scaas-node/runs/2026-12-09-pqz-pool-node-mutants.py`, through `scripts/mutant_guard.py`
  ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md); the shape of `scaas-node/runs/2026-11-12-fix2-node-mutants.py`),
  a list per task chosen by `POOL_TASK=<n>` (`SH-<n>` for a shared part), record
  `scaas-node/runs/2026-12-09-pqz-pool-node-<n>-mutants.txt`. Each mutant names its killing test; "killed
  elsewhere" is a survivor. The task's commit is made first, the mutants run against that SHA, and a last commit
  holds the record only.
- **Plans state properties, not signatures** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): names of types,
  functions, files and tests are the build's unless a rule fixes them (the routes, the JSON fields, the refusal
  codes, the table and column names of [NODE-STO-0011](../../node/store.md#NODE-STO-0011)).
- **Who writes what** (ARCH-POS-0036): Fable writes Task 1 and any later amendment; a fresh Fable agent reviews
  it; Opus builds the code tasks from this plan. A finding is verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- Every report on this code says **UNAUDITED**.

### Gate recipes

Sized per AGENTS.md "Verify" and the round rule (owner 2026-11-18): a task runs its own tests, its mutants and
every pin it moves; the full matrix runs once, at the round's end, on CI.

- **G-node:** `cd scaas-node && ../scripts/capped cargo test <the task's filter>`, then
  `../scripts/capped cargo clippy --all-targets -- -D warnings`.
- **G-lists:** `cd scaas-node && ../scripts/capped cargo test allow_lists_equal_the_selector_audit_both_directions`
  and the PQZ-kind test beside it.
- **G-e2e:** `cd scaas-node && ../scripts/capped cargo test --test <file> -- --ignored <filter>`, only in the
  steps that name it, alone in its capped slot; the test starts and stops its own chain.
- **G-fmt:** `scripts/format.sh --check` before every commit that adds a file.
- **G-docs:** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`,
  `python3 scripts/test_docs_check.py`.
- **The whole node suite** (`cargo test` with no filter) needs 6 GB and runs alone: it is not a task gate. It runs
  on CI at the round's end (Task 25); a local run only when no other job runs, after asking the owner.
- **No pqz gate:** no file under `pqz-core/` or of the set parameters is edited. A task that would edit one stops.

## Review Focus

1. **A job ended while its transaction may land.** Any state change of a journaled job outside its settlement; a
   settlement read at the head: SH-4, Tasks 6, 18.
2. **A second spend of one operation in flight.** A claim taken late, released early or lost across a restart: SH-3,
   Tasks 5, 7.
3. **A URL the node dials that its configuration did not name.** A signer path from chain data, a job or an
   answer; a followed redirect: Task 12.
4. **A verdict taken on trust.** A result used without the rebuilt-`PqzVerdict` equality and the registry's check;
   a `requestId` read from an answer; a refusal that ends a job: Tasks 13, 14.
5. **Proof work before the cheap checks.** A simulation or a verify before the fee, relayer and budget checks at an
   unauthenticated door: SH-8, Task 11.
6. **An unbounded decode.** A body, a group, a result or a store reply parsed before its length and depth are
   checked: SH-3, Tasks 2, 7, 12.
7. **A check the token already makes.** Any node-side refusal that is not named in `docs/node/` or the spec: every
   task.
8. **A row on one side only.** A selector the node relays that the contract's lists do not hold, or the reverse:
   Task 2.

## File Structure

`N/` is `scaas-node/src/`, `M/` is `scaas-node/migrations/`, `T/` is `scaas-node/tests/`, `D/` is `docs/node/`.

| File | What it holds | Tasks |
|---|---|---|
| `D/*.md`, `docs/decisions/<ID>.md` | the amendments | 1, 24 |
| `N/pool/` (new): the shared files | the parts of [§ Shared parts](#shared-parts-one-binary) | SH-3 … SH-11 |
| `N/pool/` (new): the PQZ pool's files | its rows, payee check, identity, groups, key checks, verdicts | 2 … 20 |
| `N/typed.rs`, `N/guard.rs` | the pool rows and rules (from L2; whatever the both-ways tests still ask) | 2 |
| `M/sqlite/` | the shared migration (SH-2); the PQZ pool's own (Tasks 3, 13) | SH-2, 3, 13 |
| `N/store/{mod,sqlite,tests}.rs` | the pool calls of `Backend` | SH-2 … SH-4, 3, 5, 7, 13 |
| `N/gateway.rs` | the durable door, the announce, the pool intake, the status | SH-1, SH-7, SH-8, 9 … 11, 17 |
| `N/submit.rs`, `N/nonce.rs`, `N/finality.rs`, `N/external_pull.rs` | the lease, the journal, the settlement's hooks | SH-1, SH-3, SH-4, 4 … 8 |
| `N/pqz.rs` | untouched for the debits; the pool's verifier client is new code beside it and reuses its bounded reader | 12 … 15 |
| `N/config.rs`, `scaas-node/node.example.toml` | `[pqz_verifier]` paths and caps; the pool settings | SH-2, 12, 21, 24 |
| `N/admin.rs` | the metrics | SH-11, 21 |
| `N/indexer.rs`, `N/abi.rs` | the pool's events and views | SH-9, 19 |
| `T/e2e_pool.rs` (new, shared), `T/e2e_pqz_pool.rs` (new) | the ignored local runs | SH-4, SH-5, 22 |
| `scaas-node/runs/` | the mutant runner, its lists and records; the run summaries | every task |

## Controller calls (the owner may override each)

1. **The shared parts land on the branch of the round that comes first** and reach `dev` with it; the second round
   is cut from `dev` after that. A second round that starts earlier stops at its first shared task (2026-12-09).
2. **L2 already moved the node's allow-list rows** (PQP-0124's clarification of 2026-12-06): Task 2 adds only what
   the both-ways tests still ask and builds the job side of each row.
3. **`src/pqz.rs` keeps serving the twelve debits unchanged** (PQP-0132's last bullet); where the pool's verifier
   client lives is controller call 7.
4. **The tables only this pool uses are its own migration** (`pool_job_dep`, `pool_request_auth`,
   `pool_verdict_part`, `chain.pool_release_margin_blocks`), after SH-2's (the Zether spec's §7: "shares the PQZ
   pool's store migration … where both are built").
5. **The `PRECOMPILE` runs use the local Nethermind copy with the PQZ plugin; the `OFFCHAIN` runs use anvil** and a
   test double of the lean service that answers from S5's file (the spec's §7 item 7).
6. **Part F is built after the verifier-service round has produced S5's file,** not against a hand-written body
   (the spec's §7: "a node test that hand-writes a verdict body is a defect").
7. **The node's client of the lean routes and the stores is the client of `clients/scaas-rpc`** (2026-12-25; open
   point 5, reading (a); a controller call, not an owner ruling: the owner may override). The node calls the client
   the L4 plan's Task 21 builds there, which `scaas-node` already links, and puts its own rules on top: the dial rule
   and the bounds of PQP-0133, the table of PQP-0134. It adds no second client beside `src/pqz.rs`. Part F therefore
   waits for L4's Task 21 as well as for S5's file.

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

**Who:** Opus (an inventory). **Files:** Create `scaas-node/runs/2026-12-09-pqz-pool-node-entry.txt`.

- [ ] **Step 1:** record the merge SHA of L2 in `dev` and the review that found it clean; without them, stop.
- [ ] **Step 2:** for each row of open point 1's table, record what `docs/node/` and the code hold at the entry
  commit, and the owner's ruling on that row; a tag with no ruling stays a wait.
- [ ] **Step 3:** G-lists at the entry commit: green, with every entry of PQP-0124 in `selector_audit/` and in the
  node's rows (L2's Task 22). A row missing on either side is reported to L2's round, not added here.
- [ ] **Step 4:** record which shared parts are in `dev` (the other round's commits `pool-node SH-<n>`), whether
  S5's file exists, and for which parameter set `pqz-offchain` (`pqz-core/ffi/offchain`) verifies in one build
  (open point 4).
- [ ] **Step 5:** the baseline: G-node with the filters `typed::`, `guard::`, `gateway::`, `store::`, `pqz::`, the
  counts recorded. Commit `pqz-pool node T0: the entry record`.

### Task 1: The amendments in `docs/node/` (PQP-0127)

**Who:** Fable writes; a fresh Fable agent reviews; each P0–P2 is verified before it is fixed (ARCH-POS-0037).
**No node code is written before this task is committed and its review is clean,** and nothing is built from a part
an amendment replaces.

**Files:** Modify `D/job-api.md`, `D/gateway.md`, `D/store.md`, `D/ops.md`, `D/threat-model.md`; the
`docs/decisions/<ID>.md` entry of every rule amended; `docs/decisions.md` through `scripts/decisions_split.py`.

| Rule of the spec | Amends | What is written |
|---|---|---|
| SH-D | as its table says | the text common to both pools, if the Zether round has not written it |
| PQP-0128 | NODE-GW-0005; NODE-JOB-0030 "Payment" | the PQZ object of `pool_tokens`: `relayers`, `fee_min` as `{fee, feeHidden, feeA, feeB, feeL}` (controller call 302), `release_margin_blocks`, `fee0_entries`; the native id of `fee_recipient` as the wallet's `feeRecipient`; `GET /v1/info` gains `feeHidden`, `feeA`, `relayers` and `fee0_entries`; the pins |
| PQP-0129 | NODE-GW-0003; a note at [NODE-JOB-0013](../../node/job-api.md#NODE-JOB-0013) | the id's formula, the zero-valued verdict argument, one id per member of a group, step 1 keeping its envelope's digest; the pins |
| PQP-0130 | NODE-GW-0003; NODE-JOB-0031 (what `POOL_REQUEST_AUTH` waits for); NODE-JOB-0034 (how a waiting step 2 resumes); NODE-JOB-0030's answers by state | the second post with a `pqz_verdict`; the pins |
| PQP-0131 | `D/gateway.md`, the row of `GET /v1/intents/{intent_id}` | `reason`, with NODE-JOB-0031's names and the terminal errors |
| §4's preamble | NODE-JOB-0034 … NODE-JOB-0036, NODE-STO-0011 | every citation of a `VS-` rule the service spec marks "Outside this spec" or dropped moves to the rule it points to; "from their descriptors" leaves NODE-JOB-0035 |
| PQP-0132 | NODE-JOB-0034 "Transport"; NODE-JOB-0036; NODE-STO-0011 | the plain request on two transports; the fetch by `requestId` or `(writer, requestId)`; `pool_request_auth` without `sealed` and `reply_master`, its `signers` column; the acceptance rule; the pins |
| PQP-0133 | NODE-JOB-0034 "Transport"; NODE-JOB-0035 "Checks"; [NODE-STO-0003](../../node/store.md#NODE-STO-0003)'s toml-only list; job-api.md §6 step 8 and §14 | signers from the chain, paths and caps from `[pqz_verifier]`; the result bound per element; the times of an attached request; `422 PQZ_VERIFIER_UNREACHABLE`; the announce of such a token; the pins |
| PQP-0134 | NODE-JOB-0036 "Delivery and holding"; NODE-JOB-0036 "Usable" | the node's table of seven answers in place of `retryable`; the store sentences; an exhausted attachment no longer usable (round-2 review P-4); the pins |
| PQP-0169 | NODE-GW-0003 (the PQZ signed entries' "`UAEnvelope` twins" sentence, then for step 1 only) | door A takes the ragequit, the public deposit and the ASP root as `call` jobs: the signature checked before any proof work (`BAD_SIGNATURE`, zero sends; a cheap kind after the parse, no work unit and nothing simulated; any other kind at the budget step, the unit reserved, `QUOTA` when none is left and nothing simulated, the simulated registry check, then the intake simulation on that unit: round-2 reread Z2-1), the fee-0 rule, `fee0_entries`, the `intent_id` as the signed typed digest; the pins (owner 2026-12-13, open point 3 closed) |
| PQP-0170 | NODE-GW-0003 (its two sentences: "A PQZ entry on an `OFFCHAIN` token carries its `pqz_verdict`", held only for an entry whose request its own signer authorizes; the intake order's "the simulation; the queue", not held for a `poolNoteOut` entry without a verdict) | on an `OFFCHAIN` token a `poolNoteOut` entry without a verdict: at intake the order up to the work unit, then the node's proof check on that unit (`422 POOL_NOT_ADMITTED: proof`, zero queued, no request signed), `202`; at the first lease the first verdict request, the verdict, the simulation, the broadcast; a dependent group's parent alone checked at intake, each child at its release; the claim a queued entry holds until its bound (round-2 reread P2-2); the pins (controller call 2026-12-13, round 2 P-3) |
| PQP-0135 | `D/store.md` §4, §6, §7; NODE-JOB-0030; NODE-JOB-0037's status line | `pool_release_margin_blocks` in the chain's row, no default, refused when a chain serves a pool token without it; the rest is SH-D's |
| PQP-0136 | `D/ops.md` §4, §8, §10 | beside SH-D's: verdict requests by outcome class; the alert on any job under `POOL_QUORUM_UNFIT` |
| PQP-0137 | `D/threat-model.md` §2 | beside SH-D's: a lying or slow verifier; request forgery through verifier paths; the store's readers; the group cap and the result bound |

**Written on 2026-12-25** (each with the Change in its rule's `docs/decisions/` entry): PQP-0129, PQP-0131, PQP-0169 and
PQP-0170 in `D/gateway.md` (NODE-GW-0003: [the id](../../node/gateway.md#pool-door-id),
[the status](../../node/gateway.md#pool-door-status), [the signed entries](../../node/gateway.md#pool-door-signed),
[no verdict](../../node/gateway.md#pool-door-no-verdict)); PQP-0135 in `D/store.md`; PQP-0136 in `D/ops.md`; PQP-0137 in
`D/threat-model.md`; SH-D as its note says. **Not written:** PQP-0128 (the announce object and `GET /v1/info`: the
announce and the job API are rounds of their own, owner 2026-12-25; what the intake applies of it is
[the payment table](../../node/job-api.md#pool-fee-rule)); PQP-0130, §4's preamble, PQP-0132, PQP-0133 and PQP-0134 (the
verdict rules NODE-JOB-0034 to NODE-JOB-0036 and NODE-STO-0011, Part F's, which waits for the lean verifier service's
client, controller call 7; of them the attachment route's text, NODE-JOB-0035 and NODE-JOB-0036's fetch, is the job
API's). Step 1's checks for `sealed`, `reply_master`, `resultId`, `retryable`, the descriptor and
`PQZ_VERIFIER_UNREACHABLE` therefore still find the old text; they pass with the verdict amendments. Step 4, the review,
is still owed.

`D/submit-lanes.md`: no rule of the spec's §3 to §6 amends it; the task checks that its two pool rules
(NODE-LANE-0004, NODE-LANE-0009) still agree with the amended job-api.md text and changes nothing else. Every
amended section keeps the status **SPECIFIED**; the BUILT tags are Task 24's.

- [ ] **Step 1: The failing checks** (a script of the task, not committed): the pool rules of `D/` still name
  `sealed`, `reply_master`, `resultId`, `resultKey`, `retryable` and a descriptor; no text holds `pool_tokens`,
  `PQZ_VERIFIER_UNREACHABLE` or the door-A id. Each is found today.
- [ ] **Step 2:** write the amendments, each with the Change in its rule's `docs/decisions/` entry; run
  `scripts/decisions_split.py`; every pin of PQP-0128 … PQP-0135 stands as a pin in the rule it amends.
- [ ] **Step 3:** the checks of Step 1 pass; G-docs.
- [ ] **Step 4:** the review by a fresh Fable agent (skill `scaas-review`; the report in
  `scratchpad/pqz-pool-node-docs-review-<YYYYMMDD-HHMM>/`); verification; fixes; again until no P0–P2 is open.
- [ ] **Step 5: Commit** `docs(node): the PQZ pool's amendments (PQP-0127 … PQP-0137, PQP-0169, PQP-0170)`.

Closes: PQP-0127; the text of PQP-0128 … PQP-0137, PQP-0169 and PQP-0170.

## Part B — the frame

**SH-1** (the durable EVM door) and **SH-2** (the store migration) come here: as
[§ Shared parts](#shared-parts-one-binary) defines them, built once by whichever node round comes first.

### Task 2: The wire rows and their bytes (NODE-JOB-0030 "Rows", "Bytes"; PQP-0124)

**Files:** Create the PQZ rows' file in `N/pool/`; Modify `N/typed.rs`, `N/guard.rs` only where G-lists asks; Test
in those modules and `T/e2e_pqz_pool.rs`.

**Required properties:** one wire row per entry of NODE-JOB-0030's PQZ table, each with its job kind and target, its
authorization, its proof and verdict fields, its block bound and its consumption read: step 1 only as its
`UAEnvelope` twin, a `ua_metatx` job (the same entry as a `call`: `403 CALL_TARGET_REFUSED`); step 2, the three
withdraw forms, step B, the link, the ragequit, the public deposit and the ASP root as direct `call` rows; the
exclusion only as the router's `ua_metatx` row, never a token row, its `valid_until_block` NULL; no
`mtxPoolDeliver` row; no new job kind; never on the mesh. Every call is built by the node from the entry's named
fields. The rows equal the contract's lists and `selector_audit/`, per kind, both directions.

- [ ] **Step 1: Write the failing tests:** `one_wire_row_per_pqz_pool_entry` (the table of the rule against the
  rows, both ways); `each_row_built_from_named_fields`; `hex_or_packed_form_refused` (`HEX_ARGS_REFUSED`, per
  row); `over_long_and_over_deep_body_refused_before_allocation` (per row); `step1_as_a_call_refused`
  (`CALL_TARGET_REFUSED`) beside the NODE-JOB-0030 pin of step 1 as `ua_metatx` accepted;
  `exclusion_only_through_the_router`; `no_deliver_row`; `block_bound_read_from_each_rows_struct` (a `uint64` and
  step 1's `uint256`).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `typed::`, `guard::`); G-lists.
- [ ] **Step 5:** each row simulated on a local chain with a `PRECOMPILE` pool token: G-e2e
  (`--test e2e_pqz_pool -- --ignored rows`).
- [ ] **Step 6: Mutants** (`POOL_TASK=2`): `node-pool-row-missing` and `node-pool-row-extra`, each killed by the
  both-ways test (the spec's required mutant: the comparison fails when one side gains a row);
  `step1-as-call-accepted`; `hex-form-accepted`; `exclude-as-a-token-row`; `depth-bound-dropped`.
- [ ] **Step 7: Commit** `pqz-pool node T2: the wire rows (NODE-JOB-0030)`.

### Task 3: The PQZ pool's own store tables (NODE-STO-0011; PQP-0135)

**Files:** Create `M/sqlite/<next number>_pqz_pool.sql`; Modify `N/store/{mod,sqlite,tests}.rs`, `N/config.rs`.

**Required properties:** `pool_job_dep` as NODE-STO-0011 writes it; `chain.pool_release_margin_blocks` with no
default: a chain that serves a PQZ pool token without it is refused at start, by name, never defaulted;
**(admin API)** the same refusal by the admin route; **(backends)** on PostgreSQL and MySQL. The request and
verdict tables are Task 13's.

- [ ] **Step 1: tests:** `dep_row_one_parent_per_child`; `chain_with_a_pool_token_and_no_margin_refused_at_start`
  beside `…_with_it_starts` and `chain_without_a_pool_token_needs_none`.
- [ ] **Steps 2–4:** red; implement; G-node (`store::`, `config::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=3`): `margin-defaulted`; `dep-row-deleted-with-the-parent`.
- [ ] **Step 6: Commit** `pqz-pool node T3: the PQZ pool's store tables`.

## Part C — jobs

**SH-3** (the pool job's core) and **SH-6** (the price of a pool entry) come here, built once by whichever node
round comes first. In a round that comes second, this plan's Task 4 and Task 5 run SH-3's and SH-6's tests with the
PQZ rows.

### Task 4: Who is paid and who sends (NODE-JOB-0030 "Payment of unsigned jobs"; [NODE-JOB-0008](../../node/job-api.md#NODE-JOB-0008))

**Files:** Modify the PQZ rows' file, `N/pool/fee.rs` (the PQZ row of SH-6's table), `N/submit.rs`; Test there.

**Required properties:** a withdraw, a step A, a link and a step B are sent only when the job pays this node at or
above its quote: `relayer` one of this chain's lane addresses (else `RELAYER_NOT_OURS`) and `fee`, `feeL` or `feeB`
to this node's fee recipient (else `POOL_FEE_BELOW_QUOTE`), zero sends in both; the job is sent from the lane its
`relayer` names and from no other; on a link token a withdraw and a step A are taken only together with their
link; a step 2 pays no fee. The gas fit of [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034) as it reads for a job
that carries no verdict (regular gas against the transaction cap, regular + state against the block,
[ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)); the verifier's shape is Task 15's.

- [ ] **Step 1: Write the failing tests:** NODE-GW-0003's three PQZ pins (a withdraw bound to this node's lane at
  its quote queued; bound to another address `RELAYER_NOT_OURS`; below the quote `POOL_FEE_BELOW_QUOTE`; zero sends
  each); `job_leaves_from_the_lane_its_relayer_names` (two lanes, the other one idle);
  `fee_to_another_recipient_refused`; `linked_withdraw_without_its_link_refused`; `step2_names_no_fee`;
  `job_over_the_transaction_cap_refused_and_over_the_block_refused` beside one that fits.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `submit::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `relayer-any-address`; `sent-from-another-lane`;
  `fee-to-another-recipient-taken`; `link-token-withdraw-alone-taken`; `fit-by-gas-used-only`.
- [ ] **Step 6: Commit** `pqz-pool node T4: payment and the bound lane`.

### Task 5: Continuations: the step 2, the link, the step B (NODE-JOB-0030 "Admission"; NODE-JOB-0031)

**Files:** Modify the PQZ rows' file, `N/pool/mod.rs`, `N/store/{mod,sqlite}.rs`, `N/submit.rs`; Test there.

**Required properties:** classes `link`, `step_b` (keyed by the nullifier) and `step_2` (keyed by `depositNo`)
claim nothing at intake; their claim is inserted in the journal transaction, after the job's release and its
simulation, and taken again at its next journal; the lease skips a job whose claim another live job holds, no
attempt counted; a claim lost to a concurrent journal returns the job `leased → queued`. Every step 2 is accepted
under `POOL_PARENT_PENDING` until its deposit record is final. Admission after acceptance, read at the pinned
block: a link needs its link record present and not landed; a step B its step-A record unconsumed and, with the
link, the link landed; a step 2 its credit unconsumed. The consumption reads are the rows': `poolDeposit(depositNo)`
matched to the job's step 1, `poolStepA(nf).consumed`, `poolLink(nf).linked`; a superseded step 2 is `consumed`,
never `dead`.

- [ ] **Step 1: Write the failing tests:** the four admission pins of NODE-JOB-0030 (a junk standalone link first
  and a valid one second; two valid links of one nullifier; step 2s of deposit number 0 on two pool tokens of one
  chain in flight together; two step 2s of one credit, one in flight at a time, also across a restart);
  NODE-JOB-0031's pins for a step 2 and for consumption; `continuation_claims_nothing_at_intake`;
  `claim_lost_to_a_concurrent_journal_returns_queued`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `store::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `continuation-claims-at-intake` (killed by the junk-link pin);
  `claim-before-the-simulation`; `step2-claim-key-without-token`; `superseded-step2-dead`;
  `skip-counts-an-attempt`.
- [ ] **Step 6: Commit** `pqz-pool node T5: continuations`.

## Part D — settlement, groups, key checks

**SH-4** (the settlement) and **SH-5** (recovery) come here, built once by whichever node round comes first.

### Task 6: The settlement's pins on the PQZ rows, without a verdict (NODE-JOB-0030, settlement)

**Files:** Test in `N/pool/` and `T/e2e_pqz_pool.rs`; Modify `N/pool/settle.rs` only where a pin asks.

**Required properties:** the settlement rule holds for a step 2, a link and a step B on a `PRECOMPILE` token: the
claim of a continuation is released when the job leaves the journal, a first spend's when it is terminal;
`POOL_PARENT_FAILED` leaves a journaled child to its settlement and takes its outcome.

- [ ] **Step 1: Write the failing tests:** every pin of the settlement rule that names a step 2, a link, a step B
  or two public deposits and names no verdict, no verifier and no attachment, each negative beside its positive
  control; among them: a step 2 gap-filled at cold start; a step 2 landing at the head and reorged out before it
  is final; a broadcast step 2 stuck while another sender's completion is in state; the gap-filler final with the
  completion at that block, `consumed`; a queued step A whose compatible step A landed through another sender with
  its step B `broadcast`, then a deny-list entry; two public deposits of one depositor at consecutive nonces, the
  second's replacement deferred; a protected link's gap-filler settled back to `queued`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::settle`).
- [ ] **Step 5:** G-e2e (`--test e2e_pqz_pool -- --ignored settle`) on the `PRECOMPILE` chain: a step 2 reorged
  before finality; a stuck step B ended by its gap-filler.
- [ ] **Step 6: Mutants** (`POOL_TASK=6`): `settle-at-the-head` run again on these pins;
  `continuation-claim-kept-after-the-journal`; `journaled-child-takes-parent-failed`.
- [ ] **Step 7: Commit** `pqz-pool node T6: the settlement on the PQZ rows`.

### Task 7: Dependent groups ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032))

**Files:** Create the groups' file in `N/pool/`; Modify `N/pool/door.rs`, `N/store/{mod,sqlite}.rs`, `N/submit.rs`,
`scaas-node/Cargo.toml` (`pqz-offchain`, the crate the rule names for the op-14 check); Test there.

**Required properties**, each the rule's part of that name with its pins: **Pairs** (one chain step A → link →
step B; the group inserted in one transaction, all or none; read within 3,932,160 B, each item within
[NODE-GW-0008](../../node/gateway.md#NODE-GW-0008)'s cap); **A continuation alone**; **Release** once the
prerequisite records are canonical, with `pool_release_margin_blocks`; **Cancel** as one until the parent is
journaled **(job API)**; **A fee-deferred parent** sent only after its child is checked (the op-14 check and
check (2), each a unit of the work budget); `POOL_PARENT_PENDING` and `POOL_PARENT_FAILED`. At door A the group is
one body, `op` the parent and `children` its dependants in chain order.

- [ ] **Step 0:** link `pqz-offchain` (`pqz-core/ffi/offchain`, which the reference verifier links); record the
  node's build under `scripts/capped` with it. A build or a test run that no longer fits the cap: stop and report
  the numbers. Open point 4's ruling recorded.
- [ ] **Step 1: Write the failing tests:** the rule's pins, each negative beside its positive control;
  `group_inserted_all_or_none`; `one_byte_over_the_group_cap_refused_before_allocation`;
  `child_released_only_when_the_parent_is_canonical_plus_the_margin`;
  `fee_deferred_parent_not_sent_before_its_childs_check`; `parent_failed_ends_its_queued_children`; the work-budget
  pins of NODE-JOB-0030 that name a fee-deferred pair; PQP-0170's grouped-body pin
  (`offchain_group_without_verdicts_parent_checked_children_at_release`: a step A, its link and its step B in one body
  on an `OFFCHAIN` link token, none carrying a verdict: `202` with three `intent_id`s in chain order, one unit at
  intake, zero requests for a child before its parent's record is canonical, each child's request at a block holding
  that record, the three sent in order; the parent's proof changed: refused whole, zero rows; the link's proof
  changed: accepted, then `POOL_PAIR_REFUSED` by the op-14 check, zero parent sends). The verdict request it
  needs is Part F's (Tasks 13, 15): the pin is written here and marked ignored, its reason naming Task 15 Step 2,
  where it runs.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `store::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `group-inserted-partially`; `child-released-at-the-head`;
  `fee-deferred-parent-sent-first`; `group-cap-per-item-only`; `op14-check-without-a-budget-unit`.
- [ ] **Step 6: Commit** `pqz-pool node T7: dependent groups (NODE-JOB-0032)`.

### Task 8: The scoped-key checks ([NODE-JOB-0033](../../node/job-api.md#NODE-JOB-0033))

**Files:** Create the key checks' file in `N/pool/`; Test there.

**Required properties:** the rule's three parts with their pins: **Two checkpoints**; **Ownership** read from state
(only keys proven on chain, never a record stored `CHECKED_NONE`); **Cache** keyed by the registration evidence and
bound to a canonical checkpoint. Every read is of public state.

- [ ] **Step 1: tests:** the rule's pins; `unproven_record_is_no_owner`; `cached_result_dropped_when_its_checkpoint_leaves_the_chain`;
  `check_runs_at_both_checkpoints`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `ownership-from-an-unproven-record`; `cache-kept-across-a-reorg`;
  `second-checkpoint-skipped`.
- [ ] **Step 6: Commit** `pqz-pool node T8: scoped-key checks (NODE-JOB-0033)`.

## Part E — the door of a wallet

**SH-7** (the announce's `pool_tokens`) and **SH-8** (door A's pool intake and the status's `reason`) come here,
built once by whichever node round comes first.

### Task 9: The announce names what a wallet must bind (PQP-0128)

**Files:** Modify `N/gateway.rs`, the PQZ rows' file; Test there.

**In the pool round** (owner 2026-12-25, open point 1 closed): every step that serves or reads `GET /v1/gateway` is
**(announce)** and waits for that route's own round, with SH-7. Built now, through SH-6 and SH-8 with this pool's
row: the minimum of each priced entry and the intake's answer to it (the "refused" and "queued" halves of the tests
below, and the fee-rule table of [NODE-JOB-0030](../../node/job-api.md#pool-fee-rule)); the "announced" and "listed"
halves stay open.

**Required properties:** the PQZ object of `pool_tokens` carries `design` `"pqz"`, `relayers` (this chain's lane
addresses), `fee_min` as `{fee, feeHidden, feeA, feeB, feeL}` in decimal strings (controller call 302, the note
below), `release_margin_blocks`, `fee0_entries` (step 2 where this gateway takes it); the chain's `fee_recipient` is
the field the announce already has. **(job API)** `GET /v1/info` gains `feeHidden`, `feeA`, `relayers` and
`fee0_entries`, from the same source. The form of a token whose verifier the
configuration cannot reach is Task 12's.

**Added (spec fix of 2026-12-14, controller call 302; the Codex full read, B-21).** PQP-0128's `fee_min`, as the
required properties above give it (one named minimum per priced entry). Test:
`fee_min_names_each_withdraw_entry` (the withdraw, the hidden withdraw and step A priced apart: each announced; each
entry below its own minimum refused `POOL_FEE_BELOW_QUOTE`, at it queued; two token fixtures, one of the merged form
for `feeHidden` and one of the two-step form for `feeA`, a token having one hidden-withdraw form, PQP-0003; fix
re-read P-R9). Mutant: `announce-one-fee-minimum`,
killed by it.

- [ ] **Step 1: Write the failing tests:** PQP-0128's pins: a pool token listed with every field; a withdraw bound
  to a listed lane at `fee_min.fee` queued; the same after the fee file's rate was raised refused
  `POOL_FEE_BELOW_QUOTE`, the announce showing the new rate; `relayers_are_exactly_this_chains_lanes`.
- [ ] **Steps 2–4:** red; implement; G-node (`gateway::`, `pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=9`): `announce-lists-a-foreign-lane`; `fee-min-kept-after-a-rate-change`;
  `feeb-and-feel-swapped`.
- [ ] **Step 6: Commit** `pqz-pool node T9: the announce (PQP-0128)`.

### Task 10: The identity of a door-A pool job (PQP-0129)

**Files:** Modify the PQZ rows' file, `N/pool/door.rs`; Test there.

**Required properties:** PQP-0129 as written: the id over `chainUid`, the token and the hash of the call the node
builds with its verdict argument zero-valued, on a `PRECOMPILE` token as on an `OFFCHAIN` one; no type tag; a
dependent group answers one id per member, in chain order; step 1 keeps its envelope's typed digest. The id is a
byte format a wallet computes too: the test reads a row of `smartcontracts/vectors/`; if no list holds one, the
task stops and reports it, so that the row is generated once with every reader.

- [ ] **Step 1: Write the failing tests:** PQP-0129's pins: one withdraw posted twice, `202` then `200` with one
  job; the same proof with another verdict, the same id; a second proof of the same nullifier, another id, refused
  `POOL_NOT_ADMITTED: pending` while the first is live; a client `intent_id` that differs refused; the id of an
  entry on a `PRECOMPILE` token pinned; `group_answers_one_id_per_member_in_chain_order`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=10`): `id-covers-the-verdict`; `id-without-the-chain-uid`;
  `id-without-the-token`; `id-of-a-group-is-the-parents-only`.
- [ ] **Step 6: Commit** `pqz-pool node T10: the door-A identity (PQP-0129)`.

### Task 11: The PQZ entries at door A and the status (NODE-GW-0003; PQP-0131)

**Files:** Modify `N/pool/door.rs`, `N/gateway.rs`; Test there.

**Required properties:** `POST /v1/op` takes, on a PQZ pool token, the entries NODE-GW-0003 lists: the step 2, the
three withdraw forms, the step B and the link, as `call` jobs in `~gateway` through SH-8's intake with the PQZ
rows of Tasks 2, 4 and 10; a dependent group in one body (Task 7); step 2 under NODE-GW-0001's fee-0 rule; step 1
arrives as its `UAEnvelope` twin on the signed door, as the PQZ debits do. It also takes the ragequit, the public deposit and the
ASP root ([PQP-0169](../specs/2026-12-08-pqz-anonymity-node.md#PQP-0169); owner 2026-12-13, open point 3 closed):
the entry's typed digest rebuilt from the named fields and its signature checked as the token does, by the UA record
cache's path, before any proof work (restated after the round-2 reread, Z2-1): a cheap kind right after the named
fields are parsed and bounded, with no work unit reserved and nothing simulated; any other kind (every PQ kind,
`msig`, ERC-1271) at SH-8's budget step, after the fee-0, announce and admission checks: the unit reserved (none
left: `QUOTA`, nothing simulated), the simulated registry check, then the intake simulation on that same unit; a
failure `BAD_SIGNATURE`, zero sends, no intake simulation; each under
the fee-0 rule; only when `fee0_entries` lists it for the token; its `intent_id` the signed typed digest (a client
value that differs `400 BAD_PAYLOAD`). `GET /v1/intents/{intent_id}` answers `reason` with NODE-JOB-0031's names and the terminal errors
`POOL_REPROVE`, `POOL_PARENT_FAILED` and a contract error by name. S3's send step posts one body to the gateways a
wallet chose and may post it again: a repeated body is answered by NODE-JOB-0022 as SH-D amends it (SH-8; Task 10's
pin is the live row's). A `poolNoteOut`
entry (a withdraw, a hidden withdraw, a step A, a step B, a link) on an `OFFCHAIN` token without a `pqz_verdict`
takes [PQP-0170](../specs/2026-12-08-pqz-anonymity-node.md#PQP-0170)'s order (controller call 2026-12-13, round 2
P-3): NODE-GW-0003's order up to the work unit, then on that unit the node's own `pqz-offchain` check of the proof
over the statement the token's view returns (`422 POOL_NOT_ADMITTED: proof`, zero queued, no request signed; a pass
`202`), the simulation moved to the first lease after the verdict; a first spend holds its `first_spend` claim from
intake (a step B and a link claim nothing there, Task 5), so a withdraw waiting under `POOL_ROOT_STALE` for an association root keeps it until its bound (PQP-0170's
stated limit). An entry carrying a verdict, and every entry on a `PRECOMPILE` token, keeps NODE-GW-0003's order. The
first lease's verdict request is Part F's (Tasks 13, 15): this task builds the intake half; every pin of Step 1
whose path reaches the first lease's verdict request or carries a verdict is written here and marked ignored, its
reason naming Task 15 Step 2, where it runs; the intake pins run here.

- [ ] **Step 1: Write the failing tests:** NODE-GW-0003's PQZ pins (a step 2 queued on a `private` chain and
  refused on a `public` one; a withdraw whose root left the window refused `POOL_ROOT_STALE` with zero queued, on a
  `PRECOMPILE` token and for an entry carrying a verdict only, as PQP-0170 narrows it; a
  linked withdraw with its link in one body queued as a pair, the withdraw alone refused; `~gateway` past its
  budget, the next withdraw `QUOTA` with no simulation); PQP-0131's pin (a queued withdraw under `POOL_ROOT_STALE`
  read with that reason; a `dead` one with `POOL_REPROVE`); `step1_twin_taken_on_the_signed_door`; PQP-0169's pins
  (a ragequit, a public deposit and an ASP root each queued on a `private` chain at fee 0 and refused on a `public`
  one without a sponsor policy; a ragequit and a public deposit each with a wrong signature from a cheap-kind UA
  `BAD_SIGNATURE` with no work unit spent and no simulated call, correctly signed passing the signature check and
  refused `SIMULATION_REVERT` with that entry's first refusal (`UAPqzHolder`; `PoolNotDepositor()`), never queued;
  the ASP root with an eligible `mldsa65` `aspUA` configured, its wrong signature made by another UA, and the
  cheap-kind check of its digest a unit test of the signature check (re-review R2-3);
  `wrong_sig_on_mldsa65_ua_costs_one_unit`
  (`BAD_SIGNATURE`, one unit spent); `wrong_sig_on_mldsa65_ua_at_budget_0_is_quota` (`QUOTA`, nothing simulated);
  `correct_sig_on_mldsa65_ua_queued_at_one_unit` (queued, exactly one unit spent); an
  entry `fee0_entries` does not list refused; `intent_id` equal to the token's digest for the same fields;
  `signed_entry_reposted_after_dead_is_a_first_post`: a public deposit of an `mldsa65` UA whose job ended `dead` before its block
  bound, its UA nonce unused, posted again with the same fields: the same `intent_id`, inserted at the next origin
  generation and sent; posted while its row is live, `200` and one job, the control; fix re-read 6, P-R35);
  PQP-0170's pins (an `OFFCHAIN` withdraw with no verdict: `202`, one unit and zero simulations at intake, then one
  request signed by the lane key, the verdict, one simulation and the send, in that order, one proof verify in all
  when the statement did not move; one proof byte changed: `422 POOL_NOT_ADMITTED: proof`, zero rows, zero requests;
  a signer answering `202` first: zero simulations and zero sends until its result is fetched; a valid proof whose
  root left the window: `202`, then `POOL_ROOT_STALE` at its first lease, zero sends; the same withdraw re-proved and
  posted to this gateway while the first waits: `POOL_NOT_ADMITTED: pending`, zero rows, queued once the first ends
  at its bound, and on a `PRECOMPILE` token queued at once as the control; a withdraw carrying a recipient's
  verdict: simulated at intake, no proof check).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::door`, `gateway::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `step2-on-public-taken-without-a-policy`;
  `linked-withdraw-alone-taken-at-the-door`; `reason-absent-on-a-terminal-row`; `signed-entry-simulated-before-its-signature`,
  `non-cheap-signature-check-takes-no-unit`, `client-intent-id-kept` and `dead-signed-row-answered-200` (PQP-0169); `skips-the-intake-check`
  (PQP-0170). PQP-0170's `simulates-before-the-verdict` and `checks-a-proof-carrying-a-verdict` need the ignored
  pins and run in Task 15 Step 6.
- [ ] **Step 6: Commit** `pqz-pool node T11: the PQZ entries at door A (PQP-0131, PQP-0169, PQP-0170)`.

## Part F — verdicts (waits for the verifier-service round)

Owner 2026-12-09, ruling 14. Tasks 12 … 18 start when the verifier-service round has produced the lean service's
wire and S5's file `smartcontracts/vectors/pqz/verdict_wire.json`. Until then the node serves a PQZ pool on
`PRECOMPILE` tokens only, and an `OFFCHAIN` pool token's proof-carrying entries are not taken. Every test of this
part reads the verdict exchange from S5's file; the test double of the service answers with that file's rows.

### Task 12: Signers from the chain, paths from the configuration (PQP-0133)

**Files:** Create the pool verifier client's file in `N/pool/`; Modify `N/config.rs` (`[pqz_verifier]`; the refusal
of `stores` at load ends), `scaas-node/node.example.toml`, `N/pool/door.rs`, `N/gateway.rs`; Test there.

**Required properties:** PQP-0133's five bullets: who signs is read from the chain at the block the node reads;
where to ask comes from `node.toml` only, per verifier or member UA its `endpoints`, `stores`, `request_max_secs`
and `valid_max_secs`, today's `endpoints` staying the path of a single-signer verifier and `max_response_bytes`
the debits' route's bound; no URL from the chain, a job or an answer is dialled and no redirect followed; a result
is read within 66,560 B and JSON depth 6, checked on the raw bytes before any parse, per element of a store reply;
an attached request's times are checked against the configured caps of every signer the node will ask; a verifier
the configured paths cannot reach to its threshold refuses a new job that needs a verdict from the node
`422 PQZ_VERIFIER_UNREACHABLE`, zero sends, as a check of a new insertion only, from the configuration the node
holds and rereads at each new block (never a fresh RPC at the job API's intake), at door A before the simulation;
a job already queued waits and is never `dead` for it; such a token stays in the announce with its `fee0_entries`,
empty `relayers` and no `fee_min`. The configuration holds endpoint URLs and store names only, no secret.

- [ ] **Step 1: Write the failing tests:** PQP-0133's pins (an `msig` verifier of threshold 2 with one member
  configured, a withdraw refused at intake, and with the second member configured, taken; a member URL present only
  in chain data never dialled; a body of 66,561 B dropped unparsed; a store reply of two rows, one of them junk,
  the valid part used); `redirect_not_followed`; `depth_seven_dropped_unparsed`;
  `identical_retry_answered_before_the_unreachable_check`; `queued_job_waits_through_a_rotation_never_dead`;
  `unreachable_token_announced_with_fee0_entries_only`; `step2_with_a_usable_verdict_taken_while_unreachable`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `config::`, `gateway::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `chain-url-dialled`; `redirect-followed`; `bound-after-the-parse`;
  `unreachable-job-queued`; `unreachable-check-by-a-fresh-rpc`; `threshold-off-by-one`.
- [ ] **Step 6: Commit** `pqz-pool node T12: signers and paths (PQP-0133)`.

### Task 13: Plain requests, two transports, one id (PQP-0132; VWF-0009, VWF-0010)

**Files:** Modify the pool verifier client's file, `M/sqlite/<next number>_pqz_pool_verdict.sql`,
`N/store/{mod,sqlite,tests}.rs`; Test there and against S5's file.

**Required properties:** PQP-0132's bullets: the plain request (VS-0001) to a signer's endpoint (VS-0020) or as a
request row into a configured store (VS-0032); a result fetched by `requestId` or from a store by
`(writer, requestId)` (VS-0034, VS-0036); the node recomputes `requestId` (VS-0002) and never reads it from an
answer; `pool_request_auth` without `sealed` and `reply_master`, its `signers` column per asked signer, and
`pool_verdict_part`, as NODE-STO-0011 reads after Task 1; a result accepted only when the `PqzVerdict` the node
rebuilt equals the result's and the signature verifies by the registry's check; a refusal is a hint and a valid
verdict or part always wins; a restarted node needs only the row and the job's retained statement and proof. The
node's request equals a request row of S5's file (VWF-0009); its reader yields every answer row's fields and reads
every error-body row as the refusal its rules name (VWF-0010). The node writes no store adapter of its own (VS-0036: one
interface, every backend an adapter); its client of the routes and the stores is `clients/scaas-rpc`'s (controller call 7), and
Step 0 records the ruling.

- [ ] **Step 0:** controller call 7 read (the client of `clients/scaas-rpc`); L4's Task 21 is in `dev`, else this task waits.
- [ ] **Step 1: Write the failing tests:** PQP-0132's pins (the mailbox pin of NODE-STO-0011 on a plain store, with
  a restart between the request's expiry and the second part's arrival; a result whose `requestId` field differs
  from the recomputed one dropped; a store returning a refusal row and then a valid part, the part used);
  `node_request_equals_every_request_row`; `node_reads_every_answer_row`; `no_test_hand_writes_a_verdict_body` (a
  source scan of the pool tests); `debits_route_unchanged` (the twelve debits' tests of `N/pqz.rs` as they are).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`, `store::`, `pqz::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `request-id-from-the-answer`; `result-without-the-verdict-equality`;
  `result-without-the-registry-check`; `refusal-beats-a-valid-part`; `extra-top-level-request-field`.
- [ ] **Step 6: Commit** `pqz-pool node T13: plain verdict requests (PQP-0132)`.

### Task 14: What the node does with each answer (PQP-0134)

**Files:** Modify the pool verifier client's file; Test there.

**Required properties:** PQP-0134's table, one action per row, and its store sentences: a missing result row is no
answer, and where none appears within 60 s of the put and the signer has an endpoint the same request goes to that
endpoint; a refusal read from a store selects no row; no answer of the service ends a job.

- [ ] **Step 1: Write the failing tests:** one test per row of the table, each with the answer taken from S5's
  file; PQP-0134's pins (a store row `VERDICT_ZERO` for a proof the token accepts with the endpoint up, the verdict
  fetched from the endpoint; NODE-JOB-0036's pins with the sixth row in place of `retryable`; one member refusing
  and a second signing, the verdict assembled; every member refusing, the job waiting, never `dead`, ended by its
  block bound at a final block).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `store-refusal-selects-a-row`; `refusal-ends-the-job`;
  `no-record-answer-makes-a-new-request`; `store-silence-never-falls-back`; `wrong-request-asked-again`.
- [ ] **Step 6: Commit** `pqz-pool node T14: the action per answer (PQP-0134)`.

### Task 15: Classes, renewal, the gas fit, the waiting reasons (NODE-JOB-0034; NODE-JOB-0031)

**Files:** Modify the pool verifier client's file, `N/pool/mod.rs`, `N/submit.rs`; Test there.

**Required properties:** NODE-JOB-0034's parts with their pins, as amended: **Construction** (the `PqzVerdict`
rebuilt as [NODE-JOB-0022](../../node/job-api.md#NODE-JOB-0022) states, the proof-system id by entry); **Renewal by
class** (the node renews on its lane key only what its class lets it; a `poolNoteOut` request is signed only after
the node's own `pqz-offchain` check, one unit of the work budget; a step 2's is never renewed by the node; step 1
and a ragequit with their retained `pqzAuth` / `poolAuth`, no lane signature); **Gas fit**, **Over the gas fit**
(`POOL_QUORUM_UNFIT`) and **Fit before every broadcast**; `POOL_REQUEST_AUTH` for an `OFFCHAIN` step 2 that holds
no usable verdict or attachment.

- [ ] **Step 1: tests:** the rule's pins; `pool_note_out_request_signed_only_after_the_local_check`;
  `step2_verdict_never_renewed_by_the_node`; `rotation_to_an_unfit_quorum_waits_quorum_unfit_zero_requests`;
  `fit_checked_before_every_broadcast`.
- [ ] **Step 2: The deferred PQP-0170 pins:** the pins Tasks 7 and 11 wrote and marked ignored (Task 7's
  `offchain_group_without_verdicts_parent_checked_children_at_release`; Task 11's pins that reach the first lease's
  verdict request or carry a verdict) lose their ignore mark and run red beside Step 1's tests. No pool test stays
  ignored for Part F after this step.
- [ ] **Steps 3–5:** red; implement; G-node (`pool::`, with the filters of those pins).
- [ ] **Step 6: Mutants** (`POOL_TASK=15`): `lane-signature-before-the-local-check`; `step2-renewed-by-the-node`;
  `request-made-over-the-gas-fit`; `psid-of-the-token-not-of-the-entry`; Task 11's `simulates-before-the-verdict`
  and `checks-a-proof-carrying-a-verdict` (PQP-0170), each killed by a pin of Step 2 by name.
- [ ] **Step 7: Commit** `pqz-pool node T15: verdict classes and the gas fit (NODE-JOB-0034)`.

### Task 16: The attachment route ([NODE-JOB-0035](../../node/job-api.md#NODE-JOB-0035), [NODE-JOB-0036](../../node/job-api.md#NODE-JOB-0036))

Every step is **(job API)**.

**Required properties:** the two rules as amended by PQP-0132 … PQP-0134, with their pins: the route's caller,
body, checks in order and idempotency; `TIME_BEYOND_SIGNER_LIMIT` against the configured caps (Task 12); when an
attachment is usable; delivery and holding across a restart; the returns to `POOL_REQUEST_AUTH`; a journaled
step 2 answered by its state. An attachment while the verifier is unreachable is accepted (the spec's controller
call).

- [ ] **Step 1: tests:** the two rules' pins; the answers by state of NODE-JOB-0030 for an attachment.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `attachment-taken-on-a-journaled-job`; `attachment-from-another-namespace`;
  `time-check-skipped-with-caps-set`.
- [ ] **Step 6: Commit** `pqz-pool node T16: the attachment route (NODE-JOB-0035, NODE-JOB-0036)`.

### Task 17: A fresh verdict by a second post at door A (PQP-0130)

**Files:** Modify `N/pool/door.rs`; Test there.

**Required properties:** PQP-0130 as written: a post whose `intent_id` names a `~gateway` step 2 `queued` under
`POOL_REQUEST_AUTH`, carrying a `pqz_verdict`, is simulated with that verdict for one unit of the namespace's work
budget; passing, the verdict replaces the held one in the transaction that clears the reason, `200` with the row's
state; failing, the simulation's refusal by name and the row unchanged; in every other state of a live row `200` with
the stored state and nothing changed; a `dead` row is PQP-0129's first post, SH-8's generation decision made before
this rule reads the row (fix re-read 6, P-R34). The node adds no check of the verdict.

- [ ] **Step 1: Write the failing tests:** PQP-0130's pins (a door-A step 2 whose verdict expired while queued,
  `POOL_REQUEST_AUTH`; the same proof posted with a fresh verdict, `200`, leased and sent; with a verdict of
  another epoch, the token's refusal by name, the row still waiting; posted while the job is `broadcast`, `200`,
  zero changes); `second_post_costs_one_budget_unit`; `second_post_on_another_entry_changes_nothing`;
  `second_post_on_a_dead_step2_is_a_first_post` (a step 2 whose job ended `dead` at the job's time bound, its
  struct live: the kept proof posted under the same id with a fresh verdict, a first post, inserted at the next
  origin generation and sent, never `200` with the dead row; the live-row pins above are its controls).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::door`).
- [ ] **Step 5: Mutants** (`POOL_TASK=17`): `verdict-replaced-on-a-broadcast-job`; `verdict-replaced-without-simulation`;
  `reason-cleared-in-a-second-transaction`; `dead-step2-answered-200`, killed by the dead step 2's test.
- [ ] **Step 6: Commit** `pqz-pool node T17: a fresh verdict by a second post (PQP-0130)`.

### Task 18: The settlement's pins that name a verdict (NODE-JOB-0030, settlement)

**Files:** Test in `N/pool/`; Modify `N/pool/settle.rs` only where a pin asks.

- [ ] **Step 1: Write the failing tests:** every pin of the settlement rule that names a verdict, a verifier, a
  rotation, a renewal or an attachment and that Task 6 left, each negative beside its positive control, and the
  rule's two "required build tests" (one usable verdict delivered once by a delayed `200` and once by `202` and a
  fetch; the three jobs at one final block lagging the clock).
- [ ] **Steps 2–4:** red; implement; G-node (`pool::settle`).
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `renewal-on-a-journaled-step2`; `bump-after-a-late-verdict`;
  `request-auth-event-under-quorum-unfit`.
- [ ] **Step 6: Commit** `pqz-pool node T18: the settlement with verdicts`.

## Part G — reads, the job API, operations

**SH-9** (the pool read route and the feed rows), **SH-10** (the job API's door for pool jobs) and **SH-11** (what
an operator sees) come here, built once by whichever node round comes first.

### Task 19: The PQZ pool's views and events ([indexer-feeds.md](../../node/indexer-feeds.md#pqz-pool-rows))

**Files:** Modify `N/pool/read.rs` (the PQZ row of SH-9's table), `N/indexer.rs`, `N/abi.rs`; Test there.

**Required properties:** the PQZ views of the route: the ordered pages `poolLeaves`, `poolDeposits`,
`poolCompletions`, `poolSpends`, `poolDeliveries` (`count ≤ 100`) and the root views `poolRoots`, `poolAssocRoots`,
`poolAspRoots`, **(job API)**; PQP-0042's events as rows, `PoolDeposited` with `deposit_no`, `leaf_index`, `leaf`
among them, **(feed)**. The events' decoding (`N/abi.rs`, `N/indexer.rs`) and its tests carry no tag.

- [ ] **Step 1: tests:** `every_pqz_pool_event_decoded_to_named_fields` (against the contract's ABI, both ways);
  `event_of_a_non_final_block_not_delivered`; the route's pins on a PQZ pool token.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::read`, `indexer::`, `abi::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `event-field-renamed`; `page-over-one-hundred-served`.
- [ ] **Step 6: Commit** `pqz-pool node T19: the PQZ pool's views and events`.

### Task 20: The PQZ rows on the job API

Every step is **(job API)**.

**Required properties:** each `call` row of Task 2 and step 1's `ua_metatx` row taken from a namespace through
SH-10; the signed entries (the public deposit, the ragequit, the ASP root) and the exclusion as jobs of a namespace
with the grant (the three signed entries reach door A too: Task 11, PQP-0169; nothing of their rows here changes); a group in one `POST /v1/jobs` call, each child naming its parent in `after`; `GET /v1/info` as
Task 9 states.

- [ ] **Step 1: tests:** one job per row accepted from a namespace with `allow_call` and refused without it; the
  group's pins of NODE-JOB-0032 that name `POST /v1/jobs`.
- [ ] **Steps 2–4:** red; implement; G-node (`pool::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `child-naming-a-parent-of-another-namespace-taken`.
- [ ] **Step 6: Commit** `pqz-pool node T20: the PQZ rows on the job API`.

### Task 21: The PQZ pool's settings and metrics (PQP-0135, PQP-0136)

**Files:** Modify `N/admin.rs`, `N/config.rs`, `scaas-node/node.example.toml`; Test there.

**Required properties:** beside SH-11's: verdict requests by outcome class (PQP-0134's rows), labelled by chain and
token (waits for Part F); the condition of the alert on any job under `POOL_QUORUM_UNFIT` (waits for Part F); a log
line never carries a verdict signature or a request signature. PQP-0135's table read at the places it names:
`pool_max_valid_for_secs` and `pool_work_per_minute` (SH-2), `pool_release_margin_blocks` (Task 3), the fee file's
`functions` entries for the pool's withdraw, step B and link (SH-6), `[pqz_verifier]` (Task 12).
`node.example.toml` shows each setting with no secret.

- [ ] **Step 1: tests:** `verdict_requests_counted_by_outcome_class`; `quorum_unfit_jobs_counted`;
  `log_line_holds_no_verdict_or_request_signature`; `example_toml_loads` (the file parsed by `Config::load` with
  the pool settings set).
- [ ] **Steps 2–4:** red; implement; G-node (`admin::`, `config::`).
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `verdict-metric-labelled-by-request-id`; `signature-in-a-log-line`.
- [ ] **Step 6: Commit** `pqz-pool node T21: settings and metrics (PQP-0135, PQP-0136)`.

## Part H — the runs, the docs, the round end

### Task 22: The local end-to-end (what CI does not run)

**Files:** Modify `T/e2e_pqz_pool.rs` (ignored tests); Create `scaas-node/runs/<date>-pqz-pool-node-e2e-summary.txt`.

**Waits for:** every task above that carries no open tag; L2's Task 27 (the deploy scripts).

**Required properties** (the spec's §7 item 11), local only, each run ended on its chain fact and through
`GET /v1/intents/{intent_id}`: a hidden deposit with its step 2, a public withdraw, a two-step withdraw with its
link, a ragequit; on a `PRECOMPILE` token (the local Nethermind copy with the PQZ plugin, its container capped
with `--memory`) and, after Part F, on an `OFFCHAIN` token (anvil, the service's test double answering from S5's
file); through door A for the entries the door takes, and **(job API)** through the job API. The token is created
by a job with `conf.pqzPool` set (the built row of `typed.rs`).

- [ ] **Step 1:** write the ignored tests; the runner prints a short line per run (start, ok N/M, FAIL), full
  output in a git-ignored log.
- [ ] **Step 2:** run them alone: G-e2e, 6 GB, no other heavy job beside it; ask the owner before the run if other
  sessions are busy. No timing is read from the run.
- [ ] **Step 3:** record `step | commit | rc | counts`; commit `pqz-pool node T22: local e2e`.

### Task 23: L4's door steps against the built node

**Waits for:** L4 merged; this round's Tasks 9 … 11 (and 17 for the renewal). If L4 lands after this round, L4's
own round runs these steps (the L4 plan's controller call 10) and this task records only that.

The steps the [L4 plan](2026-12-09-pqz-anonymity-l4.md) marks **(door)**, run from `clients/scaas-sdk` against a
local node of this branch in place of the fake gateway:

| L4 task | Step | What it shows here |
|---|---|---|
| 27 | `step2_through_the_gateways_door_lands` | the step 2 at door A |
| 28 | the door renewal against the node | PQP-0130's pin: `200`, leased and sent (after Part F) |
| 31 | the announce's read and `POOL_FEE_BELOW_QUOTE` against the node | PQP-0128, ruling 15 |
| 36 | Step 4, the same operations through a local node's gateway | the spec's §7 item 11 from the wallet's side |

- [ ] **Step 1:** run each; a difference between the fake gateway's answer and the node's is a finding: report
  which side departs from `docs/node/`, fix nothing in the SDK here.
- [ ] **Step 2:** record `step | commit | rc | counts`; commit `pqz-pool node T23: L4's door steps`.

### Task 24: Docs and status tags

**Who:** Fable for any text beyond a tag. **Files:** `D/*.md`, `docs/decisions/`, the spec's status line,
`docs/superpowers/specs/README.md`, `scaas-node/README.md`, `TODO.md` and `COMPLETED.md` with the commit that
closes the round.

- [ ] **Step 1:** each amended section whose code and tests exist becomes **BUILT**, UNAUDITED, with its commit;
  each section whose steps still wait keeps **SPECIFIED** and names the wait; the job-shape table of `D/ops.md`
  gains the operators' note for every new or changed job shape.
- [ ] **Step 2:** G-docs; commit `docs(node): the PQZ pool's node round, status tags`.

### Task 25: The round end ([ARCH-POS-0032](../../decisions/ARCH-POS-0032.md))

- [ ] **Step 1:** G-fmt over every language; every mutant record present and without a survivor.
- [ ] **Step 2: The review** (skill `scaas-review`, every dimension of [docs/review.md](../../review.md)): one area
  for the node, a cross-layer area (contract, node, SDK: the rows, the id, the announce), a cryptography area (the
  verdict's check, the request id, the local proof checks) and an adversarial area; a fresh Fable agent, then
  Codex for the cryptography area; each P0–P2 verified before it is fixed; again until none is open.
- [ ] **Step 3: The matrix on CI,** on the final tree: `gh workflow run ci.yml --ref pqz-pool-node -f full=ci-full`
  (the whole node suite runs there: it needs 6 GB alone and is not run beside other jobs on the machine). The
  machine runs only what CI does not: Task 22's runs and SH-4's and SH-5's e2e, again on the final tree.
- [ ] **Step 4:** the secret scan of the outgoing diff, read; then stop: push and merge are the owner's.

## Execution notes

- **Order.** Task 0, then Task 1 and its review. Then SH-2, then SH-1 (the door's rows need SH-2's schema). Task 2 after
  SH-1; Task 3 after SH-2. SH-3 → SH-6 → Task 4 → Task 5. SH-4 → SH-5 → Task 6; Task 7 after Tasks 5 and 6; Task 8
  after Task 7. SH-8 → Task 10 → Task 11 (SH-7 and the announce half of Task 9 wait for the announce's own round,
  owner 2026-12-25; SH-8 does not wait for them). Part F in its order, after the verifier-service round. SH-9 →
  Task 19; SH-10 → Task 20; SH-11 → Task 21. Part H last.
- **In parallel** (one worktree each, or `git commit --only` in one): SH-2 first, then {SH-1} beside {Task 3}; {SH-4 → SH-5}
  beside {SH-6 → Task 4} once SH-3 is in; {SH-9, Task 19} and {SH-11, Task 21} beside Part E. Two tasks that edit
  `N/gateway.rs`, `N/submit.rs` or `N/store/sqlite.rs` do not run in parallel.
- **On a `PRECOMPILE` token nothing of Part F is needed:** the round closes its `PRECOMPILE` runs first; the
  `OFFCHAIN` steps of Tasks 7, 9, 11, 21, 22 and 23 wait for Part F (ruling 14).
- **One capped slot per work tree.** The whole node suite is CI's.
- A task that finds a rule it cannot follow as stated stops and adds it to the open points; it does not choose.
  A task that needs a change in a contract, `ua-rs`, the SDK or the service stops likewise.
- **A change of an entry, a view or an error by the contract spec's pending Codex pass** (the spec's §8 item 6)
  moves Task 2's rows and the tasks that read them; PQP-0129's definition does not move.

## Out of scope, with the reason

| What | Why |
|---|---|
| the verifier service, its routes, stores and adapters | its own spec and round; the node is a client (ARCH-POS-0035) |
| the withheld exclusion | PLANNED (PQP-0094); the spec's §8 item 5 |
| a mesh path for a pool job | NODE-JOB-0030: never on the mesh |
| the other chain families | the pool is an EVM token property today; a family's node rows come with that family's pool round |
| the Zether pool's rows, digests, payee rule and views | the Zether pool's node plan |
| gas or timing calibration | the owner's runs |

## The spec's own open items (listed, not decided)

- §8 item 5: the withheld exclusion stays PLANNED; not in this round unless the owner puts it there.
- §8 item 6: the contract spec's Codex pass is pending; a change there moves the rows of the spec's §2.
- S5's §10: whether a node test may depend on a file the service writes; if not, VWF-0009 and VWF-0010 fall away
  and Task 13 pins the exchange in `docs/node/` by its own means.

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
3. **Closed (owner 2026-12-13): reading (b),** [PQP-0169](../specs/2026-12-08-pqz-anonymity-node.md#PQP-0169):
   door A takes the ragequit, the public deposit and the ASP root, each signature checked before any proof work; Task
   1's row, Task 11 and Task 20 carry it. The point as it stood: **Which PQZ entries door A takes** ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003); PQP-0124; the spec's §7
   item 11). NODE-GW-0003 says the PQZ design's signed pool entries (its deposits, the ragequit, the ASP root) stay
   jobs of a namespace with the grant and "have their `UAEnvelope` twins on the ordinary signed door"; PQP-0124
   gives a twin to step 1 only (the public deposit and the ASP root "no envelope", the ragequit a direct call);
   §7 item 11 asks for a ragequit "through door A and through the job API". Reading (a): only step 1 has a twin;
   the public deposit, the ragequit and the ASP root reach the node through a namespace only, a wallet without one
   sends them itself, and §7's run goes through the doors each entry has. Reading (b): door A takes these signed
   entries as it takes the Zether design's, which is an amendment of NODE-GW-0003 for Task 1. Task 11 builds the
   entries NODE-GW-0003 lists and waits for this before it adds or refuses the three.
4. **The parameter set of the node's local proof checks** ([NODE-JOB-0032](../../node/job-api.md#NODE-JOB-0032)'s
   op-14 check; [NODE-JOB-0034](../../node/job-api.md#NODE-JOB-0034)'s check before a `poolNoteOut` request
   signature; both by `pqz-offchain`). Where that crate verifies one set per build (Task 0 records it): reading
   (a), one node build per pool set, and a chain whose pool token is of another set is not served the jobs that
   need a local check; reading (b), the node links the check for every pool set (`n2048-kmax1024`,
   `n2304-kmax4096`, `n2560-kmax16384`). The rules name the check and not the set.
5. **Closed (controller call 7, 2026-12-25; not an owner ruling): reading (a).** The node calls the client of
   `clients/scaas-rpc` and puts its own rules on top. The point as it stood: **The node's client of the lean routes
   and the stores** (PQP-0132; VS-0036). The L4 plan's Task 21 builds "the
   lean routes, stores and bounds" in `clients/scaas-rpc`, which `scaas-node` already links. Reading (a): the node
   calls that client and puts its own rules on top (the dial rule and the bounds of PQP-0133, the table of
   PQP-0134); Part F then waits for L4's Task 21 as well. Reading (b): the node has its own client beside
   `src/pqz.rs`, as the debits' client is its own today, and both are pinned to S5's file.

## Appendix: every rule of the node spec, and its task

| Rule | Task | Note |
|---|---|---|
| PQP-0127 | 1 | the amendments first; nothing built from a replaced part |
| §2, wire rows, named fields, bounds, payment, admission, work budget, simulation (NODE-JOB-0030) | SH-3, SH-6, 2, 4, 5 | |
| §2, settlement | SH-4, 6, 18 | |
| §2, waiting, `POOL_REPROVE`, consumption (NODE-JOB-0031) | SH-3, 5, 15 | |
| §2, dependent jobs (NODE-JOB-0032) | 7 | |
| §2, scoped-key checks (NODE-JOB-0033) | 8 | |
| §2, verdicts (NODE-JOB-0034) | 15 | Part F |
| §2, the attached request (NODE-JOB-0035, NODE-JOB-0036) | 16 | Part F; (job API) |
| §2, store (NODE-STO-0011) | SH-2, 3, 13 | |
| §2, the gateway door (NODE-GW-0003, NODE-GW-0005) | SH-1, SH-7, SH-8, 9 … 11 | |
| §2, feed rows and the read route | SH-9, 19 | (job API), (feed) |
| §2, lanes (NODE-LANE-0004, NODE-LANE-0009) | SH-4 | |
| §2, recovery (RB-04, NODE-RUN-0003) | SH-5 | |
| §2, the token's configuration in a create job | — | BUILT; read by Task 22 |
| PQP-0128 | SH-7, 9 | ruling 15 |
| PQP-0129 | SH-8, 10 | |
| PQP-0130 | 17 | Part F |
| PQP-0131 | SH-8, 11 | |
| PQP-0132 | 13 | Part F |
| PQP-0133 | 12 | Part F |
| PQP-0134 | 14 | Part F |
| PQP-0135 | SH-2, SH-6, 3, 21 | |
| PQP-0136 | SH-11, 21 | |
| PQP-0137 | 1 | the rows into `threat-model.md`; each control built by the task of its rule |
| PQP-0169 | 1, 11, 20 | owner 2026-12-13 (open point 3, reading (b)) |
| PQP-0170 | 1, 7, 11; Part F (13, 15) for the first lease's verdict request; 15 Step 2 runs the pins 7 and 11 defer | controller call 2026-12-13 (round 2, P-3) |
| §7 items 1 … 11 | 1; 2; SH-2, 3; SH-3, 5; SH-4, 6; 7, 8; 12 … 18; SH-1; SH-8, 9 … 11, SH-9, 19; SH-5, SH-11, 21; 22 | in the spec's order |
| §8, PQP-0091's Change (L4) | 23 | the door renewal run against the node |
