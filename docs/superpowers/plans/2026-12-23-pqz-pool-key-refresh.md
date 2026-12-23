# PQZ pool: the keys of a pending payout, Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a wallet that owes a step B or a link holds the keys it encrypts to, by the registry's rotation lists.
**Spec (the authority):** [the key-refresh note](../specs/2026-12-23-pqz-pool-key-refresh.md), PKR-0001 to PKR-0007, and
the texts its §8 moved. Rulings: [CTR-UA-0078](../../decisions/CTR-UA-0078.md),
[ARCH-POS-0047](../../decisions/ARCH-POS-0047.md). Nothing here is built; everything is **UNAUDITED**.

**Architecture:** one contract task (Task 1) and one follow-up to built tasks of the [L3
plan](2026-12-09-pqz-anonymity-l3.md) (Task 2). The rest are **edits to tasks of the [L4
plan](2026-12-09-pqz-anonymity-l4.md)**, done inside those tasks, at their place in that plan's order. Tasks 2 to 8 keep
those plans' constraints, gate recipes, mutant runners and commits.

| Task | Built with | Starts when | Gate |
|---|---|---|---|
| 1 The registry's rotation lists | branch `pqz-tax-contract` | after that branch's Task C7 | Step 7 |
| 2 `ua-rs`: a step B's seed | its own task on `pqz-pool-l3-build` | L3 Task 12 as built; before L3 Task 14 | L3's G-ck, G-ua; G-sets at the group's end |
| 3 `scaas-rpc`: the calls and who is asked | L4 Task 7 | Task 1 in `dev`, then L4's own order | L4's G-rpc |
| 4 Records, cache, cursors, the pin budget | L4 Tasks 6, 8 | the same | L4's G-sdk, with Task 8's store and fault build |
| 5 Which keys | L4 Task 9 | after Task 4 | L4's G-sdk |
| 6 The scan's schedule, missing parts, the waits | L4 Tasks 10, 34 | Task 10 after Task 5; Task 34 in L4's own order, after Task 7 | L4's G-sdk; G-bind for the exported states |
| 7 Step B's continuation, the comparison before a seal | L4 Tasks 23, 27, 30, 31, 32 | after Task 2 and Task 6's Task 10 | L4's G-sdk; `OFFCHAIN` cases by L4's ruling 14 |
| 8 Entry, landing, docs | L4 Tasks 0, 36, 37 | L4's own order | Task 36's runner; the docs checks |

## Rules for every task
- **The note's *Test* paragraphs are the test lists.** Each case is one test, each listed mutant is run and killed by a
  test of the same rule. A task says which cases are its own. One that cannot be built as stated stops the task.
- **Mutants:** a task runs at most about five, the security ones; the whole lists run at the group's end (owner
  2026-12-23).
- **A case of Tasks 4 to 6 that needs a later task runs there:** one that reads words in Task 5; one that needs a build,
  a landing or a verifier's answer in Task 7. PKR-0001's case of a seller's key waits for the taxed payment's plan.
- **No waiting is a task** (ARCH-POS-0047): a read, scan or payout that waits because of what a node answers is a stated
  limit (the note's §6, point 4). No task adds a progress check, a deadline, a retry loop, a setting or a cap.
- Test first and seen red, positive control first, one change per negative; gates by
  [ARCH-POS-0043](../../decisions/ARCH-POS-0043.md). No token, pool contract, node or `pqz-core` file is edited; the pqz
  gate is not run.
- **Applying the edits:** before the first task named here that is not yet built, one docs commit puts under each L3 and
  L4 task named here the line "Changed by Task n of 2026-12-23-pqz-pool-key-refresh.md, which wins where they differ",
  under L3 Task 14 that it starts after Task 2, and closes L4's open point
  ("The keys of the pending obligations") with a link to the note.

## Task 1: The registry's rotation lists (CTR-UA-0078, PKR-0007; CTR-UA-0042, 0043, 0060, 0071, 0072)
**Files** (under `smartcontracts/evm/`): Modify
`src/ua/{UAStore,UARegistry,IUARegistry,UARegistryRegLib,UARegistryAuxLib,UARegistryPayLib}.sol`;
`test/ua/UARegistryBase.sol` and `test/ua/{UARegistryLine,UARegistryVerifyOnly,UAStoreLayout,UARegistryRoom}.t.sol`,
`test/ua/{RegistryWalkInterface,UARegistryMsigUpdate,UARegistryHardBound}.t.sol`; `size-baseline/ua.json`; from the
root, `clients/scaas-sdk/gas/gas8037_table.py`. Create
`test/ua/PqzRotationLists.t.sol`, `runs/2026-12-23-pqz-rotation-lists-mutants.py` (on `scripts/mutant_guard.py`) and its
`.txt` record.

- **Storage:** two members after slot 30: slot 31 a `bytes32[]` for the registry key, slot 32 one for each scope. Slots
  0 to 30 do not move. No event is added.
- **Appends:** exactly PKR-0007's places and no other: each version-0 store of `register`, `setPqzKey` and
  `setPqzScopedKey`, never the home's copy in `_pqzRecord`; `_pqzCurrent` and `_scopedCurrent` after the return below
  `current`, on equality too, whatever `listed` says.
- **Views:** a length and a range for each list, in the shape of `uaCount` / `uaPage`: at most 1,024 words whatever is
  asked, empty at or past the end, this generation's words alone, never forwarded. All four in `IUARegistry`.
- **Probe:** the constructor asks both lengths of a predecessor; either missing is `UAConfig(0)`.
- **Size:** `UARegistryAuxLib` (35,303 B) has 391 B to its line of 35,694, `UARegistryRegLib` (34,517) 1,177 B,
  `UARegistry` (34,386) 900 B to its 35,286. The view bodies go to `UARegistryPayLib` (17,773 B), which is linked
  already. If a file still passes its line, functions of it move to another linked external library, one with room first
  (a new one moves the `LinkClosure` pins and `script/DeployBase.sol`), never behind a `fallback()`; sizes before and
  after in the commit.
- [ ] **Step 1: Tests, red.** In `PqzRotationLists.t.sol`: every exact count and page case of PKR-0007's *Test*, for the
  registry key, scope 0 and a token scope; its property as an invariant over random writes on three-generation lines,
  each with and without `0x0142`. In the existing files: the probe list 11 → 13 selectors with its control;
  `MockPredecessor`, `FakeRegistry` and `ReadFailsLine` gain the two length views.
- [ ] **Step 2: Build it,** then move the pins, each old → new in the commit: the layout, slots 31 and 32 added, 31 → 33
  members (`UAStoreLayout.t.sol`, `test_layoutUnchanged`); the face's added entries, 10 → 14
  (`test_everySelector_unchanged`); the walked interface, 55 → 59, and its hash (`RegistryWalkInterface.t.sol`); gas:
  `UARegistryRoom.t.sol`'s views, `register`, `setPqzKey`, `setPqzScopedKey`, `storePqzPop`, `storePqzScopedPop` in the
  suites that pin them, and the registry's callers where four more selectors move them (`UARegistryUaPortable`,
  `PqChatTreeGas`, `PqChatSigGas`). Rows pinned at the other three sets move from the CI run's figures (Step 7).
- [ ] **Step 3: `PQZ_KEY_WRITE_GAS` rises** from 2,600,000: measure with `test_gas_pqzKeyWriteRowModel`, the list empty
  before the measured call (the dearest append), key calldata at the 64 floor; the constant is at least 2,048 above it
  (an `msig`'s version tag, `_authBytes`' comment). About 2,615,840 is expected (computed); the measured figure goes
  into the constant, both comments of `UARegistryRegLib`, `accounts.md` and CTR-UA-0060's status.
  `UARegistryHardBound.t.sol`'s boundary (at the bound passes, one gas below refused) follows the constant. Record the
  measured regular and state gas of an append beside the note's 24,200 and 97,920.
- [ ] **Step 4: SDK rows,** old → new: `test/vectors/sdk_gas/` (`SDK_GAS_WRITE=true`, then `script/sdk_gas.py check`),
  `clients/scaas-sdk/gas/reference/` (`gas/generate.py`, `--check`), `gas-8037-table.json` (`gas/gas8037_table.py`).
  **Trap:** that last script also reads git-ignored logs (`runs/2026-11-30-gas8037-*.log`) and skips a missing one
  silently; without them its `--check` is red already (2026-12-23) and a rewrite loses 367 rows and all 106 proof-hash
  rows. The tree logs cannot be made again on today's sources (`2026-11-30-gas8037-tree1024.sh` patches those of
  `a49daf3c8`). So, **first and in a commit of its own at the task's base:** where a log is missing the script keeps the
  committed table's rows of that log, it refuses to write a table that lacks a committed row name (as often as it
  stands there) or proof-hash row (set, system, form), and the table is regenerated once. Seen red with one row of each
  taken out. Task 1's own diff then holds its own rows alone.
- [ ] **Step 5: Mutants:** from PKR-0007's list, one at a time.
- [ ] **Step 6: Docs.** CTR-UA-0078 and its pointers in `accounts.md`, the decision entries and the registry specs:
  BUILT for the contract part with the SHA and the measured gas, UNAUDITED.
- [ ] **Step 7: Gate** (this task's diff is no PQZ change). Local, through `scripts/capped`: the touched `test/ua` files
  at the default set, the mutants, the release build with `scripts/size_gate.py`, `scripts/format.sh --check`, the docs
  checks. The rest runs once, with the branch's round matrix on CI (its own `src/pqz` changes set that matrix's scope).
  CI leaves `test/modules/*` out at the other three sets: `script/pqz/at-set.sh --clean others modules` runs locally
  then, without an outer `capped`.
- [ ] **Step 8: Review** by a fresh agent (skill `scaas-review`); it merges with the branch.

## Task 2: Follow-up to L3 Tasks 1 and 12: a step B's seed names the auditor and the opening keys (PQP-0064, PQP-0090)
**Files:** as L3 Tasks 1 and 12 list them (`F/derive.rs`, `F/prove.rs`, `CK/src/pqz-pool.js`, the generator's stage
`seeds`, `V/seeds.json` at the three pool sets). Both tasks are built on `pqz-pool-l3-build`, a step B's seed there as
the merged form's: this task changes the built code, regenerates `seeds.json` and runs both tasks' mutants again.
**Edit, "Produces" of both tasks.** A step B's `seed_out` takes, after `be64(kv_a)`: the epoch auditor's UA (zero
without the auditor copy), then the `keccak256` of the recipient's and of the auditor's opening KEM key it seals to (of
the empty string where there is none). They are named inputs of the step-B command. A merged withdraw's and a ragequit's
seeds stay as PQP-0064 has them, and reading `w` from a payout's blob by that seed stays the merged form's; a step B's
`w` comes from `wMemo`.
- [ ] **Tests added.** Task 1: `seeds.json` rows for a step B with the auditor copy and openings, without the copy, and
  without openings, read by `clientkeys` and `ua-rs`. Task 12, in one process, each beside an unchanged retry (same
  openings, no `SeedReused`) as control: the recipient's opening key replaced under the same UA and version; the
  auditor's likewise; another auditor UA with equal keys and version: each a new seed and guard entry, no `SeedReused`.
  A merged withdraw's row does not depend on the three inputs.
- [ ] **Mutants added** (`POOL_TASK=12`): the auditor's UA left out; the recipient's opening hash left out; the
  auditor's left out; the two hashes swapped (killed by the vector row); the merged seed given the new inputs.

## Task 3: Edit to L4 Task 7: the batch's transport and who is asked (CLI-RPC-0004, CLI-RPC-0005, CLI-RPC-0006)
**Files:** Modify `clients/scaas-rpc/src/{evm,pool}.rs`, `clients/scaas-rpc/tests/{evm_fakes,pool,anvil}.rs`.
**Edit, "Produces" gains:**
- A call with no `to` at the pin's block hash, by the built whole-request call (`call_tx_at`).
- **Halving:** a batch answered by any error of the call or by another length is halved and asked again **of the same
  node**, each form (hash, words) apart; a refused batch of one UA is asked of the view plainly; that refused is a
  failed call. A timeout or a transport failure is a failed call and is never halved. The size and form a node accepted
  hold for it for the rest of the read.
- **Start:** under failover a read starts at the node the caller names and goes on in cyclic order, the nodes before the
  start included; a discovered node is still never asked for these reads.
- **Groups:** under the majority option the caller names the agreeing group; the candidates are every set of ⌊n/2⌋ + 1
  that CLI-RPC-0006 lets decide, in one fixed order, taken cyclically among those not asked, one without the endpoint
  that did not answer first. CLI-RPC-0005's steps stay. The named group is SPECIFIED only (ZAP-0056):
  reused if the Zether pool's L4 has built it, else built here, once. The caller hands in the round (Task 4).
- [ ] **Tests:** PKR-0005's order cases (the groups and their order, discovered nodes, the start at the second node
  reaching the first); PKR-0003's revert cases and its case of one node of three refusing 1,024 and answering two
  batches of 512; PKR-0002's nodes that refuse 1,024, then 512, and creation code.
- [ ] **Mutants:** PKR-0005's groups as rotations alone and a read ended at the list's end; PKR-0003's batch answers
  compared as returned, a later endpoint's revert final, the first's a failed call; a half sent to another node; a group
  of discovered nodes alone; PKR-0002's batch halved by what the wallet holds.

## Task 4: Edit to L4 Tasks 6 and 8: records, the cache, the cursors, the pin budget (PKR-0001, 0003, 0005, 0006)
**Edit, Task 6 "Produces" gains** (PQP-0117 "Kept"): the UA, version and part hashes each pending step B or link attempt
sealed to; the nodes or groups PKR-0005's round asked, with the endpoint that did not answer; a stopped read's
checkpoint. `each_kind_round_trips_sealed` and the hidden-set test cover them.
**Edit, Task 8:**
- The key's cache name `(registry, scope, ua, version)` becomes PKR-0001's: the token's registry, key class and scope,
  UA, version and pointer. An entry's two parts (the key bytes; the opening KEM key) are kept apart, each with the
  evidence of the read that returned it, which a later word never replaces. Only a scan's own read makes a kept part.
- The checkpoint gains a cursor for each rotation list of each generation, one set for each pool's scan.
- **When a scan opens,** everything kept is checked by PKR-0003 (the pin canonical, the evidence against the policy in
  force now, the bytes against their hashes), cursors and tails included; one failure rereads from position 0.
- **A long read** follows PKR-0006 and PQP-0117: no progress is judged; a source fails only by PKR-0006's causes; a read
  takes at most B pins (a named constant, 16, not a setting), lost pins counted; at B with work remaining, or with no
  source left, it commits nothing, keeps its checkpoint and the next scheduled scan resumes at the next source of the
  round; a length below a cursor taken under another source restarts at position 0.
- [ ] **Tests:** all of PKR-0001's; PKR-0003's on the opening check; PKR-0005's on the round, kept over a restart;
  PKR-0006's on the budget (a read complete at pin 16 commits, the control), the lost pins, the failed sources, the
  resume and the restart. `key_cache_keyed_by_registry_and_scope` becomes one test per field.
- [ ] **Mutants:** those the four rules list for these cases; `key-cache-ignores-scope` stays.

## Task 5: Edit to L4 Task 9: "Which keys" (PKR-0002, PKR-0003, PKR-0006, PKR-0007's views; PQP-0092)
**Edit, "Produces":** the key-version lists and key bytes for the UAs a page names stay as written. The clauses on
pending obligations and on the active auditor are **replaced**: at every scheduled read, the followed set of the pin;
each generation's list length and tail to that length in pages of 1,024; the current word, through the token's registry,
of each followed UA not confirmed, in PKR-0002's order; the words of all only where no cursor serves; then each part not
held of the entry a word names. `P/keys.rs` holds the batch's creation code (PKR §4): it checks each view call for
success and 128 B and answers one zero byte, then the hash or the words. A pin's units are PKR-0003's. A read commits
only under PKR-0006's condition for **that pin's** followed set.
- [ ] **Tests:** all of PKR-0002's cases but the two on refused batches (Task 3); PKR-0003's on units and majority;
  PKR-0006's on passes over several pins. The creation code runs on a real EVM (anvil, opt-in), a hash beginning `0xEF`
  among the cases. `pending_obligation_reads_the_current_record_every_read` is **removed**;
  `active_auditor_read_without_a_blob_naming_it`, `build_after_auditor_rotation_needs_no_read` and Task 9's other two
  tests stay.
- [ ] **Mutants:** those PKR-0002, 0003 and 0006 list for these cases; `auditor-read-only-when-named` stays.

## Task 6: Edit to L4 Tasks 10 and 34: the schedule, a missing part, the waits (PKR-0002, PKR-0005; PQP-0117)
**Edit, Task 10:** a scan commits without a part it recorded missing; operations that do not use it go on.
`pqz_anon_notes` answers PKR-0005's waits by name, a party named only where the answer establishes it. A token whose
registry lacks the length views is refused by a named error, zero sends. L4's controller call 3 stands: the SDK runs no
schedule; the call's documentation has the app call the scan at times that do not follow what the wallet owes, and no
SDK path calls one because something is owed. **Edit, Task 34:** no request of a scan differs by which pending record
is the wallet's own.
- [ ] **Tests:** PKR-0005's on commits, waits and the parties named; PKR-0003's on the registry without the views;
  PKR-0002's equal traces run through `pqz_anon_scan` in Task 34 (a wallet that owes and one that does not).
- [ ] **Mutants:** the commit held for a missing part; the old entry, or the superseded opening part, used while the new
  one is missing; the recipient named for every wait; a scan called because a step B is owed.

## Task 7: Edit to L4 Tasks 23, 27, 30, 31 and 32: step B's continuation (PKR-0003, PKR-0004; PQP-0100)
**Edit, Task 30:** a step B is built from the first bundle until its step-A record is in a committed scan; after that
from the held entries the current words name. **Before it seals,** every build makes PKR-0003's local comparison for
every answer it uses (the first bundle keeps PQP-0092's rule); a failure seals nothing and sends nothing. At each
scheduled scan a pending attempt whose record is in a committed scan is rebuilt when a UA, a version or a part's hash
differs from what it sealed to. A link waits for the auditor's key part alone. **Edit, Task 31:** the rules on expiry,
retry, the next relayer and a `dead` job stand; no answer of a relayer, job or verifier starts a key read or this
rebuild. In `pending_obligation_proceeds_by_its_own_rule_after_a_dead_job` a scheduled scan runs between the rotation
and the rebuilt step B. **Edit, Task 23:** for a step B and a link, the row of `STATEMENT_MISMATCH` and
`STATEMENT_VIEW_REVERTED` reads the chain again by the next scheduled scan, with no request before it. **Edit, Tasks 27
and 32:** a step 1's auditor leg and a hidden ragequit, where they seal to a held key, make the same comparison first,
with the same outcome.
- [ ] **Tests:** all of PKR-0004's; PKR-0003's interval case (nothing sealed, zero requests) and its pinned limit (a
  single eligible node's substitution is not refused); the interval case again on a hidden ragequit to an auditor with
  an opening key; PKR-0006's restore cases up to step B's landing. `STATEMENT_MISMATCH` and `STATEMENT_VIEW_REVERTED`,
  each for a step B and a link: zero requests before the next scheduled scan, a withdraw's own action as control.
- [ ] **Mutants:** the comparison left out of the ragequit; PKR-0004's list (its two on `seed_out` are Task 2's);
  PKR-0003's entry compared alone and its read made at use. `step-b-reproved-at-the-old-version` stays.

## Task 8: Edit to L4 Tasks 0, 36 and 37: entry, landing, docs
- [ ] **Task 0:** the entry record gains Task 1's merge SHA and the four views; missing, they stop L4 Tasks 7 to 10.
- [ ] **Task 36:** on the local chain, on an opening token, in separate runs: the recipient's key rotates between step
  A and step B; the auditor's likewise; the auditor is replaced after step B is first built and before step A lands. The
  recipient's rotation runs on a `PRECOMPILE` token too, in that phase. Each step B lands after one scheduled scan and
  the recipient spends it. The batch call runs against the deployed registry, with no predecessor and on a line of 16:
  record its gas a UA and the largest batch the node takes, beside the note's computed figures.
- [ ] **Task 37:** PKR-0001 to PKR-0006, PQP-0064, PQP-0092, PQP-0100, PQP-0117, the two lines of `scaas-rpc.md`,
  ARCH-POS-0031's Change, ARCH-POS-0047's status and the seal-guard sentence of `pq-zero-knowledge.md` to BUILT where
  code and tests exist; UNAUDITED. The clients spec's §28.16 question 4 and the L7 plan's Q4 gain PKR-0002's rule: the
  scan's times do not follow what the wallet owes.
- [ ] **Review and matrix:** L3 Task 26, L4 Task 38; Tasks 2 and 7 are in the cryptography area.

## Out of scope
The token and pool contracts, the node, the Zether pool, the taxed step B's further followed UAs (its own spec), a cap
on unconsumed step-A records and the scope-0 limit of the note's §6, point 3 (the owner's).
