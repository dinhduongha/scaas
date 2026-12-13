# PQZ pool op 13 `OP_POOL_MERKLE_HASH` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status (2026-12-13):** executed on `pqz-anonymity-build` but for Part C. Built: Tasks 0 to 13, 7a to 7d, 9a, 9b and
11a, and Task 14 (the status tags, the rule Changes and [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)). Not built:
Part C, Tasks 9c to 9g (controller call 15), whose rule Changes are written as SPECIFIED; the rewrite of
`docs/networks/evm.md`'s runbook and deploy-set text as built text waits for it. Open after Task 13: the 12 ragequit
(op 12) shapes per figure set are unresolved (PQP-0053); the caps on the precompile path and the published gas rows
are not measured. The header below is the plan as written on 2026-12-08. Everything this plan
builds is **UNAUDITED**. Written by Fable ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); it takes a Codex review by
`scaas-review` (owner 2026-12-08), looped until no P0 to P2 is open, before execution. **Tracks Falcon spec revision 10
(`4dca227fa`; revision 9, `da1608999`, was final until the owner's rulings of 2026-12-09).**

**Revision 1 (2026-12-08, Opus; plans from a settled spec, [ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)).** Follows
the Falcon spec [2026-12-08-fndsa-precompile.md](../specs/2026-12-08-fndsa-precompile.md) **revision 6** (`d219e4765`),
its §5 "Where it is built" and its §0 owner rulings as stated. Added: Tasks **7a to 7d** in Part A, before Task 8 (FP-3's
Rust export, FP-7's generator and whole vector file with the timed rows, FP-8, FP-15, FP-17), so the core tree is still
final at Task 8; Tasks **9a and 9b** (FP-2, FP-3's C# shell, FP-4, FP-5, FP-13 (e); the calibrated ML-DSA prices in the
genesis schedule of `chain/engine-pqz.json` and its four provisional siblings); **Part C**, Tasks **9c to 9g** (the
contract and deploy side, after Task 9); Task **11a** (FP-10's inputs and checker, FP-13 (h)). Changed: the spec table,
Global Constraints, Review Focus, File Structure, Controller calls 7 to 10, Tasks 8, 10, 11, 13 and 14, Execution
notes. **Tasks 0 to 7 are unchanged:** the spec forces no change in them.

**Revision 2 (2026-12-08, Opus), against the Falcon spec's revision 9, final** (`da1608999`; the owner closed its
review after Codex round 7). Revisions 7 to 9 move no rule placed before Task 8 (FP-3, FP-7, FP-8, FP-15): Tasks 0 to 8
and 7a to 7d are unchanged but Task 8 Step 4's walk. Changed: the spec table; Global Constraints (the pins, the
`legacy/` moves); Review Focus 8 and 10; File Structure; Task 9a (a fault returns no word and ends the node by
CTR-PQZ-0010's bounded termination); Task 9b (`PQ_KEY_DROPPED` for the three optional keys only, the required-field
failure for `mldsa44Gas` and `mldsa65Gas`, `PQ_PRICE_RAISED` for all five; the first-schedule test moved with the
genesis edit, its `pqz` comparison as it is; the provisional generator carries the optional keys and the provisional
check compares them with the `0x0` schedule); **Part C rewritten for §0 item 7, one deploy decider:** 9c (the
`probeGas` argument, the cap in the address, the metered cap test, every constructor caller), 9d (the Draft and
verify-only code to `legacy/`, two one-line refusals in `DeployBase`, no chain step with `UA_GEN_BOOK`), 9e
(`DeployBase`'s one per-kind function for the five kinds, `FNDSA_PRECOMPILE` beside `MLDSA_PRECOMPILE`, the profile;
the handoff code to `legacy/`), 9f (the chain step reduced to a sender), 9g (the deploy sets over both flags, the
matrix, the gas rows, the run-time profile, both e2e runs on Task 10's image); Task 11a (a calibration pass writes only
its run directory); Task 13 (the provisional checks unchanged); Task 14 (CTR-UA-0064, CTR-UA-0069, `docs/networks/evm.md`'s
runbook and deploy-set text); Controller calls 11 to 13 (were questions 1, 4 and 5); the Execution notes; the
questions. Dropped from the stopped draft toward spec revision 7 (`25c2011e5`): `deploy.sh evm`'s own refusal checks,
the probe outcomes and their binding, `FNDSA_PROBE_ABSENT`, the stale-`none` check, the script cap check, the
test-only seam. Review owed: this revision takes the plan's `scaas-review` before Tasks 9a to 9g, 11a and 13 run.
Open points: "Questions for the controller" at the end.

**Revision 3 (2026-12-08, Opus), after the Fable plan review of revision 2** (approve with fixes; P2 C-1 and X-1, the
rest P3). **C-1:** controller call 14 (the run-time profile reaches `DeployBase` under FP-13's key rule), built in Task 9d
with its confinement test and mutant; Task 9g's profile text follows it. **X-1:** Task 9g's real-node runs follow Task 11
Step 6 (the node image built from Task 11a's commit); its Consumes and the Execution notes say so. **X-2:** Task 9g's
local e2e answers every `ua` and `typed` row on the deployed Falcon wrappers. **X-3:** Task 9b states the price table's
property; Task 11a adds `price_table_read_by_add_schedule`. **X-4:** Task 13 writes the new schedule by `add-schedule.py`
only, the deep-copy route deleted (the script gains the five pool scalar fields). **X-5:** Global Constraints say no
*committed* schedule. **C-2:** Task 9c's wrong-length and zero-candidate cases for `MldsaVerifier` too, mutant
`mc-probe-not-exact`. **C-3:** Tasks 9d, 9f and 9g name the local chain's runner, `scripts/capped`, the start and the
stop; 9g logs per run and resumes. **C-4:** Task 9f runs the tests of `pq_verifiers.py`'s callers. **C-5:** the `legacy/`
moves go to `smartcontracts/evm/legacy/fndsa-precompile/`. **P-1:** the raise test at the three head positions, mutant
`ks-rise-after-head-only`. **P-2:** Task 7d's image check reads the `PQZ-START` line's `FnDsaKat` digest. **P-3:** `cargo
metadata` in a 1 GB scope.

**Goal:** build the PQZ precompile's Merkle hash op 13 in `pqz-core` and the Nethermind plugin, with its vectors, its
known answer in op 15, its four schedule prices and its place in the calibration, so that the owner's timed run (the
[L0/L1 plan](2026-12-02-pqz-anonymity-l0-l1.md)'s Task 30) can start.

**Architecture:** the op is a pure function of its input bytes: a 32-byte header, digests, 32 compressions, a result
of 64, 128 or 2,048 bytes, or a 32-byte zero word for a refusal. The compression is an optimised form beside the
reference one in `pqzh`'s pool hash, equal to it on every vector. `pqz-ffi`'s one precompile entry dispatches on byte
0 and reports the bytes it wrote; the plugin selects one of four fixed prices from the first three bytes and returns
exactly those bytes. No relation, statement, transcript or pool id moves. Op 15's digest gains `merkle_kat`, so
`POOL_SELFTEST` and `SET_DIGEST` move once.

**Tech Stack:** Rust 1.100.1 (`pqzh-ligero`, `pqz-stmt`, `pqz-ffi`, the fuzz crate), Python 3 stdlib (`gen_set.py`,
`pqz_kat.py`, `corpus.py`, `pool_ceilings.py`), Node (`clientkeys`, the wasm32 replay), C# (the plugin, `Calibrate`),
Foundry 1.9.0 only for the per-set runs a moved `PqzSet.sol` asks for.

**Spec** (settled; not reopened here; where this plan and a spec differ, the spec wins):

| Spec | Rules this plan implements |
|---|---|
| [L1 verify](../specs/2026-11-30-pqz-anonymity-verify.md) | [PQP-0054](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054) whole; [PQP-0051](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0051): `merkle_kat` in op 15, the four fields, "mentions the pool", "complete", the start-up refusals; [PQP-0053](../specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053): op 15's price never an op 13 price, the regeneration of `pool_ceilings` |
| [L0 core](../specs/2026-11-30-pqz-anonymity-core.md) | [PQP-0011](../specs/2026-11-30-pqz-anonymity-core.md#PQP-0011) (the compression `C`); [PQP-0111](../specs/2026-11-30-pqz-anonymity-core.md#PQP-0111): op 13's row of homes, the fuzz target, the wasm32 replay, the pre-gate edit list |
| [overview](../specs/2026-11-30-pqz-anonymity.md) | [PQP-0119](../specs/2026-11-30-pqz-anonymity.md#PQP-0119): the op 13 row, source (1) `<set>/merkle-op.json` |
| [L2 contract](../specs/2026-11-30-pqz-anonymity-contract.md) | read for the rows this plan generates: [PQP-0007](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007) and [PQP-0037](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0037) (the synthetic scenarios), [PQP-0027](../specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027) to PQP-0030 (the link's packed fields, op 14 only), §10.1's open items 1, 2 and 9. No contract code is built here ("What this plan takes of the L2 plan") |
| [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) | the Change of 2026-12-07; the two Changes of 2026-12-08 (the `PATH` sample and the execution bounds; the op numbers: the Merkle hash op 13, the self-test op 15) |
| [Falcon precompile](../specs/2026-12-08-fndsa-precompile.md), revision 10 (`4dca227fa`; revision 9 `da1608999`) | §5's share, with the §4 tests and mutants of each rule: FP-3 (the export), FP-7 (the generator and the whole file, timed rows included), FP-8, FP-15 and FP-17 in Tasks 7a to 7d; FP-2, FP-3's shell, FP-4, FP-5 and FP-13 (e) in Tasks 9a and 9b; Part C: FP-6 and FP-13 (g) in Task 9c, FP-16 in Task 9d, FP-9 and FP-13's "same rule" in Tasks 9e (`DeployBase`) and 9f (the sender), FP-11, the deploy sets and FP-13's standalone e2e in Task 9g; FP-10's inputs and checker and FP-13 (h) in Task 11a; FP-4's prices in Tasks 9b and 13; FP-18 in every task that moves a pin; FP-12 as a constraint; the docs in Task 14. §0 items 1 to 10 |

**Prior art:** the research spike `pqz-core/research/pool-insert-spike/` (`src/main.rs`: an unreduced external layer,
an op over a frontier; `sol/InsertSpike.t.sol`: the replay pattern; `RESULTS.md`). Research code: read it, do not link
or copy a file from it into a build; its mode byte and packing are not this op's (PQP-0054).

## Global Constraints

The [L0/L1 plan](2026-12-02-pqz-anonymity-l0-l1.md)'s Global Constraints apply unchanged: the machine rules, the
recipes R-ligero, R-stmt, R-ffi, R-gen, R-lint and R-ck, the order of Steps 5 and 6 (the commit first, then the
mutants against that SHA, then a commit that holds the mutant record only), generated files never hand-edited, no
machine or temp path in a committed file. In addition:

- **Sets:** pool sets `n2048-kmax1024`, `n2304-kmax4096` (the design and default set), `n2560-kmax16384`;
  `n2816-kmax65536` has no pool: op 13 has no price there, `merkle_kat` is not computed and op 15 stays the zero word.
- **`n2560-kmax16384` is a customer set:** it gets the op, its vector rows and its four prices as every pool set, and
  **no per-shape ceiling table**: its `pool-ceilings.json` rows keep bytes and kind only, informational, as today.
- **No timing by an agent.** Every time or price of op 13 is "not measured" until the owner's run. The spike's figures
  are not prices and no test pins one.
- **Gate once, on the final core tree.** Tasks 0 to 8, with 7a to 7d, hold every edit to `pqzh/ligero/src`, `stmt`,
  `ffi/src`, `ffi/offchain`, the gate scripts and the files their steps read (from Task 7a, among them
  `smartcontracts/vectors/fndsa/verify.json`, `pqz-ffi`'s manifest and lockfile and the vendored `core` group's pins). The
  full gate (Task 10) runs after Task 8 and is a post-check: nothing waits for its result. An edit to those paths
  after Task 8 restarts it.
- **Suites, sized per AGENTS.md.** A task runs its red test, its affected crate at `n2304-kmax4096`, its mutants and
  every pin it moves, old → new in the commit. A test whose answer differs per set (the accumulator bound, the vector
  rows, the digest) also runs at the two other pool sets. The task that moves `PqzSet.sol` (Task 5 only; Task 0 changes its generated comment alone, checked by bytecode identity) runs, at
  each of the four sets, one set at a time and with no outer `capped`, `smartcontracts/evm/script/pqz/at-set.sh <set>
  sensitive` and then `… at-set.sh <set> modules`, then the size gate. A bare `at-set.sh <set> test` is not used: its one
  compile exceeds the memory cap (the L0/L1 plan's controller call 24) and it does not build the pre-split releases at
  the set. Every forge directory at all four sets is the final CI matrix's; `test/modules` at the three other sets runs
  only locally. The full matrix runs
  once at the round's end on CI, dispatched by hand on the branch (`gh workflow run ci.yml --ref <branch> -f
  full=ci-full`; the owner's word, agents do not push).
- **Mutants:** the L0/L1 plan's runner, `runs/2026-12-02-pqz-pool-l0-l1-mutants.py`, with one new definition file per
  task, `runs/mutants/pqz-pool-l0-l1/merkle-<n>.py`, selected by `POOL_TASK=merkle-<n>`; record
  `runs/2026-12-02-pqz-pool-merkle-<n>-mutants.txt`. Each mutant names the test that kills it and that test's failure
  text; killed elsewhere is a survivor.
- **Interfaces are stated as properties.** A task names a function or a file where one exists on the tree; a new
  interface is described by what it must do and the tests that show it. The implementer chooses its shape and writes
  the choice into the commit body.
- **Branch:** `pqz-anonymity-build`. Commits local, staged by explicit path, `git commit --only -- <paths>`, the
  staged list read before each commit, no `Signed-off-by`, no push and no merge without the owner's word.

**Falcon and ML-DSA (revision 1).** In addition, for Tasks 7a to 7d, 9a to 9g and 11a:

- **The vendored inputs.** Every build that resolves falcon-rs reads `vendor/falcon-rs-0.4.0` and
  `vendor/falcon-rs-0.3.1` (the `core` group). In a worktree: `scripts/vendor.sh link <main checkout> core`, then
  `scripts/vendor.sh check`; a clean build installs and checks them itself (FP-15, Task 7d). They are never edited.
- **Mutants of vendored code** (FP-17): the `≤` → `<` mutant and the decoder mutants run on a private, disposable copy
  of the pinned sources, made at run time (`mktemp -d`), checked against the pin before the mutation; the build points
  at the copy (the means is the runner definition's, named in it); after the run `scripts/vendor.sh check` passes on
  the canonical tree. They still go through `scripts/mutant_guard.py` (deadline, restore).
- **What does not change** (FP-12): the key and signature formats; `ua-rs`, `clientkeys` and every `ua-*` (only their
  tests that read `chain-uids.json` follow its new fields, FP-18); the node's jobs, allow-lists and guards; the UA
  registry's storage, entries and typehashes; the other families. A task that finds it must change one of them stops
  and reports.
- **No Falcon price before the owner's run.** No committed schedule carries `fndsa512Gas` or `fndsa1024Gas` before Task 13.
  Test fixtures use small, pairwise distinct fixture values, never a figure presented as a price.
- **Contract runs** (Part C; AGENTS.md "Any other contract change", not a PQZ change): the task's own suites at
  `n2304-kmax4096` (**R-forge**: `cd smartcontracts/evm && CAPPED_MEM=3G ../../scripts/capped forge test --match-path
  '<paths>'`); then, at each of the three other sets, one set at a time and with no outer `capped`,
  `smartcontracts/evm/script/pqz/at-set.sh <set> sensitive` and then `… at-set.sh <set> modules`; then the size gate
  (AGENTS.md "Verify"). The deploy scripts' Python tests run as `python3 -I smartcontracts/evm/script/<test>.py`.
- **Plugin runs** (Tasks 9a, 9b): **R-cs** `PQZ_TEST_FILTER='<filter>' CAPPED_MEM=3G scripts/capped
  pqz-core/nethermind/run-tests.sh`, with the set's artifacts exported (Task 5's rule).
- **Pins** (FP-18), old → new in the commit that moves them: the CREATE2 addresses of the Falcon and ML-DSA verifiers
  (their constructors change and gain the gas argument, Task 9c), the registry and deploy-book addresses that follow,
  the size baseline, the verify paths' gas pins, the library pins (Task 10), `FnDsaKat`'s digest, the first-schedule
  pin of `SpecTests.cs` with the genesis schedule's three ML-DSA fields (Task 9b), `chain-uids.json`'s new profile
  fields with the client tests that read it. A figure not known before the run is "measured in the task", then
  recorded old → new.
- **Backup** (§5, FP-16): the deploy code that leaves the build (the Draft and verify-only paths, the superseded
  handoff) moves to `smartcontracts/evm/legacy/fndsa-precompile/` (this round's subdirectory, as `3zh-mldsa/` and
  `pqz-three-keys/` are theirs, with its entry in `legacy/README.md` naming the spec, FP-16 and the commit the code stood
  at) with the tests that pin it, not built and not tested; never deleted.
  `src/ua/MldsaVerifyOnly.sol` stays in `src/` with its own contract tests.
- **Mutant definitions:** `runs/mutants/pqz-pool-l0-l1/merkle-<task id>.py`, selected by `POOL_TASK=merkle-7a` and so
  on, records `runs/2026-12-02-pqz-pool-merkle-<task id>-mutants.txt`, as above.

## Review Focus

1. **A refused `PATH` read as a result.** The caller hands a 2,048-byte buffer and gets a refusal: the answer must be
   32 bytes, never the buffer's size. Tests: Task 3 (`refused_path_is_32_bytes`), Task 9
   (`MerkleHash_refused_path_returns_32_bytes`).
2. **`index = 2^32 − 1`.** `APPEND` takes 2,144 bytes and returns 64 (the root alone); `PATH` at that index takes the
   leaf as a right child at every level. Tests: Task 2 (`append_last_index_64_bytes`), Task 4's boundary rows.
3. **A word `≥ q` past the leaf.** `q` and `2^64 − 1` in one lane of the first, an interior and the last supplied
   node, in both modes; a check on the leaf alone passes every leaf negative. Tests: Task 2
   (`refuses_noncanonical_each_position`), mutant `m-merkle-canon-leaf-only`.
4. **The external layer's sum over 64 bits.** Only the Cauchy rows with every input word `q − 1` reach it; the
   Poseidon2 sums fit 64 bits. Tests: Task 1 (`opt_equals_reference_all_q_minus_1`), mutant `h-merkle-acc-u64`.
5. **An op 13 input the schedule does not price.** A header of one or two bytes, an unknown matrix or mode, any op 13
   input under a schedule without the complete pool set: the zero word, no native call, the price of a miss. Tests:
   Task 9 (`MerkleHash_miss_cases_price_and_no_native_call`).
6. **A Falcon verdict `FnDsa.sol` would not give.** The norm-equality row accepted and bound + 1 refused, each
   decoder-bound row, by the export, the plugin and forge alike. Tests: Task 7a (`FnDsaVectors.t.sol`), Task 7b
   (`wire_rows_through_export`), Task 9a (`FnDsa_wire_rows_through_plugin`); mutants `fs-norm-strict`, `fn-norm-strict`.
7. **A fault read as a word.** A falcon-rs code other than success, FORMAT and BADSIG, a caught panic, an illegal
   status: a fault, never the word 0. Tests: Task 7b (`return_class_mapping`), Task 9a
   (`FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time`).
8. **A backend chosen by anything but `DeployBase`.** Per kind the flag, the profile, the fork block and code at the
   CREATE2 address `DeployBase` computes decide; a missing wrapper refuses by name, never Solidity; the cap is in the
   address. Tests: Task 9e (`wrapper_missing_refused`, `lowered_cap_other_address`), Task 9c (the cap property).
9. **A dropped key or a raised price.** Every later schedule keeps each activated key at a price at most the earlier
   one, the whole list read, a restart past the transition included. Tests: Task 9b.
10. **A send before a refusal.** The sender simulates every creation, then sends, the `0x0142` creation included; a
   revert or a read failure sends nothing. Tests: Task 9f (`revert_refused_zero_sends`).

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `pqz-core/stmt/src/pool.rs`, `pqz-core/ffi/src/lib.rs`, `pqz-core/ffi/src/selftest.rs`, the self-test's tests and fuzz target, `pqz-core/nethermind/` (plugin, `Calibrate`, `corpus.py`), `gen_set.py`'s comment and the five `PqzSet.sol`, `pqz-core/nethermind/run-tests.sh` and list 27's `run_tests` helper (Task 0's list) | the self-test moved from op 13 to op 15; the plugin test runner's exit status | 0 |
| `pqz-core/pqzh/ligero/src/pool/hash.rs`; test `pqz-core/pqzh/ligero/tests/pool_hash.rs` | the optimised compression beside the reference; the `z_i` table per matrix | 1 |
| `pqz-core/stmt/src/pool.rs`, `pqz-core/stmt/src/lib.rs` | the op's number; byte 0 = 13 leaves the frame decoder | 2 |
| `pqz-core/ffi/src/` (a module for the op), `pqz-core/ffi/src/lib.rs`; test `pqz-core/ffi/tests/pool_merkle.rs` (new) | the op, both modes, its refusals; the dispatch | 2 |
| `pqz-core/ffi/src/lib.rs`, `pqz-core/ffi/pqz_ffi.h`, `pqz-core/ffi/tests/c_abi.c`, `pqz-core/ffi/wasm/lib.rs`, `pqz-core/ffi/run.sh`, and the callers the chosen ABI moves (Task 3's list) | the native boundary: status and bytes written | 3 |
| `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`, `smartcontracts/vectors/pqz/pqz_kat.py`, `smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` (new, generated); test `pqz-core/ffi/tests/pool_vectors.rs` | the fixture-independent rows, their independent Python check, their first reader | 4 |
| `pqz-core/ffi/src/selftest.rs`, `pqz-core/params/sets/gen_set.py`, `pqz-core/params/sets/test_gen_set.py`, the five `PqzSet.sol`, `PqzSetIds.cs`, `smartcontracts/vectors/pqz-pool/<set>/selftest.json` | `merkle_kat`; `POOL_SELFTEST` and `SET_DIGEST`, once | 5 |
| `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`, `clients/clientkeys/scripts/pqz-pool-vectors.mjs`, `smartcontracts/vectors/pqz/pqz_kat.py`, the regenerated rows | the link's packed fields in the rows the gate reads (op 14 only) | 6 |
| `pqz-core/fuzz/targets/pool_merkle.c` (new), `pqz-core/fuzz/targets/precompile.c`, `pqz-core/fuzz/src/lib.rs`, `pqz-core/fuzz/seeds.py`, `pqz-core/fuzz/build.sh`, `pqz-core/fuzz/run.sh`, `pqz-core/fuzz/README.md` | the fuzz target | 7 |
| `pqz-core/gate.sh`, `pqz-core/gate-controls.sh`, `pqz-core/ffi/vectors/run.sh`, `pqz-core/ffi/vectors/replay_wasm.mjs`, `.github/workflows/ci.yml`, `.github/ci_changes.py` | the gate's steps for op 13 | 8 |
| `pqz-core/nethermind/Nethermind.Pqz/{PqzChainSpecEngineParameters,PqzPrecompile,Native}.cs`, `Nethermind.Pqz.Test/{SpecTests,PqzPrecompileTests}.cs` | the four fields, the schedule check, the price selection, the returned length | 9 |
| `runs/<date>-pqz-gate-<sets>-summary.txt`, `pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs`, `pqz-core/nethermind/runs/` | the gate's record; the library pins | 10 |
| `pqz-core/nethermind/Calibrate/{Program,Pool}.cs`, `pqz-core/nethermind/corpus.py`, `pqz-core/nethermind/Dockerfile`, `Dockerfile.dockerignore`, `pqz-core/nethermind/calibrate.sh`, `pqz-core/nethermind/README.md`, `pqz-core/nethermind/pool_ceilings.py`, `test_pool_ceilings.py`, `pool-ceilings.json` | op 13 in the calibration; the per-shape ceilings; the `--dry` rerun | 11, 13 |
| `pqz-core/nethermind/pool-evm-bounds/` (new: a forge project of its own, its README and result file), `pqz-core/nethermind/pool_ceilings.py`, `test_pool_ceilings.py` | the EVM-side execution bounds the ceilings need before L2 exists | 12 |
| `pqz-core/ffi/src/bin/fndsa-vectors.rs` (new), `smartcontracts/vectors/fndsa/verify.json` (new, generated), `smartcontracts/vectors/fndsa/check.py` (new), `pqz-core/ffi/Cargo.toml`, the lockfiles over `pqz-ffi`; tests `pqz-core/ffi/tests/fndsa_vectors.rs`, `smartcontracts/evm/test/ua/FnDsaVectors.t.sol` (new) | the Falcon vector file, its independent check, its first readers; the pinned falcon-rs dependency | 7a |
| `pqz-core/ffi/src/fndsa.rs` (new), `pqz-core/ffi/src/lib.rs`, `pqz_ffi.h`, `tests/c_abi.c`, `run.sh`, `README.md`; test `pqz-core/ffi/tests/fndsa.rs` (new) | the Falcon C ABI export | 7b |
| `pqz-core/fuzz/targets/fndsa.c` (new), `pqz-core/fuzz/src/lib.rs`, `seeds.py`, `build.sh`, `run.sh`, `README.md` | the Falcon fuzz target | 7c |
| `pqz-core/nethermind/{build-image.sh,ffi-hashes.sh,Dockerfile,Dockerfile.dockerignore}` | clean builds with the vendored crates; the licence notice; the image check | 7d |
| `pqz-core/nethermind/Nethermind.Pqz/{FnDsaPrecompile,FnDsaKat,Addresses,Native,PqzChainSpecEngineParameters,PqzReleaseSpec,PqzPrecompileProvider,PqzPlugin}.cs`, `Nethermind.Pqz.csproj`; tests `Nethermind.Pqz.Test/FnDsaTests.cs` (new) | the Falcon precompile, its keys and start-up rows | 9a |
| `PqzChainSpecEngineParameters.cs`, `PqzPlugin.cs`, `pqz-core/nethermind/chain/{patch-chainspec.py,add-schedule.py,provisional-rows.py,check-provisional-ids.py,RUNBOOK.md,engine-pqz.json}`, the four `engine-pqz-provisional-<set>.json`; tests `Nethermind.Pqz.Test/ScheduleRulesTests.cs` (new), `Nethermind.Pqz.Test/SpecTests.cs` (the first-schedule test) | keep, no rise, the genesis guard; the calibrated ML-DSA prices at genesis; the provisional files' optional keys | 9b |
| `smartcontracts/evm/src/ua/{FnDsa,MlDsa}.sol`, `test/helpers/FndsaTestPrecompile.sol` (new), a metered test backend (new), every caller of either constructor (`script/DeployBase.sol`, `test/helpers/{DeployHarness,MldsaKit}.sol`, `script/pq_verifiers.py`, `pqz-core/nethermind/chain/e2e.py`); tests `test/ua/{FnDsa,FnDsaVectors,MlDsa}.t.sol` | the verifiers' constructors, `probeGas`, the cap in the address (FP-6, FP-13 (g)) | 9c |
| `smartcontracts/evm/script/DeployBase.sol` (two refusals; the run-time profile under the key rule, controller call 14), `smartcontracts/scripts/deploy.sh` (`evm`: no chain step with `UA_GEN_BOOK`), `test/helpers/DeployHarness.sol`; to `smartcontracts/evm/legacy/fndsa-precompile/`: the Draft and verify-only code of `script/{pq_verifiers.py,DeployBase.sol,DeployUAGen.s.sol}` and the tests that pin it; tests `test/ua/UADeploy.t.sol` | the Draft and verify-only refusals (FP-16) | 9d |
| `smartcontracts/evm/chain-uids.json`, `script/DeployBase.sol` (the per-kind function, `FNDSA_PRECOMPILE`, the deploy JSON), `smartcontracts/scripts/deploy.sh` (`evm`: the env loop), `test/helpers/DeployHarness.sol`, the client tests that read `chain-uids.json`; to `legacy/fndsa-precompile/`: `_pqPrecompiles`' ML-DSA part, `_mldsaPrecompile`, the handed-in branch of `_mldsaVerifier`, the ML-DSA part of `script/PqPrecompileProbe.sol`, the tests that pin them; tests `test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol` | `DeployBase` decides each of the five kinds; the profile; the two flags | 9e |
| `smartcontracts/evm/script/pq_verifiers.py` (reduced to the sender), `smartcontracts/scripts/deploy.sh` (`evm`); to `legacy/fndsa-precompile/`: its probe, candidate and cap-check code with the old `script/test_pq_verifiers.py` cases; tests `script/test_pq_verifiers.py` (the sender's), `test/ua/UADeploy.t.sol` | the chain step as a sender | 9f |
| `smartcontracts/evm/script/deploybook.py`, `smartcontracts/scripts/deploy.sh` (the set check), `script/onchain/{mldsaalt.sh,MldsaAlt.s.sol,mldsa_on.py,mldsa_on_local.sh,matrix.sh,verifiers.py}`, the gas-row writer, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/{copy.sh,e2e.py}`; tests `script/test_deploybook.py`, `script/onchain/test_mldsa_on.py` | the deploy sets over both flags, the matrix, the gas rows, the run-time profile and the e2e runs | 9g |
| `pqz-core/nethermind/Calibrate/{Program,PqVerify}.cs`, `corpus.py`, `calibrate.sh`, `pq_price.py` (new), `test_pq_price.py` (new), the `calib` stage | the Falcon and ML-DSA calibration inputs and the price checker; a pass writes only its run directory | 11a |

## What this plan takes of the L2 plan

The [L2 plan](2026-12-05-pqz-anonymity-l2.md)'s banner names the parts the Change of 2026-12-07 supersedes. The
contract layer is not built before L1's exit gate, the calibration (PQP-0053; the contract spec's "Build when"), and it
is built on its own branch. So **this plan takes none of the contract code**: it delivers what those tasks consume, and
each superseded task stays an L2 task, revised in that plan's own fix round: a Fable task, started as soon as this
plan's review is clean (owner 2026-12-08), and landed before the L2 plan's Task 0.

| L2 plan item | Home | What this plan delivers to it |
|---|---|---|
| Task 5: the note tree (lazy insert, the op path and the Solidity path, the token's checks in order, `PoolMerkleHashFailed()`, the differential over both paths) | L2, revised | the op (Tasks 1 to 3); `merkle-op.json` with the insert sequences and each scenario replayable from the file alone (Task 4) |
| Controller call 4: the forge stand-in, which gains op 13 from both sources | L2, revised | source (1), `merkle-op.json`; the rule that a refusal is 32 bytes and a result 64, 128 or 2,048 |
| Controller call 5 and Task 9: the stage `entries` records each scripted entry's op 13 calls (source 2, `entries.json`) | L2, revised; code under `test-hooks` only, its affected steps, no full gate | the precompile entry the stage calls for the native answer, usable with no edit to a file compiled without `test-hooks` (Task 3's property) |
| Tasks 14 to 17: the packed `out` and link fields, their length and canonical tests, the four statement views | L2, revised | the link's packed rows that L0's generators own (Task 6); the contract's decoder, its ABI and every other encoder stay L2's and the other layers' (§10.1 open item 4) |
| Task 18: the association tree by `APPEND` and `PATH`, the exclusion, the frontier repair | L2, revised | the `PATH` mode; the synthetic scenarios of PQP-0007 and PQP-0037 as rows (Task 4) |
| Task 26: the gas pins and the stand-in's charge (the selected price once, no length term) | L2, revised | the four prices, after the owner's run |
| Task 28: `APPEND` and `PATH` through the real token and plugin in the deploy e2e | L2, revised | the plugin with the op and a complete schedule (Tasks 9 and 13) |

## Controller calls (the owner may override each)

1. **The file and the stage.** `merkle-op.json` is written by a stage `merkle` of `pqz-pool-vectors`, which reads no
   other stage's rows; `--check` regenerates it byte for byte. It carries `"inputs"` as every stage file does
   (the L0/L1 plan's call 5), holding the hash rows it compares the empty root with.
2. **`selftest.json` carries `merkleKat` and the four op 13 answers** it hashes, beside `poolKat`; `gen_set.py` checks
   them as it checks the ids today.
3. **The tests that name ops 13 and 15 as unknown ops** (`pqz-core/ffi/tests/common/mod.rs`, the rows `"op 13"` and
   `"op 15"`): Task 0 moves the `"op 15"` row to op 16 (op 15 is then the self-test); Task 2 drops the `"op 13"` row
   (op 13 then answers by its own rule, tested in `pool_merkle.rs`).
4. **Refused inputs are timed as separate controls** in the owner's run, never inside a valid input's p99: PQP-0054
   allows that or a proof that the refusal path is bounded by the priced work, and the control is the simpler one.
5. **The per-shape ceilings are built here, from the L0/L1 plan's Task 29 as revised.** The tree at `5aa62d0e6` holds
   the earlier `pool_ceilings.py` (one figure per key; `test_pool_ceilings.py` has none of the revised tests). Task 11
   executes that task's revised Steps 1 to 5 unchanged but for `larger_set_lower` at the customer set (Global
   Constraints; Task 11) and adds only op 13's parts; the L0/L1 plan is not edited for it.
6. **At a set without a pool the native op refuses every op 13 input** (the 32-byte zero word), as ops 8 to 12, 14 and
   15 answer `…00` there. PQP-0054 states the plugin's side only (no price at such a set, so the input is a miss and never
   reaches the library); this is the fail-closed answer for a direct caller of the library.
7. **The Falcon generator's home and the `ua` rows' source** (revision 1). FP-7 names no generator. It is a
   `pqz-ffi` binary (Task 7a): falcon-rs is `pqz-ffi`'s dependency from then on, and `ua-rs` cannot be its dependency
   (`ua-rs` depends on `pqz-ffi`) nor change (FP-12). The `ua` rows' `ua_msg`, key and signature are therefore copied
   from the Falcon rows `ua-rs` already writes into `smartcontracts/vectors/ua/rs_signatures.json`, its digest in
   the file's `"inputs"`; the generator signs only the `wire` rows.
8. **The export's three statuses** (FP-3: "the values by the plan"): verdict 0 is `0`, verdict 1 is `1`, the fault is
   `2`; any other value is illegal. An unknown degree argument is the fault status (a caller's bug, never a word).
9. **Forge reads the vector file before Task 8** (Task 7a): the `wire` adapter over `Falcon.verify` and the
   predicate controls are test-only files, so a row that `FnDsa.sol` answers differently is found while the file can
   still change. The verifier's own readers (FP-6) stay in Part C.
10. **One image build for Tasks 11 and 11a.** Task 11a lands between Task 11's Step 5 and Step 6, so the calib images
   are built once, from a tree that holds both.
11. **The Falcon keys in the local e2e before calibration** (revision 2; was question 1). Task 9g's local e2e uses
   run-time fixture price values in the local copy's own chain spec only: never committed, never written through
   `add-schedule.py`, named as fixtures in its log. Task 9g's precompile-path run does not wait for Task 13.
12. **Who writes the rule text** (revision 2; was question 4). A new or changed rule text (the Changes of Task 14,
   `docs/networks/evm.md`'s runbook and deploy-set text) is written by a Fable agent ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); the
   spec's exception for Opus covers the spec only. Recording an owner ruling in `docs/decisions/` (Task 14's entry
   holding the spec's §0) is a doc edit by Opus.
13. **The audit prompt that names the Draft and verify-only paths** (FP-16; revision 2; was question 5) is not tracked
   in the repository: the controller updates it. It is not a plan task.
14. **The run-time profile in `DeployBase`** (controller call 2026-12-08, revision 3; the Fable plan review's C-1).
   FP-13's key rule extends to `DeployBase`: a run-time profile, a file named by an environment variable, is read only
   when its key equals the chain id and the block-zero hash read from the node; otherwise `chain-uids.json` alone. A
   production chain is never matched by a local copy's key. It is built in Task 9d, before the first `deploy.sh evm` case
   that needs it, with its confinement test (`runtime_profile_other_genesis_unused`: a profile keyed to another
   block-zero hash is not used) and a mutant (`dp-profile-any-genesis`); Task 9g applies the same rule in
   `script/pqz/e2e.py`.

15. **Part C leaves this round** (owner 2026-12-09). Tasks 9c to 9g are layer L2 of the UA kinds: verifier constructors, `legacy/` moves, `DeployBase`, the
   chain step, deploy sets, gas rows and the e2e runs. Bottom-up ([ARCH-POS-0022](../../review.md#ARCH-POS-0022)) builds
   them only after this plan's L0/L1 work, Task 9a's Falcon precompile included, is reviewed clean and merged. This
   round builds Tasks 8, 9, 9a, 9b, 10, 11, 11a, 12 and Task 14's L0/L1 docs, then stops (Task 13 waits for the owner's
   run). Tasks 9c to 9g and Task 14's contract and deploy docs run in a later round, with their text unchanged; no
   ruling of the Falcon spec's §0 is reopened. Nothing kept here consumes them: Task 9g's real-node runs already wait
   for Task 11's image, and the owner's run times the precompiles, not the contracts. "Task 14 after 12 and 9g" in the
   Execution notes reads "after 12" for this round.

16. **Group ends for the gates** (owner 2026-12-09, ARCH-POS-0043). Each task: red first, its own checks at the
   default set (`n2304-kmax4096`), its mutants, the build, format. Group 1 is Tasks 8, 9, 9a and 9b, closed by Task 10's
   full gate at the four sets. Group 2 is Tasks 11, 11a and 12. A task's "at the four sets" steps move to its group's
   end.

17. **The chain scripts' self-checks run in CI** (controller call 2026-12-09, after Task 9b). The `pqz` job's step that
   runs `check-provisional-ids.py` on the committed files is followed by one that runs `--check` of
   `add-schedule.py`, `patch-chainspec.py`, `provisional-rows.py` and `check-provisional-ids.py` (Task 9b's refusals and
   the generator's and the check's optional keys), so a later edit that breaks one fails CI, not only a local run.

## Resolved questions (owner 2026-12-08)

1. **The `PATH` rows over the 1,000-insert tree are a fixed sample of 32 leaves**, per set and matrix, not one row per
   leaf (about 1.6 MB of hex for the three sets against about 50 MB [computed from the row lengths]). The rule and the
   indices are PQP-0054's; Task 4 writes them.
2. **The execution bounds the ceiling regeneration needs before L2 exists** (PQP-0053, "The codec before L2 exists")
   come from a forge harness, measured as the spike measured, and are recorded as conservative bounds with their
   justification: Task 12. L2's own measurement replaces them.
3. **The L2 plan's fix round** runs right after this plan's review is clean ("What this plan takes of the L2 plan").

---

## Part A: the core, before the gate

### Task 0: The pool self-test moves from op 13 to op 15

The owner's ruling of 2026-12-08 ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day): the Merkle
hash op takes op 13 and the self-test, built as op 13 on this branch and never released, moves to op 15. No proof,
statement, pool id, digest or vector row moves: the self-test's preimage and the pool id rule hold no op number, and
the pool transcript seed binds the op byte of ops 8–12 and 14 only. The proof ops stay exactly 8–12 and 14.

**Files** (the inventory at this plan's commit; the implementer first re-runs `grep -rn` for `13, 0, 0, 0`,
`0d00000000`, `OP_POOL_SELFTEST`, `OpPoolSelftest`, `pool_op13`, `op13`, `op 13`, `8..=14`, `8–14` and `8 to 14` over
`pqz-core/` (outside `research/` and `legacy/`), `runs/mutants/pqz-pool-l0-l1/` and `.github/workflows/ci.yml`, and
adds any further site to the commit body):
- **Code with the byte:** `pqz-core/stmt/src/pool.rs` (`OP_POOL_SELFTEST` and its pin test; the header at lines 4 and 22: "statements and
  proof rows for ops 8–12 and 14", 15 the self-test), `pqz-core/ffi/src/lib.rs`
  (the dispatch), `pqz-core/fuzz/src/lib.rs` (the oracle), `pqz-core/fuzz/seeds.py` (its header, lines 12 and 20–24, and lines 102, 136, 172–177: the
  generic seed's probe, the dedicated keys `8–12, 14, 15`, the three unprefixed self-test seeds under 15),
  `pqz-core/fuzz/targets/pool_op13.c` renamed `pool_op15.c` **with `POOL_OP` 15** (the shared header prepends that
  value; a target named `pool_op15` still compiles with 13), `pqz-core/fuzz/build.sh`, `pqz-core/fuzz/run.sh`,
  `pqz-core/gate.sh`, `pqz-core/gate-controls.sh`, `pqz-core/nethermind/Nethermind.Pqz/{PqzChainSpecEngineParameters,
  PqzPrecompile,SelfTest}.cs` (`OpPoolSelftest` 15; `IsPoolOp` exactly `8, 9, 10, 11, 12, 14`, as `stmt` has it, never
  "8 to 14 but the self-test"; the start-up message names 6 and 15), `pqz-core/nethermind/Calibrate/{Program,Pool}.cs`
  (`Program.cs`' `poolOps` check stops at 14 today: `--ops 15 --dry` must still enter the pool dry run),
  `pqz-core/nethermind/corpus.py`, `pqz-core/ffi/vectors/replay_wasm.mjs`, `pqz-core/gate-controls.sh`'s fuzz stubs (the
  seed stub also writes the four-zero-byte seed under `seeds/pool_op15/`; the binary stub, on its replay, reports
  `0f00000000`, two `PQZ_FFI_OK` statuses and two copies of the design-set digest through the runner's observation).
- **Tests:** `pqz-core/ffi/tests/{pool_init,pool_precompile,pool_fault}.rs`, `pqz-core/ffi/tests/common/mod.rs`
  (controller call 3), `pqz-core/ffi/tests/pool.rs`, `pqz-core/ffi/offchain/tests/pool.rs`,
  `pqz-core/nethermind/Nethermind.Pqz.Test/PqzPrecompileTests.cs`.
- **The runner:** `pqz-core/nethermind/run-tests.sh` (Task 0 is its first use in this plan; the repair formerly in
  Task 5) and the mutant helper that calls it.
- **Mutant definitions** whose patch site, filter or expected failure text names the old byte or test:
  `runs/mutants/pqz-pool-l0-l1/22.py` (the exact and prefix patch sites of the dispatch), `27.py` (both filters, the
  expected names), `rxcore.py` (the `pool_fault` failure name), `circuit_cache.py` (the "before op 13" diagnostic);
  descriptions only in `rv14.py`, `rv6.py`, `rxe1.py`, `rxrep.py`; the active mutant names `pc-op13-prefix-only`,
  `pl-op13-always` and `pl-op13-miss-price` become `pc-op15-prefix-only`, `pl-op15-always`, `pl-op15-miss-price`. Run records of earlier commits keep their labels.
- **Comments and descriptions:** `pqz-core/ffi/src/selftest.rs`, `pqz-core/ffi/Cargo.toml`, `pqz-core/ffi/build.rs`,
  `pqz-core/ffi/pqz_ffi.h`, `pqz-core/fuzz/targets/pool_op.h`, `pqz-core/fuzz/README.md`, `pqz-core/ffi/offchain/src/lib.rs`,
  `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`, `pqz-core/ffi/src/fixture.rs`, `pqz-core/ffi/src/pool.rs`,
  `pqz-core/ffi/tests/{ffi,pool_once,pool_oom}.rs`, `pqz-core/stmt/src/lib.rs`, `pqz-core/pqzh/ligero/src/pool/rel.rs`,
  `pqz-core/pqzh/ligero/src/transcript.rs` ("proof ops 8–12 and 14"), `pqz-core/artifact/Dockerfile.dockerignore`,
  `pqz-core/nethermind/{Dockerfile,Dockerfile.dockerignore,build-image.sh,ffi-hashes.sh}`,
  `pqz-core/nethermind/Nethermind.Pqz/PqzPlugin.cs`, `.github/workflows/ci.yml` (lines 53 and 1077–1079: the dedicated targets `pool_op8` to `pool_op12`, `pool_op14`,
  `pool_op15`; the oracle test `op15_expectation_exact` and `0f00000000`),
  `pqz-core/params/sets/gen_set.py` (its own description and the comment it writes), then the five `PqzSet.sol`.
- Research code (`pqz-core/research/`) keeps its numbers.

**Required properties:**
- The self-test answers exactly the five bytes `0f 00000000`, with the same digest, price (`poolSelftestGas`), caching,
  fault handling and schedule gating as before, in `pqz-ffi` (precompile and existing C ABI), `pqz-offchain`'s
  `pool_selftest_digest()`, the wasm32 entry, the fuzz oracle and the plugin.
- `0d 00000000` is no longer the self-test: until Task 2 the library answers it `…00`, and the plugin treats it as a
  miss (`MinGas + 3`, no native call). Task 9 changes the plugin side (its Step 1).
- The plugin's proof-row set is exactly ops `8–12, 14`: under an otherwise complete schedule an extra row with op 13 or
  op 15 is refused at start-up, never counted as a pool row; an ordinary row naming op 15 is refused as op 13 was.
- `Calibrate`'s selection treats `8–12, 14, 15` as today's pool group: `--ops 15 --dry` alone enters the pool dry run
  and prints its summary; it never exits 0 having run nothing.
- The renamed fuzz target sends byte 15, and its four-zero-byte seed reaches the self-test at a pool set (the pinned
  non-zero digest).
- `run-tests.sh` exits with the status of `dotnet test`, a build failure included, fails when a filter executed no test,
  and prints the failed tests' lines of **its own** log; today it returns success either way. List 27's command runs it
  directly and keeps its exit status (today it reads the newest `*-test-filtered.txt`, another run's log once
  `PQZ_SET` is exported).
- `POOL_SELFTEST`, `SET_DIGEST`, every `selftest.json` and every vector row are byte-identical before and after.
- The five `PqzSet.sol` differ in the generated comment only: rebuild `smartcontracts/evm` `src` before and after,
  every contract's runtime and init bytecode byte-identical (`bytecode_hash = "none"`), then the size gate; no forge
  suite for it.

- [ ] **Step 1: Write the failing tests**, each beside a positive control:
  - `pool_precompile.rs`: `selftest_moved_to_op15`: `[15, 0, 0, 0, 0]` answers `selftest.json`'s digest;
    `[15, 0, 0, 0, 1]`, `[15, 0, 0, 0, 0, 0]` and `[15, 0, 0, 0]` answer `…00`; `[13, 0, 0, 0, 0]` answers `…00`. Its
    negative loops over the other op bytes (lines 71, 80) run `1..=15`; `tests/pool.rs:312`'s no-pool loop `8..=15`.
  - `pool_fault.rs`, through its `(status, word)` helper and `0f00000000`: on a fault status 4 with the 32 sentinel
    bytes untouched; after recovery success and the digest. (The byte count is Task 3's `word_ops_unchanged`.)
  - `offchain/tests/pool.rs`, `selftest_digest_exposed`: `pool_selftest_digest()` equals the native word for
    `0f00000000`, which equals the fixture digest at a pool set and the zero word at `n2816-kmax65536`; the native word
    for `0d00000000` is zero; `verify_offchain` answers `Ok(false)` for both probes.
  - The fuzz oracle's `op15_expectation_exact` (renamed from `op13_expectation_exact`), with the old probe's zero; and
    `pool_op15_seed_digest` in the fuzz runner: for the target the runner was asked to run, `pool_op15` at the design
    set replays the generated four-zero-byte seed through the compiled callback and requires the actual input
    `0f00000000`, both statuses `PQZ_FFI_OK` and both words equal to `selftest.json`'s non-zero digest; no observation
    fails.
  - `PqzPrecompileTests.cs`: op 15 at `poolSelftestGas` under a complete schedule; `[13, 0, 0, 0, 0]` a miss at
    `MinGas + 3` with no native call; `Ordinary_row_naming_selftest_op_refused` for `op = 15`;
    `Pool_proof_rows_are_exactly_8_to_12_and_14` (an otherwise complete schedule plus one row at op 13, then at op 15,
    each with a legitimate pool id: refused; op 14 counted).
  - `Calibrate_singleton_15_runs_pool_dry`: the production dry entry with `--ops 15 --dry`, the design-set library and
    regenerated pool corpus: the op 15 digest's success line, a positive pool row count and zero wrong answers (the
    probe runs before the selection, so its success alone proves nothing). The test project gains a reference to the
    calibration project; Task 11 changes this test to the missing-group diagnostic with no write before the first
    clock read.
  - The `stmt` pin `(OP_POOL_SELFTEST, OP_POOL_LINK) == (15, 14)`.
  - For `run-tests.sh`, three controls: a filter matching one passing test (exit 0), a filter naming one deliberately
    failing test, not committed (non-zero, its line printed), a filter that matches none (non-zero).
- [ ] **Step 2: Run**
  ```sh
  CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test \
    --manifest-path pqz-core/ffi/Cargo.toml --release --offline -j2 \
    --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks \
    --test pool_precompile selftest_moved_to_op15 -- --exact
  ```
  Expected red: one test executed, failing on the op 15 probe's zero word where the fixture digest is expected.
- [ ] **Step 3: Implement** the inventory above; `git mv` the fuzz target; then regenerate, never by hand:
  `python3 -I pqz-core/params/sets/gen_set.py --all`, `PQZ_SOL_INSTALL=1 pqz-core/params/sets/make.sh n2304-kmax4096
  sol` (the installed EVM copy), `python3 -I pqz-core/params/sets/gen_set.py --all --check`.
- [ ] **Step 4: Run**, from the worktree root:
  ```sh
  (
    set -e
    for s in n2048-kmax1024 n2304-kmax4096 n2560-kmax16384 n2816-kmax65536
    do
      CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test \
        --manifest-path pqz-core/stmt/Cargo.toml --release --offline -j2 --features "set-$s"
      PQZ_SET="$s" PQZ_BUILD_TAG="$s" CARGO_INCREMENTAL=0 CAPPED_MEM=3G \
        scripts/capped pqz-core/ffi/vectors/run.sh "merkle-t0-$s"
    done
  )
  ```
  (`run.sh` runs the eligible `ffi` tests, `common` among them through `--test ffi`, the pool-vector binary at pool sets
  only, `pqz-offchain` with its dependency-qualified features, and the wasm32 replay); `pqz-pool-vectors --check`,
  byte-identical; the fuzz crate's tests; `export PQZ_SET=n2304-kmax4096 PQZ_BUILD_TAG=n2304-kmax4096 CAPPED_MEM=3G;
  scripts/capped pqz-core/fuzz/build.sh && scripts/capped pqz-core/fuzz/run.sh pool_op15 10 merkle-t0`
  (`pool_op15_seed_digest`); `PQZ_TEST_FILTER='Name=Calibrate_singleton_15_runs_pool_dry'` through the runner; the three runner controls; `PQZ_SET=n2304-kmax4096 sh pqz-core/gate-controls.sh`, its clean `pool_op15` control
  passing and one added control (same seed, the binary exits 0, the observation suppressed) failing for the missing
  observation; the plugin tests at each pool
  set (the set's four artifact variables exported, Task 5's rule) with `PQZ_TEST_FILTER='FullyQualifiedName~Nethermind.Pqz.Test.SpecTests|FullyQualifiedName~Nethermind.Pqz.Test.PqzPrecompileTests'
  CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh`; the EVM bytecode comparison and the size gate above.
  Expected: PASS, no vector or digest moved.
- [ ] **Step 5: Commit** `pqz-pool merkle T0: the pool self-test moves from op 13 to op 15 (owner 2026-12-08)`.
- [ ] **Step 6: Mutants**, against that commit. New (`POOL_TASK=merkle-0`): `sel-still-13` (the library still answers
  the self-test at op 13 and not at 15) killed by `selftest_moved_to_op15`; `sel-both` (it answers at 13 and 15) killed
  by the same test's `[13, 0, 0, 0, 0]` row; `sel-plugin-13` (`OpPoolSelftest` left at 13) killed by
  `PqzPrecompileTests`' op 15 price case; `sel-row-15-accepted` (the start-up check refuses op 13 rows, not op 15)
  killed by `Ordinary_row_naming_selftest_op_refused`; `sel-pool-op-13` (`IsPoolOp` as 8 to 14 minus the self-test)
  killed by `Pool_proof_rows_are_exactly_8_to_12_and_14`; `sel-fuzz-byte-13` (`pool_op15.c` with `POOL_OP` 13) killed
  by `pool_op15_seed_digest`, rebuilt under the mutant (`build.sh` then `run.sh`: `run.sh` runs the binary built last);
  `sel-cal-14` (`Program.cs`' pool selection left at 14) killed by `Calibrate_singleton_15_runs_pool_dry`. The C# mutants run through the repaired runner and its own exit status. Then the retargeted
  lists, whole, so their records stay complete:
  ```sh
  (
    set -e
    for task in 22 27 rxcore circuit_cache merkle-0
    do
      POOL_TASK="$task" python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check
      POOL_TASK="$task" python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py run
    done
  )
  ```

### Task 1: The optimised compression and the `z_i` table

**Files:** Modify `pqz-core/pqzh/ligero/src/pool/hash.rs`; Test `pqz-core/pqzh/ligero/tests/pool_hash.rs`

**Required properties:**
- An optimised compression for both matrices, beside the reference `compress`, which stays as it is and stays the one
  the circuits and every existing caller use. For every pair of digests its output equals the reference's.
- The external layer sums its 16 products unreduced and reduces once per output word; the accumulator holds
  `(q − 1)·Σ_j M[i][j]` at every set (88, 95 and 104 bits for Cauchy MDS at the three pool sets).
- The empty subtrees `z_0 … z_32` of **both** matrices are ready before any priced call, so no call's work holds their
  construction: generated constants, or tables built once per process by the start-up probe (op 15, Task 5), never by
  the first op 13 call of a matrix. `zeros` keeps its meaning as the independent recurrence. The commit body says which;
  for tables built at run time Task 5 holds the fresh-process check.
- No secret is involved: the op hashes public tree nodes. The `cth` step's mask does not change.

- [ ] **Step 1: Write the failing tests** in `pool_hash.rs`, each for both matrices: `opt_equals_reference_kat` (every
  compression row of `hash-{mds,p2}.json`); `opt_equals_reference_random` (10,000 pairs from a fixed seed);
  `opt_equals_reference_all_q_minus_1` (both inputs all `q − 1`, and the row's sum checked against the bound above);
  `z_table_matches_recurrence` (each level against `z_(i+1) = C(z_i, z_i)` by the reference, and `z_32` against the
  hash rows' empty root).
- [ ] **Step 2: Run** R-ligero `--test pool_hash` at `n2304-kmax4096`. Expected red: an unresolved name for the
  optimised compression.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-ligero `--test pool_hash` at the three pool sets (the bound differs per set), and R-lint on
  `pqzh/ligero`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-1`): `h-merkle-acc-u64` (a 64-bit accumulator) killed by
  `opt_equals_reference_all_q_minus_1` on the Cauchy matrix; `h-merkle-matrix-swapped` (the optimised path takes the other
  matrix's constants) killed by `opt_equals_reference_kat`; `h-merkle-z-level-shift` (the table one level off) killed by
  `z_table_matches_recurrence`.
- [ ] **Step 6: Commit** `pqz-pool merkle T1: optimised pool compression and the empty-subtree table`.

### Task 2: The op in `pqz-ffi`, both modes

**Files:** Modify `pqz-core/stmt/src/pool.rs` (the constant, beside `OP_POOL_LINK`), `pqz-core/stmt/src/lib.rs`
(`decode_input`), `pqz-core/ffi/src/lib.rs`, `pqz-core/ffi/tests/common/mod.rs` (controller call 3),
`pqz-core/ffi/offchain/tests/pool.rs`; Create the op's module under `pqz-core/ffi/src/` and
`pqz-core/ffi/tests/pool_merkle.rs`

**Consumes:** Task 0 (op 13 free), Task 1 (the optimised compression, the `z_i` table).

**Required properties** (PQP-0054):
- A pure function from an input to either a result or a refusal; it reads and writes no state and takes no pool id.
- **Dispatch:** byte 0 equal to 13 selects it after the global `MAX_INPUT` cap and before any other byte is read as a
  frame; `decode_input` never sees an op 13 input as a statement.
- **Header**, 32 bytes: `u8(13) ‖ u8(hashMatrix) ‖ u8(mode) ‖ 25 zero bytes ‖ be4(index)`; a digest is 8 `be8` words.
- **`APPEND`:** input `96 + 64·popcount(index)` bytes; 32 compressions as PQP-0054 writes them; output the root, then
  the value of `cur` before the step at the lowest zero bit of `index`: 128 bytes, or 64 at `index = 2^32 − 1`.
- **`PATH`:** input exactly 2,144 bytes; output exactly 2,048: the 32 values of `cur`, levels 1 to 32, the root last.
- **Refusals**, before any hashing: a length other than the mode's, a non-zero pad byte, `hashMatrix > 1`,
  `mode > 1`, any word `≥ q` in any digest. A refusal is the 32-byte zero word.
- `pqz-offchain`'s `verify_offchain` answers an op 13 input `Ok(false)`. At a set without a pool: controller call 6.

- [ ] **Step 1: Write the failing tests** in `pool_merkle.rs`, both matrices, each negative beside its positive
  control: `append_matches_reference_tree` (an empty tree's first 64 inserts and the indices `2^20 − 1`, `2^20`: the
  returned root equals the reference `Tree`'s, and the returned node equals `cur` recomputed with the reference
  compression); `append_last_index_64_bytes`; `append_input_length_follows_popcount`; `path_matches_root_of` (the last
  node equals `root_of`, every node equals the fold's intermediate value; index 0, `2^32 − 1`, a mixed one);
  `path_root_equals_append_root` (the same tree); `refuses_wrong_length` (one byte short and long, per mode; `APPEND`
  with one node too many for its index); `refuses_pad_byte` (each of the 25); `refuses_matrix_and_mode` (2 and 255);
  `refuses_noncanonical_each_position` (`q` and `2^64 − 1`, one lane at a time, in the leaf, the first, an interior
  and the last supplied node, both modes, `APPEND` at an index with several set bits); `refusal_hashes_nothing` (with
  the tables ready, the count of calls of the optimised compression is 32 for each valid control and 0 for each
  one-change refusal of the four tests before it (length, pad byte, matrix and mode, a word `≥ q` in each position,
  the interior one included), both modes: a pad check after the fold answers the zero word and fails here; the counter
  is compiled under `test-hooks` only, the thread-local pattern of `pool/rel.rs`); `refusal_is_32_zero_bytes`;
  `no_pool_set_refuses` (at `n2816-kmax65536`). In `offchain/tests/pool.rs`: `merkle_hash_is_not_a_verdict`.
- [ ] **Step 2: Run** R-ffi `--test pool_merkle`. Expected red: the test file does not compile (no op).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-ffi `--test pool_merkle` at the three pool sets and at `n2816-kmax65536`; R-ffi (whole crate)
  and R-stmt at `n2304-kmax4096`; the offchain test (the L0/L1 plan's Task 23 command); R-lint on `stmt` and
  `ffi`; for `ffi/offchain`, which declares no set feature, `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo clippy
  --manifest-path pqz-core/ffi/offchain/Cargo.toml --release --offline -j2 --all-targets -- -D warnings`. Expected: PASS, the existing tests unchanged but for controller call 3's row.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-2`): `m-merkle-append-bit` and `m-merkle-path-bit` (a wrong index bit, one per mode)
  killed by `append_matches_reference_tree` and `path_matches_root_of`; `m-merkle-matrix-swapped` killed by
  `append_matches_reference_tree` on the other matrix; `m-merkle-append-other-zero-bit` (the node taken at the second zero
  bit) killed by the same test's node assertion; `m-merkle-path-swap-one-level` killed by `path_matches_root_of`;
  `m-merkle-path-node-level` (a node written one slot off) killed by its per-node assertion; `m-merkle-canon-leaf-only` killed
  by `refuses_noncanonical_each_position` on a node case; `m-merkle-len-prefix-only` (a longer input accepted) killed by
  `refuses_wrong_length`; `m-merkle-canon-while-hashing` (each node checked as its level is hashed) killed by
  `refusal_hashes_nothing`.
- [ ] **Step 6: Commit** `pqz-pool merkle T2: OP_POOL_MERKLE_HASH, APPEND and PATH (pqz-ffi)`.

### Task 3: The native boundary

**Files:** Modify `pqz-core/ffi/src/lib.rs`, `pqz-core/ffi/pqz_ffi.h`, `pqz-core/ffi/tests/c_abi.c`,
`pqz-core/ffi/wasm/lib.rs`, `pqz-core/ffi/run.sh` (the symbol scan's expected list), `pqz-core/ffi/README.md`, and every
file below that the chosen ABI moves; Test `pqz-core/ffi/tests/ffi.rs`, `pqz-core/ffi/tests/pool_merkle.rs`

**Required properties** (PQP-0054, "The native boundary"; CTR-PQZ-0010):
- One precompile entry and one dispatch. A call reports its status **and the number of bytes it wrote**, apart from
  the capacity it was given: 32 for a word of ops 1–12, 14 and 15 and for a refusal, 64 or 128 for `APPEND`, 2,048 for `PATH`.
- A capacity below the result's length is the caller's error: a status of its own, nothing written, no partial result.
- The outcomes stay apart as today: an input over `MAX_INPUT` (the revert status), a caught input panic (a zero word
  and its status), a node fault (no result).
- Every existing caller of the entry (the plugin's `Native.cs`, the wasm module, the fuzz targets, the C smoke test,
  `ua-rs`'s facade, `scaas-pqz-verifier`) gets byte-identical answers for ops 1–12, 14 and 15 (against the tree after Task 0). Whether the existing symbol is
  widened or a sibling is added is the implementer's choice, recorded in the commit body, and what it moves moves
  **in this commit**:
  - *widened:* both calls in `pqz-core/ffi/src/bin/pqz-vectors.rs`, each reading its word only on success with a
    reported count of 32 (the distinct revert return and the op 6 digest comparison kept; a count ignored would read
    the zeroed buffer as a refusal), the four-argument op 15 call in `ffi/vectors/replay_wasm.mjs`,
    `ffi/examples/ffi_bench.rs`, the direct calls in `ffi/tests/common/mod.rs`, `fault.rs`, `pool_fault.rs` and `ffi.rs`
    (its argument cases and the C declaration it pins), `pqz-core/fuzz/src/lib.rs` and the C targets, the P/Invoke in
    `Nethermind.Pqz/Native.cs`, `nethermind/fault-hooks/src/lib.rs`;
  - *a sibling added:* the export scan in `ffi/run.sh` together with the positive `nm` stub of `pqz-core/gate-controls.sh`,
    its missing-export negative kept; and the fault-hook library if the plugin calls the sibling.
- The Rust entry that returns the op's bytes is callable from a `test-hooks` binary with no edit to a file compiled
  without that feature (the L2 plan's stage `entries` calls it).

- [ ] **Step 1: Write the failing tests** through the C ABI, the count and the destination prefilled in each:
  `result_lengths` (at a capacity of exactly 32, 64, 128 and 2,048 bytes for a malformed `PATH`, the last-index `APPEND`,
  an ordinary `APPEND` and a valid `PATH`: status, count and bytes); `refused_path_is_32_bytes` (a
  refused `PATH` with a 2,048-byte buffer reports 32, and the bytes after them are untouched);
  `capacity_too_small_writes_nothing` (each of those four one byte short: the capacity status, count 0, the destination
  untouched); `count_on_fault_exits` (an input panic: 32 zero bytes, count 32, its status; a node fault: count 0, nothing
  written; an input over the cap: the revert status, 32 zero bytes, the count equal to what was written, the tail
  untouched. The existing over-cap case in `ffi.rs` advertises 64 bytes over a 32-byte buffer: it gets a 64-byte
  sentinel buffer and passes its real length); `max_input_boundary` (524,288 bytes of
  op 13 input is a refusal, 524,289 the revert status); `word_ops_unchanged` (every row of the existing positive
  and negative lists of ops 1–12, 14 and 15 gives the same status and word as after Task 0; at a pool set the counted
  entry called with `0f00000000` returns success, count 32 and the digest); the C smoke test calls the entry for one `PATH`.
- [ ] **Step 2: Run** R-ffi `result_lengths`. Expected red: the entry reports no length.
- [ ] **Step 3: Implement**; update the header, the symbol scan and the wasm module's export.
- [ ] **Step 4: Run** `CAPPED_MEM=3G scripts/capped pqz-core/ffi/run.sh merkle-t3` at `n2304-kmax4096` (tests, symbol
  scans, the C smoke test, the wasm32 builds, the digest diff); `sh pqz-core/gate-controls.sh`; the existing op 15 wasm32
  replay (`pqz-core/ffi/vectors/run.sh merkle-t3`); the callers' own
  suites that the change reaches (`clients/ua-rs`: the `facade_pqz*` and `pqz_*` tests; `scaas-pqz-verifier`: its
  `service` test), each through `scripts/capped`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-3`): `b-merkle-len-is-capacity` (the reported length is the buffer's) killed by
  `refused_path_is_32_bytes`; `b-merkle-partial-on-small` (a short buffer filled) killed by
  `capacity_too_small_writes_nothing`; `b-merkle-path-needs-2048` (every `PATH` header asks for 2,048 bytes) killed by
  `result_lengths`' malformed `PATH`; `b-merkle-stale-count` (the count not set on a fault) killed by `count_on_fault_exits`.
- [ ] **Step 6: Commit** `pqz-pool merkle T3: the precompile entry reports the bytes it wrote`.

### Task 4: The fixture-independent vector rows, `<set>/merkle-op.json`

**Files:** Modify `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` (stage `merkle`, controller call 1),
`smartcontracts/vectors/pqz/pqz_kat.py`, `pqz-core/ffi/tests/pool_vectors.rs`,
`runs/mutants/pqz-pool-l0-l1/_common.py`; Create (generated)
`smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` at the three pool sets

**Required properties** (PQP-0054 "Homes and gate"; PQP-0119, source 1):
- Per set and matrix, each row holds its full input, status, returned length and bytes, and a name.
- **Rows:** `APPEND` over an empty tree's first 1,000 inserts, a carry across `2^20` and the last three indices, and one
  row at `index = 2^31 − 1` (31 set bits, the first write of the level-31 entry), which Task 12's harness replays;
  `PATH` over the sample of 32 leaves of that tree and at `2^32 − 1` on the sparse tree of the last three indices
  (PQP-0054); the two all-`q − 1` positives at `index = 1` (128 and 2,048 bytes pinned); one negative per refusal and
  mode beside its positive control, the `≥ q` refusal in the leaf, the first and the last supplied node (PQP-0054; the
  interior position is Task 2's unit test only).
- **The contract's scenarios** (PQP-0007, PQP-0037), as synthetic trees over chosen leaves and siblings, with the
  inputs the token's logic sends, in call order: a path from the replacement leaf `0^8`; two adjacent stored-node
  writes in either order; a frontier repair at `h` = 0, a middle `h` and 31; consecutive exclusions; the exclusion at
  capacity. **Each scenario is replayable from the file alone:** it records its leaves, indices, the tree's next
  index and the order of calls, so a harness that takes the leaf as an argument sends exactly these inputs. No row
  holds an entry-bound leaf.
- **The independent check:** `pqz_kat.py --check --pool` recomputes every row in Python from the hash generator's
  reference permutation and the tree rules of PQP-0007 and PQP-0054, sharing no code with the Rust op.
- A generator's `--check` refuses a missing or stale file. The file is final before the full gate.

- [ ] **Step 1: Write the failing test** `pool_vectors.rs`. The coverage and sample tests read **fresh output**: they run
  the stage `merkle` into that file's temp directory (its `Tmp` and `run` helpers) and assert over what it wrote, so a
  generator mutant reaches them; the committed file is held by the replay and by `--check`. `merkle_op_rows` (every row
  of the set's file through the precompile entry: status, returned length and bytes equal the row's);
  `merkle_op_coverage` (the output holds each row class above for both matrices, by name, a missing class failing, and
  per matrix what each name promises, read from the inputs: the indices in bytes 28 to 31 of the empty-tree `APPEND`
  headers are 0 to 999, each once and in order, so one interior row left out fails; the carry headers are
  `2^20 − 5 … 2^20 + 4`, the terminal ones `2^32 − 3 … 2^32 − 1`, and the `2^31 − 1` row is there apart; the terminal
  `PATH`'s root equals the last terminal `APPEND`'s; both all-`q − 1` rows are at index 1 with PQP-0054's lane values,
  `PATH`'s siblings 1 to 31 `0^8`; each scenario's call sequence equals the one **derived from its kind**, not
  read from the file, and its recorded calls, replayed in that order against the tree rebuilt from its chosen leaves,
  give its recorded answers. By kind (PQP-0007, PQP-0037): adjacent stored-node deposits, both orders, one `PATH` per
  deposit with its deposit leaf and the siblings left by the preceding write, no frontier repair; a stored-node
  exclusion, one `PATH` from `0^8`; a frontier exclusion, two `PATH` calls at one index with identical siblings, the
  first from the original leaf reproducing the old root, the second from `0^8`, then the repair at `h = ⌊log2(N XOR
  j)⌋` of the recorded `N` and `j` (with `0^8` at `h = 0`, with `PATH[h−1]` at `1 ≤ h ≤ 31`), then the following
  `APPEND` for `h` = 0, a middle `h` and 31 and after consecutive exclusions in different subtrees; at capacity
  (`N = 2^32`, 33 bits, `h` = 32) the new root and no frontier write or `APPEND`. A scenario that ends before a
  required call fails coverage even when every answer it holds is right); `path_sample_is_the_ruled_one`
  (per matrix, the indices decoded from the 32 rows' **headers** are distinct and are exactly 0, 999, `2^k − 1` and `2^k`
  for `k = 1 … 9` and the 12 the recorded seed gives by the sampling rule the file states; the last 64 bytes of each
  answer equal the root the 1,000th `APPEND` row returned). In `pqz_kat.py --check --pool`: the count of rows it
  recomputed per class and mode equals the file's, printed in its result line.
- [ ] **Step 2: Run** R-ffi `--test pool_vectors merkle_op`. Expected red: the file does not exist.
- [ ] **Step 3: Implement** the stage and the Python recomputation; generate at the three pool sets. Add `merkle-op` to
  the fixtures `kat_pool` copies in `_common.py`: the full Python check now reads that file, and without it the clean
  baseline of the existing list 20 fails.
- [ ] **Step 4: Run** `pqz-pool-vectors --check` and `python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool
  <set>` at the three pool sets; R-ffi `--test pool_vectors`. Then the negative control, by hand, restored after: one
  byte of one row's output changed makes both checks fail and name the row. Expected: PASS; the control fails.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-4`): `v-merkle-kat-skips-path` (the Python check passes over `PATH` rows) killed
  by `pqz_kat.py`'s count per class and mode; `v-merkle-stage-drops-neg` (the stage writes no negatives) killed by
  `merkle_op_coverage`; `v-merkle-scenario-no-append` (the frontier-repair scenario at a middle `h` written without its
  following `APPEND`) and `v-merkle-stored-node-repair` (a stored-node deposit scenario given a frontier repair) killed
  by `merkle_op_coverage`; `v-merkle-sample-duplicate` (one sampled index written twice) killed by
  `path_sample_is_the_ruled_one`; `v-merkle-sample-earlier-tree` (one sampled path, of an existing leaf such as index 0, taken
  from the 999-leaf tree; the indices, the 1,000th `APPEND` and the other paths unchanged, and the 1,000th leaf not
  `0^8`, so its insert moves the root) killed by `path_sample_is_the_ruled_one`'s root assertion after a generation
  that succeeds. Each runs its killer by name; a stale-file message is not the kill. Then the whole existing list 20,
  run and not only checked, so its record keeps all six rows: `POOL_TASK=20 python3 -I
  runs/2026-12-02-pqz-pool-l0-l1-mutants.py run`, 6 killed, 0 survived, 0 not loaded.
- [ ] **Step 6: Commit** `pqz-pool merkle T4: merkle-op.json per pool set, generator and Python check`, with the row
  counts per set and class in the body.

### Task 5: Op 15's preimage, `POOL_SELFTEST` and `SET_DIGEST`, once

**Files:** Modify `pqz-core/ffi/src/selftest.rs`, `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` (`selftest.json`'s
fields, controller call 2), `pqz-core/params/sets/gen_set.py`, `pqz-core/params/sets/test_gen_set.py`,
`pqz-core/ffi/tests/ffi.rs`; regenerated: `smartcontracts/vectors/pqz-pool/<set>/selftest.json` (three),
`pqz-core/params/sets/<set>/PqzSet.sol` (four), `smartcontracts/evm/src/pqz/PqzSet.sol`,
`pqz-core/nethermind/Nethermind.Pqz/PqzSetIds.cs`.

**Required properties** (PQP-0051, PQP-0054 "The self-test"):
- Op 15 **computes** the four answers with the same `APPEND` and `PATH` code the dispatcher runs, on the inputs below; it
  holds no stored answer and takes no reference path, so a regression of a mode moves the digest the plugin compares.
- After a successful op 15 both matrices' `z_i` tables are ready (Task 1).
- **A plugin run at a set uses that set's artifacts.** `PQZ_SET` alone changes the managed build and leaves the library,
  the corpus and the hooks library at their design-set defaults. Every plugin run of this plan at a set exports
  `PQZ_SET`, `PQZ_FFI_DIR`, `PQZ_CORPUS` and `PQZ_HOOKS_DIR`, built from the current tree by the recipe "Another parameter
  set" of `pqz-core/nethermind/README.md`, under the checkout (the container mounts only that).
- `merkle_kat = keccak256(append_mds ‖ append_p2 ‖ path_mds ‖ path_p2)`: each `append` the 128-byte output at
  `index = 5` with the leaf words `0 … 7`, the level-0 node words `8 … 15` and the level-2 node words `16 … 23`; each
  `path` the 2,048-byte output at `index = 5` with the leaf words `0 … 7` and the level-`i` sibling words
  `8(i + 1) … 8(i + 1) + 7`.
- Op 15's preimage is `pool_kat ‖ merkle_kat ‖ PQZH_POOL_ID_MDS ‖ PQZH_POOL_ID_P2 ‖` the four result bytes: 132 bytes.
  Computed once per process and cached; a fault is an error and is not cached, as today.
- `gen_set.py` checks the 132-byte preimage, its digest, the two ids at their new offsets and `merkleKat` against the
  four recorded answers; a set with a pool and a stale `selftest.json` fails `--check`.
- No pool id and no row of `id-digests.json` moves. `SELFTEST` (op 6) does not move.

**The consumers that move in this commit** (inventory at `5aa62d0e6`):

| Consumer | What moves |
|---|---|
| `pqz-core/ffi/src/selftest.rs` (`pool_preimage`, `pool_digest`, its report) | the preimage and the digest |
| `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`; the three `selftest.json` | `merkleKat`, the four answers, `preimage`, `digest` |
| `pqz-core/params/sets/gen_set.py`, `test_gen_set.py` | the preimage's length and offsets; the selfcheck `pool_selftest_from_vectors` |
| the four `pqz-core/params/sets/<set>/PqzSet.sol` and `smartcontracts/evm/src/pqz/PqzSet.sol` | `POOL_SELFTEST` at the three pool sets, `SET_DIGEST` at those three; `n2816-kmax65536` unchanged |
| `pqz-core/nethermind/Nethermind.Pqz/PqzSetIds.cs` | `PoolSelftest` per set (generated) |
| `pqz-core/ffi/tests/ffi.rs` (`pool_selftest_vector`, `pool_selftest_binds_ids`) | the preimage's shape; a new `pool_selftest_binds_merkle_kat` |
| readers of the value, by name and unedited unless a test pins a length: `ffi/src/lib.rs` (op 15's dispatch), `ffi/src/fixture.rs`, `ffi/offchain/src/lib.rs` and its tests `pool.rs`, `pool_start.rs`, `ffi/tests/{pool_once,pool_fault,pool_oom}.rs`, `ffi/vectors/replay_wasm.mjs`, `fuzz/src/lib.rs`, `nethermind/corpus.py`, `nethermind/Calibrate/Pool.cs`, the plugin's `SelfTest.cs`, `PqzPlugin.cs`, `PqzPrecompile.cs` and their tests | each is run in Step 4; none holds the value as a literal |
| `SET_DIGEST`'s readers: `smartcontracts/evm/src/pqz/PqzLayer.sol`, the four PQZ token kinds (`NormalPqzToken`, `WrappedPqzToken`, `NormalPqzRegulatedToken`, `WrappedPqzRegulatedToken`), `script/modules/gen_faces.py`, `test/modules/Modules.t.sol` | no source edit; their bytecode moves, and with it every pin over it |
| the mutant definitions that patch these lines: `runs/mutants/pqz-pool-l0-l1/{21,27,rv14,rxe5,rxrep,_common}.py` | `check` must still apply each; a definition that no longer applies is updated here |

No vector, client or node file holds either value: at `5aa62d0e6` the design set's `SET_DIGEST` appears only in the
two `PqzSet.sol` copies, and its `POOL_SELFTEST` only there, in `PqzSetIds.cs` and in `selftest.json`. The step below
repeats that search on the new tree. The calib images' baked corpora are rebuilt in Task 11; committed run records
are history and are not edited.

- [ ] **Step 1: Write the failing tests** in `ffi/tests/ffi.rs`: `pool_selftest_vector` extended (the 132-byte
  preimage, `merkleKat` at bytes 32 to 63); `pool_selftest_binds_merkle_kat` (first the equality: the four answers
  decoded from the committed `selftest.json`, hashed raw in the order `append_mds, append_p2, path_mds, path_p2`,
  equal the production `merkle_kat` in op 15's preimage, built by hand as `pool_selftest_binds_ids` builds its own;
  then the digest recomputed with one byte of `merkle_kat` changed differs, and with `append_p2` and `path_mds`
  exchanged in the hash it differs);
  `merkle_kat_inputs_are_the_specified_ones` (the four inputs built from the word numbers above give the recorded
  answers); for tables built at run time, a test binary of its own in the pattern of `pool_init.rs`:
  `z_tables_ready_after_selftest` (in a fresh process, after op 15 and before any op 13 call both tables are ready, observed
  without building them; then a first and a repeated `APPEND` of each matrix that needs empty roots make exactly 32
  optimised compressions **and no run of the empty-root recurrence**, counted under `test-hooks` inside the recurrence
  itself, `zeros` included, so a rebuild that is thrown away is seen too). In `gen_set.py`'s selfcheck
  `pool_selftest_from_vectors`: the untouched copy accepted; one byte of one recorded answer changed, with `merkleKat`,
  the preimage and the digest left as they are, refused by the four-answer hash check by name; its existing flips of a
  pool-id byte and of the last result byte move from offsets 40 and 99 to 72 and 131, the digest recomputed as today.
- [ ] **Step 2: Run** R-ffi `selftest`. Expected red: the preimage is 100 bytes.
- [ ] **Step 3: Implement**; run `pqz-pool-vectors` (its `proofs` stage rewrites `selftest.json` from the stored
  source pairs, no proof row moves, `--check`), then `python3 -I pqz-core/params/sets/gen_set.py --all`, then
  `PQZ_SOL_INSTALL=1 pqz-core/params/sets/make.sh n2304-kmax4096 sol`, which installs the design set's copy at
  `smartcontracts/evm/src/pqz/PqzSet.sol` (`--all` writes only the four per-set copies, and R-gen checks the fifth).
- [ ] **Step 4: Run** R-gen; R-ffi (whole crate) at the three pool sets and `n2816-kmax65536`;
  `python3 -I pqz-core/params/sets/test_gen_set.py`; `python3 -I pqz-core/params/sets/gen_set.py --all --check` (its
  selfcheck); the search of the old and new values over the tracked tree (each old value: no hit outside history; each
  new value: the generated files only); `ffi/run.sh merkle-t5` at `n2304-kmax4096` (op 15's digest equal native and
  wasm32); the plugin's `run-tests.sh` with `PQZ_TEST_FILTER=Name~Pool` at each set, with that set's artifacts;
  `POOL_TASK=27` run, its mutants still killed; then the forge runs of a moved `PqzSet.sol`: `at-set.sh <set>
  sensitive` and `at-set.sh <set> modules` at each of the four sets, in turn (Global Constraints), and the size gate
  (AGENTS.md "Verify"). Expected: PASS after the pins below move; a module pin moves only from the comparison with
  that set's own pre-split build.
- [ ] **Step 5: Pins**, old → new in the commit body, per set: `POOL_SELFTEST` and `SET_DIGEST` (three sets each;
  the old values are those of `eb0356815` and of the tree); every forge pin over a PQZ kind's bytecode that the runs
  show moved (release and `LinkClosure` code hashes, the modules' digest check, deploy gas), each at each set where it
  moves. A pin that moves for another reason is a finding, not an edit.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-5`): `st-merkle-drop-merkle-kat` (the preimage without it) killed by
  `pool_selftest_vector`; `st-merkle-merkle-after-ids` (appended last) killed by the same test's offset assertion;
  `st-merkle-path-before-append` killed by `pool_selftest_binds_merkle_kat`'s equality; `st-merkle-mode-regressed` (Task 2's
  `m-merkle-path-swap-one-level` applied to the production mode) killed by op 15's own word against the unchanged
  `POOL_SELFTEST`, in a fresh process; for tables built at run time, `st-merkle-zeros-per-call` (each `APPEND` calls `zeros`)
  killed by `z_tables_ready_after_selftest`. Also `POOL_TASK=21 … check`.
- [ ] **Step 7: Commit** `pqz-pool merkle T5: merkle_kat in op 15; POOL_SELFTEST and SET_DIGEST per set`.

### Task 6: The link's packed fields in the rows the gate reads (op 14 only)

**Files:** Modify `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` (the link ciphertext it writes for `linkHash`),
`clients/clientkeys/scripts/pqz-pool-vectors.mjs` (`linkHash`), `clients/clientkeys/test/pqz-pool*.test.js`,
`smartcontracts/vectors/pqz/pqz_kat.py` (its own packing and `linkHash`), `pqz-core/ffi/tests/pool_vectors.rs`;
regenerated rows under `smartcontracts/vectors/pqz-pool/<set>/`

**Required properties** (PQP-0027 "The output ciphertext's wire form", PQP-0029; §10.1 open item 1):
- `PqzPoolLink`'s `u` and `v` are the token's stored form: every coefficient in `PACK_BITS = LOG2Q` bits, big-endian,
  coefficient 0 first, each field packed apart; `linkHash = keccak256(abi.encode(link))` over those fields.
- `notes.json` keeps the link's `linkU` and `linkV` **expanded** (`be8`), and each of three packers packs them itself:
  `pqz-core`'s existing one (`opening::pack`, the stored form the PQZ token's blob already uses) from the fixture's
  coefficients; `clientkeys`' from `notes.json`'s expanded fields; `pqz_kat.py`'s `pack_stored` from the `u_l` and `v_l`
  of op 14's statement. None reads another's packed bytes. The packed fields agree byte for byte before the ABI hash is
  compared, and `pqz_kat.py` keeps its check that the expanded fixture equals the statement. A pinned length per set: a `u` is `N·PACK_BITS/8` bytes, a `v` `2·PACK_BITS` bytes (13,248
  and 92 at the design set).
- In op 14's statement only the `ctx` word, bytes `[160, 192)`, moves. Its proofs, proof hashes, cheat, forced and
  negative rows are made anew with the fixed seed. **No other op's statement or proof row moves:** ops 10, 11 and 12
  bind `openingsHash`, not the fields.
- No relation, layout, typehash or pool id moves. `id-digests.json` does not move; in `max-proof-len.json` every row is
  byte-identical and only the recorded input digests follow; in `auth.json` the signed values stay and the input digests
  follow.
- Each stage file's `"inputs"` digests follow the files they read; a stale one is `STALE_INPUT`.

- [ ] **Step 1: Write the failing checks**, each over the fixed link fixture and each comparing its own packer's `u` and
  `v`, on their own, with the same expected packed fields pinned per set before the `linkHash` is compared: in
  `pool_vectors.rs`, `link_fields_packed_by_opening_pack` (`opening::pack` on the fixture's coefficients, then the
  pinned `linkHash`); in `clients/clientkeys/test/`, `link_hash_over_packed_fields` (the packed lengths above and the
  pinned `linkHash`, different from the hash over the `be8` form); in `pqz_kat.py --check --pool`, the same comparison
  of `pack_stored`'s fields, then its `linkHash` against `typed.json`.
- [ ] **Step 2: Run** R-ck and `pqz_kat.py --check --pool n2304-kmax4096`. Expected red: the `linkHash` is the `be8`
  form's.
- [ ] **Step 3: Implement**, then regenerate in phases, each finished at the three pool sets before the next: the Rust
  stage `notes` per set; `node clients/clientkeys/scripts/pqz-pool-vectors.mjs typed` once; the Rust stage `proofs` per
  set; `node … pqz-pool-vectors.mjs auth` once. The JS writers write every set and ignore `--set`, which only `--check`
  reads.
- [ ] **Step 4: Run** `pqz-pool-vectors --check`, `node clients/clientkeys/scripts/pqz-pool-vectors.mjs --check --set
  <set>` (it alone covers `auth`), `pqz_kat.py --check --pool <set>` and R-ck at the three pool sets;
  R-ffi `--test pool_vectors --test pool_precompile` and the offchain pool test at `n2304-kmax4096`; R-ligero
  `--test 'pool_*'` at `n2304-kmax4096` if a fixture under `pool::fixture` builds the link's `ctx`. Expected: PASS.
  Then the scope check, once, its result in the task's run file: against the rows of the commit before this task
  (`git show <sha>:<file>`), every statement and proof hash of ops 8 to 12 is equal, and each op 14 statement differs
  in bytes `[160, 192)` only.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-6`): `lk-pack-be8` (`clientkeys` hashes the `be8` form) killed by
  `link_hash_over_packed_fields`; `lk-notes-packed` (the Rust stage writes packed `linkU` / `linkV`), run through
  `kat_pool("notes")` so the mutated stage's output is what is checked, killed by `pqz_kat.py`'s comparison of `linkU` /
  `linkV` with the statement; `lk-pack-width` (`pqz_kat.py` packs at 64 bits) killed by its comparison with
  `typed.json`.
- [ ] **Step 6: Commit** `pqz-pool merkle T6: the link's packed fields in the L0 rows (op 14)`, with the moved files
  and the count of moved rows per set in the body.

### Task 7: The fuzz target

**Files:** Create `pqz-core/fuzz/targets/pool_merkle.c`; Modify `pqz-core/fuzz/src/lib.rs` (the oracles),
`pqz-core/fuzz/targets/precompile.c` (either choice: at 32 bytes it prefills both destinations with a non-zero
sentinel and checks them; or a larger buffer),
`pqz-core/fuzz/seeds.py`, `pqz-core/fuzz/build.sh`, `pqz-core/fuzz/run.sh`, `pqz-core/fuzz/README.md`

**Required properties** (PQP-0111):
- The harness gives the entry room for the 2,048-byte result and calls it twice per input; the oracle checks status,
  returned length and bytes, and that both calls agree.
- The oracle's expected bytes come from the **reference** compression and the tree rules, not from the op's code.
- Coverage by construction: both modes, `APPEND`'s 64-byte last result, refusals within `MAX_INPUT`.
- Seeds: at the three pool sets, every row of the set's `merkle-op.json`, without the op byte. At `n2816-kmax65536`,
  where no file exists, one fixed well-formed input: index-zero MDS `APPEND`, `0x0d` then 95 zero bytes (the dedicated
  target takes the 95-byte suffix, the generic one all 96), answered `PQZ_FFI_OK`, count 32, the zero word (controller
  call 6).
- **The generic `precompile` target** gives the entry 32 bytes and its oracle expects a word for every input under the
  cap. It knows op 13: a valid input takes the capacity status with nothing written (the buffer prefilled with a
  non-zero sentinel, so a zero write is seen; or, with a larger buffer, the dedicated target's oracle), a malformed one
  the zero word. One valid op 13 row (a 64-, 128- or 2,048-byte result, never a refusal) is among its seeds, whole, with its op
  byte.

- [ ] **Step 1: Write the failing check:** add `pool_merkle` to `build.sh`'s and `run.sh`'s lists, and the valid op 13 seed
  to the `precompile` target; a check of `seeds.py`'s output: the dedicated seed files equal the set's `merkle-op.json`
  row inputs without the op byte, as a multiset (each row as often as the file holds it), and the generic target's op 13
  seed equals a row's whole input whose recorded status is `PQZ_FFI_OK` with a result length of 64, 128 or 2,048 bytes
  (a 32-byte refusal row fails the check), at each pool set; at `n2816-kmax65536` both targets' seed is the fixed input above.
- [ ] **Step 2: Run** `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped pqz-core/fuzz/build.sh`. Expected red: the build
  names the missing `targets/pool_merkle.c`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the build again, then `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped pqz-core/fuzz/run.sh
  pool_merkle 10 merkle-smoke` and the same for `precompile` (`run.sh <target> <seconds> <label>` runs the binary that was
  built last and builds nothing), and Step 1's seed check. Expected: rc 0, no sanitizer or oracle finding, the seed
  check passes, the seed corpus loads, and the oracle's count of valid results per mode is above zero. The runner
  disables leak detection: claim nothing about leaks. Then at `n2816-kmax65536`, rebuilt for that set:
  ```sh
  (
    set -e
    export PQZ_SET=n2816-kmax65536 PQZ_BUILD_TAG=n2816-kmax65536 CAPPED_MEM=3G
    scripts/capped pqz-core/fuzz/build.sh
    scripts/capped pqz-core/fuzz/run.sh pool_merkle 10 merkle-t7-n2816
    scripts/capped pqz-core/fuzz/run.sh precompile 10 merkle-t7-n2816
  )
  ```
  Expected there: the fixed seed answered `PQZ_FFI_OK`, count 32 and 32 zero bytes, and the refusal count above zero.
- [ ] **Step 5: Mutants:** a control in place of a list, under the guard: with Task 2's `m-merkle-path-swap-one-level` applied,
  **build and then run**, its own label; the run must fail on a seed with the oracle's mismatch (recorded in the task's
  run file). Rebuild clean before any later run counts.
- [ ] **Step 6: Commit** `pqz-pool merkle T7: fuzz target for op 13`.

### Task 7a: The Falcon vector file, `smartcontracts/vectors/fndsa/verify.json` (revision 1)

**Files:** Create `pqz-core/ffi/src/bin/fndsa-vectors.rs` (the generator, controller call 7),
`smartcontracts/vectors/fndsa/verify.json` (generated), `smartcontracts/vectors/fndsa/check.py` (the independent
check), `smartcontracts/evm/test/ua/FnDsaVectors.t.sol` (controller call 9); Modify `pqz-core/ffi/Cargo.toml` (the
falcon-rs dependency, the binary), `pqz-core/ffi/Cargo.lock` and every other lockfile whose graph holds `pqz-ffi`
(found by `git ls-files '*Cargo.lock'` and, per manifest, `cargo metadata` outside `capped`, in
`systemd-run --user --scope -p MemoryMax=1G`: it compiles nothing),
`smartcontracts/vectors/README.md`, `pqz-core/ffi/run.sh` (the check below); Test `pqz-core/ffi/tests/fndsa_vectors.rs`

**Consumes:** Task 3 (the `ffi` tree). Independent of Tasks 4 to 7.

**Required properties** (FP-7; FP-3's dependency; FP-15's lockfiles):
- **The dependency.** `pqz-ffi` takes the vendored falcon-rs 0.4.0 by path, as `ua-rs` does, with
  `default-features = false` and exactly `round3` and `fpemu`. A check reads the **resolved** feature set of both
  falcon-rs packages in `pqz-ffi`'s graph (from `cargo tree -e features`, which compiles nothing) and requires exactly
  `ua-rs`'s set; it runs in `ffi/run.sh`. Every lockfile over `pqz-ffi` moves in this commit and builds `--locked`.
- **One file, the single source** of every Falcon reader (Rust, C#, forge, `script/pq_verifiers.py`). Each row has an
  `id`, the entry point it exercises (`wire`, `ua` or `typed`), its kind (`fndsa512`, `fndsa1024`), its class, its
  fields and its expected result. The file's `"inputs"` holds the digests of the files it reads
  (`smartcontracts/vectors/ua/pq_external.json` for the NIST KAT rows, `smartcontracts/vectors/ua/rs_signatures.json`
  for the `ua` rows); a stale one is refused by `--check`, as the pool stage files' `STALE_INPUT`.
- **`wire` rows** (raw `pk ‖ sig ‖ msg`): the NIST KAT rows (messages of 33 to 330 bytes), the empty message and a long
  one (at least 4 KiB); the raw framing (`L < PK + SIG`, one byte off at each split); the negatives, each one change
  from a positive: each header byte, a public-key coefficient congruent to a valid one but `≥ q`, `|v| = 2047`
  accepted and `2048` refused at the decoder, a "−0", a set bit after the last coefficient, a non-zero padding byte, a
  flipped salt byte, a flipped message byte.
- **Decoder bounds end to end:** per degree, three rows each on its own synthetic key (`h = (c − s1)·s2⁻¹` for the
  chosen `s2`): a coefficient of `s2` at `|v| = 2047` (accepted), one encoding `2048` and one encoding "−0" (both
  refused at the decoder; the "−0" row may reuse the norm key).
- **The norm bound end to end:** per degree, a row at exactly `⌊β²⌋` (34,034,726 / 70,265,242: accepted) and one at
  `⌊β²⌋ + 1` (refused), on the synthetic key of FP-7 (`s2 = 1`, centred `s1` with `‖s1‖² = T − 1`, `h = c − s1 mod q`);
  each row records its computed norm.
- **`ua` rows** (32-byte `ua_msg`, controller call 7) for `FndsaVerifier.verify`; per kind **one designated positive and
  its one-byte-flipped twin**, marked as the probe rows, each `PK + SIG + 32` bytes in the wire form.
- **`typed` rows:** wrong `keyData` and wrong `sig` lengths for `FndsaVerifier.verify`.
- **Timed rows**, marked, per degree: valid signatures and late refusals (a well-encoded signature over another
  message) at the empty message, 32 bytes, the lengths on each side of a SHAKE256 rate boundary for `40 + msg`, 1 KiB,
  2 KiB and 4 KiB, and **65,536 bytes** (spec revision 10, owner 2026-12-09: one row per degree and timed class, formed
  as the others, a `wire` row every reader replays), with signatures whose hash-to-point draws differ (each row records
  its draw count; each degree holds at least two distinct counts). The 65,536-byte rows are the one addition to the file
  after Task 8, under the gate rule: the affected steps before the merge, the full gate as the post-check on the final
  tree.
- **Deterministic:** fixed seeds; `fndsa-vectors --check` regenerates the file byte for byte and refuses a missing,
  stale or hand-edited file.
- **The independent check** `check.py` (Python stdlib, `hashlib.shake_256`; it shares no code with falcon-rs or
  `FnDsa.sol`): for every norm-bound and decoder-bound row it decodes `h` and `s2`, recomputes `c = HashToPoint(salt ‖
  msg)` with the `t < 61445` rejection, `s1 = c − s2·h mod q` centred (schoolbook product modulo `xⁿ + 1`), the norm,
  and requires the recorded norm, the expected word and a canonical `h`; for every row its framing and header bytes
  agree with its class; it prints the count per class and kind.

- [ ] **Step 1: Write the failing tests.** In `fndsa_vectors.rs`, over **fresh output** (the generator run into a temp
  directory, the `pool_vectors.rs` pattern, so a generator mutant reaches them): `fndsa_rows_coverage` (each class
  above per kind by name; a missing class fails); `fndsa_generation_deterministic` (two runs byte-identical);
  `fndsa_timed_rows_cover_fit` (the lengths listed, one row of 65,536 B per degree and class and nothing above
  (revision 10; it was "nothing above 4,096 B"), the two word counts of at least 1 KiB per degree and class, the two
  draw counts); `fndsa_probe_rows_pair` (per kind exactly one probe positive and one twin, one byte apart, both of the
  probe length); `fndsa_inputs_digest` (an input file changed by one byte: `--check` refuses by name);
  `falcon_rs_features_pinned` (the resolved set; a control with `std` added fails). In `FnDsaVectors.t.sol`
  (R-forge `test/ua/FnDsaVectors.t.sol`): a test adapter over `Falcon.verify` that returns 0 for a frame shorter than
  `PK + SIG` before slicing and passes every complete frame's three fields; `test_wire_rows` (every `wire` row, its
  word); `test_ua_rows_solidity` (every `ua` and `typed` row through today's `FndsaVerifier`); `test_norm_predicate`
  (`FnDsa.sol`'s norm step through a harness at the bound and bound + 1, per degree).
- [ ] **Step 2: Run** R-ffi `--test fndsa_vectors` at `n2304-kmax4096`. Expected red: the binary does not exist.
- [ ] **Step 3: Implement**; generate; run `check.py`.
- [ ] **Step 4: Run** `fndsa-vectors --check`; `python3 -I smartcontracts/vectors/fndsa/check.py`; R-ffi `--test
  fndsa_vectors`; R-forge `test/ua/FnDsaVectors.t.sol` and `test/ua/FnDsa.t.sol`; R-lint on `ffi`; each lockfile's
  consumer built `--locked` through `scripts/capped`. Then the negative control, by hand, restored after: one byte of
  the equality row's signature changed makes `--check` and `check.py` fail, each naming the row. Expected: PASS, the
  counts per class in the commit body; the control fails.
- [ ] **Step 5: Commit** `pqz-pool merkle T7a: the Falcon vector file, its generator and independent check (fndsa-precompile FP-7)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-7a`): `fv-norm-below` (the equality row built at `⌊β²⌋ − 1`) killed by
  `check.py`'s norm check; `fv-timed-one-length` (the long timed rows at one length) killed by
  `fndsa_timed_rows_cover_fit` (superseded by revision 10's `TIMED`: kept in the file's `SUPERSEDED`, not run; its
  successor is `fv-timed-short-lengths` in `POOL_TASK=merkle-fndsa-rev10`); `fv-probe-twin-equal` (the twin equal to the positive) killed by
  `fndsa_probe_rows_pair`; `fv-input-unhashed` (an input left out of `"inputs"`) killed by `fndsa_inputs_digest`; on
  `FnDsa.sol`, `fs-norm-strict` (`≤` → `<`) killed by `test_wire_rows` on the equality row, `fs-dec-2048` (the decoder
  accepts `|v| = 2048`) and `fs-dec-minus-zero` killed by their decoder-bound rows, `fs-pk-coeff-q` (the `< q` check of
  `h` dropped) killed by its negative. Each kill is a `wire` row's word: a decoder negative whose check's removal moves
  no word is dropped from the file (FP-7).

### Task 7b: The Falcon export in `pqz-ffi` (revision 1)

**Files:** Create `pqz-core/ffi/src/fndsa.rs`; Modify `pqz-core/ffi/src/lib.rs` (the export), `pqz-core/ffi/pqz_ffi.h`
(the export and its three status constants, controller call 8), `pqz-core/ffi/tests/c_abi.c` (one call per kind),
`pqz-core/ffi/run.sh` (the symbol scan's expected list), `pqz-core/ffi/README.md`; Test `pqz-core/ffi/tests/fndsa.rs`
(new), `pqz-core/ffi/tests/ffi.rs` (`header_matches`)

**Consumes:** Task 7a (the dependency, the rows).

**Required properties** (FP-3):
- **One new C ABI export**, beside the precompile entry (Falcon is not an op of the PQZ precompile, the spec's §6 item
  4). It takes the degree (`fndsa512` or `fndsa1024`) and the raw input, returns exactly one of the three statuses,
  writes nothing else and reads no state. It is present in every library `ffi-hashes.sh` builds, at the four sets.
- **Its own checks first:** `L < PK + SIG` ⇒ verdict 0; `pk[0] ≠ logn` or `sig[0] ≠ 0x30 + logn` ⇒ verdict 0. Such a
  refusal makes **no** library call.
- **The library:** falcon-rs `round3`'s padded-signature verify `falcon_verify`, its return mapped explicitly: `0` ⇒
  verdict 1; `FALCON_ERR_FORMAT`, `FALCON_ERR_BADSIG` ⇒ verdict 0; `FALCON_ERR_SIZE`, `FALCON_ERR_BADARG`,
  `FALCON_ERR_INTERNAL`, `FALCON_ERR_RANDOM` and any unknown value ⇒ the fault status. `ua-rs`'s `soft.rs` mapping is
  not the model.
- **Never a panic outward:** an unwind is caught at the boundary and returns the fault status.
- **Deterministic and integer-only:** the commit body names the falcon-rs files of the verify path read for floating
  point (`vrfy.rs`, `codec.rs`, `common.rs`, the SHAKE256 code) and what was found.
- **A seam under `test-hooks` only** (the counter pattern of `refusal_hashes_nothing`): it counts library calls and can
  replace the library's return with any code or a panic; a build without `test-hooks` has neither.

- [ ] **Step 1: Write the failing tests** in `fndsa.rs`: `wire_rows_through_export` (every `wire` row of
  `verify.json`, its word from the status); `refusal_before_library_makes_no_call` (each framing and header row: zero
  calls; a valid control: one call); `return_class_mapping` (through the seam: success ⇒ 1; FORMAT, BADSIG ⇒ 0; SIZE,
  BADARG, INTERNAL, RANDOM and `−99` ⇒ the fault status); `panic_is_fault`; `unknown_degree_is_fault`;
  `norm_predicate_controls` (falcon-rs's norm check as the export calls it, at the bound and bound + 1, per degree);
  `header_matches` extended to the three constants.
- [ ] **Step 2: Run** R-ffi `--test fndsa` at `n2304-kmax4096`. Expected red: an unresolved name for the export.
- [ ] **Step 3: Implement**; the header, the symbol scan, the C smoke test.
- [ ] **Step 4: Run** R-ffi `--test fndsa` at the four sets (the export is in every set's library);
  `CAPPED_MEM=3G scripts/capped pqz-core/ffi/run.sh merkle-t7b` at `n2304-kmax4096` (tests, symbol scans, the C smoke
  test, the wasm32 builds unchanged); R-lint on `ffi`. Expected: PASS.
- [ ] **Step 5: Commit** `pqz-pool merkle T7b: the Falcon verify export in pqz-ffi (fndsa-precompile FP-3)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-7b`): on a private copy of falcon-rs 0.3.1 (FP-17), `fn-norm-strict` (`≤`
  → `<` in its `l2bound` check) killed by `wire_rows_through_export` on the equality row, `fn-dec-2047` and
  `fn-dec-minus-zero` (each decoder check removed) killed by their decoder-bound rows, `fn-pk-coeff-q` killed by its
  negative; in `pqz-ffi`, `fn-skip-header` and `fn-skip-length` killed by `refusal_before_library_makes_no_call`,
  `fn-code-as-verdict` (SIZE ⇒ 0) killed by `return_class_mapping`, `fn-length-table-swapped` (the two degrees'
  lengths exchanged) killed by `wire_rows_through_export`. After the run `scripts/vendor.sh check` passes.

### Task 7c: The Falcon fuzz target (revision 1)

**Files:** Create `pqz-core/fuzz/targets/fndsa.c`; Modify `pqz-core/fuzz/src/lib.rs` (its oracle),
`pqz-core/fuzz/seeds.py`, `pqz-core/fuzz/build.sh`, `pqz-core/fuzz/run.sh` (this target's `-max_len`),
`pqz-core/fuzz/README.md`, `pqz-core/fuzz/Cargo.lock` if it moves

**Consumes:** Task 7b; after Task 7 (the same files).

**Required properties** (FP-8):
- Any input: no panic, a verdict 0 or 1 (the fault status or an illegal one fails the oracle), the same verdict when
  called twice. The input selects the degree (the means is the implementer's, in the commit body), so both kinds are
  reached.
- Its maximum input length covers the longest full input with the selector byte (1 + 1,280 + 1,793 + 65,536 = 68,610
  bytes, revision 10); the runner refuses an input longer than that maximum before the campaign; the runner's default
  `-max_len=512` is not used for it.
- The corpus is seeded with every `wire` row of `verify.json`.
- The oracle counts, per kind, the 1 verdicts and the refusals after the header checks (inputs that passed the
  length and header checks and answered 0), and the run prints both counts.

- [ ] **Step 1: Write the failing check:** add the target to `build.sh`'s and `run.sh`'s lists; a check of `seeds.py`'s
  output: the seed files equal the `wire` rows of `verify.json` with the degree selector, as a multiset.
- [ ] **Step 2: Run** `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped pqz-core/fuzz/build.sh`. Expected red: the
  build names the missing `targets/fndsa.c`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the build again, then `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped pqz-core/fuzz/run.sh
  fndsa 10 fndsa-smoke` and the seed check. Expected: rc 0, no sanitizer or oracle finding, the corpus loads, and per
  kind both counts above zero (the run's evidence, FP-8).
- [ ] **Step 5: Commit** `pqz-pool merkle T7c: fuzz target for the Falcon export (fndsa-precompile FP-8)`.
- [ ] **Step 6: Mutants:** a control in place of a list, under the guard: with Task 7b's `fn-skip-length` applied (a
  short frame then reaches the library or a slice), **build and then run**, its own label; the run must fail with the
  oracle's finding on a short seed (recorded in the task's run file). Rebuild clean before any later run counts.

### Task 7d: Clean builds with the vendored crates (revision 1)

**Files:** Modify `pqz-core/nethermind/build-image.sh` (the `FFI_REV` archive and its list),
`pqz-core/nethermind/ffi-hashes.sh`, `pqz-core/nethermind/Dockerfile` (the Rust stage, the `fresh` stage, the plugin's
build stage, the node image), `pqz-core/nethermind/Dockerfile.dockerignore` (the allow-list); the workflows are Task 8's

**Consumes:** Task 7b (the dependency the clean builds now resolve), Task 7a (`verify.json`).

**Required properties** (FP-15):
- Every clean build that resolves falcon-rs (`build-image.sh`'s `FFI_REV` archive, `ffi-hashes.sh`, the Dockerfile's
  Rust stage and its `fresh` stage) installs the `core` vendor group and checks it (`scripts/vendor.sh install core`,
  then `check`) before its first cargo command: `git archive` holds no `vendor/` tree. No build reads a vendor tree it
  did not check; a tampered one stops the build before cargo.
- Every cargo build there runs `--locked`.
- The `FFI_REV` archive list and the Docker context's allow-list carry `smartcontracts/vectors/fndsa/verify.json` and
  what `scripts/vendor.sh` needs; the plugin's build stage holds `verify.json` (Task 9a compiles its start-up rows in).
- The falcon-rs licence (the vendored `LICENSE`) ships with the native library's output and in the node image, beside
  the existing notices.
- **The image check:** after a build, a check reads the final node and calib images' files: the licence notices, the
  library's SHA-256 against the pin; and the final node image's `PQZ-START` line carries `FnDsaKat`'s pinned digest
  (Task 9a's constant; revision 3). It can pass only after Task 10 renews the pins (before, `build-image.sh` refuses
  the library at the old pin, as expected); Task 11 runs it.

- [ ] **Step 1: The red run:** `NC=1 OUT=<a directory of its own> pqz-core/nethermind/ffi-hashes.sh <Task 7b's SHA>` at
  `n2304-kmax4096`. Expected red: a `BUILD-FAILED` line (the archive holds no falcon-rs).
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Commit** `pqz-pool merkle T7d: clean builds install and check the vendored falcon-rs (fndsa-precompile FP-15)`.
- [ ] **Step 4: Run** from that commit, the evidence before Task 8 (FP-15): `NC=1 OUT=<dir> ffi-hashes.sh <that SHA>` at
  the four sets, one at a time (no `BUILD-FAILED`; exit 1 with `NO` against the old pin is expected; the library
  exports the Falcon symbol); the `fresh` stage built from the same archive under the scripts' `--memory` and job caps;
  the negative control: the same run with one byte of an installed falcon-rs file changed in the build context stops at
  `vendor.sh check`, before cargo. Record the table (`set | ffi-export rc | fresh rc | symbol | pin | control`) in the
  task's run file and commit it alone: `pqz-pool merkle T7d: clean-build evidence`.
- [ ] **Step 5: Mutants:** `cb-vendor-unchecked` (install without `check`) killed by the negative control, the build then
  reaching cargo.

### Task 8: The gate scripts and CI; the core tree is final

**Files:** Modify `pqz-core/gate.sh` (the fuzz list), `pqz-core/gate-controls.sh` (its target list and stubs),
`pqz-core/ffi/vectors/run.sh` (the pool checks' result lines), `pqz-core/ffi/vectors/replay_wasm.mjs`,
`.github/workflows/ci.yml` (job `pqz` and the header's command list), `.github/ci_changes.py` (if a new path is
outside its pool selection); revision 1: `.github/workflows/pqz-gate.yml`, and in `gate.sh`, `gate-controls.sh`,
`ci.yml` and `ci_changes.py` the Falcon parts below

**Consumes:** Tasks 7a to 7d (revision 1).

**Required properties** (PQP-0111, "What moves in the gate scripts"):
- The `vectors` step fails when `merkle-op.json`'s result line is absent at a set with a pool.
- The wasm32 replay runs every row of `merkle-op.json` on the wasm32 build's precompile entry and checks status,
  actual returned length and bytes: the 32-byte refusals and the 64-, 128- and 2,048-byte results, beside its fixed
  32-byte op 15 read. A row counts only after those three are compared, each row of the file exactly once by its
  position, and the result line reports rows completed against rows expected: a run that replays row 0 as often as
  the file has rows fails. The no-pool branch stays. Op 15's extended digest is equal native and wasm32.
- `ffi/offchain`'s pool test does not run op 13's rows as verdict rows.
- The `fnv` step's relation count and the plugin's id check do not move.
- **Falcon (revision 1; FP-7, FP-8, FP-15):** the gate's fuzz step runs Task 7c's target with its own `-max_len`; the
  `vectors` step runs `fndsa-vectors --check` and `smartcontracts/vectors/fndsa/check.py` and fails on either; the
  steps that run the `ffi` tests run `tests/fndsa.rs` and `tests/fndsa_vectors.rs`; `gate-controls.sh` lists the target
  and its stubs. `pqz-gate.yml` and `ci.yml`'s merge-blocking `pqz` job install and check the `core` vendor group
  (`scripts/vendor.sh install core`, then `check`) before their first build, and build `--locked`. `ci_changes.py`
  selects the `pqz` job for `smartcontracts/vectors/fndsa/`, `vendor/falcon-rs-*.VENDORED.md` and `scripts/vendor.sh`.

- [ ] **Step 1: Write the failing check:** `sh -n` on each script; `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped
  pqz-core/ffi/vectors/run.sh merkle-t8-n2304-kmax4096` asserts the presence of the `merkle-op` line and of a wasm32
  replay line whose op 13 rows completed equal the rows expected, at least one, and of the two Falcon check lines.
  Expected red: none of the lines is printed.
- [ ] **Step 2: Implement**; `scripts/format.sh --check` (every language, the workflow lint included).
- [ ] **Step 3: Run** `ffi/vectors/run.sh merkle-t8-<set>` at the three pool sets and at `n2816-kmax65536` (no pool: the
  line says so), the set in the label, since the label alone names the logs; Task 7 Step 4's build and two runs;
  Task 7c Step 4's build and run; `sh pqz-core/gate-controls.sh`; `scripts/format.sh --check` over every language.
  Expected: PASS.
- [ ] **Step 4: Walk Tasks 9 to 13 (with 9a to 9g and 11a)** and every open follow-up of §10.1 for an edit to a
  full-gate path or a file a gate step reads, and pull it forward. Expected: none (Task 9 is C#; Tasks 9a and 9b are
  C# and the chain tools; Tasks 9c to 9g are contracts, deploy scripts and their `legacy/` moves; Tasks 11 to 13 and
  11a are the calibration;
  the L2 plan's stage `entries` is `test-hooks` code). None of them edits `verify.json` (FP-7: nothing is added after
  this task but revision 10's long rows, below), the export, the fuzz target, `pqz-ffi`'s manifest or a lockfile over
  it; Tasks 7a to 7d's edits all precede this commit. The Falcon spec's revisions 7 to 9 changed none of FP-3, FP-7,
  FP-8 and FP-15. Revision 10 (owner 2026-12-09) adds after this task the 65,536-byte timed rows (FP-7: the generator,
  `verify.json`, its checks and readers) and the fuzz target's 68,610-byte maximum (FP-8), the one addition after Task
  8, under the gate rule: the affected steps before the merge, the full gate as the post-check on the final tree.
  The structured Poseidon2 product (§10.1 open item 8) is not built by this plan; built later, it restarts the gate
  and the timed run.
- [ ] **Step 5: Commit** `pqz-pool merkle T8: gate steps for op 13 and the Falcon export`. **The core tree is final
  from here but for revision 10's addition above**: the gate commit is the head that holds revision 10's generator,
  vectors and fuzz runner, not this task's commit `3149b56d2` (its generator ends at 4,096 bytes, its fuzz maximum is
  8,192).

---

## Part B: the plugin, the gate, the calibration's inputs

### Task 9: The plugin: four prices, the schedule check, the returned length

**Files:** Modify `pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs`, `PqzPrecompile.cs`,
`Native.cs`, `pqz-core/nethermind/Calibrate/Program.cs` (`Cal.Sched`, Step 3), `pqz-core/nethermind/README.md`; Test `Nethermind.Pqz.Test/SpecTests.cs` (`WithPool`, the shared complete
schedule, gains the four prices, pairwise distinct, e.g. 101, 103, 107 and 109 in the field order below, so a selector
that takes another field's price shows), `PqzPrecompileTests.cs`

**Consumes:** Task 3 (the boundary), Task 5 (`PqzSetIds.PoolSelftest`). Not a gate path: it runs beside Task 10.
The Falcon and ML-DSA work the Falcon spec places in "Task 9" (§5; FP-4 "Where the calibrated prices enter") is Tasks
9a and 9b, after this one and before Task 11; this task is unchanged.

**Required properties** (PQP-0051 "With PQP-0054", PQP-0054 "Price", "Which price an input pays"):
- The chainspec fields `poolAppendMdsGas`, `poolAppendP2Gas`, `poolPathMdsGas`, `poolPathP2Gas`, outside the
  `(op, id, stmtLen)` row table.
- A schedule **mentions the pool** when it holds any pool proof row, `poolSelftestGas` or any one of the four. It is
  **complete** when it holds every exported row, a positive `poolSelftestGas` and all four, each positive.
- `PQZ-REFUSE` at start-up: a schedule that mentions the pool and is not complete; one that mentions it at a set
  without a pool; one later than a complete schedule that is not complete itself; an ordinary row with `op = 13`,
  even in an otherwise complete schedule.
- Op 15 answers only under a complete schedule, as today with the wider meaning of complete.
- **Price:** under a complete schedule, `u8(13)`, a `hashMatrix ≤ 1` and a `mode ≤ 1` select that fixed price, charged
  once, with no length term; a refusal costs the selected price. An input too short for the three bytes, an unknown
  matrix or mode, and any op 13 input under a schedule that is not complete: the zero word, **no native call**, at
  `MinGas + 3·⌈len/32⌉`. `MinGas` and `poolSelftestGas` never take an op 13 price.
- **Result:** on success the plugin returns exactly the bytes the native call reports. A capacity below the result is
  the plugin's error, with no partial result. An input over `MAX_INPUT` fails the call, as for every op.

- [ ] **Step 1: Write the failing tests**, the complete schedule and a pool-free one first as controls:
  `Complete_pool_schedule_with_merkle_hash_prices_starts`; `One_merkle_hash_price_alone_refused` (`Schedule(T1)`'s ordinary rows,
  which `CheckPool` accepts as the control; four copies, each adding exactly one of the four fields, positive, and
  nothing else, no pool proof row, no `poolSelftestGas` and no earlier complete schedule: each refused with the
  incomplete-pool diagnostic, not by `no pqz rows` or another check, since any one field mentions the pool); `Each_merkle_hash_price_missing_refused` (four cases); `MerkleHash_price_not_positive_refused` (each of the
  four fields in turn, the others positive in a complete schedule: `0`, then `−1`, each refused at start-up naming that
  field; a representation that refuses `−1` at load, naming the field, passes); `MerkleHash_price_at_no_pool_set_refused` (at
  `n2816-kmax65536`, the same ordinary-only fixture accepted, then with one op 13 field refused with the no-pool
  diagnostic); `Later_schedule_dropping_a_merkle_hash_price_refused`; `Ordinary_row_naming_merkle_hash_refused`;
  `MerkleHash_vector_rows_through_plugin` (from the set's `merkle-op.json`, through the real library under a complete schedule:
  rows of each result length, 32, 64, 128 and 2,048, per matrix, a valid and a refused `PATH` among them; the call's
  success, its returned length and **every byte** equal the row's; a missing file or row class fails);
  `MerkleHash_refused_path_returns_32_bytes`; `MerkleHash_max_input_boundary` (524,288 B: success, 32 bytes; 524,289 B: a failed
  call); `MerkleHash_selected_price_good_and_bad_body` (the four literal cases `(matrix, mode, expected gas)` over
  `WithPool`'s distinct prices; in each, a valid body and a refused, priceable body behind the same three bytes, gas
  and result each; the gas is that field's value exactly); `MerkleHash_miss_cases_price_and_no_native_call` (a one- and a
  two-byte header, matrix 2, mode 2, an incomplete schedule: the zero word, the miss's gas, the native call counter
  unchanged); `MinGas_and_selftest_price_ignore_merkle_hash` (the same four prices, below every proof row: `MinGas` equals the
  smallest ordinary or pool proof row's gas, and op 15 charges the configured `poolSelftestGas`);
  `Old_selftest_probe_is_a_merkle_input` (`0d00000000`, Task 0's miss, now under both controls: under the complete
  schedule it selects `(matrix 0, mode APPEND)`, costs exactly `poolAppendMdsGas` and returns the 32-byte zero word,
  its body being short; under the pool-free schedule it costs `MinGas + 3`, returns the zero word and makes no native
  call). Task 0's plugin assertion on `0d00000000` moves into this test.
- [ ] **Step 2: Run** `CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh` with
  `PQZ_TEST_FILTER=Name~MerkleHash`. Expected red: a non-zero exit (Task 0's runner) and, in its log, a build error on the first
  of the four fields.
- [ ] **Step 3: Implement**, and in `Calibrate/Program.cs`' `Cal.Sched`, the branch that receives `poolSelf`, give the
  in-memory calibration schedule the four fields `poolAppendMdsGas`, `poolAppendP2Gas`, `poolPathMdsGas` and
  `poolPathP2Gas`, each `1` (fixture values; the ordinary schedule omits all four), so `Pool.Run`'s own `CheckPool`
  accepts it and Task 0's `Calibrate_singleton_15_runs_pool_dry` keeps passing until Task 11 changes it.
- [ ] **Step 4: Run** first, with the design-set artifacts exported (Task 5),
  `PQZ_TEST_FILTER='Name=Calibrate_singleton_15_runs_pool_dry' CAPPED_MEM=3G scripts/capped
  pqz-core/nethermind/run-tests.sh` (the op 15 digest, a positive row count, zero wrong answers); then the two plugin test classes at the four sets, each with its own artifacts (Task 5):
  `PQZ_TEST_FILTER='FullyQualifiedName~Nethermind.Pqz.Test.SpecTests|FullyQualifiedName~Nethermind.Pqz.Test.PqzPrecompileTests'
  CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh` (a name filter misses
  `One_merkle_hash_price_alone_refused` and others), then the whole suite at
  `n2304-kmax4096`; `scripts/format.sh --check cs`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-9`, list 27's command as Task 0 repaired it): `pl-merkle-complete-without-merkle` (complete
  ignores the four) killed by `Each_merkle_hash_price_missing_refused`; `pl-merkle-mentions-without-merkle` (under it the same
  one-price schedule starts) killed by `One_merkle_hash_price_alone_refused`; `pl-merkle-row-merkle-allowed` killed by
  `Ordinary_row_naming_merkle_hash_refused`; `pl-merkle-length-term` (the price plus `3·⌈len/32⌉`) killed by `MerkleHash_selected_price_good_and_bad_body`;
  `pl-merkle-miss-calls-native` killed by `MerkleHash_miss_cases_price_and_no_native_call`; `pl-merkle-return-buffer` (the whole
  buffer returned) killed by `MerkleHash_refused_path_returns_32_bytes`; `pl-merkle-mingas-takes-merkle` killed by
  `MinGas_and_selftest_price_ignore_merkle_hash`.
- [ ] **Step 6: Commit** `pqz-pool merkle T9: plugin op 13 prices, schedule check and result length`.

### Task 9a: The Falcon precompile in the plugin (revision 1)

**Files:** Create `pqz-core/nethermind/Nethermind.Pqz/FnDsaPrecompile.cs` (a sibling of `MlDsaPrecompile.cs`),
`Nethermind.Pqz/FnDsaKat.cs`; Modify `Nethermind.Pqz/Addresses.cs` (`FNDSA512` `0x…5caa0015`, `FNDSA1024`
`0x…5caa0016`), `Native.cs` (the export's import and a managed seam), `PqzChainSpecEngineParameters.cs` (the two
optional keys), `PqzReleaseSpec.cs`, `PqzPrecompileProvider.cs`, `PqzPlugin.cs` (the start-up order, `PQZ-START`),
`Nethermind.Pqz.csproj` (the start-up rows of `verify.json` compiled in), `pqz-core/nethermind/README.md`; Test
`Nethermind.Pqz.Test/FnDsaTests.cs` (new), `VectorFiles.cs`, `Nethermind.Pqz.Test.csproj`

**Consumes:** Task 7b (the export), Task 7d (`verify.json` in the build stage), Task 9.

**Required properties** (FP-2, FP-3's shell, FP-4's keys, FP-5):
- **The interface** (FP-2): input `pk ‖ sig ‖ msg` split at the fixed lengths of its address's degree; output always
  exactly 32 bytes, the word 1 iff the export answers verdict 1, else the word 0; an input shorter than `PK + SIG` is the
  word 0; the call never reverts. Gas: the schedule's `fndsa512Gas` / `fndsa1024Gas` + 64 · ⌈max(0, L − PK − SIG) /
  32⌉ (spec revision 10, owner 2026-12-09: Falcon's own measured charge per message word, the same for both degrees,
  not a schedule key; revision 9 took `MlDsa.Gas`'s 6, which ML-DSA keeps).
- **The shell** maps the export's verdict 0 and 1 to the word; **any other value**, the fault status included, and any
  exception in the shell are a fault of this node (`PqzPrecompile.NodeFault`), with the whole operation, the output
  allocation included, inside that boundary. A fault returns **no word**; the node ends by
  [CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)'s "Termination is bounded": exit 120, or the exit
  watchdog's status (the runtime's abort status, 134 on Linux) when a diagnostic or shutdown handler blocks (revision
  2, FP-5). It adds no cryptography.
- **The keys** (FP-4): `fndsa512Gas` and `fndsa1024Gas` are optional, as `mldsa87Gas`; each value is a positive integer,
  refused at start-up otherwise; before a key's first schedule its address is out of the precompile set and priced
  `ulong.MaxValue`; the keys are the same in every set's schedule (Falcon does not depend on the PQZ set).
- **`FnDsaKat`** (FP-5): the start-up rows by id from `verify.json`, compiled into the plugin build (start-up reads no
  repository file), in the order `fndsa512` then `fndsa1024`: one valid `wire` positive, one late refusal, the
  norm-equality row, the norm bound + 1 row, one header refusal, one decoder refusal. Each row's word equals its
  expected word, and the SHA-256 of the 12 words concatenated in that order equals a compiled-in constant (a FP-18 pin,
  old → new). Any mismatch, fault or illegal status refuses (`PQZ-REFUSE`) before the precompile set is built and
  before any block executes.
- **The start-up order:** the library's pin (`SelfTest.CheckLibrary`) first; only then is the Falcon export resolved
  and called. The managed ML-DSA known-answer check keeps its place. `PQZ-START` logs `FnDsaKat`'s hash beside the
  ML-DSA one.

- [ ] **Step 1: Write the failing tests** in `FnDsaTests.cs`, each beside a positive control:
  `FnDsa_wire_rows_through_plugin` (every `wire` row through the precompile, the real library, both addresses: 32 bytes,
  the row's word); `FnDsa_short_input_is_zero_word`; `FnDsa_price_at_0_32_33` (both kinds at 0, 32 and 33 message
  bytes: the key, the key + 64, the key + 128, revision 10; the three ML-DSA levels at the same lengths + 0, 6 and 12); `FnDsa_absent_before_activation` (a schedule without the key: the address
  out of the set and priced `ulong.MaxValue`; from the key's schedule on, in the set at its price);
  `FnDsa_key_not_positive_refused` (each key `0`, then `−1`, named); `FnDsa_wrong_library_pin_zero_falcon_calls`
  (`PQZ-REFUSE`, the managed seam's count 0); `FnDsaKat_always_zero_backend_refused` (per degree, a backend answering 0
  to every input at the seam: `PQZ-REFUSE`); `FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time` (status 7
  at the seam: `PQZ-REFUSE` at start-up; at run time `NodeFault`, no word returned, and the child process's exit status
  120 or the watchdog's abort status, either accepted and any other status a failure, in a child process as
  `MlDsaTests` checks ML-DSA's exit); `FnDsa_fault_status_is_node_fault` (the same, status 2); `FnDsaKat_digest_pinned`;
  `PqzStart_logs_fndsa_hash`.
- [ ] **Step 2: Run** R-cs `Name~FnDsa`. Expected red: a non-zero exit and, in its log, a build error on
  `FnDsaPrecompile`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-cs `Name~FnDsa` at `n2304-kmax4096`; then `FullyQualifiedName~Nethermind.Pqz.Test.SpecTests|FullyQualifiedName~Nethermind.Pqz.Test.PqzPrecompileTests|FullyQualifiedName~Nethermind.Pqz.Test.FnDsaTests|FullyQualifiedName~Nethermind.Pqz.Test.MlDsaTests`
  at the four sets, each with its own artifacts; `scripts/format.sh --check cs`. Expected: PASS; Task 9's tests
  unchanged.
- [ ] **Step 5: Commit** `pqz-pool merkle T9a: the Falcon precompile and FnDsaKat in the plugin (fndsa-precompile FP-2, FP-3, FP-5)`,
  with `FnDsaKat`'s digest in the body.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9a`, list 27's command): `fp-zero-word-on-fault` killed by
  `FnDsa_fault_status_is_node_fault`; `fp-zero-word-on-illegal` killed by
  `FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time`; `fp-per-word-dropped` killed by
  `FnDsa_price_at_0_32_33`; `fp-kat-before-pin` killed by `FnDsa_wrong_library_pin_zero_falcon_calls`;
  `fp-key-zero-accepted` killed by `FnDsa_key_not_positive_refused`; `fp-active-before-key` (the address in the set
  without its key) killed by `FnDsa_absent_before_activation`.

### Task 9b: Keep, no rise, the genesis guard; the calibrated ML-DSA prices at genesis (revision 1)

**Files:** Modify `pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs` (the schedule rules over the
whole list), `PqzPlugin.cs` (the allocation check at start-up), `pqz-core/nethermind/chain/patch-chainspec.py`,
`pqz-core/nethermind/chain/add-schedule.py` (`--fndsa512`, `--fndsa1024`; its refusals; `--check` rewritten),
`pqz-core/nethermind/chain/engine-pqz.json` and `engine-pqz-provisional-{n2048,n2304,n2560,n2816}.json` (the genesis
schedule), `pqz-core/nethermind/chain/provisional-rows.py` and `pqz-core/nethermind/chain/check-provisional-ids.py`
(revision 2: the optional keys), `pqz-core/nethermind/chain/RUNBOOK.md` (the reset recipe), and every test or
non-history script that pins the old genesis figures (found by searching `49000`, `49_000`, `68000`, `68_000` and
`mldsa87Gas` over `pqz-core/nethermind/` outside `runs/` records and `legacy/`), among them
`Nethermind.Pqz.Test/SpecTests.cs` (`Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices`, revision
2); Test `Nethermind.Pqz.Test/ScheduleRulesTests.cs` (new), `SpecTests.cs`; the archived reset-5 record
`pqz-core/nethermind/runs/2026-11-16-testnet-reset5-engine-pqz.json` is read, never edited

**Consumes:** Task 9a.

**Required properties** (FP-4, FP-13 (e)):
- **What "activated" means:** the rules read the chain spec's schedules in timestamp order, the whole list, whatever
  the head; a key is activated from the first schedule that carries it; every later schedule is checked against the one
  before it; a chain spec that breaks a rule anywhere in its list is refused, before and after the transition alike.
- **Keep:** once a schedule carries a key, every later one carries it. For the three optional keys, each on its own
  (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`), a drop is `PQ_KEY_DROPPED <key> <timestamp>`, at start-up, also on a
  restart whose head is past the transition. `mldsa44Gas` and `mldsa65Gas` are required fields of every schedule: a
  schedule without one is refused when the chain spec is deserialized, by the required-field failure as today, before
  the continuity check runs; that refusal is their keep rule, and `PQ_KEY_DROPPED` never names them (revision 2).
- **No rise** (§0 item 5): a later schedule's price for an activated key is at most the earlier one; else
  `PQ_PRICE_RAISED <key> <timestamp> <old> <new>`, for each of the five keys (`mldsa44Gas`, `mldsa65Gas`, `mldsa87Gas`,
  `fndsa512Gas`, `fndsa1024Gas`). A lower price is allowed.
- **The genesis guard:** a genesis allocation at `0x…5caa0015` or `0x…5caa0016` is refused by `patch-chainspec.py`, by
  `add-schedule.py` (on a chain spec that already has the engine) and by the plugin at start-up
  (`PQ_ALLOC_RESERVED <address>`), as one at the ML-DSA addresses.
- **`add-schedule.py`** refuses to write a dropped key, a raised price or a reserved allocation. `--fndsa512` and
  `--fndsa1024` take their figure from Task 11a's price table (FP-10's output), never a literal or an estimate. The
  table's required property (revision 3), which Task 11a's `pq_price.py` writes and this task's `--check` reads as a
  fixture: one positive integer gas figure per Falcon kind, keyed by the kind's name (`fndsa512`, `fndsa1024`). Its
  `--check` no longer expects a rise: its fixture starts at the values it then writes or lower, and it gains the
  refusals above.
- **The genesis prices** (FP-4 "Where the calibrated prices enter"): the genesis schedule (`0x0`) of
  `chain/engine-pqz.json` and of the four `engine-pqz-provisional-<set>.json` carries `mldsa44Gas` 49,000 → 59,000,
  `mldsa65Gas` 68,000 → 100,000, `mldsa87Gas` absent → 135,000 (the calibrated figures of 2026-11-15, `add-schedule.py`'s
  constants), old → new in the commit, never in a later schedule. No Falcon key enters a schedule here.
- **The first-schedule test moves with the genesis edit** (revision 2, FP-4, FP-18): in the same commit,
  `Engine_pqz_json_is_reset5_relabelled_to_the_set_ids_at_the_same_prices` (`SpecTests.cs`) goes from "every field but
  `pqz` equal to the archive" to "the archive (`runs/2026-11-16-testnet-reset5-engine-pqz.json`, untouched) with exactly
  the three ML-DSA changes (`mldsa44Gas` 49,000 → 59,000; `mldsa65Gas` 68,000 → 100,000; `mldsa87Gas` absent →
  135,000), every other field equal", its comparison of `pqz` as it is (the row ids relabelled, deliberately); its summary names the supersession of
  "at the same prices" of core-l0 owner ruling (4) for those three fields only, under §0 item 5. The pin moves old →
  new in the commit body.
- **The provisional files' generator and check** (revision 2, FP-4): `chain/provisional-rows.py` carries every optional
  PQ key of its source schedule (`mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`) into its output, value unchanged; an
  absent key stays absent. `chain/check-provisional-ids.py` reads, beside the row ids, the presence and value of each
  optional key of every `engine-pqz-provisional-<set>.json` against the `0x0` schedule of `chain/engine-pqz.json`, and
  fails on a key lost, added or changed. At a reset the file is one schedule, so the generator's source and the check's
  are the same; after Task 13 adds a schedule the check still reads `0x0`.
- **The existing chain:** `chain/scaas-testnet/genesis.json` is the live chain's record and is not edited
  (`scripts/retired_ids_check.py`); its second schedule raises `mldsa44Gas` and `mldsa65Gas`, so the plugin built
  here refuses it by name. `RUNBOOK.md`'s reset recipe says: this plugin image is deployed only with a testnet reset the
  owner approves, whose genesis carries the calibrated ML-DSA prices from the start; the live testnet keeps its image
  until then.

- [ ] **Step 1: Write the failing tests.** In `ScheduleRulesTests.cs`, beside the accepted control:
  `Schedule_drops_activated_key_refused` (each of the three optional keys on its own: `PQ_KEY_DROPPED` naming it; with
  the head before and past the transition; on a restart past it); `Schedule_without_required_mldsa_key_refused`
  (`mldsa44Gas`, then `mldsa65Gas`, missing from a later schedule: the required-field failure at deserialization, and
  no `PQ_KEY_DROPPED` in the output); `Schedule_raises_activated_price_refused` (each of the five keys on its own; with
  the head before and past the transition; on a restart past it; revision 3);
  `Schedule_lower_price_accepted` (each of the five); `Schedule_rule_broken_anywhere_refused` (a third schedule breaks
  it, the head at genesis); `Genesis_alloc_at_falcon_address_refused` (each address);
  `Scaas_testnet_chainspec_refused_by_name` (the committed `scaas-testnet/genesis.json`: `PQ_PRICE_RAISED` naming an
  ML-DSA key at `0x6afa7f2a`); `Engine_pqz_genesis_carries_calibrated_mldsa` (the five files at `0x0`: 59,000,
  100,000, 135,000; no Falcon key). In `SpecTests.cs`, the first-schedule test in its new form (above), red until the
  genesis edit lands, and its controls: the archive's schedule 0 against itself fails on exactly the three fields; a
  copy of the edited schedule with one other field changed (`selftestGas`) fails. In
  `add-schedule.py --check`: a dropped optional key, a raised price (each of the five keys) and an allocation at each
  Falcon address with a first Falcon activation after genesis, each refused on its own; `--fndsa512` writing the price
  table's figure. In `patch-chainspec.py`'s self-check: an allocation at each Falcon address refused. A self-check of
  `provisional-rows.py` (a small corpus and source schedule, fixture values) with each optional key present, then
  absent: present keys carried at their value, absent ones absent; and of `check-provisional-ids.py` over fixture
  files: each optional key equal (passes), lost, added and changed (each fails, naming the key and the file), and a
  two-schedule `engine-pqz.json` fixture whose later schedule differs in an optional key, the provisional file equal to
  `0x0` (passes).
- [ ] **Step 2: Run** R-cs `Name~Schedule` and `python3 -I pqz-core/nethermind/chain/add-schedule.py --check`; the two
  provisional self-checks. Expected red: no diagnostic named; `--check` fails on its first new refusal; the generator
  drops `mldsa87Gas`.
- [ ] **Step 3: Implement**; edit the five genesis schedules and move the first-schedule test in the same commit.
- [ ] **Step 4: Run** R-cs `Name~Schedule|Name~Engine_pqz|Name~Installed` and then the plugin test classes of Task 9a's
  Step 4 at the four sets, each with its own artifacts; `add-schedule.py --check`; `patch-chainspec.py`'s check;
  `python3 -I pqz-core/nethermind/chain/check-provisional-ids.py` (the committed files) and the two provisional
  self-checks; `scripts/format.sh --check`. Expected: PASS; every pin of the old genesis figures moved, old → new, the
  first-schedule test's among them.
- [ ] **Step 5: Commit** `pqz-pool merkle T9b: keep, no rise and the genesis guard; calibrated ML-DSA prices at genesis (fndsa-precompile FP-4, FP-13 (e))`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9b`): `ks-keep-skipped` killed by `Schedule_drops_activated_key_refused`;
  `ks-rise-allowed` killed by `Schedule_raises_activated_price_refused`; `ks-last-pair-only` (only the last two
  schedules compared) killed by `Schedule_rule_broken_anywhere_refused`; `ks-head-only` (only the schedules up to the
  head read) killed by the same test; `ks-mldsa87-exempt` killed by its `mldsa87Gas` case; `ks-alloc-mldsa-only` killed
  by `Genesis_alloc_at_falcon_address_refused`; `as-rise-written` (`add-schedule.py` writes a rise) killed by its
  `--check` case; revision 2: `ks-rise-required-exempt` (no-rise skips `mldsa44Gas` and `mldsa65Gas`) killed by their
  `Schedule_raises_activated_price_refused` cases; `pr-optional-dropped` (the generator drops `mldsa87Gas` again) killed
  by the generator's self-check; `cp-optional-unread` (the check reads row ids only) killed by its lost-key case;
  `cp-last-schedule` (the check compares with the last schedule) killed by its two-schedule case;
  `sp-first-schedule-any-field` (the first-schedule test accepts a fourth changed field) killed by its `selftestGas`
  control; revision 3: `ks-rise-after-head-only` (prices compared only for schedules after the head) killed by
  `Schedule_raises_activated_price_refused`'s past-the-transition and restart cases.

---

## Part C: Falcon and ML-DSA on the contract and deploy side

After Task 9b, beside Tasks 10 to 12, on the same branch (the spec's §5). Not a gate path. Runs per the Global
Constraints' "Contract runs". No contract here holds a set constant; a PQZ token's bytecode does not move. The deploy
follows §0 item 7: `DeployBase` alone decides each kind's path, the chain is the handoff, the chain step only sends.

### Task 9c: The verifiers' constructors, the cap in the address, the forge readers

**Files:** Modify `smartcontracts/evm/src/ua/FnDsa.sol` (`FndsaVerifier`; the NatSpec: its 666-byte headered form is not
EIP-8052's signature), `smartcontracts/evm/src/ua/MlDsa.sol` (`MldsaVerifier`), every caller of either constructor
(found by search: `script/DeployBase.sol`, `test/helpers/{DeployHarness,MldsaKit}.sol`, `script/pq_verifiers.py`,
`pqz-core/nethermind/chain/e2e.py`, the forge tests), the size baseline; Create
`smartcontracts/evm/test/helpers/FndsaTestPrecompile.sol` (a test contract with FP-2's interface over `Falcon.verify`)
and a metered test backend (its answer costs a set, adjustable amount of gas); Test `test/ua/FnDsa.t.sol`,
`test/ua/FnDsaVectors.t.sol`, `test/ua/MlDsa.t.sol`

**Required properties** (FP-6, FP-13 (g)):
- Both verifiers take the constructor `(kind, candidate, probeValid, probeInvalid, probeGas)` and a `PRECOMPILE`
  immutable. A zero candidate builds the Solidity verifier (for ML-DSA its path as built) and requires empty probes and
  `probeGas` 0.
- A non-zero candidate **reverts** unless `PqUA.probe(candidate, probeValid, probeInvalid)` passes with each of its
  calls limited to `probeGas` and both probes are exactly `PK + SIG + 32` bytes of the kind. It never falls back to
  Solidity (`MldsaVerifier` falls back today), so the CREATE2 address of a precompile-backed verifier never holds a
  software one, and a creation before activation reverts and leaves the address free.
- **The cap in the address** (§0 item 7 (c)): `probeGas` is one function of the kind's registry cap, the cap less the
  wrapper's own overhead, a constant per kind; it is defined once in Solidity and once in Python (the Python callers
  above and Task 9f's sender read it), and Task 9f's address test shows the two agree. **The cap property**, per kind
  at each cap `DeployBase` installs (Falcon 2,500,000 / 5,250,000; ML-DSA the precompile path's caps of
  `DeployBase`): a backend that answers the constructor's probe within `probeGas` also answers `verify` and
  `verifyPop` called with exactly the gas the registry forwards to a verifier (the cap, `UAStore`'s forwarding), with
  the words 1 and 0; a backend that needs one gas more makes the constructor revert. That test uses the metered
  backend placed at the boundary; the test precompile over `Falcon.verify` serves the vector rows only.
- `FndsaVerifier.verify`: a wrong `keyData` or `sig` length ⇒ false on both paths; with a precompile
  `PqUA.callBool(PRECOMPILE, keyData ‖ sig ‖ message)`; without, `Falcon.verify` as today; `verifyPop` the same
  `verify`; the message the 32-byte `ua_msg`. Nothing else in the registry moves.
- Every caller keeps its choice of candidate until Tasks 9e and 9f and passes the `probeGas` of its kind's cap
  (`0` with a zero candidate). `pqz-core/nethermind/chain/e2e.py` (534–541) takes the five-argument encoding, its first
  dynamic offset 160, and the cap-derived gas; its run is Task 9g's.

- [ ] **Step 1: Write the failing tests:** in `FnDsaVectors.t.sol`, `FndsaVerifier` on every `ua` and `typed` row on
  both paths, the test precompile etched at the candidate address: `test_probe_passes_and_fails` (the probe rows, and
  the twin in place of the positive); `test_wrong_probe_length_reverts` (one byte short and long, each probe;
  `FndsaVerifier` and, in `MlDsa.t.sol`, `MldsaVerifier`, revision 3);
  `test_precompile_path_word`; `test_precompile_answer_reverting_or_wrong_length_is_false` (a reverting stand-in; a
  31- and a 64-byte answer); `test_failed_probe_reverts_then_deploys_after_activation` (`FndsaVerifier` and, in
  `MlDsa.t.sol`, `MldsaVerifier`: the creation at a CREATE2 address reverts while no backend answers, and the same
  address deploys once the stand-in is etched); `test_zero_candidate_needs_empty_probes_and_zero_gas` (both verifiers,
  as above);
  `test_cap_property` per kind, five cases (the metered backend at the boundary: the constructor passes and `verify`
  and `verifyPop` at exactly the cap answer 1 and 0; one gas more: the constructor reverts).
- [ ] **Step 2: Run** R-forge `test/ua/FnDsaVectors.t.sol` and `test/ua/MlDsa.t.sol`. Expected red: the constructor
  takes one argument.
- [ ] **Step 3: Implement**; the callers; the NatSpec. `chain/e2e.py`'s encoding is compared once with `cast
  abi-encode` of the same five arguments (command and output in the commit body).
- [ ] **Step 4: Run** R-forge over every forge directory that constructs or deploys either verifier or reads a deploy
  book's addresses (at least `test/ua`, `test/governance`, `test/v2`); the other sets' `sensitive` and `modules` runs;
  the size gate. Expected: PASS after the pins below.
- [ ] **Step 5: Pins** (FP-18), old → new in the commit body: the CREATE2 addresses of the Falcon and ML-DSA verifiers
  (the gas argument moves them again), the registry and deploy-book addresses that follow, the size baseline, the
  verify paths' gas pins, the overhead constant per kind (measured in the task). A pin that moves for another reason is
  a finding.
- [ ] **Step 6: Commit** `ua: Falcon and ML-DSA verifiers revert on a failed probe, the cap in the address; FndsaVerifier gains the precompile path (fndsa-precompile FP-6, FP-13 (g))`.
- [ ] **Step 7: Mutants** (`POOL_TASK=merkle-9c`): `fc-probe-not-exact` killed by `test_wrong_probe_length_reverts`;
  `fc-fallback-solidity` killed by `test_failed_probe_reverts_then_deploys_after_activation`; `mc-fallback-solidity`
  (`MldsaVerifier` keeps its fallback) killed by its case; `fc-split-skipped-precompile` killed by the `typed` rows on
  the precompile path; `fc-callbool-len` (`callBool` takes an answer of another length) killed by
  `test_precompile_answer_reverting_or_wrong_length_is_false`; `fc-probe-gas-unbounded` (the probe's calls without the
  limit) killed by `test_cap_property`'s one-gas-more case; `fc-overhead-zero` (`probeGas` equal to the cap) killed by
  `test_cap_property`'s `verify` at the cap; revision 3: `mc-probe-not-exact` (`MldsaVerifier` keeps the wrong length's
  turn to Solidity) killed by `MlDsa.t.sol`'s `test_wrong_probe_length_reverts`.

### Task 9d: The Draft candidates and the verify-only carry: code to `legacy/`, two named refusals (FP-16)

**Files:** Move to `smartcontracts/evm/legacy/fndsa-precompile/` (Global Constraints, "Backup"): the
Draft-probe and verify-only code wherever it lives (found by search: `script/pq_verifiers.py`, with its `verify-only`
and `differential` subcommands; `script/DeployBase.sol`, the Draft probing and the `gen_verify_only` carry of
`_deployUARegistryGen`; `script/DeployUAGen.s.sol`) and the tests that pin it; Modify `script/DeployBase.sol` (the two
refusals; the run-time profile, controller call 14), `smartcontracts/scripts/deploy.sh` (`evm`: no chain step with `UA_GEN_BOOK`), `test/helpers/DeployHarness.sol`;
Test `test/ua/UADeploy.t.sol`

**Required properties** (FP-16, §0 items 6 and 7 (d)):
- A profile with `probe_draft_precompiles` ⇒ `DRAFT_PROBE_UNAVAILABLE`, one line where `DeployBase` reads the chain's
  profile, before any registry transaction, on every entry point; it replaces `DRAFT_PROBE_UNCONFIRMED`. Draft
  addresses are never probed. On `deploy.sh evm` the sender may by then have sent a wrapper for a listed own
  candidate: that wrapper is valid, and no registry transaction follows.
- A non-empty `gen_verify_only` in the deploy book ⇒ `VERIFY_ONLY_UNAVAILABLE`, one line where the later-generation
  deploy reads the book, before any registry transaction. With `UA_GEN_BOOK`, `deploy.sh evm` runs no chain step (no
  `pq-verifiers` step; a later generation takes its `0x0142` verifier from the home), so nothing is sent before it.
- A later generation forwards every Falcon and ML-DSA kind a predecessor holds to its holder, also where the chain has
  an eligible own backend; `msig` and `0x0142` keep their own carry. No kind is carried verify-only, Falcon included.
- No other check: `deploy.sh` holds none of the refusals, and no test-only seam keeps the moved code running.
- **The run-time profile** (controller call 14; revision 3): `DeployBase` reads a profile from a file named by an
  environment variable only when the profile's key equals the chain id and the block-zero hash it reads from the node;
  another key, or no such file, ⇒ `chain-uids.json` alone. A production chain is never matched by a local copy's key.
  It is built here because this task's `deploy.sh evm` cases need it; Tasks 9e to 9g use it. The variable's name and the
  means of reading block zero are the implementer's, in the commit body.
- **The local chain** (ARCH-POS-0032, the machine's run; revision 3): the `deploy.sh evm` cases run on the local copy,
  `mldsa_on_copy.sh init` and `up` (Docker under the script's `--memory`), each case's `deploy.sh evm` with its own env
  and the run-time profile keyed to the copy, through `scripts/capped`, foreground; then `mldsa_on_copy.sh down`, also
  after a failure, so no container is left. One git-ignored log per case.

- [ ] **Step 1: Write the failing tests** (forge harness, and `deploy.sh evm` on a local chain, the machine's run,
  ARCH-POS-0032, a fresh `DEPLOY_SALT` so a wrapper would otherwise be sent): `draft_flag_refused_no_registry_tx`
  (through the harness and `deploy.sh evm`: the refusal named, no registry transaction, no call to a Draft address);
  `book_with_gen_verify_only_refused_zero_sends` (through `deploy.sh evm` with `UA_GEN_BOOK`: the refusal named, the
  sender's nonce unchanged); the same deploy without it proceeding and forwarding, on a profile with an eligible own
  backend; a later generation over an ML-DSA holder and over a Falcon holder forwarding to it, `msig` and `0x0142`
  checked unchanged; `gen_book_sends_no_wrapper` (`deploy.sh evm` with `UA_GEN_BOOK`, a valid book and a stale one,
  `GEN_NOT_LATEST`: zero wrapper sends); revision 3, `runtime_profile_other_genesis_unused` (through the harness and
  `deploy.sh evm`: a profile with the chain's id and another block-zero hash is not used, `chain-uids.json` alone decides;
  the control, the same profile keyed to the chain's own hash, is used).
- [ ] **Step 2: Run** R-forge `test/ua/UADeploy.t.sol`. Expected red: `DRAFT_PROBE_UNCONFIRMED` (the old path answers).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** R-forge `test/ua/UADeploy.t.sol` and the other forge tests that use `DeployHarness.sol`; the
  `deploy.sh evm` cases; the other sets' `sensitive` runs if a deployed address moves; the size gate;
  `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: Draft ML-DSA probing and the verify-only carry to legacy/, refused by name (fndsa-precompile FP-16)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9d`): `dr-flag-ignored` (the Draft refusal removed) killed by
  `draft_flag_refused_no_registry_tx`; `dr-after-registry` (the refusal after the first registry transaction) killed
  by its no-registry-transaction assertion; `vo-book-ignored` killed by `book_with_gen_verify_only_refused_zero_sends`;
  `vo-forwards-msig` (the forwarding also takes `msig` or `0x0142`) killed by the later-generation case;
  `ds-chain-step-with-gen` (`deploy.sh evm` runs the chain step with `UA_GEN_BOOK`) killed by
  `gen_book_sends_no_wrapper`; revision 3: `dp-profile-any-genesis` (the run-time profile used whatever its block-zero
  hash) killed by `runtime_profile_other_genesis_unused`.

### Task 9e: `DeployBase` decides each of the five kinds; the profile; the two flags

**Files:** Modify `smartcontracts/evm/chain-uids.json` (per own precompile its address and the timestamp of the schedule
that activates it; whether the chain keeps its own precompiles), its validator if one exists, `script/DeployBase.sol`
(one per-kind function for the five kinds; `FNDSA_PRECOMPILE`; the deploy JSON), `smartcontracts/scripts/deploy.sh`
(`evm`: the verifier env loop keeps `PQZ_KEY_VERIFIER` only), `test/helpers/DeployHarness.sol` (a test precompile and
its test profile from test code); Move to `smartcontracts/evm/legacy/fndsa-precompile/`: `_pqPrecompiles`' ML-DSA part,
`_mldsaPrecompile`, the handed-in branch of `_mldsaVerifier`, the ML-DSA part of `script/PqPrecompileProbe.sol`, and the
tests that pin them; the client tests that read `chain-uids.json` (`clients/scaas-rpc/tests/evm_chain_profiles.rs`,
`clients/scaas-sdk/tests/evm_chain_profiles.rs`, `clients/clientkeys/test/evm.test.js`) follow its fields; Test
`test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol`

**Required properties** (FP-9 but the sender; FP-13's "same rule"):
- **The flags:** `MLDSA_PRECOMPILE` as built (the three ML-DSA kinds) and `FNDSA_PRECOMPILE` (the two Falcon kinds), each
  `on|off`, default `on`, each read once in `DeployBase`, no codegen; another value refused by name.
- **The candidate** (CTR-UA-0069), per kind, from the profile alone: the listed own precompile on a chain that keeps
  its own (or a Final EIP address with the verifier's interface: none exists), so at most one. EIP-8052's and Draft
  addresses never. The SCaaS testnet profile lists the ML-DSA addresses with the activations of
  `scaas-testnet/genesis.json` and no Falcon address.
- **The rule per kind**, one function in `DeployBase._deployUARegistry`, which every generation-1 entry point passes
  (`deploy.sh evm`, `deploy.sh hedera`, `MldsaAlt.s.sol`, forge's harness): the kind's flag `off`, no candidate, or the
  fork block's timestamp before the listed activation ⇒ the Solidity verifier (ML-DSA on the cache at the cached caps,
  as today), no precompile address called; a candidate listed and active ⇒ the address `DeployBase` computes, the
  CREATE2 with `DEPLOY_SALT` of the wrapper built from the kind, the candidate, the probe rows and Task 9c's `probeGas`
  of the cap this registry installs; no code there ⇒ `PQ_WRAPPER_MISSING <kind>` and no registry, never Solidity.
  Falcon's probe rows are `verify.json`'s, by id; ML-DSA's as built.
- **The backend only:** that function picks the backend; whether a kind is installed stays `_pqKindFits` and
  `_cacheFits`, unchanged and separate from it.
- **Nothing handed in:** no `*_VERIFIER` env for the five kinds (the `0x0142` step and its env as they are), no outcome,
  no saved result. `DeployBase` reads its own fork, as every other deploy check does.
- **The deploy JSON:** per kind the verifier's address and its path (`precompile <address>`; `cache` for ML-DSA;
  `solidity` for Falcon) and the two flags (`mldsa_precompile` as built, `fndsa_precompile`), asserted in the existing
  deploy test; `UADeploy.t.sol`'s pins do not move.
- **The profile against the chain spec:** a check compares the SCaaS testnet profile's listed addresses and first
  activation timestamps with `scaas-testnet/genesis.json`'s schedules, an absent key included.

- [ ] **Step 1: Write the failing tests** (the spec's §4 "Deploy, `DeployBase`": the harness with the test precompile and
  its test profile, each of the five kinds): `wrapper_present_is_precompile` (`verifierOf(kind)` the computed address,
  its `PRECOMPILE()` the candidate); `wrapper_missing_refused` (`PQ_WRAPPER_MISSING <kind>`, no registry);
  `before_activation_is_solidity`; `one_flag_off_is_solidity_for_its_kinds` (each flag in turn, the wrappers present,
  the other flag's kinds unchanged); `profile_lists_none_or_keeps_none_is_solidity`; `draft_address_answering_is_solidity`
  (a stand-in at a Draft address, never called); `book_path_per_kind` (the three path values and both flag fields);
  `one_key_schedule_one_of_each` (the profile lists one Falcon activation: one precompile-backed and one Solidity
  verifier); `lowered_cap_other_address` (another address; with only the larger cap's wrapper present,
  `PQ_WRAPPER_MISSING`); `flag_value_refused`; `profile_matches_testnet_chainspec` (and a control with one timestamp
  changed).
- [ ] **Step 2: Run** R-forge `test/ua/UADeploy.t.sol`. Expected red: the first test finds a Solidity verifier
  (`FNDSA_PRECOMPILE` unread).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** R-forge `test/ua/UADeploy.t.sol`, `test/governance/GovDeploy.t.sol` and the other tests over
  `DeployHarness.sol`; the three client tests (`clients/scaas-rpc`, `clients/scaas-sdk` by `cargo test --test
  evm_chain_profiles` in `capped`; `clientkeys` by `node --test test/evm.test.js`); the other sets' `sensitive` and
  `modules` runs; the size gate; `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: DeployBase decides each PQ verify kind from the chain profile (fndsa-precompile FP-9, FP-13)`,
  with `chain-uids.json`'s new fields old → new and any address that moves (measured in the task).
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9e`): `dp-missing-is-solidity` killed by `wrapper_missing_refused`;
  `dp-activation-ignored` (the activation comparison dropped) killed by `before_activation_is_solidity`;
  `dp-cap-not-in-address` (a fixed `probeGas`) killed by `lowered_cap_other_address`; `dp-draft-candidate` killed by
  `draft_address_answering_is_solidity`; `dp-keeps-ignored` killed by `profile_lists_none_or_keeps_none_is_solidity`;
  `dp-one-flag` (one flag read for the five kinds) killed by `one_flag_off_is_solidity_for_its_kinds`.

### Task 9f: The chain step is a sender

**Files:** Modify `smartcontracts/evm/script/pq_verifiers.py` (reduced to the sender; the `0x0142` step as it is, its
creation moved after the five simulations), `smartcontracts/scripts/deploy.sh` (`evm`); Move to
`smartcontracts/evm/legacy/fndsa-precompile/`: the probe, candidate and cap-check code left in `pq_verifiers.py` and the old
`script/test_pq_verifiers.py` cases that pin it; Test `script/test_pq_verifiers.py` (from here the sender's tests),
`test/ua/UADeploy.t.sol` (the address comparison)

**Required properties** (FP-9 "The chain step is a sender" and "Reads"; FP-13's "same rule"):
- For each of the five kinds whose flag is `on`, whose candidate is listed and active and whose wrapper address holds
  no code, at one pinned block (number and hash), it simulates the creation by `eth_call` with the transaction it would
  send. Every simulation runs before the step's first send, the `0x0142` creation included; a revert ⇒
  `PQ_PROBE_FAILED <kind>` and nothing sent, never a fall back to Solidity; then the creations are sent. It runs no
  probe rows of its own, checks no cap and prints nothing `DeployBase` reads.
- **Its address function** computes the CREATE2 address as `DeployBase` does (Task 9e's candidate rule, Task 9c's
  `probeGas`); a test compares the two per kind.
- **Reads** (ARCH-POS-0015): the chain's node list; code reads and simulations at one pinned block; a failover restarts
  the whole read on the next node; under the majority option the complete answers are compared at the same block hash;
  a creation goes out as the same signed bytes. A read no node completes, or one the majority option does not agree on,
  is that rule's read failure, named apart from `PQ_PROBE_FAILED`, nothing sent.
- With `UA_GEN_BOOK` it does not run (Task 9d).

- [ ] **Step 1: Write the failing tests** (a counting RPC stub over every send of `deploy.sh evm`'s step):
  `revert_refused_zero_sends` (one kind's simulation reverts, another's passes, the `0x0142` verifier still to create:
  `PQ_PROBE_FAILED <kind>`, zero sends; a positive control sends every creation);
  `no_send_when_code_present_before_activation_unlisted_or_off` (each case on its own); `read_failure_not_probe_failed`;
  `failover_mid_read_restarts` (node 1 fails after its first call: every call of the read on node 2, at the same pinned
  block); `majority_compares_at_one_block_hash`; `same_signed_bytes_to_every_node`; in `UADeploy.t.sol`,
  `sender_address_equals_deploybase` (per kind and installed cap, the sender's address against `DeployBase`'s
  function; the means is the implementer's).
- [ ] **Step 2: Run** `python3 -I smartcontracts/evm/script/test_pq_verifiers.py`. Expected red: the first new test
  (the step still sends `0x0142` first and probes on its own).
- [ ] **Step 3: Implement**; the moves.
- [ ] **Step 4: Run** the Python tests, the callers' included (revision 3): `script/test_pq_verifiers.py`,
  `script/test_deploybook.py` and `script/onchain/test_mldsa_on.py`; a caller this task breaks is adapted here, not in
  9g. R-forge `test/ua/UADeploy.t.sol`. `deploy.sh evm` on a local chain with a reverting stand-in, zero sends with the
  `0x0142` verifier still to create (the machine's run): a fresh anvil started and stopped by the case's runner as
  `mldsa_on_local.sh` does (no anvil left, also after a failure), the stand-in at the candidate the run-time profile
  lists (keyed to that anvil) set by `anvil_setCode`, the deploy through `scripts/capped`, foreground, its log
  git-ignored. `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `ua deploy: the PQ verify chain step only sends (fndsa-precompile FP-9, FP-13)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9f`): `sd-send-before-all-simulated` killed by
  `revert_refused_zero_sends`; `sd-0142-first` (the `0x0142` creation before the simulations) killed by the same test;
  `sd-sends-when-off` killed by its case of `no_send_when_code_present_before_activation_unlisted_or_off`;
  `sd-read-failure-as-probe` killed by `read_failure_not_probe_failed`; `sd-latest` (a read at `latest`) killed by
  `failover_mid_read_restarts`' pinned-block assertion; `sd-failover-partial` (the read continues on the next node)
  killed by the same test; `sd-address-drift` (the sender's overhead constant changed) killed by
  `sender_address_equals_deploybase`.

### Task 9g: The deploy sets, the matrix, the gas rows and the e2e runs

**Files:** Modify `smartcontracts/evm/script/deploybook.py` (`set-check` over both flags), `smartcontracts/scripts/deploy.sh`
(it passes both flags to the set check), `script/onchain/mldsa_on_local.sh` (`FNDSA_PRECOMPILE=off` beside
`MLDSA_PRECOMPILE=off`), `script/onchain/{mldsaalt.sh,MldsaAlt.s.sol,mldsa_on.py,matrix.sh,verifiers.py}`, the gas-row
writer, `script/pqz/e2e.py`, `pqz-core/nethermind/chain/{copy.sh,e2e.py}`; Test `script/test_deploybook.py`,
`script/onchain/test_mldsa_on.py`, the matrix's self-check, the e2e scripts' checks

**Consumes:** Tasks 9a to 9f; for every real-node run (Step 4) the node image Task 11 Step 6 builds from Task 11a's
commit at Task 10's library pin (revision 3), so Step 4 follows Task 11 Step 6; Steps 1 to 3 need no node and do not
wait.

**Required properties** (FP-11, "The deploy sets", FP-9's test profiles, FP-13's standalone e2e):
- **The deploy sets:** a label fixes both flags (`mldsa-off`: both `off`; `mldsa-on`: both `on`); `deploybook.py
  set-check` and `deploy.sh` read both and refuse a deploy where either differs from its label's value. The producers
  set both (`mldsa_on_local.sh` both `off`; `mldsa_on_copy.sh` on by the default). The forge matrix runs against
  `mldsa-off`; the precompile path's registrations run by real transactions on `mldsa-on`; one fresh-registry
  positive per Falcon degree stays in each.
- **The matrix** resolves each Falcon verifier by its named deploy field, never by position, asserts its `KIND()` and
  `PRECOMPILE()` against the deploy JSON and asks it on the path the deploy chose; `script/onchain/verifiers.py` takes
  the node list instead of one URL. The opposite-mode run (`mldsaalt`) flips both flags, so it covers the five kinds,
  runs the sender with its own salt and reports a skip per kind; on a chain spec with one Falcon key the kind without a
  key verifies on Solidity, its positive counts as a software positive, and its precompile path is a named skip. On
  anvil the precompile side is skipped by name.
- **The gas rows** (FP-11): the precompile path's row is keyed by chain, registry address and signer kind
  (CTR-UA-0065); the unkeyed row stays the Solidity figure. A keyed row is published only when the named registry's
  `verifierOf(kind)`, read through the node list (a failover restarts the read), equals the measured wrapper; a
  difference refuses the row by name. No row is published from a local run.
- **The run-time test profile** (FP-9): written at run time outside the repository, keyed to the local copy's chain id
  and block-zero hash, listing the five addresses with their activation. A reader uses it only when its key equals the
  chain id and block-zero hash read from the node; without it the readers read `chain-uids.json` alone. `DeployBase`
  takes it by Task 9d's route (controller call 14); `script/pqz/e2e.py` applies the same key rule.
- **The local e2e** (`copy.sh`, `chain/e2e.py`): the five kinds register and verify on the precompile path after the
  activating block; on the Solidity path with the listing left out; and in the opposite-mode run. On the precompile
  path, every `ua` and `typed` row of `verify.json` by `eth_call` on each deployed Falcon wrapper, answering the row's
  word, its count in the run table (revision 3). Its chain spec's Falcon keys are run-time fixture values (controller
  call 11).
- **The standalone PQZ e2e** (`script/pqz/e2e.py`, FP-13): it calls the same sender, then FP-9's per-kind rule through
  the sender's address function: a candidate listed and active with the flag `on` gives the computed address, code
  required there, else `PQ_WRAPPER_MISSING <kind>`; no candidate, a candidate before its activation or the flag `off`
  gives the production cache path and its caps (4,250,000 / 5,950,000, MD-11) with every key part cached. It passes
  only when registration and an authorization complete through the resulting registry at both levels. Its profile is
  `chain-uids.json` alone, or the run-time profile under the key rule above.
- Every real-node run records the node image's identity (`docker image inspect`).

- [ ] **Step 1: Write the failing checks:** `set_label_either_flag_other_refused` (each label, each flag at the other
  value); the matrix's self-check on a deploy JSON fixture with the two Falcon verifiers in swapped positions (resolved
  by name), a `PRECOMPILE()` mismatch (refused), anvil (the skip printed by name), the one-key chain (one software
  positive, one named skip); `mldsaalt_flips_both_flags` (the five kinds, its own salt); `crossed_registry_no_gas_row`
  (two registries on one chain, a book entry that crosses them: no row, named); `runtime_profile_other_genesis_unused`
  (a profile keyed to another block-zero hash: `chain-uids.json` alone); in `script/pqz/e2e.py`'s checks,
  `unlisted_scaas_address_not_used`, `no_listing_cache_path`, `wrapper_present_precompile_path`.
- [ ] **Step 2: Run** `python3 -I smartcontracts/evm/script/test_deploybook.py` and the matrix self-check. Expected red:
  the set check reads one flag; resolution by position.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the Python tests; after Task 11 Step 6, the local e2e (`copy.sh` and `chain/e2e.py`, Docker
  capped with `--memory`, the deploys through `scripts/capped`, foreground; ARCH-POS-0032: the machine's run) on the
  node image Task 11 Step 6 built, in both modes and with the listing left out; `script/pqz/e2e.py` with and without a
  listing. Each run writes its own git-ignored log and brings its chain down after, also after a failure (no container
  left); on resume a run whose pass the run file records is skipped. Record `kind | path | mode | register | verify |
  ua/typed rows | image | rc` in the task's run file. Expected: every row passes.
- [ ] **Step 5: Commit** `ua deploy: both flags in the deploy sets; Falcon in the matrix, the gas rows and the e2e runs (fndsa-precompile FP-9, FP-11, FP-13)`.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-9g`): `mx-by-position` killed by the swapped fixture; `sc-one-flag` (the
  set check reads `MLDSA_PRECOMPILE` only) killed by `set_label_either_flag_other_refused`; `alt-one-flag` killed by
  `mldsaalt_flips_both_flags`; `gr-no-verifierof` (the row published without the registry read) killed by
  `crossed_registry_no_gas_row`; `e2e-profile-any-genesis` killed by `runtime_profile_other_genesis_unused`;
  `e2e-fixed-addresses` (the standalone e2e selects fixed addresses) killed by `unlisted_scaas_address_not_used`;
  `e2e-wrapper-ignored` (a present wrapper not used) killed by `wrapper_present_precompile_path`.

---

## Part B, continued

### Task 10: The full gate on the final core tree; library pins

**Files:** Create `runs/<date>-pqz-gate-n2048-kmax1024,n2304-kmax4096,n2560-kmax16384,n2816-kmax65536-summary.txt`,
a pins record under `pqz-core/nethermind/runs/`; Modify `pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs`
(`ExpectedLibrarySha256` per set)

Revision 1: the four libraries built here carry the Falcon export (Task 7b), from clean builds that install and check
the vendored `core` group (Task 7d); Step 2's unfiltered `run-tests.sh` runs Tasks 9a and 9b's tests and `FnDsaKat`
against the pinned libraries, so it runs after Task 9b. The pins record names the falcon-rs pins (the tree ids of
`vendor/falcon-rs-0.4.0.VENDORED.md` and `vendor/falcon-rs-0.3.1.VENDORED.md`) beside the commit and toolchain.

- [ ] **Step 1:** Ask the owner to run `pqz-gate.yml` on the head that holds revision 10's generator, vectors and fuzz
  runner, not Task 8's commit `3149b56d2` (a push to `pqz-gate/pool-merkle` or a manual dispatch; agents do not push). It also covers the core edits made since the L0/L1 plan's Task 28 (the pool
  circuit cache, the wasm32 prove entry). Fallback, on the owner's word: `PQZ_SET=<set> scripts/capped
  pqz-core/gate.sh` per set, one at a time, with **no label** (the default is the set's name; one shared label would
  overwrite the previous set's summary and resume state), after reading `pqz-core/runs/gate/last`.
- [ ] **Step 2: Pins, without waiting for Step 1's result:** two runs of `NC=1 OUT=<a directory of its own>
  pqz-core/nethermind/ffi-hashes.sh <Task 8's SHA>`, the outputs kept under `pqz-core/nethermind/bin/`. Without `NC` the
  second run may return the first one's cached build; without `OUT` the libraries are removed. A `BUILD-FAILED` line stops
  the step; exit 1 with `NO` against the old pin is expected. At each of the four sets the two files are byte-identical
  (`cmp`) and hash to the printed value. Then the four `ExpectedLibrarySha256` values old → new with the commit and toolchain in `SelfTest.cs`'s
  note and in the pins record; `PQZ_EXPECT_PINNED=1 CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh` at
  each set, unfiltered, `PQZ_FFI_DIR` the first run's library of that set, its own corpus and hooks (Task 5).
- [ ] **Step 3: Commit** `pqz-pool merkle T10: library pins on the final core tree`. Task 11 consumes this commit.
- [ ] **Step 4: When CI finishes,** record its table, URL and the gated SHA in the summary file (`step | commit | rc |
  counts`) and commit it alone: `pqz-pool merkle T10: full gate summary`. A red step is a finding, fixed after in its own
  commit; a fix inside a gate path restarts the gate and Step 2.

### Task 11: The calibration's inputs with op 13, untimed; the `--dry` rerun

**Files:** Modify `pqz-core/nethermind/Calibrate/Program.cs`, `Calibrate/Pool.cs`, `pqz-core/nethermind/corpus.py`,
`pqz-core/nethermind/Dockerfile` (the `calib` stage), `Dockerfile.dockerignore`, `pqz-core/nethermind/calibrate.sh`,
`pqz-core/nethermind/pool_ceilings.py`, `test_pool_ceilings.py`, `pool-ceilings.json` (regenerated),
`runs/mutants/pqz-pool-l0-l1/29.py`; Test the two C# tests of Step 1, in the project that builds the selection; Create
a run record under `pqz-core/nethermind/runs/`

**Consumes:** Task 9 (the plugin) and Task 10's pins commit (not the gate's result); revision 1: Tasks 9a and 9b, and
Task 11a before Step 6 (controller call 10).

**Required properties:**
- **The per-shape ceilings** (controller call 5): the L0/L1 plan's Task 29, Steps 1 to 5 as revised, executed
  unchanged: its tests, its pins table, its mutants. `n2560-kmax16384` keeps bytes and kind only, so `larger_set_lower`
  there asserts each shape's bytes and kind and the absence of a numeric ceiling, and its price comparison and count
  of 36 are dropped for that set; no ceiling is added to satisfy it.
- **The selector:** `--ops` accepts 15; a run that names a pool op and not op 13, or op 13 and no pool op, says so in
  its output and writes no schedule, decided before the first clock read or schedule write.
- **The selection is production code a test reaches:** the selector decision and the per-mode p99 selection are code
  `Calibrate` runs and a test project builds (where, the implementer's choice, in the commit body).
- **The corpus** (PQP-0054 "The corpus"), per pool set and matrix: valid `APPEND` inputs at an index with 32 set bits
  (2,144 B in, 64 B out) and at one with 31 set bits (2,080 B in, 128 B out); valid `PATH` inputs (2,144 B in, 2,048
  B out); refused inputs marked as controls (controller call 4). The calib image holds the set's
  `merkle-op.json`: admitted by `Dockerfile.dockerignore` **and** copied by the final `calib` stage, its digest in the image
  equal to the source's.
- **What a priced run would do, built and not run:** the time is taken through the plugin's call (native dispatch,
  decoding, encoding and the plugin's materialised result); the `APPEND` price is the larger of the two shapes' p99;
  a control never enters a valid input's p99; `poolSelftestGas` is the smallest gas among the proof rows, never one
  of the four.
- **`--dry`:** per pool set, the four mode and matrix cases over that corpus, every answer and returned length
  checked, no clock read, no price written.
- **Provenance:** each set's run has its own image tag and its own output label, so two sets run on one day do not
  write the same files.

- [ ] **Step 1: Write the failing tests:** the L0/L1 plan's Task 29 Step 1 list, and in `test_pool_ceilings.py`
  `merkle_hash_prices_are_inputs` (the four prices are read per matrix and mode from the generator's price input; none is a
  literal of the module) and, in `reader_dispositions`, the third price of PQP-0053's pins: at 11,350,000 both
  `CREATOR` `U1` shapes pass (`E` = 435,148, no codec), where a length charge deducted twice fails the basic one;
  `larger_set_lower` as the property above states it for `n2560-kmax16384`; a `corpus.py` self-check
  `pool_corpus_holds_merkle_hash_shapes` (both `APPEND` shapes and `PATH` per matrix, the controls marked); a script check
  that `calibrate.sh`'s output label differs for two image labels on one date; in C#, through the selection code
  `Calibrate` runs and with no clock: `MerkleHash_selector_incomplete_writes_nothing` (the selections `8,…,12, 14, 15`, `15` alone and `13`: each the
  missing-group diagnostic and no write, decided before the first clock read; `15` alone guards a selection that
  reaches no pool branch, which a group holding 8 or 14 would hide) and
  `MerkleHash_price_selection_over_fixed_samples` (the two valid `APPEND` shapes at constant samples 2 and 7, enough controls
  at 101 that including them would move a p99, `PATH` at another value: the selected `APPEND` **p99** is 7, again 7 with the
  dearer shape exchanged, and `PATH` keeps its own; where the test reads gas, with `tEc = 6` fixed, the production
  conversion gives 7,000 for 7, 2,000 for 2 and 101,000 for 101, so a literal gas price of 7 is never expected).
- [ ] **Step 2: Run** `python3 -I pqz-core/nethermind/test_pool_ceilings.py`. Expected red: that task's Step 2.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the ceilings test and Step 1's two C# tests (through `scripts/capped`), then **commit the
  sources** `pqz-pool merkle T11: op 13 in the calibration, per-shape ceilings`: an image built before it is labelled
  with the previous commit and `-dirty`.
- [ ] **Step 5: Mutants:** `POOL_TASK=29` as that task's Step 5; `POOL_TASK=merkle-11`: `cal-merkle-append-smaller-shape`
  (the `APPEND` price takes the smaller p99) and `cal-merkle-control-in-p99`, each killed by
  `MerkleHash_price_selection_over_fixed_samples`, rebuilt under the mutation (a Python repetition of the rule, or an image
  built before the mutation, is not the kill).
- [ ] **Step 6: Images and `--dry`,** from Task 11a's commit (it follows this task's Step 5; revision 1), per pool set:
  `PQZ_SET=<set> FFI_REV=<the core SHA Task 10
  pinned> CALIB=1 scripts/capped pqz-core/nethermind/build-image.sh merkle-<set>` (it compares the library with
  `ExpectedLibrarySha256`), then `scripts/capped pqz-core/nethermind/calibrate.sh merkle-<set> --ops 8,9,10,11,12,13,14,15
  --dry`. Expected: rc 0 at each set, op 15 answering the new digest, the four op 13 cases checked with both `APPEND`
  shapes. Revision 1, under the same images: Task 11a's `--dry` over the Falcon and ML-DSA timed rows (every word
  checked, no clock), and Task 7d's image check on the node and the `-calib` image (FP-15: the falcon-rs licence beside
  the existing notices, the library's pin, the `PQZ-START` line's `FnDsaKat` hash equal to Task 9a's constant); its
  columns join the table below. Under the same image, `--ops 8,9,10,11,12,14,15 --dry` and `--ops 13 --dry`: each prints its missing-group
  diagnostic. Then the negative control per set: a copy of the image's op 13 calibration input placed in
  `pqz-core/nethermind/runs/` (mounted at `/out`), one valid row's expected bytes changed (its length, input and class
  kept), the same image pointed at the copy (for the combined pool corpus, `--pool /out/merkle-negative.jsonl`): one
  `WRONG` naming that row, rc 1, the positive run's result kept apart; the copy is removed after and not committed (a
  checkout edit after the build does not reach the image).
  Record both revisions, the id of the image the owner will run (`docker image inspect` on the **`-calib`** tag;
  `build-image.sh` prints the node image's) and the table (`set | dry rc | rows | inputs | wrong | op 15 | op 13 cases |
  incomplete selections | negative control | rc`).
- [ ] **Step 7: Commit** the run record: `pqz-pool merkle T11: --dry at the pool sets`. A fix to a source of the image
  after Step 4 is a commit of its own and repeats Step 6.

**After Task 11 the L0/L1 plan's Task 30 Step 1 can start. It is the owner's timed run; this plan does not schedule
it and no agent runs it.** Revision 1: the owner's run also holds the two Falcon passes (FP-10, the owner's grant of
2026-12-08), on Task 11a's inputs, each into its own output file.

### Task 11a: The Falcon and ML-DSA calibration inputs and the price checker, untimed (revision 1)

**Files:** Modify `pqz-core/nethermind/Calibrate/Program.cs` (a PQ verify selection), `pqz-core/nethermind/corpus.py`,
`pqz-core/nethermind/calibrate.sh` (a pass id in the PQ verify outputs' names), `pqz-core/nethermind/Dockerfile` (the
`calib` stage carries the PQ verify corpus), `Dockerfile.dockerignore`; Create `pqz-core/nethermind/Calibrate/PqVerify.cs`,
`pqz-core/nethermind/pq_price.py` (FP-10's checker, writing the price table Task 13 and `add-schedule.py` read),
`pqz-core/nethermind/test_pq_price.py`; Test the C# tests of Step 1, in the project that builds the selection

**Consumes:** Task 11 Step 5; Tasks 7a (the timed rows), 9a, 9b. Not a gate path: outside the core paths.

**Required properties** (FP-10's inputs and checker; FP-13 (h)):
- **The Falcon rows** are `verify.json`'s timed rows, by id; none is added. Each timed call goes through the plugin's
  precompile and checks the exact expected word (1 or 0), not only that the call succeeded.
- **The ML-DSA rows** (FP-13 (h)) are `wire` rows whose expected words hold **for the empty context the precompile
  uses**; the external vectors' validity flags, made for their own non-empty contexts, are not reused. Per level (44,
  65, 87): genuine positives and late refusals (a valid signature over another message) at the lengths FP-10 asks for,
  with at least two distinct word counts of at least 1 KiB per level and row class and, from revision 10, one row of
  65,536 B per level and class (`mldsa_rows.mjs`; their figures go to the owner). Their generator is deterministic,
  outside the gated core paths (its home is the implementer's, in the commit body), and its output is recorded with
  the corpus.
- **An all-zero backend** fails the calibration before any schedule is produced.
- **The checker** `pq_price.py` (spec revision 10, owner 2026-12-09, FP-10; it replaces revision 9's slope check):
  given every pass (two or more), per kind (`fndsa512`, `fndsa1024`, and each ML-DSA level the passes hold) the base is
  the largest `gas − w · ⌈msg / 32⌉` over every row of every pass, rounded up, where `gas` is the row's p99 as gas
  against the `t_ecMul` reference and `w` is 64 for a Falcon degree and 6 for an ML-DSA level; no fit, no limit on a
  slope. The whole input is refused, nothing written, for fewer than two passes, passes holding different kinds, a
  file that cannot be read, two passes with the same `pass` id or a pass without one. Per kind, a kind without its
  65,536-byte row in each class in every pass, or with a non-finite figure, is withheld (printed with its reason and
  rows, for the owner) and every other kind is priced. The table holds the priced kinds only, one figure per kind for
  every set's schedule alike; `add-schedule.py` refuses a kind it lacks. The ML-DSA figures go to the owner, never into
  a schedule.
- **Two or more passes**, each with its own output files, a pass id in the name, never overwritten on the same day.
- **`--dry`** runs every Falcon and ML-DSA timed row through the plugin, every word checked, no clock read, no price
  written.
- **A pass writes only its run directory** (FP-10), with or without arguments: `calibrate.sh`'s copy of a pass's
  one-schedule output over `chain/engine-pqz.json` goes; that file changes only through the reset step or
  `add-schedule.py`.

- [ ] **Step 1: Write the failing tests:** `test_pq_price.py`: `base_covers_every_row_of_both_passes` (a synthetic pair
  of passes whose costliest row differs per pass); `slope_over_6_refused` (a synthetic set that passes the base
  calculation and fails the slope); `repeated_lengths_refused`; `non_finite_refused`; `missing_class_refused`;
  `one_price_per_kind_all_sets`; revision 3, `price_table_read_by_add_schedule` (a fixture pair of passes through
  `pq_price.py`, then `add-schedule.py --fndsa512 --fndsa1024` over a fixture chain spec: the new schedule carries the
  table's two figures). In C#, with no clock: `PqVerify_wrong_word_is_wrong` (one row's expected word flipped:
  one `WRONG` naming it); `PqVerify_all_zero_backend_writes_no_schedule`; `PqVerify_falcon_rows_are_verify_json_ids`
  (the corpus's ids equal the file's timed ids, none added); `PqVerify_mldsa_rows_empty_context` (each positive verifies
  under the plugin's ML-DSA path with the empty context and each late refusal does not). A script check
  `calibrate_pass_leaves_engine_pqz`: `calibrate.sh` with the image's run replaced by a fixture pass output (no
  clock; the means in the commit body) leaves a two-schedule `chain/engine-pqz.json` byte-identical.
  Revision 10 replaces the Python checker tests by one per rule or check (spec §4): `base_over_every_pass` (the
  costliest row in a third pass), `long_row_sets_base`, `falcon_64_mldsa_6`, `one_pass_refused`,
  `different_kinds_refused`, `unreadable_file_refused`, `pass_id_refused` (the same pass under two file names, a pass
  without an id; two distinct ids the positive control), `long_row_missing_withheld`, `non_finite_withheld`,
  `add_schedule_refuses_withheld_kind`, `one_price_per_kind_all_sets`.
- [ ] **Step 2: Run** `python3 -I pqz-core/nethermind/test_pq_price.py`. Expected red: the module does not exist.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the Python tests and Step 1's C# tests (R-cs); `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Commit** `pqz-pool merkle T11a: Falcon and ML-DSA calibration inputs and the price checker (fndsa-precompile FP-10, FP-13 (h))`.
  Task 11's Step 6 builds its images from this commit.
- [ ] **Step 6: Mutants** (`POOL_TASK=merkle-11a`): `pc-base-one-pass` killed by `base_covers_every_row_of_both_passes`;
  `pc-slope-skipped` killed by `slope_over_6_refused`; `pc-single-length-fit` killed by `repeated_lengths_refused`;
  `pc-success-not-word` (the timed call checks only success) killed by `PqVerify_wrong_word_is_wrong`;
  `pc-allzero-continues` killed by `PqVerify_all_zero_backend_writes_no_schedule`, both rebuilt under the mutation;
  `pc-copy-over-engine` (the copy restored) killed by `calibrate_pass_leaves_engine_pqz`. Revision 10 superseded the
  first three, kept in the file's `SUPERSEDED`, not run: `pc-base-one-pass` (the base over one of two passes; its
  successor is `pc-base-two-passes`, the base over the first two passes only), `pc-slope-skipped` and
  `pc-single-length-fit` (the slope fit revision 10 removed). Revision 10's mutants
  (`POOL_TASK=merkle-fndsa-rev10`): the base over the first two passes only, the long rows left out of the maximum, 6
  for a Falcon kind, the pass count check, the kind-set check and the pass-id checks skipped, the long-row check
  skipped, a non-finite figure priced, one kind's failure refusing the whole table, `add-schedule.py` taking a withheld
  kind.

### Task 12: The EVM-side execution bounds before L2

**Files:** Create `pqz-core/nethermind/pool-evm-bounds/` (a forge project of its own with the main project's compiler
settings, as the spike's is; a README; a generated result file); Modify `pqz-core/nethermind/pool_ceilings.py`,
`test_pool_ceilings.py`, `pool-ceilings.json` (regenerated)

**Consumes:** Task 4 (`merkle-op.json`: the native answers the harness replays), Task 11 (the per-shape ceilings). Not a
gate path and no contract code: the harness is not imported by `smartcontracts/evm/src/`, and L2 does not build on it.

**Required properties** (PQP-0053, "The codec before L2 exists"):
- **What is bounded**, regular gas, op prices excluded, each once, at `n2304-kmax4096` and `n2048-kmax1024`:
  - the EVM side of one `APPEND` in the contract's own layout (PQP-0007, PQP-0008: the leaf stored, the 64-bit lanes,
    the one frontier entry, the root), the call and the decoding of its answer included;
  - the EVM side of each `PATH` use of the contract spec's table of tree writes: the stored-node write, and the
    exclusion with one and with two calls;
  - the wire codec per packed shape (PQP-0027): the length and canonical checks and the expansion to the `be8` words,
    for a `u` with one and with two `v` legs, net of the `be8` handling it replaces.
- **The interval.** Execution only, from before the operation's first check, storage read or allocation to after its last
  storage write: the leaf checks, the input's encoding and memory, the `STATICCALL`, the copy, checks and decoding of the
  answer, every leaf, frontier, root, ring and counter write; for the two-call exclusion both calls and the comparison
  between them. **Not in it:** the transaction's intrinsic gas and the harness's calldata, which the ceiling formula
  charges apart (the spike's 247,148 holds both, so its procedure is not copied), and the op's price. The codec is the
  packed checks and expansion less the `be8` handling of the same coefficients.
- **Gas, not time.** The figures are forge's, under `isolate = true`, regular and state gas apart (ARCH-POS-0033), the
  meter's own cost and any state gas taken out of a `gasleft()` interval, cross-checked as `SdkGasMeter.sol` does. No
  clock is read and no op price is derived here.
- **The op's answers are replayed** from `merkle-op.json` by whole-input match, never recomputed in Solidity, and the
  stand-in's own gas is taken out or shown to be only over-counted.
- **A bound, not a pin.** Each figure is the largest over the named worst cases (every slot cold and fresh where the
  contract can meet that; `APPEND` at indices with 0 and 32 set bits and at `2^31 − 1`, where 31 entries are read and the level-31 entry is
  written for the first time; a full-width ciphertext), and its
  justification says why the L2 entry cannot cost more, or states the allowance added where that cannot be shown.
- **Recorded with the check:** the result file holds each bound, its worst case, the set, the commit and the
  justification; `pool_ceilings.py` reads it, and a shape whose `E` needs a bound the file lacks stays unresolved.

- [ ] **Step 1: Write the failing tests:** in the harness, `test_append_storage_equals_reference` and
  `test_path_storage_equals_reference` (after each replayed scenario every affected slot holds its expected value: the
  leaf, the frontier or stored nodes and the root as `merkle-op.json` records them, and `nextIndex`, the ring's slot and
  count and, where the scenario moves it, the epoch, derived from the recorded start and call order; in
  `test_path_storage_equals_reference` the one-call scenario consumes its one recorded input and the two-call exclusion
  both of its own, each exactly once and in order, the same siblings, the old leaf first, whose last node must equal
  the stored root before the replacement-leaf call; with that root mismatched, a refusal before the second call and
  before any write; the calls are observed in this correctness run, outside the priced interval),
  `test_interval_excludes_transaction_overhead` (the same operation behind two calldata sizes gives one figure),
  `test_codec_roundtrip` (the expansion equals an independent `be8` encoding; a short field and a coefficient `q`
  revert); in `test_pool_ceilings.py`, `evm_bounds_are_inputs` (each bound is read from the result file and enters its
  shapes' `E` once) and `missing_bound_is_unresolved`.
- [ ] **Step 2: Run** both. Expected red: the harness has no subject; `pool_ceilings.py` reads no result file.
- [ ] **Step 3: Implement, and commit the harness** `pqz-pool merkle T12: harness of the EVM-side bounds`, so the result
  names a commit that holds its producer.
- [ ] **Step 4: Run** the harness at the two sets through `scripts/capped` from that commit, each named test listed as
  passed; write the result file with its SHA and regenerate `pool-ceilings.json`; `python3 -I
  pqz-core/nethermind/test_pool_ceilings.py`, `scripts/format.sh --check`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=merkle-12`): `eb-merkle-codec-no-canonical` (the `< q` check dropped, a cheaper codec)
  killed by `test_codec_roundtrip`; `eb-merkle-append-skips-leaf` (the leaf not stored) and `eb-merkle-append-skips-counter` killed
  by `test_append_storage_equals_reference`; `eb-merkle-bound-twice` (a bound counted twice in `E`) killed by
  `evm_bounds_are_inputs`.
- [ ] **Step 6: Commit** `pqz-pool merkle T12: EVM-side execution bounds before L2`, the bounds in the body.

### Task 13: After the owner's run: `pool_ceilings` regenerated with the four prices

This is the L0/L1 plan's Task 30 Step 2 (the controller's); the task here states only what op 13 adds to it.

**Files:** Modify `pqz-core/nethermind/pool-ceilings.json` (regenerated),
`pqz-core/nethermind/chain/engine-pqz.json` (the one new schedule), `pqz-core/nethermind/chain/check-provisional-ids.py`,
`test_pool_ceilings.py` (pins), `Nethermind.Pqz.Test/SpecTests.cs`, `pqz-core/nethermind/chain/add-schedule.py` (the
five pool scalar fields, revision 3); Create a run record; revision 1: the Falcon keys in the same new schedule, Task
11a's price table recorded with the run

**Required properties** (PQP-0053, "After the Merkle hash op and the packed wire form"):
- Each entry's `E` holds each tree write it makes (the contract spec's table of tree writes) at its EVM side plus its
  mode's and matrix's **calibrated** price, each once; an entry that writes no tree holds none.
- The schedule holds the priced rows, `poolSelftestGas` and the four prices together, or none of them (Task 9's
  refusals).
- A row whose `E` has no measured cost or justified bound stays unresolved and is reported as not passed; the bounds
  are Task 12's; nothing is filled in to make it pass.
- The dispositions per shape and the report of each merged shape's headroom are the L0/L1 plan's, unchanged.
- **Revision 1** (FP-4 "Where the calibrated prices enter", FP-10): the new schedule copies the ML-DSA keys forward
  from the preceding one, the genesis schedule Task 9b wrote (`mldsa44Gas` 59,000, `mldsa65Gas` 100,000, `mldsa87Gas`
  135,000). It carries the Falcon keys of **exactly the kinds Task 11a's price table holds**, over the owner's Falcon
  passes (two or more), as their **first activation after genesis**, each equal to the table's figure (written by
  `add-schedule.py --fndsa512` / `--fndsa1024` from that table, FP-4; spec revision 10, §5); a Falcon key enters a
  genesis schedule only when a reset is built. A kind the checker withheld goes to the owner with its rows: its key
  stays absent, its address outside the precompile set, and that degree stays on the Solidity path
  ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); activating one priced degree while the other is withheld follows
  from the per-kind refusal and FP-4's keys, each checked on its own. A refusal of the whole input writes no table and
  goes to the owner before any Falcon key is written (question 1). The table goes to a path that does not exist before
  the run (named with the run, beside its record), and `add-schedule.py` reads it only after `pq_price.py` exited 0.
  The installed file passes Task 9b's keep, no-rise and genesis
  checks. The provisional checks compare with the `0x0` schedule, which this task does not touch: they pass unchanged,
  and the four `engine-pqz-provisional-<set>.json` are not refreshed.

- [ ] **Step 1:** Regenerate from the run's price table; `test_pool_ceilings.py`'s `generated_file_current` and
  `regeneration_controls` pass with the calibrated prices as inputs. Then the check of the L0/L1 plan's Task 30 Step 2: each recorded
  price against every eligible shape of the **regenerated** file, not the dispositions the timed image printed.
- [ ] **Step 2:** Write the failing test first, in `SpecTests.cs`: `Installed_schedule_starts_with_pool` loads the design
  set's actual `chain/engine-pqz.json`, takes the new schedule at its activation and runs the two production checks with
  the arguments `PqzPlugin.cs` gives them: `CheckIds` with the PQZL, the PQZH and both pool ids; `CheckPool` with the
  library's exported rows and **the two pool ids only**. It requires a complete schedule, op 15's pinned answer,
  `poolSelftestGas` equal to the smallest pool proof price, each of the four fields equal to the saved price of that name,
  and, since `CheckPool` compares keys and not gas, **every price of the installed schedule**: the pool proof rows, as a
  map from `(op, id, stmtLen)` to gas, equal the saved run's map (same keys, same values), and the ordinary rows equal the
  preceding schedule's, op 7's `legs` and `auditorOn` included; and the raw JSON of `selftestGas`, `mldsa44Gas`,
  `mldsa65Gas` and `mldsa87Gas`, presence and value, equals the preceding schedule's (after Task 9b, revision 1:
  2,012,000, 59,000, 100,000 and 135,000, the genesis schedule's; before it 2,012,000, 49,000, 68,000 and no
  `mldsa87Gas`; `Calibrate` emits all four, and its values are never the ones installed); each Falcon key of a kind
  the price table holds is present, equal to the table, and absent from the preceding schedule, its address in the
  precompile set from the new schedule's activation and not before; a withheld kind's key is absent and its address
  outside the precompile set (revision 10). No refusal
  is an accepted outcome. The existing test of the first schedule stays. The installed-file id diagnostics take the
  library's ids: `Engine_pqz_json_passes_the_id_check_or_is_refused_by_name` gives `CheckIds` the PQZL, the PQZH and
  both pool ids and requires it to pass; `check-provisional-ids.py` adds the design set's `PoolIdMds` and `PoolIdP2`
  (non-empty) to the ids it checks `engine-pqz.json` against, its provisional-file checks unchanged; the `Foreign`
  fixture stays the unknown-id refusal.
- [ ] **Step 3:** Install the schedule by `add-schedule.py`, the spec's append step (it copies the preceding schedule,
  sets the new timestamp and refuses any other difference): `--ops` the pool proof ops with their rows from the run's
  calibration output, the five pool scalar fields from the same output, `--fndsa512` / `--fndsa1024` for exactly the
  kinds Task 11a's price table holds, nothing else (revision 3: the deep-copy route is gone). Read 2026-12-08: `--ops` carries the pool rows; the
  script has no flag for the five pool scalar fields, so this task adds one that takes them from the calibration output
  as `--selftest` takes `selftestGas`, with its `--check` case (each field written as the output holds it). Then
  `run-tests.sh` at the four sets,
  each with its own artifacts (Task 5); `python3 -I pqz-core/nethermind/chain/check-provisional-ids.py`, its
  `engine-pqz.json` line `ok`. Then a control by hand, restored after: two distinct, non-minimum pool proof prices of
  the real run, or, where the run has no such pair (gas is rounded to 1,000), a temporary copy of the saved table and
  of the candidate schedule with two distinct, positive, non-minimum fixture prices: the matching copies pass, and the
  two installed values exchanged fail `Installed_schedule_starts_with_pool`. The comparison of the actual installed
  file with the actual saved run stays as Step 2 states it.
- [ ] **Step 4:** Commit with the L0/L1 plan's Task 30 commit, the figures old → new in the body.

### Task 14: Status and component docs

**Files:** Modify the status lines and "Built" paragraphs of the four spec files this plan implements,
`docs/contracts/pq-zero-knowledge.md` (op 13's status in §9.1 **and** in serialization v1, "Precompile input"), `pqz-core/README.md` (the op table),
`pqz-core/ffi/README.md`, `pqz-core/fuzz/README.md`. Revision 1, the Falcon spec's §5 "Docs the build updates" and its
header: [core-l1](../specs/2026-12-05-core-l1.md) §2 (a Falcon section beside ML-DSA) and §4;
`docs/contracts/pq-zero-knowledge.md` §9.2 (the plugin's precompiles) and Changes of CTR-PQZ-0010 and CTR-PQZ-0011;
`docs/contracts/accounts.md`, Changes of CTR-UA-0023, CTR-UA-0040, CTR-UA-0069 (the candidates from the profile, the
deploy rule of §0 item 7, the Draft path refused) and CTR-UA-0064 (FP-16's refusals until their redesign, and the deploy
rule of §0 item 7); `docs/networks/evm.md` §3, NET-EVM-0006 and NET-EVM-0015 (the addresses, the prices, the keep
commitment, the profile's fields, the two flags), its deploy runbook (the sender, no chain step with `UA_GEN_BOOK`, the
Draft and verify-only steps refused) and its deploy-set text (a label fixes both flags); a `docs/decisions/` entry
holding the spec's §0 in full, items 1 to 7 (`scripts/decisions_split.py` keeps the index in step); the Falcon spec's
status line; `docs/superpowers/specs/README.md`'s Falcon row

- [ ] **Step 1:** After Tasks 1 to 12 are committed and their suites green, a Fable agent (ARCH-POS-0036) moves each
  tag to what code and tests exist for, naming the files and tests; the prices and PQP-0053 stay SPECIFIED until the
  owner's run. Every text keeps **UNAUDITED**. Revision 1: after Tasks 7a to 9g and 11a too; the Falcon prices, the
  precompile path's caps (kept at the Solidity caps, FP-10) and the published gas rows stay SPECIFIED until measured;
  who writes the rule Changes and the decisions entry is controller call 12.
- [ ] **Step 2: Run** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`,
  `python3 scripts/id_pad.py --check`. Expected: 0 errors each.
- [ ] **Step 3: Commit** `pqz-pool merkle: status after the build`.

---

## Execution notes

- **Order:** Task 0 first (it frees op 13); Task 1 beside it; then 2 → 3 → 4 → 5; Task 6 any time before Task 7 (the seeds and corpora read its rows); 7 → 8.
  Task 9 after 5, beside the gate. Task 10 after 8. Task 11 after 9 and Task 10's pins commit. Task 12 after 11; it does not
  hold up the owner's run. Then the owner's run. Then Task 13. Task 14 after 12.
- **Order, revision 1:** Tasks 7a → 7b after Task 3 (they touch files Tasks 4 to 6 do not; in a shared worktree,
  `git commit --only`); 7c after 7 and 7b (the same fuzz files); 7d after 7b; all four before Task 8. Tasks 9a → 9b
  after Task 9; Task 10's Step 2 after 9b. Part C, 9c → 9d → 9e → 9f → 9g, after 9b, beside Tasks 10 to 12; 9g's
  real-node runs (its Step 4) after Task 11 Step 6, on the node image built there from Task 11a's commit (9a's plugin
  at Task 10's library pin; revision 3). Task 11a after Task 11's Step 5 and before its Step 6. The owner's run holds the two Falcon
  passes. Task 13 then installs the Falcon keys with the pool schedule. Task 14 after 12 and 9g.
- **Review, revision 1:** the code review after Task 12 also covers Tasks 7a to 9g and 11a: a layer area for the
  export and the shell (core, verification), one for the contracts and deploy scripts, a cross-layer area over
  `verify.json`, the profile, and the sender's and `DeployBase`'s addresses, a cryptography area over the export's acceptance set against
  `FnDsa.sol`, and an adversarial area over faults, probes, prices and refusals; Codex reviews the cryptography.
- **Review:** the code takes a `scaas-review` round after Task 12 (one area per layer touched: core, verification;
  a cross-layer area over the boundary and the vectors; a cryptography area over the compression and the digest; an
  adversarial area over refusals and pricing; ARCH-POS-0022), looped until no P0 to P2 is open. A finding is verified
  before it is fixed (ARCH-POS-0037). A fix inside a gate path restarts Task 10.
- **Round end:** the full matrix on CI, dispatched by hand on the branch, on the final tree.
- Until an AI audit round covers this code at its commit, every report says **UNAUDITED**.
- **Outside this plan (revision 1):** the measurement on the SCaaS testnet that may lower the precompile path's caps
  (FP-10, MD-11's margin; a lowered cap is another wrapper, probed under it, FP-6) and the per-chain gas row it publishes (FP-11);
  the owner-approved testnet reset that deploys the enforcing plugin image (FP-4 "Existing chains"); the redesign of
  the Draft and verify-only paths (FP-16). Each needs the SCaaS testnet after the owner's reset, or the owner's word.

## Questions for the controller (open)

Revision 1's questions 1, 4 and 5 are controller calls 11 to 13; revision 9 of the spec settles the provisional check's
source (Task 9b).

1. **A Falcon checker refusal at Task 13.** Spec revision 10 (owner 2026-12-09) settles a withheld kind: Task 13
   installs exactly the Falcon kinds the price table holds, a withheld degree staying on the Solidity path. Open: if
   Task 11a's checker refuses the whole input (fewer than two passes, different kinds, an unreadable file, a duplicate
   or missing `pass` id) or the Falcon passes are not in the owner's run, does Task 13 install the pool schedule without
   the Falcon keys (Falcon in a later schedule, after the owner's ruling), or wait?
2. **ML-DSA in the owner's run.** Task 11a gives the calibration FP-13 (h)'s ML-DSA rows and checks. Does the owner's
   run time ML-DSA again (a price found too low goes to the owner, §0 item 5), or do the prices of 2026-11-15 stand
   with the tool merely fixed?
