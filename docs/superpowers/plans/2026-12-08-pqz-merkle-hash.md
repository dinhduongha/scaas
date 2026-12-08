# PQZ pool op 13 `OP_POOL_MERKLE_HASH` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** PLAN, not started (2026-12-08). The spec is SPECIFIED; nothing of op 13 is built. Everything this plan
builds is **UNAUDITED**. Written by Fable ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)); it takes a Codex review by
`scaas-review` (owner 2026-12-08), looped until no P0 to P2 is open, before execution.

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
- **Gate once, on the final core tree.** Tasks 0 to 8 hold every edit to `pqzh/ligero/src`, `stmt`, `ffi/src`,
  `ffi/offchain`, the gate scripts and the files their steps read. The full gate (Task 10) runs after Task 8 and is a
  post-check: nothing waits for its result. An edit to those paths after Task 8 restarts it.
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
| `pqz-core/nethermind/Calibrate/{Program,Pool}.cs`, `pqz-core/nethermind/corpus.py`, `pqz-core/nethermind/Dockerfile`, `Dockerfile.dockerignore`, `pqz-core/nethermind/calibrate.sh`, `pqz-core/nethermind/pool_ceilings.py`, `test_pool_ceilings.py`, `pool-ceilings.json` | op 13 in the calibration; the per-shape ceilings; the `--dry` rerun | 11, 13 |
| `pqz-core/nethermind/pool-evm-bounds/` (new: a forge project of its own, its README and result file), `pqz-core/nethermind/pool_ceilings.py`, `test_pool_ceilings.py` | the EVM-side execution bounds the ceilings need before L2 exists | 12 |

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

### Task 8: The gate scripts and CI; the core tree is final

**Files:** Modify `pqz-core/gate.sh` (the fuzz list), `pqz-core/gate-controls.sh` (its target list and stubs),
`pqz-core/ffi/vectors/run.sh` (the pool checks' result lines), `pqz-core/ffi/vectors/replay_wasm.mjs`,
`.github/workflows/ci.yml` (job `pqz` and the header's command list), `.github/ci_changes.py` (if a new path is
outside its pool selection)

**Required properties** (PQP-0111, "What moves in the gate scripts"):
- The `vectors` step fails when `merkle-op.json`'s result line is absent at a set with a pool.
- The wasm32 replay runs every row of `merkle-op.json` on the wasm32 build's precompile entry and checks status,
  actual returned length and bytes: the 32-byte refusals and the 64-, 128- and 2,048-byte results, beside its fixed
  32-byte op 15 read. A row counts only after those three are compared, each row of the file exactly once by its
  position, and the result line reports rows completed against rows expected: a run that replays row 0 as often as
  the file has rows fails. The no-pool branch stays. Op 15's extended digest is equal native and wasm32.
- `ffi/offchain`'s pool test does not run op 13's rows as verdict rows.
- The `fnv` step's relation count and the plugin's id check do not move.

- [ ] **Step 1: Write the failing check:** `sh -n` on each script; `PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G scripts/capped
  pqz-core/ffi/vectors/run.sh merkle-t8-n2304-kmax4096` asserts the presence of the `merkle-op` line and of a wasm32
  replay line whose op 13 rows completed equal the rows expected, at least one. Expected red: neither line is printed.
- [ ] **Step 2: Implement**; `scripts/format.sh --check` (every language, the workflow lint included).
- [ ] **Step 3: Run** `ffi/vectors/run.sh merkle-t8-<set>` at the three pool sets and at `n2816-kmax65536` (no pool: the
  line says so), the set in the label, since the label alone names the logs; Task 7 Step 4's build and two runs; `sh pqz-core/gate-controls.sh`. Expected: PASS.
- [ ] **Step 4: Walk Tasks 9 to 13** and every open follow-up of §10.1 for an edit to a full-gate path or a file a
  gate step reads, and pull it forward. Expected: none (Task 9 is C#; Tasks 11 to 13 are the calibration; the L2
  plan's stage `entries` is `test-hooks` code). The structured Poseidon2 product (§10.1 open item 8) is not built by
  this plan; built later, it restarts the gate and the timed run.
- [ ] **Step 5: Commit** `pqz-pool merkle T8: gate steps for op 13`. **The core tree is final from here.**

---

## Part B: the plugin, the gate, the calibration's inputs

### Task 9: The plugin: four prices, the schedule check, the returned length

**Files:** Modify `pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs`, `PqzPrecompile.cs`,
`Native.cs`, `pqz-core/nethermind/Calibrate/Program.cs` (`Cal.Sched`, Step 3), `pqz-core/nethermind/README.md`; Test `Nethermind.Pqz.Test/SpecTests.cs` (`WithPool`, the shared complete
schedule, gains the four prices, pairwise distinct, e.g. 101, 103, 107 and 109 in the field order below, so a selector
that takes another field's price shows), `PqzPrecompileTests.cs`

**Consumes:** Task 3 (the boundary), Task 5 (`PqzSetIds.PoolSelftest`). Not a gate path: it runs beside Task 10.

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

### Task 10: The full gate on the final core tree; library pins

**Files:** Create `runs/<date>-pqz-gate-n2048-kmax1024,n2304-kmax4096,n2560-kmax16384,n2816-kmax65536-summary.txt`,
a pins record under `pqz-core/nethermind/runs/`; Modify `pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs`
(`ExpectedLibrarySha256` per set)

- [ ] **Step 1:** Ask the owner to run `pqz-gate.yml` on the head after Task 8 (a push to `pqz-gate/pool-merkle` or a
  manual dispatch; agents do not push). It also covers the core edits made since the L0/L1 plan's Task 28 (the pool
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

**Consumes:** Task 9 (the plugin) and Task 10's pins commit (not the gate's result).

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
- [ ] **Step 6: Images and `--dry`,** from that clean commit, per pool set: `PQZ_SET=<set> FFI_REV=<the core SHA Task 10
  pinned> CALIB=1 scripts/capped pqz-core/nethermind/build-image.sh merkle-<set>` (it compares the library with
  `ExpectedLibrarySha256`), then `scripts/capped pqz-core/nethermind/calibrate.sh merkle-<set> --ops 8,9,10,11,12,13,14,15
  --dry`. Expected: rc 0 at each set, op 15 answering the new digest, the four op 13 cases checked with both `APPEND`
  shapes. Under the same image, `--ops 8,9,10,11,12,14,15 --dry` and `--ops 13 --dry`: each prints its missing-group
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
it and no agent runs it.**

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
`test_pool_ceilings.py` (pins), `Nethermind.Pqz.Test/SpecTests.cs`; Create a run record

**Required properties** (PQP-0053, "After the Merkle hash op and the packed wire form"):
- Each entry's `E` holds each tree write it makes (the contract spec's table of tree writes) at its EVM side plus its
  mode's and matrix's **calibrated** price, each once; an entry that writes no tree holds none.
- The schedule holds the priced rows, `poolSelftestGas` and the four prices together, or none of them (Task 9's
  refusals).
- A row whose `E` has no measured cost or justified bound stays unresolved and is reported as not passed; the bounds
  are Task 12's; nothing is filled in to make it pass.
- The dispositions per shape and the report of each merged shape's headroom are the L0/L1 plan's, unchanged.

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
  `mldsa65Gas` and `mldsa87Gas`, presence and value, equals the preceding schedule's (today 2,012,000, 49,000 and
  68,000, and no `mldsa87Gas`: `Calibrate` emits all four, and a present `mldsa87Gas` activates ML-DSA-87). No refusal
  is an accepted outcome. The existing test of the first schedule stays. The installed-file id diagnostics take the
  library's ids: `Engine_pqz_json_passes_the_id_check_or_is_refused_by_name` gives `CheckIds` the PQZL, the PQZH and
  both pool ids and requires it to pass; `check-provisional-ids.py` adds the design set's `PoolIdMds` and `PoolIdP2`
  (non-empty) to the ids it checks `engine-pqz.json` against, its provisional-file checks unchanged; the `Foreign`
  fixture stays the unknown-id refusal.
- [ ] **Step 3:** Install the schedule, built from a deep copy of the preceding one: its timestamp changed, the
  calibrated pool proof rows and the five pool scalar fields added, nothing else; `run-tests.sh` at the four sets,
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
`pqz-core/ffi/README.md`, `pqz-core/fuzz/README.md`

- [ ] **Step 1:** After Tasks 1 to 12 are committed and their suites green, a Fable agent (ARCH-POS-0036) moves each
  tag to what code and tests exist for, naming the files and tests; the prices and PQP-0053 stay SPECIFIED until the
  owner's run. Every text keeps **UNAUDITED**.
- [ ] **Step 2: Run** `python3 scripts/docs_check.py check`, `python3 scripts/docs_check.py paths`,
  `python3 scripts/id_pad.py --check`. Expected: 0 errors each.
- [ ] **Step 3: Commit** `pqz-pool merkle: status after the build`.

---

## Execution notes

- **Order:** Task 0 first (it frees op 13); Task 1 beside it; then 2 → 3 → 4 → 5; Task 6 any time before Task 7 (the seeds and corpora read its rows); 7 → 8.
  Task 9 after 5, beside the gate. Task 10 after 8. Task 11 after 9 and Task 10's pins commit. Task 12 after 11; it does not
  hold up the owner's run. Then the owner's run. Then Task 13. Task 14 after 12.
- **Review:** the code takes a `scaas-review` round after Task 12 (one area per layer touched: core, verification;
  a cross-layer area over the boundary and the vectors; a cryptography area over the compression and the digest; an
  adversarial area over refusals and pricing; ARCH-POS-0022), looped until no P0 to P2 is open. A finding is verified
  before it is fixed (ARCH-POS-0037). A fix inside a gate path restarts Task 10.
- **Round end:** the full matrix on CI, dispatched by hand on the branch, on the final tree.
- Until an AI audit round covers this code at its commit, every report says **UNAUDITED**.
