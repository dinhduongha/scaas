# PQZ anonymity, L0 (core) and L1 (verification) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the bottom two layers of the PQZ anonymity design: L0, the pool hash, the seven pool relations as
Ligero circuits in `pqzh`, their statements in `pqz-stmt`, prove / verify in `pqz-ffi` and the vectors of PQP-119; then
L1, the precompile's ops 8–14, `pqz-offchain`'s pool verify, the self-test op 13, the schedule check and the start-up
checks, ending with the owner's calibration run, L1's exit gate.

**Architecture:** the spike's hash, constraint builder and relations move from `pqz-core/research/pool-spike/` into the
production crates where the spec keeps them: the hash generator beside `gen_set.py`, the pool hash and circuits as a
module `pool` of `pqzh-ligero` on pqzh's own Ligero (made generic over the circuit, existing proofs byte-identical),
statements in `pqz-stmt`, one pool dispatch in `pqz-ffi` that the precompile and `pqz-offchain` both call. Vectors are
made by stages that alternate between `pqz-core` and `clientkeys` (PQP-119's generation order), each stage refusing a
stale or missing input. L1 wires the dispatch into `verify_input`, `verify_offchain` and the Nethermind plugin.

**Tech Stack:** Rust 1.100.1 (root `rust-toolchain.toml`), Python 3 stdlib, Node (clientkeys, `node --test`), C# /
.NET 10 SDK image (Nethermind plugin, `run-tests.sh`), Solidity 0.8.38 / Foundry 1.9.0 (only the generated hash
libraries' KAT).

**Spec:** [L0 core](../specs/2026-11-30-pqz-anonymity-core.md) (PQP-10 … PQP-12, PQP-40, PQP-41, PQP-52, PQP-111),
[L1 verify](../specs/2026-11-30-pqz-anonymity-verify.md) (PQP-50, PQP-51, PQP-53), the
[overview](../specs/2026-11-30-pqz-anonymity.md) (§0 PQP-107, §15 vectors, PQP-119), and the contract-layer rules
the statements read (PQP-6 `π`, PQP-5 `pk_pool`, PQP-7 tree, PQP-8 digests and salt, PQP-20 the folded `memoHash`,
PQP-32 / PQP-33 the ragequit modes, PQP-36 the link, PQP-109 the `ctx` structs) in the
[contract spec](../specs/2026-11-30-pqz-anonymity-contract.md). Spike: `pqz-core/research/pool-spike/` (plan
[2026-11-30-pqz-anonymity-spike.md](2026-11-30-pqz-anonymity-spike.md)), research code, BUILT and measured,
UNAUDITED.

**Status:** PLANNED (2026-12-02). Tasks 1–5 are built on branch `pqz-anonymity-build` on the relation before the key
chain and are reworked as the entry below says; the specs are SPECIFIED and reviewed clean (Fable, four rounds), then
revised for the owner's watch-only ruling (O4, the overview's ruling 17). Every relation, hash, statement, prover and verifier this plan builds is **UNAUDITED**; the release takes an
AI audit round (ARCH-POS-14) after L1. L2 (the contract) is not in this plan: it starts after L1 is merged and the
calibration (Task 30) has passed. Out of scope as well: the SIS hash (PQP-12, PLANNED, a later spec) and the verifier
service's own build (its spec, ARCH-POS-35; it consumes Task 23's `pqz-offchain`). PQZ ≠ Zether: the Zether plan is
[2026-12-02-zether-anonymity-l0.md](2026-12-02-zether-anonymity-l0.md).

**Branch:** `pqz-pool-l0-l1`, its own worktree from `dev` once the L0 / L1 specs are merged (`scripts/vendor.sh link
<main checkout> core kat research`, then `check`). Commits local, staged by explicit path, `git commit --only --
<paths>` (`rtk proxy git …` where the hook rewrites), the session's attribution lines, no `Signed-off-by`. No push, no
merge: the owner says so.

**Rework of the tasks built before O4** (owner 2026-12-02; review X-1 of the O4 review). Tasks 1–5 were built on
`pqz-anonymity-build` (head `b47f01ea2`) with `a = H_3(nk)` and tags 1–12 (tag 3 a sponge). The owner's order: the
rework starts only after the `core-l0-spec` PR is in `dev`; then each task below is redone on that branch as its own
commits (the global order rule) with the task's gate and mutants, before Task 6:
- **Task 1:** tag 3 moves from the sponge cases to the tagged compressions (`dom` 0), tag 13 joins the sponges (8
  words, `dom` 0) and tag 14 the tagged compressions (`dom` 0) in `gen_pool_hash.py` (`SPONGE_CASES`, `TCOMPRESS_TAGS`
  and the KAT's use table, whose tag-3 row "address H_3(nk)" goes); `test_rows_cross_checked` asserts tags 1–14; the
  hash rows are regenerated and `--check`ed.
- **Task 2:** `TAG_SPEND = 13`, `TAG_IVK = 14`, tag 3 `TAG_ADDR` a tagged compression; `rows_match_*` against the
  regenerated rows; `nf_lineage_shift` restated as below (R-1's crafted pair dropped).
- **Task 3:** no code change; its forge KAT reads the permutation rows only, rerun at four sets on the regenerated files.
- **Task 4:** no digest row is expected to move (they read the generated constants, which carry no tag); `gen_set.py --all
  --check` confirms it, and a moved row is recorded old → new. The rework adds, before Task 6, the two tests
  `pool_digest_row_layout_swap` and `pool_digest_row_iv_word` and the runner entries `gen-digest-skip-layout` and
  `gen-digest-skip-iv`, each killed by its test (the build at `b47f01ea2` has neither; Codex AC-9). The label stays `v1`: `v1` is the first implementation of the
  pool relations' proofs; the hash rows, KATs and assigned ids built before are hash rows, not relation-proof vectors;
  every relation edit after that first implementation takes a new label, new vectors and the full gate (PQP-51;
  controller call 143, Codex U-14, Fable F10-5).
- **Task 5:** no change (no statement word or length moves, PQP-11).

## Global Constraints

- Sets by name: pool sets `n2048-kmax1024`, `n2304-kmax4096` (design set), `n2560-kmax16384`; `n2816-kmax65536` has no
  pool (`HAS_POOL = false`, stub constants, `PoolUnsupportedSet()`). Matrix variants `mds` (`hashMatrix = 0`, default)
  and `p2` (`hashMatrix = 1`); both serve in one build, chosen by pool id at run time.
- Heavy commands through `scripts/capped`, foreground, `CAPPED_MEM=3G`, `CARGO_INCREMENTAL=0`, `-j2`; never inside
  `timeout`; no `sleep` loops, no background shell. Cargo that compiles nothing (`metadata`, `tree`, `fetch`, `deny`)
  in `systemd-run --user --scope -p MemoryMax=1G`. Docker only through scripts that pass `--memory` (`run-tests.sh`,
  `ffi-hashes.sh`, `calibrate.sh`).
- **No timing, no gas calibration by an agent.** Row counts, proof bytes, statement lengths and forge gas under
  `isolate = true` are deterministic and may be reported; every time figure is "not measured" until Task 30.
- **Gate once, on the final core tree** (AGENTS.md): task-level runs are the affected steps below; the full gate
  (`pqz-gate.yml`, every step at the four sets) runs once, in Task 28, after the last edit to `pqzh/ligero/src`,
  `stmt`, `ffi/src`, `ffi/offchain`, the set parameters, the gate scripts and the files they read. It is a post-check:
  nothing waits on it; a red run is a finding, fixed after.
- **Per-set EVM runs**: a task that changes `PqzSet.sol` or `src/pqz/` runs every forge directory at all four sets:
  `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test` then `smartcontracts/evm/script/pqz/at-set.sh others
  test` (no outer `capped`), and the size gate (AGENTS.md "Verify"). Gas pins move only with old → new in the commit.
- Generated files (`PqzSet.sol`, `params/sets/<set>/**`, `PqzSetIds.cs`, the pool hash outputs, every vector row) are
  never hand-edited: change the generator, regenerate, `--check`.
- Mutants: one runner file for the plan, `runs/2026-12-02-pqz-pool-l0-l1-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`: deadline, restore, dirty target refused), a list per task selected by `POOL_TASK=<n>`,
  record `runs/2026-12-02-pqz-pool-<n>-mutants.txt`. Each mutant names the test that must kill it and that test's
  failure text (`expect`); `killed elsewhere` counts as a survivor. Run: `POOL_TASK=<n> python3 -I
  runs/2026-12-02-pqz-pool-l0-l1-mutants.py check`, then `… run`.
- **Order of Steps 5 and 6 in every task** (ARCH-POS-23: `scripts/mutant_guard.py` refuses a target that differs from
  `HEAD`, exit 2): Step 6's commit, the implementation with its passing tests and the task's mutant list in the
  runner, is made locally first; Step 5's mutants then run against that SHA, which the record names. A survivor's fix
  (a test, code or a list entry) is committed first, then the mutants run again; the last local commit, `<Step 6's
  title>: mutants`, holds the mutant record only. No task runs its mutants on an uncommitted tree (Codex AA-4, AB-2,
  Fable F11-3).
- Negative tests can fail: positive control first, one change per negative. A killing cheat-witness negative is a
  proof the `test-hooks` prover made from a witness that breaks exactly one constraint; it must be refused by the real
  verifier and accepted by the verifier of the mutant that drops that constraint (that is what kills the mutant). A row
  the plan marks **refusal-only** (other retained constraints also refuse its assignment) is refused by the real
  verifier, kills no mutant and is counted apart; `cheat.json` holds both kinds and Task 20 counts each (Codex Y-7,
  controller call 212). No task pairs drops or records an equivalent mutant (controller call 231).
- **Proving and verifying properties** (stated once; the tasks name no proving or verifying signature beyond them;
  owner 2026-12-01 lean-spec rule, controller call 209):
  - **Q1, the prover** takes a pool statement and its witness, the matrix from the statement's pool id and the
    transcript bytes from its encoding, and draws its randomness from the OS inside (PQP-52); a product build takes no
    caller-chosen randomness.
  - **Q2, the verifier** takes `op`, the statement bytes and the proof, decodes the statement once and takes the
    circuit, the matrix and the transcript seed from those bytes alone.
  - **Q3, one deterministic `test-hooks` prover** with a hook selector (honest, a named cheat witness, a forced circuit)
    and a fixed seed, so every stored proof regenerates byte-identical; created in Task 10 with the witness type, the
    forced hook added in Task 15; Tasks 7–9's circuit- and gadget-level tests use Task 7's generic prover under
    `test-hooks`.
  - **Q4, the length bound**: `max_proof_len` per relation, set and matrix equals `max_len_exact` of the relation's row
    count, and each relation task (10–14) records its row counts per variant, set and matrix in its commit body (Codex
    X-7).
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files carry a "Generated by …,
  do not edit" header. No machine or temp path in a committed file (`mktemp -d` at run time, logs say `<tmp>`); full
  output in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- Every report and comment on this code: **UNAUDITED**. Never "audited", "independent", "external".
- Recipes used by the tasks (`<set>` one of the three pool sets; run at all three unless a task says otherwise):
  - **R-ligero** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path
    pqz-core/pqzh/ligero/Cargo.toml --release --offline -j2 --features set-<set>,test-hooks <filter>`
  - **R-stmt** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml
    --release --offline -j2 --features set-<set> <filter>` (also at `n2816-kmax65536`)
  - **R-ffi** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/ffi/Cargo.toml
    --release --offline -j2 --no-default-features --features pqzl-rust,set-<set>,prove,test-hooks <filter>`
  - **R-gen** `python3 -I pqz-core/params/sets/gen_pool_hash.py --check && python3 -I
    pqz-core/params/sets/gen_set.py --all --check` (this order: PQP-51)
  - **R-lint** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo clippy --manifest-path <crate>/Cargo.toml
    --release --offline -j2 --features set-n2304-kmax4096 --all-targets -- -D warnings` and `scripts/format.sh --check`
  - **R-ck** `cd clients/clientkeys && node --test 'test/pqz-pool*.test.js'`

## Review Focus

1. **A statement accepted under the wrong circuit at an equal length** (`WITHDRAW` `A1` and `WITHDRAW-COMMIT` `A0`,
   the ragequit `C0` / `C1`, `NOTE-IN` `C0` / `C1` share lengths): the forced-circuit proof of Task 15 against the
   length-only dispatch mutant of Task 16, and both rows of every shared-length pair as positives (Task 20).
2. **A field word `≥ q` or a non-canonical integer word that the decoder reduces instead of refusing** (a digest word
   `q`, `amount` `2^64`, `idx` `2^32`, a `token` word with a non-zero leading byte): one negative per decoder rule in
   Task 6, re-run through `verify_input` and `verify_offchain` in Tasks 22 and 23.
3. **A depth-32 path at the last index and one past it** (`idx = 2^32 − 1` accepted; the reference tree refusing
   `2^32` with `TreeFull`): hash rows of Task 1, checked by Task 2 and by the circuit in Task 9.
4. **The low-limb carry at its maximum** (every low limb `2^32 − 1` with `m = 5` addends: carry 4 proved, carry 5
   refused; Codex ALL-19): Task 10's `carry_max_linked_step_a` and its cheat.
5. **The other matrix's constants** (a P2 statement proved under the MDS constants, or a `p2` pool id serving an `mds`
   proof): Task 2's cross-variant KAT and Task 22's "other matrix's pool id" negative.

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `pqz-core/params/sets/gen_pool_hash.py` | the hash generator of PQP-10 (moved from the spike's `gen_params.py`): constants per set and variant, Rust and Solidity outputs, the hash vector rows, `--check` | 1 |
| `pqz-core/params/sets/<set>/rust/pool_hash_{mds,p2}.rs`, `pqz-core/params/sets/<set>/PqzPoolPerm{Mds,P2}.sol` | generated; stubs at `n2816-kmax65536` | 1 |
| `smartcontracts/evm/src/pqz/pool/PqzPoolPerm{Mds,P2}.sol` | generated, the committed default set's copy (as `src/pqz/PqzSet.sol`) | 1, 3 |
| `smartcontracts/evm/script/pqz/lanes.sh` | installs the pool hash files with `PqzSet.sol` in each lane | 3 |
| `smartcontracts/evm/test/pqz/pool/PqzPoolHash.t.sol` | the Solidity outputs against the hash rows | 3 |
| `pqz-core/params/sets/gen_set.py`, `id-digests.json` | pool ids, digest rows, `HAS_POOL`, `POOL_SELFTEST`, C# constants | 4, 21 |
| `pqz-core/stmt/src/pool.rs` | ops, opTags, the length table, the builder, the canonical decoder | 5, 6 |
| `pqz-core/pqzh/ligero/src/ligero.rs` | Ligero generic over the circuit; pool transcript seed | 7 |
| `pqz-core/pqzh/ligero/src/pool/{mod,hash,cs,gadgets,rel,hooks}.rs` | the pool hash, constraint builder, gadgets, relations, `max_proof_len`, test-hooks provers | 2, 8–15 |
| `pqz-core/ffi/src/pool.rs`, `ffi/src/selftest.rs`, `ffi/src/lib.rs`, `ffi/pqz_ffi.h` | the one pool dispatch, prove, rows export, op 13 | 16, 21, 22, 24 |
| `pqz-core/ffi/offchain/src/lib.rs`, `ffi/offchain/tests/pool.rs` | `verify_offchain` over the same dispatch; the pool rows as its test | 23 |
| `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` | `pqz-core`'s pool vector stages `notes` and `proofs`, `--check` | 18, 20 |
| `smartcontracts/vectors/pqz/pqz_kat.py` | the Python cross-check of the pool rows | 20 |
| `clients/clientkeys/src/pqz-pool.js`, `clients/clientkeys/scripts/pqz-pool-vectors.mjs`, `clients/clientkeys/test/pqz-pool*.test.js` | `clientkeys`' stages `derive` and `typed` | 17, 19 |
| `smartcontracts/vectors/pqz-pool/<set>/` | every pool row (one directory per pool set) | 1, 17–20 |
| `pqz-core/fuzz/targets/pool_*.c`, `fuzz/src/lib.rs`, `fuzz/seeds.py` | one fuzz target per op 8–14 | 25 |
| `pqz-core/gate.sh`, `ffi/run.sh`, `ffi/vectors/run.sh`, `.github/workflows/{ci,pqz-gate}.yml` | the steps PQP-111 adds | 26 |
| `pqz-core/nethermind/Nethermind.Pqz/{PqzChainSpecEngineParameters,PqzPrecompile,PqzPlugin,SelfTest,PqzSetIds}.cs`, `Nethermind.Pqz.Test/*` | pool rows, `poolSelftestGas`, op 13 gating, start-up checks | 27 |
| `pqz-core/nethermind/Calibrate/Program.cs`, `pqz-core/nethermind/pool_ceilings.py` | the pool rows of the one calibration; the ceilings | 29, 30 |

## Controller calls (the owner may override each)

1. **One Ligero.** pqzh's `ligero.rs` is made generic over the circuit (the spike's copy `lig.rs` is not merged); its
   randomness stays SHAKE256 hedged with the witness, its buffers fallible, as PQP-52 asks. Guard: every existing PQZH
   vector proof regenerates byte-identical.
2. **Home of the pool code:** a module `pool` of `pqzh-ligero`, not a new crate (it needs `ring`, `fq`, `cs::Comb`,
   `set` and the prover internals).
3. **The hash rows are written by the Python generator** (PQP-119's first row names it); `pqzh`, `pqz_kat.py`,
   `clientkeys` and forge read them. The spike's Rust writer `pool_kat` is not carried.
4. **Generated names:** `rust/pool_hash_mds.rs`, `rust/pool_hash_p2.rs`, `PqzPoolPermMds.sol`, `PqzPoolPermP2.sol` at
   every set; the default set's Solidity copies committed under `smartcontracts/evm/src/pqz/pool/`; `lanes.sh` installs
   a lane's set (PQP-10's "with `PqzSet.sol` in each lane").
5. **Vector layout and order:** `smartcontracts/vectors/pqz-pool/<set>/` for each pool set (no unsuffixed default
   directory). Stage files: `hash-mds.json`, `hash-p2.json` (stage `hash`, Python); `derive.json` (stage `derive`,
   clientkeys); `notes.json` (stage `notes`, pqz-core); `typed.json` (stage `typed`, clientkeys); `stmts.json`,
   `proofs/<op>-<name>-<flags>-<matrix>.bin.json`, `max-proof-len.json`, `selftest.json`, `cheat.json`, `forced.json`,
   `negatives.json`, `step1.json` (stage `proofs`, pqz-core; Fable FP-7). Every file holds `"inputs": {<file>: <sha256>}` of each file it read;
   every `--check` refuses a missing input or one whose sha256 differs (`STALE_INPUT <file>`), so the order is checked,
   not listed (PQP-119).
6. **The L0 clientkeys rows are only those L0's statements read**: `π`, the `pk_pool` seed and key, labels (stage
   `derive`); the `ctx` of each struct of PQP-109 a pool statement carries and the folded `memoHash` of PQP-20 (stage
   `typed`). The other `clientkeys` rows of PQP-119 (PQP-90 seeds, delivery records, creator memos, `PqzVerdict`,
   `PqzVerifyRequest`, custody, payment requests and bundles) land with the layer that reads them (L2 – L4, the
   verifier service).
7. **A separate vector binary** `pqz-pool-vectors` in `pqz-ffi` (the 4,300-line `pqz-vectors` stays as it is).
8. **Layouts:** L3 only in release builds; L0–L2 behind a new `pqzh-ligero` feature `pool-layouts` (measurement only,
   never forwarded by `pqz-ffi`).
9. **Witness API:** Q1's prover takes a typed Rust witness; L3 calls `pqz-ffi` as a Rust crate. A byte
   form of the witness for C / wasm is added by the layer that first needs it.
10. **The length table export** to the plugin is a C symbol `pqz_pool_rows` (PQP-51: "exported by `pqz-ffi`").
11. **Test-hooks prover:** Q3's one deterministic entry (honest, cheat-witness and forced-circuit proofs alike; Codex
    X-5, controller call 197), compiled only under `test-hooks` in `pqzh-ligero` and `pqz-ffi`; code only under that feature
    runs its affected steps, not the full gate (owner 2026-11-16).
12. **Proof-carrying rows** (PQP-119): every variant at `n2304-kmax4096` under `mds`; at the two other sets and under
    `p2`, one variant per op, the dearest (largest statement, then most constraints): op 8 `A0C1L0U0`, op 9 `WITHDRAW-COMMIT
    A1C1L1U0`, op 10 `A0C1L0U1`, op 11 `A0C0L0U1`, op 12 `RAGEQUIT-HID A0C0L0U1` (`C0` and `C1` have one statement length; `C0` adds the key chain, so the tie-break
    by constraints takes it; Codex W-15, controller call 187), op 14 `A0C0L0U0`; Task 20 asserts each chosen row
    against the rule from the circuits' actual row counts at each set and matrix; and, apart from that selection, the self-test
    pairs (`RAGEQUIT-PUB C0` under each pool id) carry their proof bytes at every set with a pool and under both
    matrices, the overview's rows that carry proof bytes (Codex V-7, controller call 161).
13. **`pool_calib` is the existing Nethermind `Calibrate`** run with `--ops 8,9,10,11,12,13,14` (as op 7's P6-ANON S8),
    over the pool rows added to its corpus; the spike's relative runner stays research.
14. **Ceilings** come from `pqz-core/nethermind/pool_ceilings.py` (stdlib): per set and pool id, `2^24 − 1,000,000 −
    15,000 − calldata − execution`, also requiring `15,000 + 64·calldata ≤ 2^24 − 1,000,000`; calldata at the padded
    `max_proof_len` and the statement-independent argument bytes of the spike's measured entries; execution = the
    spike's forge-measured non-precompile gas per entry (`pool-spike/runs/2026-11-30-fix-measure.txt`, `-fix-forge.txt`)
    until L2 pins its own. A missing input row is an error, never a default.
15. **`POOL_SELFTEST` source:** `gen_set.py` reads `smartcontracts/vectors/pqz-pool/<set>/selftest.json` (zero while it
    is absent, as `SELFTEST` from `selftest.json`), and writes the same value into `PqzSetIds.cs` as `PoolSelftest`.
16. **(Task 1)** The hash rows' domains use `π` of a fixed test pair (`chainUid` = 32 × `0x76`, `token` = 20 × `0x22`,
    the spike's rows; recorded under `"pool"`); the `π` rows of real pools stay `clientkeys`' stage `derive`.
17. **(Task 1)** `gen_set.py`'s set-directory list and `to_rust.py --check` accept the four pool hash outputs per set;
    `foundry.toml` `[fmt]` ignores the generated `src/pqz/pool/PqzPoolPerm*.sol`.
18. **(Task 1)** Mutants run on the committed task (`mutant_guard` refuses a target differing from `HEAD`); the record
    lands in a following `runs:` commit. `gen-skip-irreducible` forces the matrices' acceptance (`cauchy`, `internal`):
    an `irreducible()` that always returns true is caught earlier by the generator's own negative controls.
19. **(Task 2)** R-lint on `pqzh-ligero` and `pqz-stmt`: the crates' code before this plan is not clippy-clean at Rust
    1.100.1 (no CI job lints `pqz-core`); R-lint runs with those pre-existing lints allowed by name
    (`-A clippy::bool_assert_comparison -A clippy::manual_div_ceil -A clippy::manual_is_multiple_of -A
    clippy::needless_range_loop -A clippy::should_implement_trait -A clippy::type_complexity`), so every target and
    every new file is still linted with `-D warnings`; fixing the old findings is out of this plan.
20. **(Task 2)** `pool::expand` takes any byte string (`&[u8]`; PQP-5's 32-byte seed and PQP-6's
    `"SCAAS-POOL-DOM-V0" ‖ chainUid ‖ token` both go through it); `Tree` also has `len`, `is_empty`, `leaf`, and
    `Tree::at` keeps no earlier leaves (inserts and root only; a wallet's paths come from `Tree::new`). The pqzh tests
    read the vector rows with a small JSON reader in `tests/common/mod.rs` (no JSON dependency, D11).
21. **(Task 3)** Task 3's PQZ forge matrix runs once with Task 4's (Task 3's tree is a prefix of Task 4's and its new
    `src/pqz/pool/` libraries are internal, imported by no deployed contract: the size gate shows every contract's
    size unchanged); Task 3 runs `test/pqz/pool/*` at the four sets and the size gate. The four sets run one lane at a
    time when `others` waits on memory. Mutant `lanes-no-install` drops both the lane's exclude and its copy (dropping
    the copy alone leaves the lane's earlier install in place, or, in a fresh lane, no file at all: a compile error).
22. **(Task 4; spec `8470eda5d`, Codex C-3, C-5)** The ordered per-tag statement layout is generated once, by
    `gen_set.py` (`pool_layouts`: the header and each body field's name, width and offset per opTag preimage, core §7,
    step A's suffix `cw, fee, feeB [, linkCommit, feeL]`), checked there against §7.7's lengths, covered by each pool
    id's digest row with the transcript label `SCAAS-PQZH-POOL-LIGERO-V1` and the generated IV words (negatives: two
    equal-width fields swapped, one IV word, the transcript label, a `PQZH_ID` bump), and written into `rust/set.rs` as
    `POOL_LAYOUT`; `pqz-stmt`'s length table (Task 5) and decoder (Task 6) are tested equal to it. `POOL_SELFTEST` is 0
    until Task 21. `gen_set.py` runs `gen_pool_hash.py --check` before it writes or checks.
23. **(Task 5)** `pqz-stmt` has no Keccak (no dependencies): `gen_set.py` also writes the 31 `(preimage, opTag)` into
    `rust/set.rs` (`POOL_OP_TAGS`, at every set) and `op_tag` reads it. The ops 9–12 are `OP_POOL_WITHDRAW`,
    `OP_POOL_WITHDRAW_HIDDEN`, `OP_POOL_NOTE_OUT`, `OP_POOL_RAGEQUIT`; `PoolName::norm` maps a token's four options to
    the op's variant (a letter the op does not vary on is 0); `preimage`, `op_tag` and `stmt_len` normalise. R-lint on
    `pqz-stmt` also allows its pre-existing `clippy::chunks_exact_to_as_chunks` and `clippy::assertions_on_constants`.
24. **(Tasks 3-4)** The local PQZ forge matrix is `at-set.sh <set> sensitive` at the four sets, one lane at a time
    (a whole-directory `at-set.sh <set> test` exceeds `capped`'s 3 GB: killed, rc 143); every directory at every set
    runs in CI's `ci-full` dispatch at the round's end. The plugin's `Provisional_schedule` filter runs against each
    set's `pqz-ffi` release library built in the worktree (`target/neth-<set>`, README §Another parameter set).

---

## Part A — L0, the core

### Task 1: The hash generator moves beside `gen_set.py`

**Files:**
- Create: `pqz-core/params/sets/gen_pool_hash.py` (from `pqz-core/research/pool-spike/gen_params.py`, constants and checks unchanged)
- Create (generated): `pqz-core/params/sets/<set>/rust/pool_hash_{mds,p2}.rs`, `pqz-core/params/sets/<set>/PqzPoolPerm{Mds,P2}.sol` for all four sets; `smartcontracts/evm/src/pqz/pool/PqzPoolPerm{Mds,P2}.sol`; `smartcontracts/vectors/pqz-pool/<set>/hash-{mds,p2}.json` for the three pool sets
- Test: `pqz-core/params/sets/test_gen_pool_hash.py`

**Interfaces:**
- Produces: Rust consts per variant module: `Q: u64`, `RF: usize`, `RP: usize`, `RC_FULL: [[u64; 16]; RF]`, `RC_PART: [u64; RP]`, `ME: [[u64; 16]; 16]`, `MU: [u64; 16]`, `IV: [u64; 6]`, `LABEL: &str`, `HAS_POOL: bool` (false and all-zero at `n2816-kmax65536`). Solidity libraries `PqzPoolPermMds` / `PqzPoolPermP2` with `permute(uint256[16] memory)`, errors `NonCanonical()`, `PoolUnsupportedSet()`. Hash rows (PQP-119 row 1): permutation, compression `C`, one sponge per sponge tag (1, 2, 4, 5, 6, 8, 13) and one tagged compression per compression tag (3, 7, 9–12, 14) with their domains (PQP-11's key chain), depth-32 roots after 0–5 inserts, the empty root `z_32`, the last valid index `2^32 − 1` and the first invalid `2^32`, edge inputs (zeros, all `q − 1`, a unit vector); and a constants section in each hash file (`q`, `R_F`, `R_P`, `RC_FULL`, `RC_PART`, `ME`, `MU`, `IV`), equal to the `.rs` and `.sol` outputs and covered by `--check` and by `test_constants_section_equals_outputs` (the whole section, the sponge `IV` included, equal to the `.rs` output; the `.sol` library holds the bare permutation and no `IV`, so its constants are checked through its permutation rows, Task 3's forge KAT; Codex AC-8), which Task 17 reads (Fable FP-7, F13-9).

- [ ] **Step 1: Write the failing test** `test_gen_pool_hash.py`: `test_outputs_at_every_set` (each of the four sets has both `.rs` and both `.sol`, same file names; at `n2816-kmax65536` `HAS_POOL = false`, every constant 0, the Solidity `permute` body reverts `PoolUnsupportedSet()`); `test_design_set_rounds` (`n2304-kmax4096`: `mds` `(10, 35)`, `p2` `(14, 35)`, labels `SCAAS-POOL-HASH-Q46-T16-X3-V0` / `SCAAS-POOL-HASH-Q46-T16-X3-P2-V0`; `n2560-kmax16384` `(10, 38)` / `(14, 38)`; `n2048-kmax1024` `(10, 32)` / `(14, 32)`); `test_check_refuses_hand_edit` (flip one digit of a generated `.rs` in a temp copy: `--check` exits 1 naming the file); `test_rows_cross_checked` (every row of `hash-*.json` recomputed by the generator's own Python permutation, tags 1–14 each present once with its mode).
- [ ] **Step 2: Run** `python3 -I pqz-core/params/sets/test_gen_pool_hash.py`. Expected red: `FileNotFoundError: ... gen_pool_hash.py`.
- [ ] **Step 3: Implement** `gen_pool_hash.py [--check] [--set <set>]`: move the spike generator (SHAKE256 constants, rejection sampling, the irreducibility check of every `M^i`, `i ≤ max(2t, R_P)`, `M_4` MDS mod `q`), `q` from `params/sets/<set>/set.toml`; templates from the spike's Rust and Solidity outputs with the production header; the hash rows written with `"inputs"` (controller call 5: the set's `set.toml`). `--check` = regenerate into a temp dir, compare byte for byte, recompute every row.
- [ ] **Step 4: Run** the test and `python3 -I pqz-core/params/sets/gen_pool_hash.py --check`. Expected: PASS, `--check` rc 0.
- [ ] **Step 5: Mutants** (`POOL_TASK=1`): `gen-rc-index` (round-constant counter `k` off by one in the Rust template) killed by `test_rows_cross_checked`; `gen-skip-irreducible` (the irreducibility check returns true) killed by `test_design_set_rounds`'s pinned constants digest. Gate: R-gen (first half), `scripts/format.sh --check py`.
- [ ] **Step 6: Commit** `pqz-pool L0 T1: the pool hash generator beside gen_set.py, outputs at every set, hash rows`.

### Task 2: The pool hash in `pqzh`

**Files:**
- Create: `pqz-core/pqzh/ligero/src/pool/mod.rs`, `pqz-core/pqzh/ligero/src/pool/hash.rs` (from the spike's `src/hash.rs`)
- Modify: `pqz-core/pqzh/ligero/src/lib.rs` (`pub mod pool;`)
- Test: `pqz-core/pqzh/ligero/tests/pool_hash.rs`

**Interfaces:**
- Consumes: Task 1's generated consts (`#[path = "../../../../params/sets/<set>/rust/pool_hash_mds.rs"]`, selected by the `set-<set>` feature as `pqz-stmt`'s `sets.rs` does).
- Produces: `pub enum PoolMatrix { Mds, P2 }`; `pub const HAS_POOL: bool`; `pub type D8 = [Fq; 8]`; `pub type Dom = [Fq; 6]`; `permute(m: PoolMatrix, s: &mut [Fq; 16])`; `compress(m, l: &D8, r: &D8) -> D8`; `sponge(m, tag: u64, dom: &Dom, msg: &[Fq]) -> D8` (`msg.len() ≤ 19`); `tcompress(m, tag: u64, dom: &Dom, x: &D8, y: &D8) -> D8`; tag consts `TAG_LEAF = 1 … TAG_LINK = 12`, `TAG_SPEND = 13`, `TAG_IVK = 14` (tag 3 `TAG_ADDR` a tagged compression, PQP-11); `pool_dom(chain_uid: &[u8; 32], token: &[u8; 20]) -> Dom` (PQP-6); `nf_dom(pool: &Dom, idx: u32) -> Dom`; `pad_dom(pool: &Dom, salt: [Fq; 2]) -> Dom`; `expand(seed: &[u8; 32], n: usize) -> Vec<Fq>` (PQP-5); `zeros(m) -> [D8; 33]`; `struct Tree` with `insert(&mut self, leaf: D8) -> Result<u32, TreeFull>`, `path(idx: u32) -> [D8; 32]`, `root() -> D8`; `root_of(m, leaf: &D8, idx: u32, path: &[D8; 32]) -> D8`.

- [ ] **Step 1: Write the failing test** `pool_hash.rs`: `rows_match_mds`, `rows_match_p2` (every row of `smartcontracts/vectors/pqz-pool/<set>/hash-<m>.json`); `variants_differ` (one input, `permute(Mds) != permute(P2)`); `empty_root_is_z32`; `tree_full_at_2_pow_32` (an insert at `next = 2^32` returns `Err(TreeFull)`; reference tree with `next` set by a test constructor `Tree::at(m, 2^32 − 1, frontier)`); `nf_lineage_shift` (R-1's class, restated for the key chain: `C_10(ρ, nk)` equals `compress(ρ, nk + κ_10)`, the shift on the owner's `nk`, and differs from the old order `compress(nk, ρ + κ_10)`; the crafted `ρ = κ_3 − κ_10` lost its meaning once `H_3(nk)` was retired, since no public word is a one-block hash of `nk`); `nf_index_shift` (R-2: `ρ` shifted by the index difference gives a different nullifier).
- [ ] **Step 2: Run** R-ligero with filter `--test pool_hash`. Expected red: `error[E0432]: unresolved import pqzh_ligero::pool`.
- [ ] **Step 3: Implement** `pool/hash.rs` (the spike's functions, generic over `PoolMatrix`; at `n2816-kmax65536` the module compiles and every entry returns `PoolUnsupportedSet` / panics only under `cfg(test)`); `mod.rs` re-exports.
- [ ] **Step 4: Run** R-ligero `--test pool_hash` at the three pool sets (`pqzh` is not built at `n2816-kmax65536`, which has no PQZH; its stub files are checked by Task 1 and Task 3). Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=2`): `hash-capacity-len` (sponge capacity word 9 = 0) killed by `rows_match_mds`; `hash-tcompress-shift-x` (κ added to `x` instead of `y`) killed by `nf_lineage_shift`; `hash-tree-full` (`< 2^32` → `≤ 2^32`) killed by `tree_full_at_2_pow_32`. Gate: R-ligero (`pool_hash`), R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T2: the pool hash, sponge, tagged compression and tree in pqzh`.

### Task 3: The Solidity outputs in each lane, and their KAT

**Files:**
- Modify: `smartcontracts/evm/script/pqz/lanes.sh` (install `params/sets/<set>/PqzPoolPerm{Mds,P2}.sol` into the lane's `src/pqz/pool/` beside `PqzSet.sol`, excluded from `--delete` as `PqzSet.sol` is)
- Create: `smartcontracts/evm/test/pqz/pool/PqzPoolHash.t.sol`

**Interfaces:**
- Consumes: Task 1's Solidity libraries and hash rows.
- Produces: the forge reader of the hash rows (PQP-119 row 1); L2's hash libraries call `PqzPoolPermMds.permute` / `PqzPoolPermP2.permute`.

- [ ] **Step 1: Write the failing test** `PqzPoolHash.t.sol`: `test_permutationRows_mds`, `test_permutationRows_p2` (read `vectors/pqz-pool/<PqzSet.NAME>/hash-<m>.json` with `vm.readFile`; at `n2816-kmax65536` expect `PoolUnsupportedSet()` instead); `test_refusesWordNotBelowQ` (`s[0] = Q` reverts `NonCanonical()`).
- [ ] **Step 2: Run** `smartcontracts/evm/script/pqz/at-set.sh n2560-kmax16384 test --match-path 'test/pqz/pool/*'`. Expected red: `test_permutationRows_mds` fails (`assertion failed`): without the install the lane keeps the default set's library, whose `Q` is `n2304-kmax4096`'s.
- [ ] **Step 3: Implement** the lane install.
- [ ] **Step 4: Run** `smartcontracts/evm/script/pqz/at-set.sh n2304-kmax4096 test --match-path 'test/pqz/pool/*'` and `smartcontracts/evm/script/pqz/at-set.sh others test --match-path 'test/pqz/pool/*'`. Expected: PASS at four sets.
- [ ] **Step 5: Mutants** (`POOL_TASK=3`, the mutants lane `at-set.sh mutants`): `sol-perm-sbox` (`x^3` → `x^3 + 1` in the default set's copy) killed by `test_permutationRows_mds`; `lanes-no-install` (the install line dropped) killed by the `n2560-kmax16384` lane's `test_permutationRows_mds` (the lane keeps the default set's file, its `Q` differs). Gate: the PQZ forge matrix of Global Constraints (every forge directory at four sets: `src/pqz/` changed), size gate (no deployed bytecode changes: internal libraries only).
- [ ] **Step 6: Commit** `pqz-pool L0 T3: pool hash libraries installed per lane, forge KAT at four sets`.

### Task 4: `gen_set.py`: pool ids, digest rows, `HAS_POOL`

**Files:**
- Modify: `pqz-core/params/sets/gen_set.py`, `pqz-core/params/sets/id-digests.json`; regenerated: `params/sets/<set>/{PqzSet.sol,rust/set.rs,…}`, `smartcontracts/evm/src/pqz/PqzSet.sol`, `pqz-core/nethermind/Nethermind.Pqz/PqzSetIds.cs`
- Test: `gen_set.py`'s `selfcheck()` (extend)

**Interfaces:**
- Produces: `PqzSet.sol`: `bool HAS_POOL`, `bytes32 PQZH_POOL_ID_MDS`, `bytes32 PQZH_POOL_ID_P2`, `bytes32 POOL_SELFTEST` (0 until Task 21); `rust/set.rs`: `HAS_POOL`, `PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`, `PQZH_POOL_LABEL_MDS`, `PQZH_POOL_LABEL_P2`; `PqzSetIds.cs`: `PoolIdMds`, `PoolIdP2` (empty at `n2816-kmax65536`). Pool label `scaas/pqz/pqzh-pool/ligero-fq<log2q>-n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1` at the set's preset (e.g. `n2304-kmax4096`: `…ligero-fq46-n45752k952t120-mds-keccak256-zk-proven/v1`), id = `keccak256(label)`. Digest row per pool label over: the set constants, the preset, the variant's generated hash outputs (constants label, round constants, matrix and `μ`, `R_F`, `R_P`), depth `32`, layout tag `L3`, the ordered per-tag statement layout, the pool transcript label, the IV words, and the `PQZH_ID` label string.

- [ ] **Step 1: Write the failing test** in `selfcheck()`: `pool_ids_are_labels_keccak` (each pool set's two ids = `keccak256(label)`; at `n2816-kmax65536` `HAS_POOL = false`, both ids zero); `pool_digest_row_moves` (change one generated round constant in a temp copy of the hash outputs: `--check` refuses with "bump the version" for the existing label); `pqzh_bump_moves_pool_row` (R2-X-2: a changed `PQZH_ID` label string changes the pool row); `pool_ids_not_retired_or_other` (no pool id equals any `ALL_IDS` / `RETIRED_IDS` word); PQP-51's two negatives of the digest row: `pool_digest_row_layout_swap` (two equal-width fields of one tag's statement layout swapped under the same label: refused), `pool_digest_row_iv_word` (one IV word changed under the same label: refused) (Fable FP-8).
- [ ] **Step 2: Run** `python3 -I pqz-core/params/sets/gen_set.py --all --check` (`selfcheck()` runs first on every invocation). Expected red: `AssertionError: pool_ids_are_labels_keccak`.
- [ ] **Step 3: Implement** the labels, ids, digest rows, constants (Solidity, Rust, C#), and `--check` reading the hash outputs (it refuses when `gen_pool_hash.py --check` has not passed: it runs it first).
- [ ] **Step 4: Run** `python3 -I pqz-core/params/sets/gen_set.py --all` then R-gen. Expected: PASS; `SET_DIGEST` moves at every set (no migration: every chain is test-only).
- [ ] **Step 5: Mutants** (`POOL_TASK=4`): `gen-digest-skip-hash` (hash outputs left out of the digest preimage) killed by `pool_digest_row_moves`; `gen-label-matrix` (`p2` label written with `mds`) killed by `pool_ids_are_labels_keccak`; `gen-digest-skip-layout` (the statement layout left out of the digest preimage) killed by `pool_digest_row_layout_swap`; `gen-digest-skip-iv` killed by `pool_digest_row_iv_word` (Fable FP-8). Gate: R-gen, the PQZ forge matrix at four sets (record every moved pin old → new; expected none: no contract reads the new constants), R-stmt at four sets (the set file changed), `PQZ_SET=<set> pqz-core/nethermind/run-tests.sh` with `PQZ_TEST_FILTER=Name~Provisional_schedule` at each set (the generated `PqzSetIds.cs` compiles; under `scripts/capped`, docker `--memory 4g` as the script sets).
- [ ] **Step 6: Commit** `pqz-pool L0 T4: pool ids and digest rows per set and matrix (gen_set.py)`.

### Task 5: `pqz-stmt`: ops, opTags, the length table

**Files:**
- Create: `pqz-core/stmt/src/pool.rs`
- Modify: `pqz-core/stmt/src/lib.rs` (`pub mod pool;`)
- Test: `pqz-core/stmt/src/pool.rs` `#[cfg(test)] mod tests`

**Interfaces:**
- Consumes: `set::N`, `set::PQZH_POOL_ID_*` (Task 4).
- Produces: `pub const OP_POOL_NOTE_IN: u8 = 8 … OP_POOL_SELFTEST: u8 = 13, OP_POOL_LINK: u8 = 14`; `#[derive(Copy, Clone, Eq, PartialEq, Debug)] pub struct Flags { pub a: bool, pub c: bool, pub l: bool, pub u: bool }`; `pub enum PoolName { NoteIn, Withdraw, WithdrawCommit, WithdrawHidden, NoteOut, RagequitPub, RagequitHid, Link }` with `op(self) -> u8`, `varies(self) -> Flags` (the letters that vary, PQP-41); `pub fn preimage(n: PoolName, f: Flags) -> String` (`SCAAS-PQZ-OP-POOL-<NAME>-A<0|1>C<0|1>L<0|1>U<0|1>-V1`); `pub fn op_tag(n, f) -> Word`; `pub const OP_TAGS: [(PoolName, Flags); 31]`; `pub fn stmt_len(n, f) -> usize`; `pub fn rows() -> Vec<(u8, Word, usize)>` (every `(op, poolId, stmtLen)` of the table, both pool ids, deduplicated: the schedule's key, PQP-51); `pub fn from_op_tag(op: u8, tag: &Word) -> Option<(PoolName, Flags)>`.

- [ ] **Step 1: Write the failing tests**: `thirty_one_tags` (`OP_TAGS.len() == 31`, all `op_tag` distinct, a letter outside `varies` is always 0); `preimage_examples` (the eight full preimages of PQP-41's table, e.g. `preimage(Withdraw, A1C0L1U0) == "SCAAS-PQZ-OP-POOL-WITHDRAW-A1C0L1U0-V1"`); `lengths_at_n2304` (`N = 2304`: `NoteIn` 37,424; `Withdraw` `A0C0L0` 448, `A1C1L1` 616; `WithdrawCommit` `A0C0L0` 512; `WithdrawHidden` `U0` 37,432, `U1` 55,992, `U1C1` 56,024; `NoteOut` 37,296 / 55,856; `RagequitPub` 480 at `C0` and `C1`; `RagequitHid` 37,464 / 56,024; `Link` 37,296); `lengths_formula_every_set` (§7.7's formulas at `N` = 2,048 / 2,304 / 2,560); `shared_lengths` (`Withdraw A1` = `WithdrawCommit A0` at each `(C, L)`; ragequit and `NoteIn` `C0` = `C1`); `rows_have_no_pool_at_n2816` (empty `rows()` when `!HAS_POOL`); `max_input_fits` (every length ≤ `MAX_INPUT − 5 − MAX_PROOF_PQZH`).
- [ ] **Step 2: Run** R-stmt `pool::`. Expected red: `error[E0433]: failed to resolve: could not find pool in the crate root`.
- [ ] **Step 3: Implement** `pool.rs` per the interface; lengths from §7.7's tables (header 192; `π` 48; digest 64; `be8` 8; `N`-vector `8N`; `v` 128).
- [ ] **Step 4: Run** R-stmt at four sets. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=5`): `stmt-c1-ragequit` (+32 for `C1` on the ragequit) killed by `shared_lengths`; `stmt-letter-not-varying` (the `U` letter kept on `Withdraw`) killed by `thirty_one_tags`. Gate: R-stmt, R-lint (`pqz-core/stmt`).
- [ ] **Step 6: Commit** `pqz-pool L0 T5: pool ops, the 31 opTags and the length table in pqz-stmt`.

### Task 6: `pqz-stmt`: the builder and the canonical decoder

**Files:**
- Modify: `pqz-core/stmt/src/pool.rs`
- Test: `pqz-core/stmt/src/pool.rs` tests, `pqz-core/stmt/tests/pool_decode.rs`

**Interfaces:**
- Consumes: Task 5.
- Produces: `pub struct Header { op_tag: Word, psid: Word, chain_id: Word, token: [u8; 20], chain_uid: Word, ctx: Word }`; body structs with named fields per §7.2–§7.8 (`NoteIn { pi: [u64; 6], label: [u64; 8], c: [u64; 8], cm: [u64; 8], pk_pool: Vec<u64>, u: Vec<u64>, v_t: [u64; 16] }`, `Withdraw { pi, root, asp_root: Option<_>, nf, change_leaf, v_memo_salt: Option<([u64; 2], [u64; 2])>, amount: Amount /* Public(u64) | Commit { cw: [u64; 8], fee_b: u64 } */, fee: u64, link: Option<([u64; 8], u64)> }`, `WithdrawHidden`, `NoteOut`, `Ragequit { depositor: Word, pi, idx: u32, cm, label, nf, payout: Payout }`, `Link`); `pub enum PoolStmt { … }` with `encode(&self) -> Result<Vec<u8>, Reject>` and `pub fn decode_pool(op: u8, b: &[u8]) -> Result<PoolStmt, Reject>`. The builder hashes no EIP-712 struct: `ctx` and step 1's `memoHash` are 32-byte inputs (review X-7).

- [ ] **Step 1: Write the failing tests** `pool_decode.rs`: `roundtrip_every_tag` (a fixture per `(name, flags)` encodes to `stmt_len` bytes and decodes back equal); one negative per decoder rule (P-6), each with its positive control: `refuses_field_word_q` (a digest word `= q` → `Reject::NonCanonical`), `refuses_coeff_q`, `integer_words_are_be8` (`amount`, `fee`, `feeB`, `feeL` are exactly 8 bytes, so "below `2^64`" holds by width: `2^64 − 1` decodes, a statement one byte longer is `Reject::Length`), `refuses_idx_2_pow_32`, `refuses_salt_word_q`, `refuses_token_leading_byte`, `depositor_taken_as_is` (any 32 bytes), `refuses_wrong_length` (one byte more / less → `Reject::Length`), `refuses_tag_of_other_op` (op 9 with `NOTE-IN`'s tag → `Reject::OpTag`), `refuses_non_pool_psid` (`PQZH_ID`, `PQZL_ID` → `Reject::Id`).
- [ ] **Step 2: Run** R-stmt `--test pool_decode`. Expected red: `error[E0432]: unresolved import pqz_stmt::pool::decode_pool`.
- [ ] **Step 3: Implement** builder and decoder: bounded by length, no recursion, the header checked first, then the `(op, opTag)` pair, the id, the exact length, then every word.
- [ ] **Step 4: Run** R-stmt at four sets. Expected: PASS (at `n2816-kmax65536` every pool decode is `Reject::Id`).
- [ ] **Step 5: Mutants** (`POOL_TASK=6`): `dec-word-le-q` (`< q` → `≤ q`) killed by `refuses_field_word_q`; `dec-skip-token-pad` killed by `refuses_token_leading_byte`; `dec-idx-64` (`idx` bound dropped) killed by `refuses_idx_2_pow_32`. Gate: R-stmt, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T6: pool statement builder and canonical decoder`.

### Task 7: Ligero generic over the circuit

**Files:**
- Modify: `pqz-core/pqzh/ligero/src/ligero.rs`, `pqz-core/pqzh/ligero/src/cs.rs`
- Test: `pqz-core/pqzh/ligero/tests/circuit_generic.rs`

**Interfaces:**
- Produces: the circuit-generic Ligero (a circuit: its row count `m`, its triples, its combination); a generic prover, crate-internal and `pub` only under `test-hooks` (Q1); a generic verifier that checks the length against `max_len_exact(m)` before any hash (Q4); two transcript seeds, `Pqzh` (today's `SCAAS-PQZH-LIGERO-V1 ‖ op ‖ len ‖ stmt`) and `Pool` (`keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖ stmt)`). The existing `prove` / `verify` / `try_verify` / `verify_unwinding` become thin callers with the `Pqzh` seed; after the seed, the Fiat–Shamir chain is `PQZH_ID`'s (review X-11).

- [ ] **Step 1: Write the failing test** `circuit_generic.rs`: `existing_proofs_byte_identical` (for every row of the set's `proof_pqzh.json` alone, the PQZH (Ligero) rows, never `proof_pqzl*.json`: `smartcontracts/vectors/pqz/proof_pqzh.json` at `n2048-kmax1024`, whose files sit in the unsuffixed directory, and `smartcontracts/vectors/pqz/<set>/proof_pqzh.json` at `n2304-kmax4096` and `n2560-kmax16384`; `prove` with the row's `rnd32` gives the stored bytes; `verify` true; a missing file or zero rows fails the test, which asserts the count replayed, 20 at each pool set today; Codex Z-5); `pool_seed_differs` (one circuit and witness, `Seed::Pool` and `Seed::Pqzh` proofs differ and each verifies only under its own seed); `pool_seed_pinned` (for one fixed op, length and statement, `Seed::Pool`'s preimage and seed equal an independently encoded `"SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖ stmt` and its `keccak256`, written out in the test, not by the seed code; Codex V-11); `max_len_is_first_check` (`proof.len() > max_len_exact(m)` → false before any hashing: a proof of `max + 1` zero bytes returns false with zero calls to the first hash, counted by a `test-hooks` counter on it; the control, a proof of `max` bytes, moves the counter; Codex V-12).
- [ ] **Step 2: Run** R-ligero `--test circuit_generic`. Expected red: the generic prover is missing (a compile error).
- [ ] **Step 3: Implement**: lift `prove_once` / `verify_inner` over `&Circuit` (the spike's `lig.rs` header lists what differs; keep pqzh's SHAKE256 hedged randomness, `try_vec`, the wipe); the existing ops build their `Circuit` from `cs::Layout` / `cs::comb`.
- [ ] **Step 4: Run** R-ligero (whole crate, every test) at the three sets and `cargo test --test attacks --test multi`. Expected: PASS, existing proofs byte-identical.
- [ ] **Step 5: Mutants** (`POOL_TASK=7`): `lig-seed-op` (the pool seed omits `u8(op)`) killed by `pool_seed_pinned`; `lig-len-check-late` (the length check after the Merkle root) killed by `max_len_is_first_check`'s zero-call assertion. Gate: R-ligero, R-lint, and the affected `xcheck` step (C = Rust statement / witness bytes of Ligero) run as `gate.sh`'s `xcheck` function runs it, under `capped`, at `n2304-kmax4096`.
- [ ] **Step 6: Commit** `pqz-pool L0 T7: Ligero generic over the circuit; pool transcript seed`.

### Task 8: The pool constraint builder

**Files:**
- Create: `pqz-core/pqzh/ligero/src/pool/cs.rs` (from the spike's `src/cs.rs`)
- Modify: `pqz-core/pqzh/ligero/Cargo.toml` (feature `pool-layouts = []`)
- Test: `pqz-core/pqzh/ligero/tests/pool_cs.rs`

**Interfaces:**
- Consumes: Task 2 (hash consts), Task 7 (`Circuit`).
- Produces: `pub struct V` (linear form) with `konst`, `add`, `sub`, `scale`, `lin`; `pub struct B` (builder) with `free`, `bit`, `range(x: &V, bits: u32)`, `eq(a: &V, b: &V)`, `norm2(xs: &[V], bound: u64)`, `perm(m: PoolMatrix, s: [V; 16]) -> [V; 16]`, `ring_rows(...)` (the encryption rows of §7.4), `finish(self) -> (Circuit, Vec<Fq>)`; `pub enum Layout { L3 }` (`L0`, `L1`, `L2` only under `pool-layouts`).

- [ ] **Step 1: Write the failing test** `pool_cs.rs`: `perm_gadget_matches_reference` (both matrices: the circuit's permutation output on a random state equals `hash::permute`, proved and verified); `range_refuses_2_pow_32` (a 32-bit range on `2^32`: the honest builder panics `RangeOverflow`, the cheat prover's proof is refused; and its control in the same test, `2^32 − 1` proved and accepted, Codex V-14); `layout_l3_only_in_release` (`Layout::all()` is `[L3]` without `pool-layouts`).
- [ ] **Step 2: Run** R-ligero `--test pool_cs`. Expected red: `unresolved import pqzh_ligero::pool::cs`.
- [ ] **Step 3: Implement** by moving the spike's builder onto Task 7's `Circuit`.
- [ ] **Step 4: Run** R-ligero `--test pool_cs` at three sets, and once with `--features pool-layouts` (all four layouts). Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=8`): `cs-sbox-square` (cube gadget `a·a` only) killed by `perm_gadget_matches_reference`; `cs-range-bits-minus-one` killed by `range_refuses_2_pow_32`'s accepted `2^32 − 1` control (the 31-bit range refuses it). Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T8: pool constraint builder, layout L3 (L0-L2 behind pool-layouts)`.

### Task 9: Gadgets: note, precommitment, nullifiers, paths, conservation, encryption

**Files:**
- Create: `pqz-core/pqzh/ligero/src/pool/gadgets.rs`, `pqz-core/pqzh/ligero/src/pool/hooks.rs` (`#[cfg(feature = "test-hooks")]`: the `Cheat` enum; this task's gadget proofs use Task 7's generic prover, Q3)
- Test: `pqz-core/pqzh/ligero/tests/pool_gadgets.rs`

**Interfaces:**
- Consumes: Tasks 2, 8.
- Produces: the key chain of PQP-11 (owner 2026-12-02): `spend_image(b, ask) -> [V; 8]` (`H_13`), `ivk(b, ak, nk) -> [V; 8]` (`C_14`), `addr(b, o, d_k) -> [V; 8]` (`C_3`), each `dom` 0; `precommit(b, m, pi, a, rho) -> [V; 8]` (`C_7`); `leaf(b, m, pi, v: [V; 2], beta: &V, label, p) -> [V; 8]` (`H_1`, 19 words); `nf_lineage(b, m, pi, idx_bits, rho, nk)` (`C_10`, shift on `nk`), `nf_creator(b, m, pi, idx_bits, rho)` (`H_2`); `path32(b, m, leaf, bits: [V; 32], sibs) -> [V; 8]` (each bit boolean by its own gate, PQP-7 `z_h`); `idx_from_bits(bits) -> V`; `conserve(b, lhs: &[[V; 2]], rhs: [V; 2])` (limbs in `[0, 2^32)`, one carry `k ∈ [0, m)`, exact, encoded in `ceil(log2 m)` bits (core §7.3), high limbs exact); `digits16(b, dg: [V; 16]) -> [V; 2]` (`dg_i < 16`; the payout digits `δ` of core §7.4, never named `d`, Codex L0 C-9); `enc_leg(b, pk, u, v, r, e1, e2, dg)` at op 1's bounds `BETA_S`, `BETA_E`, `BETA_2`. `Cheat` lists one variant per constraint of §15 (Task 10–14 add theirs).

- [ ] **Step 1: Write the failing test** `pool_gadgets.rs`, one honest proof per gadget against the reference of Task 2 (`key_chain_matches_reference` (`spend_image`, `ivk`, `addr`; two `d_k` of one key set give two addresses), `leaf_matches_reference`, `nf_both_modes_match_reference`, `path_idx_2_pow_32_minus_1`, `conserve_carry_bounds` with `m = 3, 4, 5`), and per constraint a cheat proof refused: `cheat_path_bit_two` (bit = 2), `cheat_path_sel` (the selection's copy of a bit unbound from the bit, the spike's `DropSel`), `cheat_limb_2_pow_32`, `cheat_carry_m` (Task 9's own fixture, not a `Cheat` variant of a production relation and not a `cheat.json` row, verified against its own circuit, never through the production dispatch; Codex W-4, controller call 176: the carry gadget alone in its own circuit, `k` a free input under no limb equation: at `m = 3, 4, 5` each (the exact range differs from the bit width at 3 and 5; Fable F13-8), `k = m` refused, `k = m − 1` accepted as the control; in `conserve` the intact low-limb equation already refuses carry 5 at five addends, whose low sum is at most 21,474,836,475 < 5 · 2^32, so at that assignment only the isolated gadget shows the range's drop (Task 10's `cheat_carry_field` shows it in production; Codex V-9, Y-7), `cheat_high_limb_off`, `cheat_low_limb_off` (the low sum off by one, every limb in range, the carry in range and the high equation holding: only the low-limb equation is broken; the spike's `DropLo`, Fable FP-1), `cheat_digit_16`, `cheat_enc_e2_over_beta2`.
- [ ] **Step 2: Run** R-ligero `--test pool_gadgets`. Expected red: `unresolved import pqzh_ligero::pool::gadgets`.
- [ ] **Step 3: Implement** the gadgets (spike's `rel.rs` helpers with the spec's precommitment `p` and `β`).
- [ ] **Step 4: Run** R-ligero `--test pool_gadgets` at three sets. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=9`), each killed by its cheat: `g-drop-bit` (`cheat_path_bit_two`), `g-drop-sel` (`cheat_path_sel`), `g-drop-limb-range` (`cheat_limb_2_pow_32`), `g-drop-carry-range` (`cheat_carry_m`, isolated; `conserve_carry_bounds`'s carry 4 at `m = 5` stays the positive), `g-drop-hi` (`cheat_high_limb_off`), `g-drop-lo` (`cheat_low_limb_off`), `g-drop-digit-range` (`cheat_digit_16`), `g-drop-e2-norm` (`cheat_enc_e2_over_beta2`). Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T9: pool gadgets with a cheat witness per constraint`.

### Task 10: Op 9, withdraw and step A, `LINEAGE` (`C0`), with association and link

**Files:**
- Create: `pqz-core/pqzh/ligero/src/pool/rel.rs`
- Test: `pqz-core/pqzh/ligero/tests/pool_withdraw.rs`

**Interfaces:**
- Consumes: Tasks 6 (statement structs), 9.
- Produces: the pool witness (per relation, PQP-40's: `ask, nk, d_k, ρ, v, β, label, idx`, the path, the association path, the change, the link's `(n, ρ_l)`); the verifier's circuit from the statement alone; Q1's prover and Q2's verifier; Q3's deterministic `test-hooks` prover with its honest and cheat hooks, created here with the witness type (Codex Y-6; Task 15 adds the forced hook); Q4's row counts recorded per variant (Codex W-9, W-10, X-5; controller calls 181, 182, 197, 209).

- [ ] **Step 1: Write the failing tests**: positives for `WITHDRAW` and `WITHDRAW-COMMIT` at `A0/A1 × L0/L1` (`C0`); `carry_max_linked_step_a` (every low limb `2^32 − 1`, `m = 5`: carry 4 proved); cheats, each refused, the four key-chain cheats on `WITHDRAW` and on `WITHDRAW-COMMIT` each (Fable FP-9): `cheat_ak` (`ak ≠ H_13(ask)`: a complete witness with a wrong `ask` and the correct `ak` supplied on its own, refused by the intact circuit and accepted by the single-edge mutant; Codex L0 C-7), `cheat_ivk` (`o ≠ C_14(ak, nk)`), `cheat_addr` (`a ≠ C_3(o, d_k)`), `cheat_nf_nk` (the nullifier's `nk` ≠ the chain's), `cheat_root`, `cheat_asp_leaf_raw_label` (association leaf the raw label, not `H_5`), `cheat_asp_bit`, `cheat_asp_root` (the association path's root ≠ the public `aspRoot`, its leaf `H_5(label)` valid; the spike's `DropAsp`, Fable FP-1), `cheat_nf` (public `nf` ≠ `C_10(ρ, nk)` at the index), `cheat_nf_free_idx` (index not from the path bits), `cheat_owner2` (change owner `≠ a`), `cheat_beta_prime_one` (`β′ = 1` under `C0`), `cheat_change_p` (`p′ ≠ C_7(a′, ρ′)`), `cheat_spent_p` (`p ≠ C_7(a, ρ)`), `cheat_link_label` (`label ≠ H_6(π; n)`), `cheat_link_commit` (`linkCommit ≠ C_12(ρ_l, (n, 0^7))`), `cheat_cw` (step A: `cw ≠ H_4(w, ρ_w)`), `cheat_carry_5` (carry 5 at `m = 5`; a refusal-only row under the mutant rule, counted as no carry-range mutant's kill, since the intact low-limb equation refuses it too; Codex W-4), `cheat_carry_field` (the spike's full-withdraw regression `carry_cheat`, adapted to this relation: withdraw `v + 1` from a note of `v` with the change `q − 1 − fee` in range as two limbs, conservation holding mod `q` only with a carry `k` a field element outside `[0, m)`; refused by the intact circuit, and its test asserts the carry-range-dropped circuit accepts it, so it can kill; Codex X-6, controller call 198).
- [ ] **Step 2: Run** R-ligero `--test pool_withdraw`. Expected red: `unresolved import pqzh_ligero::pool::rel`.
- [ ] **Step 3: Implement** the relation of §7.3 (conservation `amount + fee [+ feeL] + v′ = v`; step A `w + fee + feeB [+ feeL] + v′ = v`), the circuit from the statement alone.
- [ ] **Step 4: Run** R-ligero `--test pool_withdraw` at three sets. Expected: PASS; record row counts per variant (deterministic) in the commit body.
- [ ] **Step 5: Mutants** (`POOL_TASK=10`), each killed by the named cheat: `w-drop-ak`, `w-drop-ivk`, `w-drop-addr`, `w-drop-nf-nk`, `w-drop-root`, `w-drop-asp-leaf-hash`, `w-drop-asp-bit`, `w-drop-asp-root`, `w-drop-nf`, `w-drop-idx`, `w-drop-owner`, `w-drop-beta-prime`, `w-drop-change-p`, `w-drop-spent-p`, `w-drop-link-label`, `w-drop-link-commit`, `w-drop-cw`; and `w-carry-bits-2` (the carry's range 3 bits → 2 at `m = 5`) killed by the positive `carry_max_linked_step_a`; `w-drop-carry-range` (the production carry range dropped) killed by `cheat_carry_field` (Task 9's isolated gadget test stays the boundary test). Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T10: op 9 withdraw and step A (LINEAGE, association, link)`.

### Task 11: `CREATOR` (`C1`) on op 9

**Files:** Modify `pqz-core/pqzh/ligero/src/pool/rel.rs`; Test `pqz-core/pqzh/ligero/tests/pool_creator.rs`

**Interfaces:** Consumes Task 10. Produces `ChangeWit::{Kept { rho2 }, Passed { a2 }}` for `C1` (PQP-33), the `vMemo` / salt public words. The flag constraints, exactly these four: `β` boolean, the witness bit `x` boolean, `x·β = 0`, `β′ = β + x`; no separate boolean check on `β′`, which the four imply, so each has one fixture that breaks it alone and one single-drop mutant (Fable F11-1, controller call 231).

- [ ] **Step 1: Write the failing tests**: positives `kept` and `passed` from a `β = 0` note, `beta1_keeps_owner` from a `β = 1` note; cheats refused: `cheat_beta_not_boolean` (`β = 2`, with `x = 0` and the output flag `β′ = β + x`, every other constraint met as it reads at that value (`ρ′` included), so only `β`'s boolean check is broken; Codex AA-2, Fable F12-2), `cheat_x_not_boolean` (a `β = 0` note's change with `x = 2` and `β′ = β + x`, every other constraint met as it reads at `x = 2`: only `x`'s boolean check is broken; Fable F11-1), `cheat_beta_prime_flag` (a `β = 0` note's kept change, `x = 0`, `a′ = a` valid, whose output leaf carries `β′ = 1`, every other constraint met as it reads at that value (`ρ′` included): the output flag varied alone; Codex X-11, controller call 203, Fable F12-2), `cheat_passed_twice` (a `β = 1` note's change with `x = 0` pinned, `β′ = 1` and the chained `ρ′ = H_8(ρ)` valid, only the successor owner changed, `a′ ≠ a`: it exercises the kept-owner equality `a′ = a` at `x = 0` alone; Codex Y-8, controller call 213), `cheat_second_pass` (a `β = 1` note's change built as a pass, `x = 1`, with `a′ ≠ a`, the passed branch's `ρ′` and the output flag `β′ = β + x`, so only `x·β = 0` is broken; Codex Z-3), `cheat_rho_next` (`ρ′ ≠ H_8(ρ)` on a passed change), `first_pass_salt_row` (a first pass under a nonzero salt: `ρ′` equals the value computed independently in the test as `H_8(ρ)` under `π` with the salt's two words added to words 0, 1, PQP-11's tag 8, the core spec's §5 table; Codex W-5, controller call 177) and `cheat_first_pass_bare_pi` (the same pass with `ρ′` under bare `π`, refused; Codex V-8), `cheat_vmemo_pad` (pad from another salt), `cheat_pad_bare_pi` (the pad under bare `π`, no salt: the fixture `c-pad-no-salt` accepts), `cheat_pad_domain` (pad over `nf` of another index), `cheat_nf_creator_uses_nk` (Fable FP-3); the key chain under `C1` (`a` is the authority, §7.3): `cheat_c1_ak` (`ak ≠ H_13(ask)`), `cheat_c1_ivk` (an `a` from a witness `o`), `cheat_c1_addr` (`a ≠ C_3(o, d_k)`).
- [ ] **Step 2: Run** R-ligero `--test pool_creator`. Expected red: `no variant named Passed`.
- [ ] **Step 3: Implement** PQP-33's change rule (the four flag constraints above), `vMemo_j = v′_j + pad_j` with `pad = first two words of C_9(ρ′, nf; π + salt)`.
- [ ] **Step 4: Run** R-ligero `--test pool_creator` at three sets. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=11`): `c-drop-beta-bool` killed by `cheat_beta_not_boolean`, `c-drop-x-bool` killed by `cheat_x_not_boolean`, `c-drop-beta-prime-rule` (drops the output-flag equation `β′ = β + x` alone) killed by `cheat_beta_prime_flag`, `c-drop-kept-owner` (drops `a′ = a` at `x = 0` under `C1`) killed by `cheat_passed_twice`, `c-drop-no-second-pass` (drops `x·β = 0` alone) killed by `cheat_second_pass` (Codex Z-3), `c-drop-rho-next`, `c-drop-vmemo` (by `cheat_vmemo_pad`), `c-pad-no-salt` (by `cheat_pad_bare_pi`), `c-pad-free-nf` (the pad's `nf` a free wire; by `cheat_pad_domain`), `c-drop-nf` (the `C1` nullifier equality; by `cheat_nf_creator_uses_nk`) (Fable FP-3), `c-h8-no-salt` (the salt dropped from the first pass's `H_8` only, the memo pad keeping it) killed by `first_pass_salt_row` and `cheat_first_pass_bare_pi`, `c-drop-ak`, `c-drop-ivk`, `c-drop-addr`, each killed by its cheat. Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T11: CREATOR rule on op 9 (beta, H_8 chain, vMemo pad)`.

### Task 12: Op 8, `R_NOTE_IN`

**Files:** Modify `pool/rel.rs`; Test `pqz-core/pqzh/ligero/tests/pool_note_in.rs`

**Interfaces:** Consumes Tasks 9, 10. Produces the note-in witness (`r`, `e1`, `e2`, the digits, `β`, `p`).

- [ ] **Step 1: Write the failing tests**: positives at `C0` (`β = 0` constant) and `C1` (`β ∈ {0, 1}`); `same_length_c0_c1` (both statements 37,424 B at `n2304-kmax4096`, different opTags, each proof verifies only under its own tag); cheats refused: `cheat_c_beta` (`c` against another `β`), `cheat_c_p`, `cheat_beta_two` (`C1`: `β = 2`), `cheat_cm_value` (leaf value ≠ the digits'), `cheat_beta_c0` (`β = 1` under `C0`), `cheat_r_norm` (`r` over `BETA_S`), `cheat_e1_norm`, `cheat_ni_digit_16`, `cheat_ni_enc` (at `C0` and `C1`: the sink credit's `v_t` row encrypts other digits than the witness's, norms kept: only that row is broken; the spike's `DropVRow`, Fable FP-1).
- [ ] **Step 2: Run** R-ligero `--test pool_note_in`. Expected red: `no variant named NoteIn`.
- [ ] **Step 3: Implement** §7.2 (layout L3 for `r`, `e1`; the step-1 bounds; `c = C_11(p, (β, 0^7); π)`; `cm = H_1(v_lo, v_hi, β, label, p)`).
- [ ] **Step 4: Run** R-ligero `--test pool_note_in` at three sets, with the U-1 check's PQZH half `pqzh_op1_bounds_equal_note_in` (PQZH op 1 proves `set.rs`'s `BETA_S`, `BETA_E`, `BETA_2`; the PQZL half is Task 16's). Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=12`): `ni-drop-c`, `ni-drop-beta-bool`, `ni-drop-cm-digits`, `ni-drop-beta-const`, `ni-drop-r-range` (L3 remainder), `ni-drop-e1-range` (by `cheat_e1_norm`), `ni-drop-digit-range` (by `cheat_ni_digit_16`), each the range dropped at this relation's call site only, Task 9's gadget mutants staying apart (Fable F13-7), `ni-drop-enc` (the `v_t` row; by `cheat_ni_enc`) (Fable FP-1, FP-3), each killed by its cheat. Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T12: op 8 R_NOTE_IN`.

### Task 13: Op 10 merged hidden withdraw, op 11 `R_NOTE_OUT`

**Files:** Modify `pool/rel.rs`; Test `pqz-core/pqzh/ligero/tests/pool_hidden.rs`

**Interfaces:** Consumes Tasks 9–11. Produces the merged hidden withdraw's witness (Task 10's, `ask`, `nk`, `d_k` included, plus the digits `δ`, `r`, `e1`, `e2` per recipient leg) and the note-out witness (`w`, `ρ_w`, the digits, `r`, `e1`, `e2` per leg).

- [ ] **Step 1: Write the failing tests**: positives op 10 at `C0/C1 × U0/U1`, op 11 at `U0/U1`; cheats refused: `cheat_shared_r` (the auditor leg with another `r`), `cheat_va_digits` (auditor copy of other digits), both at op 10 `U1` and at op 11 `U1` (Fable F13-4), `cheat_w_digits_conservation` (digits ≠ the conserved `w`), `cheat_noteout_cw`, `cheat_h_enc` (op 10 at `C0/C1 × U0/U1`: the recipient leg's `v_R` row encrypts other digits than the witness's, norms kept) and `cheat_noteout_enc` (op 11 at `U0/U1`: the same on its leg) (the spike's `DropVRow`, Fable FP-1), the encryption ranges `cheat_e2a_norm`, `cheat_l3_remainder` (L3's sparse remainder over its norm); the key chain (§7.4 is §7.3 with `w` hidden): `cheat_h_ak`, `cheat_h_ivk`, `cheat_h_addr` at `C0` and `C1`, `cheat_h_nf_nk` at `C0`.
- [ ] **Step 2: Run** R-ligero `--test pool_hidden`. Expected red: `no variant named WithdrawHidden`.
- [ ] **Step 3: Implement** §7.4 and §7.5 with one short `(r, e1)` and two legs.
- [ ] **Step 4: Run** R-ligero `--test pool_hidden` at three sets. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=13`): `h-two-r`, `h-drop-va` (op 10), `no-two-r`, `no-drop-va` (op 11; Fable F13-4), `h-drop-w-conserve`, `no-drop-cw`, `h-drop-enc` (by `cheat_h_enc`), `no-drop-enc` (by `cheat_noteout_enc`), `h-drop-e2a-norm` (by `cheat_e2a_norm`; the range dropped at this relation's call site only, Fable F13-7) (Fable FP-1, FP-3), `h-drop-rest` (L3 remainder), `h-drop-ak`, `h-drop-ivk`, `h-drop-addr`, `h-drop-nf-nk`, each killed by its cheat. Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T13: op 10 merged hidden withdraw and op 11 R_NOTE_OUT`.

### Task 14: Op 12 ragequit (`PUB`, `HID`) and op 14 the link

**Files:** Modify `pool/rel.rs`; Test `pqz-core/pqzh/ligero/tests/pool_ragequit_link.rs`

**Interfaces:** Consumes Tasks 9–13. Produces the ragequit witness (`v`, `β`, `ρ`, the owner: under `C0` the key chain `ask, nk, d_k`, under `C1` the address `a`, no key; the payout's encryption when hidden) and the link witness (`n`, `ρ_l`, the digits, its encryption randomness).

- [ ] **Step 1: Write the failing tests**: positives ragequit `PUB` and `HID` at `C0/C1` (`HID` at `U0/U1`), link; `ragequit_c0_c1_same_length`; cheats refused: `cheat_rq_leaf` (opened leaf ≠ `cm` of the statement), `cheat_rq_nf`, the key chain at `C0`, on `PUB` and on `HID` each (Fable FP-9): `cheat_rq_ak` (`ak ≠ H_13(ask)`), `cheat_rq_ivk` (`o ≠ C_14(ak, nk)`), `cheat_rq_addr` (`a ≠ C_3(o, d_k)`), `cheat_rq_nf_nk` (the nullifier's `nk` ≠ the chain's), `cheat_rq_payout_value` (`PUB` at `C0` and `C1`), `cheat_rq_va_digits` and `cheat_rq_shared_r` (`HID U1`: the auditor copy of other digits; the auditor leg with another `r`; Fable F13-4), `cheat_rq_enc` (`HID` at `C0/C1 × U0/U1`: the payout's `v_D` row encrypts other digits than the witness's, norms kept; Fable FP-1), `cheat_link_digit8` (digit 8 non-zero), `cheat_link_commit`, `cheat_link_enc` (the ciphertext encrypts other digits than the committed ones, the high digits zero and the commitment valid: only the ciphertext ↔ committed-digits binding is broken; Codex AB-5).
- [ ] **Step 2: Run** R-ligero `--test pool_ragequit_link`. Expected red: `no variant named Ragequit`.
- [ ] **Step 3: Implement** §7.6 and §7.8 (the link: the shape of `R_NOTE_OUT` `U0` with `C_12` for `H_4`, digits 8–15 zero).
- [ ] **Step 4: Run** R-ligero `--test pool_ragequit_link` at three sets. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=14`): `rq-drop-leaf`, `rq-drop-nf`, `rq-drop-ak`, `rq-drop-ivk`, `rq-drop-addr`, `rq-drop-nf-nk`, `rq-drop-payout` (by `cheat_rq_payout_value`), `rq-drop-enc` (by `cheat_rq_enc`), `rq-drop-va` (by `cheat_rq_va_digits`), `rq-two-r` (by `cheat_rq_shared_r`) (Fable FP-1, FP-3, F13-4), `ln-drop-high-digits`, `ln-drop-commit`, `ln-drop-enc` (drops the ciphertext ↔ committed-digits binding alone; killed by `cheat_link_enc`, Codex AB-5), each killed by its cheat. Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T14: op 12 ragequit and op 14 the link`.

### Task 15: `max_proof_len` and the test-hooks provers

**Files:** Modify `pool/mod.rs`, `pool/hooks.rs`; Test `pqz-core/pqzh/ligero/tests/pool_bounds.rs`

**Interfaces:**
- Produces: `pub fn max_proof_len(n: PoolName, f: Flags, m: PoolMatrix) -> usize` (the verifier's `max_len_exact` from the relation's row count at the set's preset; review X-11); under `test-hooks`: Q3's forced hook added to Task 10's deterministic prover (marked not zero knowledge; it runs circuit X over a statement carrying tag Y at the equal length, review R3-4).

- [ ] **Step 1: Write the failing tests**: `every_proof_within_max` (each honest proof of Tasks 10–14: `1 ≤ len ≤ max_proof_len ≤ MAX_PROOF_PQZH`); `max_len_exact_per_matrix` (for every relation, set and matrix, `max_proof_len` equals `max_len_exact` of the row count recorded independently in Tasks 10–14's commit bodies at the set's preset, computed in the test; and for one relation whose `mds` and `p2` bounds differ, each matrix returns its own; Codex X-7, controller call 199); `verify_refuses_max_plus_one`; `forced_withdraw_a1_as_commit_a0` (a `WITHDRAW A1` circuit's proof over a `WITHDRAW-COMMIT A0` statement of the same length: `verify` false); `seeded_is_deterministic`; `fresh_differs` (two `prove` calls differ: fresh OS randomness, PQP-52).
- [ ] **Step 2: Run** R-ligero `--test pool_bounds`. Expected red: `cannot find function max_proof_len`.
- [ ] **Step 3: Implement**; the forced prover only builds the proof, the verifier stays the real one.
- [ ] **Step 4: Run** R-ligero `--test pool_bounds` at three sets, both matrices. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=15`): `b-max-off-by-matrix` (`max_proof_len` ignores the matrix) and `b-max-outer-cap` (it returns `MAX_PROOF_PQZH`) killed by `max_len_exact_per_matrix`; `b-seed-fixed-in-release` (`prove` calls the fixed seed) killed by `fresh_differs`. Gate: R-ligero, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T15: max_proof_len per relation, set and matrix; test-hooks provers`.

### Task 16: `pqz-ffi`: the one pool dispatch, prove, rows

**Files:** Create `pqz-core/ffi/src/pool.rs`; Modify `pqz-core/ffi/src/lib.rs` (`pub mod pool;`); Test `pqz-core/ffi/tests/pool.rs`

**Interfaces:**
- Consumes: Tasks 5, 6, 10–15.
- Produces: the one pool verify both verify paths call (review X-4): `op`, statement bytes and proof in, `1 ≤ len(proof) ≤ max_proof_len`, then Q2's verifier; any refusal is `false`, a buffer failure a node fault, never `false`; Q1's prover behind the `prove` feature; the row table re-exported from `pqz-stmt` in its own type, the C symbol `pqz_pool_rows` converting each length with a checked conversion to `u32` (Codex X-10, controller call 202); `max_proof_len` by `(op, opTag, pool id)`.

- [ ] **Step 1: Write the failing tests** `ffi/tests/pool.rs`: `roundtrip_every_relation` (prove and verify one fixture per relation); `dispatch_by_tag_not_length` (Task 15's forced proof refused); `other_matrix_id_refused` (a `mds` proof under the `p2` id → false); `p2_proof_verifies` (a genuine `p2` statement and proof, made in this test by Q3's deterministic prover over a `p2` fixture statement, independent of the `mds` ones, true through this `verify`; Task 20 later replays its stored `p2` row through the same test; Codex X-4, controller call 196; Codex W-12, controller call 184); `pool_ops_refuse_non_pool_ids` (`PQZH_ID`, `PQZL_ID`); `retarget_refused` (A6's exercise, not its proof: for each relation name of PQP-41's table, all eight (`NOTE-IN`, `WITHDRAW`, `WITHDRAW-COMMIT`, `WITHDRAW-HIDDEN`, `NOTE-OUT`, `RAGEQUIT-PUB`, `RAGEQUIT-HID`, `LINK`; the test iterates the table and fails on a name without a fixture), the fixture's honest proof is true under its own statement and false under that statement with the `ctx` word changed (a synthetic flip: it shows that the transcript binds `ctx`, which no constraint reads; what each entry's `ctx` binds is its PQP-109 struct, L2's typed rows, for `NOTE-IN` the completion's `validUntilBlock`), then with one public amount or fee word changed where the statement carries one; Fable F13-1, Codex AC-2, AC-5); `pqzl_op1_bounds_equal_note_in` (U-1, the PQZL half: `R_TX`, `R_TX0`, `R_TXS` prove `set.rs`'s `BETA_S`, `BETA_E`, `BETA_2`).
- [ ] **Step 2: Run** R-ffi `--test pool`. Expected red: `unresolved import pqz_ffi::pool`.
- [ ] **Step 3: Implement** `pool.rs` (a panic inside is caught by the existing `precompile` / `verify_offchain` catches; here no catch of its own).
- [ ] **Step 4: Run** R-ffi `--test pool` at three sets; at `n2816-kmax65536` every call `Ok(false)`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=16`): `ffi-dispatch-by-length` (relation chosen from the length table alone) killed by `dispatch_by_tag_not_length`; `ffi-matrix-default-mds` killed by `p2_proof_verifies`; `ffi-seed-no-stmt` (the pool transcript seed built without `stmt`) killed by `retarget_refused` on the `ctx` word (Fable F13-1). Gate: R-ffi, R-lint (`pqz-core/ffi`).
- [ ] **Step 6: Commit** `pqz-pool L0 T16: pqz-ffi pool dispatch, prove and rows`.

### Task 17: `clientkeys` stage `derive`: the hash in JS, `π`, `pk_pool`, labels

**Files:** Create `clients/clientkeys/src/pqz-pool.js`, `clients/clientkeys/scripts/pqz-pool-vectors.mjs` (stages `derive`, `typed`, `--check`), `clients/clientkeys/test/pqz-pool.test.js`; Create (generated) `smartcontracts/vectors/pqz-pool/<set>/derive.json`

**Interfaces:**
- Consumes: `hash-{mds,p2}.json` (Task 1) for the constants and the KAT.
- Produces: `poolHash(set, matrix)` → `{ permute, compress, sponge, tcompress }` over BigInt; `poolDom(chainUid, token, ctr)` (PQP-6: six words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖ token(20) ‖ be64(ctr))`, 8-byte words masked to `LOG2Q` bits, accepted below `q`); `sinkSeed(chainUid, setName)` = `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(bytes(setName))))`; `sinkKey(seed, set)` (`N` coefficients, PQP-5's expansion); `poolLabel(set, matrix, pi, depositNo)` (`H_6`). Rows: `π` for two chains and two tokens, the sink seed and key per set (the key as its `keccak256` plus the first and last 4 coefficients), labels for `depositNo` 0, 1, `2^32 − 1`.

- [ ] **Step 1: Write the failing test** `pqz-pool.test.js`: `hash rows reproduce` (every row of both `hash-*.json` at the three sets); `derive rows reproduce` (`derive.json` equals a fresh run); `check refuses stale input` (a temp copy of `hash-mds.json` with one changed row: `--check` exits 1 with `STALE_INPUT hash-mds.json`); `label below 2^32 only` (`depositNo = 2^32` throws).
- [ ] **Step 2: Run** R-ck. Expected red: `Cannot find module '../src/pqz-pool.js'`.
- [ ] **Step 3: Implement**; the script writes `derive.json` with `"inputs"` (the two hash files' sha256).
- [ ] **Step 4: Run** `node clients/clientkeys/scripts/pqz-pool-vectors.mjs derive && node clients/clientkeys/scripts/pqz-pool-vectors.mjs --check` and R-ck. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=17`): `ck-dom-mask` (mask `LOG2Q + 1` bits) killed by `derive rows reproduce` (the committed rows differ); `ck-no-input-check` killed by `check refuses stale input`. Gate: R-ck, `scripts/format.sh --check js`.
- [ ] **Step 6: Commit** `pqz-pool L0 T17: clientkeys pool hash, pi, pk_pool and label rows (stage derive)`.

### Task 18: `pqz-core` stage `notes`: note words and ciphertexts

**Files:** Create `pqz-core/ffi/src/bin/pqz-pool-vectors.rs` (subcommands `notes`, `proofs`, `--check`); Modify `pqz-core/ffi/Cargo.toml` (`[[bin]]`, `required-features = ["prove", "test-hooks"]`); Create (generated) `smartcontracts/vectors/pqz-pool/<set>/notes.json`

**Interfaces:**
- Consumes: `hash-*.json`, `derive.json` (refuses `STALE_INPUT` / missing), Tasks 2, 16.
- Produces rows: the key chain `ak`, `o`, `a_k` from fixed test `ask`, `nk`, `d_k` (two addresses of one key set; PQP-90's seed → chain rows are L3's and reuse these, review X-5), precommitments, leaves (`β` 0 and 1), nullifiers (both modes, two indices, two pools; under `LINEAGE` only `nk` varied and under `CREATOR` only `ρ` varied, pool and index fixed, each beside the row recomputed with the original secret as the equality control, PQP-11's G4, G5, Fable F10-7, Codex U-9; R-1's restated row (the old argument order) and R-2's negative pair), `c` (tag 11), `H_8`, pads and `vMemo` (a repeated `ρ` with two nullifiers, two salts), `cw`, `linkCommit`, roots after the fixture inserts; step-1 and payout ciphertexts `(u, v)` under fixed test keys and seeds (PQP-119 row 4: "every ciphertext", review R3-2).

- [ ] **Step 1: Write the failing test** in the binary's `#[cfg(test)]` and `ffi/tests/pool_vectors.rs`: `notes_recompute` (`--check` on a fresh `notes.json` passes); `notes_refuse_stale_derive` (a temp `derive.json` with one changed `π`: `STALE_INPUT derive.json`); `pi_matches_clientkeys` (Rust `pool_dom` = `derive.json`'s `π`).
- [ ] **Step 2: Run** R-ffi `--test pool_vectors`. Expected red: `no bin target named pqz-pool-vectors`.
- [ ] **Step 3: Implement** the stage.
- [ ] **Step 4: Run** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo run --manifest-path pqz-core/ffi/Cargo.toml --release --offline -j2 --no-default-features --features pqzl-rust,set-<set>,prove,test-hooks --bin pqz-pool-vectors -- notes` at the three sets, then `-- --check`. Expected: rc 0.
- [ ] **Step 5: Mutants** (`POOL_TASK=18`): `v-notes-skip-input-hash` killed by `notes_refuse_stale_derive`. Gate: R-ffi `--test pool_vectors`, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L0 T18: pqz-pool-vectors stage notes (note words, ciphertexts)`.

### Task 19: `clientkeys` stage `typed`: `ctx` and the folded `memoHash`

**Files:** Modify `clients/clientkeys/src/pqz-pool.js`, `scripts/pqz-pool-vectors.mjs`; Create `clients/clientkeys/test/pqz-pool-typed.test.js`; Create (generated) `smartcontracts/vectors/pqz-pool/<set>/typed.json`

**Interfaces:**
- Consumes: `notes.json`, `derive.json`.
- Produces: `POOL_TYPES` (PQP-109's type strings, verbatim), `typehash(name)`, `hashStruct(name, value)`; `ctxOf(name, value)` = the EIP-712 `hashStruct` of the entry's struct (contract spec §6: "the context word"); `foldMemoHash(m1, commitment, delivery)` = `keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`, `POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1")` (PQP-20). Rows: every typehash of PQP-109; one `ctx` per pool statement fixture of the `proofs` stage (with a non-zero relayer, fee recipient, recipient and salt; AGENTS.md's canonicalisation trap); the folded `memoHash` with an empty delivery and with a populated test delivery (fixed bytes, no KEM).

- [ ] **Step 1: Write the failing test**: `typehashes pinned` (each equals `keccak256` of its string, every string byte-equal to PQP-109's table); `ctx nonzero unbound fields` (relayer and fee recipient non-zero change `ctx`); `fold changes with delivery`; `fold pinned` (for one fixed test delivery, the production `foldMemoHash` equals a fold encoded independently in the test, `keccak256` over the hand-written `abi.encode` words `m1 ‖ POOL_DEPOSIT_TAG ‖ commitment ‖ keccak256(abi.encode(delivery))`; Codex V-15); `typed refuses stale notes`.
- [ ] **Step 2: Run** R-ck. Expected red: `TypeError: ctxOf is not a function`.
- [ ] **Step 3: Implement** on clientkeys' existing EIP-712 code in `src/evm.js` (no second encoder).
- [ ] **Step 4: Run** `node clients/clientkeys/scripts/pqz-pool-vectors.mjs typed && … --check`, R-ck. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=19`): `ck-type-sort` (referenced types not sorted by name) killed by `typehashes pinned`; `ck-fold-tag` (tag dropped) killed by `fold pinned`. Gate: R-ck, format `js`.
- [ ] **Step 6: Commit** `pqz-pool L0 T19: clientkeys ctx and folded memoHash rows (stage typed)`.

### Task 20: `pqz-core` stage `proofs`, and `pqz_kat.py`

**Files:** Modify `pqz-core/ffi/src/bin/pqz-pool-vectors.rs`, `smartcontracts/vectors/pqz/pqz_kat.py`; Create (generated) `stmts.json`, `proofs/*.bin.json`, `max-proof-len.json`, `selftest.json`, `cheat.json`, `forced.json`, `negatives.json` under `smartcontracts/vectors/pqz-pool/<set>/`; step-1 rows `step1.json`

**Interfaces:**
- Consumes: `typed.json`, `notes.json`, `derive.json`, `hash-*.json`; Tasks 15, 16.
- Produces: statements (built by `pqz-stmt` from the named fields, `ctx` from `typed.json`) per op, set and variant; proofs per controller call 12 (fixed seed under `test-hooks`, rows marked `"zeroKnowledge": false`), every other positive row with `keccak256` of its fixed-seed proof; `max_proof_len` per relation, set and matrix; the self-test pairs (the `RAGEQUIT-PUB` `C0` row under each pool id, MDS first, valid, and with the statement's last byte flipped; its proof bytes stored at every set with a pool and under both matrices, item 12's exception) and `selftest.json`'s digest (computed in Task 21); `cheat.json` at `n2304-kmax4096`: one stored proof per binding and per new constraint of §15 (Tasks 9–14's `Cheat` variants of production relations; Task 9's isolated `cheat_carry_m` is not one); `forced.json` (`WITHDRAW A1` circuit over `WITHDRAW-COMMIT A0`); `negatives.json`: named byte mutations per positive (PQP-119 kind (a)); `step1.json`: op 1 statements per class (`R_TX`, `R_TX0`, `R_TXS`, PQZH op 1) with the folded `memoHash` word, `to = POOL_SINK`, `pk_t = pk_pool`.

- [ ] **Step 1: Write the failing tests**: `ffi/tests/pool_vectors.rs` `proofs_check` (`--check` regenerates every hash-only row and every stored proof byte-identical); `shared_length_pairs_both_positive` (both rows of each pair of PQP-53 present and verifying); `cheats_refused` (every `cheat.json` row: `pool::verify` false); `proof_rows_follow_selection` (item 12's rule checked per op, set and matrix against the circuits' actual row counts); and `python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool <set>` (recomputes statements byte for byte, the hash words with `gen_pool_hash.py`'s permutation imported, and `step1.json`'s fold).
- [ ] **Step 2: Run** R-ffi `--test pool_vectors`. Expected red: `unknown subcommand proofs`.
- [ ] **Step 3: Implement** the stage and `pqz_kat.py --pool`.
- [ ] **Step 4: Run** the binary `proofs` then `--check` at the three sets (as Task 18's command), `pqz_kat.py --check --pool <set>` at three sets, R-ffi `--test pool_vectors`. Expected: rc 0, PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=20`): `v-proofs-ctx-zero` (statement built with `ctx = 0`) killed by `pqz_kat.py --check`; `v-skip-cheat-row` (one cheat not written) killed by a count assertion in `cheats_refused` (one row per `Cheat` variant, the refusal-only rows counted apart); `v-select-c1-ragequit` (op 12's row taken as `A0C1L0U1`) killed by `proof_rows_follow_selection` (per op, set and matrix, the proof-carrying row has the largest statement and, among equal lengths, the most constraints by the circuits' actual row counts; Codex W-15). Gate: R-ffi, R-lint, `pqz_kat.py --check` (whole file, existing rows unchanged).
- [ ] **Step 6: Commit** `pqz-pool L0 T20: statements, proofs, max_proof_len, self-test pairs, cheat and forced rows`.

### Task 21: The op-13 digest and `POOL_SELFTEST`

**Files:** Modify `pqz-core/ffi/src/selftest.rs`, `pqz-core/ffi/build.rs` (embed the two self-test proofs from `selftest.json`'s source rows, no copy, plan D9), `pqz-core/params/sets/gen_set.py`; regenerated `PqzSet.sol`, `PqzSetIds.cs`

**Interfaces:**
- Produces: `pub fn pool_digest() -> Word` = `keccak256(pool_kat ‖ PQZH_POOL_ID_MDS ‖ PQZH_POOL_ID_P2 ‖ u8(mds_valid) ‖ u8(mds_invalid) ‖ u8(p2_valid) ‖ u8(p2_invalid))`, PQP-51's order (Codex L0 R-10, controller call 123), `pool_kat = keccak256(P_mds(0, 1, …, 15) ‖ P_p2(0, 1, …, 15))` (16 `be8` words each), computed once per process (`OnceLock`); at a set without a pool, the zero word. `PqzSet.POOL_SELFTEST` and `PqzSetIds.PoolSelftest` from `selftest.json`.

- [ ] **Step 1: Write the failing test** in `ffi/tests/ffi.rs`: `pool_selftest_vector` (`pool_digest()` equals `selftest.json`'s digest; the four results `1, 0, 1, 0`); `pool_selftest_invalid_flips_amount` (the invalid statement differs only in its last byte, still canonical); `pool_selftest_sources_load` (at every set with a pool, `build.rs`'s loader reads both source rows' proof bytes from `selftest.json`'s source rows before the digest is computed; a source row carrying only a `keccak256` is a named build error, `SelftestRowWithoutBytes`, and its control the stored row loads; Codex V-7); `pool_selftest_binds_ids` (controller call 123: `selftest.json`'s preimage row equals PQP-51's concatenation, and the digest recomputed with one byte of `PQZH_POOL_ID_MDS`, then of `PQZH_POOL_ID_P2`, changed differs from the pinned one). `gen_set.py`'s `selfcheck()`: `pool_selftest_from_vectors`.
- [ ] **Step 2: Run** R-ffi `selftest`. Expected red: `cannot find function pool_digest`.
- [ ] **Step 3: Implement**; `pqz-pool-vectors proofs` writes `selftest.json`'s digest field and its preimage (hex) from `pool_digest()`'s formula; `gen_set.py --all` reads it.
- [ ] **Step 4: Run** `pqz-pool-vectors proofs` at each pool set (it rewrites `selftest.json`'s digest and preimage from the stored source pairs; the proof rows of Task 20 unchanged, `--check`), then `python3 -I pqz-core/params/sets/gen_set.py --all`, then R-ffi and R-gen (Codex AB-6). Expected: PASS; `SET_DIGEST` moves again.
- [ ] **Step 5: Mutants** (`POOL_TASK=21`): `st-order-p2-first` killed by `pool_selftest_vector`; `st-drop-ids` (the two ids left out of the preimage) killed by `pool_selftest_binds_ids`. Gate: R-ffi, R-gen, the PQZ forge matrix at four sets (PqzSet changed; pins old → new), plugin `run-tests.sh` with `PQZ_TEST_FILTER=Name~Provisional_schedule` at each set.
- [ ] **Step 6: Commit** `pqz-pool L0 T21: the pool self-test digest and POOL_SELFTEST per set`.

---

## Part B — L1, verification

### Task 22: The precompile path: ops 8–14 in `verify_input`

**Files:** Modify `pqz-core/ffi/src/lib.rs` (`decode`, `verify_input`, `precompile`), `pqz-core/stmt/src/lib.rs` (`decode_input` routes ops 8–14 to `decode_pool`); Test `pqz-core/ffi/tests/pool_precompile.rs`

**Interfaces:**
- Consumes: Task 16 (`pool::verify`), Task 21 (`pool_digest`).
- Produces: `precompile(input)` for ops 8–12 and 14: before any cryptography, in this order (PQP-50): the `opTag` belongs to the op, the `proofSystemId` is a pool id this set implements, the length is one of that `(op, opTag)`'s, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH` (outer tier); then `pool::verify` (inner tier `max_proof_len`). Op 13: input exactly `u8(13) ‖ be32(0)` → `pool_digest()`, anything else `…00` at the same price. Ops 1–7 refuse a pool id; ops 8–12, 14 every other id. Output `…01` / `…00`, never a revert on cryptographic failure.

- [ ] **Step 1: Write the failing tests** (each with its positive control first): `pool_valid_rows` (every positive row of `stmts.json` with its proof → `…01`); dispatch negatives of PQP-119: `op_byte_changed`, `other_matrix_pool_id`, `pool_op_under_pqzh_id`, `pool_op_under_pqzl_id`, `op3_under_each_pool_id`, `forced_circuit_refused`, `shared_length_pairs_positive`; pre-check negatives: `tag_of_other_op`, `wrong_length`, `word_not_below_q`, `proof_empty`, `proof_over_max_pqzh` (it asserts the refusal is the outer pre-check's own, the decode step's existing `Reject::ProofLength`, not only `…00`, which the inner tier would give too; Fable FP-4); op 13: `selftest_exact_input` (`[13, 0, 0, 0, 0]` → the digest; `[13, 0, 0, 0, 1]` and a sixth byte → `…00`); `n2816_pool_ops_zero` (at `n2816-kmax65536`, ops 8–14 → `…00`); every `negatives.json` byte mutation → `…00`.
- [ ] **Step 2: Run** R-ffi `--test pool_precompile`. Expected red: `assertion left == right failed` on `pool_valid_rows` (ops 8–14 answer `…00` today).
- [ ] **Step 3: Implement** the routing and op 13.
- [ ] **Step 4: Run** R-ffi `--test pool_precompile` at four sets; R-ffi (whole crate, existing tests unchanged). Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=22`): `pc-skip-outer-max` killed by `proof_over_max_pqzh`; `pc-op1-accepts-pool-id` (the one guard that refuses a pool id for ops 1–7 dropped, so op 3 passes it too) killed by `op3_under_each_pool_id`; `pc-op13-prefix-only` (op 13 accepts trailing bytes) killed by `selftest_exact_input`. Gate: R-ffi, R-stmt, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L1 T22: precompile ops 8-14 and op 13 (verify_input)`.

### Task 23: `pqz-offchain`: the same dispatch, the pool rows as its test

**Files:** Modify `pqz-core/ffi/offchain/src/lib.rs`; Create `pqz-core/ffi/offchain/tests/pool.rs`

**Interfaces:**
- Produces: `verify_offchain(input)` routes ops 8–12, 14 to `pqz_ffi::pool::verify` with the same pre-checks (the pool ids are not `OFFCHAIN`-only: identical acceptance to the precompile); `pub fn pool_selftest_digest() -> Word` (re-export of `pool_digest`, for callers' start-up compare with `PqzSet.POOL_SELFTEST`, PQP-52).

- [ ] **Step 1: Write the failing test** `offchain/tests/pool.rs`: `same_answers_as_precompile` (every positive and every negative of Task 22's list: `verify_offchain(x) == (precompile(x) == …01)`); `selftest_digest_exposed`.
- [ ] **Step 2: Run** `CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/ffi/offchain/Cargo.toml --release --offline -j2 --test pool`. Expected red: `assertion failed: same_answers_as_precompile` (pool rows `Ok(false)` today).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same at three sets (`--features set-<set>` as the crate forwards). Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=23`): `oc-no-op14` (the off-chain route leaves op 14 out) killed by `same_answers_as_precompile` on op 14's positive rows (it replaces `oc-own-dispatch`, whose answers never differed: Task 7's verifier checks the length first itself; Fable FP-4). Gate: that test, R-lint (`ffi/offchain`).
- [ ] **Step 6: Commit** `pqz-pool L1 T23: pqz-offchain pool verify over the one dispatch`.

### Task 24: The rows export, the C header, wasm32

**Files:** Modify `pqz-core/ffi/src/lib.rs` (`#[no_mangle] extern "C" fn pqz_pool_rows(out: *mut u8, cap: usize) -> isize`, rows as `u8 op ‖ id(32) ‖ be32 len`), `pqz-core/ffi/pqz_ffi.h`, `pqz-core/ffi/run.sh` (symbol scan list, wasm32 replay of the pool rows, native = wasm32 digest of the pool rows), `pqz-core/ffi/vectors/replay_wasm.mjs`

- [ ] **Step 1: Write the failing test** in `ffi/tests/ffi.rs`: `pool_rows_c_abi` (the C call returns `rows()` byte for byte; `cap` too small → `-needed`); the C smoke test calls the new symbol.
- [ ] **Step 2: Run** R-ffi `pool_rows_c_abi`. Expected red: `cannot find function pqz_pool_rows`.
- [ ] **Step 3: Implement**; update the symbol scan's expected list and the wasm replay.
- [ ] **Step 4: Run** `CAPPED_MEM=3G scripts/capped pqz-core/ffi/run.sh t24` at `n2304-kmax4096` (it runs tests, symbol scans, the C smoke test, wasm32 builds and the digest diff). Expected: every part `rc=0`, digest diff empty.
- [ ] **Step 5: Mutants** (`POOL_TASK=24`): `abi-len-le` (length written little-endian) killed by `pool_rows_c_abi`. Gate: `ffi/run.sh`, R-lint.
- [ ] **Step 6: Commit** `pqz-pool L1 T24: pqz_pool_rows export; pool rows in the wasm32 replay`.

### Task 25: A fuzz target per op 8–14

**Files:** Create `pqz-core/fuzz/targets/pool_op{8,9,10,11,12,13,14}.c`; Modify `pqz-core/fuzz/src/lib.rs`, `pqz-core/fuzz/seeds.py` (seeds from the pool rows), `pqz-core/fuzz/build.sh`

- [ ] **Step 1: Write the failing check**: add the seven target names to `build.sh`'s and `run.sh`'s lists first.
- [ ] **Step 2: Run** `CAPPED_MEM=3G scripts/capped pqz-core/fuzz/run.sh 10`. Expected red: the build fails naming the missing `targets/pool_op8.c`.
- [ ] **Step 3: Implement** the targets on the precompile entry (as `precompile.c`), each fixing its op byte; seeds: every positive statement with its proof and each named mutation.
- [ ] **Step 4: Run** the same, 10 s per target. Expected: no crash, no leak, every target's seed corpus loads.
- [ ] **Step 5: Mutants:** none (a harness; its check is the gate's `fuzz` step). Gate: the fuzz run above.
- [ ] **Step 6: Commit** `pqz-pool L1 T25: fuzz targets for ops 8-14`.

### Task 26: The gate scripts and CI

**Files:** Modify `pqz-core/gate.sh`, `pqz-core/ffi/vectors/run.sh`, `.github/workflows/ci.yml` (job `pqz`, its header's command list), `.github/workflows/pqz-gate.yml` (if its step list names the pool checks)

**Interfaces:** the steps PQP-111 adds: `gen_pool_hash.py --check` before `gen_set.py --check`; the pool rows of the `vectors` step (`pqz-pool-vectors --check`, `pqz_kat.py --check --pool`); the offchain pool test; the fuzz targets of Task 25; the plugin's start-up id check through `run-tests.sh` stays in the plugin's own CI job. No relation count moves: the `fnv` step's 16 relations are the PQZL bench relations (Fable FP-5).

- [ ] **Step 1: Write the failing check**: `sh -n pqz-core/gate.sh` passes; run the gate's `vectors` step alone (`PQZ_SET=n2304-kmax4096 scripts/capped pqz-core/ffi/vectors/run.sh t26`). Expected red: the run prints no `pqz-pool-vectors --check`, `pqz_kat.py --check --pool` or pool wasm-replay result line; the check asserts their presence first (Fable FP-5).
- [ ] **Step 2: Implement** the steps; `actionlint` through `scripts/format.sh --check lint`.
- [ ] **Step 3: Run** `ffi/vectors/run.sh t26` and `CAPPED_MEM=3G scripts/capped pqz-core/fuzz/run.sh 10`. Expected: PASS.
- [ ] **Step 4: Walk the rest of the plan** (Tasks 27–30) and pull forward every edit to a full-gate path or a file a gate step reads; none is expected (Task 27 is C#, Tasks 29–30 the calibration).
- [ ] **Step 5: Commit** `pqz-pool L1 T26: gate steps for the pool ops`. **The core tree is final from here.**

### Task 27: The Nethermind plugin: pool rows, op 13, start-up checks

**Files:** Modify `pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs` (`PqzSchedule.PoolSelftestGas` (`long?`), pool rows keyed `(op, id, stmtLen)`), `PqzPrecompile.cs` (op 13 answers only when the schedule in force holds every row of `pqz_pool_rows`, else `…00`), `PqzPlugin.cs` / `SelfTest.cs` (start-up), `Native.cs` (`pqz_pool_rows`); regenerated `PqzSetIds.cs`; Test `Nethermind.Pqz.Test/SpecTests.cs`, `PqzPrecompileTests.cs`

**Interfaces:** start-up (PQP-51), each a `PQZ-REFUSE`: a schedule, current or later, holding any pool row or `poolSelftestGas` without the complete row set; a schedule later than one holding the pool rows that does not hold them too (R2-X-1); at a set without a pool (`HAS_POOL` false, `PoolIdMds` empty) a schedule holding `poolSelftestGas` or a pool row; a pool-op row whose id is not a pool id or a non-pool-op row with a pool id (review X-16); the op-13 answer ≠ `PqzSetIds.PoolSelftest` (skipped when `HAS_POOL` is false, R2-P-3), beside the existing `SelfTest.ExpectedHash` compare. `CheckIds` accepts `PoolIdMds` / `PoolIdP2`.

- [ ] **Step 1: Write the failing tests** (positive control first): `Complete_pool_schedule_starts`; `Partial_pool_rows_refused`; `PoolSelftestGas_without_rows_refused`; `Later_schedule_dropping_pool_rows_refused`; `Pool_row_with_pqzh_id_refused`; `Op13_zero_with_incomplete_schedule`; `Op13_digest_with_complete_schedule`; `No_pool_set_refuses_pool_rows` (run at `n2816-kmax65536`); `Pool_selftest_mismatch_refused` (a test-hooks library whose digest differs).
- [ ] **Step 2: Run** `CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh` (`PQZ_SET` default; the script's docker has `--memory 4g`) with `PQZ_TEST_FILTER=Name~Pool`. Expected red: the build error `'PqzSchedule' does not contain a definition for 'PoolSelftestGas'`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the filtered suite at the four sets (`PQZ_SET`, `PQZ_FFI_DIR`, `PQZ_HOOKS_DIR`, `PQZ_CORPUS` per the script's header), then the whole suite at `n2304-kmax4096`. Expected: PASS.
- [ ] **Step 5: Mutants** (`POOL_TASK=27`, through the C# mutant pattern of `research/code-review-2026-11-15/plugin_mutants.py` on `mutant_guard`): `pl-later-not-checked` killed by `Later_schedule_dropping_pool_rows_refused`; `pl-op13-always` killed by `Op13_zero_with_incomplete_schedule`. Gate: `run-tests.sh` as above, `scripts/format.sh --check cs`.
- [ ] **Step 6: Commit** `pqz-pool L1 T27: plugin pool rows, op 13 gating and start-up checks`.

### Task 28: The full gate on the final core tree; library pins

**Files:** Create `runs/<date>-pqz-gate-n2048-kmax1024,n2304-kmax4096,n2560-kmax16384,n2816-kmax65536-summary.txt`; Modify `pqz-core/nethermind/Nethermind.Pqz/SelfTest.cs` (`ExpectedLibrarySha256` per set, with the run's note)

- [ ] **Step 1:** Ask the owner to run `pqz-gate.yml` on the branch's head (push to `pqz-gate/pool-l0-l1` or a manual dispatch, the owner's word; agents do not push). Fallback, if the owner says so: `PQZ_SET=<set> scripts/capped pqz-core/gate.sh pool-l0-l1` per set, one at a time (read `runs/gate/last` first).
- [ ] **Step 2:** Record its table and URL in the summary file (`step | commit | rc | counts`). A red step is a finding: fixed after, with its own commit; the gate is not re-run for a fix outside the gate paths.
- [ ] **Step 3:** Pins: `pqz-core/nethermind/ffi-hashes.sh` at the four sets (docker with `--memory`, the script's own cap), two builds each equal; write the four `ExpectedLibrarySha256` values with the commit and toolchain in `SelfTest.cs`'s note; run `PQZ_EXPECT_PINNED=1 CAPPED_MEM=3G scripts/capped pqz-core/nethermind/run-tests.sh` at each set.
- [ ] **Step 4: Commit** `pqz-pool L1 T28: full gate summary on the final core tree; library pins`.

### Task 29: The calibration's inputs, untimed

**Files:** Modify `pqz-core/nethermind/Calibrate/Program.cs` (pool rows: one row per `(op, id, stmtLen)` at the dearest variant sharing it, PQP-53's four op-9 pairs, ragequit and `NOTE-IN` `C0` / `C1`; `poolSelftestGas`; per row the verifier's peak memory beside the time, review U-2), `pqz-core/nethermind/corpus.py` (the pool positives and adversarial inputs from `smartcontracts/vectors/pqz-pool/<set>/`); Create `pqz-core/nethermind/pool_ceilings.py`, `pqz-core/nethermind/test_pool_ceilings.py`, `pqz-core/nethermind/pool-ceilings.json` (generated)

- [ ] **Step 1: Write the failing test** `test_pool_ceilings.py`: `design_set_figures` (at `n2304-kmax4096` the public withdraw ≈ 7.13 M, with association ≈ 6.88 M, `R_NOTE_IN` ≈ 6.73 M, the merged form ≈ 6.2 M, each within 0.5 % of the spec's [computed] figures; they come from the spike's measured inputs, and the key chain's ≈ 1.0–1.6 KB of proof lowers each by ≈ 0.02–0.03 M, inside that margin); `larger_set_lower` (R2-P-4: the `n2560-kmax16384` ceiling of each relation ≤ the design set's); `missing_input_is_error`.
- [ ] **Step 2: Run** `python3 -I pqz-core/nethermind/test_pool_ceilings.py`. Expected red: `ModuleNotFoundError: pool_ceilings`.
- [ ] **Step 3: Implement** the ceilings (controller call 14) and the `Calibrate` rows; `Calibrate` gains `--dry` for the pool rows (every input decoded and verified once, no clock read, no price written).
- [ ] **Step 4: Run** the ceilings test; build the calib image (`build-image.sh` with `CALIB=1`, its docker `--memory`) and `Calibrate run … --ops 8,9,10,11,12,13,14 --dry` inside it. Expected: every pool row listed once, every input verifies to its expected answer, rc 0. No time figure is printed.
- [ ] **Step 5: Commit** `pqz-pool L1 T29: pool rows of the calibration and the ceilings, untimed`.

### Task 30: The calibration — **owner runs it; no agent runs timing**

L1's exit gate (PQP-53). L2 is not built before it passes.

- [ ] **Step 1 (owner):** on a quiet host, `scripts/capped pqz-core/nethermind/calibrate.sh pqz3 --ops 8,9,10,11,12,13,14` per set with a pool, and the prover's peak memory per relation on wasm32 (PQP-52; the browser proves pool relations only once that figure fits its budget, review X-13).
- [ ] **Step 2 (controller, after the run):** add the priced rows and `poolSelftestGas` as a new schedule in `chain/engine-pqz.json` (the existing rows unchanged); check every price against `pool-ceilings.json`. **Above a ceiling:** the merged form moves to two-step (PQP-3); the public withdraw, step A and `R_NOTE_IN` have no fallback, so the build stops and the numbers go to the owner before L2.
- [ ] **Step 3:** `run-tests.sh` at the four sets with the new schedule; commit `pqz-pool L1 T30: calibrated pool prices (owner's run <date>)` with the run file's summary.

---

## Execution notes

- Order: Tasks 1 → 21 (L0), then 22 → 27 (L1); Task 28's full gate after Task 26 (core tree final) runs beside Task 27; Task 29 after 28; Task 30 is the owner's.
- Review: the L0 and L1 code each takes a `scaas-review` round (one area per layer touched, a cross-layer, a cryptography and an
  adversarial area, ARCH-POS-22), looped until no P0 – P2 is open; then the release's AI audit round (ARCH-POS-14). Until then
  everything here is **UNAUDITED**.
