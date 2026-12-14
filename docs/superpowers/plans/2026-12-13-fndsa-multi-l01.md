# `fndsa512-multi`, L0 and L1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** the aggregate proof of N Falcon-512 signatures in the registry's round-3 form (L0: prover and verifier,
native and wasm32) and its check on the chain (L1: the `FNDSA_MULTI` precompile, its `pqz-ffi` export, its gas rows).

**Spec:** [2026-12-13-fndsa-multi-l01](../specs/2026-12-13-fndsa-multi-l01.md), the authority for every rule
(CTR-PQZ-0045 to CTR-PQZ-0055); ruling [CTR-UA-0076](../../decisions/CTR-UA-0076.md). This plan states what each
interface must guarantee and how that is tested. It writes no signature: the implementer chooses names and types that
satisfy the properties, following the neighbouring code.

**Tech stack:** Rust 1.100.1 (`pqz-core/fndsa-multi`, `pqz-ffi`), C# (.NET 10, `pqz-core/nethermind`), Python 3
stdlib (vectors check, mutant runner), Node (the wasm32 run), one forge test.

## Global constraints

- Everything is **UNAUDITED**. Aerie is a research release (spec CTR-PQZ-0048).
- `vendor/` is never edited in place: changes are patch files in `<name>.local/`, applied by `scripts/vendor.sh install`.
- Heavy commands through `scripts/capped`, foreground. **No timing run by an agent**: Task 17 is the owner's.
- A negative test names the refusal it expects and has its unchanged control beside it. Mutants go through
  `scripts/mutant_guard.py`; a surviving mutant is a finding, not a note.
- A task runs its own suites and mutants. `ffi/src` changes, so the full `pqz-gate.yml` run comes once, after Task 14
  (the core tree is final there), as a post-check.
- Stop and report to the owner with numbers, never work around: a verdict that depends on floating point (Task 2);
  a `t_k` over the row limit (Task 17); a licence `cargo deny` refuses (Task 1).
- Commits by explicit path; no push.

## File structure

| Path | What |
|---|---|
| `scripts/vendor.sh`, `vendor/README.md` | two pin rows, group `core` |
| `vendor/aerie-49b6c21.VENDORED.md`, `vendor/akita-e023b6a.VENDORED.md` | source, pins, pristine tree id, the steps, licence, audit status |
| `vendor/aerie-49b6c21.local/`, `vendor/akita-e023b6a.local/` | our patch files, each with the upstream licence notice |
| `pqz-core/fndsa-multi/` | the crate: decode, verify, `prove` (feature), the vectors and calibration-corpus generator, tests, README; its `Cargo.toml` holds the wasm32 `getrandom` line |
| `pqz-core/ffi/` | the export (feature), the header, `tests/`, `run.sh` |
| `pqz-core/nethermind/Nethermind.Pqz/`, `Nethermind.Pqz.Test/`, `Calibrate/` | the precompile, the schedule keys, the start-up check, tests, calibration rows |
| `pqz-core/nethermind/Dockerfile`, `Dockerfile.dockerignore`, `ffi-hashes.sh`, `Nethermind.Pqz/SelfTest.cs` | the image's inputs and feature, the four reviewed library hashes (Task 13b) |
| `pqz-core/nethermind/build-image.sh`, `calibrate.sh`, `chain/add-schedule.py` | the corpus in the calib image, the selector for the new rows, their schedule (Task 14) |
| `smartcontracts/vectors/fndsa-multi/` | known answers and negatives |
| `smartcontracts/evm/test/ua/` | one forge test: the vector signatures through `Falcon.verify` |
| `pqz-core/gate.sh`, `.github/workflows/ci.yml`, `.github/workflows/pqz-gate.yml`, `pqz-core/fuzz/` | the step `fndsa-multi`, the `pqz` job, the vendor group `core` on the runners, one fuzz target |

## Part 0 — the checks that can stop the build

### Task 1: Vendor Aerie and Akita

**Required properties.**
- `scripts/vendor.sh install core` writes both packages at the spec's commits; `check core` passes; a changed byte in
  either directory fails `check`.
- With no patch file present the installed tree id equals the pristine tree id recorded in `VENDORED.md`.
- The crates.io and git dependencies that the Aerie crates resolve to in our lock equal Aerie's `Cargo.lock` at the
  pin, version for version, except the security releases that
  [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) takes at once (today `serde_json` 1.0.157), each listed in
  `aerie-49b6c21.VENDORED.md`. The comparison reads that list, prints the allowed differences and fails on any other.
  It is over the packages of the upstream lock; a package only our lock holds below an Aerie or Akita crate (today
  what `getrandom`'s `js` feature adds) is on a second list there, with its version and the feature that brings it,
  and one on neither list fails.
- Every licence in that graph passes the repository's `cargo deny` policy, and `cargo audit` passes on the lock.
- **The two trees are joined** (spec CTR-PQZ-0049): the Aerie patch points the workspace's Akita entries at the
  vendored Akita, and Aerie's own suite still runs `--locked`. `cargo metadata` shows no `akita-*` package with a git
  source in Aerie's workspace, nor later in any workspace that builds the crate (the gate step of Task 10 reruns
  this check and the lock comparison there).

- [ ] **Step 1: Red.** `scripts/vendor.sh check core` before the rows exist: the two directories are unknown. The
  `cargo metadata` check on the pristine Aerie tree: every `akita-*` package has a git source.
- [ ] **Step 2: Implement** the rows, the two `VENDORED.md` files and the join patch; add the exception under
  ARCH-POS-0030 (reason: the pinned Aerie lock; ends with the next pin).
- [ ] **Step 3: Tests.** `install` then `check`; flip one byte in a copy and expect `check` to fail (control: the
  untouched copy passes); the `cargo metadata` check passes on the joined tree; the lock comparison passes with the
  list and fails with the `serde_json` row taken out of it; `cargo deny check licenses`; `cargo audit` (both outside
  `capped`, under the 1 GB scope). The second list is tested where the first added package appears, on the crate's
  own lock (Task 10's rerun): green with the list, red with the `wasm-bindgen` row taken out of it.
- [ ] **Step 4: Commit.**

### Task 2: Inventory of the verify path

**Required properties (of the report, in `pqz-core/fndsa-multi/README.md`).** For the verifier crates as the node
will build them (no `parallel`, no prover): every use of floating point, of the clock, of threads, of `unsafe`, of
run-time CPU detection and of an allocation sized by input, each with file and line and one of: "not on the verdict
path" (and why), or "on the verdict path".

- [ ] **Step 1:** build the verifier of the Task 1 tree for the host and for `wasm32-unknown-unknown`. Expected red
  on wasm32, in this order: `getrandom` 0.2.17 refuses the target (`akita-algebra` turns it on); then, with its `js`
  feature turned on for wasm32 by the building crate (spec CTR-PQZ-0050; control: the host build needs no such
  line), the 32-bit overflow in `akita-params`. Record both errors. The clock reads are inventoried by a search of
  the non-test source of both trees for `std::time`, for the prover as for the verifier (spec CTR-PQZ-0050 lists
  what the search finds at the pins: Aerie's entry points, `staged!` and prover, and Akita under the prover); each
  row says which of `prove` and `verify` reaches it.
- [ ] **Step 2:** write the inventory. Floating point: build with `clippy::float_arithmetic` denied on the verifier
  crates and list what it reports.
- [ ] **Step 3: Decide.** Floating point or the clock on the verdict path: **stop**, report. Otherwise continue.
  As run: it stopped. Akita's min-entropy check ran in `f64` on the path of every verifier setup; the owner ruled
  exact integers (spec §10 item 6, CTR-PQZ-0051). The Akita patch `0001-integer-min-entropy` carries it, with tests
  that compare it with the float check on the nine catalog families and on a grid of the dispatched dimensions,
  natively and in wasm32, and its mutants.
- [ ] **Step 4: Commit** the README section.

## Part A — L0, the core

### Task 3: The control: upstream's suite on the control tree

The control tree is the pin with no round-3 change: Aerie with the join, the lock moves and the audit's pin check
(patches `0001-join-akita`, `0002-lock-arch-pos-0030`, `0003-audit-vendored-akita`), joined to Akita with its integer
patch of Task 2 (`0001-integer-min-entropy`). It is not the pristine pin: the join alone fails upstream's catalog
audit, and the owner ruled the pin check (spec §10 item 7).

- [ ] **Step 1: Red.** Run Aerie's own `cargo test --workspace --locked --profile ci` through `scripts/capped` on
  the tree as Task 1 leaves it (the join and the lock moves). Expected: the two tests of the catalog audit fail,
  because they refuse a path source for Akita (as run: 457 passed, 2 failed, 9 ignored). Stop and report.
- [ ] **Step 2: Implement** the audit patch after the owner's ruling: the vendored Akita is accepted only at its
  pin (`scripts/vendor.sh pin`), any other tree fails by name; its test holds the joined tree and an untouched copy
  (controls), a git source, another path, a copy with one byte changed, a missing copy, and a pin row naming
  another commit.
- [ ] **Step 3: Run** the suite on the control tree. Expected: pass (as run: 34 binaries, 460 passed, 0 failed,
  9 ignored, upstream's own `#[ignore]`). Record the count per binary in `runs/` (summary only).
- [ ] **Step 4: Mutants:** the pin check dropped; the commit comparison dropped; a git source taken as the vendored
  path; the workspace path not checked; the pin command reading another directory; the pin command passing on a
  mismatch.
- [ ] **Step 5: Commit.**

### Task 4: The round-3 patch

**Required properties** (CTR-PQZ-0046).
- At each of the three framing sites the absorbed bytes are exactly `salt ‖ message`.
- The public-record digest is byte-identical to upstream's for the same keys, salts and messages.
- The transcript root and the per-record magic are the spec's; the degree byte and wire version are unchanged.
- The Akita patch `0002-wasm32` changes one constant's type and no value, and, with the Aerie patch, the clock
  reads that `prove` or `verify` reaches (Task 2's inventory): none is reached on wasm32, and the proof bytes and
  verdicts of every other target are unchanged (Task 5's suite and Task 8's `--check` are the control).

- [ ] **Step 1: Write the failing tests** in `pqz-core/fndsa-multi`: the target of each site equals the target
  `falcon-rs` round-3 computes for the same salt and message, on random rows and on the existing `fndsa512` vector
  rows; the three sites agree with each other; the record digest equals a value computed on the pristine tree.
- [ ] **Step 2: Run.** Expected red: the targets differ (upstream absorbs `hpk ‖ 0x00 ‖ 0x00`); the digest test is
  the control and passes.
- [ ] **Step 3: Implement** the two patch files; `install`; update both tree pins.
- [ ] **Step 4: Run.** Expected: pass.
- [ ] **Step 5: Mutants:** `hpk` restored at the streamed site; at the batched site; at the scalar site; the salt
  dropped; the message dropped; `hpk` removed from the record digest; the magic left as upstream's. Each killed by
  a named test (the last two by Task 6's and Task 8's tests: mark them and close them there).
- [ ] **Step 6: Commit.**

### Task 5: Fixtures from the round-3 signer; upstream's suite on the patched tree

**Required properties.** Upstream's tests pass on the patched tree with only three kinds of edit, all in one patch
file and all in tests (spec CTR-PQZ-0046 item 4, §10 item 8):
- **fixtures:** the honest fixtures come from `falcon-rs` round-3;
- **framing assertions:** the tests that assert the FN-DSA framing itself assert the round-3 one;
- **identifiers:** the root and magic literals, the magic of the two committed per-record fuzz seeds, and the golden
  and proof digests those move. Every repinned digest is listed old → new in `runs/`, the four ignored large-batch
  pins included: each of those is run once by hand, alone, and repinned the same way.

The count of edited tests is recorded. No adversarial test is weakened or removed.

- [ ] **Step 1: Red.** Upstream's suite on the Task 4 tree. Record which tests fail and of which kind (as run:
  427 passed, 33 failed, 9 ignored; 24 fixture, 1 framing assertion, 8 identifier).
- [ ] **Step 2: Implement** the fixture patch.
- [ ] **Step 3: Run** the suite. Expected: the Task 3 count per binary, pass (as run: 460 / 0 / 9). A test that
  cannot be kept goes to the report with its reason; it is not deleted silently.
- [ ] **Step 4: Commit.**

### Task 6: `verify`, the bounds and the named refusals

**Required properties** (CTR-PQZ-0045, 0047, 0051, 0052).
- For the input layout of CTR-PQZ-0052 it returns valid or exactly one named refusal; it never panics on any byte
  string (fuzzed) and never allocates by an unchecked length.
- It accepts only the per-record frame with the spec's magic, version 1, degree byte 9, a record count equal to
  `count`, and no trailing byte.
- `MAX_BODY` is derived from the wire grammar and tested: the largest body the decoder can accept for `k ≤ 9` is at
  most `MAX_BODY`, and a body one byte longer is refused before decoding.
- The length bounds are the spec's `lo(count)` and `hi(count)`, of the whole input: `hi(count) + 1` and
  `lo(count) − 1` are `BAD_LENGTH`; `hi(count)` and `lo(count)` are not (the controls). The N = 64 known answer,
  longer than the bound of the proof alone, is accepted.
- **The Akita setup of `2^k` serves every N of that `k`.** Tested before anything is cached: every N for `k = 3`,
  both ends and one N inside for each other `k`, each against a setup built for that N alone. If it is red, **stop**
  and report (the fallback is a setup per N with a memory bound; it is not chosen here).
- The Akita setup is built once per `k`; the wrapper bound to the count is built on every call. A verdict does not
  depend on the calls before it: N = 1 → 8 → 1 and N = 9 → 16 → 9 in one process each give the verdicts of a cold
  process (the red case: with one wrapper kept per `k`, the second call is refused with `SetupSize`).

- [ ] **Step 1: Write the failing tests:** one per refusal with its control; the size bound; the length bounds; the
  setup of `2^k` for every N; the two sequences against cold processes.
- [ ] **Step 2: Run.** Expected red: no crate yet.
- [ ] **Step 3: Implement.** Move the spec's `MAX_BODY` estimate to the derived figure, in the spec too.
- [ ] **Step 4: Run.** Expected: pass.
- [ ] **Step 5: Mutants:** the count comparison skipped; the common-salt frame accepted; a key coefficient bound
  `≤ q`; the message applied to all records but the last; the keys sliced one byte off; a refusal turned into
  valid; the trailing-byte check skipped; the wrapper kept per `k`; the upper length bound taken as the proof's
  bound without the keys.
- [ ] **Step 6: Commit.**

### Task 7: `prove`

**Required properties** (CTR-PQZ-0050).
- It refuses, naming the first index, any record whose signature `Falcon.verify` of `FnDsa.sol` would refuse, and
  takes every one it would accept: the same verdict as `falcon-rs` round-3 on valid signatures, on the edge
  encodings of the spec's negatives table and on signatures valid only under FN-DSA framing.
- It takes one 32-byte message for all records (spec CTR-PQZ-0045): a message of 31 or of 33 bytes is refused
  (control: 32), so every statement it can prove is one Task 6's `verify` can be given.
- Every proof it returns passes Task 6's `verify`; it returns nothing otherwise.
- It is off in the node's build.

- [ ] **Step 1: Write the failing tests;** **Step 2: red;** **Step 3: implement;** **Step 4: pass.**
- [ ] **Step 5: Mutants:** the pre-check skipped; the pre-check on FN-DSA framing; the self-verify skipped (with a
  fault injected into the proof bytes under a test hook); the message length check skipped.
- [ ] **Step 6: Commit.**

### Task 8: Vectors and negatives

**Required properties** (CTR-PQZ-0054).
- One generator writes every row; `--check` regenerates what is deterministic and compares bytes, and verifies the
  rest. Step 1 establishes whether proving is deterministic for fixed inputs; if it is, the proofs are compared too.
- Every negative row differs from its control by one change and produces its named refusal in every reader.
- The row "a proof made by the unpatched pin" is made once from the pristine tree by a script kept in the crate.
- **The calibration corpus** (spec CTR-PQZ-0054; generated, never committed): for each `k` = 3 to 9, 32 valid
  inputs at N = 2^k with independent keys, messages and salts from the generator's fixed seed, and one valid input
  with a long encoding. Tests: each verifies; no two of the 32 share a key, a message or a salt; the long input's
  body is at least as long as each of the 32. No refused input is in it (spec §9 item 12).

- [ ] **Step 1:** prove the same input twice; record whether the bytes are equal.
- [ ] **Step 2: Write the readers first** (crate test; the forge test `test/ua/` reading each row's signatures
  through `Falcon.verify`). Expected red: no rows.
- [ ] **Step 3: Implement** the generator; write the rows.
- [ ] **Step 4: Run** the crate tests, `--check`, and the one forge directory at the default set.
- [ ] **Step 5: Mutants:** each negative's change removed from the generator (the row becomes its control: the
  reader must fail); one expected word flipped; one corpus input's proof changed by a bit (its verify test must fail).
- [ ] **Step 6: Commit.**

### Task 9: One verdict on every back-end and target

**Required properties** (CTR-PQZ-0051, 0050). Every vector row gives the same word and the same refusal with the
scalar and AVX2 back-ends on x86-64, with the scalar and NEON back-ends on AArch64, and in `wasm32-unknown-unknown`
with and without `simd128` under Node; the wasm32 prover's proof of the N = 8 row verifies natively. Peak memory of
verify and prove at N = 1, 64 and 512 is recorded (not a timing).
- **NEON runs on CI** (spec §10 item 9): the job `fndsa-multi-arm64` on an arm64 runner runs the commands of the
  x86-64 run; nothing runs under qemu-user. Locally the crate is only build-checked for AArch64. The summary's NEON
  row says "on CI" and holds no result until that job has run green on the branch.
- **AVX-512 is not tested** (spec §10 item 10, CTR-PQZ-0051): upstream's selection is kept, no patch, no test, no
  mutant. The summary says so in one line.
- **What the override covers.** The back-end override picks Aerie's kernels only. Akita's own run-time selection
  follows the CPU, so the x86-64 "scalar" row still runs Akita's AVX2 code; Akita's scalar path is the wasm32 run
  without `simd128`. The summary's rows say this.

- [ ] **Step 1: Red:** before the clock patch of Task 4, `verify` and then `prove` panic on wasm32 at the first
  clock read reached (record each); with it, both entry points complete. A read the inventory missed shows here as
  a panic: add it to the inventory and the patch.
- [ ] **Step 2: Implement** the runner (progress lines, full output to a git-ignored log).
- [ ] **Step 3: Run;** record the summary in `runs/`.
- [ ] **Step 4: Commit.**

### Task 10: The gate step, CI and fuzzing

- [ ] **Step 1:** add the step `fndsa-multi` to `pqz-core/gate.sh` (set-independent, once per run, resumable like
  the others) and to CI's `pqz` job; the header of `ci.yml` lists its commands. The step also reruns Task 1's lock
  comparison and `akita-*` source check on the crate's own workspace.
- [ ] **Step 2:** add the fuzz target over edited valid inputs through `verify`; a short local run under `capped`.
- [ ] **Step 3: Control:** break one vector byte locally and see the step go red; restore.
- [ ] **Step 4: Commit.**

## Part B — L1, verification

### Task 11: The `pqz-ffi` export

**Required properties** (CTR-PQZ-0051).
- The statuses of the spec's table, the same numbers as `pqz_precompile`'s; never unwinds; a caught panic is
  status 3 with the word `…00`; an input over the exported limit is status 1 with the 32 bytes zeroed, after
  the argument check and before any decoding, as `pqz_precompile` does (`pqz-core/ffi/src/lib.rs:200-206`): over a
  non-zero buffer the `count = 512` input of `hi(512) + 1` bytes is status 1 and leaves 32 zero bytes (control:
  `hi(512)` bytes is status 0); the same input with a bad argument is status 2 and writes nothing.
- The limit is exported by the library; the header's constants equal the crate's (the existing `header_matches`
  style of test).
- The four sets' libraries give the same word on the self-test vector.
- Wallet builds (`default-features = false`) do not compile the verifier in.

- [ ] **Step 1: Write the failing tests** (Rust and `tests/c_abi.c`); **Step 2: red;** **Step 3: implement;**
  **Step 4:** `ffi/run.sh` at the default set, then the per-set `ffi` step at the other three.
- [ ] **Step 5: Mutants:** status 3 mapped to 0 with `…01`; the limit check `>` made `>=`; the feature made default.
- [ ] **Step 6: Commit.**

### Task 12: `OP_SELFTEST`

**Required properties** (CTR-PQZ-0052). The digest is the spec's preimage; it is computed once per process; any input
other than the single byte gives `…00`; flipping either compiled-in verdict changes the digest. After the self-test
(N = 1) in a process, the N = 8 known answer verifies in that process (control: it verifies in a cold one).

- [ ] Steps: failing test, red, implement, pass; mutants: the invalid vector not run; the cache returning a stale
  value after a forced failure (test hook). Commit.

### Task 13: The plugin precompile

**Required properties** (CTR-PQZ-0052, 0053).
- The address is the spec's; the precompile is absent before the first schedule that carries its prices.
- Gas reads `op`, `count` and the input length, and no other byte, and equals the spec's formula. Two inputs equal
  in those three cost the same, valid or not: every `BAD_KEY`, `BAD_FRAME` and `REJECTED` row that keeps them costs
  what its control costs and reaches the library; a row that changes `count` or the length costs the formula at
  its own header and length. The plugin parses no key and no frame.
- **An input over `FNDSA_MULTI_MAX_INPUT` is a failed call** (spec CTR-PQZ-0052): no output, all the call's gas, no
  library call, whatever `op` and `count` say; the rule is applied before the miss rule. At `count = 512`:
  `hi(512)` bytes (the limit itself) is priced at `row[9]` and reaches the library; `hi(512) + 1` bytes is a failed
  call. At `count = 511`: `hi(511) + 1` bytes, within the limit, is a miss with the word `…00`.
- A miss (an input within the limit with a bad `op`, a bad `count`, or a length outside `lo(count)` to `hi(count)`)
  costs the smallest row plus the length term and makes no library call (counted, as `PqzPrecompile.FfiCalls`);
  `lo(count)` and `hi(count)` themselves are not misses (the controls).
- The schedule keys are parsed strictly: seven rows and the self-test price, or none; an unknown key, a missing row,
  a duplicate `k` refuse the start.
- **Later schedules: keep and no rise** (spec CTR-PQZ-0052, CTR-PQZ-0053;
  [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5). A schedule without `fndsaMulti` after one that carries
  it refuses the start by name (`PQ_KEY_DROPPED`); a row or the self-test price above the schedule before refuses it
  by name (`PQ_PRICE_RAISED`); a lower figure and an unchanged one start (the controls). `chain/add-schedule.py`
  gives the same verdict on the same list. Built as the fix of review row B-1 (Task 15), red first, with the mutants
  "the keep check skipped" and "the no-rise check skipped", each in the plugin and in the tool.
- At start-up the plugin compares the self-test word with its constant: `PQZ-REFUSE` on a mismatch.
- The status mapping, the fault boundary and the exit watchdog are `PqzPrecompile`'s own code path, not a copy.

- [ ] **Step 1: Write the failing tests** in `Nethermind.Pqz.Test` (vectors, every negative row's word, the gas
  formula at each `k`, equal gas for each negative row that keeps its control's `op`, `count` and length, the
  formula's value for each row that changes one, the miss on each side of both length
  bounds, the three over-limit cases above, the strict parsing cases, the start-up refusal); **Step 2: red;** **Step 3:
  implement;** **Step 4:** `run-tests.sh` at the four sets; `dotnet build-server shutdown` after each capped run.
- [ ] **Step 5: Mutants:** the miss reaching the library; `k` computed from the proof instead of `count`; a missing
  row accepted; the start-up compare skipped; a bad key priced as a miss; the upper length bound without the keys;
  the miss rule applied before the limit (`hi(512) + 1` returns `…00`).
- [ ] **Step 6: Commit.**

### Task 13b: The node image and the runners carry the new inputs

The image build is an allowlist and the library's hash is reviewed: without this task no image can be built. It
comes after the last change to the crate and to `pqz-ffi` (Tasks 8 and 12), so the hashes are final. It builds the
node image only; the calibration image holds `Calibrate` and the corpus, so Task 14 builds it.

**Required properties.**
- `Dockerfile.dockerignore` and the `COPY` lines of `Dockerfile` carry `pqz-core/fndsa-multi`, the two vendored
  trees as `scripts/vendor.sh` installed and checked them, and `smartcontracts/vectors/fndsa-multi`; `ffi-hashes.sh`
  builds from the same inputs (`vendor/` is git-ignored: it installs and checks group `core` into its copy).
- The library's build line turns the new feature on at every set, and the built library exports the new call.
- The four `ExpectedLibrarySha256` of `Nethermind.Pqz/SelfTest.cs` move, old → new in the commit, each reproduced by
  `ffi-hashes.sh`; `build-image.sh` accepts the built library and the image passes its start-up self-test.
- `pqz-gate.yml` and the `pqz` job of `ci.yml` install and check the vendor group `core` beside `kat research`, so a
  fresh runner has the path dependencies.

- [ ] **Step 1: Red.** `build-image.sh` at the default set on the Task 13 tree: the build fails on the missing path
  dependency. Record the error.
- [ ] **Step 2: Implement** the allowlist rows, the `COPY` lines, the feature, the two workflow lines.
- [ ] **Step 3: Run** `ffi-hashes.sh` at the four sets, then `build-image.sh` at the default set (Docker bypasses
  `capped`: the script's own memory cap). Set the four hashes.
- [ ] **Step 4: Control and negative.** One allowlist row taken out: the build is red; restored: green. A library
  built without the feature is refused by `build-image.sh` (its hash is not the reviewed one).
- [ ] **Step 5: Commit** with the four hashes old → new.

### Task 14: Calibration rows in `Calibrate`

**Required properties.** `Calibrate` measures `t_k` for `k` = 3 to 9 by CTR-PQZ-0011's method through the
precompile's own `Run`, on the calibration corpus of Task 8: for each `k` the 33 valid inputs at N = 2^k, the
p99 over all runs of all of them deciding `t_k` (valid inputs only, spec §9 item 12); plus the cold setup per `k`
and the peak memory. It writes the seven rows and the self-test price in the schedule's form and leaves the live rows alone. It
refuses a corpus that lacks a `k` or holds fewer than 33 inputs for one (control: the full corpus runs).
- **The calibration image is built here, after `Calibrate` changes, and holds the corpus.** `build-image.sh` with
  `CALIB=1` runs the crate's generator into the git-ignored `pqz-core/nethermind/bin/`, beside `corpus.jsonl`, and
  the allowlist and the `calib` stage carry the file. An image without the corpus is refused by
  `Calibrate` (the incomplete-corpus refusal above); which image runs is fixed by its label and the reviewed library
  hashes (Task 13b), and an older `Calibrate` writes none of the seven rows, which the schedule step below refuses.
- **A run of the new rows alone, and their schedule.** `calibrate.sh` has a selector for the `fndsaMulti` rows, as
  `--ops` is for one PQZ op: with it, `chain/engine-pqz.json` is left alone (today a run with no selector copies its
  result over that file, `calibrate.sh:16`). `chain/add-schedule.py`, which today carries PQZ rows and ML-DSA prices
  only, carries the seven rows and the self-test price into a new last schedule. Tests: every earlier schedule and
  every price the new schedule inherits are byte-identical before and after; the new schedule holds exactly the
  seven rows and the self-test price; a calibration output that lacks a row or the self-test price is refused
  (control: the full output); `chain/engine-pqz.json` has the same sha256 after a selected run.

- [ ] Implement and test with a short functional run in the calib image this task builds, on its corpus (labelled
  functional; its numbers install no price), then the schedule path on that run's output. Commit.
- [ ] **After this task the core tree is final:** request the `pqz-gate.yml` run; record its table and URL in `runs/`.

### Task 15: Reviews

- [ ] `scaas-review` on L0, then L1 (areas: core, precompile, cross-layer, cryptography on CTR-PQZ-0046, adversarial),
  by a fresh Fable agent, then Codex on the cryptography; each P0 to P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); loop until none is open.

### Task 16: Docs when built

- [x] Move CTR-PQZ-0045 to CTR-PQZ-0055 into `docs/contracts/pq-zero-knowledge.md` §9 with status **BUILT**, add the
  rows to the core L0 and L1 indexes, the `NOTICE` files, and the measured figures (old → new against the spec's
  estimates). `python3 scripts/docs_check.py check` and `paths`.

### Task 17: The calibration — **owner runs it; no agent runs timing**

L1's exit gate (CTR-PQZ-0053). L2 is not built before it.

- [ ] **Step 1 (owner):** on a quiet host, `scripts/capped pqz-core/nethermind/calibrate.sh <label>` with Task 14's
  selector for the new rows, in the calib image that `CALIB=1 build-image.sh <label>` built at Task 14's commit or
  later, on the corpus inside it.
- [ ] **Step 2 (controller):** add the rows as a new schedule by Task 14's path; a `t_k` over the row limit goes to
  the owner.
- [ ] **Step 3:** `run-tests.sh` at the four sets with the new schedule; commit the summary.

## Execution notes

- Order: 1 → 2 (may stop) → 3 → 10 (L0), then 11 → 13, 13b, 14 (L1), the full gate beside 15, then 16; 17 is the
  owner's.
- Tasks 3, 5 and 9 are long runs: one `capped` slot each, progress lines, resumable.
- What this plan does not do: any contract, the registry kind, node or SDK code, Falcon-1024, other families.
