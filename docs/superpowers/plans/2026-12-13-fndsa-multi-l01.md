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
- Heavy commands through `scripts/capped`, foreground. **No timing run by an agent**: Tasks 17 and 23 are the owner's.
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

- [x] **Step 1 (owner):** on a quiet host, `scripts/capped pqz-core/nethermind/calibrate.sh <label>` with Task 14's
  selector for the new rows, in the calib image that `CALIB=1 build-image.sh <label>` built at Task 14's commit or
  later, on the corpus inside it.
- [x] **Step 2 (controller):** add the rows as a new schedule by Task 14's path; a `t_k` over the row limit goes to
  the owner.
- [x] **Step 3:** `run-tests.sh` at the four sets with the new schedule; commit the summary.

## Part C — revision 2026-12-15: 1,024 signers, and the list of member keys

Owner 2026-12-15. The rules: the spec's §7, §8 items 5 to 7, §9 items 16 to 21, §11;
[the revision table](../../contracts/pq-zero-knowledge.md#fndsa-multi-1024);
[CTR-UA-0077](../../decisions/CTR-UA-0077.md). As everywhere in this plan, a task states properties and tests, and
the builder chooses names and types after the neighbouring code. The Global constraints hold.

**Fix round 2026-12-15** (the review of the revision; the spec's §11, last paragraph). Changed below: Task 18 (the
key pool, the `count` = 513 negative), Task 19 (the corpus test, what closes in Task 20), Task 20 (the placeholder
refusal, the installed-schedule test), Task 21 (the holder generation, the key once after every call, the copy's
frame, the gas at depth, regular plus state per call), Task 23 (the stop at or above 8,000,000, the test against
the pass files).

**Fix round 2, 2026-12-15** (the re-review; the spec's §11, last paragraph). Changed below: Task 19 (the long
input's independence), Task 20 (no throwaway statement: the placeholder refused by every writer and at start-up,
schedule 2 out of the installed file, the fixture; the `count` guard's own input; the lengths that were the failed
call; `patch-chainspec.py --check` in the local run), Task 21 (the gas by layout, what is and is not measured, a
call that does not fit), Task 22 (the tools' self-checks), Task 23 (the install of schedule 2, the three stops, the
choice of the highest pass on made-up passes).

**Fix round 3, 2026-12-15** (the second re-review, eight P3 rows; the spec's §11, last paragraph). Changed below:
Task 20 (the lengths with `op` = 1 and 548,245 B; the red on the Task 19 tree is a priced call; `add-schedule.py`
takes eight rows before its refusal is shown red; the two shell runners; `Calibrate` writes no schedule at or above
8,000,000; the CI change selector), Task 21 (three replacements in one page; the one-page floor), Task 23 (the
stops before any file, the two bounds on made-up passes, the pass files in the change selector).

**Two streams, side by side.** Tasks 18 → 19 → 20 (the core, the vectors, the export and the plugin) touch
`pqz-core/` and `smartcontracts/vectors/`. Task 21 (the list) touches `smartcontracts/evm/` only and reads the
vector file: it starts on the N = 64 row and takes the N = 513 row when Task 19 has committed it. No file is shared.

**Group ends.** Group A ends at Task 20, the last task that edits the source of the core, the export or the plugin.
Group B ends at Task 21. Task 22 is the run of both group ends.

### Task 18: The cap in the core (L0)

**Required properties** (the revision table, rows CTR-PQZ-0045, 0047, 0051).
- `count` 1 to 1,024 verifies and proves; 1,025 is `BAD_COUNT` (control: 1,024); 0 stays `BAD_COUNT`.
- `MAX_BODY` is the figure the committed test derives over `k` = 3 to 10, with both ends of every `k` equal.
  Expected 68,604; a different figure is reported with the test's line per N, and the spec follows the test.
- The length bounds at the new figures: `hi(1,024)` and `lo(1,024)` are accepted lengths, `hi(1,024) + 1` is
  `PROOF_TOO_LONG` and `lo(1,024) − 1` is `BAD_LENGTH`; at `count` = 512 the old `hi(512)` + 166 is accepted and
  + 167 is `BAD_LENGTH`. "Accepted" is the length check only: an input in the 166 B band is still refused, with
  the refusal its content gives (`BAD_KEY`, `BAD_FRAME` or `REJECTED`; the revision table's `hi(count)` row).
- **The fixture key pool reaches 1,024 keys** (it holds 520, `tests/common/mod.rs`) before Step 1 records its red:
  with the range extended and the pool as it is, the derivation test stops on the pool and not on `MAX_BODY`,
  which is not the red this task wants.
- **The negative that names the cap moves here, with the cap.** The committed `count` = 513 row is 67,734 B, below
  `lo(513)` = 480,744: once the cap is 1,024 it answers `BAD_LENGTH`, and the generator's own assertion and the
  crate reader's pin of that row fail. So this task replaces it by `count` = 1,025, one change from its control,
  `BAD_COUNT`, in the generator, the vector file and the crate's reader (native and wasm32). The readers above
  the crate take it in Tasks 19 and 20.
- **The Akita setup of `2^10` serves every N of `k` = 10** (Task 6's property): N = 513, one N inside and 1,024,
  each against a setup built for that N alone. Red: **stop** and report.
- A verdict does not depend on earlier calls across `k` = 9 and 10: N = 512 → 1,024 → 512 and N = 513 → 1 → 513 in
  one process give the verdicts of cold processes.
- **Nothing at `k` ≤ 9 moves:** every committed vector row verifies, and `--check` regenerates every proof byte
  for byte, before any vector is added. The one difference of the vector file is the negative above, and the
  commit names it: every other row is byte-identical.
- The inventory of Task 2 holds at `k` = 10: the panic placed in `exact_threshold` does not fire in prove and
  verify at N = 513 and 1,024; the README's rows that say "`k` = 3 to 9" and "1 to 512" are re-read against the
  source and moved. A floating-point or clock read on the verdict path that `k` = 10 reaches: **stop**.
- Peak resident memory of verify and of prove at N = 1,024 is recorded beside the N = 512 figures (`backends.sh
  peak`; not a timing).

- [ ] **Step 1: Red.** The pool enlarged first. Then the tests above at the new figures on the tree as it is:
  `count` = 513 is `BAD_COUNT`; the derivation test with its range at 3 to 10 fails on `MAX_BODY` (68,438 against
  the derived figure).
- [ ] **Step 2: Implement.** **Step 3: Run** the crate's tests and the gate step's parts that read the crate.
- [ ] **Step 4: Mutants:** the cap left at 512; the cap at 1,023; the cap at 1,025; `MAX_BODY` left at 68,438;
  the derivation's range left at `k` ≤ 9 (the test must fail, not pass on the old figure); the limit computed from
  512; the `count` = 1,025 negative made its control.
- [ ] **Step 5: Commit**, with `MAX_BODY` and the limit old → new.

### Task 19: Vectors and the corpus at `k` = 10

**Required properties** (row CTR-PQZ-0054).
- One more known answer, N = 513, by the same generator, with the fields of the other rows. The four rows that
  exist, the negatives that do not name the cap, and the prover rows are byte-identical before and after.
- The negative `count` = 1,025 (Task 18) in the readers above the crate: `pqz-ffi` pins its status and its word
  (the C interface gives no diagnostic); the plugin's reading, a miss with no library call, closes in Task 20.
- Every reader takes the new row: the crate, the `pqz-ffi` tests, the wasm32 run with and without `simd128`, and
  the forge test that puts the row's 513 signatures through `Falcon.verify`. If that forge test does not fit the
  machine's caps, report its figures; do not thin the row. The plugin takes the row in Task 20, when its cap
  rises: here its reading of the row is written and red, marked, and closed there.
- The back-end run gives one word and one regenerated proof for the new row on every back-end it covers.
- The calibration corpus holds `k` = 3 to 10: for `k` = 10, 32 valid inputs at N = 1,024 and one with a long
  encoding (`long.bin`); the inputs of `k` = 3 to 9 are byte-identical to those of the generator before the change.
  Generated, never committed. **All 33 inputs of a `k` are independent:** no key, message or salt of one is in
  another, `long.bin` included. The corpus test (`tests/corpus.rs`, ignored by default, its range at `k` ≤ 9)
  checks the first 32 only today, so a `long.bin` that repeats one of them passes; it is extended to the 33 and to
  `k` = 10 and run by name on the generated corpus; the seven directories `k` = 3 to 9 are compared byte for byte
  with those of the generator before the change.
- The fuzz target takes the new row as a seed and its length limit covers `hi(1,024)`.
- The committed vector file's size, old → new, is in the summary.

- [ ] **Step 1: Readers first, red** (no N = 513 row). **Step 2: Implement. Step 3: Run** the crate's tests,
  `--check`, the back-end and wasm32 runs, the corpus test by name, the one forge directory at the default set, a
  short fuzz run.
- [ ] **Step 4: Mutants:** the new row's proof changed by a bit; its expected word flipped; a `k` = 10 corpus
  input written again as another of the 32; the longest ordinary input written again as `long.bin` (the corpus
  test kills both, the second only by the check of the 33); the corpus generator stopping at `k` = 9 (Task 20's
  `Calibrate` refusal kills it: mark it and close it there).
- [ ] **Step 5: Commit.**

### Task 20: The export, the plugin, the schedule and the tools — **end of group A**

**Required properties** (rows CTR-PQZ-0051, 0052, 0053; spec §9 items 16, 20, 21). The plugin's readings that
Task 19 left red (the N = 513 row, the `count` = 1,025 negative) close here.
- The library exports the new limit; the header's constants equal the crate's. Over a non-zero buffer the
  `count` = 1,024 input of `hi(1,024) + 1` bytes is status 1 and leaves 32 zero bytes (control: `hi(1,024)` bytes
  is status 0); with a bad argument it is status 2 and writes nothing.
- The plugin: `count` = 1,024 with `hi(1,024)` bytes is priced at `row[10]` plus the length term and reaches the
  library; `hi(1,024) + 1` bytes is a failed call with no library call, whatever `op` and `count` say; `count` =
  1,025 within the limit is a miss; at `count` = 1,023, `hi(1,023) + 1` bytes is a miss with the word `…00`. Gas
  still reads `op`, `count` and the length only: the equal-gas tests of Task 13 hold on the new row.
- **The `count` check alone.** The negative of Task 18 is 67,734 B, below `lo(1,025)`: a plugin without its
  `count` check still answers it with a miss, on the length. So one more plugin input: the `count` = 1,024 input
  of 1,028,154 B with only `count` changed to 1,025. Its length is inside the limit and inside the bounds the
  formulas give `count` = 1,025, so only the `count` check refuses it: a miss at the smallest row and the length
  term, with no library call. Control: the unchanged input reaches the library. The Rust vector stays as it is.
- **The lengths that were the failed call** (spec §8 item 6), each with `op` = 1 and `count` = 512: 548,244 B,
  548,245 B (the first byte the old limit refused) and 548,410 B are priced at `row[9]` and reach the library;
  548,411 B and 1,028,154 B are misses with no library call; 1,028,155 B is the failed call. Control on `op`: the
  548,245 B input with only `op` changed to 3 is a miss at the smallest row, with no library call.
  Two earlier trees, kept apart. Before Task 18 the limit is 548,244 and every longer input is the failed call.
  On the Task 19 tree the library already exports 1,028,154 (Task 18) and the plugin's `hi(512)` is that export
  [repo: `FnDsaMultiPrecompile.Hi`], so 548,245 B to 1,028,154 B are all priced at `row[9]` and reach the library.
- **Eight rows or none.** A schedule with the seven rows `k` = 3 to 9 refuses the start, as does one without
  `k` = 10, with a duplicate `k`, or with `k` = 11. Keep and no rise cover `row[10]` like every row
  (`PQ_PRICE_RAISED fndsaMulti[k=10]`). `chain/add-schedule.py` gives the same verdict on the same list.
- `Calibrate` measures `k` = 3 to 10 and refuses a corpus that lacks `k` = 10 or holds fewer than 33 inputs for
  it; its output holds the eight rows and the self-test price. **It writes no schedule file for a pass whose
  `row[10]` is at or above 8,000,000** (spec §9 item 21): the stop that holds a `t_k` above 60 ms, with the same
  exit and the table kept in the text output. Tested on made-up times, no clock read: `t_ecMul` 0.016 ms and
  `t_10` 21.332 ms give exactly 8,000,000 and no file; `t_10` 21.329 ms gives 7,999,000 and the file.
- **The installed file holds no `fndsaMulti` key until Task 23** (spec §9 item 21). A seven-row schedule is now
  refused, and no `k` = 10 row is calibrated yet, so schedule 2 leaves `chain/engine-pqz.json`: the file is
  byte-identical to the one before Task 17 Step 2 installed the schedule (the parent of `14d8ebf72`), two
  schedules. The seven calibrated rows and the self-test price stay in Task 17's combined file under `runs/`. The
  summary, `chain/RUNBOOK.md` and the README say that no installed schedule holds `FNDSA_MULTI` until Task 23.
- **The test of the installed schedule** (`Installed_schedule_activates_fndsa_multi`, today on the installed
  three schedules): the installed file has two schedules and neither `fndsaMulti` nor `fndsaMultiSelftestGas` in
  any. What the test checks today (a first activation; every other key the preceding schedule's; keep and no rise;
  no precompile before the activation and one from it; `OP_SELFTEST`'s price; the self-test price the smallest
  row) it checks on a fixture: the installed list and, after it, a schedule with the seven rows and the self-test
  price read from Task 17's combined file and `row[10]` at 7,999,999. The fixture is built in the test project
  and loaded directly; no chainspec tool writes it.
- **The placeholder is refused wherever a chainspec is written or started** (spec §9 item 21): `fndsaMulti[k=10]`
  at 8,000,000, in any schedule of the list, with `PQ_PLACEHOLDER_ROW fndsaMulti[k=10]`. No flag or statement
  lifts it; the chain id and the reset mode do not change it.
  - *The writers:* `chain/add-schedule.py`, `chain/patch-chainspec.py` and
    `smartcontracts/evm/script/onchain/copygen.py` refuse the chainspec they read and the result they would
    write; the output file is then absent, or byte-identical to what it was. Cases, each beside its control at
    7,999,999, which passes: an append without a reset to a chainspec of chain id 22779 that already holds the
    mark (add-schedule); a calibration file whose `k` = 10 row is the mark (add-schedule); a first activation on
    a chain id that is neither 22779 nor 22777 (patch-chainspec); `--testnet-reset` on 22779 (patch-chainspec); the
    mark in a schedule that is not the last; a copy's genesis that holds it (copygen). The three give one verdict
    on one list.
  - *The two shell runners that write a genesis themselves* (spec §9 item 21). `chain/copy.sh init` refuses a
    source that holds the mark, by the same name, before it writes either genesis file. Its genesis step is
    tested alone (no container, no key tool): a marked source leaves neither file; the control at 7,999,999
    writes both; from the committed fixture the two files are byte-identical before and after this task. The
    on-chain runner (`mldsa_on_copy.sh init`) writes no genesis itself: the block period and the chain id it asks
    for are part of copygen's one checked write, and for one input the genesis is byte-identical to the one
    copygen and the runner's edit gave before this task. Its refusal is copygen's: a copy's genesis that holds
    the mark, with a period and a chain id asked for, is refused and left byte-identical (control 7,999,999).
    The dated scripts under `runs/` are records and are not changed.
  - *The start:* the plugin's start-up check that holds keep and no rise refuses the same lists by the same name
    (the direct load: a chainspec no tool wrote). Control: 7,999,999 starts. Parsing a schedule does not refuse
    the mark, so a test can load a fixture that holds it.
  - Each chain tool's `--check` holds its cases; copygen's are a self-check or a test that CI runs with the chain
    scripts' self-checks. `chain/RUNBOOK.md`'s roll-out steps name the refusal.
- **CI selects the new checks** (`.github/ci_changes.py`; a `runs/` path it does not list selects no job).
  copygen's check runs in the `pqz` job's step of the chain scripts' self-checks, so
  `smartcontracts/evm/script/onchain/copygen.py` is an input of that job. Task 17's combined file, which the test
  of the installed schedule reads, is listed for the `nethermind-plugin` job. The selector's own tests hold each
  path alone: a change of copygen only selects `pqz`; a change of the combined file only selects
  `nethermind-plugin`. Red first: neither does today.
- The `OP_SELFTEST` word is unchanged, in the library and in the plugin's constant.
- The four `ExpectedLibrarySha256` move, old → new in the commit, each reproduced by `ffi-hashes.sh`; the node
  image builds and passes its start-up self-test (Task 13b's properties, rerun).

- [ ] **Step 1: Red.** The tests above on the Task 19 tree, its library built: the plugin prices no `k` = 10; an
  eight-row schedule is refused; with `op` = 1 and `count` = 512, 548,411 B and 1,028,154 B are **priced at
  `row[9]` and reach the library** where a miss is expected (the run records the price and the library call it
  saw; a failed call there is not this red); `patch-chainspec.py`, copygen and `copy.sh init` write a list that
  holds the mark.
  `add-schedule.py` cannot show that red yet: it refuses every eight-row file, the mark and its control alike,
  by its seven-row rule and before it writes [repo: `multi_refusal`]. So, in this order: its red is the 7,999,999
  control refused; it takes eight rows; then, with no refusal of the mark yet, the marked calibration file and
  the append to a marked chainspec are both written and both controls pass, which is the red of the refusal;
  then the refusal.
- [ ] **Step 2: Implement.** **Step 3: Run** `ffi/run.sh` and `run-tests.sh` at the default set
  (`dotnet build-server shutdown` after each capped run); `add-schedule.py --check`; `patch-chainspec.py --check`;
  copygen's check; the test of `copy.sh init`'s genesis step; the change selector's tests;
  `check-provisional-ids.py`.
- [ ] **Step 4: Mutants,** each in the plugin and, where the tool holds the same rule, in the tool: the cap left
  at 512; the largest `k` left at 9; a seven-row schedule accepted; a schedule without `k` = 10 accepted; `k`
  computed so that 513 to 1,024 falls on `row[9]`; the miss rule applied before the limit at `hi(1,024) + 1`;
  `hi` computed from 512; `Calibrate` accepting a corpus without `k` = 10; no rise skipped for `k` = 10; the
  `count` check dropped and nothing else (the 1,028,154 B input kills it; the 67,734 B negative does not, and the
  run says so); the limit left at 548,244 for the miss rule; the placeholder refusal dropped, in each of the three
  tools and in the start-up check; the refusal reading the last schedule only; the refusal reading the result but
  not the chainspec given; the refusal skipped under `--testnet-reset`; the refusal kept for chain id 22779 only;
  the installed-file assertion accepting a `fndsaMulti` key; the refusal dropped in `copy.sh init`; the `op` read
  dropped from the row (the `op` = 3 control kills it); `Calibrate`'s stop at "above" where the rule says "at or
  above" (the 8,000,000 case kills it); copygen, then the combined file, taken out of the change selector. The
  mutants of Tasks 11 and 13 that sit on the old boundary are rerun at the new one.
- [ ] **Step 5: Commit,** with the limit, the four hashes and the installed file's sha256 old → new.

### Task 21: The list of member keys — **end of group B**

A library under `smartcontracts/evm/src/ua/` and a test harness under `test/`. It is linked into no deployed
contract in this round: L2 links it into `UARegistry` and adds the entry points.

**Required properties** ([CTR-UA-0077](../../decisions/CTR-UA-0077.md)).
- **The tie to the registry.** A join takes a group id, a member index and a member UA, as named typed parameters,
  and never an address. The entry written is the `keyPtr` of that UA's record. Refused by name, each with its
  control beside it: a UA that is not registered; a UA of another kind (`fndsa1024`, `mldsa65`, an `msig`); an
  index of 1,024 or more; an index already taken; a key blob already in the list at another index.
- **The record is read where it is held** (CTR-UA-0077 item 2; CTR-UA-0070). A member whose `fndsa512` record an
  earlier generation holds joins and is replaced like a local one, and the entry is the holder's `keyPtr`: the
  registry's one walk, then the record at the holder; no walk of the library's own, no parameter that names a
  generation. Tested on a line of two generations and on the deepest line (the list in generation 16, the record
  in generation 1), each built from the registry's own code so that the predecessors answer as deployed. A UA that
  no generation holds is refused by name; so is a UA whose holder's record is of another kind.
- **A key is in the list once, after every call** (item 4). Refused by name, each with its control, and with
  nothing written by the refused call (every page address and the length as before, no account created): a
  replacement whose blob is at another index; two entries of one call with the same blob, in one page and in two
  pages; a join of a blob that an earlier entry of the same call wrote; a call whose last entry is the one
  refused.
- **A change touches its pages only.** After a join, a leave or a replace, the address of every page the change
  did not touch is the one before; every other entry reads as before; a leave makes the entry vacant and no index
  moves. No key blob is written by any call (the count of created accounts is the count of pages written).
- **A page is at most 128 entries**, and a call that sets entries in several pages writes each once.
- **The keys of a use.** For a bitmap, the bytes copied are the selected members' 897-byte keys in ascending
  member index, with nothing between them, written at the place the caller names inside its own memory region.
  The copy is an `internal` function of the library, compiled into the code that calls it, so "its own memory
  region" is the caller's frame: the harness builds the whole precompile input in one region and no key crosses a
  call (CTR-UA-0077 items 5 and 7; the form of `UARegistryCoreLib`'s `internal` helpers). The changes of the list
  are the library's `external` functions. A selected vacant entry, and a bit at or above the list's length, refuse by name. For the N = 64 and the N = 513
  vector rows, a list of the row's keys gives the row's `keys` byte for byte with the full bitmap; with a bitmap
  that has gaps it gives the keys of the set bits in order.
- **The registry does not change:** the runtime and init bytecode of every contract under `src/` built before
  this task is byte-identical after it; the storage-layout pins, the typehash pins and the selector audit pass
  unchanged. No new `mtx*` entry exists, so `typed.rs` and `guard.rs` get no row; the task checks that and says so.
- **Gas: what is measured, and what is not.** Measured under the repository's `isolate` setting and pinned: the
  list's part of one use, and the membership changes. **Not measured here: the precompile call and a whole
  transaction.** Forge has no `FNDSA_MULTI`, so the harness stops where the input is built. The row is Task 23's;
  the length term and the calldata are their formulas; the 50,000 for the transaction's base and the call stays
  the spec's guess until L2 measures one use as a transaction on a chain with the precompile (spec §7).
- **One use, the list's part:** the copy of the keys for the full bitmap at N = 512 and N = 1,024, as the gas
  above the memory expansion of the input (the region is expanded before the measured span, and the expansion is
  reported beside it); the read of the pages.
- **A membership change, by layout** (spec §7: the pages a call touches bound it, its count of entries does not).
  Per call the regular gas and the state gas apart, and their sum (EIP-8037: a transaction fits only if the sum
  fits the block). The measured state gas of every call below equals `Σ (121 + 20·n_p) · 1,530` over the distinct
  pages it touches plus 97,920 a slot written for the first time, and the test asserts it.
  - *Contiguous:* one join into a list of 8; 128 joins into one page, with the page's pointer slot fresh and not
    fresh, and with the length's first write; a full list of 1,024 built in eight calls; two leaves in one page.
  - *In a full list of 1,024:* one replacement (the old blob still there); three replacements inside one page
    (one blob, 4,101,930 by the formula) beside three at the indexes 0, 128 and 256 (12,305,790); eight, one in
    each page; a call of two entries on the two sides of a page boundary. A join into a full list is refused (the
    index is taken); every join above goes to a vacant entry.
  - *At both depths:* every layout that reads a record, with the records local and at the deepest line (the list
    in generation 16, the records in generation 1); the cost of the walk a member, cold and after the line's
    addresses are warm.
- **A call that does not fit writes nothing, and the library holds no limit.** The library holds no gas figure,
  no block limit and no cap on the pages of a call: the block gas limit is the chain's. A call of each layout,
  given less gas than it was measured to need, reverts whole: every page address and the length as before, no
  account created. The split is the caller's, by the formula; who computes it is L2's. **One page is the floor
  of a split:** the one-entry replacement in a full page, given less gas than it needs, reverts whole like the
  others, and no smaller call changes that page.
- **Reported with the numbers, for each layout and depth:** the one-page floor (regular gas, state gas and their
  sum for one replacement in a full page; a block gas limit below the sum cannot change that page); the largest
  call (pages touched, entries) whose
  regular gas fits 2^24, and the largest whose regular plus state gas fits 12 M (an example block limit, not a
  rule), each beside the limit it was held to.
- Each figure beside the spec's §7 estimate, old → new, and §7's table and CTR-UA-0077's table take the measured
  ones. Reported with the numbers and not fixed here: a copy at N = 1,024 above 3.6 M (the estimate is 3,417,088);
  the list's part of one use (the copy and the pages) above the estimate by more than the 1.30 M left at the
  row's ceiling; a full-page join above 2^24 of regular gas in either case.
- **Size:** the library's runtime gets its row in `size-baseline/` with the reason; the size gate passes.

- [ ] **Step 1: Write the failing tests,** the harness holding the registry's record layout so that a record and
  its key blob are the registry's own, and standing in a registry line where the registry would (its predecessor
  handed to the library the way `UARegistry` hands it to its other libraries); one test per refusal with its
  control. **Step 2: Red** (no library).
- [ ] **Step 3: Implement. Step 4: Run** the library's tests, then its forge directory at the default set.
- [ ] **Step 5: Mutants** through `scripts/mutant_guard.py`: the kind check dropped; the pointer of another
  registered UA's record taken instead of the named UA's (no parameter carries an address, so the mutant sits on
  the lookup); the record read in the list's generation only (a member held earlier refused or given a zero
  entry); the kind taken from the local record and the pointer from the holder's; the duplicate scan skipped; the
  scan over the stored list only, not the entries of the same call; the scan skipped for a replacement; a refused
  call that leaves a page written; the scan stopping one entry early; a leave that
  moves the last entry into the gap; a page of 129 entries; a touched page written twice in one call; the copy starting at code offset 0 (the `STOP` byte
  enters `keys`); the copy of 896 bytes; the bitmap read in descending order; a vacant selected entry skipped
  instead of refused; an untouched page rewritten.
- [ ] **Step 6: Commit,** with the gas pins and the size row.

### Task 22: The group ends

Run once, after Tasks 20 and 21, on one tree; one `step | commit | rc | counts` summary in `runs/`.

- [ ] **Group A (the core, the export, the plugin):** the gate step `fndsa-multi` (its five parts); the per-set
  `ffi` step and `run-tests.sh` at the **four sets**; `add-schedule.py --check`, `patch-chainspec.py --check` and
  copygen's check; the vectors' `--check`; the one forge directory that reads the vectors, at the default set;
  `format.sh --check` over every language touched; every pin moved, old → new: `MAX_BODY`, the limit, the four
  library hashes, the installed file's sha256.
- [ ] **Group B (a contract change that is not PQZ):** every forge directory at the default set, then
  `script/pqz/at-set.sh others sensitive` and `script/pqz/at-set.sh others modules`, both without an outer
  `capped`; the size gate; the gas pins of Task 21.
- [ ] **Commit** the summary.

### Task 23: The calibration of `row[10]` — **needs the owner's timing window; no agent starts a timing run**

- [x] **Step 1 (the owner's window; other heavy work stopped):** the calibration image built by `CALIB=1
  build-image.sh <label>` at Task 20's commit or later, on the corpus inside it; `calibrate.sh <label>` with the
  selector for the `fndsaMulti` rows, **three passes**.
- [x] **Step 2 (controller):** every row `k` = 3 to 10 is the highest gas of the three passes (spec §9 item 15),
  and `fndsaMultiSelftestGas` the smallest of the eight. **Owner ruling 2026-12-16** (spec §9 item 16's Change,
  `owner: yes`): all eight rows come from this task's passes; this step said the rows `k` = 3 to 9 stay as Task 17
  calibrated them. Recorded from the pass files: `t_10` (p50, p99), the cold first call at `k` = 10 and the peak
  memory; each row's old (Task 17) and new figure.
  **Stop, install nothing and go to the owner with the numbers** if `t_10` is above 60 ms; if `row[10]` is at or
  above 8,000,000 (the placeholder's figure, spec §9 item 21); or if `row[10]` is below the smallest of the other
  seven new rows `k` = 3 to 9 (equal passes): the self-test price is the smallest row. (This stop compared with
  2,347,000, Task 17's smallest row, before the ruling.)
  **The first two stops come before any schedule file:** they are `Calibrate`'s own (Task 20). Such a pass leaves
  its text output and no schedule file, so a pass without its file is the stop, read first, before the three
  passes are compared; the numbers for the owner are in the text output.
- [x] **Step 3:** install schedule 2 in `chain/engine-pqz.json` by the path of Task 17 Step 2, from an eight-row
  file built from this task's three committed pass files (per `k` the highest gas, the self-test price the
  smallest row; the owner's ruling of 2026-12-16). Schedules 0 and 1 are byte-identical; schedule 2 is schedule 1
  with exactly the two keys added, at the timestamp the tool sets. The test of the installed schedule reads the
  installed file again and its fixture case goes: every row `k` = 3 to 10 equals the highest gas of this task's
  three committed pass files, and the self-test price is the smallest row. Red first: the test changed, the file
  still at two schedules.
  **The choice of the highest pass is tested on made-up passes.** The three real passes may tie after the rounding
  to the thousand, and then the lowest, the first and the highest pass are one figure. So the selection the test
  uses is run on three made-up pass files whose `row[10]` differ, the highest in the second, and on a tie control
  (three equal figures give that figure). **The two bounds, on made-up passes too:** a highest `row[10]` one step
  (1,000) below the smallest of the other seven rows installs nothing and one equal to it installs; a highest pass
  of 8,000,000 installs nothing and 7,999,000 installs; a missing pass file installs nothing. Mutants: `row[10]`
  one step off the highest, on the installed file; the lowest pass taken, the first, the last (the made-up passes
  kill each; the run says whether the real ones could); the figure 8,000,000 given as `row[10]` (the tool refuses;
  control 7,999,999); the lower stop dropped; the lower stop refusing equality; a missing pass file skipped.
  **CI selects the test** (`.github/ci_changes.py`, as in Task 20): the three pass files and the eight-row file
  are listed for the `nethermind-plugin` job, each held alone by the selector's own tests. Red first: a change of
  one pass file only selects no job.
- [x] **Step 4:** `run-tests.sh` at the four sets under the installed schedule; the spec's §7 table gets the
  measured row and the totals that follow from it; commit the pass files, the eight-row file and the summary,
  with the installed file's sha256 old → new. The roll-out on a kept chain (spec §10 item 16) is after this step
  and is the owner's.

### Task 24: The full gate on the final core tree

- [ ] After the last of Tasks 18 to 20 and 23 that edits a file the gate reads (the crate, `ffi/src`, the vectors,
  the plugin, the installed schedule): ask for the `pqz-gate.yml` run on that commit (the push is the owner's
  word). It is a post-check and blocks nothing. Record its table and URL in
  `runs/<date>-pqz-gate-<sets>-summary.txt`. A run on an earlier tree is a scout.

### Task 25: Reviews, the docs, the round's end

- [ ] **Review:** `scaas-review` on the revision by a fresh Fable agent (areas: core, precompile, contracts,
  cross-layer, cryptography, adversarial), then Codex; each P0 to P2 verified by a fresh agent before its fix
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); loop until none is open.
- [ ] **Docs when built:** the figures of the revision table move into CTR-PQZ-0045 to 0055 and into the build
  record of §9.8, each old → new, and the table goes; the crate's README and the Change lines of the decision
  entries get their status; CTR-UA-0077's status says what Task 21 built. `python3 scripts/docs_check.py check`
  and `paths`, `scripts/decisions_split.py --check`.
- [ ] **The round's end:** the full CI run dispatched on the branch (`ci-full`), with the job `fndsa-multi-arm64`;
  the whole-list mutant sweep on CI; one longer run of the fuzz target.

## Execution notes

- Order: 1 → 2 (may stop) → 3 → 10 (L0), then 11 → 13, 13b, 14 (L1), the full gate beside 15, then 16; 17 is the
  owner's.
- Tasks 3, 5 and 9 are long runs: one `capped` slot each, progress lines, resumable.
- Part C (revision 2026-12-15): 18 → 19 → 20 beside 21; then 22; 23 when the owner gives the window; 24 after
  it; 25 last. Task 21 needs one `capped` slot of its own for forge.
- What this plan does not do: the registry kind and its entry points (Part C builds only the library of member
  keys, linked into no contract), node or SDK code, Falcon-1024, other families.
