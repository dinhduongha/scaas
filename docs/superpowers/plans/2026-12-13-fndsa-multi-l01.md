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
| `pqz-core/fndsa-multi/` | the crate: decode, verify, `prove` (feature), the vectors generator, tests, README |
| `pqz-core/ffi/` | the export (feature), the header, `tests/`, `run.sh` |
| `pqz-core/nethermind/Nethermind.Pqz/`, `Nethermind.Pqz.Test/`, `Calibrate/` | the precompile, the schedule keys, the start-up check, tests, calibration rows |
| `smartcontracts/vectors/fndsa-multi/` | known answers and negatives |
| `smartcontracts/evm/test/ua/` | one forge test: the vector signatures through `Falcon.verify` |
| `pqz-core/gate.sh`, `.github/workflows/ci.yml`, `pqz-core/fuzz/` | the step `fndsa-multi`, the `pqz` job, one fuzz target |

## Part 0 — the checks that can stop the build

### Task 1: Vendor Aerie and Akita

**Required properties.**
- `scripts/vendor.sh install core` writes both packages at the spec's commits; `check core` passes; a changed byte in
  either directory fails `check`.
- With no patch file present the installed tree id equals the pristine tree id recorded in `VENDORED.md`.
- The crates.io and git dependencies that the Aerie crates resolve to in our lock equal Aerie's `Cargo.lock` at the
  pin, version for version.
- Every licence in that graph passes the repository's `cargo deny` policy.

- [ ] **Step 1: Red.** `scripts/vendor.sh check core` before the rows exist: the two directories are unknown.
- [ ] **Step 2: Implement** the rows and the two `VENDORED.md` files; add the exception under
  [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (reason: the pinned Aerie lock; ends with the next pin).
- [ ] **Step 3: Tests.** `install` then `check`; flip one byte in a copy and expect `check` to fail (control: the
  untouched copy passes); a script compares the two lock files and prints every difference; `cargo deny check licenses`.
- [ ] **Step 4: Commit.**

### Task 2: Inventory of the verify path

**Required properties (of the report, in `pqz-core/fndsa-multi/README.md`).** For the verifier crates as the node
will build them (no `parallel`, no prover): every use of floating point, of the clock, of threads, of `unsafe`, of
run-time CPU detection and of an allocation sized by input, each with file and line and one of: "not on the verdict
path" (and why), or "on the verdict path".

- [ ] **Step 1:** build the pristine verifier for the host and for `wasm32-unknown-unknown`. Expected red on wasm32:
  the 32-bit overflow in `akita-params`. Record the error.
- [ ] **Step 2:** write the inventory. Floating point: build with `clippy::float_arithmetic` denied on the verifier
  crates and list what it reports.
- [ ] **Step 3: Decide.** Floating point or the clock on the verdict path: **stop**, report. Otherwise continue.
- [ ] **Step 4: Commit** the README section.

## Part A — L0, the core

### Task 3: The control: upstream's suite on the pristine pin

- [ ] **Step 1:** run Aerie's own `cargo test --workspace --locked --profile ci` on the unpatched vendored tree
  through `scripts/capped`. Expected: pass. Record the test count per crate in `runs/` (summary only).

### Task 4: The round-3 patch

**Required properties** (CTR-PQZ-0046).
- At each of the three framing sites the absorbed bytes are exactly `salt ‖ message`.
- The public-record digest is byte-identical to upstream's for the same keys, salts and messages.
- The transcript root and the per-record magic are the spec's; the degree byte and wire version are unchanged.
- The Akita patch changes one constant's type and no value.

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

**Required properties.** Upstream's tests pass on the patched tree with only two kinds of edit, both in patch files:
the honest fixtures come from `falcon-rs` round-3, and the tests that assert the FN-DSA framing itself assert the
round-3 one. The count of edited tests is recorded. No adversarial test is weakened or removed.

- [ ] **Step 1: Red.** Upstream's suite on the Task 4 tree: the fixture-based tests fail. Record which.
- [ ] **Step 2: Implement** the fixture patch.
- [ ] **Step 3: Run** the suite. Expected: the Task 3 count, pass. A test that cannot be kept goes to the report with
  its reason; it is not deleted silently.
- [ ] **Step 4: Commit.**

### Task 6: `verify`, the bounds and the named refusals

**Required properties** (CTR-PQZ-0045, 0047, 0051, 0052).
- For the input layout of CTR-PQZ-0052 it returns valid or exactly one named refusal; it never panics on any byte
  string (fuzzed) and never allocates by an unchecked length.
- It accepts only the per-record frame with the spec's magic, version 1, degree byte 9, a record count equal to
  `count`, and no trailing byte.
- `MAX_BODY` is derived from the wire grammar and tested: the largest body the decoder can accept for `k ≤ 9` is at
  most `MAX_BODY`, and a body one byte longer is refused before decoding.
- The verifier setup for each `k` is built once; a verdict is the same with a cold and a warm setup.

- [ ] **Step 1: Write the failing tests:** one per refusal with its control; the size bound; cold against warm.
- [ ] **Step 2: Run.** Expected red: no crate yet.
- [ ] **Step 3: Implement.** Move the spec's `MAX_BODY` estimate to the derived figure, in the spec too.
- [ ] **Step 4: Run.** Expected: pass.
- [ ] **Step 5: Mutants:** the count comparison skipped; the common-salt frame accepted; a key coefficient bound
  `≤ q`; the message applied to all records but the last; the keys sliced one byte off; a refusal turned into
  valid; the trailing-byte check skipped.
- [ ] **Step 6: Commit.**

### Task 7: `prove`

**Required properties** (CTR-PQZ-0050).
- It refuses, naming the first index, any record whose signature `Falcon.verify` of `FnDsa.sol` would refuse, and
  takes every one it would accept: the same verdict as `falcon-rs` round-3 on valid signatures, on the edge
  encodings of the spec's negatives table and on signatures valid only under FN-DSA framing.
- Every proof it returns passes Task 6's `verify`; it returns nothing otherwise.
- It is off in the node's build.

- [ ] **Step 1: Write the failing tests;** **Step 2: red;** **Step 3: implement;** **Step 4: pass.**
- [ ] **Step 5: Mutants:** the pre-check skipped; the pre-check on FN-DSA framing; the self-verify skipped (with a
  fault injected into the proof bytes under a test hook).
- [ ] **Step 6: Commit.**

### Task 8: Vectors and negatives

**Required properties** (CTR-PQZ-0054).
- One generator writes every row; `--check` regenerates what is deterministic and compares bytes, and verifies the
  rest. Step 1 establishes whether proving is deterministic for fixed inputs; if it is, the proofs are compared too.
- Every negative row differs from its control by one change and produces its named refusal in every reader.
- The row "a proof made by the unpatched pin" is made once from the pristine tree by a script kept in the crate.

- [ ] **Step 1:** prove the same input twice; record whether the bytes are equal.
- [ ] **Step 2: Write the readers first** (crate test; the forge test `test/ua/` reading each row's signatures
  through `Falcon.verify`). Expected red: no rows.
- [ ] **Step 3: Implement** the generator; write the rows.
- [ ] **Step 4: Run** the crate tests, `--check`, and the one forge directory at the default set.
- [ ] **Step 5: Mutants:** each negative's change removed from the generator (the row becomes its control: the
  reader must fail); one expected word flipped.
- [ ] **Step 6: Commit.**

### Task 9: One verdict on every back-end and target

**Required properties** (CTR-PQZ-0051, 0050). Every vector row gives the same word and the same refusal with the
scalar, AVX2 and (under qemu-user) NEON back-ends, and in `wasm32-unknown-unknown` with `simd128` under Node; the
wasm32 prover's proof of the N = 8 row verifies natively. Peak memory of verify and prove at N = 1, 64 and 512 is
recorded (not a timing).

- [ ] **Step 1: Red:** the wasm32 run fails at the clock read if Task 2 found it reachable; fix by patch file.
- [ ] **Step 2: Implement** the runner (progress lines, full output to a git-ignored log).
- [ ] **Step 3: Run;** record the summary in `runs/`.
- [ ] **Step 4: Commit.**

### Task 10: The gate step, CI and fuzzing

- [ ] **Step 1:** add the step `fndsa-multi` to `pqz-core/gate.sh` (set-independent, once per run, resumable like
  the others) and to CI's `pqz` job; the header of `ci.yml` lists its commands.
- [ ] **Step 2:** add the fuzz target over edited valid inputs through `verify`; a short local run under `capped`.
- [ ] **Step 3: Control:** break one vector byte locally and see the step go red; restore.
- [ ] **Step 4: Commit.**

## Part B — L1, verification

### Task 11: The `pqz-ffi` export

**Required properties** (CTR-PQZ-0051).
- The statuses of the spec's table, the same numbers as `pqz_precompile`'s; never unwinds; a caught panic is
  status 3 with the word `…00`; an input over the exported limit is status 1.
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
other than the single byte gives `…00`; flipping either compiled-in verdict changes the digest.

- [ ] Steps: failing test, red, implement, pass; mutants: the invalid vector not run; the cache returning a stale
  value after a forced failure (test hook). Commit.

### Task 13: The plugin precompile

**Required properties** (CTR-PQZ-0052, 0053).
- The address is the spec's; the precompile is absent before the first schedule that carries its prices.
- Gas is a function of the input bytes only and equals the spec's formula; an input with no row, or failing a cheap
  check, costs the smallest row and makes no library call (counted, as `PqzPrecompile.FfiCalls`).
- The schedule keys are parsed strictly: seven rows and the self-test price, or none; an unknown key, a missing row,
  a duplicate `k` refuse the start.
- At start-up the plugin compares the self-test word with its constant: `PQZ-REFUSE` on a mismatch.
- The status mapping, the fault boundary and the exit watchdog are `PqzPrecompile`'s own code path, not a copy.

- [ ] **Step 1: Write the failing tests** in `Nethermind.Pqz.Test` (vectors, every negative row's word, the gas
  formula at each `k`, the miss, the strict parsing cases, the start-up refusal); **Step 2: red;** **Step 3:
  implement;** **Step 4:** `run-tests.sh` at the four sets; `dotnet build-server shutdown` after each capped run.
- [ ] **Step 5: Mutants:** the miss reaching the library; `k` computed from the proof instead of `count`; a missing
  row accepted; the start-up compare skipped.
- [ ] **Step 6: Commit.**

### Task 14: Calibration rows in `Calibrate`

**Required properties.** `Calibrate` measures `t_k` for `k` = 3 to 9 by CTR-PQZ-0011's method through the
precompile's own `Run`, on the valid rows at N = 2^k and on adversarial inputs (each negative class), plus the cold
setup per `k` and the peak memory; it writes the seven rows and the self-test price in the schedule's form.

- [ ] Implement and test with a short functional run (labelled functional; its numbers install no price). Commit.
- [ ] **After this task the core tree is final:** request the `pqz-gate.yml` run; record its table and URL in `runs/`.

### Task 15: Reviews

- [ ] `scaas-review` on L0, then L1 (areas: core, precompile, cross-layer, cryptography on CTR-PQZ-0046, adversarial),
  by a fresh Fable agent, then Codex on the cryptography; each P0 to P2 verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)); loop until none is open.

### Task 16: Docs when built

- [ ] Move CTR-PQZ-0045 to CTR-PQZ-0055 into `docs/contracts/pq-zero-knowledge.md` §9 with status **BUILT**, add the
  rows to the core L0 and L1 indexes, the `NOTICE` files, and the measured figures (old → new against the spec's
  estimates). `python3 scripts/docs_check.py check` and `paths`.

### Task 17: The calibration — **owner runs it; no agent runs timing**

L1's exit gate (CTR-PQZ-0053). L2 is not built before it.

- [ ] **Step 1 (owner):** on a quiet host, `scripts/capped pqz-core/nethermind/calibrate.sh` for the new rows.
- [ ] **Step 2 (controller):** add the rows as a new schedule; a `t_k` over the row limit goes to the owner.
- [ ] **Step 3:** `run-tests.sh` at the four sets with the new schedule; commit the summary.

## Execution notes

- Order: 1 → 2 (may stop) → 3 → 10 (L0), then 11 → 14 (L1), the full gate beside 15, then 16; 17 is the owner's.
- Tasks 3, 5 and 9 are long runs: one `capped` slot each, progress lines, resumable.
- What this plan does not do: any contract, the registry kind, node or SDK code, Falcon-1024, other families.
