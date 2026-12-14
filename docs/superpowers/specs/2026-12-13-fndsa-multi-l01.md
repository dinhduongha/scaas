# Spec: `fndsa512-multi`, L0 (the core) and L1 (verification)

2026-12-13. **Status: BUILT on branch `fndsa-multi-build` (not merged); UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The plan's Tasks 1 to 15 are built and reviewed, and Task 16
(2026-12-14) moved the rules to [pq-zero-knowledge.md §9.8](../../contracts/pq-zero-knowledge.md#fndsa-multi), where
each has its status. Not done: the calibration (Task 17, the owner's run: the prices are placeholders), the full
gate on the final core tree, CI's arm64 job. The
ruling is [CTR-UA-0076](../../decisions/CTR-UA-0076.md) (owner 2026-12-12 and 2026-12-13). Plan:
[2026-12-13-fndsa-multi-l01](../plans/2026-12-13-fndsa-multi-l01.md). Background, not normative:
[the candidates note](../../research/2026-12-12-lattice-aggregation-candidates.md) (§1.2 Aerie, the rulings) and
[pq-mpc-threshold](../../research/pq-mpc-threshold.md) §3 (the two kinds).

**What is built.** L0: one aggregate proof that N Falcon-512 signatures exist, with its prover and verifier, from
Aerie (ePrint 2026/2501) adapted to the registry's round-3 Falcon. L1: a Nethermind precompile that checks it, its
`pqz-ffi` export and its gas. **Not built here:** L2, the registry kind `fndsa512-multi` (the contract, the member
list, the bitmap and the threshold); `fndsa1024-multi`; every layer above L2; any family but EVM.

**Tags.** [pin] = read in Aerie at `49b6c212c209286c536196f53618823ffdf0e899`, paths relative to that repository;
[repo] = read in this repository; [functional] = measured by the spike under load, an indication and not a
calibration; [estimate]; [inference]. Rule ids are `CTR-PQZ-0045` to `CTR-PQZ-0055`: the plugin's precompiles and
their prices are the rules of [pq-zero-knowledge.md](../../contracts/pq-zero-knowledge.md) §9
([CTR-PQZ-0010](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0010),
[CTR-PQZ-0011](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0011)), the ML-DSA ones included; the prefix does not make
this PQZ. They were defined here until the build; since 2026-12-14 each is defined in that document (§2 to §6
below point to it) and has its entry in `docs/decisions/`.

## 0. Is `HashToPoint` inside the proved relation? (fact, from the pin)

**No. It is outside: the verifier computes each target itself from public inputs.**

- The proved relation takes the target `c_i` as a public row: `s1_i + h_i·s2_i − c_i ≡ 0 (mod q)`, the norm equality
  and the encoding bound (`specs/falcon.md:125-136`, equations 2.1 and 2.2). No hash is in it.
- The verifier derives the targets from the statement and the transported salts, never from the prover:
  `crates/aerie-falcon/src/protocol/transport.rs:193-207` builds `PublicTargets::SourceBound` from the hashed keys,
  salts and messages; the module header says "Nothing target-shaped is ever trusted from the prover" (`:9-15`).
  `crates/aerie-falcon/src/protocol/ring/targets.rs:27-29` is that form; `README.md:36-37`: "The verifier computes
  `HashToPoint` itself; hashing is not proved inside the proof"; `specs/falcon.md:979-988`.
- The framing is written at three places of one file, `crates/aerie-falcon-native/src/preprocess.rs`: the verifier's
  streamed form (`:268-277`, `salt, hpk, [0, 0], message`), the batched lanes (`:390-392`) and the scalar reference
  (`:429-434`). Prover and verifier both call these. `hpk = SHAKE256(pk, 64)` (`:30-36`).
- `hpk` has a second use that is not the framing: the transcript binds the ordered records through a digest over
  `LE64(N) ‖ (hpk_i ‖ salt_i ‖ LE64(|m_i|) ‖ m_i)*`
  (`crates/aerie-falcon/src/protocol/public_records_binding.rs:26-30`, `specs/falcon.md:142-153`). There `hpk_i`
  stands for the key: "Under collision resistance, `hpk_i` fixes the canonical key bytes" (`specs/falcon.md:982-983`).

**So the round-3 adaptation does not touch the relation, the witness tables, the commitments, the three-stage PIOP,
the projections, the Akita opening, the parameters or the wire grammar.** What it changes is in §2.

## 1. Rulings this spec follows

- Owner 2026-12-13: build `fndsa512-multi` L0 and L1 now; L2 later.
- Owner 2026-12-12: Aerie is adapted to the registry's round-3 Falcon, `HashToPoint(salt ‖ msg)` as
  `smartcontracts/evm/src/ua/FnDsa.sol`; no FN-DSA kind. One design for both degrees, Falcon-512 first. The kind is
  named after the key algorithm. It needs a precompile.
- Owner 2026-12-13, the exception to [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) (its Change of that day): on
  a chain without the `FNDSA_MULTI` precompile the contract refuses `fndsa512-multi` with a named error; members
  there use plain `fndsa512`. L2 builds it; L0 and L1 are not changed by it.
- Owner 2026-12-13, the other items of §10: the mainnet bar, the address, the calibration window, no upstream contact.
- Owner 2026-12-14, items 6 to 10 of §10, ruled during the build: exact integers for Akita's min-entropy check, the
  catalog audit's pin check, the third kind of edit to upstream's tests, NEON on CI's arm64 job, AVX-512 not tested.
- Owner 2026-12-14, items 11 and 12 of §10, ruled after the review: `pqz-ffi`'s lock at Aerie's lower versions is
  confirmed for the test chains, on conditions; the no-rise rule holds for `fndsaMulti` as written.
- [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5 (owner 2026-12-08, scope 2026-12-09): an activated PQ
  verify precompile stays in every later schedule and its price never rises. `FNDSA_MULTI` follows it as written
  (CTR-PQZ-0052, CTR-PQZ-0053).

## 2. L0: the statement and the adaptation

**The rules of §2 to §6 moved on 2026-12-14** (the plan's Task 16) to
[pq-zero-knowledge.md §9.8](../../contracts/pq-zero-knowledge.md#fndsa-multi), which is now their one place: each keeps its id, and its text there
is this spec's at the move, with its status tag and the measured figures. The tables below only point to them. A
reference "§n" inside a moved rule is written "spec §n" there and points to §0 and §7 to §10 of this page.

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0045](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0045) | The statement; where each input of the kind is bound | BUILT |
| [CTR-PQZ-0046](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0046) | The round-3 adaptation (four changes); the security statement and its argument | BUILT |

## 3. L0: proof format, parameters, prover

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0047](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0047) | Proof format and size; `MAX_BODY` | BUILT |
| [CTR-PQZ-0048](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0048) | Parameters and their source; what the source says is missing | BUILT |
| [CTR-PQZ-0049](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0049) | Vendoring: the two pins, the seven patch files, the join, the lock | BUILT |
| [CTR-PQZ-0050](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0050) | The prover, native and wasm32 | BUILT |

## 4. L1: the FFI boundary and the precompile

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0051](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0051) | The FFI boundary: statuses, determinism, bounds, the verifier setup | BUILT; the NEON row pending on CI |
| [CTR-PQZ-0052](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0052) | The precompile `FNDSA_MULTI`: address, input, the failed call, `OP_SELFTEST`, keep | BUILT |
| [CTR-PQZ-0053](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0053) | Gas: the formula, the schedule keys, keep and no rise, the calibration | BUILT; the prices SPECIFIED until the calibration |

## 5. Vectors and negatives

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0054](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0054) | Vectors, negatives, the calibration corpus | BUILT |

## 6. Gates

| Rule | Subject | Status there |
|---|---|---|
| [CTR-PQZ-0055](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0055) | The gate step, the four sets, the full gate, fuzzing, the review; the pending runs | BUILT; the full gate, the arm64 job and the calibration pending |

## 7. What L2 needs from L1, and what L2 must do itself

- **From L1:** the address and the input layout of CTR-PQZ-0052; `OP_SELFTEST` and its constant, so a verifier
  contract can refuse a chain without the precompile; calibrated `row[k]`; the vectors; the cap of 512 signers.
- **L2's own duties:** the member list, the bitmap, the threshold and the order rule of CTR-PQZ-0045; distinct
  members; member keys that passed the registry's proof of possession (a key made up for one target has no secret
  key behind it); which message the members sign, bound to the group as `bls12381-multi` binds `memberDigest`
  ([CTR-UA-0048](../../decisions/CTR-UA-0048.md)); the key reads, about 21,000 gas a member [estimate], which with
  the row and the calldata bring 512 signers to about 16.0 M of the 2^24 cap, so L2 sets its own lower cap; the
  owner's exception to ARCH-POS-0018 (§10 item 1): on a chain without the precompile the contract refuses
  `fndsa512-multi` with a named error, and builds no software path.

## 8. Tests the plan must hold (summary)

Positive control and one change at a time everywhere; mutants through `scripts/mutant_guard.py`
([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)). The plan lists them per task. The four that carry the design:

1. **Equivalence with `FnDsa.sol`** (CTR-PQZ-0045), both directions, on the vectors and on edge encodings.
2. **The framing is the registry's at all three sites** (CTR-PQZ-0046): a mutant that restores `hpk` at one site only
   must be killed, for each site.
3. **Upstream's own suite still holds:** it passes on the control tree, which is the pin with the join, the lock
   moves, the audit's pin check and Akita's integer patch and no round-3 change (the join alone leaves two failures
   of the catalog audit, §10 item 7), and on the patched tree with only three kinds of edit to its tests: the
   fixture signer, the framing expectations, and the identifiers with the digests they move (§10 item 8). The plan
   counts the tests it had to touch.
4. **Determinism of the verdict** across back-ends and targets (CTR-PQZ-0051).

## 9. Controller calls (the owner may override each)

1. `FNDSA_MULTI` is a precompile of its own in the plugin, with an `op` byte, not an op of `PQZ`. Reasons: `PQZ`'s
   input limit is a set parameter (524,288 B, which holds about 491 signers), its prices are rows per statement
   length, and its dispatch is by `proofSystemId` of a PQZ set; none of the three fits a signature check.
2. The bitmap and the threshold are L2's, not inputs of the proof or of the precompile.
3. One 32-byte message per proof, at L0 as at L1 (CTR-PQZ-0045): no message per record.
4. Per-record salts only.
5. At most 512 signers per proof at L1.
6. New transcript root and frame magic for the round-3 form.
7. One price per padded size.
8. Rule ids under `CTR-PQZ`.
9. Gas from `op`, `count` and the input length only; the keys and the frame are checked after the charge
   (CTR-PQZ-0052, CTR-PQZ-0053).
10. The Akita setup is kept per `k`; the wrapper bound to the live count is built on every call (CTR-PQZ-0051).
11. **Owner ruling 2026-12-13, not a controller call** (review row F-1 / A-2, the signer reduction): round-3 stays
    and no signer, framing or wire changes. The spec states the argument instead of citing upstream's: the claim is
    that an aggregate is as unforgeable as one `fndsa512` signature under the same signer, with App. C.6 re-run for
    the fixed-salt signer in CTR-PQZ-0046, marked as the project's own and `UNAUDITED` until a cryptography review
    checks it. Not taken: FIPS 206 framing as a new kind, and a key-bound message under round-3.
12. Calibration times valid inputs only (CTR-PQZ-0053, CTR-PQZ-0054). The input that fails only at the last check,
    which CTR-PQZ-0011 asks for, is not built: its construction did not converge in three review rounds (R2-3,
    R3-1, R4-1), and under Akita's `dev-protocol` a change to the last message is refused at the block digests
    before the last comparison. A refused input stops inside the steps of a valid input of its `count`; the cost
    of those steps follows the input and is sampled by the corpus (33 valid inputs per `k`), not bounded by proof.
13. **Not a controller call: keep and no rise for `fndsaMulti`** (review rows B-1, C-2 and W-5 of 2026-12-14). The
    build's call of 2026-12-14 not to extend the keep and no-rise rules to `fndsaMulti` contradicts
    [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5, an owner ruling, and is withdrawn: CTR-PQZ-0052 and
    CTR-PQZ-0053 state both rules, and the code follows them. The owner confirmed the no-rise rule for this key as
    written on 2026-12-14 (§10 item 12).
14. **The scope of the audit condition** (call 15-A of the review, 2026-12-14; on §10 item 11). The condition that
    `cargo audit` reports no vulnerability on `pqz-core/ffi/Cargo.lock` covers the packages that the Aerie downgrade
    or the Aerie and Akita dependencies brought. RUSTSEC-2026-0620 on `curve25519-dalek` 4.1.3, which the run
    reports there, is outside it: the package predates the branch, and the advisory's code is not reachable in any
    build on the pinned stable 1.100.1 toolchain (every shipped build and every CI default), because the AVX-512 IFMA
    backend compiles only under `cfg(nightly)`, which the package's build script sets only on a nightly `rustc`; a
    manual CI run with a nightly toolchain is not a shipped build (call 15-B, 2026-12-15, on a review finding that
    `ci.yml`'s `rust_toolchain` input can select a nightly). The calls and their reasons are a Change of
    [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (controller, `owner: no`, 2026-12-14 and 2026-12-15).
15. **The highest gas of the three calibration passes, per row** (call 17-A, 2026-12-15, owner: no). The
    schedule that activates `FNDSA_MULTI` takes, for each `k`, the highest gas over the owner's three passes of
    2026-12-15, and `fndsaMultiSelftestGas` is the smallest of those rows. The reason is no-rise
    ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5): a later schedule cannot raise a row, so a noisy
    low pass would fix an under-price for good. The combined file is
    `pqz-core/nethermind/runs/2026-12-15-calib-fndsa-multi-17-max-of-passes-1-3-engine-pqz.json`.

## 10. Owner items

**Ruled** (owner 2026-12-13, items 1 to 5; owner 2026-12-14, items 6 to 10, during the build, and items 11 and 12,
after the review; the numbers are the items' own). None is open.

1. **The exception to ARCH-POS-0018** (ruled 2026-12-13). `fndsa512-multi` has no software path. On a chain without
   the `FNDSA_MULTI` precompile the contract refuses the kind with a named error; members there use plain
   `fndsa512`. Recorded as a Change on [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md). L2 builds the refusal; L0
   and L1 are not changed by it.
2. **The mainnet bar** (ruled 2026-12-13; CTR-PQZ-0048). Aerie is a research release with open obligations of its
   own, and its soundness argument is classical: it makes no quantum random-oracle claim. Building on test chains
   needs nothing more. For mainnet: the owner's acceptance of the listed obligations (CTR-PQZ-0048), and an AI audit
   round ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)) covering the code at its commit. No production release
   upstream is required. Added 2026-12-14 (item 11): `sha2`, `zeroize` and `cc` of `pqz-core/ffi/Cargo.lock` are
   named in the bar; the bar's text is [CTR-UA-0076](../../decisions/CTR-UA-0076.md)'s.
3. **The address** (ruled 2026-12-13). `0x000000000000000000000000000000005caa0f02` is fixed (CTR-PQZ-0052).
   Controller call 1 stands.
4. **The calibration run** (ruled 2026-12-13; CTR-PQZ-0053). It is scheduled after the L1 build; the controller
   then asks the owner for the window. L2 waits for it.
5. **Upstream** (ruled 2026-12-13). The round-3 mode and the 32-bit constant stay local patches. No contact with
   Aerie or Akita.
6. **Floating point on the setup path** (ruled 2026-12-14; the plan's Task 2 stop). The inventory found Akita's
   min-entropy check in `f64` on the path of every verifier and prover setup (CTR-PQZ-0051). The check is replaced
   by exact integer arithmetic with the same accept and refuse result on the catalog's families, as a patch to the
   vendored Akita (`0001-integer-min-entropy`); upstream's float function stays as the oracle of the tests.
7. **The catalog audit and the vendored Akita** (ruled 2026-12-14; the plan's Task 3). Aerie's catalog audit test
   reads the Akita revision from a git source in the workspace lock and refuses a path source, which the join of
   CTR-PQZ-0049 makes every Akita package: two failures on the joined tree. The audit accepts the vendored Akita by
   a pin check, never by a bypass: every audited `akita-*` package is one package resolved by path, the workspace
   points it at the vendored directory, and `scripts/vendor.sh pin` passes for it (commit, sha256 and tree id of
   its row); the revision is then that commit. Any other tree fails by name. Aerie patch
   `0003-audit-vendored-akita`, with its own test.
8. **A third kind of edit to upstream's tests** (ruled 2026-12-14; the plan's Task 5). Beside the fixtures and the
   assertions on the framing, the tests that hold an identifier are edited: the root and magic literals, the magic
   of the two committed per-record fuzz seeds, and the golden and proof digests those move, each repinned old → new
   in a committed list. Tests only; no adversarial test is weakened or removed. Aerie patch `0005-round3-fixtures`.
   A controller call of the same day, not part of the ruling: the four large-batch proof pins that upstream
   ignores were each run once by hand and repinned the same way.
9. **NEON on CI** (ruled 2026-12-14; the plan's Task 9). The equivalence run on AArch64 (scalar against NEON) is
   CI's job `fndsa-multi-arm64` on an arm64 runner, with the commands of the x86-64 run; it is not run under
   qemu-user on the build machine. The NEON row is "not run" until that job is green.
10. **AVX-512 is not tested** (ruled 2026-12-14; the plan's Task 9). Upstream's run-time selection of its AVX-512
    kernels is kept: no patch disables it, and no test or mutant covers it. The risk is accepted and named in
    CTR-PQZ-0051.
11. **`pqz-ffi`'s lock at Aerie's lower versions** (ruled 2026-12-14; review row B-5). `pqz-ffi` takes the crate
    behind a feature, so its lock holds `sha2`, `zeroize`, `cc` and eight more packages at the versions of the pinned
    Aerie lock, under code the feature does not touch. Confirmed for the test chains. It ends at the next Aerie pin.
    Conditions: `cargo audit` reports no vulnerability in a package that the Aerie downgrade or the Aerie and Akita
    dependencies brought; and `sha2`, `zeroize` and `cc` are named in the mainnet bar (item 2). The rule is a Change
    of [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) (`owner: yes`); the scope of the audit condition is
    controller call 14 of §9.
12. **No rise for `fndsaMulti`** (ruled 2026-12-14). [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 5 holds
    for the key as written: per row `k` and for `fndsaMultiSelftestGas`, with the keep rule. It is not narrowed,
    although no L2 contract holds a cap for the key yet (CTR-PQZ-0052, CTR-PQZ-0053).
