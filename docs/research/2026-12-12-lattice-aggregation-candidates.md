> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Falcon aggregates beyond LaBRADOR: Akita, Aerie, LatticeFold+, and the levers on the LaZer / Orthus path (2026-12-12)

The owner's request (2026-12-12, question 1 kept open): research two branches and report the numbers for both.
- **A.** Other lattice proof systems (Akita, Aerie, LatticeFold+). For each: what it proves, its proof size and
  verifier cost, its code, and the on-chain cost of a Falcon-512 aggregate.
- **B.** The levers on the current LaZer / Orthus path, with the cheap ones measured, and the honest-proof rejections
  at N ≥ 512 on the LaZer path.

Every table uses N = 64, 512, 1,024 and 10,000. Where a run cannot reach an N, the note says why and gives the
figure the run would need.

Status: **research**. Nothing is decided or planned.
- This note follows [2026-12-10-aggregate-signatures-spike.md](2026-12-10-aggregate-signatures-spike.md), which
  holds the cost model (§3), Orthus (§8) and the owner's answers (§7).
- Code and raw results: [pqz-core/research/agg-sig-spike/](../../pqz-core/research/agg-sig-spike/README.md). All of
  it is **UNAUDITED** research code.
- Every run here is **functional**: the host was under other load, recorded per row. Times are an indication, not a
  calibration. No timed run was made.

## 0. Answer in brief

- **Aerie changes the answer.** Aerie (a16z, ePrint 2026/2501; MIT or Apache-2.0, Rust) aggregates real Falcon-512
  signatures over the Akita commitment scheme. Here, on an AVX2 laptop core, its verify takes milliseconds:
  6.5 / 10.1 / 12.3 / 41.3 ms at N = 64 / 512 / 1,024 / 10,000. The LaBRADOR / Orthus verifiers take seconds. Its
  proof is about 61–66 KiB, plus 40 B of salt per signature.
- **It is portable.** Aerie proved and verified real batches with NEON kernels (AArch64 under qemu, N = 64) and in
  wasm32 with SIMD128 under node (N = 64 to 10,000; verify 52–367 ms, about 8–9× native), after a one-line 32-bit
  fix in Akita (§2.2). Orthus builds for wasm32 but traps at run time.
- **Under the PQZ rule** (375,000 gas per ms), an Aerie aggregate breaks even with single Falcon-512 precompile
  verifies at about **N ≈ 130**. Measured here:
  - per signature: 53,928 / 10,013 / 6,134 / 2,295 gas at N = 64 / 512 / 1,024 / 10,000;
  - a single verify costs 28,336 gas per signature;
  - so the aggregate is 1.9× / 0.35× / 0.22× / 0.081× the price of N single verifies.
- **Under an op-count basis** (instructions retired, at the Falcon precompile's own rate), it breaks even at about
  **N ≈ 260**: 0.59× at 512, 0.34× at 1,024, 0.12× at 10,000.
- **One transaction holds about 3,500 to 8,800 signatures** (§3.3), depending on the basis and the verifier's
  speed, against 592 single verifies. With per-record salts, calldata limits it: the salts are 400 KB at
  N = 10,000. Common-salt mode removes the salts. It brings N = 10,000 under 2^24 (16.6 M gas measured here,
  11.9 M published), but rests on an extra signer assumption (§1.2).
- **LaZer / Orthus stay dominated.** The best published Orthus verify is 1.05 s at 16K on an AVX-512 core. That is
  45 to 52 times Aerie's on the same core (Aerie Table 6), at a larger proof.
  - The LaZer path rejects about 14% of honest proofs at N = 512 (4 of 28), on the portable build as well as the
    AVX2 one. So the emulation is not the cause; Dachshund is the likely place (§2.1).
  - Its other levers (§2.2) move the constant, not the order of magnitude.
- **Akita** is the commitment scheme Aerie uses, not an aggregator by itself. **LatticeFold+** has no concrete
  verifier figures and no final proof step (decider) for an on-chain verify, so there is nothing to price.
- **ML-DSA (Q5): unchanged.** None of the three proves SHAKE256, ExpandA or UseHint. Aerie computes `HashToPoint`
  in its verifier, outside the proof. LaBinius (Keccak inside Akita, ePrint 2026/2103) is the lead to follow.
- **Two blockers for SCaaS before any adoption.**
  - Aerie uses FN-DSA message framing: `HashToPoint(salt ‖ SHAKE256(pk, 64) ‖ 0x00 ‖ 0x00 ‖ msg)`. The registry's
    Falcon is round-3 `r ‖ m` framing, which Aerie does not support (§1.2).
  - Aerie calls itself a "research release" whose parameter sets have not met its own production criteria.
- **Recommendation:** if aggregation stays open, Aerie is the one candidate worth carrying further; LaZer and Orthus
  can be closed as candidates. Building a PQZ op still waits on the framing question, an audit round and the
  owner's question 1 (§4).

**Owner rulings (2026-12-12).**
- Question 1: aggregation stays an open direction; Aerie is the candidate carried forward, LaZer and Orthus are closed
  as candidates.
- Message format: Aerie is adapted to the registry's round-3 Falcon (`HashToPoint(salt ‖ msg)`, as in
  `smartcontracts/evm/src/ua/FnDsa.sol`); no FN-DSA kind is added for it.
- Not now: no build, adaptation or timing run is scheduled; the work waits for the owner's word.
- Licences: the experiment code derived from third-party sources stays in the research directory under its upstream
  licence, with the upstream header and a source line in its README: `orthus_agg.c` (Apache-2.0, from LaBRADOR's
  `aggsig.c`) and `aerie-xcheck/Cargo.lock` (MIT or Apache-2.0), so the measured figures stay reproducible.

## 1. Branch A: other lattice proof systems

### 1.1 Akita (ePrint 2026/1983)

- **What it is.** Akita is a lattice **polynomial commitment scheme** (PCS): an Ajtai-style two-tier commitment
  with folding and a sumcheck-based opening. It proves evaluations of a committed polynomial. It does not
  aggregate signatures by itself; Aerie (§1.2) is the Falcon aggregator built on it.
- **Succinctness (published).** Verify 7.5 ms at 2^22 and 32.5 ms at 2^30 coefficients (Ryzen 9950X); proofs
  58–68 KB. For comparison, Greyhound, LaBRADOR's PCS, is 1,423 ms at 2^30. Appendix F of the paper reports that
  Orthus's binding before its fix was as low as 27.4 bits [unverified: from the research summary of the PDF].
- **Code.** <https://github.com/LayerZero-Labs/akita>, pinned by Aerie at `e023b6a`. Apache-2.0 or MIT (crate
  manifests). Rust.
  - CPU back-end with AVX-512, AVX2, NEON and scalar kernels; a Metal back-end (`akita-metal`).
  - The repository also holds opt-in "binary-root" crates (`akita-labinius-*`), the LaBinius direction (§1.4).
- **Aggregate signatures.** Only through Aerie. The on-chain estimate for "Akita" is Aerie's (§3).

### 1.2 Aerie (ePrint 2026/2501; Centelles, Dao, Badakhshan, Thaler)

- **What it proves.** For each record (public key, message), the README says a signature exists that:
  - satisfies the Falcon verification equation for that key, salt and message;
  - meets the Falcon norm bound;
  - fits Falcon's canonical compressed encoding.

  The verifier gets the keys and messages and computes `HashToPoint` itself, so hashing is not proved inside the
  proof. Signatures never reach the verifier. Zero knowledge is not claimed. Falcon-512 and Falcon-1024.
- **Message framing.** Aerie supports FN-DSA framing only: `salt ‖ SHAKE256(pk, 64) ‖ 0x00 ‖ 0x00 ‖ msg`, raw
  mode, empty context, as in `fn-dsa` 0.3.0. The original `r ‖ m` framing is unsupported. The SCaaS registry's
  Falcon (`FnDsa.sol`, EIP-8052) uses round-3 `r ‖ m`. Two ways to close that gap:
  - an Aerie variant with `r ‖ m` (a transcript and spec change on their side). Because the verifier computes
    `HashToPoint` outside the proof, the change is probably local to the target computation and the wire version
    [inference];
  - an FN-DSA kind in the registry.

  Either is an owner decision.
- **Salt modes.**
  - Per-record (default): each signature has its own 40-byte salt, carried in the proof envelope.
  - Common-salt: one salt for the batch. The signer must sign at a fixed target and return the same signature when
    asked again (a cache, or randomness derived from the salt and message). No reduction to a standard lattice
    assumption is known for that signer, and Aerie ships none. For SCaaS it would also mean every signer in a batch
    signs over a salt chosen in advance by the aggregator.
- **Batch shape.** N is padded to a power of two, with a minimum of 8 rows. Proof size jumps at each power of two.
- **Succinctness (published, Falcon-512, one thread).**
  - Apple M4 Max: verify 5.5 ms at 1K and 29.0 ms at 16K.
  - Ryzen 9 9900X (AVX-512, one core), Table 6: Aerie against Orthus, verify 14.9 / 772 ms at 8K and
    23.5 / 1,049 ms at 16K. Proofs: common-salt Aerie about 65 KiB; Orthus 109.9–114.7 KiB.
  - Native Falcon verify (PQClean, M4) is 15.8 µs. Aerie's verify per signature falls to about 1.6 µs at 32K.
  - AVX-512 → AVX2 slows the verify by up to 82% (paper).
- **Code.** <https://github.com/a16z/aerie> at `49b6c21` (2026-10-16). MIT or Apache-2.0, Rust edition 2021, rust-version
  1.95; builds with 1.100.1. README status: "research release ... Neither parameter set has passed the production
  acceptance criteria". `aerie-verifier` is a separate crate with `unsafe_code = "forbid"`.
  - SIMD back-ends: AVX-512, AVX2, NEON, scalar, chosen at run time (`AERIE_SIMD_BACKEND` with feature
    `aerie-simd/backend-override`).
  - The build target matters more than the kernels. Aerie's CI builds benches with `-C target-cpu=x86-64-v3`.
- **Measured here** (`aerie_run.py`, Aerie's own `falcon` bench; Falcon-512, per-record salts, rayon 4 threads for
  proving, verify on one thread; Ryzen 5 7235HS, AVX2, no AVX-512; load about 4–5):

| N | build | prove ms | verify ms (1 thread) | verify ms (4 threads) | envelope B | peak RSS |
|---|---|---|---|---|---|---|
| 64 | x86-64-v3, AVX2 kernels | 148.6 | 6.5 | 5.1 | 63,337 | |
| 128 | x86-64-v3, AVX2 kernels | 151.3 | 6.7 | 5.3 | 66,239 | |
| 256 | x86-64-v3, AVX2 kernels | 234.1 | 8.7 | 6.0 | 73,095 | |
| 512 | x86-64-v3, AVX2 kernels | 250.6 | 10.1 | 7.0 | 83,653 | |
| 1,024 | x86-64-v3, AVX2 kernels | 280.4 | 12.3 | 8.9 | 104,253 | |
| 10,000 | x86-64-v3, AVX2 kernels | 1,633 | 41.3 | 16.2 | 466,389 | 828 MiB |
| 64 / 512 / 1,024 / 10,000 | x86-64-v3, scalar kernels | | 7.1 / 11.8 / 16.9 / 74.4 | | as above | |
| 64 / 512 / 1,024 / 10,000 | x86-64 baseline (rustc default) | | 37.4 / 100.0 / 167.3 / 1,355 | | as above | |

  - Every bench run verified, and the bench fails on a rejection.
  - The envelope holds the proof plus the N salts. Without the salts it is about 61–65 KiB at every N.
  - **Negative control** (`aerie-xcheck/`, our own small driver over Aerie's API, x86-64-v3, one thread). Each N
    proves one batch and verifies it, then verifies the same proof against a second honest batch, which must fail.
    At N = 64 / 512 / 1,024 / 10,000:
    - both checks held at every N;
    - verify 5.5 / 9.6 / 11.4 / 47.3 ms; prove 0.23 / 0.47 / 0.63 / 4.66 s on one thread
      (`results/aerie-xcheck-x86-64-v3.txt`).
- **Instruction counts** (`aerie_opcount.py`, callgrind, x86-64-v3 build, one thread; one verify, `HashToPoint` and
  key hashing included):

| N | 64 | 128 | 256 | 512 | 1,024 | 10,000 |
|---|---|---|---|---|---|---|
| verify instructions (M) | 60.0 | 64.5 | 78.4 | 91.4 | 105.3 | 338.8 |
| N single Falcon-512 verifies, portable C (M) | 14.3 | 28.5 | 57.1 | 114.1 | 228.3 | 2,229 |

- **Portability.**
  - AArch64 with NEON kernels: cross-built statically and run under qemu-user at N = 64. Verify accepted, the
    other batch was rejected (`results/aerie-aarch64-qemu-64.txt`). Times under qemu are not meaningful.
  - wasm32 (SIMD128): runs at N = 64 to 10,000, with one 32-bit fix in Akita. Verify is 52–367 ms, about 8–9×
    the native time (§2.2, lever 7).
- **Aggregate-signature application.** Falcon only. No ML-DSA.

### 1.3 LatticeFold+ (Boneh and Chen, CRYPTO 2025, ePrint 2025/247)

- **What it is.** A lattice **folding scheme**: it folds many instances of a relation into one accumulated
  instance. A succinct proof needs a final SNARK (the "decider") over the accumulator.
- **Succinctness.** The paper gives asymptotics, no concrete verifier figures and no decider. An on-chain verify
  would be the decider's cost, and none is published.
- **Code.** NethermindEth/latticefold, a proof of concept, licence [unverified]. A public repository of attacks on
  an earlier version exists [unverified].
- **Aggregate signatures.** None published, for Falcon or ML-DSA.
- **On-chain estimate: none possible.** No verifier figure exists to price, so the rows below have no LatticeFold+
  entry.

### 1.4 Other leads

- **LaBinius** (ePrint 2026/2103): a lattice proof of Keccak with a verifier under 40 ms (abstract). It is the only
  lead toward proving ML-DSA's SHAKE steps. The Akita repository's `akita-labinius-*` crates are an opt-in
  extension "not on the Akita proof path" [unverified that they prove SHAKE256 in a form ML-DSA could use].
- **PikkuFold, TTRP**: recent lattice folding and transparent proof systems, read only as abstracts, with no
  Falcon application.

### 1.5 Does any of them change Q5 (ML-DSA)?

No. Aerie keeps hashing outside the proof, as Orthus does. Falcon's verification is a ring equation plus a norm,
which a lattice proof handles natively. ML-DSA's verification needs, inside the proof:
- `ExpandA` and `SampleInBall` (SHAKE128 / SHAKE256);
- `UseHint` (rounding);
- the final hash comparison.

None of the three proves any of these. LaBinius is a lead for the hash part only. Q5 stays open, and no ML-DSA
aggregate is built.

## 2. Branch B: the LaZer / Orthus path

### 2.1 The honest-proof rejections at N ≥ 512 (LaZer path)

- **Path.** The LaZer statement goes to Dachshund (`dch_pack_*`), then to LaBRADOR's pack chain (`ldd_reduce`,
  `ldr_reduce`, `ldr_tail_reduce`). Orthus feeds the same pack chain through `ort_*` and never failed here, up to
  N = 10,000.
- **Signature of a failure.** The verifier's `ldr_tail_check_system` fails at reduction round 10, where a tampered
  statement is caught. LaZer's "Simple Verify" of the witness passes. So the witness is valid and the proof is not.
  The `ERROR ... system check` lines in every log come from the negative control (the tampered message). They are
  not failures; an honest failure shows as `Pack Verify = False`.
- **Trials at N = 512, real Falcon-512 statement** (`results/completeness.json`, `run.py` token `512@seed`):

| build | runs (seeds) | rejected | prove | verify |
|---|---|---|---|---|
| AVX2 through SIMDe, 2026-12-10 (functional and timed) | 4 (1, 2, 3, timed) | 2 (seed 3, timed) | about 22 s | about 11 s |
| AVX2 through SIMDe, today | 12 (1–12) | 1 (seed 6) | 21.9–23.3 s | 10.8–15.3 s |
| portable C (SIMDe without native paths, `-march=x86-64`) | 12 (1–12) | 1 (seed 7) | 42.4–48.7 s | 19.2–21.7 s |
| demo statement, N = 1,024, AVX2 (2026-12-10) / portable (today) | 1 / 1 | 1 / 0 | — / 86.0 s | — / 30.5 s |

In total, 4 of 28 honest proofs at N = 512 were rejected (about 14%): 3 of 16 on the AVX2 build and 1 of 12 on
the portable build. Peak memory was 1,169 MiB at N = 512 and 2,639 MiB for the demo at N = 1,024.

- **Not tied to a seed.** Seed 3 failed in an earlier run and passed here, so the failure depends on the prover's
  own randomness, not on the batch.
- **Emulation.** The portable build replaces every 512-bit operation with SIMDe's portable C. It does not use the
  AVX2 build's SIMDe x86 paths, nor the masked store and shuffle shims. The portable build rejects too, at a similar rate, so the failures are **not caused by the AVX2
  emulation path**. What both builds still share is SIMDe's portable implementations, the shim (whose 14
  intrinsics pass their scalar check) and the upstream code. Orthus shares all of these plus the pack chain, and
  never failed. That points at Dachshund, the LaZer path's first stage, or at how its output feeds the pack chain
  [inference; an AVX-512 host or a bisection inside Dachshund would settle it].
  - Prover memory is not the cause: every run stayed under the cap.
  - A deployment would need a prover that checks its own proof and retries. At about 14%, a retry adds about 16% to
    the expected proving time.
- **Witness-part limit.** Dachshund refuses N = 1,024 on the real statement. Each signature needs its own parts,
  and `nchunks + 3 + nexact_merge > DCH_MAXPARTS`, where `DCH_MAXPARTS = 150` is hard-coded in `dachshund.h`.
  - Reaching 1,024 needs a copied tree with the limit raised, and about 2.4 GB of prover memory (2.3 MiB per
    signature measured). That is under the 3 GB cap but not tried.
  - N = 10,000 needs about 23 GB, so it cannot run here.
  - The demo statement does not have this limit: N = 1,024 runs (passed on the portable build, 86 s prove, 30.5 s verify, 2,639 MiB).

### 2.2 Levers, and which were measured

| # | lever | measured or estimated effect | verdict |
|---|---|---|---|
| 1 | Parameters: modulus (LaBRADOR builds `liblabrador{32,36,38}`; 38 used), recursion depth, norm slack | Not measured. Each run rebuilds all parameters per N. A smaller modulus shrinks proof and commitments but leaves the first round's work over the full witness. | Constant factor, at best |
| 2 | Larger proof for a cheaper verify (fewer recursion rounds) | The first round takes 1.32 s of a 2.46 s verify at N = 1 (`AGG_TIMING` profile, 2026-12-10). Later rounds are at most about half the verify, so stopping early saves at most about 2×. Each extra 100 KiB costs 1.6 M gas of calldata, about 4.4 ms of verify-time-equivalent under the PQZ rule. | ≤ 2×; still seconds |
| 3 | Verifier precomputation per key set (registry keys are fixed) | Orthus: committing to keys and targets is 0.08·10^9 of 63.8·10^9 instructions at N = 16 (0.13%). Aerie: hashing keys plus targets is 6.5 ms of the 41.3 ms verify at 10,000 (stage timer), and `SHAKE256(pk, 64)` per key could be done at registration. | Negligible for Orthus; ≤ 15% for Aerie |
| 4 | Batching `HashToPoint` | 99,068 of 222,930 instructions in one portable Falcon verify (44%). In an aggregate verifier it is the per-signature linear term; a 4-way Keccak in AVX2 would cut it by about 2–4× [unverified]. | Linear term only |
| 5 | Multi-threading the verifier | LaBRADOR has no OpenMP or threads. Aerie, 4 threads: 41.3 → 16.2 ms at 10,000 and 12.3 → 8.9 ms at 1,024. A gas price should still be set on one thread: block-level parallelism already uses the cores. | Price on one thread |
| 6 | AVX2-native kernels instead of SIMDe emulation | Orthus here, emulated: 17.7 s at 8,192 (load 13.8). Published native AVX-512: 0.77 s. So about 23×, mostly emulation and load; native AVX2 would lose up to 82% of that (Aerie's AVX-512 → AVX2 figure). Aerie, the same code: AVX2 kernels against scalar kernels 1.8× at 10,000; x86-64-v3 target against rustc's default target 33×. | Large, but Orthus stays ≥ 0.8 s |
| 7 | wasm32 SIMD128 and NEON feasibility | Detail below. | Feasible, with the fixes recorded |

Lever 7 in detail:
- **Orthus, AArch64 (SIMDe on NEON).** Cross-built statically: `xbuild.sh`, clang 18, `-march=armv8-a+aes`, 21,673
  NEON vector instructions. Run under qemu-user at N = 16: verify accepted, tampered target rejected, verify
  71.6 s under emulation (`results/orthus-aarch64-qemu-16.txt`). Two fixes were needed:
  - a variable-shift form of `_mm512_srli_epi16` in `avx512shim.h` (clang on a non-x86 target refuses a
    non-constant immediate);
  - linking with the target sysroot.
- **Orthus, wasm32-wasi with SIMD128 (SIMDe's `SIMDE_WASM_SIMD128_NATIVE` path).** Built with `-msimd128`, portable
  `_Float16`, emulated process clocks, and a WASI `randombytes` from `getentropy`. It **builds but does not run**: at N = 16 it traps with
  `RuntimeError: memory access out of bounds` early in the run. The trap is the same with SIMD128 and with SIMDe's
  portable path (`-DSIMDE_NO_NATIVE`), and with an 8 MiB or 64 MiB stack (`--stack-first`). The same source runs on
  AArch64, which has 64-bit `long` and pointers. So the likely cause is a 64-bit assumption somewhere in LaBRADOR or
  Orthus that breaks on 32-bit wasm32 [not isolated; with Orthus recommended for closing, not pursued].
- **Aerie, AArch64 (NEON kernels).** Runs (§1.2).
- **Aerie, wasm32.** The verifier does not compile for 32-bit targets at `e023b6a`. `akita-params` has
  `const MAX_EXACT_F64_INTEGER: usize = 1usize << 52`, which overflows a 32-bit `usize`, and `aerie-verifier`
  depends on `akita-params`. With that one constant patched in a local copy (`u64`, in git-ignored `deps/`, passed
  through cargo's `--config patch`): it builds for `wasm32-wasip1` with `+simd128` and runs under node's WASI. Every Akita
  crate must be patched to the same local copy, or cargo sees two versions of each.
  Results (`results/aerie-wasm32-node.txt`; one thread; Aerie's portable kernels with the compiler's SIMD128
  vectorisation; node 26):

  | N | 64 | 512 | 1,024 | 10,000 |
  |---|---|---|---|---|
  | verify ms | 51.6 | 73.3 | 96.0 | 366.5 |
  | prove s | 1.23 | 2.32 | 2.94 | 17.9 |
  | ratio to x86-64-v3 native verify (§1.2 driver) | 9.4× | 7.6× | 8.4× | 7.7× |

  - Every run verified, and the other batch was rejected at every N.
  - Peak memory at N = 10,000 was about 0.9 GB, measured on the wrapper process.
  - A browser or wallet can therefore check an aggregate in about 0.1–0.4 s, or build one of up to 1,024
    signatures in about 3 s.

## 3. On-chain cost at N = 64, 512, 1,024, 10,000

### 3.1 Model

The model is the same as in the 2026-12-10 note (§3); `cost_candidates.py` → `results/cost-candidates.md` and
`.csv`.
- **Time basis.** The PQZ rule: gas = 1000·⌈6000·t_ms / 0.016 / 1000⌉, i.e. 375,000 gas per ms of verify.
- **Op-count basis.** Instructions retired by one verify, at the Falcon precompile's own rate: 17,616 gas per
  222,930 instructions (one Falcon-512 verify, `verify_raw` plus `HashToPoint`, portable C).
  - The aggregate's count is from an AVX2 build, which retires fewer instructions per operation than portable C,
    so this basis favours the aggregate.
  - A real op-count price would count abstract operations per parameter set (2026-12-10 note, §8.4).
- **Calldata.** The aggregate's bytes are the proof plus a 40-byte salt per signature (one salt in common-salt
  mode), at 16 gas per byte with the EIP-7623 floor of 40 gas per byte.
- **Against single verifies.** N single Falcon-512 precompile verifies cost 28,336 gas each with the signature's
  calldata. At most 592 fit in 2^24.
- **Left out, on both sides alike.** Messages, reading the registered keys (about 2,700 gas per key from SSTORE2),
  and the call around the verify. These lower the number of signatures per transaction for both paths, but they
  do not move the ratio much.
- **Relaxed customer chain** (owner's answer to question 4). The total is the transaction cap the chain would need,
  and the verify time is the time per op it must allow.

### 3.2 Table: gas per signature (ratio to N single verifies), fits 2^24?

| candidate, source | basis | N = 64 | 512 | 1,024 | 10,000 |
|---|---|---|---|---|---|
| Single Falcon-512 precompile verifies | | 28,336 (1) yes | 28,336 (1) yes | 28,336 (1) no | 28,336 (1) no |
| LaBRADOR (LaZer), measured here (AVX2 via SIMDe, timed 2026-12-10) | time | 29.2 M (1,030×) no | 7.66 M (270×) no, rejected | not reachable: `DCH_MAXPARTS` | not reachable: limit + ~23 GB |
| LaBRADOR, published native AVX-512 (2.65 s) | time | | | | 100,134 (3.5×) no |
| Orthus, measured here (AVX2 via SIMDe, functional, load ~14) | time | 47.0 M (1,659×) no | 6.66 M (235×) no | 3.06 M (108×) no | 818,775 (28.9×) no |
| Orthus, published native AVX-512 (~0.83 s interpolated) | time | | | | 32,067 (1.13×) no |
| Aerie, measured here (x86-64-v3, AVX2) | time | 53,928 (1.90×) yes | 10,013 (0.35×) yes | 6,134 (0.22×) yes | 2,295 (0.081×) no |
| Aerie, measured here (scalar kernels) | time | 57,444 (2.03×) yes | 11,257 (0.40×) yes | 7,818 (0.28×) yes | 3,536 (0.125×) no |
| Aerie, instruction count here | ops | 89,864 (3.17×) yes | 16,720 (0.59×) yes | 9,758 (0.34×) yes | 3,423 (0.121×) no |
| Aerie, published (M4 Max 5.5 / 29.0 ms; 9900X 23.5 ms) | time | | | 4,080 (0.14×) yes | 1,866 (0.066×) no |
| Aerie common-salt, derived from the measured run | time | 53,298 (1.88×) yes | 9,374 (0.33×) yes | 5,494 (0.19×) yes | 1,655 (0.058×) **yes** |
| Aerie common-salt, published M4 Max | time | | | | 1,194 (0.042×) **yes** |

Notes on the table:
- The Orthus row at 1,024 is from `results/orthus-func-1024.json`: prove 15.7 s, verify 8.3 s, 112.65 KiB,
  489 MiB.
- No LatticeFold+ row: there is nothing to price (§1.3). There is no separate Akita row (§1.1).
- At N = 10,000 with per-record salts, Aerie misses 2^24 on calldata. The 466 KB envelope costs 18.66 M gas at the
  EIP-7623 floor before any verify.

### 3.3 Break-even and the largest batch per transaction

| basis | break-even N (aggregate = N single verifies) | largest N under 2^24 (per-record salts) |
|---|---|---|
| time, Aerie measured here | ≈ 130 (ratio 0.985 at 128, 1.90 at 64) | ≈ 6,700 |
| time, Aerie published (M4 Max) | below 64 [extrapolated from 1K] | ≈ 8,800 |
| ops, Aerie instruction count | ≈ 260 (1.016 at 256, 0.59 at 512) | ≈ 3,500 |
| time, Orthus published native | ≈ 12,000 (1.13× at 10,000, 0.87× at 16,384) | none: about 0.83 s is 312 M gas |
| time or ops, LaBRADOR (LaZer) | none | none |

- The batch limits interpolate verify time and bytes linearly between 1,024 and 10,000. They are approximate,
  because Aerie pads N to a power of two.
- Common-salt mode lifts the limit past 10,000 on both time rows.

**Relaxed customer chain.** For Aerie, relaxing only matters above the limits in §3.3. N = 10,000 needs a cap of
about 23 M gas (measured here) or 18.7 M (published) and allows about 41 ms (here) or 24–29 ms (published) per op.
The LaZer / Orthus rows need caps of 1–8 B gas and seconds per op, as in the 2026-12-10 note (§8.4); relaxing does
not make them pay.

## 4. Updated recommendation

- **If aggregation stays open, carry Aerie, and close LaZer and Orthus as candidates.**
  - Aerie pays from N ≈ 130 (time) or ≈ 260 (ops). Its proof is about 64 KiB and its verifier a few tens of ms.
  - It runs on all three of the owner's target platforms: AVX2 here, NEON under qemu, and wasm32 SIMD128 with one
    32-bit constant patched in Akita (§2.2). That patch is a one-line upstream fix to propose. Its licence is
    permissive.
  - LaZer has completeness failures and a witness-part limit. Orthus is dominated by 45–52× in verify time.
- **Not yet a basis for a PQZ op.** Each of these is a precondition:
  1. **Framing.** Aerie proves FN-DSA-framed signatures, while the registry's Falcon is round-3. Either Aerie
     supports `r ‖ m`, or SCaaS adds an FN-DSA kind (§1.2). Owner.
  2. **Maturity.** Aerie is a research release, by its own README. Its parameter sets have not met its production
     criteria, and it is UNAUDITED here. An adoption needs an AI audit round (ARCH-POS-0014) and a pinned release.
  3. **Where it runs.** A precompile ("PQZ op") with a verify of 10–40 ms needs the PQZ pricing rule and the
     software fallback (ARCH-POS-0018). A Solidity verifier is not examined here.
  4. **Who aggregates.** A relayer collects N signatures over N messages and proves (1.6 s at 10,000 with 4 threads
     here). Each signer still signs alone, so nothing changes for the signer in per-record mode. Common-salt mode
     would need signers to sign over the aggregator's salt and the extra assumption, so it is not recommended
     without the owner's word.

## 5. Open questions

1. Question 1 (close or keep open) and Q5 (ML-DSA) remain the owner's. Nothing here changes Q5.
2. Framing: does SCaaS want an FN-DSA (FIPS 206) Falcon kind? Or should it ask Aerie for round-3 `r ‖ m` support?
   Either is a prerequisite for aggregating registry signatures.
3. Timing on the reference platforms. A quiet window is needed for Aerie (AVX2 here; NEON and wasm32 on real
   hardware). All figures here are functional.
4. The LaZer path's rejections: emulation or upstream? Only matters if LaZer were kept; §4 recommends closing it.
5. **Licence placement (owner not yet ruled).**
   - `orthus_agg.c` is derived from LaBRADOR's `aggsig.c` under Apache-2.0 and keeps that notice.
   - Aerie and Akita are used from git-ignored clones and are not copied.
   - The one-line Akita patch for wasm32 lives only in a git-ignored local copy.
   - Where third-party-derived files should live is the owner's call (README of the spike folder).

## Sources

- **Papers** (abstracts and summaries; PDFs read only where fetchable).
  - Aerie, ePrint 2026/2501. Tables 2 and 6 as quoted in §1.2; the repository's `paper/` and README.
  - Akita, ePrint 2026/1983.
  - LatticeFold+, D. Boneh and B. Chen, CRYPTO 2025, ePrint 2025/247.
  - LaBinius, ePrint 2026/2103 (abstract).
  - Orthus, ePrint 2026/398; LaBRADOR / LaZer as in the 2026-12-10 note.
- **Code.**
  - <https://github.com/a16z/aerie> at `49b6c212c209286c536196f53618823ffdf0e899` (README "What a proof shows",
    "Signers", `crates/aerie-bench/benches/falcon.rs`, `crates/aerie-falcon/src/protocol/transport.rs`).
  - <https://github.com/LayerZero-Labs/akita> at `e023b6a46143f7b23199ccecb2684192baf7b640`
    (`crates/akita-params/src/sis/honest_fold_policy.rs`, `crates/akita-labinius-verifier`).
  - LaBRADOR `18b6814` (`dachshund.h`, `aggsig.c`); SIMDe v0.8.2.
- **SCaaS documents.** [2026-12-10-aggregate-signatures-spike.md](2026-12-10-aggregate-signatures-spike.md) (cost
  model, Orthus, the owner's answers); CTR-PQZ-0011 (PQZ pricing rule); EIP-2028, EIP-7623, EIP-7825.
