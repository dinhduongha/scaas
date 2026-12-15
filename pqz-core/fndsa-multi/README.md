# `fndsa-multi`: the `fndsa512-multi` core (L0)

**UNAUDITED.** One proof that N Falcon-512 signatures (the registry's round-3 `fndsa512`) exist, over the vendored Aerie
([vendor/aerie-49b6c21](../../vendor/aerie-49b6c21.VENDORED.md), joined to
[vendor/akita-e023b6a](../../vendor/akita-e023b6a.VENDORED.md)). Spec:
[2026-12-13-fndsa-multi-l01](../../docs/superpowers/specs/2026-12-13-fndsa-multi-l01.md) (CTR-PQZ-0045 to 0055); plan:
[2026-12-13-fndsa-multi-l01](../../docs/superpowers/plans/2026-12-13-fndsa-multi-l01.md).

| Path | What |
|---|---|
| `upstream-suite.sh` | Aerie's own suite on the vendored tree (Tasks 3 and 5), through `scripts/capped` |
| `src/lib.rs` | `verify(input)`: the precompile input of CTR-PQZ-0052 to valid or one named `Refusal` (CTR-PQZ-0051); `lo`, `hi`, `MAX_BODY`, `MAX_INPUT` (Task 6) |
| `tests/verify.rs`, `tests/sequence_*.rs` | each refusal with its control, the length bounds, the setup of `2^k` for 29 counts with proofs (`k` = 3 to 10), the verdict independent of earlier calls (across `k` = 3, 9 and 10) |
| `tests/frame_first.rs` | feature `test-hooks`, its own process: a frame with a wrong version, degree byte or record count is `BadFrame` before the setup of its `2^k` is built (review A-1) |
| `tests/shapes.rs` | all 1,024 counts: the statement, the wrapper over the setup of `2^k`, Aerie's wire shape and commitment coefficient counts build, the group count is the manifest's; a zero body of each count a named refusal, never `Fault` (review E-1 / D-C4) |
| `tests/max_body.rs` | `MAX_BODY` derived from the wire grammar |
| `src/prove.rs` | `prove` (feature `prove`, off in the node's build): each signature checked first as `FnDsa.sol`'s `Falcon.verify` does (`falcon-rs` round-3, padded format), the first bad one refused by index; the proof returned only if `verify` accepts it (Task 7) |
| `src/bin/fndsa-multi-vectors.rs` | the one generator of `smartcontracts/vectors/fndsa-multi/vectors.json` (`--check`) and of the calibration corpus (`--corpus DIR`, never committed) (Task 8) |
| `unpatched/` | `make.sh` and its example: the proof of the pristine Aerie at `49b6c21` over kat-8's keys and message with `fn-dsa` signatures, made once (`unpatched.json`) |
| `tests/vectors.rs`, `tests/corpus.rs` | the vector rows through `verify` (and `prove` with the feature); the corpus (ignored: `FNDSA_MULTI_CORPUS=DIR`) |
| `tests/prove.rs` | feature `test-hooks`: valid records, the message length, counts and keys, a signature valid only under FN-DSA framing, the non-canonical bodies (−0, 2,048, a non-zero tail), the self-verify; the two signature decoders (`falcon-rs` round-3 and Aerie's canonical parse) compared on the vectors' signatures, the edge encodings at several indices, 665 and 667 bytes and wrong header bytes, every body bit flipped and 5,000 random bodies (review D-C1, D-R1; round-3's side is `falcon_verify` itself, R1-6) |
| `tests/entropy_check.rs` | the integer min-entropy check of Akita patch `0001` against the float oracle |
| `wasm32/` | the same check natively and in `wasm32-unknown-unknown` under Node (`run.sh`); the vector reports and kat-8 proved in wasm32 (`vectors.mjs`, for `backends.sh`) |
| `backends.sh` | Task 9: every vector row and proof per back-end of the CPU (`native`: scalar, AVX2; scalar and NEON on CI's arm64 job; AVX-512 path: upstream selection kept, not tested (owner 2026-12-14)), in wasm32 with and without `simd128` (`wasm32`), peak memory at N = 1, 64, 512, 1,024 (`peak`), the panics before the clock patch (`red`); Task 10: the lock and source checks of CTR-PQZ-0049 on this crate, `wasm32/` and `../fuzz` (`locks`), the crate's tests (`tests`), the entropy grid (`grid`), and `gate` = locks, tests, native, grid, wasm32 (`pqz-core/gate.sh`'s step `fndsa-multi`, CI's `pqz` job); through `scripts/capped` |

## Faults: why no input reaches one

Review E-1 / D-C4 (2026-12-14; CTR-PQZ-0051: status 4 is a fault of this node, never a verdict; CTR-PQZ-0052: never a
failed call on a cryptographic or format failure). No input byte reaches `UnsupportedBatch`, `Backend` or
`InvalidStatement`: every producer depends on `count` (validated 1 to 1,024 before Aerie is called) and on compiled-in
tables. The layout producers (`Shape`, the commitment profiles, the schedule row) read the padded count `2^k` only, and
the eight `k` are each exercised by a verified proof; the live-count producers (`SetupSize`, the record-count checks,
the binding's `InvalidStatement`) read `count` itself, which the wrapper is built for on every call and the header's
record count is compared with first; `tests/shapes.rs` builds the shapes of all 1,024 counts. The catch-all
`_ => Refusal::Fault` stays (`src/lib.rs:108`): a real node fault must not become a verdict. Paths relative to
`vendor/aerie-49b6c21/crates/aerie-falcon/src/`:

| Producer | Error | Why no input byte reaches it |
|---|---|---|
| `protocol.rs:92-98`, `protocol/public_records_binding.rs:158` | `UnsupportedBatch::RecordCount` | `count` is 1 to 1,024 before Aerie is called; the header's record count is compared with the key count first (`protocol/transport.rs:155-161`, `StatementMismatch`) |
| `protocol.rs:151,167` | `UnsupportedBatch::Degree`, `ParameterSet` | an unknown header byte becomes `MalformedProof` in `read_header` (`protocol/wire.rs`), the degree byte 10 `StatementMismatch` |
| `protocol/transport.rs:163-167`, `protocol/pcs/verifier.rs:55-59` | `UnsupportedBatch::SetupSize` | the wrapper is built for the call's `count` on every call (`lib.rs:148-156`); a header that names another count is refused one check earlier |
| `protocol/wire.rs:85,385` | `UnsupportedBatch::SaltMode` | the common-salt frame only; refused by its magic before Aerie (`lib.rs` `check_frame`); the second site is the encoder |
| `protocol/wire.rs:164-170`, `protocol/grinding.rs:42-64`, `protocol/projection/profile.rs:214-229`, `protocol/projection/mod.rs:71` | `UnsupportedBatch::Shape` | a function of the degree and the padded count `2^k`, `k` = 3 to 10 (`protocol.rs:251-264`: every cell count is of the padded count) |
| `protocol/pcs/setup.rs:246,252,260,270,279` | `Shape`, `Backend` (internal) | the commitment profiles and the schedule row of the padded layout, from the compiled-in catalog |
| `protocol/pcs/setup.rs:150-158`, `lib.rs:150-155` | `Backend` | the Akita setup and the catalog: compiled-in data and `k` |
| `protocol/pcs.rs:55-66` | `Backend` | a commitment decoded with 16 fixed-width coefficients, serialized into a `Vec`; another coefficient count is `MalformedProof` first |
| `protocol/pcs/verifier.rs:116-125` | `Backend` | the setup seed digest and the catalog digest: local data |
| `protocol/stage2.rs:96`, `protocol/projection/reverse.rs:517` | `Backend` (internal) | lengths of verifier-derived vectors: the relation and gamma counts are constants of Falcon-512; the point lengths follow from the round count, which the decoder fixes from `2^k` (`protocol/wire/piop.rs` `read_piop_frames`) and each stage checks first (`MalformedProof::StageShape`) |
| `error.rs:349-362` from `protocol/transcript.rs` | `Backend` for `InstanceShape`, `EventOrder`, `EventShape`, `WorkSchedule`, `Incomplete`, `WorkReplay` | the event list is built from the manifest and the instance the verifier computes; every absorbed payload has a width fixed by a Rust array type or by the decoder's shape; the Rice section always holds its two parameter bytes (`protocol/projection/codec.rs`); the verifier keeps no work preview. A bad nonce, invalid work and trailing bytes have their own mappings to `MalformedProof` / `ProofRejected` |
| `error.rs:317-320`, `protocol/public_records_binding.rs:171-186`; `lib.rs:100-101` | `InvalidStatement`; the two direct `Fault` mappings | the message is 32 bytes and `count` at most 1,024: no length overflows |
| Akita `batched_verify` | any error | mapped to `ProofRejected` at `protocol/pcs/verifier.rs:91-102`; a panic below is status 3, the word `…00` |

The `lib.rs` lines are `pqz-core/fndsa-multi/src/lib.rs`.

## Inventory of the verify path (plan Task 2)

Review A-2 (2026-12-14): the crate names `aerie-falcon` directly; `aerie` and `aerie-verifier`, which only passed it
through, left every lock that builds the crate. The inventory below is as Task 2 took it.

The verifier as the node builds it: `aerie` with default features off (no `parallel`, no `prover`). Its crates:
`aerie`, `aerie-verifier`, `aerie-falcon`, `aerie-falcon-native`, `aerie-falcon-statement`, `aerie-keccak`,
`aerie-pcs-config`, `aerie-simd`; `akita-{algebra, challenges, config, error, params, schedules, serialization,
sumcheck, transcript, types, verifier}`; from git `jolt-field`, `jolt-poly`, `jolt-utils`, `spongefish`. The prover
adds `aerie-prover`, `aerie-falcon-witness`, `akita-{cpu-backend, pcs, prover, setup}`. Neither build has
`akita-planner` or `rayon`. Paths below are relative to `crates/` of each tree, at the pins, test modules left out.

**Builds (Step 1).** Host: ok. `wasm32-unknown-unknown`, in this order: (1) without the `js` line,
`getrandom-0.2.17/src/lib.rs:346`: "the wasm*-unknown-unknown targets are not supported by default, you may need to
enable the "js" feature"; (2) with it (`Cargo.toml`, as `clients/ua-rs`; control: the host build needs no such line),
`akita-params/src/sis/honest_fold_policy.rs:199:46` E0080 "attempt to shift left by `52_i32`, which would overflow"
(`1usize << 52`; Task 4's patch).

### Floating point

Found by `clippy::float_arithmetic` on the verifier crates (Aerie: none; Akita: 33) and by a scan of a verify-only
`wasm32` artefact (LTO, one exported verify call; Task 4's `akita-params` constant type taken in a scratch copy so it
builds) for every f32 / f64 instruction: before the Akita patch `0001`, 13 functions (405 instructions:
`validate_for_ring_dim` 234, libm `log2` 64, `serde_json` 11 functions); after it, 9 functions (68 instructions),
all `serde_json`.

| Where | Verdict path? |
|---|---|
| `akita-challenges/src/config.rs:246, 253` (`log2_support_bits`, libm `log2`) | **On it, before the owner's ruling.** Every verifier and prover setup validates Aerie's compiled-in catalog (`FalconVerifierSetup::new` → `verifier_group_profiles_of` → `ValidatedScheduleCatalog::from_artifact_bytes` → `audit_committed_params` → `validate_for_ring_dim`). Its nine challenge families are off Akita's production ladder (the integer fast path), so `log2_support_bits::<D>() < 128` ran in f64: 154.82 to 315.37 bits, the smallest margin 26.8 bits (D = 512, (23, 0)); input bytes never reach it. A refusal there refuses every verify. **Owner ruling 2026-12-14 (option b):** Akita patch `0001-integer-min-entropy` replaces that check with exact integers (`support_bit_length`, the bit length of C(D, w)·C(w, pm1)·2^w) with the same accept / refuse result on the dispatched dimensions (64 to 2,048; not claimed for other dimensions); `tests/entropy_check.rs` and `wasm32/run.sh` hold it. After the patch the path holds no float instruction: `validate_for_ring_dim` and libm `log2` are gone from the scan. |
| `akita-params/src/sis/honest_fold_policy.rs:210, 222, 223` (`exact_threshold`) | Not on it: reached only through `HonestFoldPolicy::num_digits_fold`, whose callers are in `akita-planner` (offline catalog generation, in neither build). A panic placed there never fired in prove and verify at N = 1, 8, 9, 16, 17, 32, 33, 64, 65, 128, 129, 256, 257, 512 (Task 2), 513 and 1,024 (Task 18). |
| `akita-params/src/sis/onehot_source.rs:92-97, 157-158, 166, 171-179, 199-218, 244` (28) | Not on it: called only by `exact_threshold` (above). |
| `serde_json` number parsing (11 functions in the wasm32 scan before the patch, 9 after: inlining moves), under `aerie-pcs-config`'s catalog decode | Not on it: the two compiled-in catalogs (`aerie-pcs-config/src/schedules/*.aks`) hold no non-integer number and no integer at or above 2^63, so the float branches never run. |
| `jolt-*`, `spongefish` | No float instruction of theirs in the wasm32 artefact. |

### Clock (`std::time`, non-test source of both trees)

Read for metrics only; the verify entry returns the verdict without the metrics (`verify_aggregate` maps them away).
On `wasm32-unknown-unknown` a read compiles and panics when reached; Task 4's patch makes none reachable there.

| Where | Reached by |
|---|---|
| `aerie-falcon/src/protocol/transport.rs:151` | verify |
| `aerie-falcon-statement/src/timing.rs:22` (`staged!`), used at `aerie-falcon/src/protocol/transport.rs` (3), `pcs/verifier.rs` (2), `stage3.rs` (1) | verify (and prove, which replays them) |
| `staged!` at `aerie-prover/src/protocol/transport.rs` (3), `pcs/prover.rs` (8), `pcs/commit.rs` (2), `aerie-falcon-witness/src/production.rs` (4) | prove |
| `aerie-prover/src/protocol/transport.rs:141`, `pcs.rs:87`, `pcs/prover.rs:53, 156`, `pcs/commit.rs:63` | prove |
| `akita-pcs/src/scheme/mod.rs:149`; `akita-cpu-backend/src/opaque/compression.rs:186, 219, 355` | prove |

The reads in `akita-planner` (`schedule_params.rs:541`, `planner.rs:866, 954`, its binaries) are in neither build.

### Threads

Not on the verdict path. Every `rayon` use (`aerie-falcon` `transport.rs`, `algebra.rs`, `projection/`, `ring/`,
`public_records_binding.rs`, `protocol.rs:70`; `aerie-falcon-native/src/preprocess.rs`; `akita-algebra`,
`akita-challenges`, `akita-types`, `akita-verifier/src/stages/stage2.rs:86`) is under feature `parallel`, off here:
`rayon` is not in the build. `std::thread::Builder` (`akita-verifier/src/verifier.rs:171`, `prepared_cache.rs:247`)
is in test modules. The rest are one-time caches, filled once and read after, the same value whichever call fills
them: `OnceLock` in `aerie-falcon/src/protocol/pcs/setup.rs:88` (catalog validation), `aerie-keccak/src/lib.rs:834`,
`aerie-simd/src/backend.rs:31`, `falcon_unpack.rs:51` (back-end choice), `aerie-pcs-config/src/configs.rs:58`
(catalog), `akita-algebra` (`ntt/avx/runtime.rs:26`, `ntt/neon/mod.rs:36`, `binary/*`, `ring/trinomial/limb.rs:107`),
`akita-params/src/compression/chain.rs:17-26`, `sis/coverage.rs:134-141`; `LazyLock` in
`akita-challenges/src/sampler/mod.rs:33, 54`, `binary/profile.rs:9, 11`; `thread_local!` in
`akita-algebra/src/eq_poly.rs:24`, `akita-transcript/src/logging.rs:6`. `akita-params/src/sis/onehot_source.rs:32-37`
(`Mutex` caches) is under `exact_threshold`, not reached.

### `unsafe`

On the verdict path: SIMD kernels, each behind the run-time selection below and with a scalar twin. Their verdicts
must equal the scalar back-end's on every vector (plan Task 9: scalar, AVX2, NEON on CI's arm64 runner (owner 2026-12-14), wasm32 `simd128`).
The other three files: `akita-params/src/layout/flat_matrix.rs:385`, `akita-types/src/proof/containers.rs:148, 162`
(slice reinterpretation of coefficient arrays).

| File | Lines |
|---|---|
| `aerie-keccak/src/aarch64.rs` | 92, 96 |
| `aerie-simd/src/falcon_unpack.rs` | 26, 151 |
| `aerie-simd/src/small_signed_dot.rs` | 24, 133, 218 |
| `aerie-simd/src/falcon_unpack/x86.rs` | 33, 39, 54, 62, 65, 73, 100, 113, 119, 141, 181 |
| `aerie-simd/src/small_signed_dot/x86.rs` | 20, 26, 32, 49, 61, 67, 73 |
| `akita-algebra/src/ring/cyclotomic/decomposition/x86.rs` | 13, 32, 58, 123, 153, 173, 186 |
| `akita-algebra/src/ring/crt_ntt_repr/convert.rs` | 109, 141, 168, 232, 252, 467, 477, 483, 489, 507 |
| `akita-algebra/src/ring/cyclotomic/shift_windows.rs` | 63, 73 |
| `aerie-keccak/src/x86.rs` | 106, 108, 110, 112, 115, 242, 245, 250, 255, 258, 266, 276, 281, 292, 294, 299, 302, 307, 309, 314, 316, 321, 324, 336, 340, 343, 346, 357, 367, 369, 374, 377, 382, 384, 389, 391, 396, 399, 411, 415, 418, 421, 432, 464, 476 |
| `akita-algebra/src/ring/crt_ntt_repr/lut.rs` | 206, 244, 276, 329, 333 |
| `aerie-keccak/src/candidate_compaction.rs` | 55, 64, 103 |
| `akita-algebra/src/ring/cyclotomic/decomposition/aarch64.rs` | 20, 46, 117, 147 |
| `aerie-keccak/src/candidate_compaction/aarch64.rs` | 107, 149, 181, 183, 187, 201, 203, 207, 221, 223, 225, 265, 274, 280, 293, 304, 314, 326, 333, 358, 375, 382, 391, 400 |
| `aerie-simd/src/small_signed_dot/aarch64.rs` | 12, 20, 26 |
| `aerie-simd/src/falcon_unpack/aarch64.rs` | 24, 30, 45, 53, 56, 58, 84 |
| `akita-algebra/src/ring/trinomial/limb/interleaved.rs` | 143 |
| `aerie-keccak/src/candidate_compaction/x86.rs` | 32, 39, 62, 66, 72, 81, 94, 100, 118, 125, 134, 151, 162, 173, 189, 211, 228, 248 |
| `akita-algebra/src/ring/cyclotomic/decomposition.rs` | 220, 234, 287, 294 |
| `akita-algebra/src/ring/crt_ntt_repr/ops.rs` | 155, 199, 231, 279, 289, 375, 388, 434, 476, 498, 524, 538, 585, 620 |
| `akita-algebra/src/ntt/neon/field_limbs.rs` | 20, 40, 71, 111 |
| `akita-algebra/src/binary/packed.rs` | 256, 261, 277, 288, 306, 311, 320, 325 |
| `akita-algebra/src/binary/packed/x86_512.rs` | 9, 23, 28, 96, 99, 104, 106, 127, 139, 152, 157, 164, 172, 194, 220 |
| `akita-algebra/src/ntt/avx/lanes.rs` | 34, 36, 38, 40, 42, 44, 46, 48, 54, 58, 70, 72, 82, 84, 89, 91, 96, 98, 103, 105, 112, 114, 120, 122, 129, 131, 133, 136, 145, 147, 151, 153, 157, 159, 163, 165, 169, 174, 179, 184, 191, 196, 201, 206, 217, 219, 223, 225, 229, 231, 235, 237, 241, 246, 251, 256, 263, 268, 273, 278, 296, 298, 309, 311, 329, 331, 350, 352, 356, 358, 362, 364, 368, 370, 374, 379, 384, 389, 403, 411 |
| `akita-algebra/src/ntt/avx/montgomery.rs` | 11, 29, 42, 55, 75 |
| `akita-algebra/src/binary/product.rs` | 56, 60, 64, 68, 79, 84, 90, 94, 99, 254, 269, 286, 291, 295, 302, 307, 310, 319, 329, 344, 348, 358, 362, 376, 379, 396, 401, 405, 412, 415, 432, 441, 447, 450, 459 |
| `akita-algebra/src/binary/field_switch/kernels.rs` | 111, 117, 123, 175, 182, 189 |
| `akita-algebra/src/ntt/butterfly.rs` | 224, 246, 256, 309, 331, 341, 393, 415, 425, 473, 495, 505 |
| `akita-algebra/src/binary/host.rs` | 38, 42, 46, 50, 58, 62, 69, 73, 79, 83 |
| `akita-algebra/src/ntt/avx/pointwise.rs` | 26, 39, 56, 73, 84, 104, 113, 132, 145, 162, 185, 198, 215, 237, 242, 256, 275, 286, 300, 319, 332, 349, 372, 377, 391 |
| `akita-algebra/src/binary/field_switch/x86.rs` | 62, 66, 80, 83, 90, 94, 101, 105, 114, 125, 132, 137, 139, 145, 148, 160, 171, 175, 181, 187, 193, 214, 238, 265, 270, 288, 291 |
| `akita-algebra/src/binary/host/x86.rs` | 14, 24, 26, 48, 52, 82, 92, 100, 110, 176, 213, 243, 252, 264, 284, 296, 308, 318 |
| `akita-algebra/src/ntt/digit_validation.rs` | 20, 38, 50 |
| `akita-algebra/src/binary/packed/x86.rs` | 14, 18, 31, 38, 43, 46, 52, 66, 71, 130, 133, 138, 140, 152, 155, 182, 194, 207, 212, 219, 227, 240, 266 |
| `akita-algebra/src/ntt/ifma52.rs` | 261, 282, 306, 352, 379 |
| `akita-algebra/src/ntt/neon/mod.rs` | 44 |
| `akita-challenges/src/sampler/op_norm_accumulate.rs` | 50, 58, 93, 110, 111, 144, 153, 169, 170, 171, 172, 213, 348 |
| `akita-algebra/src/ntt/neon/i32_kernels.rs` | 27, 58, 77, 90, 103, 124, 133, 141, 155, 162, 177, 194, 225, 282, 351, 382, 517, 544, 574, 584, 597, 611, 626, 648, 669, 690, 735, 763, 844, 894 |
| `akita-algebra/src/binary/field_switch/arm.rs` | 90, 119, 142, 164 |
| `akita-algebra/src/ring/trinomial/limb/neon.rs` | 8, 18, 37, 40, 44, 47, 57, 62, 77, 89, 133, 196, 216, 233 |
| `akita-algebra/src/ntt/neon/i16_kernels.rs` | 13, 45, 59, 71, 87, 117, 153, 250, 332, 386, 446, 486, 517, 536 |
| `akita-algebra/src/ntt/avx/field_limbs.rs` | 24, 46, 123, 131 |
| `akita-algebra/src/ntt/avx/transform.rs` | 52, 54, 68, 76, 91, 104, 133, 145, 177, 179, 184, 186, 196, 198, 208, 210, 226, 228, 238, 241, 304, 307, 358, 360, 371, 373, 390, 392, 409, 411, 413, 422, 438, 441, 488, 491, 538, 549, 578, 589, 617, 628, 654, 664, 677, 688, 701, 711, 728, 740, 753, 762, 774, 783, 796, 804, 830, 839, 842, 847, 854, 864, 871 |
| `akita-algebra/src/binary/packed/arm.rs` | 12, 26, 36, 41, 57, 68, 79, 82 |
| `akita-algebra/src/binary/host/arm.rs` | 4, 19, 36, 46, 54, 64 |
| `akita-params/src/layout/flat_matrix.rs` | 385 |
| `akita-algebra/src/binary/field_switch/arm_partials.rs` | 17, 24, 40, 81, 100, 101, 117 |
| `akita-algebra/src/ntt/ifma52/x86.rs` | 38, 40, 52, 54, 59, 61, 74, 76, 85, 88, 98, 100, 115, 117, 129, 131, 141, 148, 166, 176, 192, 210, 223, 245, 261, 274, 286, 304, 314, 347, 353, 388, 399, 420, 427, 441, 450, 470, 479, 504, 513, 539, 545 |
| `akita-types/src/proof/containers.rs` | 148, 162 |
| `akita-algebra/src/binary/field_switch/x86_256.rs` | 75, 78, 81, 96, 99, 106, 109, 116, 120, 124, 146, 153, 158, 160, 166, 169, 181, 192, 196, 202, 207, 211, 232, 253, 280, 284, 302, 305 |

### Run-time CPU detection

On the verdict path: it picks the back-end, never the result; one-time choice (`OnceLock` above). Task 9 holds the
property that every back-end gives the same word on every vector.

| File | Lines |
|---|---|
| `aerie-keccak/src/candidate_compaction.rs` | 60, 99 |
| `aerie-keccak/src/candidate_compaction/x86.rs` | 202, 203, 204, 205, 225, 263, 264, 265, 266 |
| `aerie-keccak/src/lib.rs` | 863, 870, 883, 886 |
| `aerie-simd/src/small_signed_dot.rs` | 80, 93, 106 |
| `aerie-simd/src/falcon_unpack.rs` | 86, 99, 113, 114, 115 |
| `akita-algebra/src/ntt/ifma52.rs` | 228, 229, 230 |
| `akita-algebra/src/ntt/digit_validation.rs` | 18 |
| `akita-algebra/src/binary/product.rs` | 50, 51, 73, 74, 75 |
| `akita-algebra/src/binary/host.rs` | 32, 33, 55, 64, 65 |
| `aerie-keccak/src/x86.rs` | 355, 430, 458, 470 |
| `aerie-simd/src/backend.rs` | 40, 43, 48, 73, 81, 93, 105 |
| `akita-algebra/src/binary/packed.rs` | 248, 249, 266, 267, 268, 269, 270, 298, 299 |
| `akita-algebra/src/ring/cyclotomic/shift_windows.rs` | 61 |
| `akita-algebra/src/ntt/avx/runtime.rs` | 38, 62, 63, 64, 65 |
| `akita-algebra/src/binary/field_switch/kernels.rs` | 49, 50, 51, 52, 60, 61, 69 |
| `aerie-keccak/src/aarch64.rs` | 85 |
| `akita-algebra/src/ring/cyclotomic/decomposition.rs` | 217, 231, 281, 282, 283, 284, 292 |
| `akita-challenges/src/sampler/op_norm_accumulate.rs` | 49, 330 |

### Allocations sized by input

The decoder checks lengths before it allocates: `aerie-falcon/src/protocol/transport.rs:157-169` reads the header's
record count (`peek_pcs_proof_header`) and refuses it unless it equals the statement's and the setup's count before
any decoding; `wire.rs:405-423` checks `records · 40` salt bytes are present before `Vec::with_capacity(records)`;
`wire.rs:581` allocates the commitment list by the catalog's group count for that record count; the PCS section is
`u64 LE length ‖ argument`, refused unless non-zero, at most `MAX_PCS_PROOF_BYTES` (`wire.rs:54`, 1 MiB) and exactly
the rest of the input. The node's own bound comes first: the crate refuses any input outside `lo(count)`..`hi(count)`
(CTR-PQZ-0052) before Aerie sees it (Task 6). The Akita argument's own decoder is exercised by Task 10's fuzz target.

### `MAX_BODY` (plan Task 6)

The body after the header and the salts is the commitments, the PIOP frames, an LE64 length and Akita's argument.
Only three parts vary for a given `k`: the projection's Rice section (cap `MAX_ENCODED_BYTES` = 1,471), the LEB128
work nonces (each at most the width of its difficulty plus the grinding slack) and Akita's argument (at most
`expanded_schedule_proof_bound` for the selected schedule row). `tests/max_body.rs` takes an honest proof, swaps each
variable part for its cap and checks both ends of every `k` give the same figure:

| `k` | N | honest body (B) | largest decodable body (B) |
|---|---|---|---|
| 3 | 1 / 8 | 60,182 / 60,193 | 65,491 |
| 4 | 9 / 16 | 60,341 / 60,412 | 65,657 |
| 5 | 17 / 32 | 60,502 / 60,539 | 65,823 |
| 6 | 33 / 64 | 60,710 / 60,722 | 65,989 |
| 7 | 65 / 128 | 61,117 / 61,110 | 66,371 |
| 8 | 129 / 256 | 62,841 / 62,834 | 68,194 |
| 9 | 257 / 512 | 63,090 / 63,130 | 68,438 |
| 10 | 513 / 1,024 | 63,230 / 63,307 | 68,604 |

So `MAX_BODY` = 68,604 and `MAX_INPUT` = `hi(1,024)` = 1,028,154 B (Task 18, owner 2026-12-15: at most 1,024
signers; at `k` ≤ 9 they were 68,438 and `hi(512)` = 548,244 B; the spec's first estimate was 65,536).
