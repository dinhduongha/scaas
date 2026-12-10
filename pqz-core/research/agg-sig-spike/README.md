> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Aggregate-signature spike: LaBRADOR aggregates of Falcon signatures (2026-12-10)

**UNAUDITED.** This is research code only. The analysis, the cost table and the open questions are in
[docs/research/2026-12-10-aggregate-signatures-spike.md](../../../docs/research/2026-12-10-aggregate-signatures-spike.md).
This folder holds the code that produced the figures and the raw results.

## What is here

| File | Role |
|---|---|
| `build.sh` | Builds the inputs below and the Python module. Run it through `scripts/capped`. |
| `avx512shim.h`, `test_shim.c` | Let LaBRADOR's AVX-512 code run on an AVX2 host. SIMDe v0.8.2 supplies most intrinsics. The shim adds the 14 that SIMDe lacks, the mask conversions, a lane-exact `_mm512_mask_storeu_epi16` (SIMDe's portable one zeroes the masked-out lanes) and, for the portable build, `AESKEYGENASSIST` and `_popcnt32` in plain C. `test_shim.c` checks each shim intrinsic against a scalar model; `build.sh` runs it. Mutant control: with the `srai_epi64` clamp changed from 63 to 62, it reports 229 failures; with SIMDe's own masked store, 2,000; with the round constant left out of `AESKEYGENASSIST`, 20,000. |
| `agg_bench.py` | Builds one aggregate of N signatures, then times proving and verifying (described below). |
| `orthus_agg.c` | Orthus (ePrint 2026/398): LaBRADOR's own `aggsig.c` (at `18b6814`), adapted under its Apache-2.0 licence. N and the mode come from the command line. Mode `real` gives each signature its own target `HashToPoint(salt ‖ msg)` as a preprocessed vector, and checks each signature with Falcon's `verify_raw`. Verifier time is preprocessing plus `ort_pack_verify`. A changed target must be rejected. Built by `build.sh` as `orthus_agg` (AVX2 through SIMDe) and `orthus_agg_portable` (SIMDe's portable C, `-march=x86-64`, the empty `portable-inc/` headers; `build.sh` refuses it if `objdump` finds an AVX, AES-NI or POPCNT instruction). |
| `run.py` | Runs `agg_bench.py` (modes `real`, `demo`) or the Orthus binaries (modes `orthus-real`, `orthus-fixed`; `orthusp-…` for the portable build) over a list of N values. It writes `results/<label>.json` and `.csv` with the load average before and after each run. Full output goes to the git-ignored `out-*.log`. |
| `cost.py` | Turns the measured rows plus the published native figure into the on-chain cost table, `results/cost.csv`. |
| `results/` | `build-info.txt` (pins, compiler, CPU), the timed runs, the functional runs, the Orthus runs (`orthus-*.json`), the cost tables (`cost-*.md`, `cost.csv`), the instruction counts (`opcount-orthus-portable-16.txt`). |

`agg_bench.py` has two modes:
- `--mode demo` is the statement of LaZer's `python/agg_sig/agg_sig.py` with N as a parameter: one key, one fixed
  target, and separate bounds on `s1` and `s2`.
- `--mode real` uses N distinct Falcon keys, random 32-byte messages and 40-byte salts. Each `c_i` is
  `HashToPoint(salt_i ‖ msg_i)`, computed outside the proof, and each signature comes from Falcon's own `sign_dyn`.
  Every signature is checked against Falcon's verification equation with numpy. The statement is Falcon's acceptance
  test: an exact `‖(s1, s2)‖² ≤ ⌊β²⌋` and an integer lift with no wrap-around (asserted). The verifier rebuilds the
  statement and the LaBRADOR parameters itself. A negative control (one message bit flipped) must be rejected.

Git-ignored and rebuilt by `build.sh`, never committed:
- `lazer/`: a clone of `vendor/lazer-3330e48`.
- `lazer/src/labrados`: <https://github.com/lazer-crypto/labrador> at `18b6814bc81ebcdf1c6b7e033fe648d35005937d`, the
  submodule commit that LaZer `3330e48` records.
- `deps/simde`: <https://github.com/simd-everywhere/simde> tag v0.8.2, `71fd833d9666141edcd1d3c109a80e228303d8d7`.
- `deps/root`: the Ubuntu `libgmp-dev` and `libmpfr-dev` headers (`apt-get download`, `dpkg -x`; no root needed).
- `out-*.log`: full output.
- The built libraries.

## How to rerun

```sh
scripts/vendor.sh install kat            # or: scripts/vendor.sh link <main checkout> kat; then check
scripts/capped sh pqz-core/research/agg-sig-spike/build.sh
# functional (any load)
scripts/capped python3 pqz-core/research/agg-sig-spike/agg_bench.py --mode real --n 8
# timed (quiet host only; label "timed")
scripts/capped python3 pqz-core/research/agg-sig-spike/run.py timed real:512:1,8,64,256,512 real:1024:1,8,64,256 demo:512:64,512
python3 pqz-core/research/agg-sig-spike/cost.py pqz-core/research/agg-sig-spike/results/timed.json
# Orthus, functional (Falcon-512, N a multiple of 16), and the portable build against the AVX2 build
scripts/capped python3 pqz-core/research/agg-sig-spike/run.py orthus-func orthus-real:512:64,512
scripts/capped python3 pqz-core/research/agg-sig-spike/run.py orthus-portable orthus-real:512:16 orthusp-real:512:16 orthus-real:512:64 orthusp-real:512:64
```

`AGG_TIMING=4` with `build.sh` builds LaBRADOR's own phase timings, for profiling only. The timed runs use the plain
build.

## Limits of these figures

- **The timings are AVX2, not AVX-512.** The host, an AMD Ryzen 5 7235HS, has no AVX-512. LaBRADOR's README says
  the code compiles and runs only on AVX-512 CPUs, so here every 512-bit operation is emulated with AVX2. AVX2
  x86-64 without AVX-512 is one of the owner's target platforms (with ARM NEON and wasm32 SIMD128), so these are
  target figures, though not of an optimised AVX2 implementation. The functional runs ran under load (recorded per
  row). The native AVX-512 reference is the published figure that `cost.py` carries: 2.65 s to verify 10,000
  Falcon-512 signatures on an i5-11400H, single thread (ethresear.ch 22282).
- **The proof size is LaBRADOR's own estimate** (`pibits`, printed as "Estimated proof size"). The code has no wire
  encoding: the proof is an in-memory C struct.
- **Some honest proofs fail to verify at larger N, and the cause is not isolated.** The failure appears at the tail,
  `ldr_tail_reduce(): the system check is not satisfied`. Counts are in the note. The 14 shim intrinsics pass their
  scalar check; SIMDe's own intrinsics are trusted from upstream. Telling an emulation fault from an upstream
  completeness fault needs an AVX-512 host.
- **Memory limits N per proof.** At about 2.2 to 2.6 MiB per signature, the 3 GB cap allows up to about N ≈ 1,100.
  The demo statement at N = 1,024 peaked at 2,639 MiB.
