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
| `xbuild.sh`, `xrandombytes.c`, `xrun_wasi.mjs` | Cross-builds `orthus_agg` for AArch64 (SIMDe on NEON, static, run under `qemu-aarch64-static`) and wasm32-wasi with SIMD128 (run under node's WASI with `xrun_wasi.mjs`). Downloads the Ubuntu cross packages (wasi-libc, clang runtime, arm64 libc, qemu-user-static) into the git-ignored `deps/xdeb`, `deps/xroot`. `xrandombytes.c` is `randombytes` for WASI from `getentropy`. |
| `aerie_run.py` | Runs Aerie's own `falcon` bench (a clone in `deps/aerie`) for a list of N, with `--cpu` (rustc target CPU, own target dir), `--backend` (`AERIE_SIMD_BACKEND`), `--threads`; writes `results/aerie-<label>.json` and `.csv`. |
| `aerie_opcount.py` | Instructions retired by Aerie's verifier per N (callgrind, x86-64-v3 bench binary, one thread) → `results/aerie-opcount.json`. |
| `aerie-xcheck/` | A small driver over Aerie's public API: proves and verifies one Falcon-512 aggregate of N honest signatures on one thread, and checks that the proof is rejected against another honest batch. Builds for x86-64, aarch64 (qemu) and wasm32-wasip1 (node). `Cargo.lock` is Aerie's. |
| `cost_candidates.py` | The on-chain cost per candidate (LaBRADOR, Orthus, Aerie) at N = 64, 512, 1,024, 10,000, time and op-count bases → `results/cost-candidates.md` and `.csv`. |
| `results/` (2026-12-12) | `aerie-func-*.json` (Aerie bench), `aerie-opcount.json`, `aerie-xcheck-x86-64-v3.txt`, `aerie-aarch64-qemu-64.txt`, `aerie-wasm32-node.txt` (driver runs with the negative control), `completeness*.json` (LaZer path, N@seed, both LaBRADOR builds), `orthus-func-1024.json`, `orthus-aarch64-qemu-16.txt`, `orthus-wasm32-node-16.txt` (the trap), `cost-candidates.md` / `.csv`. The analysis is in [docs/research/2026-12-12-lattice-aggregation-candidates.md](../../../docs/research/2026-12-12-lattice-aggregation-candidates.md). |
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
- `deps/aerie`: <https://github.com/a16z/aerie> at `49b6c212c209286c536196f53618823ffdf0e899` (MIT or Apache-2.0),
  fetched by `build.sh`; its Cargo pins Akita <https://github.com/LayerZero-Labs/akita> at `e023b6a` (Apache-2.0 or
  MIT), fetched by cargo.
- `deps/akita-w32`: a local copy of that Akita commit with one constant made 64-bit
  (`akita-params/src/sis/honest_fold_policy.rs`, `1usize << 52` → `1u64 << 52`) so the verifier compiles for wasm32;
  every Akita crate is patched to this copy (one `--config patch…` per crate, as below), or cargo sees two versions.
- `deps/xdeb`, `deps/xroot`: the cross packages of `xbuild.sh`.
- `out-*.log`: full output.
- The built libraries.

## Third-party code and licences

| File or folder | Upstream | Licence |
|---|---|---|
| `orthus_agg.c` | LaBRADOR `aggsig.c` at `18b6814`, adapted | Apache-2.0 (upstream notice kept in the file) |
| `aerie-xcheck/Cargo.lock` | Aerie's lock file at `49b6c21` | MIT or Apache-2.0 |
| `deps/aerie`, `deps/akita-w32` (git-ignored, not committed) | Aerie, Akita | MIT or Apache-2.0 |

Every other file here is ours (`LicenseRef-Vegan-Community-1.0`). **Where third-party-derived files should live is
not ruled by the owner yet**; until then they stay here, marked.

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
# Aerie (functional; the x86-64-v3 target as in Aerie's CI), instruction counts, the candidate cost table
scripts/capped python3 pqz-core/research/agg-sig-spike/aerie_run.py func-v3 --cpu x86-64-v3 --threads 4 64 512 1024 10000
scripts/capped python3 pqz-core/research/agg-sig-spike/aerie_opcount.py 64 512 1024 10000
python3 pqz-core/research/agg-sig-spike/cost_candidates.py
# completeness trials on the LaZer path (N@seed), AVX2 and portable LaBRADOR builds
scripts/capped python3 pqz-core/research/agg-sig-spike/run.py completeness real:512:512@1,512@2 real-portable:512:512@1,512@2
# cross builds of Orthus (C), then functional runs under qemu-user and node
scripts/capped sh pqz-core/research/agg-sig-spike/xbuild.sh
X=pqz-core/research/agg-sig-spike
scripts/capped $X/deps/xroot/usr/bin/qemu-aarch64-static $X/orthus_agg.aarch64 16 real
(cd $X && ../../../scripts/capped node xrun_wasi.mjs orthus_agg.wasm32 16 real)
# Aerie driver: x86-64-v3; aarch64 (static, the xroot sysroot); wasm32-wasip1 (needs deps/akita-w32, see above)
RUSTFLAGS="-C target-cpu=x86-64-v3" scripts/capped cargo build --manifest-path $X/aerie-xcheck/Cargo.toml --release
XR=$PWD/$X/deps/xroot
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=clang-18 \
  RUSTFLAGS="-C target-feature=+crt-static -C link-arg=--target=aarch64-linux-gnu -C link-arg=--sysroot=$XR -C link-arg=-fuse-ld=lld" \
  scripts/capped cargo build --manifest-path $X/aerie-xcheck/Cargo.toml --release --target aarch64-unknown-linux-gnu
CFG=$(for c in $(ls $X/deps/akita-w32/crates); do
  printf -- "--config patch.'https://github.com/LayerZero-Labs/akita.git'.%s.path='%s' " $c $PWD/$X/deps/akita-w32/crates/$c; done)
RUSTFLAGS="-C target-feature=+simd128" scripts/capped cargo build --manifest-path $X/aerie-xcheck/Cargo.toml --release \
  --target wasm32-wasip1 $CFG
(cd $X && ../../../scripts/capped node xrun_wasi.mjs aerie-xcheck/target/wasm32-wasip1/release/aerie-xcheck.wasm 64)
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
