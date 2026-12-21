> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# LaBRADOR spike: one PQZ pool withdraw under zero-knowledge LaBRADOR (2026-12-22)

**UNAUDITED.** Research code only; no product crate, gate step or CI job builds it. The analysis, the figures and the
recommendation are in [docs/research/2026-12-22-labrador-spike.md](../../../docs/research/2026-12-22-labrador-spike.md).
This folder holds the code that produced the figures and the short run summaries (`runs/`).

## What is here

| File | Role |
|---|---|
| `build.sh` | Clones `vendor/lazer-b958e24` into the git-ignored `lazer/`, puts `vendor/labrador-c1ae0e6` in as its `src/labrados`, builds HEXL, LaZer, the lattice hash and LaBRADOR (AVX-512 code through SIMDe `vendor/simde-0.8.2` and `../agg-sig-spike/avx512shim.h`), then the replay binaries below and LaZer's Python module. Run it through `scripts/capped`. |
| `record.py` | Wraps the LaBRADOS Python frontend's C entry points and writes every call (witness, statement, constraints, quadratic constraints, parameter generation) to a binary log. |
| `replay.c` | Rebuilds the statement and witness from a log through the same C entry points, checks the witness, generates the parameters, then times prove and verify (median of the reps), a verify with a cold commitment key, and a negative control: the honest proof against the statement with one constant changed must be rejected. Builds: `replay38` (AVX2), `replay38-portable` (x86-64 without AVX, AES-NI or POPCNT; `build.sh` refuses it if `objdump` finds one), `replay38-timing` (LaBRADOR's own phase timings), `replay38-prof` (gprof), `replay38-d366` (the rank rule at root-Hermite factor 1.00366, `d366.sed`), `replay46` / `replay46-timing` (arm B: q = 2^46 − 635, `q46.sed` plus `data46.c` from upstream's `data256.py`, on a private copy). `REPLAY_LIFT=1` replays a log recorded at another modulus by centring its coefficients; this is sound only for statements whose equations hold over Z. `REPLAY_ZK=0|1` overrides the recorded zero-knowledge choice. |
| `xbuild.sh`, `xrun_wasi.mjs`, `wasm32.sed` | wasm32-wasi build of `replay.c` (clang-18, SIMD128) and its runner under node's WASI. `wasm32.sed` patches a private source copy where LaBRADOR keeps a 64-bit norm in `size_t`. |
| `run.sh` | Records a statement once, replays it, appends the JSON line with the load average to `out/results.jsonl` (git-ignored). |
| `withdraw_a.py` | Arm A statement: the paper's Merkle path (LaZer `python/succinct_zkp`, SIS hash mod 256) at a given height, optionally plus `gadget_ct.py`. |
| `gadget_ct.py` | Arm A lifting gadget: one PQZ BFV ciphertext of `n2304-kmax4096` (u = A r + e1, v = <b, r> + e2 + Delta m, mod q = 2^45.8) proven inside LaBRADOR's ring mod 2^38 - 107, with 7-bit limbs, partial products, quotients and carries. `python3 gadget_ct.py` (no argument) checks every equation over Z and the `int16` bound; mutant control: dropping the quotient from one column is caught (`column 3, 2`); changing `Delta` is an equivalent mutant (the instance is built with the same constant). |
| `gadget_p2.py` | Arm A cost model of one permutation of the pool's Poseidon2-type hash (t = 16, x^3, R_F = 10, R_P = 35) on binary limb wires. |
| `paper_membership.py` | The paper's own membership benchmark through the Python frontend. |
| `logstat.py` | Shape of a recorded statement (vectors, coefficients, constraints). |
| `est/` | `lab_est.py`, `run_est.sh`: the vendored lattice-estimator on the instances LaBRADOR's rank rule accepts, and on the MLWE of the zero-knowledge round (docker Sage image of `pqz-core/pqzl/params/run.sh`). |
| `runs/` | `build-info.txt`, `2026-12-22-arm-a-summary.txt`, `2026-12-22-arm-b-summary.txt`. |
