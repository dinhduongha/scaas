# Proof benchmarks in one command

```sh
scripts/bench/run.sh                          # --quick, every kind, set n2304-kmax4096
scripts/bench/run.sh --full my-machine        # more samples, with a label
scripts/bench/run.sh --only pqzl,pqz-pool --set n2560-kmax16384
```

It builds the benches the repository already has, runs them one at a time under [`scripts/capped`](../capped), and prints one
table per kind: the operation, its proof size, the prove time (p50), the verify time (p50, p99) and the peak memory, with the
machine, the commit and the set. A line per step says what runs, with a heartbeat every 30 s. `UNAUDITED` measuring code.

> **Timing is comparable only on an idle machine.** Stop the other heavy work first. The run prints a warning, and
> `summary.json` says `"busy": true`, when the 1-minute load at a step's start was above a quarter of the cores.

| Kind | What it measures | Bench called |
|---|---|---|
| `pqzl` | PQZL (lattice) prove and verify in Rust: the single-operation relations, op 7 at every shape, the split form | `pqz-core/pqzl/rust/src/bin/bench.rs` |
| `pqz-tax` | the taxed payment `R_TX_TAX`, its eight forms (S split, F fee, A auditor) | the same |
| `pqzl-sv` | the C oracle: generic and specialised verifier, native and wasm32 | `pqz-core/pqzl/sv/bench.sh` |
| `pqzh` | PQZH (Ligero) prove and verify, the same relations | `pqz-core/pqzh/ligero/src/bin/ligero_bench.rs` |
| `ffi` | the verify through `pqz-ffi`'s C ABI, as the precompile calls it | `pqz-core/ffi/examples/ffi_bench.rs` |
| `wallet` | `ua-rs`: a transfer's prove, opening a vault (scrypt), Falcon-1024 and SLH-DSA keygen | `clients/ua-rs/examples/ua_bench.rs` |
| `pqz-pool` | the PQZ anonymity pool's prove and verify per variant | `pqz-core/research/prove-cost`, `pqz-core/research/pool-gap` |
| `pqz-wasm` | the PQZ provers on wasm32 under node: the pool and ops 1 to 7 | `pqz-core/research/prove-cost/run_wasm.mjs` |
| `zether-pool` | the Zether anonymity pool's prove, native and wasm32 (that bench times no verify) | `clients/zether-prover/pool/bench.sh` |

No bench exists yet for classical Zether (`zether`), the PQZ pool's taxed payout, op 17 (`pqz-pool-tax`) and
`pqz-core/fndsa-multi` (`fndsa-multi`): the run lists them as skipped.

| Mode | Samples | Expected time, every kind, idle 8-core machine (an estimate, not measured) |
|---|---|---|
| `--quick` | 3 proofs, 20 verifies; 8 of the 62 pool variants, 5 of the 19 Zether pool circuits | about half an hour the first time, half of it building; the build is kept |
| `--full` | 20 proofs, 200 verifies (10 proofs on wasm32); every variant natively | about two hours |

With so few samples the p99 of `--quick` is about its slowest one; quote figures from `--full`.

Results are in `scratchpad/bench/<label>/` (git-ignored): `summary.txt`, `summary.json`, each bench's own output (`raw/`, and
`sv-*.jsonl`, `zether-pool/` for the two scripts) and `logs/`. The same label again resumes an interrupted run: a step
that passed is not run again. The exit code is 1 if a step failed; the other steps still run and are reported.

Needs `cargo` (the pinned toolchain installs itself through rustup), `python3` 3.11 or newer, and `git`. For some kinds also
`node`, `clang` with `wasm-ld-18` (`pqzl-sv`), and the `wasm-bindgen` version of `clients/zether-prover/pool/Cargo.lock`.
Without one of them that kind prints `skipped: <reason>` and the rest runs. If `vendor/` is incomplete the run fetches the
pinned sources (`scripts/vendor.sh install core`). `zether-pool` refuses to time at a 1-minute load of 6 or more.

`bench.py` is the helper (runs a step, reads the outputs); `python3 scripts/bench/test_bench.py` is its test.
