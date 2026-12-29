# Proof and key benchmarks in one command

```sh
scripts/bench/run.sh                            # --quick, every kind, set n2304-kmax4096
scripts/bench/run.sh --full my-machine          # more samples and every variant, with a label
scripts/bench/run.sh --only pqz-ops,pqz-pool --set n2560-kmax16384 --out ../results
```

It builds the benches of the repository, runs them one at a time, and prints one table over every operation, then one table
per kind. The tables are also written to files. `UNAUDITED` measuring code.

> **Timing is comparable only on an idle machine.** Stop the other heavy work first. The run prints a warning, and
> `summary.json` says `"busy": true`, when the 1-minute load at a step's start was above a quarter of the cores.

- [Options](#options) · [Results and how to read them](#results-and-how-to-read-them) · [Part by part](#part-by-part)
- [Installing what it needs](#installing-what-it-needs) · [scripts/capped](#scriptscapped-the-memory-guard)
- [Beside this tool](#beside-this-tool) · [What is covered](#what-is-covered)

## Options

| Option | Meaning |
|---|---|
| `--quick` (default) | 3 proofs and 20 verifies per operation; the pool, the wasm32 rows and the aggregate at chosen variants |
| `--full` | 20 proofs and 200 verifies (10 and 20 on wasm32); every variant. Quote figures from this mode only |
| `--smoke` | 1 of each, to see that everything builds and runs. Its figures mean nothing |
| `--set <set>` | the PQZ parameter set, a directory of [`pqz-core/params/sets`](../../pqz-core/params/sets); default `n2304-kmax4096`, or `PQZ_SET` |
| `--only <kind,…>` | only these kinds, in this order |
| `--out <dir>` | write there; without it the results go to `scratchpad/bench/<label>/` (git-ignored) |
| `<label>` | the name of that directory; default the date, the time and the commit |
| `--measure-gas` | forge also runs the tests that pin the gas tables (default set only; the other sets' gas is measured on CI) |
| `BENCH_CAPPED=1` / `0` | force / turn off [`scripts/capped`](#scriptscapped-the-memory-guard) |

The same label or `--out` directory again resumes an interrupted run: a step that passed is not run again. A directory of
another commit, set or mode is refused. The exit code is 1 if a step failed; the other steps still run and are reported. A
tool that is missing skips its kind with the reason; it is not a failure. A failure of `--measure-gas` means that forge measured
other figures than the committed tables hold; its log names each row.

## Results and how to read them

In the run's directory; the last line printed is the path of `summary.md`.

| File | Content |
|---|---|
| `summary.md`, `summary.txt` | the tables, with the machine, the commit, the set and the date at the top |
| `summary.json` | the same, for a script |
| `raw/`, `sv-*.jsonl`, `zether-pool/` | each bench's own output, JSON lines |
| `logs/` | build output and progress |
| `cases/` | the precompile inputs (`op ‖ length ‖ statement ‖ proof`) the PQZ steps made |

The table "every operation" has one row per operation, and `-` where nothing was measured:

- **prove, verify**: milliseconds, native and wasm32 (under node). p50 is the median. The p99 of a few samples is about the
  slowest one.
- **proof B, statement B**: bytes. The statement is what the contract rebuilds and hands to the verifier; a signature's row
  shows the signature's size under "proof B".
- **prove MiB, verify MiB**: peak memory of each, apart. The line over each kind's table says what is counted: the heap (a
  counting allocator), the whole process, or the linear memory of a wasm32 instance (which never shrinks, so prove and
  verify each get an instance of their own).
- **gas regular, state, total**: the contract call that carries the proof, from the tables committed with the contracts
  (`smartcontracts/evm/test/vectors/sdk_gas/`, `pqz-pool-gas/<set>.json`), whose tests CI runs. They are read, not measured
  again, and the commit of each table is printed below. State gas is EIP-8037's. **fits**: regular gas at most 2^24
  (EIP-7825) and regular + state at most a 60 M block. Which row is used:
  - the token tables hold one row for a transfer with and without an auditor, the dearer one, and are of a PQZL token at the
    default set; PQZH rows and other sets show `-`;
  - the registration's row registers an ML-DSA-87 account and its PQZ key at once, all bytes in state: at the default set that is
    over the 60 M block (`NO`), and the SDK sends it as two transactions;
  - a pool variant shows the token with the fewest options that include the variant's;
  - a signature shows the registry's verify alone; the FN-DSA and SLH-DSA rows are the Solidity verifiers', the ML-DSA rows
    the precompile's.
- **precompile**: the gas price of the precompile for that input, from the calibrated schedule
  `pqz-core/nethermind/chain/engine-pqz.json`; `-` is "not measured".

A number in brackets, as in `[op 16]`, is the precompile's operation code, for a reader who looks for the code.

The last table is the C oracle's arena: the bytes a proof or a verify used beside the bytes reserved for it.

## Part by part

Each command runs from the repository root; `--quick` is the default mode. The time is of one `--smoke` run on a busy 8-core
machine, without the waits for a `capped` slot, so only its order of magnitude means something. `--quick` runs 3 proofs where
that run made 1. `--full` was not timed; expect hours.

| Command | Bench steps | First build |
|---|---|---|
| `scripts/bench/run.sh --only pqz-ops` | 3 min | 2 min |
| `scripts/bench/run.sh --only pqz-pool` | 2 min | the same build |
| `scripts/bench/run.sh --only pqz-wasm` | 3 min | 1 to 2 min |
| `scripts/bench/run.sh --only zether` | under 1 min | 1 to 2 min |
| `scripts/bench/run.sh --only zether-pool` | 9 min, building included | |
| `scripts/bench/run.sh --only wallet` | under 1 min | 1 to 2 min |
| `scripts/bench/run.sh --only fndsa-multi` | under 1 min | 1 to 2 min |
| `scripts/bench/run.sh --only pqzl` | 2 min | 1 to 2 min |
| `scripts/bench/run.sh --only pqz-tax` | 1 min | the same build |
| `scripts/bench/run.sh --only pqzl-sv` | 12 min, building included | |
| `scripts/bench/run.sh --only pqzh` | 1 min | 1 min |
| `scripts/bench/run.sh --only ffi` | 3 min | 6 min |

What each one runs, and the bench behind it. Each can also be run by hand; its header lists its arguments.

- **`pqz-ops`** proves and verifies every token operation: the confidential transfer, the burn, the account refresh, the
  registration, the disclosures (sender, receiver, auditor), the multi-recipient transfer and the taxed payment, with PQZL
  and PQZH. One pair of processes per operation: `op_prove` ([`pqz-core/research/prove-cost`](../../pqz-core/research/prove-cost))
  writes the precompile input, `op_verify` ([`pool-gap`](../../pqz-core/research/pool-gap)) checks it through
  `pqz-offchain`, the call the verifier service answers with, and checks that a changed proof is refused.
- **`pqz-pool`** does the same for the anonymity pool: the hidden deposit, the withdrawals (public amount, two steps, hidden),
  the exits, the auditor's link and the taxed payouts, for each option (association set, creator token, auditor) and hash
  matrix. `--quick` takes 11 of the 74 variants.
- **`pqz-wasm`** runs both groups on wasm32 (`prove-cost/op_bench.mjs`).
- **`zether`** is classical Zether: registration, transfer, multi-recipient transfer, burn, native
  (`clients/zether-prover/examples/zether_bench.rs`) and wasm32 (`smoke/bench.cjs`). The wasm32 module is built with the test
  feature `hazmat` in its own target directory, because the shipped module does not prove; never ship that build.
- **`zether-pool`** is Zether's own anonymity pool: withdrawals, exits, deposit, native and wasm32
  ([`clients/zether-prover/pool/bench.sh`](../../clients/zether-prover/pool/bench.sh)). It refuses to time at a 1-minute
  load of 6 or more, which shows as skipped. wasm32 has no separate verify memory.
- **`wallet`** is `ua-rs`: a transfer and the pool's deposits through the wallet's facade, sign and verify of every signature
  kind, the verify of group signatures (`examples/ua_bench.rs`), and the app keys: scrypt, Argon2id, seal and open, the group
  session and its key refresh at 8 and 64 members (`examples/app_bench.rs`). Its memory is what the operation adds to the
  process.
- **`fndsa-multi`** aggregates 1, 16, 128 (and 1,024 in `--full`) FN-DSA-512 signatures and verifies the aggregate
  (`pqz-core/fndsa-multi/examples/fndsa_multi_bench.rs`).
- **`pqzl`** and **`pqz-tax`** time the PQZL core alone, one process per relation, with the specialised verifier
  (`pqz-core/pqzl/rust/src/bin/bench.rs`); **`pqzh`** the PQZH core (`pqz-core/pqzh/ligero/src/bin/ligero_bench.rs`).
- **`pqzl-sv`** is the C oracle, generic and specialised verifier, native and wasm32
  ([`pqz-core/pqzl/sv/bench.sh`](../../pqz-core/pqzl/sv/bench.sh)).
- **`ffi`** verifies through the C ABI the precompile calls (`pqz-core/ffi/examples/ffi_bench.rs`); a second build with the C
  oracle behind it reads the arena.

Rules for a figure you want to quote: an idle machine, `--full`, one run at a time, in the foreground, a clean commit, and the
set named beside the figure.

## Installing what it needs

The versions are the repository's own pins; the last column is where each one is set. Linux commands are the ones CI runs on
Ubuntu. The repository pins no Homebrew versions, so macOS has no commands here: install the same versions with the tool's own
installer. `pqzl-sv` needs x86-64 Linux.

| Tool | Version | Needed by | Install | Pin |
|---|---|---|---|---|
| Rust | 1.100.1, with target `wasm32-unknown-unknown` | every kind | [rustup](https://rustup.rs); the first `cargo` call installs the version and the target | `rust-toolchain.toml` |
| Python | 3.11 or newer, no packages | the tool itself | `sudo apt-get install -y python3` | `run.sh` |
| git, curl | any | the commit; `vendor.sh` | `sudo apt-get install -y git curl` | |
| Vendored sources | by commit and sha256 | the `pqz-*` kinds, `wallet`, `ffi`, `fndsa-multi`, gas | `scripts/vendor.sh install core kat research && scripts/vendor.sh check core kat research` | `vendor/README.md` |
| clang, lld | 18 | `pqzl-sv`, `ffi`'s arena step | `sudo apt-get install -y --no-install-recommends clang-18 lld-18`, then put `/usr/lib/llvm-18/bin` first on `PATH` | `ci.yml` |
| Node | 26.13.1 | the wasm32 rows | [nodejs.org](https://nodejs.org) | `ci.yml` |
| wasm-bindgen | 0.2.130 | `zether`, `zether-pool` on wasm32 | `cargo install wasm-bindgen-cli --version =0.2.130 --locked`; another path: `WASM_BINDGEN` | the crates' `Cargo.lock` |
| Foundry | 1.9.0 | `--measure-gas` | the release tarball `foundry_v1.9.0_linux_amd64.tar.gz`, sha256 `8d17599b42e3139f1a9c171be3798c4ed8e743ae17b84cc3435e57bf2a51ae99`, unpacked into `~/.foundry/bin` | `.github/actions/foundry/action.yml` |
| .NET SDK | 10.0 (LTS), 10.0.15 or newer | the precompile's calibration only | [dotnet.microsoft.com](https://dotnet.microsoft.com/download/dotnet/10.0) | `ci.yml` |
| Docker | any | `reproduce.sh` and the calibration only | [docs.docker.com](https://docs.docker.com/engine/install/) | |

If `vendor/` is incomplete, the run fetches the `core` group itself; the benches need no other group. In a second work tree,
`scripts/vendor.sh link <main checkout> core kat research` avoids the download.

## scripts/capped, the memory guard

[`scripts/capped`](../capped) runs a command in a systemd scope with a memory limit, and lets only a few heavy commands run at
once. It exists because the machine this repository is developed on kills the whole terminal when memory runs out
(`systemd-oomd`). Nothing in the benches needs it.

`run.sh` uses it where `systemd-run --user` works, and says so in its first line. Elsewhere (macOS, a container, CI) each step
runs directly, still one at a time. `BENCH_CAPPED=0` turns it off, `BENCH_CAPPED=1` demands it. A step killed at the limit fails
with exit code 137; `CAPPED_MEM=6G` raises the limit for a machine with the memory for it.

## Beside this tool

Two measurements have their own scripts, because they need Docker and are part of other procedures:

- **The PQZ reproducibility package**, [`pqz-core/artifact/reproduce.sh`](../../pqz-core/artifact/README.md): builds both proof
  systems, runs their tests and benches and compares them with the committed reference values. `--full` uses the reference's
  sample sizes. The Docker quick run took 75 minutes (2026-10-30). Output: the directory it prints under `pqz-core/`.
- **The precompile's gas price**, [`pqz-core/nethermind/calibrate.sh`](../../pqz-core/nethermind/README.md): times the
  precompile inside the node's image, on the machine that runs the chain:
  `CALIB=1 scripts/capped pqz-core/nethermind/build-image.sh <label>`, then
  `PASS=1 scripts/capped pqz-core/nethermind/calibrate.sh <label>`. Output: `pqz-core/nethermind/runs/`. A pass changes no price;
  the schedule this tool reads changes only by its own procedure.

## What is covered

Every path of proving, verifying, signing or key work a user, an application or a node pays for (inventory of 2026-12-24):

| Path | Measured by |
|---|---|
| PQZ token: transfer, burn, refresh, registration, the three disclosures, multi-recipient transfer, taxed payment | `pqz-ops`, `pqz-wasm`; the cores alone `pqzl`, `pqz-tax`, `pqzh`, `pqzl-sv` |
| PQZ pool: hidden deposit, withdrawals, payout, exits, link, taxed payouts | `pqz-pool`, `pqz-wasm`; the wallet's deposits `wallet` |
| The precompile's C ABI; the verifier service's verdict | `ffi`; `op_verify` in `pqz-ops` and `pqz-pool` |
| Classical Zether: registration, transfer, multi-recipient transfer, burn | `zether` |
| Zether pool: withdrawals, exits, deposit | `zether-pool` |
| Signatures: P-256, Ed25519, secp256k1 (ECDSA, BIP-340), Schnorr on BN254 and BLS12-381, BLS, ML-DSA-44 / 65 / 87, FN-DSA-512 / 1024, SLH-DSA-128s | `wallet`; the registry's gas in the same row |
| Group signatures (MuSig2, FROST, BLS multisignature): the verify | `wallet` |
| The aggregate of FN-DSA-512 signatures | `fndsa-multi` |
| Encrypted chat and vault: seal, open, key wrap, group session, group key refresh, Argon2id, scrypt | `wallet` |
| Solidity verifiers and contract calls: gas | the committed tables; `--measure-gas` |
| The precompile: gas | the calibrated schedule; `calibrate.sh` |

Missing, because no public function runs the path alone yet:

- the wallet facade's proofs for the PQZ pool's withdrawals, payout and taxed payout, and for the taxed payment: the facade has
  no prover for them; the same proofs are measured below the facade in `pqz-ops` and `pqz-pool`;
- the interactive signing rounds of MuSig2, FROST and the BLS multisignature: only the verify is measured;
- key rollover as one operation: its parts, the registration proof and the transfer or burn, are in `pqz-ops`;
- the opening of a holder's multisignature key and the vault's own item functions: the key and seal operations under them are in
  `wallet`;
- the node's own admission checks around a job: its signature checks are the `wallet` rows, the rest is not timed;
- the aggregate of FN-DSA-512 signatures on wasm32, and the Zether pool's verify memory on wasm32.

Not benched yet: the taxed transfer of classical Zether and the taxed payment of the Zether pool. Later, when the feature is
built: the aggregate of FN-DSA-1024 signatures.

To add a bench: print one JSON line per operation in the shape of [`meter.rs`](meter.rs), call it from a `kind_` function of
`run.sh`, and add the kind to `KINDS` in `bench.py`. `python3 scripts/bench/test_bench.py` tests the parsers and tables; CI
runs it.
