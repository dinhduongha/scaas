# pqz-ffi

`pqz-ffi` is the library a blockchain node loads to verify PQZ proofs: it is the `PQZ` precompile. It is the one
entry point in front of both proof systems: it decodes the input with [`pqz-stmt`](../stmt/README.md), reads the
statement's `proofSystemId` and sends the proof to the PQZL or the PQZH verifier. The node calls it through one C
function; Rust code and wallets can use its Rust API, and the feature `prove` adds key generation, encryption and
proving for clients. For the terms used here (op, form, `proofSystemId`, SV) see the glossary in the
[pqz-core README](../README.md); for how the precompile sits on the SCaaS testnet see its
[§3](../README.md#3-two-proof-systems-one-precompile).

- **Plan and specification:** P6e plan Task 7, decisions D10 / R5; [pq-zero-knowledge.md](../../docs/contracts/pq-zero-knowledge.md)
  §9.1, CTR-PQZ-0010. The node side is P6f, the client side (`prove`) P6h.
- **Byte layouts:** the input, the output, the decoder rules and both proof formats are specified byte by byte in
  [pq-zero-knowledge.md §8.1 "Serialization v1"](../../docs/contracts/pq-zero-knowledge.md#serialization).
- **Language:** Rust 1.100.1, safe code apart from the C ABI entry, the worker's job hand-off and (feature `pqzl-c`
  only) the calls into the PQZL C core.
- **PQZL backend (CTR-PQZ-0009):** the Rust crate [`pqzl`](../pqzl/rust/README.md) by default (feature `pqzl-rust`,
  since 2026-10-18); the C core is opt-in (feature `pqzl-c`). Both give the same proofs and verdicts. See "PQZL
  backends" below.

How one call flows. Ops 1–5, the multi-recipient transfer (`R_TXM`, op 7) and the taxed payment (`R_TX_TAX`, op 16) verify a proof; op 6 is the self-test.
The status numbers are explained in the next section.

```mermaid
flowchart LR
  IN["input: op ‖ be32 len ‖ stmt ‖ proof"] --> R{"len > MAX_INPUT?"}
  R -->|yes| RV["revert (status 1)"]
  R -->|no| CU["catch_unwind<br/>(a caught panic: …00, status 3)"]
  CU --> D["pqz_stmt::decode_input (D5, D15, R6)"]
  D -->|"06 00000000"| S["self-test (cached)"]
  D -->|"PQZL id, ops 1–5 and 7; PQZL tax id, op 16"| L["lock → PQZL specialised verifier<br/>(Rust pqzl::Ctx; C core with pqzl-c)"]
  D -->|"PQZH id, ops 1–5 and 7"| H["pqzh-ligero verify (no lock)"]
  D -->|"reject"| Z["…00"]
  L --> O["…01 / …00"]
  H --> O
```

## Status codes

`pqz_precompile` returns a status and, for status 0, writes a 32-byte answer into `out`: `…01` (valid), `…00`
(invalid) or the self-test hash. `pqz_precompile_bytes` (the counted entry, PQP-0054 "The native boundary") takes a
capacity `cap` and reports in `*written` the bytes it wrote: 32 for every word (ops 1–12, 14, 15 and an op 13 refusal),
64 or 128 for op 13's `APPEND` and 2,048 for its `PATH`; `pqz_precompile` is the same call with `out_len` as the
capacity and the count dropped.

| Status | Meaning | `out` | What the node does |
|---|---|---|---|
| 0 | ok | `out[0..32]` holds `…01`, `…00` or the self-test hash | uses the answer |
| 1 | revert: the input is over the set's `MAX_INPUT` (`pqz_max_input()`: 524,288 B at every set since the R0 review fix, 2026-10-25 (`n2048-kmax1024` had 393,216 B before); largest input at `n2816-kmax65536` 394,117 B, R_TXM M = 8 with the auditor at `MAX_PROOF`); the node takes its limit from the same function (plan 5h Task 8d) | zeroed | the call reverts |
| 2 | bad arguments (`input` NULL with `len` > 0, `out` NULL, `written` NULL, or `pqz_precompile`'s `out_len` < 32) | nothing written | — |
| 3 | a panic in the decode / verify logic was caught. It is caused by the input, so every node hits it on the same input | `…00` (invalid) | treats the input as invalid and logs it |
| 4 | node fault: a fault of this node, not of the input (see "Faults" below) | untouched, no result | stops block processing; never records the input as invalid |
| 5 | capacity: the result is longer than the capacity given (an op 13 result) | nothing written, count 0, no partial result | the caller's error: calls again with room for the result |

**The Falcon export** `pqz_fndsa_verify(logn, input, len)` (fndsa-precompile spec FP-3; the Merkle hash plan's Task 7b;
UNAUDITED) has its own three statuses (controller call 8), any other value illegal:

| Status | Meaning | What the node does |
|---|---|---|
| 0 (`PQZ_FNDSA_VERDICT_0`) | the word 0: a frame shorter than `PK + SIG`, `pk[0] ≠ logn`, `sig[0] ≠ 0x30 + logn` (no library call), or falcon-rs's `FALCON_ERR_FORMAT` / `FALCON_ERR_BADSIG` | answers the word 0 |
| 1 (`PQZ_FNDSA_VERDICT_1`) | the word 1: falcon-rs's padded `falcon_verify` returned 0 | answers the word 1 |
| 2 (`PQZ_FNDSA_FAULT`) | never a word: a degree other than 9 / 10, `input` NULL with `len` > 0, any other falcon-rs code (`SIZE`, `BADARG`, `INTERNAL`, `RANDOM`, unknown) or a caught panic | stops block processing |

The function is thread-safe. Natively it never unwinds or aborts. The wasm32 build is `panic = abort`, but it is for
clients only; a native build with `panic = abort` is a compile error.

## API

| Entry | What it does |
|---|---|
| `pqz_precompile(input, len, out, out_len) -> int` (`pqz_ffi.h`) | the C ABI the node calls (P/Invoke); status codes in the table above |
| `pqz_precompile_bytes(input, len, out, cap, written) -> int` (`pqz_ffi.h`) | the counted entry: the same dispatch, the count of the bytes written in `*written` (op 13's results are longer than a word); status 5 when `cap` is below the result's length |
| `pqz_fndsa_verify(logn, input, len) -> int` (`pqz_ffi.h`) | the Falcon precompile's verdict (fndsa-precompile FP-2, FP-3): `logn` 9 (`fndsa512`, pk 897 B, padded sig 666 B) or 10 (`fndsa1024`, 1,793 B, 1,280 B), `input` = `pk ‖ sig ‖ msg`; falcon-rs 0.4.0 `round3` (the vendored 0.3.1 tree, the signer ua-rs's code, features `round3` + `fpemu` as ua-rs's) behind the export's own length and header checks; statuses above. Rust: `fndsa::verify(logn, &[u8]) -> i32`. Feature `test-hooks`: `fndsa::hooks` counts library calls and forces a return code or a panic. Tests: `tests/fndsa.rs` (every `wire` row of `smartcontracts/vectors/fndsa/verify.json`), `tests/fndsa_vectors.rs` (the vector file, falcon-rs's resolved features) |
| `pqz_max_input() -> size_t` (`pqz_ffi.h`) | the build's input limit (`MAX_INPUT` of its parameter set); the node's limit (Nethermind `PqzNative.MaxInput`), so it is never a second literal (plan 5h Task 8d) |
| `precompile(&[u8]) -> Result<[u8; 32], Error>` | the same in Rust: `Error::Revert`, `Error::NodeFault`, `Error::Capacity` (an op 13 result, longer than a word); a caught input-caused panic gives `…00` |
| `precompile_bytes(&[u8]) -> Result<Vec<u8>, Error>` | the one dispatch's whole answer in Rust (a word, or an op 13 result) |
| `decode(&[u8])` | `pqz_stmt::decode_input` (the crate re-exports `pqz_stmt` as `stmt`) |
| `verify_input(&[u8]) -> Result<bool, NodeFault>` | decode, then run the id's verifier (ops 1–5 and 7; op 16 under `PQZL_TAX_ID` only, never `PQZL_TAX_SPLIT_ID`) |
| `pqz_offchain::verify_offchain(&[u8]) -> Result<bool, NodeFault>` (crate `offchain/`) | the off-chain verifier's entry (three-key spec K3-0004; UNAUDITED): `verify_input` plus `PQZL_SPLIT_ID` (the split transfer of opening tokens, `R_TXS` / `R_TXS0`) and `PQZL_TAX_SPLIT_ID` (their taxed payment, op 16 `R_TX_TAX`), which the precompile never serves, same decode, same verifiers; an input-caused panic gives `false`. A crate of its own because the plugin's library carries the checksums of this crate's sources in its debug info (an edit here, a comment too, moves `ExpectedLibrarySha256`). Tests: `offchain/tests/offchain.rs`; `vectors/replay_wasm.mjs` (wasm32); `negative.json` `split_rows` |
| `pqzl::verify_fast` / `pqzl::verify_generic` / `pqzh::verify` | the verifiers, on already-decoded parts. The generic PQZL verifier is only the reference for the differential test; it is never on the precompile path (R5) |
| `selftest::selftest()`, `selftest::report()` | `OP_SELFTEST` (P6e D13); see "Self-test" below |
| feature `prove`: `prove(op, stmt, wit, rnd32)` | proves with PQZL (`pqz_prove` / `pqzl::Ctx::prove`) or PQZH (Ligero), chosen by the statement's id; deterministic and hedged (CTR-PQZ-0019) |
| `pqzl::keygen`, `pqzl::enc`, `pqzl::dec`, `pqzl::keypair_from_secret` | key generation, encryption and decryption from seeds (spec §4.2, `pqz_keys.c` / `pqzl`'s `keys.rs`). In every build, because the self-test uses them; not on the verify path. `dec` and `dec_win` (digits and noise) are `pub` only under feature `hazmat` ([CLI-UAL-0042](../../docs/clients/ua-libraries.md#CLI-UAL-0042)): the vectors, the tests (`test-hooks` implies it) and ua-rs's private decrypt path enable it |
| features `pqzl-rust` + `pqzl-c` together: `pqzl::c::*` | the C core next to the Rust one (`pqzl::`), for differential tests and the fuzz mode `pqzl-diff` |
| feature `prove`: `fixture::{wit_key, wit_debit, wit_ds, cases, digest_lines}` | the witness layouts of the prover API (R3), and one honest instance of every form, built from seeds (for the tests, the bench, the wasm32 run and the vector generator of P6e Task 11) |
| feature `prove`: `fixture::{wit_multi, multi_case, multi_cases, recipients_hash}`, `pqzl::{enc_group_seed, enc_multi}`, `memo::{seal, open}` | the multi-recipient transfer (`R_TXM`, op 7; P6-ANON S3): encryption per group of legs (P6-ANON D13: group seeds; first the legs, then `pk_f`, then the auditor copies), the `R_TXM` witness layout, `recipientsHash`, the sender memo of spec §5.4; one honest case per built (M, auditorOn) of each id |
| feature `prove`: `pqzl::enc_leg_seed`, `opening::{leg_seed, enc_split, coins, Sealer, seal, open_kem_seed, open_kem_pk, check_recipient, check_auditor, taken}` | opening tokens (spec three-key model K3-0004, K3-0006, K3-0006b, K3-0007; UNAUDITED): the leg seed and split randomness of op 1, the deterministic sealed opening (CTR-UA-0032's hybrid KEM + one-shot AES-256-GCM): a sender seals with `Sealer::seal_leg` (it derives `seed_leg` from `seed_enc` itself and refuses a second credit under one `seed_enc`, `SeedReused`, CTR-PQZ-0040's repeat guard); the raw `seal` is the deterministic primitive under it, which the holder check re-seals with and which a sender must not call directly, the opening KEM seed, and the holder check / auditor tool, which take public bytes and the opening KEM seed only (never the PQZ secret) and give one outcome per failure; `opening.json` in the vectors. Tests: `tests/opening.rs` |
| feature `prove`: `opening::Sealer::build_tax`, `tax::{Payment, Party, Reference, EnvelopeTo, Built, Group, check_recipient, check_auditor, RefContext, open_envelope, open_own_envelope}`, `fixture::{tax_case, tax_cases}` | the taxed payment (op 16; spec 2026-12-22-pqz-taxed-payment PTX-0011, PTX-0016, PTX-0022; UNAUDITED): one call encrypts, seals the openings of an opening token and the reference (envelopes, or the group's `sealedRef`), behind the guard "one `seed_enc` builds one payment", in every form. Reading: `tax::check_recipient` / `check_auditor` are the holder check of a group's credit (public bytes and the opening KEM seed; one `Ok(None)` for every failure, a fault apart) and the only source of the seed `RefContext::open` takes; the sender reads with `RefContext::open_own` and `open_own_envelope`. Nothing else of the route is public without `test-hooks` (`compile_fail` doctests). What the call leaves to its caller (key registration, equal opening KEM keys, the terms, the statement's words) is in its doc. `fixture::tax_case`'s `memoHash` is a stand-in. Tests: `tests/tax_groups.rs`, `tests/tax_guard.rs`, `tests/tax_envelope.rs` (`smartcontracts/vectors/tax/envelope.json`), `tests/tax_read.rs`, `tests/tax_fault.rs` |

## Inside

**PQZL backends (CTR-PQZ-0009, owner 2026-10-18).** `src/pqzl.rs` is one API over two byte-for-byte equal cores:

- **Rust, the default** (feature `pqzl-rust`, `src/pqzl/rust.rs`): the crate `pqzl` (`pqz-core/pqzl/rust`). No C is
  compiled: `cc` is an optional build-dependency, and `build.rs` compiles the C core only under `pqzl-c`
  (`run.sh` prints the dependency graph to show it).
- **C, opt-in** (feature `pqzl-c`, `src/pqzl/c.rs`): the C core, the reference. Select it alone with
  `--no-default-features --features pqzl-c` (or `PQZL=c` for `run.sh` and `vectors/run.sh`); `PQZL=rust` selects the
  Rust core alone explicitly.
- **Both** (`--features pqzl-c` on the default): `pqzl::` is the Rust core and `pqzl::c` the C core, in one binary
  (the fuzz mode `pqzl-diff`, `../fuzz/README.md`).

The node image (`../nethermind/Dockerfile`) builds this crate with `pqzl-rust` and the set `n2304-kmax4096` (build arg
`PQZ_SET`, since plan 5h Task 8d) and copies `pqz-core/pqzl/rust` (its Docker build is checked in the Rust port's Task
12). The SCaaS testnet runs that library: image `2.2.0-pqz5` since 2026-10-26 (`../nethermind/README.md`).

**Lock (STATUS.md Open 6).** Every PQZL call runs under one process-wide `Mutex`, on one worker thread with a 16 MiB
stack, with either backend; PQZH needs no lock. The Rust backend keeps one `pqzl::Ctx` for the process (A, each
relation's keys and the specialised verifier's tables, built at first use; about 41 KB inline, so boxed): one locked
`Ctx` rather than one per thread, because the node calls the precompile from several threads and a per-thread `Ctx`
would build and keep a full cache set per thread and make a verify's time depend on the thread it lands on. The C
core keeps its arena, base mark, sticky error and SV tables in global variables.

**Arenas (C backend only; STATUS.md Open 2).** The C core works in one fixed memory area (an *arena*), allocated
once:

- `ARENA_SMALL`, 2 GiB (native; 1 GiB until ops 18 and 19, 512 MiB until op 16), verify only: the precompile path. The forms with
  the second auditor raised it by the same rule, at least 1.5 × the peak with every relation's keys and tables loaded (42 of them:
  1,068,615,760 B at n2048-kmax1024, 1,100,704,096 B at n2816-kmax65536: 2.01 × and 1.95 ×; `tests/tax_arena.rs`). Before them, the taxed payment `R_TX_TAX` raised
  it (controller 2026-12-23, [CTR-PQZ-0010](../../docs/decisions/CTR-PQZ-0010.md)'s Change): with every form and op 7 shape and the four
  taxed forms the precompile serves, the peak at n2304-kmax4096 is 397,900,752 B, 1.35 × in 512 MiB; with all eight taxed
  forms 530,738,352 B, 2.02 × in 1 GiB (`tests/tax_arena.rs` asserts ≥ 1.5 ×). The 512 MiB before was sized when the multi-recipient transfer was added (owner
  2026-10-16) at 2.00 × the measured adversarial peak of 268 MB at n2048-kmax1024: the specialised verifier over all six
  forms and every multi-recipient shape, with their keys and tables kept, plus the self-test (run `s3a`); per set
  `tests/verify_only.rs` asserts ≥ 1.5 × under `PQZL=c` (review R4-C2). Measured at the R0 review fix (runs
  `r01a-fix-c-<set>`): peak 289.0 / 296.0 / 303.2 / 306.9 MB at n2048-kmax1024 / n2304-kmax4096 / n2560-kmax16384 /
  n2816-kmax65536, margin 1.86 / 1.81 / 1.77 / 1.75 ×.
- `ARENA_BIG`, native, per set (set.toml `[pqzl_c] prove_arena_mib`, pqz-stmt `C_PROVE_ARENA`; review R1-C2 / R4-C1:
  1 GiB for every set before, below the C peaks at n2560-kmax16384 and n2816-kmax65536): ≥ 1.5 × the gate's C peak
  with every relation loaded (gate step `fnv/c`). **3,192 MiB at every set (owner 2026-12-24)**; before it 2,304 / 2,304 /
  1,792 / 2,048 MiB at n2048-kmax1024 / n2304-kmax4096 / n2560-kmax16384 / n2816-kmax65536. Peaks with the
  eight taxed forms loaded too: 1,514,163,408 / 1,663,265,888 / 1,895,315,888 / 2,160,060,064 B, 1.60 / 1.45 / 0.99 / 0.99 ×
  then, 2.21 / 2.01 / 1.77 / 1.55 × now. The size is address space, not resident memory: a process holds the pages it has
  touched, up to about the peak of what it ran. The first prove or generic verify moves the core to it,
  once. Running out inside LaZer stops the process (a trap: no write may follow a failed allocation), so the prover and
  the generic verifier compute a form's need first (`pqzl::relation_arena`, from its length): over the arena, `prove` gives
  `ProveError::PqzlArena`, which names the backend that proves it, and `verify_generic` a node fault, before anything is
  allocated; where only the keys and tables kept from other relations are in the way, the core starts again. Today that is one form at one set: `aud2m81` (op 18, `M` = 8 with an
  auditor and a second one, eight groups) at n2048-kmax1024, computed 4,186 MB (5 % over the fit). The specialised verifier keeps the form
  (peak 79 MB) and the Rust backend, the default, proves it (`tests/arena_refusal.rs`).
- wasm32 has one 512 MiB arena for both. There, `prove` refuses PQZL multi-recipient transfers above the set's
  `[pqzl_c] wasm_max_legs` (`ProveError::Statement(Reject::Legs)`); larger M is for native clients. Measured: at
  n2816-kmax65536 1 (C wasm32 peaks R_TXM M = 1 / 2 / 4: 481 / 501 / 530 MiB, gate `fnv/cwasm`); at n2048-kmax1024 /
  n2304-kmax4096 / n2560-kmax16384 2 (plan 5h Task 8d part 2b, `pqzl/runs/2026-10-26-t8d2b-cwasm-m2-<set>.jsonl`: the
  arena's high-water mark `pqz_arena_peak` in the production 512 MiB arena, every relation a wallet can prove there loaded
  first — R_REG … R_TX0, R_TXM M = 1 / 2 with and without the auditor; a memory measurement, no timing used): R_TXM M = 2
  peaks 291.7 / 344.7 / 402.2 MiB with the auditor and 303.5 / 356.7 / 413.3 MiB without (the last relation loaded),
  **margin 1.69 / 1.44 / 1.24 ×**; every proof verified. M = 2 alone (a fresh arena) peaks 233.9 / 283.7 / 340.0 MiB.
  The R0 fix round's `PQZL=c` digest runs had shown M = 2 fits (total wasm memory 583 / 607 / 579 MiB, arena included).
  The Rust backend
  has no arena and proves M = 8 in wasm32 too (`WASM_PQZL_MAX_LEGS` = 8 there; its M = 8 prove peaks at 117.4 MiB of
  linear memory, run `d6`, Rust port Task 12, CTR-PQZ-0009).

A poisoned lock is recovered and the core re-initialised (the Rust backend: a fresh `Ctx`). The arena's pages are
reserved, not touched, until the core uses them.

**Faults (controller 2026-10-14).** A failure is either caused by the input or local to the node:

- *Input-caused:* a panic in the decode / verify logic. Every node hits it on the same input, so the answer is `…00`
  with status 3. On this path a Ligero panic unwinds too: the adapter calls `pqzh_ligero::verify_unwinding` (review 3w
  u3-2), so it reaches the same catch (status 3); Ligero's own catch in `try_verify` (which counts
  `pqzh_ligero::ligero::VERIFY_PANICS` and returns false) is for direct callers of the crate, not on `pqz-ffi`'s path. A panic inside the Rust PQZL core is caught on the worker, the `Ctx` is
  dropped and the panic resumes on the caller's thread: status 3, as any other.
- *Node-local* (not a property of the input): `NodeFault`, status 4, no result. This covers: the arena reservation or
  `pqz_init` fails; the worker thread cannot be created, or a job on it panicked; the core runs out of arena
  (`pqz_err == PQZ_ERR_ARENA` after a call; the core is then dropped and re-initialised at the next call); the
  self-test's computation fails (its inputs are fixed); a panic outside the classified region. The host (P6f) stops
  block processing on status 4 and never records the input as invalid.
- A failed Rust heap allocation outside the two verifiers' reserved buffers aborts the process (Rust's allocator;
  the C arenas are reserved fallibly). Inside the Rust PQZL core, every buffer that scales with the input is reserved
  fallibly: a verifier that cannot allocate gives `Error::Memory` (`pqzl::Ctx::try_verify_fast` / `try_verify`), which
  is a node fault (status 4), as the C backend's arena exhaustion, never `…00`; `prove` returns code 2. The PQZH
  verifier (review P-D, 2026-10-19) reserves its buffers that scale with the parameters and the relation (the decoded
  proof, the opened columns, the domains, the challenges, the combination vectors, the per-column buffers) fallibly:
  `pqzh_ligero::try_verify` gives `Err(Oom)`, which `pqzh::verify` maps to `NodeFault` (status 4); the decoded
  statement, the layout tables and the matrix A (k · 512·k B: 512 KiB at `n2048-kmax1024`, built once per process at the
  first PQZH call) are still infallible.
- The C backend's arena exhaustion is graceful (status 4) only in the specialised verifier's own allocations; an
  allocation inside LaZer (A, a relation's keys, the prover, the generic verifier) that does not fit stops the process
  with a trap, before anything is written (review round 2, Q-C; the arenas are sized from measurement with margin).

The test hooks (feature `test-hooks`, never in a production build: `pqzl::TEST_FAIL_WORKER` for both backends; the C
backend's `TEST_ARENA_BYTES`, `TEST_ARENA_FILL`, `reinit`, `arena_bytes`; the Rust backend's `TEST_PANIC`, `drop_ctx`)
inject the faults (`tests/fault.rs`, in its own process, with a denying allocator for the Rust backend).

**Integration.** The C ABI needs no lock from the caller and at most 1 MiB of the caller's stack. A wasm32 wallet that
embeds the `prove` feature must link with an 8 MiB stack (`-zstack-size=8388608`, as in `wasm/.cargo/config.toml`):
wasm32 has no worker thread, so the core runs on the module's own stack. The browser wallet's holder check is its own crate,
`wallet-wasm/` (TODO 3zf; `opening::check_recipient` / `check_auditor` behind safe exports, loaded by `clientkeys`
`src/pqzopenWasm.js`; [signers-clientkeys.md](../../docs/clients/signers-clientkeys.md#pqz-wallet-wasm)); `wasm/` stays the
test harness for a trusted caller.

**Self-test (P6e D13).** Op 6 (`OP_SELFTEST`, input exactly `06 00000000`) returns

```text
keccak256(kat_digest ‖ u8(pqzl_valid) ‖ u8(pqzl_invalid) ‖ u8(pqzh_valid) ‖ u8(pqzh_invalid))
kat_digest = keccak256(A digest ‖ keccak256(pk) ‖ keccak256(u ‖ v) ‖ M ‖ keccak256(fft) ‖ u8(fft_ok))
```

- `kat_digest` covers: the matrix A read from the core column by column (equal to `pqz_kat.py`'s A digest of the set,
  `a_digest` in `selftest.json`; `n2048-kmax1024`: `f176b313…`), KeyGen(`0x51…`), Enc / Dec of 123,456, and one forward / inverse Ligero FFT over 1,634 points.
- The four flags run the precompile path on one compiled-in `R_REG` proof per id, and on the same proof under the
  statement with the last message byte flipped. The proofs are the REGISTER rows of the set's
  `proof_{pqzl,pqzh}.json` (`smartcontracts/vectors/pqz/<set>/`; `n2048-kmax1024`: `smartcontracts/vectors/pqz/`), read by `build.rs` (plan D9: no copy), proved with
  `rnd32 = 0x53…`; the statement is `opTag ‖ id ‖ keccak256("SCAAS-PQZ-SELFTEST-V1") ‖ pk`.
- It is computed once per process. The same hash from either backend; one per parameter set (`selftest.json` `hash`,
  `pqz-core/runs/gate/<set>-fuzz.txt`: `n2304-kmax4096`, the default build: `d6c01fbc…`; `n2048-kmax1024`: `37c45f20…`;
  `n2560-kmax16384`: `fb14244d…`; `n2816-kmax65536`: `1e69e3cd…`, PQZL only, so its PQZH flags are 0 and there is no
  Ligero FFT). It covers verdicts, not proof bytes, so the `proofSystemId` bump of plan 5h Task 8d left each set's hash
  unchanged; the R0 review fix changed every set's hash (KeyGen V2 puts the set's name in the key stream, review R2-C3,
  so `pk` and the ciphertext changed; before it: `23d7a1db…` / `ed910a2c…` / `167c772e…` / `0aa1dfe2…`).
- After a prover change, regenerate the vectors (from the repository root:
  `scripts/capped pqz-core/ffi/vectors/run.sh <label> write`), which rebuilds the crate; the test `selftest_vectors`
  checks that a fresh prove equals the compiled-in proofs.

**Vectors (P6e Task 11).** `src/bin/pqz-vectors.rs` (feature `prove`) writes the test vectors of the build's set in
`smartcontracts/vectors/pqz/<set>/` (`n2048-kmax1024`: `smartcontracts/vectors/pqz/`; D9, R4). Every value comes from this crate (`pqzl` keygen / enc / dec / `encrypt`,
`prove`), and every expected output from `pqz_precompile` and `selftest::selftest()`. `--check` regenerates them and
compares byte for byte. `vectors/run.sh` runs it together with `pqz_kat.py --check`, `vectors/tamper.py` and the
wasm32 replay `vectors/replay_wasm.mjs` (through `wasm/`, built with the pool circuit cache off: each pool verify
builds its circuit) and, at a set with a pool, `vectors/replay_wasm_cached.mjs` (through `wasm/` built again with
`cache-on-demand`: the pool verifier's values-free pass over a cached circuit; its pool positives valid, its forced
and cheat rows refused).

**C core build (feature `pqzl-c`).** `build.rs` compiles
`../pqzl/src/{pqz_lazer,pqz_ntt,pqz_arena,pqz_rel,pqz_keys,pqz_sv}.c` with the flags of `pqzl/build.sh` (clang,
`-std=gnu11 -O2 -fno-builtin -fno-math-errno -ffp-contract=off -DPQZ_SV`, natively also `-fstack-protector-strong`,
no `-march`). It assembles `lazer.h` the way `pqzl/build.sh` does, and runs
`../pqzl/check_symbols.sh` on the archive: the build fails on `malloc`, stdio, libm, GMP or MPFR. For wasm32 the core
is freestanding: `csrc/wasm_ti3.c` adds the branch-free 128-bit helpers of `pqz_wasm_rt.c` (the prover shifts by
secret amounts; these override the weak ones of `compiler_builtins`), and Rust provides `mem*`.

## Run

The first command runs from the repository root; the others run from `pqz-core/ffi/`.

```sh
scripts/capped pqz-core/ffi/run.sh <label>      # everything below, outputs in pqz-core/ffi/runs/<label>-*
PQZ_SET=n2560-kmax16384 scripts/capped pqz-core/ffi/run.sh <label>   # another set (default n2304-kmax4096)
PQZL=c scripts/capped pqz-core/ffi/run.sh <label>   # the same on the C core alone (PQZL=rust: the Rust core alone)
cargo test --release --offline --features prove,test-hooks -- --nocapture
cargo run --release --offline --features prove,test-hooks --example ffi_bench 200       # JSON lines: verify p50 / p99
(cd wasm && cargo build --release --offline --target wasm32-unknown-unknown)
node wasm/run_wasm.mjs wasm/target/wasm32-unknown-unknown/release/pqz_ffi_wasm.wasm 3   # = the native digest lines
```

**What `tests/ffi.rs` covers:**

- an honest round trip of every form of `PQZL_ID` and `PQZH_ID` (PQZL 8 forms = the six single relations + REFRESH +
  AUDITOR; PQZH the same 8) and of every built multi-recipient shape (PQZL M ∈ {1, 2, 4, 8}, PQZH {1, 2, 4}, auditor on and off);
- `multi_limits_and_memo`: the worst-case multi-recipient inputs against `MAX_INPUT`, the PQZH (M = 4, auditor on)
  boundary, oversize M refused, and the memo;
- every decoder rejection: each D15 / R6 rule with its `Reject`; op / opTag / id confusion; lengths ± 1;
  `MAX_PROOF + 1`; truncated, extended and bit-flipped proofs; the other system's id (at a set without PQZH another set's PQZL id); framing; `MAX_INPUT + 1` =
  revert;
- the PQZL differential test (SV against the generic verifier, through the FFI, on honest and mutated proofs);
- the C ABI's arguments; `pqz_ffi.h`'s constants;
- the self-test (A digest = `pqz_kat.py`'s), and that the compiled-in self-test proofs equal a fresh prove;
- the precompile path on a 1 MiB caller stack;
- node faults (`tests/fault.rs`): a failing worker (both backends) and an 18 MiB fixed arena (C backend) give status
  4 with `out` untouched; at the same fixed size a fresh C core verifies `R_REG` after the fault; Rust backend: a
  denied `Ctx` allocation and denied cache allocations (≥ 1 MiB, `Error::Memory`) give status 4, a panic in the core
  (hook `TEST_PANIC`) gives `…00` / status 3; everything verifies again afterwards;
- the digest lines (the native half of the native = wasm32 byte-equality check).

**What `tests/verify_only.rs` covers** — the production configuration: a fresh process that never proves (C backend:
on the 512 MiB arena), with its inputs made by a child process.

- The whole corpus through the C ABI: every rejection, framing, the honest inputs, the self-test, and the 10,240
  inputs of the abort-freedom generator (random, random-proof and edited inputs).
- The generator again from 8 threads and on a 1 MiB caller stack, then 5,000 repeated mixed calls.
- Expected: identical results, no status 3 or 4, only the unedited honest inputs valid; C backend: `arena_used()`
  constant after every call and `arena_peak()` constant; Rust backend: the process heap (a counting allocator in the
  test) within 4 KiB of its value before the 5,000 calls after every one of them, their peak at most the warm-up's.
- C backend: arenas filled with 0x00 / 0xA5 / 0x5A before `pqz_init` (in child processes) give identical digest lines
  and corpus results (the Rust core has no arena and no uninitialised memory).

## PQZH adapter

Everything that names the Ligero API is in `src/pqzh.rs` (`PARAMS = Params::proven()`, `verify`, `prove`, `fft_kat`).
A set without PQZH (`n2816-kmax65536`: feature `pqzh` off) builds `src/pqzh_none.rs` instead: the same API, fail-closed
(no PQZH id is known there, every PQZH input is `…00`, no prover, an empty FFT part in the self-test).
Since `p6e-b3` (merged, run `ffi1e`), Ligero decodes through `pqz-stmt` and has all six relations, so PQZH covers
every form. The switch did not change its proof bytes for the self-test vector (`selftest_vectors`).

Results: [STATUS.md](../STATUS.md) §"`pqz-ffi`"; run logs in `runs/`.
