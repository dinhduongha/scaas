# pqz-core/fuzz

This directory fuzzes the PQZ precompile: it feeds [`pqz-ffi`](../ffi/README.md) millions of random and mutated
inputs and checks that it never crashes and never accepts an input it should reject (CTR-PQZ-0010, "never crash, never
wrong-accept at the boundary"). The precompile runs in its production configuration, so the fuzzing covers the decoder
(`pqz-stmt`), the PQZL core's specialised verifier (the Rust crate `pqzl`, `pqz-ffi`'s default backend since
2026-10-18, CTR-PQZ-0009; the C core until then) and the PQZH Ligero verifier. The mode `pqzl-diff` links both PQZL cores
and compares them on every input (see "Mode `pqzl-diff`"). The long campaigns run locally,
on the owner's machine; CI runs only a short smoke test (see "Run"). For the terms used here (op, form, SV,
`proofSystemId`) see the glossary in the [pqz-core README](../README.md).

- **Plan:** P6e plan Task 10, decision D12; the multi-recipient transfer (`R_TXM`, op 7) is covered since P6-ANON S5;
  the Rust core and the mode `pqzl-diff` since the PQZL Rust port, Task 11.
- **Words used here:** a *target* is one libFuzzer entry point; an *oracle* is the code that decides whether a result
  is wrong (`src/lib.rs`); an *edit script* is a short fuzzer input that describes edits to a known valid input; an
  *honest input* is a valid input with a valid proof from the set's vectors.

```mermaid
flowchart LR
  S["edit script / raw bytes"] --> T["targets/&lt;target&gt;.c<br/>(libFuzzer)"]
  T --> O["src/lib.rs oracles"]
  O --> A["pqz_precompile (C ABI) ×2"]
  A --> D["pqz-stmt decode"]
  D --> L["PQZL: Rust core (pqzl)"]
  D --> H["PQZH: Ligero (Rust)"]
  O --> G["sampled: generic PQZL verifier"]
  O --> X["mode pqzl-diff: C core, ASan + UBSan<br/>verify-only arena 2 GiB<br/>verdict and test_mutate = Rust"]
  O --> C["codecs: parse ⇒ encode = input"]
```

## Targets

There are three targets. Each one has its own input format and extra checks, on top of the common checks in the next
section.

**`precompile`** — raw bytes straight into `pqz_precompile`.

- `targets/precompile.c` calls the C ABI itself.
- `-max_len` = the set's `MAX_INPUT` + 4,096 (set.json `max_input` 524,288 at every set since the R0 review fix, so
  528,384; 397,312 at `n2048-kmax1024` before), so the revert path is reached and no honest seed is truncated.
- Seeds: the vectors' honest and negative inputs (the multi-recipient ones included) and `06 00000000` (the
  self-test).
- Extra checks: none.

**`mutate`** — an edit script of at most 512 B, applied to one of the set's honest inputs (PQZL and PQZH × 8 forms, the
fee-0 forms, every built multi-recipient (id, M, auditorOn), the op 7 disclosures, and at `n2048-kmax1024`
`regress/valid/`; see "Inputs").

- Byte 0 picks the honest input.
- Byte 1 picks the mode: edits anywhere, including the op and the length field / one decoded PQZL proof field changed
  and re-encoded by `pqz_test_mutate` (the backend's: `pqzl::test_mutate` of the Rust core; multi-recipient proofs
  too: relation code `PQZ_REL_TXM`), then edits / statement only / proof only.
- Then follow `[off lo, mid, hi, xor]` edits and an optional truncate or extend.
- Extra check: on every 256th mutated PQZL input that decodes, the PQZL specialised verifier (whose verdict is the
  precompile's) must agree with the generic verifier (both the Rust core's).

**`codec`** — an edit script of at most 512 B, applied to an honest statement, precompile input, bundle, opening or
PQZL proof (multi-recipient statements, inputs and proofs included).

- `byte 0 % 5` picks the codec; `(byte 0 / 5) << 4 | byte 1 & 15` picks the honest input.
- Extra check (D15, canonical encoding): whatever a decoder accepts must re-encode to exactly the input:
  - `pqz_stmt::parse` ⇒ `encode`, with the form's op and length (multi-recipient: `multi_len(M, auditorOn)`);
  - `decode_input` ⇒ `input(op, stmt, proof)`, and it agrees with `parse`;
  - `legacy_parse_bundle` ⇒ `encode`; `legacy_parse_opening` ⇒ `legacy_opening` (the legacy codecs, early audit PQH-2);
  - the PQZL proof decoder `pqz_decproof` ⇒ `encproof` gives the same bytes;
  - each decoder runs twice, with equal results.

## Common checks (every target, every input)

The common oracle is in `src/lib.rs`. A violation aborts, which libFuzzer reports as a crash.

- **No panic anywhere.** The panic hook aborts, so a panic that `pqz-ffi`'s `catch_unwind` (status 3) or Ligero's
  own catch would hide in production becomes a finding. Overflow checks and debug assertions are on in the fuzz build.
- **Status.** Never 3 (an input-caused panic) or 4 (a node fault: worker, C arena exhaustion). Status 1 (revert)
  exactly for the inputs over `MAX_INPUT`.
- **Determinism.** Every precompile input runs twice and must give the same status and output.
- **Verdict.** `…01` exactly for the unmodified honest inputs, the set's self-test hash for `06 00000000` (e.g.
  `d6c01fbc…` at `n2304-kmax4096`; every set: `../ffi/README.md`, "Self-test"), and `…00` for everything else. A modified input that verifies is a wrong accept or a malleable encoding.
- **Arena bound (mode `pqzl-diff`; the Rust core has no arena).** The C core runs on the verify-only arena, as in a
  long-running node: `ARENA_SMALL` = 2 GiB since ops 18 and 19 (1 GiB from op 16, 512 MiB from P6-ANON S3, 144 MiB in the P6e campaigns below). A warm-up pass
  first builds the keys and tables of every form and every multi-recipient shape. The arena's high-water mark must
  then stay ≤ `ARENA_SMALL` / 1.5, the margin the arena was sized with: 1,365 MiB = 1,431,655,764 B now, 682 MiB from op 16, 341 MiB from P6-ANON S3,
  96 MiB in the P6e campaigns. The run prints the maximum seen, because the peak depends on the input (`STATUS.md` Open 2).

## Mode `pqzl-diff`

`PQZ_FUZZ_MODE=pqzl-diff` for `build.sh` and `run.sh` (binaries `pqz-core/build/fuzz/<target>-pqzl-diff`, cargo
feature `pqzl-diff` of this crate = `pqz-ffi`'s `pqzl-c` next to `pqzl-rust`): both PQZL cores in one binary. The
precompile runs on the Rust core (production); the C core (`pqz_ffi::pqzl::c`, ASan + UBSan) is the oracle:

- every input that decodes as PQZL: the C core's specialised verdict = the precompile's;
- every `pqz_test_mutate` (mutate mode 1, codec 4): the C core's bytes (or "does not decode") = the Rust core's;
- the warm-up: every honest PQZL input valid in the C core too; the C arena bound as in "Common checks".

Its log lines: `pqz-fuzz init … mode pqzl-diff …` and the summary's `PQZL verdicts C = Rust`,
`pqz_test_mutate C = Rust`.

## Inputs

`seeds.py` rebuilds the inputs from the set's vectors (`smartcontracts/vectors/pqz/` for `n2048-kmax1024`,
`smartcontracts/vectors/pqz/<set>/` for the others; P6e D9, P6-ANON S4; `PQZ_SET`, default `n2304-kmax4096`) at the
start of every run. It is light: it uses `pqz_kat.py`'s helpers, and the fuzz process never proves.

- **The honest inputs** (`pqz-core/build/fuzz/honest.bin`; per set 52 / 51 / 51 / 27 at `n2048-kmax1024` /
  `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536`, the gates' `pqz-fuzz init` lines in
  `pqz-core/runs/gate/<set>-fuzz.txt`):
  - P6e's 24: `proof_pqzl.json` and `proof_pqzh.json`, 8 forms each, and the 4 fee-0 forms of `fee0.json` under both
    ids (at `n2816-kmax65536`, which has no PQZH, only the PQZL rows, here and below);
  - 19 multi-recipient (`R_TXM`) rows: `proof_pqzl.json` 11 (M ∈ {1, 2, 4, 8} × auditor on / off, and 3 special
    cases), `proof_pqzh.json` 8 (M ∈ {1, 2, 4}); the statements come from `statement_transfer_multi.json`; oversize M
    is never built;
  - the op 7 disclosures of both ids (R0 review fix: `statement_transfer_multi.json` `disclosures`);
  - at `n2048-kmax1024` only, the files of `regress/valid/`.
- **The `precompile` seeds:** those inputs, plus `06 00000000`, `0f 00000000`, every row of the set's `negative.json`
  `rows` and one valid op 13 input whole (`merkle-000`, below). No split transfer (`PQZL_SPLIT_ID`, which the
  precompile never serves). The target's 32-byte buffers are prefilled with a non-zero sentinel: a valid op 13 input
  (its result is 64, 128 or 2,048 bytes) must answer `PQZ_FFI_CAPACITY` with nothing written, a malformed one the zero
  word.
- **Target `offchain`** (three-key spec K3-0004; UNAUDITED): raw bytes into `pqz_offchain::verify_offchain` (the off-chain
  verifier's entry, `ffi/offchain`) twice; oracle: no panic, no node fault, the same result twice, `true` exactly for
  the honest inputs above or an honest split input. Its honest split inputs: `<build>/honest_split.bin`, the set's
  own `proof_pqzl_split.json` rows (2 at every set; the init checks each is valid off-chain and refused by the
  precompile); its seeds: the honest inputs, the honest split inputs, `negative.json`'s `split_rows` and one decodable statement per form
  of op 16 (`form-*`: the only fuzzed way into the split id's four, `PQZL_TAX_SPLIT_ID`).
  `run.sh offchain <seconds>`.
- **Targets `pool_op8` … `pool_op12`, `pool_op14`, `pool_op15`, `pool_op17` and `pool_op20` … `pool_op22`** (pqz-pool L1 Task 25, PQP-0050 / PQP-0051;
  UNAUDITED; op 15 the pool self-test, op 13 until the owner's numbering of 2026-12-08): one per pool op,
  `targets/pool_op<op>.c` (shared body `targets/pool_op.h`) fixes the op byte and feeds `u8(op) ‖ data` into the
  precompile entry twice; the `precompile` oracle checks it. The pool's honest inputs (`<build>/pool_honest.bin`): every
  stored positive of `smartcontracts/vectors/pqz-pool/<set>/stmts.json` and `stmts-aud2.json` (none at a set without
  a pool, which the init checks against `HAS_POOL`), each checked valid through the precompile and off-chain at init;
  op 15 answers `pqz_ffi::selftest::pool_digest()` for exactly `0f 00000000` and `…00` for every other input (the
  oracle's `expect`, test `op15_expectation_exact`). Seeds (without the op byte): the op's positives, its `forced.json`
  rows and the `negatives.json` and `negatives-aud2.json` rows whose rebuilt input (its `inputBytes` / `inputSha3` checked) has that op byte;
  `pool_op15`: `00000000` and two neighbours; `pool_op17` (the taxed payout, spec 2026-12-22-pqz-pool-taxed-payment): also one
  decodable statement per form and matrix, and `pool_op22` (the taxed payout with the second auditor) the same; op 22's opening-only
  positives are among the honest split inputs (valid off chain, refused by the precompile). `run.sh pool_op<op> <seconds>`. `run.sh pool_op15` first replays the
  four-zero-byte seed once at a set with a pool (`pool_op15_seed_digest`): the callback reports what it saw through
  `PQZ_FUZZ_OBSERVE`, and the runner requires the input `0f00000000`, both statuses `PQZ_FFI_OK` and both words equal
  to `selftest.json`'s non-zero digest; no observation fails.
- **Target `tax_op16`** (the taxed confidential payment `R_TX_TAX`, spec 2026-12-22-pqz-taxed-payment; UNAUDITED): the body of
  the pool targets with the op byte 16. The precompile serves the forms of `PQZL_TAX_ID` only; those of the split id are the
  target `offchain`'s. Honest inputs: the four of `<build>/tax_honest.bin` (`proof_pqzl_tax.json`), checked valid at init; seeds: one
  decodable statement per form, the eight honest inputs and `negative.json`'s `tax_rows`. `run.sh tax_op16 <seconds>`.
- **Targets `aud2_op18` and `aud2_op19`** (the payments with the second auditor, spec 2026-12-27-second-auditor; UNAUDITED): as
  `tax_op16`, with the op bytes 18 and 19. Honest inputs: `proof_pqzl_aud2.json`'s rows of `PQZL_AUD2_ID` with C's four disclosures,
  in `<build>/tax_honest.bin`; the split id's are the target `offchain`'s. Seeds: one decodable statement per form, those rows and
  `negative_aud2.json`'s. `run.sh aud2_op18 <seconds>`, `run.sh aud2_op19 <seconds>`.
- **Target `pool_merkle`** (the Merkle hash plan's Task 7, PQP-0054 / PQP-0111; UNAUDITED): op 13
  `OP_POOL_MERKLE_HASH`. `targets/pool_merkle.c` feeds `u8(13) ‖ data` into the counted entry `pqz_precompile_bytes`
  twice, each time with a 2,048-byte buffer prefilled with a sentinel. Oracle (`pqz_fuzz_merkle`, `merkle_ref`): both
  calls give the same status, count and bytes, and nothing is written past the count. Within `MAX_INPUT` the answer is
  `PQZ_FFI_OK` with either the result `merkle_ref` computes from the **reference** compression
  (`pqzh_ligero::pool::hash::compress`, the empty subtrees `zeros`) and the tree rules, or the 32-byte zero word for a
  refusal; above `MAX_INPUT` it is the revert. Feature `pool` (`build.sh` sets it at every set with `pqzh = true`;
  without it every op 13 input is a refusal); test `merkle_ref_reproduces_the_rows` (every row of `merkle-op.json`).
  The summary line counts `APPEND` (128 B), `APPEND` (64 B) and `PATH` results and refusals. Seeds: every row of
  `smartcontracts/vectors/pqz-pool/<set>/merkle-op.json` without its op byte (2,202 at `n2304-kmax4096`); at a set
  without the file (`n2816-kmax65536`), the fixed input `0x0d` then 95 zero bytes (here its 95-byte suffix), answered
  `PQZ_FFI_OK` with the zero word. `seeds.py` then reads both targets' op 13 seeds back from disk and fails the run if
  they differ from the file (a multiset, each row as often as the file holds it; the generic seed must be a non-refusal
  row). `run.sh pool_merkle <seconds>`.
- **Target `fndsa`** (fndsa-precompile spec FP-8, the Merkle hash plan's Task 7c; UNAUDITED): the Falcon export
  `pqz_fndsa_verify`, beside the precompile. `targets/fndsa.c` takes the first input byte's low bit as the degree (0:
  `fndsa512`, logn 9; 1: `fndsa1024`, logn 10) and the rest as the raw frame `pk ‖ sig ‖ msg`, and calls the export
  twice. Oracle (`pqz_fuzz_fndsa`): both calls a verdict, 0 or 1 (the fault status 2 or any other value is a finding),
  the same one; a verdict 1 only on a frame of at least `PK + SIG` bytes whose two headers are right (the lengths are
  the oracle's own). The summary line counts per kind the verdicts 1 and the refusals after the length and header
  checks (frames that passed both and answered 0). Seeds: every `wire` row of
  `smartcontracts/vectors/fndsa/verify.json` behind its selector byte (106, at every set); `seeds.py` reads them back
  and compares them with the file as a multiset. `-max_len=68610` (the selector and the longest full frame, 1,280 +
  1,793 + 65,536 bytes, the long timed row of FP-7 revision 10), not the 512 of the edit-script targets; `run.sh`
  refuses, before the campaign, an input longer than that in any directory the campaign reads (the seeds, the work
  corpus, `corpus/fndsa/`, `regress/fndsa/`). `run.sh fndsa <seconds>`.
- **Target `fndsa_multi`** (spec CTR-PQZ-0055, plan 2026-12-13-fndsa-multi-l01 Task 10; UNAUDITED): the fndsa512-multi
  precompile input (CTR-PQZ-0052) through `fndsa_multi::verify` (the crate `pqz-core/fndsa-multi`, not `pqz-ffi`), over
  edited valid inputs. Oracle (`pqz_fuzz_fndsa_multi`): the same result twice; never `Fault`; `Ok` only on an unmodified
  `kat` input and every `kat` input `Ok` (an edited input that verifies is a wrong accept or a malleable encoding). The
  summary line counts the results per refusal name. Seeds: every `kat` and `negative` input of
  `smartcontracts/vectors/fndsa-multi/vectors.json`; `fndsa_multi_honest.bin` the `kat` inputs; `seeds.py` reads both
  back and compares them with the file. `-max_len=1032250` (`MAX_INPUT` 1,028,154 and 4,096 more, so `ProofTooLong` is
  reachable); `run.sh` refuses a longer input as for `fndsa`. Its inputs are above 512 bytes, so `corpus/fndsa_multi/`
  stays empty: the seeds come from the vectors at each run. `run.sh fndsa_multi <seconds>`.

`regress/valid/` holds valid inputs from outside the vectors, which the oracle must know as honest. Today it holds one
file, `fixture-disclose-receiver-rnd33`:

- what it is: the `DISCLOSE-RECEIVER` fixture input of the harness before the vectors existed (PQZL,
  `pqz_ffi::fixture`, `rnd32` = 0x33…);
- how it got here: it was the false finding of `smoke3-precompile` (then `crash-b9881dfc…`). The merge step wrote it
  into the fuzz directory (that step had no `-artifact_prefix`; it has one now), and it sat at the fuzz root from P6e
  Task 10 to P6-ANON S5;
- how it was identified: `runs/2026-10-16-s5-stray-crash.txt` (the generic verifier says valid; it was re-proved
  byte-equal);
- PQZL v3 (lazer#28 fix, 2026-10-19): `crash-b9881dfc…` carried the retired v2 id, so it was re-proved under v3 with the
  same statement (id word aside) and `rnd32`, and renamed: `runs/2026-10-19-fs5-regress-valid.txt`. Re-proved rather
  than deleted, so the honest set stayed at 44 then and the committed `mutate` / `codec` edit scripts keep their meaning.
- B-1 / A-2 (5h Task 8a, 2026-10-21): re-proved again under the new transcript, same statement and `rnd32`
  (`runs/2026-10-21-t8a-regress-valid.txt`).
- The set's own ids (5h Task 8d part 1, 2026-10-23): the statement's id word set to `n2048-kmax1024`'s PQZL id
  (`…/mlwe-d64k32-q42l4/v4`; the v3 id is retired) and re-proved with the same `rnd32`
  (`runs/2026-10-23-t8d1-regress-valid.txt`). It is an input of that set only (`seeds.py` adds it there).
- R0 review fix (2026-10-25): re-proved under that set's `…/v5` id, as `fixture::cases`' DISCLOSE-RECEIVER at the new
  keys (KeyGen V2 changed them, review R2-C3) with the same `rnd32` (`runs/2026-10-25-r01a-regress-valid.txt`).
- Three-key round (2026-11-13): re-proved under that set's `…/v6` id (the v5 id retired), same statement but the id
  word, same `rnd32` (`runs/2026-11-13-three-keys-regress-valid.txt`); the gate's fuzz step had stopped on it
  (`cached honest input does not decode: ProofSystemId`).

## Build (D12)

`build.sh` uses stable Rust 1.100.1 and clang 18: no nightly, no cargo-fuzz.

- **Rust side.** The oracles (this crate, a `staticlib`), `pqz-ffi`, `pqz-stmt`, `pqzl` and `pqzh-ligero` are
  instrumented by rustc's sanitizer-coverage pass on stable flags (`-C passes=sancov-module` with
  `-sanitizer-coverage-level=4`, inline 8-bit counters, PC table, trace-compares). `--target` keeps these flags off the build scripts.
  `panic = "unwind"` stays (pqz-ffi refuses `panic = "abort"` natively); the panic hook turns every panic into an
  abort.
- **C core (mode `pqzl-diff` only).** `pqz-ffi`'s `build.rs` compiles it with its features `pqzl-c` and `fuzz`:
  ASan + UBSan (`-fno-sanitize-recover=all`, without the upstream nits of `STATUS.md` Open 4, as in `pqzl/sv/fuzz.sh`), `-fsanitize=fuzzer-no-link`, and
  `PQZ_TEST_HOOKS` (for `pqz_test_mutate`). Only in this build the symbol scan is skipped, because the sanitizer
  runtime is outside the library.
- **Link.** `targets/<target>.c` and the staticlib are linked by `clang-18 -fsanitize=fuzzer,address,undefined`.

This is the arena build, not `PQZ_DEBUG_MALLOC`. ASan sees the arena as one block, so it does not catch overflows
inside it here; the arena bound is measured instead. The ASan runs on the malloc path are `research/opt/asan.sh` and
`pqzl/sv/fuzz.sh`.

## Run

From the repository root:

```sh
scripts/capped pqz-core/fuzz/build.sh
scripts/capped pqz-core/fuzz/run.sh <precompile|mutate|codec> <seconds> [label]   # log: pqz-core/fuzz/runs/<label>-<target>.txt
PQZ_SET=n2048-kmax1024 scripts/capped pqz-core/fuzz/build.sh                    # another set (default n2304-kmax4096;
PQZ_SET=n2048-kmax1024 scripts/capped pqz-core/fuzz/run.sh mutate 7200 <label>   #  the same PQZ_SET for both)
```

What `run.sh` does:

1. **Corpus.** It fuzzes on a work corpus (`pqz-core/build/fuzz/work/<target>/`, kept between runs) plus the
   committed `corpus/<target>/`, the regression inputs `regress/<target>/` and the run-time seeds. When the honest
   inputs change, the work corpus is dropped: it would hold valid proofs the oracle does not know.
2. **Limits.** `-rss_limit_mb=3072 -malloc_limit_mb=3584`: each C arena is one malloc, and the larger, `ARENA_BIG`, is 3,192 MiB;
   libFuzzer reports a malloc over the limit as an out-of-memory error. `scripts/capped` caps the job at 3 GB of used memory.
3. **Merge.** It merges the work corpus into a minimal covering set and commits its inputs of ≤ 512 B to
   `corpus/<target>/`. That is all of `mutate` and `codec`; the large `precompile` inputs stay in the work corpus and
   are rebuilt from the honest inputs.
4. **Crashes.** A crash input lands in `pqz-core/build/fuzz/crash-<target>-*`. It moves to `regress/<target>/`
   together with its fix.

Run one campaign at a time (`scripts/capped` is a machine-wide lock). "Continuous" means the owner reruns the three
targets one after the other, for example nightly (owner step 2 of the plan).

**Smoke runs.** Two places run all three targets for 60 s each:

- `pqz-core/gate.sh` (the gate A / B checklist, per set): its smoke run merges into `pqz-core/build/fuzz-<set>/corpus/`
  and only reads the committed corpora, because a smoke run is too short to replace the corpora of the 2-hour
  campaigns;
- the CI job `pqz` in `.github/workflows/ci.yml` (added with `gate.sh`, P6e Task 10), on the committed corpora
  (`fuzz/run.sh "$t" 60 ci`). Until then the decision was local runs only (controller 2026-10-14).

## Results

**No finding in any campaign so far**: no crash, sanitizer report, panic, status 3 or 4, nondeterminism, wrong
verdict, differential disagreement or non-canonical encoding. All runs are [measured] on this machine, one process per
target under `scripts/capped`, with ASan + UBSan; logs in `runs/`.

| Run | Target | Time | Execs (exec/s) | Coverage (edges / features) at end | Other |
|---|---|---|---|---|---|
| `2026-10-14-precompile` | precompile (seeds: the fixture's 16 honest inputs, before the vectors) | 60 min | 1,464,429 (406) | 2,122 / 4,133, 349 inputs (32 MB) | 564 valid = unmodified honest |
| `2026-10-15-precompile` | precompile (seeds: vectors, 414) | 45 min | 1,043,633 (386) | 2,124 / 4,219, 346 inputs (31 MB) | 307,654 decoded, 434 valid = unmodified honest |
| `2026-10-15-mutate` | mutate | 45 min | 86,923 (32) | 3,314 / 6,877, 532 inputs | 69,718 decoded; 197 SV = generic differentials |
| `2026-10-15-codec` | codec | 45 min | 367,237 (135) | 856 / 1,553, 277 inputs | 120,328 accepted and round-tripped, 56,597 of them PQZL proofs (`decproof` ⇒ `encproof` = input) |
| `2026-10-16-s5-precompile` | precompile with the multi-recipient transfer (seeds: 776, 342 multi-recipient; 44 honest, 19 multi-recipient) | 120 min | 3,012,684 (418) | 2,269 / 4,697, 401 inputs (43 MB) | 879,386 decoded, 205,263 of them multi-recipient; 3,461 valid = unmodified honest |
| `2026-10-16-s5-mutate` | mutate with the multi-recipient transfer | 120 min | 192,360 (26) | 3,513 / 8,241, 600 inputs | 149,586 decoded, 42,191 multi-recipient; 473 SV = generic differentials, 108 of them multi-recipient |
| `2026-10-16-s5-codec` | codec with the multi-recipient transfer | 120 min | 1,103,090 (153) | 917 / 1,729, 294 inputs | 382,784 decoded, 130,232 multi-recipient; 137,333 PQZL proofs re-encoded byte-equal |
| `rust1-pqzl-diff-precompile` | precompile, mode `pqzl-diff` (Rust core = C core) | 120 min | 1,252,401 (173) | 3,315 / 6,861, 571 inputs (58 MB) | peak RSS 978 MB |
| `rust1-pqzl-diff-mutate` | mutate, mode `pqzl-diff` | 120 min | 134,348 (18) | 4,341 / 9,269, 566 inputs | peak RSS 1,148 MB |
| `rust1-pqzl-diff-codec` | codec, mode `pqzl-diff` | 120 min | 517,545 (71) | 1,142 / 2,165, 304 inputs | peak RSS 890 MB |
| `fs7-precompile` | precompile, mode `pqzl-diff`, PQZL v3 | 120 min | 766,921 (106) | 3,259 / 6,694, 554 inputs (59 MB) | peak RSS 915 MB |
| `fs7-mutate` | mutate, mode `pqzl-diff`, PQZL v3 | 120 min | 86,955 (12) | 4,320 / 9,122, 570 inputs | peak RSS 1,056 MB |
| `fs7-codec` | codec, mode `pqzl-diff`, PQZL v3 | 120 min | 287,503 (39) | 1,152 / 2,194, 323 inputs | peak RSS 811 MB |

**PQZL Rust port Task 11 (`rust1-pqzl-diff-*`, 2026-10-18) and PQZL v3 (`fs7-*`, 2026-10-19, plan `pqzl-fs3` Task 7,
the three targets at once, so exec/s is not comparable).** Mode `pqzl-diff`, 2 h per target, no finding (every
`[fuzz rc=0]`, `[merge rc=0]`); 44 honest inputs (the parameters that are now `n2048-kmax1024`); C arena high-water
mark 268,240,256 B (`rust1`) and 268,297,200 B (`fs7`), bound 341 MiB. No 2-hour campaign has run since the parameter
sets and the R0 review fix; the gates run the 60 s smoke runs per set (`pqz-core/runs/gate/<set>-fuzz.txt`).

**P6-ANON S5 (the multi-recipient transfer, 2 h per target, 2026-10-16/17).** No finding.

- Arena high-water mark: **268,240,256 B (255.81 MiB)** in every S5 run. This is the warm-up peak of the honest
  inputs; the bound was 341 MiB (`ARENA_SMALL` 512 MiB from S3 to op 16).
- Peak RSS 901 / 1,055 / 679 MB (precompile / mutate / codec).
- Slowest `mutate` unit: 15 s, caused by the differential's generic re-initialisation (`-timeout=120`). The
  `crash-mutate-slow-unit-*` files libFuzzer writes for it are not findings.
- Committed corpora after the merge step: `precompile` 12 inputs (424 B), `mutate` 421 inputs (6,740 B), `codec` 246
  inputs (1,727 B).
- `2026-10-16-s5-precompile-interrupted`: a machine reboot stopped the first precompile campaign after ≈ 42 min
  (867,956 execs, no finding, merge step not reached); the campaign was re-run in full.

**Gate A / B smoke runs (2026-10-17).** `pqz-core/gate.sh 2026-10-17` ran the three targets for 60 s each
(`runs/gate-2026-10-17-{precompile,mutate,codec}.txt`): no finding, arena peak 268,240,256 B, as in S5.

**P6e campaigns** (before the multi-recipient transfer).

- Arena: the verify-only arena's high-water mark over every run is **95,169,680 B (90.76 MiB)**, the adversarial peak
  that `pqz-ffi`'s `tests/verify_only.rs` measured (the honest inputs alone: 94,615,600 B). Bound 96 MiB,
  `ARENA_SMALL` 144 MiB (1.59 ×).
- Committed corpora after the merge step: `precompile` 9 inputs (42 B; the large ones are rebuilt), `mutate` 392
  inputs (5,578 B), `codec` 231 inputs (2,259 B).
- Other logs:
  - `smoke*`: short runs while the harness was being built;
  - `2026-10-15-precompile-stale-seed` and the false finding of `smoke3-precompile`: a seed proved by the harness's
    earlier fixture, a valid proof the oracle did not know; `seeds.py` and `run.sh` now drop stale seeds and work
    corpora;
  - `2026-10-15-precompile-interrupted`: the process was killed together with the session after ≈ 248k execs, no
    finding.
