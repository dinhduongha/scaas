# Zether anonymity, L0 (core) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build L0 of the Zether anonymity design in `clients/zether-prover`: Poseidon and the note, the deposit,
withdraw (16 variants) and ragequit circuits on PLONK / KZG over BLS12-381 with the commit-and-prove column, the Σ
links and opening proofs of knowledge with their transcripts, the setup and key tools, and the vectors of ZAP-79 that
this layer generates.

**Architecture:** the pool prover is a crate of its own inside `clients/zether-prover/pool/` (controller call 1: `jf-plonk` 0.8.0 is on arkworks 0.5,
`zether-prover` on 0.6, so the two cannot share types). It promotes the spike `clients/zether-prover/research/anonymity/`
(Poseidon, tree, withdraw circuit, `PoolTranscript`, forged fixtures) and adds a copy of `jf-plonk`'s TurboPlonk prover
and verifier carrying the CP column and the quotient masking. The parts that need `zether-prover`'s curve code
(`H_pool` by hash to curve, `poolId`, labels, the transfer statement under the pool `opTag`) stay in `zether-prover`;
the two crates exchange bytes only (EIP-2537 128-byte G1, `Fr32be`).

**Where verification sits (L1):** ZAP-71's table gives L1 **no file and no build**: verification is EIP-2537 on the
chain, no precompile of ours and no verifier service. The Solidity PLONK verifier, the key libraries, the Σ / PoK
verifiers, ZAP-36's per-element checks, ZAP-37's precompile handling and `isSupportedOnThisChain` (with `0x0f`) are the
**contract layer's (L2)**, built in the L2 plan over this layer's keys and fixtures. This plan builds the Rust reference
verifier only as far as the fixtures need it (a fixture is shown live by a reference that accepts it once its check is
dropped).

**Tech Stack:** Rust 1.100.1; `jf-plonk` 0.8.0 / `jf-relation` 0.5.0 / `jf-pcs` 0.3.0 (git tags, MIT, arkworks 0.5) in the
pool crate; arkworks 0.6 in `zether-prover`; Python 3 stdlib (Poseidon constants); wasm32 (`wasm-bindgen` 0.2.130, Node
26 smoke).

**Spec:** [L0 core](../specs/2026-11-30-zether-anonymity-core.md) (ZAP-27 … ZAP-43, ZAP-64, ZAP-65, ZAP-67, ZAP-68,
ZAP-70, ZAP-73), the [overview](../specs/2026-11-30-zether-anonymity.md) (§0 ZAP-71, §2 shared code, §14 vectors,
ZAP-79), and the contract-layer rules this layer computes for its vectors (ZAP-5 `H_pool`, ZAP-6 `poolId`, ZAP-7 tree,
ZAP-9 circuit ids and key digests, ZAP-24 labels) in the [contract spec](../specs/2026-11-30-zether-anonymity-contract.md).
Spike: `clients/zether-prover/research/anonymity/` (plan [2026-11-30-zether-anonymity-spike.md](2026-11-30-zether-anonymity-spike.md)),
research code, BUILT and measured, UNAUDITED.

**Status:** PLANNED (2026-12-02); the specs are SPECIFIED, revised for the owner's watch-only ruling (O4, the
overview's ruling 14). Tasks 1–9 are built on branch `zether-anonymity-build` and Task 10 is uncommitted in its work
tree, on the relation before the key chain; they are reworked as the entry below says. Jellyfish, the CP column, every circuit, Σ link and PoK this
plan builds are **UNAUDITED**; the circuits, the CP column, the links and the verifiers are each an audit unit
(ARCH-POS-14) before the release. Zether ≠ PQZ: the PQZ plan is
[2026-12-02-pqz-anonymity-l0-l1.md](2026-12-02-pqz-anonymity-l0-l1.md); nothing here touches `pqz-core`.

**Branch:** `zether-pool-l0`, its own worktree from `dev` once the L0 spec is merged. Commits local, staged by explicit
path, `git commit --only -- <paths>`, the session's attribution lines, no `Signed-off-by`. No push, no merge.

**Rework of the tasks built before O4** (owner 2026-12-02; review X-1 of the O4 review). Tasks 1–9 were committed on
`zether-anonymity-build` (head `61e736a25`) and Task 10 is in its work tree uncommitted (`withdraw.rs`, `creator.rs`,
`tests/withdraw.rs`, a new `tests/variants.rs`), with `a = hash2(OWNER, nk, 0)` and nine tags. The owner's order: the
rework starts only after the `core-l0-spec` PR is in `dev`; then on that branch, each as its own commits (the global
order rule) with the task's gate and mutants, every moved pin old → new in the commit body:
- **Task 2:** tags `AK 10`, `IVK 11`; `hash2_tags_distinct` over eleven tags.
- **Task 3:** `ak`, `ivk`, `owner(o, d)` replace `owner(nk)`, with `key_chain_two_addresses` and its mutant.
- **Task 8:** the key chain in circuits 0 and 2, its four cheats and mutants; the pins 8,186 and 14,720 move to the
  measured counts with the chain (≈ 8,576 and ≈ 15,110 [estimate]; circuit 0 on the 2^14 domain).
- **Task 9:** the chain in circuits 4 and 6 (`a` is the authority under `CREATOR`), its cheats and mutants; 8,392 and
  14,926 move (≈ 8,780 and ≈ 15,320 [estimate]); the flag constraints' paired mutants with the single drops recorded
  as equivalent, and the detached tag-flag fixture and mutant (Codex V-10, W-13).
- **Task 4:** the label builder takes `DepositSource` (the build's `label` takes a raw `[u8; 32]` source), with
  `label_rows_pinned` and `zp-label-source-swapped` (Codex V-6, W-1, controller call 173).
- **Task 5:** `copy_equals_upstream` with masking on in both (Codex V-13); `verify` takes the ordered external `cCp`
  points (Codex W-8); P4's plain prover and P5's verifier (Codex X-1).
- **Task 6:** the commitment's blinders drawn inside and never public (P1, P3), replacing the build's public commit
  call that takes `r_0`, `r_1` (Codex W-7, X-1).
- **Task 7:** `cp_point_bound`, `committed_circuit_refused` and `plonk-skip-cp-absorb`, run where the deposit circuit
  exists (Codex X-3).
- **Task 10:** the uncommitted work is finished on the new relation (the chain in all 16 variants; 15,126 → ≈ 15,516
  [estimate]) and committed after Tasks 2, 3, 8 and 9 are reworked.
- Task 1: no change.

## Global Constraints

- No PQZ gate applies (ZAP-73). What runs per change: the crate's tests at every target (wasm32 included), the Poseidon
  KAT, the transcript KATs, the key generator's `--check`, the nonce log and its mutants, the quotient-masking check and
  its mutant, the CP conditions' tests, the gate counts per variant, mutants per ARCH-POS-23.
- Heavy commands through `scripts/capped`, foreground, `CAPPED_MEM=3G`, `CARGO_INCREMENTAL=0`, `-j2`; never inside
  `timeout`; no background shell, no `sleep` loop. `cargo update/metadata/tree/fetch/deny` in `systemd-run --user
  --scope -p MemoryMax=1G`.
- **No timing by an agent**: gate counts, domain sizes, proof bytes and key sizes are deterministic and reported;
  prove time and peak memory per variant and target are the owner's run (Task 17; ZAP-34: "a timing run only with the
  owner's go").
- **A variant above 2^14 gates stops the build** and goes to the owner with its count (ZAP-34); crossing 2^13 is a
  recorded cost, not a stop.
- Every proof in a test or vector is made over an **insecure seeded test SRS**, named so in the row
  (`"srs": "test-insecure"`), except rows the release generates from the pinned transcript (Task 17).
- **Proving and verifying properties** (stated once; the tasks name no proving or verifying signature or struct beyond
  them; owner 2026-12-01 lean-spec rule, controller call 209 of the PQZ anonymity spec's §17):
  - **P1, one consuming entry per committing proof.** The deposit and every withdraw variant that commits a value (`w`,
    or the auditor link's `label`) are proved by one public call that takes every input the statement needs and cannot
    derive (the witness, the amounts and fee, `poolId`, chain and token, the recipient's and the auditor's keys, and for
    the deposit the transfer's own opening of `C_out` and the statement digest `D` of P2), each value once, so the
    circuit, the commitments and the Σ links use the same value; it draws every other secret itself (the CP blinders, a
    credit's `s` and `t_w`, the auditor link's `t`, the PLONK blinding, every Σ / PoK nonce; ZAP-68); it builds the
    public points, then a withdraw's statement digest over them, then the PLONK proof and each Σ link and PoK, and
    drops the openings. No caller supplies or receives a CP opening (ZAP-38 condition 5; the deposit's transfer opening
    of `C_out` is an input and no CP opening; Codex Z-4); a retry is a new call. No API takes a nonce.
  - **P2, the digest per statement.** A public-amount withdraw (the linked circuit 1 included) uses ZAP-19's
    `ZetherPoolWithdrawCtx`, a hidden one ZAP-61's `ZetherPoolWithdrawHiddenCtx`, computed by the P1 call for a
    committing withdraw; P4's plain prover takes `ctx` from its caller (Fable F10-1). The deposit uses `D`, the
    EIP-712 digest of `ZetherPoolDepositHiddenStatement` (the contract spec's §5.1): it holds no point the call draws
    and the transfer proof binds it (ZAP-15 (7)), so it exists before the call, which takes its 32 bytes. Every Σ and
    PoK transcript, the deposit's included, absorbs the digest's unreduced 32 bytes; PLONK takes `ctx = digest mod r`
    (ZAP-29, ZAP-70; Codex Z-1).
  - **P3, one opening per commitment.** Each commitment, the auditor label's included, is opened by exactly one proof
    (ZAP-38 condition 5).
  - **P4, the plain prover** proves a circuit without a committed value (the ragequits, the unlinked public-amount
    withdraws) and refuses one with a CP column.
  - **P5, the verifier** takes the public inputs and, in ZAP-64's order, the external CP points, absorbed before `β`
    (ZAP-70).
  - **P6, one seed per call under `test-hooks`.** One fixed seed drives every draw of a call (P1's list and the PLONK
    blinding), so two calls with one seed give byte-identical complete outputs (points, digest, proof, Σ, PoK) and
    every vector row regenerates; no product build enables `test-hooks` (`ua-rs` depends without it).
- Mutants: one runner file, `runs/2026-12-02-zether-pool-l0-mutants.py`, on `runs/mutants_lib.py` (so
  `scripts/mutant_guard.py`), a list per task selected by `ZPOOL_TASK=<n>`, record
  `runs/2026-12-02-zether-pool-<n>-mutants.txt`; each mutant names its killing test and that test's failure text.
- **Order of Steps 5 and 6 in every task** (ARCH-POS-23: `scripts/mutant_guard.py` refuses a target that differs from
  `HEAD`, exit 2): Step 6's commit, the implementation with its passing tests and the task's mutant list in the
  runner, is made locally first; Step 5's mutants then run against that SHA, which the record names. A survivor's fix
  (a test, code or a list entry) is committed first, then the mutants run again; the last local commit, `<Step 6's
  title>: mutants`, holds the mutant record only. No task runs its mutants on an uncommitted tree (Codex AA-4, AB-2,
  Fable F11-3).
- New dependencies: newest stable major + minor (ARCH-POS-30) unless an exception is written in
  `scripts/deps_exceptions.toml` (ruling or upstream, end, review date); `cargo deny check` on the crate's own
  `deny.toml`.
- New source files: `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; generated files "Generated by …, do not
  edit"; no machine or temp path committed; full logs in git-ignored `.log`.
- Every report on this code says **UNAUDITED**.
- Recipes:
  - **R-pool** `cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test
    --locked --offline --release -j2 --features test-hooks <filter>`
  - **R-pool-lint** the same directory: `… scripts/capped cargo clippy --locked --offline --release -j2 --all-targets
    -- -D warnings`, again with `--features test-hooks`; `scripts/format.sh --check rust py`
  - **R-pool-wasm** `… scripts/capped cargo build --locked --offline --release --target wasm32-unknown-unknown` in the
    pool crate, then `clients/zether-prover/pool/wasm-smoke.sh` (Node runs the transcript and Poseidon KATs on wasm32)
  - **R-zp** `zether-prover`'s CI commands (`.github/workflows/ci.yml` job `zether-prover`): clippy (default,
    `hazmat`), `cargo test`, `cargo test --features hazmat`, both `wasm-smoke.sh` runs, the statement differential
    against forge, each through `scripts/capped`
  - **R-deny** `systemd-run --user --scope -p MemoryMax=1G cargo deny --manifest-path clients/zether-prover/pool/Cargo.toml check`

## Review Focus

1. **A public input or proof evaluation `≥ r` that the transcript hashes raw and the linearisation reduces**
   (`nf + r`, `permNext + r`, `π_k(ζ) + r`): Task 13's forged fixtures, each shown accepted by the Rust reference with
   the canonical check dropped, so L2's refusal is tested against a live forgery.
2. **A 32-bit prover hashing another verifying-key header** (`usize` widths), so every wasm32 proof fails on chain:
   Task 5's header KAT on wasm32 in Node.
3. **A nonce shared between a Σ link and the opening PoK of the same `cCp`, or across two proofs of one note** (the
   committed value falls out): Task 12's nonce log by role and coordinate, with the amount-nonce mutant.
4. **A variant over the 2^14 domain** (`CREATOR`, association, auditor link, hidden ≈ 15.5 k with the key chain [estimate]): Task 10 pins
   all 16 counts and stops above 2^14.
5. **A passed note passed again, or a change owner swapped at `x = 0`** under `CREATOR`: Task 9's cheat witnesses
   (`x·passed = 0`, `owner2 = a` at `x = 0`, `T(passed2)`) and the key chain under `CREATOR` (`a` the authority).

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `clients/zether-prover/pool/{Cargo.toml,Cargo.lock,deny.toml,wasm-smoke.sh}` | the pool crate `zether-pool` (arkworks 0.5) | 1 |
| `clients/zether-prover/pool/gen_poseidon.py`, `src/poseidon.rs`, `src/poseidon_consts.rs` (generated) | ZAP-27 | 2 |
| `clients/zether-prover/pool/src/note.rs`, `src/tree.rs` | owner, leaf, nullifiers, `ρ′`, `wMemo`, trees | 3 |
| `clients/zether-prover/src/pool.rs`, `src/zether.rs`, `src/vectors.rs` | `H_pool`, `poolId`, labels; the transfer statement under the pool `opTag`s | 4 |
| `clients/zether-prover/pool/src/plonk/{mod,prover,verifier,transcript}.rs` | the copied TurboPlonk with the pinned header widths, the masking and the CP column | 5, 6 |
| `clients/zether-prover/pool/src/circuit/{mod,gadgets,deposit,withdraw,ragequit}.rs` | circuits per `circuitId`, cheat witnesses | 7–11 |
| `clients/zether-prover/pool/src/sigma.rs` | Σ links, opening PoKs, their transcripts, the nonce log | 12 |
| `clients/zether-prover/pool/src/forged.rs`, `src/strict.rs` | ZAP-36 fixtures; the strict verify entry (ZAP-73) | 13 |
| `clients/zether-prover/pool/src/{setup,keys}.rs`, `src/bin/zether-pool-setup.rs`, `scripts/fetch-eip4844-transcript.sh` | update checks, contribution, key generator, digests | 14 |
| `clients/zether-prover/pool/src/bin/zether-pool-vectors.rs`, `smartcontracts/vectors/zether-pool/` | ZAP-79's rows of this layer, `--check` | 15 |
| `scripts/deps_exceptions.toml`, `.github/workflows/ci.yml`, `.github/ci_changes.py` | the exception's path, the CI steps | 1, 15 |
| `docs/research/2026-11-28-zether-anonymity.md` (one new section) | the LegoGroth16 finding for the owner | 16 |

## Controller calls (the owner may override each)

1. **The pool crate is `clients/zether-prover/pool/`** (package `zether-pool`, its own `Cargo.lock`, not a workspace
   member of `zether-prover`), "beside the Zether transfer prover" as ZAP-73 places it; arkworks 0.5 there under the
   ARCH-POS-30 exception the spike holds for `ark-*` 0.5, its `path` extended to this crate (reason: upstream
   `jf-plonk` 0.8.0 on arkworks 0.5; ends: a Jellyfish release on 0.6; review 2027-02-28). `zether-prover` keeps
   arkworks 0.6; the crates exchange bytes only. The spike stays under `research/anonymity/` unchanged.
2. **The PLONK prover and verifier are a copy** of `jf-plonk` 0.8.0's TurboPlonk (`proof_system`, MIT, tag
   `jf-plonk-v0.8.0`, commit `b33995b6`) under `src/plonk/`, its header naming the source files and every difference
   (the CP column, the quotient masking, the `u64` header widths, the test seed); `jf-relation` and `jf-pcs` stay
   dependencies. Not `vendor/` (vendored packages are never edited) and not a fork repository: the copy is the CP
   change's audit unit (ZAP-38 condition 6), as pqzh's Ligero copy was the PQZ spike's.
3. **Feature `test-hooks`** gates the fixed prover seed, the nonce log, the cheat witnesses and the forged-fixture
   builders, as PQZ's `test-hooks`; never in a product build.
4. **Poseidon constants by a Python stdlib port of the Grain LFSR** (`generate_parameters_grain.sage 1 0 255 3 8 57 <r>`'s
   sequence), checked equal to the hash-pinned reference file (`poseidonperm_x5_255_3.sage`, IAIK `hadeshash` commit
   `208b5a16`, sha256 `a1d63782…`) once, the equality recorded as a vector row (the reference's constants digest equal
   to ours); CI regenerates from Grain only, offline. The sage script's MDS security algorithms are not re-implemented:
   equality with the reference, whose authors ran them, stands in for them.
5. **`H_pool`, `poolId` and the label derivation live in `zether-prover`** (`src/pool.rs`), on its existing
   `HashToCurve` (ZAP-5: zether.md §4's method) and keccak code; the pool crate takes `H_pool` as a 128-byte G1 input.
6. **Which digest an L0 row carries, by the prover that made it** (Codex Z-2). A row of P4's plain prover (the
   ragequits, the unlinked public-amount withdraws) and an isolated transcript or circuit fixture (a transcript's `st`
   row, a per-equation negative, a circuit test's proof) take `ctx` as a fixed test word
   (`"ctxSource": "test-word"`). A complete-call row of a committing withdraw (P1) carries the statement's fields and
   the digest its seeded call computed from them and from its own points (`"ctxSource": "call"`), never an
   independently chosen word; `--check` regenerates it by the row's seed (P6). A test that recomputes a `"call"`
   digest (`hidden_withdraw_linked`, `public_withdraw_linked`) encodes it in the test itself, from the contract
   spec's type strings and the row's domain and statement fields, never through the call's encoder (as the PQZ
   plan's `pool_seed_pinned` does for its seed; Fable F10-3). The condition-4 value-mismatch fixtures
   (`cp_value_mismatch_<link>`) are entry-bound like a complete-call row, since L2's Σ-drop mutant must reach the Σ
   check: the credit's and the auditor link's carry the digest of their own final fields and points
   (`"ctxSource": "call"`), and the PLONK proof, the PoK and the Σ transcript are all made under it, so an entry that
   recomputes the digest refuses on the Σ link alone; the deposit's takes `D` as a deposit row does (Codex AA-1).
   `cp_value_mismatch_credit`, `cp_value_mismatch_auditor` and `cp_out_of_span` (entry-bound likewise, `"ctxSource":
   "call"`; Codex AC-7) make the same in-test recompute on their final stored row, before any reference verdict, so a point changed after the digest was taken turns the test red (Codex AB-1).
   A complete-call deposit row carries
   `D` as the call's input, a fixed test word at L0 (P2; `"ctxSource": "test-word"`). L2 adds, by the same generator,
   the deposit rows, the deposit's value-mismatch fixture included, whose `D` is the typed statement's, and `clientkeys` recomputes each `"call"` row's digest from
   its fields to the same bytes; no L0 row is replaced. ZAP-79's `clientkeys` rows (typed data, ZAP-53 / ZAP-54
   derivations, delivery records, payment requests) land with L2 – L4.
7. **The key generator writes key vectors only** (keys, CP bases, key-digest preimages, digests per `circuitId`); the
   Solidity key-library writer joins the same generator in L2, extending its `--check`.
8. **Setup in L0 = the tools, tested on an insecure seeded SRS**; the EIP-4844 2^15 sub-transcript is fetched by a
   pinned script for a reproducibility check against a real transcript (two `keys` runs byte-identical, nothing
   committed; Task 14); `keys --check` against committed key rows runs at Task 17 on the pinned release transcript
   (Codex W-11, controller call 200 of the PQZ anonymity spec's §17); our contribution (two operators, offline), the ZAP-42 (1)
   verification of the whole EIP-4844 chain and the release keys from `POOL_TRANSCRIPT_SHA256` are owner / operator
   steps (Task 17).
9. **LegoGroth16 (circuit 19) is not built in this plan**: ZAP-43 has the owner see its phase-2 cost and the second
   arkworks major before the option is built; Task 16 writes that finding. The deposit is CP-PLONK (circuit 18).
10. **The committed-value rows `j_k`** are the rows of the committing gates the builder places last in each circuit,
    fixed by the circuit, never by the transcript, and pinned with the key (ZAP-38).
11. (T1, at build) **The pool's `ark-*` exception is a second row** of `scripts/deps_exceptions.toml` (`path` is one prefix
    in `deps_current.py`); CI's `ua-deps` job also runs `cargo deny` on the pool's own `deny.toml`; `wasm-bindgen` is
    pinned `=0.2.130`, the CLI version of CI.
12. (T2, at build) **The reference-equality row is `smartcontracts/vectors/zether-pool/poseidon-reference.json`**
    (digest = sha256 of the 195 round constants then the MDS rows, each 32-byte big-endian); CI's `zether-prover` job runs
    `gen_poseidon.py --check` and `test_gen_poseidon.py` from T2, before T15.
13. (T3, at build) **`tree_full_at_2_pow_32` uses `Tree::at_index`**, a `test-hooks` constructor (a 2^32-leaf tree cannot
    be built in a test); amounts are `u64` in `leaf` and `wmemo`.
14. (T4, at build) **The pool deposit's transfer is `MultiTransferStatement` with `pool: true`**: `decode` takes the plain
    multi-transfer opTags only, `decode_pool` the pool ones; `prove_pool_deposit` sets `Binding::Unwrap(statementDigest)`
    (the same header words: `ZTX_V1_DIRECT`, `envelopeBinding = statementDigest`) and `validate` refuses a pool statement
    with another binding or more than one leg. Its rows (`derive.json`, `transfer_pool.json`) are written into
    `smartcontracts/vectors/zether-pool/` by `zether-cli pool-vectors`; `tests/vectors.rs` checks them current.
15. (T5, at build) **`jf-plonk` 0.8.0 masks the quotient itself** (`split_quotient_polynomial`; ZAP-35's record), so the
    copy keeps that step and Task 5's equality test runs with masking on (`copy_equals_upstream`: keys, commitments
    and evaluations equal upstream's from one seed); `prove` takes no committed values until Task 6. The copy is
    TurboPlonk, one proof, BLS12-381 only, under `MIT AND LicenseRef-Vegan-Community-1.0` with Jellyfish's notice.
16. (T5, at build; **open for the owner**) **Point bytes in the PLONK transcript.** ZAP-35 / ZAP-70 keep
    `SolidityTranscript` (a point absorbed as `x ‖ y`, 48 bytes each: upstream's form, the spike verifier's `_g96`),
    while spec commit `8470eda5d` (Codex C-6) says the `β` preimage's points are "in ZAP-36's G1 encoding" (128 B). The
    build applies C-6's order (public inputs ‖ wires 0–4 ‖ `cCp_k`) and absorbs every point in `SolidityTranscript`'s
    form (`plonk/transcript.rs` `g1`, one function); the 128-byte reading is a one-line change there and in L2's
    verifier.
17. (T6, at build) **`preprocess(srs, c, cp_rows)`** takes the committed rows and pins them and their bases in the
    verifying key (`cp_rows`, `cp_bases`); it and the prover refuse a public-input row, a row outside the domain or a
    repeated row (condition 2). **`prove` returns `(Proof, Vec<CpOpening>)`**: `cCp_k` is not part of the proof bytes
    (ZAP-70) and its blinders `r_0`, `r_1` are drawn inside the prover (ZAP-68) and handed to the Σ link and the opening
    PoK; **`verify(vk, public, ccp, proof)`** takes the commitments in ZAP-64's order. The committing gate is
    `q_o = 1` alone on the value's wire (`cp::committing_gate`, placed after every public input).
18. (T9, at build) **`CREATOR`'s flag constraints are redundant by one**: with `passed2 = passed + x`, any three of
    {`passed`, `x`, `passed2` boolean; `x·passed = 0`} imply the fourth, so each single drop is an equivalent mutant. The
    circuit keeps all four (F-4, Z-3); each mutant drops its constraint with the one other guard its cheat also violates
    (`cr-drop-x-passed` with `x`'s gate, killed by `passed = 1, x = −1`; `cr-drop-bool-passed2` with `x·passed = 0`,
    killed by `x = passed = 1`; `cr-drop-bool-passed` / `cr-drop-bool-x` with `passed2`'s gate). On the wire
    `select(passed, PAIR, PASSED)` equals `PAIR + 4·passed` as a polynomial, so `cr-tag-arith` takes the tag's flag off
    the wire (a value `Cheat::tag_passed` the relation does not read), killed by a `PASSED` leaf spent with `passed = 0`
    and `x = 1`. `WithdrawWit` keeps `rho2` (`LINEAGE`'s `ρ′`) beside `rho2_free` (`CREATOR`'s); the tag select is
    `Poseidon::hash2_select`.

---

### Task 1: The pool crate, from the spike, building on wasm32

**Files:**
- Create: `clients/zether-prover/pool/{Cargo.toml,deny.toml,src/lib.rs,wasm-smoke.sh}`, `Cargo.lock` (by `cargo generate-lockfile` in the light scope)
- Modify: `scripts/deps_exceptions.toml` (the `ark-*` 0.5 exception's path list gains `clients/zether-prover/pool/`), `.github/ci_changes.py` (the pool path triggers `zether_prover`), `.github/workflows/ci.yml` (job `zether-prover`: the pool crate's clippy, tests with and without `test-hooks`, wasm32 build and smoke; the header's command list)
- Test: `clients/zether-prover/pool/tests/build.rs`

**Interfaces:**
- Produces: crate `zether_pool` with `pub fn version() -> &'static str`; the target `wasm32-unknown-unknown` with `getrandom` 0.2's `js` backend (`[target.'cfg(target_arch = "wasm32")'.dependencies] getrandom = { version = "0.2", features = ["js"] }`, spike STATUS A-1).

- [ ] **Step 1: Write the failing check**: R-pool-wasm on the crate with the spike's dependency set and no `js` backend.
- [ ] **Step 2: Run** it. Expected red: `error: the wasm*-unknown-unknown targets are not supported by default, you may need to enable the "js" feature` (getrandom 0.2).
- [ ] **Step 3: Implement** the manifest (`jf-plonk` / `jf-relation` / `jf-pcs` by tag as the spike, `test-srs` only under `test-hooks`), the `js` backend, `deny.toml` (the licence list of `clients/ua-rs/deny.toml`), the CI steps.
- [ ] **Step 4: Run** R-pool (`tests/build.rs`: `version()` non-empty), R-pool-wasm, R-deny, `scripts/format.sh --check toml yaml lint`. Expected: PASS.
- [ ] **Step 5: Mutants:** none (a manifest). Gate: as Step 4.
- [ ] **Step 6: Commit** `zether-pool L0 T1: the pool crate beside zether-prover, wasm32 build`.

### Task 2: Poseidon and `hash2` (ZAP-27)

**Files:** Create `clients/zether-prover/pool/gen_poseidon.py`, `src/poseidon.rs`, `src/poseidon_consts.rs` (generated); Test `tests/poseidon.rs`, `test_gen_poseidon.py`

**Interfaces:**
- Produces: `pub const T: usize = 3; R_F = 8; R_P = 57`; `pub fn perm(s: [Fr; 3]) -> [Fr; 3]`; `pub fn hash2(tag: u64, x: Fr, y: Fr) -> Fr` (`perm([tag, x, y])[1]`); tags `OWNER 1, PAIR 2, LEAF 3, NF 4, NODE 5, PASSED 6, RHO 7, ASSOC 8, WMEMO 9, AK 10, IVK 11` (ZAP-27); every input `< r`.

- [ ] **Step 1: Write the failing tests**: `test_gen_poseidon.py`: `grain_regenerates_committed` (`--check`: the Grain port's constants equal `poseidon_consts.rs`), `reference_digest_row` (the recorded reference-constants digest equals ours). `tests/poseidon.rs`: `kat_reference` (the spike's KAT input / output), `hash2_tags_distinct` (one `(x, y)`, eleven tags, eleven outputs), `refuses_non_canonical_input` (an `Fr` built from `r` bytes is refused by the decoding entry `fr_from_be32`).
- [ ] **Step 2: Run** `python3 -I clients/zether-prover/pool/test_gen_poseidon.py`. Expected red: `FileNotFoundError: gen_poseidon.py`.
- [ ] **Step 3: Implement** the Grain port (80-bit LFSR, field size 255, `t = 3`, `R_F = 8`, `R_P = 57`, rejection of values `≥ r`; the Cauchy MDS from the same stream), the template, `fetch` mode for the one-time reference equality (`--reference <file>` checks the sha256 pin, writes the digest row).
- [ ] **Step 4: Run** the Python test, R-pool `--test poseidon`. Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=2`): `pos-rc-skip-one` (one Grain output skipped) killed by `grain_regenerates_committed`; `pos-out-index-0` (`hash2` returns word 0) killed by `kat_reference`. Gate: R-pool, R-pool-lint, R-pool-wasm (KAT on wasm32).
- [ ] **Step 6: Commit** `zether-pool L0 T2: Poseidon from Grain, hash2 tags, reference equality row`.

### Task 3: Note, leaf, owner, nullifiers, `ρ′`, `wMemo`, trees

**Files:** Create `src/note.rs`, `src/tree.rs` (from the spike); Test `tests/note.rs`

**Interfaces:**
- Produces: the key chain of ZAP-28 (owner 2026-12-02): `ak(ask) -> Fr` (`hash2(AK, ask, 0)`), `ivk(ak, nk) -> Fr` (`hash2(IVK, ak, nk)`), `owner(o, d) -> Fr` (`hash2(OWNER, o, d)`); `pair_right(passed: bool, a, rho) -> Fr` (tag `PAIR` / `PASSED`); `leaf(v, label, p) -> Fr` (`hash2(LEAF, hash2(PAIR, v, label), p)`); `nf_lineage(nk, index: u32, pool_id: Fr) -> Fr` and `nf_creator(rho, index, pool_id)` (`hash2(NF, ·, index + 2^32·poolId)`); `rho_next(rho) -> Fr` (`hash2(RHO, ρ, 0)`); `assoc_leaf(label)`; `wmemo(w: u64, nsec, change_leaf) -> Fr` and `wmemo_recover(wmemo, nsec, change_leaf) -> Option<u64>`; `Tree` with `zeros()` (`z_0 = 0`, `z_{i+1} = hash2(NODE, z_i, z_i)`), `insert -> Result<u32, TreeFull>`, `path(i)`, `root()`, `frontier()`.

- [ ] **Step 1: Write the failing tests**: `key_chain_two_addresses` (one `(ask, nk)`, two `d`: two addresses, each `hash2(OWNER, hash2(IVK, hash2(AK, ask, 0), nk), d)`); `two_leaves_two_nullifiers` (one opening at two indices, F-2); `pool_id_separates` (one `(nk, index)` in two pools); `right_pair_position` (Z-5: a right pair equal to some `hash2(PAIR, v′, label′)` makes a note whose owner is `v′`, not a collision of the leaf); `wmemo_roundtrip` and `wmemo_equal_change_differs_by_fee` (R-1: two attempts with equal `change` differ by exactly the fee difference); `tree_full_at_2_pow_32`; `frontier_crossing_roots` (the spike's insert sequence).
- [ ] **Step 2: Run** R-pool `--test note`. Expected red: `unresolved import zether_pool::note`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test note`. Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=3`): `note-nf-no-poolid` killed by `pool_id_separates`; `note-owner-no-d` (`OWNER`'s third input 0) killed by `key_chain_two_addresses`; `note-wmemo-from-nf` (mask keyed by `nf`, not `changeLeaf`) killed by `wmemo_equal_change_differs_by_fee`. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T3: note, nullifiers with poolId, wMemo, trees`.

### Task 4: `zether-prover`: `H_pool`, `poolId`, labels; the transfer under the pool `opTag`s

**Files:** Create `clients/zether-prover/src/pool.rs`; Modify `clients/zether-prover/src/zether.rs` (op tags, builder), `src/vectors.rs`, `src/lib.rs`; Test `clients/zether-prover/src/pool.rs` tests, `src/zether.rs` tests

**Interfaces:**
- Produces: `pool::h_pool(chain_uid: &[u8; 32], token: &[u8; 20]) -> G1` (`hash_to_curve`, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`, `msg = chainUid ‖ token`, `DST = "SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"`), `h_pool_bytes(..) -> [u8; 128]`; `pool_id(chain_uid, token) -> [u8; 32]` (`uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-ID-V1"), chainUid, token))) >> 34`); `label(chain_uid, token, depositor: [u8; 32], source: DepositSource, nonce: u64) -> [u8; 32]` (ZAP-24, `mod r`; `enum DepositSource { Hidden = 1, Public = 2 }`, ZAP-10's `source`, ABI-encoded internally as its `uint8` word; Codex V-6, controller call 160); `zether::op_tag_pool_deposit(bundle: bool) -> [u8; 32]` (`keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH")`, `…/BUNDLE`); the multi-transfer builder accepting the pool tags with `H_pool` as the one receiver key (no UA), `envelopeBinding = statementDigest`, `bindingTag = ZTX_V1_DIRECT`, the memo's `toUA_1 = 0` (overview §2).

- [ ] **Step 1: Write the failing tests**: `pool_id_222_bits` (`< 2^222`, so `index + 2^32·poolId < r`); `h_pool_dst_pinned` (another DST gives another point); `label_below_r`; `label_rows_pinned` (one hidden and one public label, each equal to the expected value computed independently from ZAP-24's `abi.encode` with `source` the word 1 or 2, the rows the Solidity label reproduces at L2); `pool_tags_roundtrip` (the builder encodes and decodes under both pool tags; the plain multi-transfer tags refuse a pool statement: `BadStatement("opTag")`); `existing_rows_byte_identical` (every existing transfer vector row regenerates unchanged).
- [ ] **Step 2: Run** `cd clients/zether-prover && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../scripts/capped cargo test --locked --offline --release -j2 pool`. Expected red: `unresolved import crate::pool`.
- [ ] **Step 3: Implement**; `vectors.rs` writes the transfer rows under both pool `opTag`s (ZAP-79's fourth row) and the `poolId`, `H_pool`, label rows into `smartcontracts/vectors/zether-pool/derive.json`.
- [ ] **Step 4: Run** R-zp. Expected: PASS; the statement differential's existing rows unchanged.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=4`): `zp-shift-32` (`>> 32`) killed by `pool_id_222_bits`; `zp-label-source-swapped` (hidden encoded as 2) killed by `label_rows_pinned`; `zp-binding-zero` (envelope binding 0 under the pool tag) killed by `pool_tags_roundtrip`'s binding assertion. Gate: R-zp.
- [ ] **Step 6: Commit** `zether-pool L0 T4: H_pool, poolId, labels; transfer statement under the pool opTags`.

### Task 5: The PLONK copy: header widths, fresh blinding, quotient masking

**Files:** Create `clients/zether-prover/pool/src/plonk/{mod,prover,verifier,transcript}.rs`; Test `tests/plonk.rs`

**Interfaces:**
- Consumes: `jf-relation`'s `PlonkCircuit<Fr>`, `jf-pcs`'s KZG.
- Produces: the copy's key preprocessing; P4's plain prover (blinding from `OsRng`, P6's seed under `test-hooks`); P5's verifier; ZAP-70's proof bytes (13 G1, 10 `Fr32be`, one `Fr32be` per committed value: 1,984 / 2,016 / 2,048 B); the transcript header `u32 ‖ u64 ‖ u64 ‖ 12 zero bytes`, its widths fixed, never `usize`. Masking (ZAP-35): split degree `m = n + 2`, for `i = 1 … k − 1` a fresh `b_i` added as `b_i·X^m` to piece `i − 1` and subtracted as `b_i` from piece `i`.

- [ ] **Step 1: Write the failing tests**: `copy_equals_upstream` (masking on in both, as the pinned `jf-plonk` masks its quotient pieces: with identical draws, the blinding and mask scalars taken from one seed in upstream's order under `test-hooks`, the copy's proof equals `jf-plonk`'s for the spike's withdraw circuit; the verifier accepts both; the masking-off case is `masking_check`'s mutant only; Codex V-13); `header_widths_kat` (the header bytes of the spike's KAT); `masking_check` (under `test-hooks`: the `X^m` coefficient of every piece `t_0 … t_{k−2}` non-zero, different between two proofs with the other draws fixed, and the pieces recombine to `t`); `two_fresh_proofs_differ` (every commitment and evaluation); `proof_length_1984`. Step 1 also records, as a test comment and the commit body, whether `jf-plonk` 0.8.0 masks the quotient (ZAP-35: "the build records").
- [ ] **Step 2: Run** R-pool `--test plonk`. Expected red: `unresolved import zether_pool::plonk`.
- [ ] **Step 3: Implement** the copy, with the header comment listing source files and differences.
- [ ] **Step 4: Run** R-pool `--test plonk`; R-pool-wasm with the header KAT in Node. Expected: PASS on native and wasm32.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=5`): `plonk-drop-masking` killed by `masking_check`; `plonk-usize-header` (`usize` widths) killed by the wasm32 `header_widths_kat`. Gate: R-pool, R-pool-lint, R-pool-wasm, R-deny.
- [ ] **Step 6: Commit** `zether-pool L0 T5: TurboPlonk copy with pinned header widths and quotient masking`.

### Task 6: The commit-and-prove column (ZAP-38)

**Files:** Modify `src/plonk/*`; Create `src/plonk/cp.rs`; Test `tests/cp.rs`

**Interfaces:**
- Produces: the CP column of ZAP-38: per committed value its row `j_k` and role (1 `v`, 2 `w`, 3 `label`), the bases `B_1 = [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ·Z_H(τ)]_1`, the commitment `v·B_1 + r_0·B_2 + r_1·B_3` with `r_0`, `r_1` drawn inside and never public (P1, P3); the prover's opening `π_k(ζ)` after the ten evaluations, absorbed with them before `v`; each `cCp_k` absorbed after the public inputs and before `β`, in ZAP-64's order; the verifier adds `Σ_k π_k(ζ)` to `PI(ζ)` and batches each `cCp_k` into the opening at `ζ` under `v^10`, `v^11`.

- [ ] **Step 1: Write the failing tests**, each a ZAP-38 condition: (1) `cp_eval_must_open_commitment` (a forged proof whose `π_k(ζ)` is not `cCp_k`'s opening: refused; accepted by the reference with the `v^10` batch term dropped, the fixture `forgedCpNotOpened` for L2); (2) `public_row_not_committable` (a committed value placed on a public-input row: the honest key generator and prover both refuse; the forged proof and its fixture are Task 12's `cp_out_of_span`, Fable FZ-3); (3) `cp_absorbed_before_beta` (transcript KAT of `st` after each absorb; a reference absorbing after `β` disagrees); (5) `b3_coefficient_fresh_nonzero` (two commitments to one value differ once the `B_1` part is removed); `two_columns_order` (a two-column circuit: the first column's point then the second's, rows `j_w`, `j_l`; the hidden withdraw's own `β`-preimage row is Task 15's, Fable FZ-11); `proof_lengths` (2,016 with one, 2,048 with two committed values).
- [ ] **Step 2: Run** R-pool `--test cp`. Expected red: `unresolved import zether_pool::plonk::cp`.
- [ ] **Step 3: Implement** (`[L_j(τ)]_1` by one MSM of the SRS powers with `L_j`'s monomial coefficients from an inverse FFT; `B_2 = [τ^n] − [1]`, `B_3 = [τ^{n+1}] − [τ]`).
- [ ] **Step 4: Run** R-pool `--test cp`. Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=6`): `cp-no-batch-term` killed by `cp_eval_must_open_commitment`; `cp-absorb-after-beta` killed by `cp_absorbed_before_beta`; `cp-one-blinder` (`r_1 = 0`) killed by `b3_coefficient_fresh_nonzero`. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T6: commit-and-prove column (CP-PLONK), conditions 1, 2, 3, 5`.

### Task 7: Circuit gadgets and the deposit circuit (ZAP-29, circuit 18)

**Files:** Create `src/circuit/{mod,gadgets,deposit}.rs` (gadgets from the spike's `circuit.rs`); Test `tests/deposit.rs`

**Interfaces:**
- Produces: `pub enum CircuitId` (`u8`: withdraw `8·hidden + 4·ragequitMode + 2·association + auditorLink`, ragequit `16 + ragequitMode`, deposit `18`); gadgets `hash2_gadget`, `bit` (its own boolean gate, never the library's witness check), `select`, `range64`, `path32`, `pack_index`, `selector_exercise` (one gate on zero wires, A-12); the deposit circuit (ZAP-29: public `leaf, label, ctx`, witness `p`, `v` committed with role 1); under `test-hooks` `Cheat` with one variant per constraint.

- [ ] **Step 1: Write the failing tests**: `deposit_roundtrip` (proof with `v` committed; length 2,016); `cheat_leaf` (leaf of another `p`), `cheat_committed_v_wire` (the committed wire not copy-constrained to the `v` the leaf uses), `cheat_dep_label` (the leaf's `label` not the public `label`; Fable FZ-4); `selector_commitments_live` (every selector commitment of the key ≠ identity; Fable FZ-9); `public_input_order` (`leaf, label, ctx`); `gate_count_deposit` (pinned; ≈ 390 [estimate], domain 2^9 expected); `cp_point_bound` (an honest deposit proof accepted by Task 5's `verify` with its own `cCp`, refused when only the supplied `cCp` is changed to another valid point; moved here from Task 5, where no CP circuit exists yet; Task 6's pre-`β` transcript KAT stays; Codex W-8, X-3, controller call 204); `committed_circuit_refused` (the deposit circuit given to P4's plain prover: refused; Codex X-3, R9).
- [ ] **Step 2: Run** R-pool `--test deposit`. Expected red: `unresolved import zether_pool::circuit`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test deposit`. Expected: PASS; the count recorded in the commit body.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=7`): `dep-drop-leaf`, `dep-drop-cp-copy`, `dep-free-label` (killed by `cheat_dep_label`), `dep-drop-selector-gate` (killed by `selector_commitments_live`), each with its named test; `plonk-skip-cp-absorb` (the external `cCp` not absorbed before `β`) killed by `cp_point_bound`. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T7: gadgets and the CP-PLONK deposit circuit`.

### Task 8: Withdraw, `LINEAGE`, public amount, with and without association (ZAP-30)

**Files:** Create `src/circuit/withdraw.rs`; Test `tests/withdraw.rs`

**Interfaces:**
- Produces: the withdraw circuit builder over the variant bits (hidden, `ragequitMode`, association, link; ZAP-9); public order `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` (association); with the link one committed `label` (role 3); the witness ZAP-30's (`ask, nk, d, v, label, ρ, ρ′`, the path and its bits).

- [ ] **Step 1: Write the failing tests**: positives for circuits 0 and 2 (`LINEAGE`, ± association); cheats refused: `cheat_ak` (`ak ≠ hash2(AK, ask, 0)`: a complete witness with a wrong `ask` and the correct `ak` supplied on its own, refused by the intact circuit and accepted by the single-edge mutant; Codex L0 C-7), `cheat_ivk` (`o ≠ hash2(IVK, ak, nk)`), `cheat_owner` (`a ≠ hash2(OWNER, o, d)`), `cheat_nf_nk` (the nullifier's `nk` ≠ the chain's), `cheat_root`, `cheat_path_bit_two`, `cheat_index_free` (nf's index not from the bits), `cheat_nf_no_pool_id`, `cheat_change_range` (`change ≥ 2^64`), `cheat_fee_not_in_change`, `cheat_change_owner` (change leaf with another `a`), `cheat_assoc_label` (the association path's label ≠ the note's), `cheat_assoc_root` (the second path's root ≠ the public `aspRoot`), `cheat_change_value` (the change leaf's value a free wire, not the range-checked `change`), `cheat_change_label` (the change leaf's `label` ≠ the note's), `cheat_note_v` (the equation's `v` ≠ the leaf's `v`), `cheat_fee_range` (`fee` a field element outside `[0, 2^64)` with `change` in range), each meeting every other constraint (Fable FZ-4); `gate_count_c0` measured with the key chain (8,186 before it: spike 8,185 + `poolId`; ≈ 8,576 [estimate], domain 2^14, ZAP-34).
- [ ] **Step 2: Run** R-pool `--test withdraw`. Expected red: `cannot find function build in module withdraw`.
- [ ] **Step 3: Implement** from the spike's relation plus `poolId` and association.
- [ ] **Step 4: Run** R-pool `--test withdraw`. Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=8`): `w-drop-ak`, `w-drop-ivk`, `w-drop-owner`, `w-drop-nf-nk`, `w-drop-bitcheck`, `w-drop-index-pack`, `w-drop-poolid`, `w-drop-range-change`, `w-drop-fee`, `w-drop-change-owner`, `w-drop-assoc-label`, `w-drop-root` (the Merkle membership; by `cheat_root`), `w-drop-assoc-root`, `w-free-change-value`, `w-free-change-label`, `w-free-note-v`, `w-drop-range-fee` (Fable FZ-4), each killed by its cheat. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T8: LINEAGE withdraw with poolId and association`.

### Task 9: `CREATOR` (ZAP-33)

**Files:** Modify `src/circuit/withdraw.rs`; Test `tests/creator.rs`

**Interfaces:** the witness gains `passed`, `x`, `a2` (the payee's address, ZAP-33), `ρ′_free`; `nf = hash2(NF, ρ, index + 2^32·poolId)`; `owner2 = x ? a2 : a`; `passed2 = passed + x`; `ρ′ = passed ? hash2(RHO, ρ, 0) : ρ′_free`; `changeLeaf` with `T(passed2)` a select between `PAIR` and `PASSED`.

- [ ] **Step 1: Write the failing tests**: positives circuits 4 and 6 (kept, passed, a `passed = 1` note's change); cheats refused (Z-3, F-4): `cheat_x_times_passed` (`x = passed = 1`), `cheat_rho_next` (passed note with a free `ρ′`), `cheat_owner2_at_x0`, `cheat_tag_flag_detached` (the change leaf's tag taken from a flag other than `passed2`: a passed change, `passed2 = 1`, whose leaf carries `PAIR`; Codex W-13), `cheat_nf_from_nk`, `cheat_passed_two` (`passed = 2`, `x = 0`, its leaf in the test tree), `cheat_x_two` (`x = 2`, `passed = 0`); the four constraints `passed`, `x` and `passed2` boolean and `x·passed = 0`, with `passed2 = passed + x`, are such that any three imply the fourth, so each cheat breaks two of them and `passed2 = 2` is `cheat_x_times_passed`'s assignment (Codex V-10); the key chain (ZAP-33: spend authority `a` through ZAP-28's chain): `cheat_c_ak`, `cheat_c_ivk` (an `a` from a witness `o`), `cheat_c_owner`.
- [ ] **Step 2: Run** R-pool `--test creator`. Expected red: the witness has no `passed` (a compile error).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test creator`. Expected: PASS; gate counts with the key chain ≈ 8,780 / ≈ 15,320 [estimate] recorded (8,392 / 14,926 measured before it).
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=9`): one per cheat (`cr-drop-rho-next`, `cr-drop-owner2`, `cr-tag-detached` (the select's flag a free wire, not `passed2`) killed by `cheat_tag_flag_detached`, `cr-nf-nk`, `cr-drop-ak`, `cr-drop-ivk`, `cr-drop-owner`); for the four flag constraints, paired mutants, each killed by the cheat that meets the two kept: `cr-drop-x-passed+bool-passed2` by `cheat_x_times_passed`, `cr-drop-bool-passed+bool-passed2` by `cheat_passed_two`, `cr-drop-bool-x+bool-passed2` by `cheat_x_two`; each shows that its cheat's assignment is refused only through the pair it drops. A single flag-constraint drop is an equivalent mutant (no assignment tells it from the intact circuit), recorded as such in the mutant report, not counted as killed (Codex V-10); so is the arithmetic form `PAIR + 4·passed2` on the constrained boolean, equal to the select at both legal values (Codex W-13, controller call 185). Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T9: CREATOR withdraw (passed flag, derived rho')`.

### Task 10: Hidden amount and the auditor link's commitment; all 16 variants and their counts (ZAP-64, ZAP-34)

**Files:** Modify `src/circuit/withdraw.rs`; Test `tests/variants.rs`

**Interfaces:** hidden public order `root, nf, changeLeaf, wMemo, fee, ctx, poolId`, then `aspRoot`; committed `w` (`cCpW`, row `j_w`, role 2), then with the link `label` (`link.cCp`, row `j_l`, role 3); `wMemo = w + hash2(WMEMO, nsec, changeLeaf)`, `nsec` = `nk` (`LINEAGE`) or `ρ` (`CREATOR`); `w ∈ [0, 2^64)` stays in the circuit.

- [ ] **Step 1: Write the failing tests**: one positive per `circuitId` 0–15; cheats refused, each test parameterized over `circuitId` and run at the circuits it applies to (`circuitId = 8·hidden + 4·ragequitMode + 2·association + auditorLink`, ZAP-9; Codex S-15, controller call 129 of the PQZ anonymity spec's §17): **at the hidden circuits 8–15**: `cheat_committed_w_wire`, `cheat_wmemo_nsec` (`nsec` ≠ the nullifier's secret), `cheat_wmemo_change_leaf` (not the public one), `cheat_wmemo_w` (`wMemo`'s `w` ≠ the relation's `w`, the committed wire kept; Fable FZ-4); **at all 16 (0–15)**, on the raw circuit inputs (at 0–7 `w` a public input given as a field element, not the contract's `uint64`; Codex T-10, Fable F9-9): `cheat_w_range` (`w ≥ 2^64` with a wrapped `change`); **at the linked circuits (odd `circuitId`)**: `cheat_committed_label_wire`; **at all 16 (0–15)**, the key chain (ZAP-73; Codex L0 R-8, controller call 124): `cheat_h_ak` (a complete witness with a wrong `ask` and the correct `ak`, as Task 8's `cheat_ak`), `cheat_h_ivk`, `cheat_h_owner`; **at the `LINEAGE` circuits 0–3, 8–11**: `cheat_h_nf_nk`; **at the hidden `LINEAGE` circuits 8–11**: `cheat_wmemo_nk` (`wMemo`'s `nsec` ≠ the chain's `nk`); **Task 8's and Task 9's cheats, parameterized likewise** (Fable FZ-6): `cheat_root`, `cheat_path_bit_two`, `cheat_index_free`, `cheat_nf_no_pool_id`, `cheat_change_range`, `cheat_fee_not_in_change`, `cheat_change_value`, `cheat_change_label`, `cheat_note_v`, `cheat_fee_range` at all 16; `cheat_change_owner` at the `LINEAGE` circuits; `cheat_assoc_label`, `cheat_assoc_root` at the association circuits; Task 9's `CREATOR` cheats at 4–7 and 12–15; `gate_counts_pinned` (a table of the 16 counts and domains; **fails with "variant <id> over 2^14: stop, owner" if any domain exceeds 16,384**: Jellyfish needs `n + 3` G1 powers for a domain of `n`, so 2^14 is the largest under the 32,768-power transcript).
- [ ] **Step 2: Run** R-pool `--test variants`. Expected red: the first hidden variant's `build` returns `Unsupported`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test variants`. Expected: PASS with every count ≤ 2^14 (largest ≈ 15,516 with the key chain [estimate]; 15,126 measured before it); if not, stop here and report the counts to the owner.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=10`), grouped by the circuits each runs at (controller calls 124, 129): **8–15**: `h-drop-w-copy`, `h-wmemo-free-nsec`, `h-wmemo-free-leaf`, `h-wmemo-free-w` (by `cheat_wmemo_w`); **0–15**: `h-drop-w-range`; **odd `circuitId`s**: `h-drop-label-copy`; **0–15**: `h-drop-ak`, `h-drop-ivk`, `h-drop-owner`; **0–3, 8–11**: `h-drop-nf-nk`; **8–11**: `h-wmemo-nsec-free-nk`; Task 8's and Task 9's mutants at the circuits their cheats now run at (Task 9's flag mutants as its pairs; Fable FZ-6); each killed by its cheat at every `circuitId` it runs at. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T10: hidden-amount and linked withdraws; 16 variants, gate counts pinned`.

### Task 11: Ragequit (ZAP-31, ZAP-33; circuits 16, 17)

**Files:** Create `src/circuit/ragequit.rs`; Test `tests/ragequit.rs`

**Interfaces:** public `leaf, index, label, v, nf, poolId, ctx`; `LINEAGE` witness `ask, nk, d, ρ` (ZAP-31's key chain); `CREATOR` witness `a, ρ, passed` (no key).

- [ ] **Step 1: Write the failing tests**: positives 16 and 17; `same_nf_as_withdraw` (the ragequit's `nf` equals the note's withdraw `nf`); cheats refused: `cheat_rq_leaf`, `cheat_rq_v`, `cheat_rq_index`, the key chain at 16: `cheat_rq_ak` (a complete witness with a wrong `ask` and the correct `ak`, controller call 124), `cheat_rq_ivk`, `cheat_rq_owner`, `cheat_rq_nf_nk`; at 16 and 17 `cheat_rq_label` (the leaf's `label` ≠ the public `label`), `cheat_rq_pool_id` (`nf` without `poolId`, at a `poolId ≠ 0`); at 17, the one ragequit circuit with the `passed` witness, `cheat_rq_passed_two` (`passed = 2`; Codex AC-10) and `cheat_rq_nf_rho` (the `nf`'s secret ≠ the leaf's `ρ`); each meeting every other constraint (Fable FZ-4).
- [ ] **Step 2: Run** R-pool `--test ragequit`. Expected red: `unresolved import zether_pool::circuit::ragequit`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test ragequit`. Expected: PASS (16: ≈ 7 `hash2` with the key chain, ≈ 1.4 k gates, domain 2^11; 17: ≈ 4 `hash2` [estimate]; counts pinned).
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=11`): `rq-drop-leaf`, `rq-drop-v`, `rq-drop-index`, `rq-drop-ak`, `rq-drop-ivk`, `rq-drop-owner`, `rq-drop-nf-nk`, `rq-drop-bool` (at 17), `rq-free-label`, `rq-drop-poolid`, `rq-free-nf-rho` (Fable FZ-4), each killed by its cheat. Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T11: ragequit circuits for both modes`.

### Task 12: Σ links, opening PoKs and their transcripts (ZAP-39, -40, -65, -67, -68, -70)

**Files:** Create `src/sigma.rs`; Test `tests/sigma.rs`

**Interfaces:**
- Produces: transcripts with zether.md §5's `absorb(label, data)` / `challenge("e")` and `init` = `keccak256(<init string>)`, absorbs in ZAP-70's table order and encodings (`SCAAS-ZETHER-POOL-SIGMA-V1`, `…-AUDIT-V1`, `…-CREDIT-V1`, `…-OPENING-V1`), a zero challenge refused; P1's consuming entries for the deposit and every committing withdraw, with ZAP-39's, ZAP-40's and ZAP-65's Σ links and ZAP-67's opening PoK (224 B; `a3 = a4 = O`, `zT = 0` without the auditor copy) over P2's digest; the matching reference verifiers; the ragequits use P4's plain prover (Codex X-1, W-7, Y-1, Y-3; controller calls 193, 209); under `test-hooks` a `NonceLog` recording `(proof, link, role, coordinate, value)`.

- [ ] **Step 1: Write the failing tests**: `st_after_every_absorb` (each transcript's states and challenge pinned as vector rows); per equation one negative (`deposit_wrong_v` with `C_out` of `v′`: `BadSigma`; `credit_wrong_w`: `BadCreditSigma`; `audit_wrong_label`: `BadAuditorLink`), and for the equations those three do not single out `credit_wrong_s` (the `dW` equation), `credit_copy_wrong_w` (`cWa`), `credit_copy_wrong_t` (`dWa`), `audit_wrong_t` (`dA`), each valid in every other equation of its link and accepted by the reference with that one equation dropped (the `cCp` equations are `cp_value_mismatch_<link>`'s; Fable FZ-5); the ten equations by the point each checks, with the negative that only it refuses and its mutant `sig-drop-eq-<link>-<n>`: deposit 1 `C_out` `deposit_wrong_v`, 2 `cCp` `cp_value_mismatch_deposit`; auditor 1 `cA` `audit_wrong_label`, 2 `dA` `audit_wrong_t`, 3 `cCp` `cp_value_mismatch_auditor`; credit 1 `cW` `credit_wrong_w`, 2 `dW` `credit_wrong_s`, 3 `cWa` `credit_copy_wrong_w`, 4 `dWa` `credit_copy_wrong_t`, 5 `cCpW` `cp_value_mismatch_credit` (Fable F13-5); ZAP-38 condition 4, per link (deposit, credit, auditor link): `cp_value_mismatch_<link>`, an honest-prover fixture with an in-span `cCp`, a valid proof and a valid opening PoK that commit another value than the linked one (`v′ ≠ v`, `w′ ≠ w`, `label′`), made under the digest decision 6 gives it (its own final fields and points, recomputed in the test from the final row for the credit and the auditor link before the verdicts, Codex AB-1; the deposit's `D`), its Σ made over the linked value with its own blinders, so every other equation of the link holds and only the `cCp` equation refuses (Fable F13-5), refused by the full reference and accepted by the reference with the Σ call dropped (the fixture L2's Σ-drop mutant needs; Codex AA-1); ZAP-38 conditions 2 and 4, the span restriction: `cp_out_of_span` (on circuit 1, under `test-hooks` a forged proof whose committed column is non-zero on a public-input row too, the public `nf` shifted: accepted by the PLONK reference alone and by the full reference with the PoK and Σ calls both dropped, refused by the full reference; entry-bound, its `ctx` the typed digest of its own final row (the shifted `nf` and the link points), recomputed in the test before the three verdicts, as decision 6's condition-4 fixtures; stored as `forgedCpOnPublicRow`; review R2-3, Fable FZ-3, Codex AC-7); PoK negatives: another `cCp`, another role byte, another proof's bytes, another entry's digest, a scalar `≥ r`, a garbage PoK; `nonce_log_no_repeat` (two fresh calls per entry with the same inputs, a withdraw's the same note and intended payout, each call computing its digest from its own points, so not one statement on a hidden withdraw (ZAP-35), the deposit's the same inputs and `D`; and each link with its PoK, the deposit's included: the logged draws compared by role and coordinate, no value appears twice, `pok.a` ≠ the link's point; Codex AA-5, Fable F11-4); `hidden_withdraw_linked` (P1's entry on a hidden withdraw with the auditor link, its digest `≥ r` (the test's statement chosen so): the ZAP-61 digest recomputed from the returned points equals the call's; both Σ transcripts and each opening PoK (roles 2, 3) absorbed those unreduced 32 bytes and the PLONK public input `ctx` is `digest mod r`, each compared to its own form under `test-hooks`; the full reference verify accepts; Codex W-7, X-2, controller call 194); `public_withdraw_linked` (the same on circuit 1, its digest ZAP-19's `ZetherPoolWithdrawCtx`; Codex Y-2); `deposit_linked` (P1's deposit entry with the transfer's own `C_out` opening and one fixed `D ≥ r`: the Σ link verifies against that `C_out`; the Σ link and its PoK absorbed `D`'s unreduced 32 bytes and the PLONK public input `ctx` is `D mod r`, each compared to its own form under `test-hooks`; Codex Y-3, Z-1); `calls_fresh_per_role` (two calls with one input: every returned CP point differs by role, the deposit's `cCp`, a hidden withdraw's `cCpW` and a linked withdraw's label `cCp`, and so do the credit's and the auditor link's points; Codex Y-9); `retarget_refused` (A6's exercise, not its proof: an honest proof of each spend kind, the linked public-amount withdraw of `public_withdraw_linked` (circuit 1), a hidden withdraw, a ragequit and the deposit; for the two withdraws, decision 6's `"call"` rows, the test first encodes the digest itself from the original final fields and points and asserts it equal to the call's (the ragequit's `ctx` and the deposit's `D` are test words at L0 and have no call digest; Fable F14-5); each then checked by the full reference under its own statement, accepted, and under that statement with one field changed, refused each time: a withdraw's recipient, then fee, then relayer, the digest re-encoded in the test (the fee is a PLONK public input as well; the recipient and the relayer reach the proof through `ctx` alone; Codex AC-6); the ragequit's `ctx`; the deposit's `D`; Fable F13-1); `seeded_call_reproducible` (under `test-hooks`, two calls with one seed give byte-identical complete outputs, another seed differs; P6, Codex Y-4); `zero_challenge_refused` (under `test-hooks`, the shared challenge check fed a derived scalar of 0 refuses, a nonzero control passes; the transcript KATs stay on the production derivation; Codex W-14). No public signature takes a nonce (the interface above; a reviewer checks it). ZAP-53's `ρ′_free` derivation is L3's.
- [ ] **Step 2: Run** R-pool `--test sigma`. Expected red: `unresolved import zether_pool::sigma`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test sigma`; R-pool-wasm (transcript states on wasm32). Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=12`): `sig-reuse-ku-kv` (the PoK's `k_u` = the link's `k_v`, all else fresh), one per pair (deposit, credit, auditor link), each killed by `nonce_log_no_repeat`; `sig-skip-entry-digest` (the transcript omits `stmt`) killed by the PoK "another entry's digest" negative; `sig-zero-challenge-ok` killed by `zero_challenge_refused` (Codex W-14, controller call 186); `sig-digest-reduced` (a transcript absorbs `digest mod r`), one per transcript: the credit's and the auditor link's Σ killed by `hidden_withdraw_linked`, the deposit's Σ and the PoK at the deposit's call site by `deposit_linked`, the PoK at the withdraw's call site by `hidden_withdraw_linked` (Codex Z-1, Fable FZ-7); `sig-drop-eq-<link>-<n>` (the reference verifier without one equation of a link), one per equation of ZAP-39, ZAP-40 and ZAP-65, each killed by its negative (Fable FZ-5); `sig-skip-pok+sigma` (the reference without the PoK and the Σ calls) killed by `cp_out_of_span` (Fable FZ-3); `c-free-ctx` (a circuit whose `ctx` is not a public input) and `pr-digest-skip-<field>` (the call's digest leaves out the recipient, the fee or the relayer; one each) killed by `retarget_refused`, the former on the changed `ctx`, the latter three, each applied to both encoders (ZAP-19's on circuit 1, ZAP-61's on the hidden withdraw), on the digest-equality assertion of its withdraw (Fable F13-1, F14-5, Codex AC-6); `pr-reuse-cp-v`, `pr-reuse-cp-w`, `pr-reuse-cp-label` (the entry reuses its previous call's preparation for that one role only) each killed by `calls_fresh_per_role`; `pr-seed-plonk-only` (the seed reaches the PLONK blinding but not the CP or Σ draws) killed by `seeded_call_reproducible`. The per-equation and condition-4 negatives build their forgeries through the `test-hooks` internals. Gate: R-pool, R-pool-lint, R-pool-wasm.
- [ ] **Step 6: Commit** `zether-pool L0 T12: Sigma links, opening PoKs, transcripts, nonce log`.

### Task 13: Verifier-rule fixtures (ZAP-36)

**Files:** Create `src/forged.rs` (from the spike's), `src/strict.rs`; Test `tests/forged.rs`

**Interfaces:** fixtures (JSON rows for L2's verifiers) `aliasNullifier` (a public input `nf + r`), `aliasPermNext`, `aliasCpEval` (`π_k(ζ) + r`), and per ZAP-36 row (G1: PLONK commitments, opening proofs, `cCp`, Σ / PoK points; scalars) a valid element and, apart, one off the curve, one on the curve off the subgroup, one with a coordinate `≥ p`, the identity; a wrong-length proof per circuit (`BadProof`). Produces (not under `test-hooks`): `verify_strict(circuit_id, stmt: &[u8], proof: &[u8]) -> Result<(), VerifyError>`, ZAP-73's strict entry for the ragequit circuits 16 and 17 only, its one consumer (any other `circuit_id`: `VerifyError::UnsupportedCircuit`; a ragequit carries no external `cCp`): the length, every scalar `< r`, every point's encoding, curve, subgroup, identity, each failure returned at that byte check as `VerifyError::BadProof(check)` with the check named (`Length`, `Scalar`, `Encoding`, `Curve`, `Subgroup`, `Identity`); then the reference verifier, its refusal `VerifyError::BadProof(Verify)`; which `ua-rs`'s `poolVerifyRagequit` calls (ZAP-74; Fable F11-6, controller calls 154, 158, 159). The `cCp` and Σ / PoK point fixtures and `aliasCpEval` are rows for the verifiers that consume those fields (L2's link verifiers and the CP withdraw verifiers), not for `verify_strict` (Codex V-4).

- [ ] **Step 1: Write the failing tests**: `alias_fixtures_live` (each alias proof is accepted by the Rust reference verifier, which reduces mod `r`, and refused once the canonical check is on: so L2's check is tested against a forgery that works without it); `point_fixtures_shapes` (each fixture decodes to the stated defect: off-curve, off-subgroup, `≥ p`, identity); `lengths` (1,984 / 2,016 / 2,048 per circuit; another length refused); `strict_refuses_fixtures` (on circuits 16 and 17: a ragequit proof of another length refused as `BadProof(Length)` and a point with a coordinate `≥ p` as `BadProof(Encoding)`, Fable F13-6; each PLONK commitment and opening-proof point fixture placed in a ragequit proof is refused by `verify_strict` with its own named check, the off-subgroup one as `BadProof(Subgroup)` and never `BadProof(Verify)`; `aliasNullifier` (`nf + r`) and `aliasPermNext` built on circuit 16 refused as `BadProof(Scalar)`; another `circuit_id` refused as `UnsupportedCircuit`; the valid element in the same position and an honest ragequit of each circuit accepted through the whole entry as the controls; Codex V-4, V-5).
- [ ] **Step 2: Run** R-pool `--test forged`. Expected red: `unresolved import zether_pool::forged`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** R-pool `--test forged`. Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=13`): `fx-alias-not-shifted` (the fixture writer forgets `+ r`) killed by `alias_fixtures_live`; `st-skip-subgroup` (`verify_strict` without the subgroup check) killed by `strict_refuses_fixtures`'s `BadProof(Subgroup)` assertion at the byte-check boundary (the mutant returns another check or `BadProof(Verify)`, so a downstream rejection does not hide it; Codex V-5); likewise `st-skip-scalar` (killed by the `BadProof(Scalar)` assertion on `aliasNullifier` / `aliasPermNext`), `st-skip-curve`, `st-skip-identity`, `st-skip-encoding`, `st-skip-length`, each killed by its own named check in `strict_refuses_fixtures` (Fable FZ-8, F13-6). Gate: R-pool, R-pool-lint.
- [ ] **Step 6: Commit** `zether-pool L0 T13: forged + r and per-element point fixtures, strict verify entry`.

### Task 14: Setup tools, key generator, key digests (ZAP-41, ZAP-42, ZAP-9)

**Files:** Create `src/setup.rs`, `src/keys.rs`, `src/bin/zether-pool-setup.rs` (`contribute`, `verify-update`, `keys`, `keys --check`), `clients/zether-prover/pool/scripts/fetch-eip4844-transcript.sh` (sha256-pinned download into a `mktemp -d` dir; never committed); Test `tests/setup.rs`

**Interfaces:**
- Produces: `contribute(t: &Transcript, s: Fr) -> Update` (every G1 power `i` times `s^i`, every G2 power `j` times `s^j`, `[s]_2`; `s = 0` refused); `verify_update(prev, next, s2: G2) -> Result<(), SetupError>` (first-power pairing `e([τ′]_1, [1]_2) = e([τ]_1, [s]_2)`, the random-linear-combination check of consecutive powers in G1 and G2; identity points refused); `keys(t: &Transcript) -> Vec<KeyRow { circuit_id: u8, vk_bytes, bases, preimage, digest }>`; `preimage_plonk(id, vk, committed) -> Vec<u8>` per ZAP-9 (`"SCAAS-ZETHER-POOL-KEY-PLONK-V1" ‖ u8(circuitId) ‖ u64be(domain) ‖ u64be(inputs) ‖` sigma, selector and `k` lists (each `u32be(len)` first, `jf-plonk`'s `VerifyingKey` order) `‖ G1(g) ‖ G2(h) ‖ G2(β·h) ‖ u32be(n) ‖ (u8(role) ‖ u32be(j) ‖ G1(B_1))* ‖ G1(B_2) ‖ G1(B_3)`, the last two absent when nothing is committed), `digest = sha256(preimage)`.

- [ ] **Step 1: Write the failing tests**: `update_checks` (a valid update accepted; a skipped power, a wrong `[s]_2`, `s = 0`, an identity point each refused); `keys_deterministic` (two runs over one test SRS: byte-identical key rows); `digest_moves_with_circuit` (circuits 0 and 1 differ); `digest_moves_with_role` (one `circuitId`, key, row `j` and bases held fixed, only one committed value's `role` varied: the preimage differs in exactly that `u8(role)` byte, at the offset ZAP-9's layout gives, and the digest differs; Codex V-16); `other_variant_key_refused` (a key row's digest checked against another `circuitId`: mismatch); `test_srs_marked` (rows from the test SRS carry `"srs": "test-insecure"`); `selector_commitments_live` (Task 7's) over every built key 0–18 (ZAP-30, review A-12; Fable FZ-9).
- [ ] **Step 2: Run** R-pool `--test setup`. Expected red: `unresolved import zether_pool::setup`.
- [ ] **Step 3: Implement**; `keys --check <transcript> <sha256>` regenerates and compares the committed key vectors.
- [ ] **Step 4: Run** R-pool `--test setup`; once by hand, `fetch-eip4844-transcript.sh`, then `zether-pool-setup keys` twice over its 2^15 sub-transcript, the two outputs byte-identical (a reproducibility check; no keys committed from it: controller call 8). The comparison with committed release rows is Task 17's, against its pinned transcript (Codex W-11, controller call 183). Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=14`): `setup-skip-rlc` (the consecutive-power check skipped) killed by `update_checks`; `keys-preimage-no-role` killed by `digest_moves_with_role`. Gate: R-pool, R-pool-lint, R-deny.
- [ ] **Step 6: Commit** `zether-pool L0 T14: setup update checks, contribution tool, key generator and digests`.

### Task 15: The vector generator and CI

**Files:** Create `src/bin/zether-pool-vectors.rs` (`write`, `--check`); Create (generated) `smartcontracts/vectors/zether-pool/{poseidon,hash2,notes,trees,transcripts,sigma,pok,proofs,forged,points,keys,gates}.json`; Modify `.github/workflows/ci.yml` (`--check` steps), `smartcontracts/vectors/README.md` (the directory's row)

**Interfaces:** ZAP-79's rows this layer owns: Poseidon (Grain, the reference equality, the KAT), `hash2` per tag (`AK`, `IVK` included), the key chain `ak`, `o`, `a_k` from fixed test `ask`, `nk`, `d` (two addresses of one key set; ZAP-53's seed → chain rows are L3's and reuse these, review X-5), owner, leaf (both right-pair tags), nullifier (both modes, `poolId`; under `LINEAGE` only `nk` varied and under `CREATOR` only `ρ` varied, pool and index fixed, each beside the row recomputed with the original secret as the equality control, ZAP-28's G4, G5, Fable F10-7, Codex U-9), `ρ′`, `wMemo` (two hidden withdraws of one note with different `w`: masks differ; equal `change`: differ by the fee difference), trees and roots (inserts with a frontier crossing, the empty root), the transcripts' `st` after every absorb (Σ, PoK, the PLONK header at 32- and 64-bit widths, and the PLONK `β` preimage of circuit 18 and of one two-column hidden circuit, ZAP-70; Fable FZ-11), Σ links and PoKs per role with a negative per equation, the condition-4 value-mismatch fixture per link (decision 6), one fixed seed each (Fable F11-2), proofs per `circuitId` 0–18 under the test SRS (the generator takes the SRS it proves over as an input; Task 17 runs it over the release transcript for the release proof rows, Codex AB-4), the forged and point fixtures (`forgedCpOnPublicRow` from Task 12's `cp_out_of_span`), gate counts, keys / bases / preimages / digests. Each file records `"inputs"` sha256 of what it read, as the PQZ plan's stages.

- [ ] **Step 1: Write the failing test** `tests/vectors.rs`: `check_regenerates` (`--check` on the committed files: every row byte-identical, each complete-call row with its points, digest, Σ and PoK by one fixed seed per call under `test-hooks`, P6, its digest by decision 6, and each condition-4 fixture by its seed); `check_refuses_stale_input` (a temp `poseidon.json` with one changed row: `STALE_INPUT poseidon.json`).
- [ ] **Step 2: Run** R-pool `--test vectors`. Expected red: `no bin target named zether-pool-vectors`.
- [ ] **Step 3: Implement**; CI runs `zether-pool-vectors --check` and `gen_poseidon.py --check` in job `zether-prover`.
- [ ] **Step 4: Run** `zether-pool-vectors write` then `--check` (through `capped`), R-pool, R-zp (the transfer rows of Task 4 unchanged). Expected: PASS.
- [ ] **Step 5: Mutants** (`ZPOOL_TASK=15`): `vec-no-input-hash` killed by `check_refuses_stale_input`. Run the whole plan's mutant list once more (`ZPOOL_TASK=all … check`, then `run`) and commit the summary. Gate: R-pool, R-pool-lint, R-pool-wasm, R-deny, `scripts/format.sh --check`.
- [ ] **Step 6: Commit** `zether-pool L0 T15: zether-pool vectors and their --check in CI`.

### Task 16: The LegoGroth16 finding for the owner (no build)

**Files:** Modify `docs/research/2026-11-28-zether-anonymity.md` (one new section, research banner kept)

- [ ] **Step 1:** From the LegoSNARK paper's `ccGroth16` setup and the candidate crate's key structure (`legogroth16` 0.18.0, arkworks 0.4), write which trapdoors phase 2 must contribute to (`δ`, and `γ` or `η` where the key needs them secret), whether stock phase-2 tools produce the key, each step's verification, the phase-1 terms (Zcash Powers of Tau, 2^21, `ατ^i`, `βτ^i`), and the cost of a second arkworks major (a second ARCH-POS-30 exception) or of a crate on 0.5. Tag every figure.
- [ ] **Step 2:** End the section with the question for the owner: build circuit 19 at that cost, or keep CP-PLONK alone. Run `python3 scripts/docs_check.py check`. Commit `zether-pool L0 T16: LegoGroth16 phase-2 finding for the owner`.

### Task 17: Owner and operator steps — **no agent runs timing or the ceremony**

- [ ] **Step 1 (owner):** prove time and peak memory per variant (all 19 built circuits) and target (native, wasm32), on a quiet host (ZAP-34, review Z-7).
- [ ] **Step 2 (two named operators, offline):** our contribution to the EIP-4844 2^15 sub-transcript with `zether-pool-setup contribute` on a pinned image, the update published with `[s]_2` and the signed procedure statement (ZAP-41); ZAP-42 (1): `kzg-ceremony-verifier` over the whole EIP-4844 chain, its result published with the release.
- [ ] **Step 3 (controller, after Step 2):** pin `POOL_TRANSCRIPT_SHA256`, generate the release keys with `zether-pool-setup keys` from it, commit the key rows (`"srs": "release"`) and their digests (`POOL_KEY_DIGESTS[0..18]`), and run `keys --check` in CI against the pinned download. Then run Task 15's generator over the pinned transcript for ZAP-79's product-transcript proof rows: one proof row per built circuit id 0–18 under the release keys (`"srs": "release"`, test witnesses and a fixed seed as the test-SRS rows, decision 6's digests), each accepted by the reference verifier under its release key, committed, and regenerated by `zether-pool-vectors --check` in CI against the pinned download; the check counts 19 release proof rows and fails on a missing circuit id (Codex AB-4). L2's key libraries read the key rows, its verifier tests the release proof rows.

---

## Execution notes

- Order: 1 → 2 → 3, 4 (independent), 5 → 6 → 7 → 8 → 9 → 10 → 11, 12 after 10 and 11 (its entries prove the withdraw
  and deposit circuits; Codex X-3), 13 after 12, 14 after 10 and 11, 15 last of
  the build; 16 any time; 17 the owner's.
- Review: a `scaas-review` round on the finished L0 (one area for the layer, a cross-layer, a cryptography and an
  adversarial area, ARCH-POS-22), looped until no P0 – P2 is open; then the audit units of ZAP-73 in the release's
  AI audit round (ARCH-POS-14). Until then everything here is **UNAUDITED**.
- Next: the L2 plan (contract), with the Solidity verifiers, key libraries and every forge reader of these rows.
