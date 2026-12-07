# PQZ anonymity research spike: the pool hash and measured withdraw relations

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** replace the Ligero and hash estimates of the PQZ anonymity note with measured figures: a cryptanalysed algebraic
hash over `F_q` with a Rust reference, vectors and a forge-measured Solidity cost (H1), the SIS hash sized as the second
choice (H2), and the pool relations proved and verified in `pqzh`'s Ligero (R1), written back into the note (R2).

**Architecture:** one spike crate `pqz-core/research/pool-spike/` (path dependency on `pqzh-ligero`, default features, so
`q = 2^42 − 215`, the `n2048-kmax1024` build) holds the hash, a generic copy of the crate's Ligero prover and verifier, a
small constraint builder and the relations; one Python generator derives the hash constants into Rust and Solidity; the
Rust crate writes the vectors that the forge test reads. Nothing in `pqzh/ligero/src`, `pqzl`, `stmt`, `ffi/src` or the
set parameters changes (that would trigger the full gate).

**Tech Stack:** Rust 1.97.1 (root toolchain), Python 3 (stdlib only), Solidity 0.8.38 / Foundry (Amsterdam, `isolate = true`).

**Spec:** none yet. Direction: [decisions.md ARCH-POS-0031](../../decisions.md#ARCH-POS-0031) (owner, 2026-11-29: fixed, not
reopened here); research: [2026-11-28-pqz-anonymity.md](../../research/2026-11-28-pqz-anonymity.md) §4–§6, §9, §14.

**Status (2026-11-30):** DONE: P `789af8568`, H1 `942aeca1d` (+ `f4fceab84`, the gas evidence under the pinned Foundry
1.9.0), H2 `4128fb718`, R1 `8ebc469ec`, R2 (the commit that sets this line). The next steps are "After the spike" below. Branch `pqz-anonymity` from `origin/dev` `0db2bc1e0`, worktree
`.claude/worktrees/pqz-anonymity`. Commits local, staged by explicit path; no push, no merge. Every line this spike writes
is research code and UNAUDITED. **Review fix round (2026-11-30):** the Fable review's fix rows done on the same branch (commits
`pqz-anonymity fix <rows>: …` and `pqz-anonymity extra (i) / (ii): …`); the figures are in the notes and
`runs/2026-11-30-fix-*.txt`; the calibration runner `pool_calib` is written, not run.

## Global Constraints

- PQZ only; Zether is another stream and is not touched. No rule, no spec, no product contract (`src/`) code.
- Heavy commands through `scripts/capped`, foreground, one at a time, `CARGO_INCREMENTAL=0`, `-j2`; never in `timeout`.
- No timing: prove / verify times are reported as "not measured". Proof bytes, row counts and forge gas under
  `isolate = true` are deterministic and reported.
- Tags: [measured] (file named), [cited] (source named), [estimate] (assumptions stated), [computed] (formula over measured
  inputs).
- Gas (note §6): regular = max(15,000 + standard calldata (16 per non-zero, 4 per zero byte) + precompile + execution,
  15,000 + 64 · calldata bytes); precompile = the `R_REG` PQZH row, 3,322,000 gas
  (`docs/contracts/pq-zero-knowledge.md` §9.3); fits = regular ≤ 2^24 − 1,000,000 (≈ 1 M headroom, ARCH-POS-0031).
- Soundness kept: the crate's `Params::proven()` at `n2048-kmax1024` (n 32,756, k 817, t 121, l 695), whose total the
  crate's `ligero::soundness` formula gives; any smaller preset in R1 (f) must reach the same total for the same rows.
- New source files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`; no machine or `/tmp` path committed;
  full logs in git-ignored `.log`, committed summaries `step | commit | rc | counts`.
- Commit subjects: `pqz-anonymity: spike plan`, then `pqz-anonymity <task>: <what>`.

## Review Focus

- A Ligero proof that verifies for a statement it was not made for (context word, root, nullifier swapped): each relation's
  negative tests swap one public field at a time (R1).
- A witness that satisfies the hash constraints for the wrong permutation (a round constant or matrix entry off by one in
  the circuit but not in the reference): R1's positive control compares the circuit's digest with `hash.rs`'s.
- Solidity that agrees with Rust on random inputs but not on inputs near `q` (non-canonical, `q − 1`): the vectors carry
  edge inputs (all zero, all `q − 1`, a unit vector) and the forge test reads every row (H1).
- A depth-32 path whose bit order differs between the tree builder and the circuit: the R1 positive control builds the
  path from the Rust incremental tree, which the Solidity insert test reproduces root for root (H1).
- A range check that wraps modulo `q` (a 32-bit limb proven by 32 bits but its sum taken mod `q`): the "amount off by one"
  negative test and a limb at `2^32` (R1).

## File Structure

| Path | Responsibility |
|---|---|
| `pqz-core/research/pool-spike/Cargo.toml`, `Cargo.lock` | standalone crate `pool-spike`, `[workspace]`, deps `pqzh-ligero` (path), `pqz-stmt` (path) |
| `pqz-core/research/pool-spike/README.md` | what the spike is, how to rerun each step, the result table (spike convention of `research/opt`) |
| `pqz-core/research/pool-spike/gen_params.py` | the one generator of the hash: round numbers, constants, matrices, checks; writes `src/params.rs` and the Solidity library |
| `pqz-core/research/pool-spike/src/params.rs` | generated constants (do not edit) |
| `pqz-core/research/pool-spike/src/hash.rs` | permutation, compression, sponge, incremental tree (the reference) |
| `pqz-core/research/pool-spike/src/lig.rs` | the crate's Ligero prove / verify, copied, generic over a circuit (source named in its header) |
| `pqz-core/research/pool-spike/src/cs.rs` | constraint builder: rows, triples, linear constraints, the hash gadget, ranges, ring rows |
| `pqz-core/research/pool-spike/src/rel.rs` | the relations (a)–(e): statement bytes, witness, circuit |
| `pqz-core/research/pool-spike/src/bin/pool_kat.rs` | writes / checks the hash vectors |
| `pqz-core/research/pool-spike/src/bin/pool_measure.rs` | rows, proof bytes, soundness, gas per relation; the (f) preset search |
| `pqz-core/research/pool-spike/tests/{hash,lig,neg}.rs` | reference checks, the Ligero copy's cross-check, negative tests |
| `pqz-core/research/pool-spike/runs/` | committed summaries (`2026-11-30-*.txt`); mutant records |
| `smartcontracts/evm/test/research/pool/Poseidon2Q.sol` | generated Solidity permutation, compression and tree insert |
| `smartcontracts/evm/test/research/pool/PoolHashGas.t.sol` | vectors equality, gas per permutation and per insert |
| `smartcontracts/evm/test/research/pool/poseidon2q-kat.json` | the vectors (written by `pool_kat`, read by Rust and forge) |
| `docs/research/2026-11-30-pqz-pool-hash.md` | the hash study (H1) and the SIS sizing (H2) |
| `docs/research/2026-11-28-pqz-anonymity.md`, `docs/research/README.md` | R2 updates |

## Working design the spike measures (not a spec)

- Permutation `P` on `F_q^16`, S-box `x^3`, rounds `R_F` full + `R_P` partial (H1 decides the numbers and the external
  layer; the internal layer is Poseidon2's `J + diag(μ)`).
- Compression `C(x, y) = first 8 of (P(x ‖ y) + (x ‖ y))` for tree nodes (Poseidon2's compression mode); sponge
  `H_tag(m)`: rate 8, capacity 8, capacity word 0 = tag, word 1 = input length, absorb by addition, output the first 8.
- Note `(v, label, owner a, ρ)`; `a = H_addr(nk)`; leaf `cm = H_leaf(v_lo, v_hi, label, a, ρ)` (26 elements); nullifier
  `nf = H_nf(nk, ρ)`; amounts as two 32-bit limbs; `nk`, `ρ`, `label`, digests: 8 elements each.
- Tree: depth 32, empty leaf zero, empty subtree roots `z_{i+1} = C(z_i, z_i)`, path bit `b_i` = bit `i` of the index
  (0: the current node is the left input).
- Context word: 8 limbs of 32 bits of a 256-bit digest of (recipient, amount, relayer, fee, …), in the statement and tied to
  witness slots by linear constraints.

---

### Task P: the plan

- [ ] **Step 1:** write this file; `python3 scripts/docs_check.py check && python3 scripts/docs_check.py paths`.
- [ ] **Step 2:** commit `pqz-anonymity: spike plan` (this file only).

### Task H1: the pool hash study, reference, vectors, Solidity

**Files:** create `gen_params.py`, `src/params.rs`, `src/hash.rs`, `src/bin/pool_kat.rs`, `tests/hash.rs`, `Cargo.toml`,
`README.md`, the three files under `smartcontracts/evm/test/research/pool/`, `docs/research/2026-11-30-pqz-pool-hash.md`.

**Interfaces (produced):**
- `hash::permute(s: &mut [Fq; 16])`, `hash::compress(l: &[Fq; 8], r: &[Fq; 8]) -> [Fq; 8]`,
  `hash::sponge(tag: u64, m: &[Fq]) -> [Fq; 8]`, `hash::Tree::new(depth) / insert(leaf) -> index / root() / path(index) -> Vec<[Fq; 8]>`.
- `params::{RF, RP, RC: [[u64; 16]; RF + RP], ME: [[u64; 16]; 16], MU: [u64; 16]}` (partial rounds use only `RC[r][0]`).
- Tags `TAG_LEAF = 1`, `TAG_NF = 2`, `TAG_ADDR = 3`, `TAG_CW = 4` (sponge capacity word 0).

- [ ] **Step 1: study.** Read the Poseidon (ePrint 2019/458) and Poseidon2 (ePrint 2023/323) security arguments and the
  later algebraic attacks (BBLP22 round skipping, ePrint 2023/537, 2025/954, 2025/950, 2025/937, 2025/1916, 2024/347,
  2025/2040, 2026/150, 2026/1905, 2026/306, the Poseidon Initiative bounty records); write the note's parameter and
  per-attack sections with citations.
- [ ] **Step 2: generator.** `gen_params.py` (stdlib): (i) round numbers by the Poseidon2 reference inequalities
  (statistical, interpolation, three Gröbner bounds, the 2023/537 binomial term) at `M = 128`, searched for the least
  `16 R_F + R_P`, then the note's explicit margin; (ii) constants from SHAKE256 of a fixed ASCII label with rejection
  sampling below `q`; (iii) matrices with their checks (MDS by construction or minors, minimal polynomials of `M^i`,
  `i ≤ 2t`, irreducible of degree 16, by Rabin's test); refuses any failed check; `--check` regenerates and compares.
- [ ] **Step 3: failing test.** `tests/hash.rs`: `kat_file_matches` reads `poseidon2q-kat.json` and compares every row with
  `permute` / `compress` / `sponge` / tree roots; `x3_is_a_permutation` (`gcd(3, q − 1) = 1`). Run: RED (missing file).
- [ ] **Step 4:** `hash.rs`, `pool_kat` (`pool_kat write|check`); rows: edge inputs (zero, `q − 1`, unit vectors), 8
  pseudo-random permutation inputs, compressions, one sponge per tag, the tree roots after 1, 2, 3, 5 inserts at depth 32.
  Run tests: PASS.
- [ ] **Step 5: Solidity.** Generated `Poseidon2Q.sol` (assembly, constants as immediates, one reduction per accumulated
  row: products of 42-bit values fit 256-bit words) and `PoolHashGas.t.sol`: `test_kat` (every row equal),
  `test_gasPermutation`, `test_gasInsert` (an incremental depth-32 tree in storage, frontier + last-30-roots ring; gas of
  inserts 1–8 reported) [measured]. Positive control first, then one mutated constant must turn `test_kat` red.
- [ ] **Step 6:** note complete (parameters, argument per attack, margin, open points, external review request as an
  open item); `docs_check` all three commands; commit `pqz-anonymity H1: pool hash study, reference, vectors, Solidity gas`.

### Task H2: the SIS (Ajtai) hash, sizing only

**Files:** modify `docs/research/2026-11-30-pqz-pool-hash.md` (its own section).

- [ ] **Step 1:** parameters (ring, rank, binary input, output, the MSIS bound behind the collision claim, sized by the
  repo's lattice figures and stated as [estimate]), native cost per node (products per node, one core), a precompile
  pricing estimate from the repository's per-product precompile calibration rows [cited] and its circuit cost against H1's.
- [ ] **Step 2:** `docs_check`; commit `pqz-anonymity H2: SIS hash sizing`.

### Task R1: measured relations in pqzh's Ligero

**Files:** create `src/lig.rs`, `src/cs.rs`, `src/rel.rs`, `src/bin/pool_measure.rs`, `tests/lig.rs`, `tests/neg.rs`,
`runs/2026-11-30-r1-*.txt`.

**Interfaces:**
- Consumes: `pqzh_ligero::{fq, fft, merkle, transcript, ring, set, client, cs::{Comb, Layout}, ligero::Params}` (public);
  H1's `hash::*`.
- Produces: `lig::prove(c: &Circuit, rows, op: u8, stmt: &[u8], p: &Params, seed: [u8; 32]) -> Vec<u8>`,
  `lig::verify(c: &Circuit, op, stmt, proof, p) -> Result<(), lig::Why>`, `lig::max_len(m, p) -> usize`,
  `lig::soundness_bits(m, nweights, p) -> f64`; `cs::Builder` (rows, triples, constraints); `rel::{withdraw, withdraw_asp,
  note_in, note_out, withdraw_hidden}` each returning `(Circuit, stmt bytes, witness rows)`.

- [ ] **Step 1: failing cross-check.** `tests/lig.rs::copy_proves_crate_layout`: the crate's own `R_DS` layout, rows and
  combination (`cs::Layout`, `cs::witness`, `cs::rows`, `cs::comb` on `client::setup()`'s disclosure statement) proved by
  `lig::prove` must pass the crate's `ligero::verify`, and a crate proof must pass `lig::verify`; both ways, and the
  proof length equals the crate's `max_len_exact` grammar. RED (no `lig`). Then copy `prove_once` / `verify_inner`
  (header names `pqz-core/pqzh/ligero/src/ligero.rs` at `0db2bc1e0`), generic over the circuit. GREEN.
- [ ] **Step 2: builder.** `cs.rs`: groups `Free` (no triple), `Bit` (`x·x = x`), `Cube` (rows a, b, c: `a·a = b`,
  `b·a = c`), `Mul` (`x·y = z`), `Sq` (`x·x = z`); linear constraints as sparse terms with distinct weights `ρ^e`; dense
  ring rows `u = Aᵀ r + e1`, `v = pkᵀ r + e2 + Δ d` written straight into the combination; ranges `x + off` in bits and
  `‖x‖² + slack = B²` as the crate's (`BETA_S`, `BETA_E`, `BETA_2`). The hash gadget commits every S-box input, square and
  cube, and carries the other state words as linear forms. Test: the circuit's digest of a permutation equals
  `hash::permute` (positive control) and a witness with one cube changed fails the builder's own check.
- [ ] **Step 3: relations**, each with an honest positive test (prove, verify) first:
  (a) public-amount withdraw, depth 32, `ALL`, change note, context word; (b) (a) + association tree (label as the leaf,
  depth 32, `aspRoot` public); (c) `R_NOTE_IN`: the step-1 credit `(u, v_t)` under a seeded `pk_pool`, digits `d < 16`,
  `v = Σ d_i 16^i` in two limbs, the leaf; (d) `R_NOTE_OUT`: `c_w = H_cw(w_lo, w_hi, ρ_w)` opened, `w` encrypted to `pk_R`
  and its auditor copy under `pk_a` (shared `r, e1`); (e) the merged hidden withdraw (step A of (a) with `w` hidden behind
  `c_w`, plus (d)) in one circuit; the merged deposit (op 1 + `R_NOTE_IN` in one transaction) computed from (c) and the
  measured op 1 row (`pqz-core/params/sets/README.md`).
- [ ] **Step 4: negative tests** (`tests/neg.rs`), each with its positive control in the same test: wrong path bit,
  wrong sibling, reused nullifier (the spike's contract model: a nullifier set; the proof binds `nf`), amount off by one,
  context word changed, wrong sink opening (for (c), (d), (e)); the cheat reaches the proof system through an unchecked
  witness, so the verifier is the deciding check. Mutants (one at a time, recorded in `runs/2026-11-30-r1-mutants.txt`):
  drop a path-select constraint, drop the nullifier hash's binding, drop a limb carry, drop the context binding, drop
  the `v` row's `Δ d` term; each must turn a named negative test green-to-red.
- [ ] **Step 5: measure.** `pool_measure` prints per relation: rows `m`, slots used, proof bytes [measured], soundness
  bits [computed], calldata, regular gas, fits; (f) searches smooth `(n, k)` with `t` from the crate's proven factor
  (112 query bits + 16 PoW) for (c) and (d), keeping the total soundness of the preset, and proves the best preset once
  [measured]. Output to `runs/2026-11-30-r1-measure.txt`.
- [ ] **Step 6:** `cargo test` + `cargo clippy --all-targets -- -D warnings` + `rustfmt --check` in the spike crate; commit
  `pqz-anonymity R1: ...` (one commit per relation group if large).

### Task R2: write the figures back

**Files:** modify `docs/research/2026-11-28-pqz-anonymity.md` (§1, §5, §6, §9, §13, §14: measured figures replace
estimates, tags kept), `docs/research/README.md` (row for `2026-11-30-pqz-pool-hash.md`).

- [ ] **Step 1:** edits; `docs_check` three commands.
- [ ] **Step 2:** commit `pqz-anonymity R2: measured figures into the anonymity note`.

## After the spike (the controller's, not this plan's)

- A Fable review of the hash study (and the external review it requests).
- Then a spec per token family for the PQZ anonymity property.
