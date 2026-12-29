> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The PQZH verify of pool op 9: Poseidon2 matrix against Cauchy, and three verifier prototypes (2026-12-09)

UNAUDITED. Research on branch `pqz-anonymity-build` at `b95488424`. The experiment code, its scripts, the prototype patch and
the small result files are in [`pqz-core/research/p2-verify-profile/`](../../pqz-core/research/p2-verify-profile/README.md).
Every timing here is a native research measurement, not a calibration: no price, schedule, ceiling or provisional file moves
with it.

## 1. Question

The T30 re-measure at `n2304-kmax4096` put twelve op 9 (`WITHDRAW` / `WITHDRAW-COMMIT`) shapes of the Poseidon2 matrix
(`p2`) over the EIP-7825 margin at today's p99 prices (two at `n2048-kmax1024`). Why is the `p2` verify slower than the
Cauchy matrix (`mds`) verify of the same shape, is the gap a slow path that code can remove, and what can the verifier
gain without touching a byte format? The controller's target: at least 12 % off the worst row's p99 (35.8 ms → at most
31.4 ms).

## 2. Method

- Native Rust, release profile with `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"` (pqz-ffi's, the image's
  library), the set feature `set-n2304-kmax4096`. Host AMD Ryzen 5 7235HS under `scripts/capped` (one slot), load 1.3–2.9.
- `perf` was not available on the host, so the stages were timed by clocks in the code: the crate's research feature
  `stage-clock`, refined by `instrumentation-stage-clocks.patch` (stages inside `verify_circuit` and around the
  constants pass's permutation). Each figure is p50 / p99 over n calls after three warm ones.
- Inputs: the `calib-n2304-kmax4096` corpus rows `WITHDRAW-COMMIT A1C1L1U0 mds` (proof 206,074 B) and `p2` (219,176 B),
  every honest pool row of that corpus, the PQZH honest rows, and the committed `n2304-kmax4096` pool vectors (121 rows:
  honest, cheat and forced).
- The prototypes were written on a throw-away copy of `pqz-core/{pqzh/ligero,params,stmt}` at `b95488424` behind
  runtime switches, so one binary times every configuration in interleaved rounds.

## 3. Stages, mds against p2 (the branch's code)

`fine-final.txt`, n = 300, ms p50 / p99:

| stage | mds | p2 | p2 / mds (p50) |
|---|---|---|---|
| constants pass (whole) | 5.37 / 7.64 | 6.50 / 8.33 | 1.21 |
| of which the permutation | 5.21 / 7.38 | 6.33 / 8.08 | 1.22 |
| combination | 2.58 / 3.85 | 3.23 / 4.35 | 1.25 |
| `verify_circuit` (whole) | 15.88 / 19.27 | 18.94 / 21.44 | 1.19 |
| header, transcript, PoW, indices | 0.36 / 0.58 | 0.38 / 0.59 | 1.05 |
| columns read, leaves, Merkle | 0.55 / 0.91 | 0.58 / 0.85 | 1.06 |
| `H_k` and own-row filter | 0.15 / 0.29 | 0.15 / 0.34 | 1.03 |
| eta powers and three `eval4` | 2.43 / 2.93 | 2.43 / 2.74 | 1.00 |
| proximity | 0.08 / 0.11 | 0.10 / 0.13 | 1.23 |
| Lagrange (batch inversion) | 1.53 / 1.78 | 1.54 / 1.71 | 1.00 |
| linear test (own rows, beta, ones) | 8.01 / 9.52 | 10.39 / 12.04 | 1.30 |
| quadratic test | 0.03 / 0.05 | 0.04 / 0.05 | 1.18 |
| whole verify | 21.43 / 25.61 | 25.69 / 28.29 | 1.20 |

## 4. Cause

The `p2` external layer (`circ(2 M4, M4, M4, M4)`) needs `R_F = 14` full rounds where the Cauchy MDS needs `R_F = 10`
(`R_P = 35` for both): 259 against 195 S-boxes per permutation (+33 %). The op 9 circuit grows with it: `m` 83 against 65
rows, 54 against 42 triples, 22,746 against 17,434 linear constraints, 479,237 against 393,029 factored combination terms
(`consts-affine.txt`, `fine-*.txt`). Every stage that scales with the rows or the constraints grows by about the same
share; the stages that do not (`eval4`, Lagrange, transcript) do not move. There is no `p2`-only slow path: the gap is the
round count.

**The "~40 %" corrected.** An earlier reading compared the `mds` rows, each measured on its own shape, with `p2` rows all
measured "via dearest" (one `p2` input standing for every `p2` shape). On the same shape the gap is +20–22 % p50 natively,
and +21.5 % p50 / +22.6 % p99 in the calibration's second pass (21.15 / 23.03 ms `mds` against 25.70 / 28.24 ms `p2`).

**Host noise.** Interleaved rounds agree on p50 within about 3 % (base `p2` 25.4–25.6 ms over three rounds; P1 `p2`
20.4–21.0) while p99 moves up to 17 % (P1 `p2` 23.6–27.6 ms). In the all-rows run (n = 100) a few rows show a p99 above
the base while their p50 drops 7–13 %. The p50 figures carry the comparison; the p99 figures are bounds under the host's
noise. The native same-shape gap agrees with the calibration's, so the native clock is not a different machine.

## 5. Three prototypes

All three keep the proof bytes, the transcript, `proofSystemId` and every verdict (section 6).

- **P1**: the verifier's constants-only pass runs the permutation on plain `[Fq; 16]` arrays of constants and values
  instead of the generic linear-form machinery (`V::lin`). In a constants pass every form is term-free, so a form is its
  constant `k` and its value `v`; the S-box pushes the same column, values and constraint (`eq(a, x)` pushes `(no
  terms, k)`). The builder's whole state, values included, is bit-identical. Constants pass 6.5 → 1.5 ms (`p2`).
- **P1b**: P1 without the values: only the constraints' right-hand sides and the columns. The verifier reads no value of
  the constants pass (its combination reads terms and constants only). Constants pass 6.5 → 0.5 ms.
- **P2**: four interleaved multiplication chains in the shared Ligero verifier, for the eta powers (`eta^i = eta^(i-4)
  eta^4`) and for the batch inversion (four product lanes, `i mod 4`, one inversion of the total, each lane's inverse
  from the other three). F_q is exact, so the powers, the inverses and the total are the same; the chains are a quarter
  as long. −1.1 ms per verify (eta powers and `eval4` 2.43 → 1.87 ms, Lagrange 1.54 → 1.06 ms).

A/B of op 9 (`ab-run1.txt`, three interleaved rounds, n = 200 each), whole verify ms:

| configuration | mds p50 | mds p99 | p2 p50 | p2 p99 |
|---|---|---|---|---|
| base (`b95488424`) | 20.8–21.2 | 23.2–25.5 | 25.4–25.6 | 28.1–29.5 |
| P1 | 16.9–17.0 | 19.2–20.7 | 20.4–21.0 | 23.6–27.6 |
| P1 + P2 | 15.8–15.9 | 18.9–19.7 | 19.2–19.5 | 22.6–23.4 |
| P1b + P2 | 15.1–15.2 | 17.5–17.8 | 18.2–18.4 | 20.4–21.3 |

Op 9 `p2`: P1 −20 % / −17 % (p50 / p99), P1 + P2 −24 % / −20 %, P1b + P2 −28 % / −27 %.

Every honest pool row of the corpus (`allops-run1.tsv`, n = 100), whole verify ms p50 / p99 and the change against base:

| row | base | P1 + P2 | P1b + P2 |
|---|---|---|---|
| NOTE-IN A0C0L0U0 mds | 12.1 / 14.0 | 10.8 / 12.9 (−11 % / −8 %) | 10.8 / 13.3 (−11 % / −5 %) |
| NOTE-IN A0C1L0U0 mds | 12.0 / 14.1 | 10.8 / 12.7 (−10 % / −10 %) | 10.7 / 12.9 (−11 % / −9 %) |
| WITHDRAW A0C0L0U0 mds | 13.6 / 17.3 | 10.3 / 12.2 (−24 % / −29 %) | 9.8 / 11.7 (−28 % / −32 %) |
| WITHDRAW A0C0L1U0 mds | 14.0 / 16.1 | 10.5 / 12.6 (−25 % / −22 %) | 10.0 / 11.8 (−28 % / −27 %) |
| WITHDRAW A0C1L0U0 mds | 14.0 / 17.7 | 10.6 / 13.3 (−24 % / −25 %) | 10.1 / 13.4 (−28 % / −24 %) |
| WITHDRAW A0C1L1U0 mds | 14.4 / 16.9 | 10.9 / 12.9 (−24 % / −24 %) | 10.4 / 12.4 (−28 % / −27 %) |
| WITHDRAW A1C0L0U0 mds | 20.1 / 22.8 | 15.0 / 17.1 (−25 % / −25 %) | 14.3 / 17.0 (−29 % / −25 %) |
| WITHDRAW A1C0L1U0 mds | 20.4 / 22.6 | 15.5 / 17.7 (−24 % / −22 %) | 14.7 / 16.8 (−28 % / −26 %) |
| WITHDRAW A1C1L0U0 mds | 20.5 / 23.2 | 15.5 / 17.9 (−24 % / −23 %) | 14.8 / 16.8 (−28 % / −28 %) |
| WITHDRAW A1C1L1U0 mds | 20.8 / 24.8 | 15.9 / 17.8 (−24 % / −28 %) | 15.2 / 21.5 (−27 % / −14 %) |
| WITHDRAW-COMMIT A0C0L0U0 mds | 13.9 / 16.6 | 10.7 / 12.5 (−23 % / −24 %) | 10.0 / 12.5 (−28 % / −25 %) |
| WITHDRAW-COMMIT A0C0L1U0 mds | 14.4 / 17.1 | 10.9 / 15.8 (−24 % / −8 %) | 10.4 / 12.1 (−28 % / −29 %) |
| WITHDRAW-COMMIT A0C1L0U0 mds | 14.6 / 17.5 | 10.9 / 12.8 (−26 % / −27 %) | 10.3 / 12.2 (−29 % / −30 %) |
| WITHDRAW-COMMIT A0C1L1U0 mds | 15.0 / 16.7 | 11.3 / 13.7 (−25 % / −18 %) | 10.7 / 12.5 (−29 % / −26 %) |
| WITHDRAW-COMMIT A1C0L0U0 mds | 20.9 / 23.2 | 15.5 / 17.5 (−26 % / −25 %) | 14.7 / 17.7 (−30 % / −24 %) |
| WITHDRAW-COMMIT A1C0L1U0 mds | 21.3 / 23.9 | 15.7 / 17.9 (−26 % / −25 %) | 15.0 / 17.2 (−30 % / −28 %) |
| WITHDRAW-COMMIT A1C1L0U0 mds | 21.1 / 27.7 | 15.6 / 17.5 (−26 % / −37 %) | 15.1 / 17.6 (−28 % / −37 %) |
| WITHDRAW-COMMIT A1C1L1U0 mds | 21.1 / 23.2 | 16.4 / 19.5 (−22 % / −16 %) | 15.1 / 20.2 (−28 % / −13 %) |
| WITHDRAW-HIDDEN A0C0L0U0 mds | 20.1 / 23.6 | 16.9 / 18.9 (−16 % / −20 %) | 16.4 / 18.0 (−18 % / −24 %) |
| WITHDRAW-HIDDEN A0C0L0U1 mds | 20.5 / 22.5 | 17.1 / 19.0 (−16 % / −15 %) | 17.0 / 19.2 (−17 % / −15 %) |
| WITHDRAW-HIDDEN A0C1L0U0 mds | 20.5 / 24.1 | 17.2 / 21.5 (−16 % / −11 %) | 16.8 / 19.7 (−18 % / −18 %) |
| WITHDRAW-HIDDEN A0C1L0U1 mds | 20.9 / 23.6 | 17.4 / 19.3 (−17 % / −18 %) | 17.3 / 20.0 (−17 % / −15 %) |
| NOTE-OUT A0C0L0U0 mds | 11.8 / 13.6 | 10.7 / 12.6 (−9 % / −7 %) | 10.6 / 13.9 (−11 % / +2 %) |
| NOTE-OUT A0C0L0U1 mds | 12.0 / 14.4 | 10.8 / 14.7 (−9 % / +2 %) | 10.9 / 12.9 (−9 % / −11 %) |
| RAGEQUIT-PUB A0C0L0U0 mds | 6.5 / 7.5 | 5.0 / 7.2 (−23 % / −3 %) | 5.0 / 5.8 (−24 % / −22 %) |
| RAGEQUIT-PUB A0C1L0U0 mds | 5.9 / 7.0 | 4.6 / 5.5 (−22 % / −21 %) | 4.6 / 5.2 (−22 % / −25 %) |
| RAGEQUIT-HID A0C0L0U0 mds | 13.2 / 16.4 | 11.7 / 14.2 (−11 % / −14 %) | 11.9 / 15.5 (−9 % / −6 %) |
| RAGEQUIT-HID A0C0L0U1 mds | 13.4 / 16.7 | 12.0 / 14.2 (−10 % / −15 %) | 12.5 / 17.9 (−7 % / +7 %) |
| RAGEQUIT-HID A0C1L0U0 mds | 12.6 / 14.3 | 11.2 / 13.4 (−11 % / −6 %) | 11.6 / 13.7 (−8 % / −4 %) |
| RAGEQUIT-HID A0C1L0U1 mds | 13.0 / 16.3 | 11.4 / 14.1 (−12 % / −13 %) | 11.3 / 13.5 (−13 % / −17 %) |
| LINK A0C0L0U0 mds | 11.7 / 13.4 | 10.6 / 12.4 (−10 % / −8 %) | 10.4 / 12.7 (−11 % / −5 %) |
| NOTE-IN A0C1L0U0 p2 | 12.4 / 14.6 | 11.2 / 13.2 (−10 % / −9 %) | 11.1 / 13.2 (−11 % / −10 %) |
| WITHDRAW-COMMIT A1C1L1U0 p2 | 26.0 / 29.1 | 19.6 / 22.7 (−25 % / −22 %) | 18.6 / 21.2 (−28 % / −27 %) |
| WITHDRAW-HIDDEN A0C1L0U1 p2 | 23.3 / 25.6 | 19.4 / 25.0 (−17 % / −2 %) | 18.8 / 21.7 (−19 % / −15 %) |
| NOTE-OUT A0C0L0U1 p2 | 12.3 / 14.2 | 11.0 / 13.0 (−11 % / −8 %) | 11.0 / 13.5 (−10 % / −5 %) |
| RAGEQUIT-PUB A0C0L0U0 p2 | 7.0 / 7.9 | 5.4 / 6.8 (−22 % / −14 %) | 5.3 / 6.3 (−24 % / −21 %) |
| RAGEQUIT-HID A0C0L0U1 p2 | 13.9 / 16.3 | 12.2 / 14.4 (−12 % / −11 %) | 12.3 / 17.1 (−12 % / +5 %) |
| LINK A0C0L0U0 p2 | 11.7 / 13.6 | 10.6 / 12.7 (−10 % / −7 %) | 10.5 / 12.9 (−11 % / −5 %) |

The rows with the most permutations gain most (op 9 −22 to −30 %, `RAGEQUIT-PUB` −22 to −24 %); op 10 (`WITHDRAW-HIDDEN`)
−16 to −19 %; ops 8, 11, 12 (hidden) and 14 −7 to −13 %.

## 6. Equality evidence

- **Constants-pass differential** (`p2-bench diff`): per pool statement, the pass with the generic permutation against
  the prototype's, compared by a digest of the rows count, the triples, every linear constraint (terms and right-hand
  side), the ring data (right-hand sides, `kk`, every form's terms and constant), the big groups, and (P1 only) every
  witness value. 5,130 statements: the pool vectors, the pool corpus, and 20 fuzzed statements per distinct statement
  (random words below `q` at a random third of the positions after the 192-byte header). Equal 4,828; no pass on both
  302 (a fuzzed statement the decoder refuses); different 0.
- **Verdicts** (`verdicts.sh`): 2,044 rows (the 121 pool vectors, the pool corpus, the PQZH corpus), the verdict
  identical under base, P1 + P2 and P1b + P2: 101 valid, 735 invalid, 1,208 decode-reject. The 28 rows whose verdict
  differs from their `expect` are the PQZL honest rows of the PQZH corpus, which this harness sends to the PQZH
  verifier; all three configurations refuse them alike.
- **Mutants** (`mutants.sh`, `mutants2.sh`; each must change a verdict or the differential, the throw-away copy restored
  from its own git after each). Control (a comment edit): 59 valid of 142, differential equal. Killed: a right-hand side
  (P1), a partial round's round constant (P1, P1b), P1b's first linear layer (matrix transposed), a P2 lane swap in the
  batch inversion, a P2 power step (`eta^4` as `eta^3`): every pool row invalid, and the P2 mutants also every PQZH row
  (the shared verifier). A values-only mutant of P1 (the partial round's `mu` on the values) changes the differential's
  digest (121 of 121 different) and no verdict: the verifier reads no value of the pass. **Two equivalent mutants**: the
  partial round's mix of the constants (P1: `mu_i` dropped; P1b: lane 0 left out of the mix). After the first full round the S-box outputs are
  term-free slots with constant 0, so in every partial round all sixteen constants are zero and `tk + mu_i k_i` is zero
  whatever `mu_i` is.

## 7. What code cannot reach

The linear test (each own row at every opened column: 10.4 ms `p2`, 7.9 ms `mds`) is `t · m · ℓ · 4` widening
multiplications for `t` opened columns, `m` rows and `ℓ` columns per row, at about one per cycle. It scales with `m`, so
with the round count, and no reordering removes it. SIMD would be the next lever, and it is excluded: the crate keeps
`forbid(unsafe_code)` (only the `ctgrind` research feature lifts it), and the verifier is one portable code for every
target (native, wasm32, the other families), so no intrinsics.

## 8. Estimate against the target

Worst op 9 `p2` row 35.8 ms p99, target at most 31.4 ms (−12 %). [estimate] With P1 + P2 (−20 % p99 on op 9 `p2`): about
28.6 ms. With P1b + P2 (−27 %): about 26.1 ms. Both meet the target; the figures are native ratios applied to the
calibrated row, and only the owner's calibration run measures the product.

## 9. The owner's choice

The owner's ruling of 2026-12-09, final: **P1b + P2 are ported** into `pqz-core/pqzh/ligero`; P1 is kept as research (an
earlier ruling the same day chose P1 + P2 for simplicity, then replaced it). The condition: dropping the values must not
affect anything later, as a compile-time guarantee. The verifier's constants pass runs on a values-free builder type
that has no value storage and no value accessor at all, so any future verifier code that tries to read a value from that
pass fails to compile; the prover's builder keeps its values, unchanged. All three prototypes stay in the repository as
research (`prototype-P1-P1b-P2.patch`).

The port (UNAUDITED): the pool builder `pool::cs::B<X: Val>` is generic over a sealed value type, `Fq` or `NoVal`.
`B` (`B<Fq>`) is the prover's, the reference build's and the circuit cache's builder, as before. `Pass` (`B<NoVal>`) is
the verifier's constants pass: its witness storage is a row count, its forms carry a `NoVal` that holds nothing and
converts to no `Fq`, `rows()` / `val()` / `check()` exist on `B<Fq>` only, and no `Val` method returns an `Fq` from a
value. A value read from the pass is a compile error, pinned by `compile_fail` doc tests (E0308, E0599) beside a
compiling control on `B`. The pass's permutation runs on the sixteen constants (`perm_pass`). P2 is `fq::powers` and the
four-lane `fq::batch_inv` in `verify_circuit`. Tests: the pass against the generic builder's pass and the full build
over the pool vectors and fuzzed statements (`pool::rel::pass_tests`), a builder that carries the witness keeping
the generic permutation on constants (`tests/pool_cs.rs` `perm_of_constants_keeps_values`), and the chains against one
chain (`fq::tests::interleaved_chains_equal_one_chain`). End to end, a harness built once against b95488424 and once
against the port gives byte-identical verdict lists over the 2,044 n2304-kmax4096 rows (the 121 pool vector rows: 38
valid, 83 invalid; the pool and PQZH calibration corpora: 976 + 947 rows; in all 101 valid, 735 invalid, 1,208
refused at decoding). Mutants: `runs/2026-12-02-pqz-pool-p1bp2-mutants.txt`, 13 killed, 1 equivalent (the
partial-round mix, as above).

After the code review (Codex, 2026-12-10; each finding verified, then fixed; no proof, transcript, parameter, id or
vector byte moves): `circuit()` and `comb()` exist on `B<Fq>` only and the pass's `comb_with` requires the cached
circuit; the `Val` closures are `Fn + Copy + Sync + 'static`, so a closure cannot carry a value out through a capture
(compile_fail doc tests); withdraw assembles the change's 16 hash inputs a′‖ρ′ in a stack array, with no separate heap
copy (the builder's rows still hold the words, wiped on drop; `tests/pool_wipe.rs`); the differential requires the full
build to refuse what both values-free builds refuse and requires `cheat.json` at n2304-kmax4096; the wasm32 replay has
a cached run on an on-demand module (`ffi/vectors/replay_wasm_cached.mjs`). The equivalent mutant left the list.

Round 2 (Codex, 2026-12-10) and the owner's A-6 ruling (2026-12-12): `Val` has named operations only (add_const,
lin, mul, square, cube, range_word, bit, carry, select, select_kept, tcompress, sponge), each computed by `Fq` and
nothing on `NoVal`, so generic pool code passes no closure to a value and only the `Fq` impls compute on one
(compile_fail doc test); `Val` has no `Debug`; `tests/pool_channels.rs` lists the unwind catchers and statics that a
text scan of `src/pool/` finds (a declaration inside a line or a helper elsewhere escapes it). The wipe test counts
heap allocations during the a′‖ρ′ assembly (it read freed memory before); the ordinary wasm32 module builds again at
n2816-kmax65536 (pqzh-ligero only in the on-demand build).

Round 3 (Codex, 2026-12-12): an out-of-range word no longer panics inside generic code, where a gadget that catches the
unwind could read a witness bit. `range_word` records the overflow in a value of the builder, and only `B<Fq>`'s
`check()` and `circuit()` read it and panic `RangeOverflow` on an honest builder. The type guards values only: the
gadgets still receive the witness's raw words. The record, `runs/2026-12-02-pqz-pool-p1bp2-mutants.txt`: 43 of 43 killed.

Native A/B of the port (2026-12-10, host quiet by the controller's word, load average 2.94 at the start and 2.45 at the
end): whole `pool::rel::try_verify` of the op 9 rows, a harness built once against b95488424 and once against
28e49633f (pqzh-ligero unchanged in af5a9dfe2), 200 calls after 3 warm-up calls per run, three interleaved rounds,
milliseconds. These are native ratios, not a calibration; no pin moves.

| row | base p50 | port p50 | base p99 | port p99 | p50 | p99 |
|---|---|---|---|---|---|---|
| op 9 `mds` | 22.22 / 22.30 / 22.69 | 16.38 / 16.40 / 16.32 | 25.21 / 25.10 / 25.35 | 17.69 / 18.22 / 17.94 | −27 % | −29 % |
| op 9 `p2` | 27.23 / 27.34 / 27.22 | 19.77 / 19.83 / 19.87 | 29.11 / 29.51 / 30.10 | 21.63 / 21.53 / 22.10 | −27 % | −26 % |

The port gives the P1b + P2 prototype's −27 % (section 5).
