> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Pool verifier spike: a faster ring combination (C), parameters (F), op 9's last 0.40 M (2026-12-07)

Research code, UNAUDITED, never linked by a product crate. Owner's ruling of 2026-12-07: build B (the pool circuit
cache, default mode "preload": the circuit kept, no per-call rebuild) and A (LTO) elsewhere, spike C and F here; the
numbers go to the owner, nothing is chosen here. Input:
[`pqz-core/nethermind/runs/2026-12-07-pool-gap-diagnosis.txt`](../../nethermind/runs/2026-12-07-pool-gap-diagnosis.txt)
(its harness: [`../pool-gap/`](../pool-gap/)). Nothing in `pqzl`, `pqzh/ligero/src`, `stmt`, `ffi/src` or a set's
parameters changed: the crate copies the two functions it measures, `pool::cs::B::comb` and `ligero::verify_circuit` (at
`d657ac7f0`), into [`src/lib.rs`](src/lib.rs) and puts the candidate forms beside the copies.

## 1. How `comb(rho)` handles the ring blocks today

A ring block (`pool::cs::Ring`, built by `gadgets::enc_u` / `enc_v`) is `rows x cols` polynomials `M_oj` of
`Z_q[X]/(X^64 + 1)` over `cols x 64` linear forms `x_(j,m)`, constraints `(o, k)` for `k < kk`. Op 8 NOTE-IN has two:
`u = A^T r + e1` (`K x K`, `kk = 64`; `K = N / 64` = 32, 36, 40 at n2048 / n2304 / n2560) and one leg `v = pk^T r + e2
+ Delta d` (`1 x K`, `kk = 16`). Today's `B::comb` (`pool/cs.rs`) gives constraint `(o, k)` the weight `ws_o[k] = w_o
rho^k` and, for every `(o, j, m)`, sums `g = sum_(k < kk) ws_o[k] coef(M_oj, k, m)` in a lazy `Acc4`, each term an F_q^4
x F_q product (4 u64 x u64 -> u128) plus a `Fq::from_i64` and a branch in `coef`; then `g` goes into the slots of
`x_(j,m)`. Work: `rows x cols x kk x 64` products per block, `K^2 x 4,096` for the `u` block: 5,308,416 at n2304 (+
36,864 for the leg), 4.19 M at n2048, 6.55 M at n2560. That inner loop is the time: at n2304 the whole `comb` is 25.8 ms
p50 and the same `comb` without the ring blocks 1.2-1.3 ms, so the ring part is about 24.6 ms p50 (section 3).

PQZH's own combination (`cs::Bld::ring`, test `ring_recurrence_matches_naive`) already does this in `O(rows x cols x
64)`: `coef` is linear in the polynomial, so the coefficient of `x_(j,m)` is `sum_k rho^k coef(a_j, k, m)` with `a_j =
sum_o w_o M_oj` (F_q^4 coefficients), and `f_m = sum_k rho^k (X^m a_j)_k` follows `f_(m+1) = rho f_m - rho^kk (X^m
a_j)_(kk-1) - (X^m a_j)_63`. The pool builder (`pool/cs.rs`, moved from the spike) never took it.

## 2. The forms and the evidence that they are today's

| Form (`src/lib.rs` `Form`) | What changes | Work per ring block |
|---|---|---|
| `Base` | today's `B::comb`, copied | `rows cols kk 64` F4 x Fq |
| `Hoist` | `coef(p, k, m)` as a 127-entry table per polynomial (no `from_i64`, no branch inside) | same count, cheaper term |
| `Lin` | `a_j = sum_o w_o M_oj` first, then `sum_k rho^k coef(a_j, k, m)` directly | `rows cols 64` F4 x Fq + `cols kk 64` F4 x F4 |
| `Rec` | `Lin` with PQZH's 64-step recurrence | `rows cols 64` F4 x Fq + `cols 64 x 3` F4 x F4 |
| `RecSkip` | `Rec`, and the final pass skips slots whose lazy sum is exactly zero (no reduction) | as `Rec` |
| `Csr` | `RecSkip`, the sparse constraints summed slot by slot from a slot-major copy built once per circuit (kept with it in the pool circuit cache) | as `Rec`; the sparse part reordered |

Not tried: an NTT over the ring. The recurrence already makes the ring part `O(rows cols 64)`, the cost of reading the
matrix once; an NTT would add transforms and save nothing measurable.

Every form computes the same field values: F_q^4 arithmetic is exact and only the order of the sums changes; the lazy
sums stay within their bounds (at most `K` <= 40 terms per `a_j` coefficient, 2^(128 - 2L) allowed). Evidence:

- **Differential unit test** (`cargo test --release --lib`, each of the three sets with a pool): 60 random builders (ring
  blocks `K x K` at `kk = 64`, `1 x K` at `kk = 16`, and random `1..4 x 1..4` shapes at `kk` 1, 2, 63, 64; random
  centred coefficients with the ends `±(q-1)/2` and 0; random linear forms, extra forms, right-hand sides, sparse
  constraints; random rho): the copy equals the crate's `B::comb` field for field (`own`, `beta`, `ones`, `rhs`,
  `nweights`), and every form equals the copy. A positive control (one coefficient + 1 in one matrix) changes every
  form's result.
- **Mutants** (`python3 -I mutants.py`, through `scripts/mutant_guard.py`): 10 of 10 killed (the recurrence without its
  `(X^m a)_63` term; `a_j` with the wrong row weight; the hoisted table's wrap sign; the skip inverted; the direct `Lin`
  sum one term short; and the five verify-side ones below).
- **Corpus** (`pool-ring-spike corpus`, the calibration's `corpus-pool.jsonl` of each set flattened to
  `expect \t op \t name \t input-hex`): every row's pqz-ffi verdict equals its expectation; for every row whose circuit
  builds, every form's `comb` equals the crate's at three rho, and the copied verifier's verdict under every form and
  option set equals the crate's `verify_circuit` (the same check refusing). No corpus row reaches the column checks
  (a forged proof fails the PoW or Merkle first), so each valid proof is also run against the crate's combination with
  one entry changed (an own entry + 1, an own zero entry = 1, a `beta` entry + 1, a `ones` entry + 1): the crate and the
  copy under every option refuse each by `LinearColumn`.

| Set | Rows | Built | With ring blocks | Crate verdicts on the built rows | Differences |
|---|---|---|---|---|---|
| n2048-kmax1024 | 275 | 102 | 70 | 14 valid, 51 Pow, 34 Malformed, 3 Merkle; edited combinations 4 x 14 `LinearColumn` | 0 |
| n2304-kmax4096 | 806 | 349 | 159 | 38 valid, 149 Pow, 82 Malformed, 75 LinearSum, 4 Quadratic, 1 Merkle; edited 4 x 38 `LinearColumn` | 0 |
| n2560-kmax16384 | 275 | 102 | 70 | 14 valid, 48 Pow, 36 Malformed, 4 Merkle; edited 4 x 14 `LinearColumn` | 0 |
| n2816-kmax65536 | - | - | - | no PQZH, so no pool (`pool::HAS_POOL` false): nothing to run | - |

## 3. Timing (C): op 8 NOTE-IN A0C1L0U0 p2 at n2304

Single thread, this host (shared with other sessions), each batch started at a 1-minute load below 6 (`uptime`), through
`scripts/capped`. p50 / p99 over 30 calls after 3 warm ones. Two builds: the default release profile (the quiet batch,
11:12, load 2.4) and LTO (`CARGO_PROFILE_RELEASE_LTO=fat`, `CODEGEN_UNITS=1`; A), three repeats per row merged by the
median of each percentile (`aggregate.py`; 11:51-12:00, loads 3.5-6.0 at the start of each row). Every verify here takes
a circuit built once (B, the pool circuit cache): `build` is shown apart and never inside a verify. The entry is
`gas.py`: the row's calldata and execution from `pool-ceilings.json`, the precompile at p99 x 0.373 M gas per ms,
`max(regular, floor)`. Op 8's budget: 24.88 ms to 2^24, 22.20 ms with the 1 M margin; its floor (13.58 M) binds below
16.32 ms.

| Candidate | `comb` p50 / p99 ms (quiet) | ring part p50 | Speed-up: `comb` / ring part | Verify p99 ms (LTO, cache) | Entry | vs 2^24 |
|---|---|---|---|---|---|---|
| today (`B::comb`) | 25.79 / 28.48 | 24.6 | 1x / 1x | 43.2 (measured) | 23.60 M | +6.83 M, over |
| `Hoist` | 13.81 / 15.58 | 12.6 | 1.9x / 2.0x | about 27.8 [estimate] | 17.86 M | +1.08 M, over |
| `Lin` | 5.62 / 6.52 | 4.4 | 4.6x / 5.6x | about 19.6 [estimate] | 14.80 M | fits, margin kept |
| `Rec` | 2.12 / 2.83 | 0.93 | 12.2x / 26x | about 16.1 [estimate] | 13.58 M (floor) | fits, margin kept |
| `RecSkip` | 1.64 / 2.09 | 0.45 | 15.7x / 55x | 15.6 (measured) | 13.58 M (floor) | fits, margin kept |
| `Csr` + verify options | 1.90 / 3.02 (noisy batch) | - | - | 15.3 (measured) | 13.58 M (floor) | fits, margin kept |

Ring part = `comb` minus the same `comb` without the ring blocks (1.19 / 1.84 ms). [estimate]: the measured `RecSkip`
verify plus the form's `comb` p50 difference. `Csr::new` (once per circuit, kept in the pool circuit cache) takes 0.15
ms. Default build, quiet: the crate's `verify_circuit` 37.9 / 45.8 ms, with `Rec` 13.5 / 16.4 ms. Stage means with `Rec`
(ms): head 0.51, Merkle 0.54, comb 2.31, domains 0.27, powers + eval4 2.54, proximity 0.07, Lagrange 1.76, own vectors
5.38, beta / ones 0.33, quadratic 0.05: after C, the column checks (10.4 ms) are two thirds of the call.

**Verify-side options** (`Opt`, `src/lib.rs`; field-identical, same verdicts on the corpus): `eta_pow` (each opened
index's `eta_j` by one power, not the whole n-point table of H_n), `sparse_own` (the own vectors' Lagrange sums over
their nonzero entries), `fold_s` (the column's factor `s = (eta^k - 1)/k` applied once to its sum). `BEST` is the three
together. `wino` (Winograd's pairs for the own sums and eval4) measured slower (verify 20.7 against 14.9 ms p50, own
vectors 10 against 7.3 ms) and is left out: a negative result. On op 8 the options take about 1.5 ms p50 off.

## 4. Op 9 WITHDRAW-COMMIT A1C1L1U0 p2: the last 0.40 M

Op 9 has no ring block: C does not apply (all forms give the same time). Its `comb` is the 22,746 sparse constraints,
1,010,437 terms, about 5 ns per term. Default build, quiet (load 2.4), Base: the crate's `verify_circuit` 24.31 / 27.64
ms; stage means (ms) head 0.44, Merkle 0.58, comb 5.26, domains 0.27, powers + eval4 2.54, proximity 0.08, Lagrange
1.75, own vectors 11.63 (57 of 83 rows, 96.2 % of entries nonzero), beta / ones 0.33, quadratic 0.04. The own vectors
are the dearest stage: `t x` own rows `x l` F4 products.

| Run | Verify p50 / p99 ms | Entry at p99 | vs 2^24 (budget 24.43 ms; 21.75 with the margin) |
|---|---|---|---|
| default build, quiet: crate | 24.31 / 27.64 | 17.98 M | +1.20 M |
| default build, quiet: `eta_pow` + `sparse_own` | 21.56 / 22.61 | 16.10 M | -0.68 M: fits, margin not kept |
| LTO, loads 3.5-6: today (crate `comb`, copied verifier) | 23.73 / 31.30 | 19.34 M | +2.57 M |
| LTO: `Csr` + `BEST` | 20.98 / 25.25 | 17.09 M | +0.31 M |
| LTO: `RecSkip` + `BEST` | 21.24 / 25.42 | 17.15 M | +0.37 M |

The options take 2.7 ms off the p50 (about 1.0 M gas at 0.373 M per ms), 11-12 %. Against the diagnosis' after-B+A p99
(about 25.5 ms, 0.40 M over) that would close the gap with about 0.6 M left [estimate: if the p99 moves as the p50]; the
quiet batch fits (22.61 ms), the p99 of the loaded LTO batches does not (25.25 ms, 0.31 M over). Neither reaches the 1 M
margin (21.75 ms) at p99. `Csr` (the sparse constraints slot-major) gains nothing on p2 (5.5 against 5.6 ms) and 1.7 ms
p50 on mds. Nothing else verify-side was found under the rules: the remaining levers change the circuit or the preset
(section 5: the paths' outputs committed, about 2.5 ms of `comb`; a smaller t, 0.137 ms per column).


## 5. F: what scales with what, and what a parameter change would save [estimate]

No heavy run: the stage means of section 3's default-option runs (n2304, op 8 with `Rec`, op 9 with `Base`), the
constraint counts of `pool-ring-spike stats` (a circuit built, nothing timed) and the parameter model's formulas
(`ligero.rs` `factor`, `factor_johnson`). Gas at 0.373 M per ms. Parameters and soundness are the owner's; these are
numbers only.

**What scales with what.**

| Part | Scales with | op 8 NOTE-IN p2 | op 9 WITHDRAW-COMMIT A1C1L1U0 p2 |
|---|---|---|---|
| `comb`, sparse constraints | the linear terms (the hash's linear layers flattened into the forms) | 34,367 terms, under 1 ms | 1,010,437 terms, about 5 ms (about 5 ns per term) |
| `comb`, ring blocks | today `rows cols kk 64`; with C `rows cols 64` | 24.6 ms today, about 0.9 ms with `Rec` | none |
| `build` (gone with the pool circuit cache) | the linear terms (every `V::lin` merge), then the rows | 3.8 ms | 76-80 ms |
| column checks | `t x` (3 evaluations of `2k - 1` terms + one inversion batch of `l` + own rows `x l` + `2m`) | 10.1 ms, 0.084 ms per column | 16.4 ms, 0.137 ms per column |
| Merkle + column decode | `t x (m + 12)` field words hashed, `t x depth` nodes | 0.54 ms | 0.58 ms |

**Where op 9's terms are.** The two depth-32 paths (`gadgets::path32`: the note tree and, `A1`, the association tree)
hold most of them: each level's output `cur = P(l ‖ r)[..8] + l` stays a linear form, so level `i`'s inputs carry
every earlier level's last-round slots and the forms grow by about 17 terms per level. Built alone at n2304:

| `path32`, matrix | Today: rows, constraints, terms | Each level's output committed to 8 fresh slots (`frees8` + `eq8`) | Saved |
|---|---|---|---|
| MDS | +27, 6,784, 406,400 | +27, 7,040, 153,344 | 253,056 terms (62 %), 0 rows, +256 constraints |
| P2 | +33, 8,832, 439,168 | +33, 9,088, 186,112 | 253,056 terms (58 %), 0 rows, +256 constraints |
| one permutation on 16 fresh slots | MDS: 4 rows, 195 constraints, 4,470 terms; P2: 4 rows, 259 constraints, 5,558 terms | | |

Op 9 p2 has two paths: committing each level's output would take about 506,000 of its 1,010,437 terms away (the largest
constraints today, 400 of them above 512 terms, 773 at most, are these accumulated forms): about 2.5 ms of `comb` (about
0.9 M gas) and about half of `build` (moot with the pool circuit cache). Soundness: unchanged (each new slot is bound by
an equality to the form it replaces; the statement and the zero-knowledge argument are the same). It is a different
circuit: a new relation version, so a new `proofSystemId` / pool op tags, new vectors, every prover.

**A sparser hash.** Outside the paths, op 9's terms are the permutations' own linear layers: 4,470 (MDS) or 5,558 (P2)
per permutation, about 0.42 M of op 9's terms (41 % today, 83 % once the paths' outputs are committed). A permutation
with half the linear terms (a sparser external layer, or the state committed after each linear layer, which adds rows)
would save about 0.2 M terms on op 9 (about 1 ms, 0.37 M gas) and almost nothing on op 8 (34,367 terms in all). Cost: a
new permutation and its security argument (round numbers, `docs/research/2026-11-30-pqz-pool-hash.md` section 4), new
constants, the contract's tree hash, a new `proofSystemId`; committing the state instead adds rows, and every row costs
`t` more column work.

**A smaller t.** Today t = 120 at n2304 (the proven preset, unique decoding: per query `max(1 - e/n, (e + 2k - 2)/n) =
0.5208`, 0.941 bits; 112.9 query bits + 16 grinding bits = 128.9). Each opened column costs about 0.084 ms (op 8) or
0.137 ms (op 9) of column checks plus about 0.005 ms of Merkle, and about 32 + (m + 12) x 6 B of proof (488 B op 8, 602
B op 9) plus its share of the multiproof.

| t | Query bits (+ 16 grinding) | Grinding bits for 128 | op 8 saved | op 9 saved |
|---|---|---|---|---|
| 120 (today) | 112.9 (128.9) | 15.1 | - | - |
| 115 | 108.2 (124.2) | 19.8 | 0.44 ms, 0.17 M | 0.71 ms, 0.26 M |
| 110 | 103.5 (119.5) | 24.5 | 0.89 ms, 0.33 M | 1.41 ms, 0.53 M |
| 100 | 94.1 (110.1) | 33.9 | 1.78 ms, 0.66 M | 2.83 ms, 1.05 M |
| 55 (Johnson regime at the same n, k: 2.07 bits per query; field term 134 bits) | 113.9 (129.9) | - | 5.8 ms, 2.2 M | 9.2 ms, 3.4 M |

Keeping 128 bits at a smaller t moves the difference to grinding (the prover's proof of work: about 2^25 hashes at t =
110 against 2^16 today), which the verifier does not pay. The Johnson row is a different soundness argument (BCIKS20
with mutual correlated agreement, `ligero.rs` `factor_johnson`), today reference only (owner 2026-10-14 (b)). Any t is a
new preset: a new `proofSystemId`, new proofs and vectors, `l = k - t - 1` moves (831 -> 841 at t = 110), the length
bounds move.

## 6. Every pool op at n2304, its dearest rows (owner's extension of 2026-12-07)

The dearest rows per op, the builder's list (`corpus.py --pool` "dearest" on `pqz-anonymity-build`): 8 NOTE-IN A0C1L0U0,
9 WITHDRAW-COMMIT A1C1L1U0 and WITHDRAW A0C0L0U0 (priced dearest), 10 WITHDRAW-HIDDEN A0C1L0U1, 11 NOTE-OUT A0C0L0U1, 12
RAGEQUIT-HID A0C0L0U1 and RAGEQUIT-PUB A0C1L0U0 (priced dearest), 14 LINK A0C0L0U0; both matrices, p2 the headline. The
calibration corpus used here has WITHDRAW A0C0L0U0 and RAGEQUIT-PUB A0C1L0U0 at mds only (no p2 row); RAGEQUIT-PUB
A0C0L0U0 p2, the same relation without `C`, stands in. Op 13 is the self-test (no statement, no proof): nothing to time.
LTO build, the pool circuit cache (B), three repeats merged (section 3; `aggregate.py <logs> n2304-kmax4096 summary`).
p50 / p99 ms. "Columns" = domains, powers + eval4, proximity, Lagrange, own vectors, beta / ones, quadratic; "today" =
the copied verifier with the crate's `comb` (it tracks the crate's `verify_circuit`).

Ring blocks: ops 8 and 14, `36 x 36` at `kk = 64` and `1 x 36` at `kk = 16`; ops 10, 11, 12-HID, those and a second `1 x
36` leg. Op 9 and 12-PUB: none. Op 10: m = 107, 13,922 constraints, 543,166 terms; op 9: m = 83, 1,010,437 terms; the
rest m = 61-67, under 60,000 terms.

| Op, row | build (gone with the cache) | comb today | of which ring | columns | Merkle + head | verify today | comb RecSkip / Csr |
|---|---|---|---|---|---|---|---|
| 8 NOTE-IN A0C1L0U0 p2 | 3.6 / 4.8 | 28.1 / 36.3 | 26.9 | 10.1 / 11.4 | 1.0 / 1.5 | 39.3 / 43.2 | 1.6 / 2.4 / 1.6 / 2.1 |
| 8 NOTE-IN A0C1L0U0 mds | 3.4 / 4.7 | 27.9 / 38.5 | 26.4 | 9.8 / 19.7 | 1.0 / 1.6 | 40.1 / 59.9 | 1.6 / 2.3 / 1.7 / 2.6 |
| 9 WITHDRAW-COMMIT A1C1L1U0 p2 | 71.0 / 82.9 | 5.5 / 6.9 | none | 16.9 / 22.5 | 1.0 / 1.7 | 23.7 / 31.3 | - / 5.6 / 7.7 |
| 9 WITHDRAW-COMMIT A1C1L1U0 mds | 64.9 / 102.4 | 5.9 / 7.5 | none | 14.9 / 21.9 | 0.9 / 1.6 | 20.8 / 36.2 | - / 4.2 / 6.1 |
| 10 WITHDRAW-HIDDEN A0C1L0U1 p2 | 42.6 / 55.9 | 33.1 / 46.7 | 28.6 | 17.0 / 23.1 | 1.2 / 1.9 | 51.6 / 65.2 | 5.7 / 7.5 / 4.9 / 7.0 |
| 10 WITHDRAW-HIDDEN A0C1L0U1 mds | 39.0 / 49.4 | 32.6 / 46.0 | 28.9 | 15.1 / 19.0 | 1.1 / 1.9 | 49.3 / 63.8 | 4.5 / 5.9 / 4.3 / 6.6 |
| 11 NOTE-OUT A0C0L0U1 p2 | 2.8 / 4.3 | 29.1 / 40.8 | 28.0 | 10.5 / 15.6 | 1.1 / 1.8 | 42.7 / 64.5 | 1.8 / 2.4 / 1.8 / 2.3 |
| 11 NOTE-OUT A0C0L0U1 mds | 2.5 / 3.5 | 28.6 / 39.0 | 27.6 | 9.8 / 11.4 | 1.0 / 1.9 | 39.3 / 45.4 | 1.7 / 2.2 / 1.8 / 2.6 |
| 12 RAGEQUIT-HID A0C0L0U1 p2 | 6.3 / 12.2 | 34.2 / 46.0 | 31.9 | 10.9 / 22.3 | 1.0 / 1.6 | 41.1 / 71.5 | 2.3 / 3.1 / 2.7 / 3.3 |
| 12 RAGEQUIT-PUB A0C0L0U0 p2 | 4.1 / 5.4 | 0.3 / 0.4 | none | 6.5 / 8.0 | 0.8 / 1.3 | 7.8 / 10.0 | - / 0.3 / 0.4 |
| 12 RAGEQUIT-HID A0C0L0U1 mds | 5.1 / 6.3 | 28.5 / 32.6 | 26.9 | 10.4 / 13.0 | 1.0 / 1.7 | 39.7 / 47.7 | 2.0 / 2.4 / 2.3 / 3.0 |
| 12 RAGEQUIT-PUB A0C0L0U0 mds | 4.2 / 5.0 | 0.3 / 0.4 | none | 6.0 / 6.6 | 0.8 / 1.1 | 7.1 / 7.9 | - / 0.2 / 0.4 |
| 14 LINK A0C0L0U0 p2 | 2.0 / 3.0 | 28.1 / 46.3 | 26.9 | 10.0 / 12.9 | 1.0 / 1.8 | 39.3 / 56.4 | 1.8 / 2.3 / 1.7 / 2.1 |
| 14 LINK A0C0L0U0 mds | 1.9 / 2.5 | 27.9 / 33.4 | 26.6 | 9.7 / 11.4 | 1.0 / 1.5 | 39.5 / 42.8 | 1.4 / 2.0 / 1.9 / 2.4 |

| Op, row | verify, C (RecSkip) | verify, C + Csr + options | speed-up p50 | budget to 2^24 / with 1 M margin | entry at C + options p99 | vs 2^24 |
|---|---|---|---|---|---|---|
| 8 NOTE-IN A0C1L0U0 p2 | 13.5 / 15.6 | 11.7 / 15.3 | 3.4x | 24.9 / 22.2 ms | 13.58 M | -3.20 M: fits, margin kept |
| 8 NOTE-IN A0C1L0U0 mds | 13.3 / 16.5 | 11.5 / 13.7 | 3.5x | 20.8 / 18.1 ms | 14.13 M | -2.65 M: fits, margin kept |
| 9 WITHDRAW-COMMIT A1C1L1U0 p2 | 23.1 / 28.2 | 21.0 / 25.3 | 1.1x | 24.4 / 21.7 ms | 17.09 M | +0.31 M: over |
| 9 WITHDRAW-COMMIT A1C1L1U0 mds | 20.9 / 26.4 | 17.7 / 21.6 | 1.2x | 20.8 / 18.1 ms | 17.06 M | +0.28 M: over |
| 10 WITHDRAW-HIDDEN A0C1L0U1 p2 | 23.6 / 28.6 | 22.5 / 28.1 | 2.3x | 22.9 / floor above ms | 18.72 M | +1.94 M: over |
| 10 WITHDRAW-HIDDEN A0C1L0U1 mds | 21.5 / 25.5 | 19.2 / 24.6 | 2.6x | 19.1 / floor above ms | 18.82 M | +2.04 M: over |
| 11 NOTE-OUT A0C0L0U1 p2 | 13.6 / 16.7 | 12.3 / 15.2 | 3.5x | 34.7 / 32.1 ms | 14.42 M | -2.35 M: fits, margin kept |
| 11 NOTE-OUT A0C0L0U1 mds | 14.1 / 15.7 | 11.5 / 15.0 | 3.4x | 34.7 / 32.1 ms | 14.42 M | -2.35 M: fits, margin kept |
| 12 RAGEQUIT-HID A0C0L0U1 p2 | 15.2 / 18.3 | 13.4 / 16.6 | 3.1x | 34.4 / 31.7 ms | 14.92 M | -1.86 M: fits, margin kept |
| 12 RAGEQUIT-PUB A0C0L0U0 p2 | 7.8 / 9.9 | 6.3 / 7.6 | 1.2x | 37.2 / 34.5 ms | 11.14 M | -5.63 M: fits, margin kept |
| 12 RAGEQUIT-HID A0C0L0U1 mds | 14.7 / 19.7 | 12.8 / 15.3 | 3.1x | 34.5 / 31.8 ms | 14.78 M | -2.00 M: fits, margin kept |
| 12 RAGEQUIT-PUB A0C0L0U0 mds | 7.0 / 8.5 | 6.8 / 8.7 | 1.0x | 37.3 / 34.6 ms | 11.01 M | -5.77 M: fits, margin kept |
| 14 LINK A0C0L0U0 p2 | 13.5 / 17.6 | 12.1 / 14.5 | 3.2x | 34.7 / 32.1 ms | 14.42 M | -2.35 M: fits, margin kept |
| 14 LINK A0C0L0U0 mds | 12.4 / 14.3 | 10.8 / 12.8 | 3.7x | 34.7 / 32.1 ms | 14.42 M | -2.35 M: fits, margin kept |

Not timed: WITHDRAW A0C0L0U0 mds and RAGEQUIT-PUB A0C1L0U0 mds, the builder's two "priced dearest" rows, came after
the batches and the host's load stayed above 6 (7-10.5, 12:03-12:06). Their size (`pool-ring-spike stats`): WITHDRAW
A0C0L0U0 mds m = 38, 9,204 constraints, 474,040 terms, no ring block (op 9 WITHDRAW-COMMIT A1C1L1U0 mds: m = 83,
1,010,437 terms); RAGEQUIT-PUB A0C1L0U0 mds m = 8, 22,978 terms. Their budgets: 21.6 ms (19.0 with the margin) and 37.3
ms (34.6). Rerun: `ops <corpus> 30 "WITHDRAW A0C0L0U0 mds" "RAGEQUIT-PUB A0C1L0U0 mds"`.

Budget = the verify p99 at which the entry reaches 2^24 (and 2^24 - 1 M); "floor above": the row's calldata floor
(15,000 + 64 x calldata) is already above 2^24 - 1 M, so no speed-up keeps the margin. C applies to every op with ring
blocks (8, 10, 11, 12-HID, 14): `comb` drops 15-19x on 8, 11, 12-HID and 14 and 6x on op 10, whose `comb` after C is its
543,166 sparse terms (4.3-5.7 ms). Verify speed-up 3.1-3.7x on those four; 2.3-2.6x on op 10; 1.0-1.2x (options only) on
9 and 12-PUB.

With the pool circuit cache (B), LTO (A), C and the options at this host's p99: ops 8, 11, 12 and 14 fit with the 1 M
margin; op 9 WITHDRAW-COMMIT is 0.28-0.31 M over (section 4); **op 10 WITHDRAW-HIDDEN is 1.9-2.0 M over**: its p2 budget
is 22.9 ms (19.1 mds) and the margin is out of reach (floor 16.57 M p2, 16.01 M mds). Its p50 sits at the budget (22.5
ms p2, 19.2 mds); the p99 needs about 5 ms more. Its column checks (17.0 ms p50 p2, m = 107, about 0.14 ms per column)
and its sparse terms are what is left: only F levers move them [estimate]. Op 10 has one depth-32 path (`pool-ring-spike
stats`: 439,168 of its 543,166 terms at p2); committing each level's output takes 253,056 terms away, about 2 ms of
`comb` (0.75 M); t = 100 about 2.8 ms (1.05 M); both together about 4.8 ms, about the 5 ms its p99 needs, with nothing
to spare. Both are new circuits or presets (section 7).

**n2560-kmax16384, calldata alone.** `pool-ceilings.json` marks these `over-cap`: the calldata floor (15,000 + 64 x
calldata) is above 2^24 before any execution. No verify speed-up changes the floor; only a shorter proof or argument (a
smaller t, fewer rows, a smaller set) does.

| Op, row at n2560 | Calldata, bytes | Floor | Over 2^24 |
|---|---|---|---|
| 10 WITHDRAW-HIDDEN A0C0L0U0 / A0C0L0U1 mds | 286,276 | 18,336,664 | +1,559,448 |
| 10 WITHDRAW-HIDDEN A0C1L0U0 / A0C1L0U1 mds | 288,836 | 18,500,504 | +1,723,288 |
| 10 WITHDRAW-HIDDEN A0C0L0U0 / A0C0L0U1 p2 | 296,516 | 18,992,024 | +2,214,808 |
| 10 WITHDRAW-HIDDEN A0C1L0U0 / A0C1L0U1 p2 | 299,076 | 19,155,864 | +2,378,648 |
| 12 RAGEQUIT-HID A0C0L0U0 / A0C0L0U1 p2 | 263,761 | 16,895,704 | +118,488 |

Also `floor-bound` at n2560 (the floor between 2^24 - 1 M and 2^24: they can fit 2^24, never the 1 M margin, whatever
the verify time): op 9 p2 WITHDRAW A1C1L1U0 and WITHDRAW-COMMIT A1C0L1U0, A1C1L0U0, A1C1L1U0; op 11 (all four); op 12
RAGEQUIT-HID mds (four) and A0C1 p2 (two); op 14 (both). At n2304 only op 10 (all eight rows) is `floor-bound`.

## 7. What needs a new `proofSystemId`

- C (every form) and the verify options (`eta_pow`, `sparse_own`, `fold_s`, `Csr`): none. The verifier computes the same
  field values and the same verdict on the same proof; the prover, the proof bytes, the circuit and the vectors are
  unchanged.
- F: every lever does. The paths' outputs committed to fresh slots, or a sparser permutation, is a new circuit (a new
  relation version and pool op tags, vectors, every prover; a new permutation also needs its security argument and the
  contract's tree hash). A smaller t is a new preset (`l = k - t - 1` moves, length bounds, proofs, vectors), and below
  t = 120 the proven bound keeps 128 bits only with more grinding.

## 8. Rerun

```sh
cd pqz-core/research/pool-ring-spike
scripts/capped cargo test --release --offline -j 2 --lib            # and --no-default-features --features set-<set>
scripts/capped cargo run --release --offline -j 2 -- corpus <corpus-<set>.tsv>
python3 -I mutants.py                                                # through scripts/mutant_guard.py
CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_TARGET_DIR=target/lto \
  scripts/capped cargo build --release --offline -j 2
scripts/capped target/lto/release/pool-ring-spike ops <corpus-n2304-kmax4096.tsv> 30 "<row name>" ...   # one log per row: ops-r<k>-<row>.log
python3 -I aggregate.py <log dir> n2304-kmax4096                    # repeats merged, entry gas (gas.py)
```

`scripts/capped` is the repository's (`../../../scripts/capped` from here). The corpus TSVs are the calibration's
`corpus-pool.jsonl` per set, flattened (`expect \t op \t name \t input-hex`); they and the logs stay in the git-ignored
scratchpad. Timings depend on the host and its load; the p99 of a shared host moves by several ms between batches (the
first two unchecked op batches at 11:48-11:50, load up to 7, are not used).
