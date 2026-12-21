> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# LaBRADOR spike: one PQZ pool withdraw under zero-knowledge LaBRADOR (2026-12-22)

The owner's request (2026-12-21): one agent, two arms run in full, one after the other, to settle item 4-j of
[2026-12-07-pqz-crypto-choices.md](2026-12-07-pqz-crypto-choices.md) ("The spike"). Two questions:
1. Should the pool's withdraw proof move from `pqzh` (Ligero over `F_q`) to LaBRADOR?
2. If so, with which zero-knowledge round: `LNP-Lite` as ePrint 2026/1289 builds it (arm A), or the `pqzl` fork's LNP22
   with quadratic input constraints, in front of LaBRADOR at the set's `q` (arm B)?

The statement: one pool withdraw (a depth-32 Merkle path, the nullifier, the note) at the default set `n2304-kmax4096`.
Today's withdraw proof is 186,264 B and verifies in ≈ 10 ms natively (p99 10.8 ms, `R_TX`) [measured, §4.3 there].

Status: **research**. Nothing is decided or planned.
- Code and short run summaries: [pqz-core/research/labrador-spike/](../../pqz-core/research/labrador-spike/README.md).
  All of it is **UNAUDITED** research code; LaBRADOR, LaZer and SIMDe are vendored (group `research`) and UNAUDITED.
- Machine: AMD Ryzen 5 7235HS (8 CPUs, AVX2, **no AVX-512**), gcc 13.3.0, clang 18, node 26.8.1. The host was shared
  (load average 2.3–6.4 during the runs, recorded per run). Every time is a single-machine figure taken under load,
  the median of 1–3 runs: an indication, not a calibration. No calibration run was made.
- Tags: [measured] here, [published] in ePrint 2026/1289 or an earlier note, [estimate] computed from measured or
  published figures, [inference] reasoning.
- Gas: the calibration's 0.373 M gas per ms of native verify [estimate, as in §4.3 of the choices note], plus calldata
  at 64 gas per byte (EIP-7976 floor), against 2^24.

## 0. Answer in brief (arm A; arm B in progress)

- Arm A measured, one withdraw proxy (a depth-37 path of the paper's hash, zero knowledge): proof ≈ 123 KB, verify
  9.62 s on AVX2 (AVX-512 emulated), 16.8 s portable x86-64, 221 s wasm32; prove 14.9 s / 27.0 s / 622 s. The paper's
  own AVX-512 figure is 0.9 s [published]: 336 M gas, 20 times 2^24.
- ≥ 99.8 % of the verify time is LaBRADOR's own packed recursion (the JL projections and aggregations of ≈ 12 rounds),
  most of it a fixed cost that does not depend on the statement. The statement-dependent verifier (Dachshund) takes
  8–16 ms of it, so a specialised verifier cannot close the gap.
- To fit 2^24 with a 123 KB proof, verify must take ≤ 24 ms. Ligero proven today takes 10.8 ms p99.
- Security: LaBRADOR picks its ranks at root-Hermite factor 1.00444. That is BKZ block size ≈ 340, core-SVP 2^99–2^100
  (ADPS16), 2^126–2^128 (MATZOV) [measured, vendored lattice-estimator]. At the PQZ sets' 1.00366 the proof grows to
  131,319 B.
- Arm B and the recommendation follow in §3–§5.

## 1. Method

- **No Python in the timed path.** `record.py` wraps the C entry points of LaZer's LaBRADOS frontend
  (`labrados_python.c`) and writes every call to a binary log. `replay.c` rebuilds the statement from the log through
  the same C calls, then times `dch_pack_prove` and `dch_reduce` + `pack_verify` in C. The verifier is LaBRADOR's C
  verifier on exactly this statement; the statement-dependent part (Dachshund's verifier) measures 8–16 ms of it.
- **Negative control in every replay.** The honest proof is verified against the statement with one constant changed
  (`b[0] + 1` of the first constraint); every replay here rejected it ("pack_verify failed (reduction round 12)").
  Every honest proof verified.
- **Builds.** LaBRADOR is AVX-512 code. `replay38` runs it on AVX2 through SIMDe 0.8.2 and the agg-sig spike's shim;
  `replay38-portable` is x86-64 without AVX, AES-NI or POPCNT (checked by `objdump`); `replay38.wasm32` is clang
  `wasm32-wasi -msimd128` under node's WASI. The emulation costs: the AVX2 build spends 51 % of its time in one
  emulated kernel, `jlproj_collapsmat32` (gprof). The paper's 0.9 s on a native AVX-512 core is the fair reference
  for native speed; the measured figures are the honest ones for hardware without AVX-512.
- **Proof size** is LaBRADOR's own estimate (`pibits` of `dch_pack_params_gen`); the code has no wire encoding.

## 2. Arm A: `LNP-Lite` at LaBRADOR's modulus, plus the lifting gadget

### 2.1 What was built

- The paper's Merkle membership statement (LaZer `python/succinct_zkp`): a lattice SIS hash mod 256 over binary
  witnesses, proof ring degree 512 folded into LaBRADOR's 256, modulus `q' = 2^38 − 107`. Heights 16, 32, 37 and 64
  (the upstream demo fails below 16 with an `UnboundLocalError`). Height 37 is the withdraw proxy: 32 path levels plus
  five more hash calls for the nullifier and the note.
- `gadget_ct.py`: the hard-direction lifting gadget. One PQZ BFV ciphertext of `n2304-kmax4096` (`d = 64`, `k = 36`,
  `u = A r + e1`, `v = <b, r> + e2 + Δ m`, mod `q = 61275424977257`) proven inside the ring mod `q'`, with
  `X → Y^4` embedding `Z[X]/(X^64+1)` in `Z[Y]/(Y^256+1)`. Each coefficient of `A` splits into 7 limbs of 7 bits;
  the partial products `P_t = A_t r` are witnesses (bounded, so their definition mod `q'` holds over Z); each row is
  carried limb by limb with a quotient `k` and carries `c`. Every column equation stays below `q'/2` at the
  extractor's bounds (4.6 · 10^9 against 1.4 · 10^11), so it holds over Z. The limbs are 7 bits because LaBRADOR stores
  input witness coefficients as `int16`: with 10-bit limbs the partial products overflow and the witness check fails
  [measured]. `python3 gadget_ct.py` checks every equation over Z on a random ciphertext.
  - Simplifications: `v` is published whole; `m` is not tied to a note.
  - Size: 561 witness vectors, 152,576 coefficients, 520 linear constraints.
- `gadget_p2.py`: a cost model of one permutation of the pool's hash on LaBRADOR wires (§2.4).

### 2.2 Results [measured]

| Statement (zero knowledge unless noted) | Input coefficients | Proof B | Verify AVX2 | Prove AVX2 | Load |
|---|---|---|---|---|---|
| path h16 | 176,128 | 123,123 | 9,187 ms | 14,364 ms | 5.8 |
| path h32 | 339,968 | 123,117 | 9,583 ms | 14,898 ms | 4.9 |
| path h37 (withdraw proxy) | 391,168 | 123,117 | 9,618 ms | 14,864 ms | 2.3 |
| path h37, no zero knowledge | 391,168 | 109,348 | 4,580 ms | 5,831 ms | 3.1 |
| path h64 | 667,648 | 125,251 | 10,369 ms | 16,575 ms | 3.6 |
| ciphertext gadget alone | 152,576 | 123,117 | 10,130 ms | 18,269 ms | 3.4 |
| one Poseidon2 permutation (`gadget_p2`), 1 run | 868,864 | 125,251 | 11,554 ms | 18,128 ms | 3.2 |
| four Poseidon2 permutations, 1 run | 3,463,168 | 127,379 | 15,925 ms | 32,183 ms | 2.7 |
| path h37, δ 1.00366 (`replay38-d366`), 1 run | 391,168 | 131,319 | 10,733 ms | 15,582 ms | 4.4 |

| Build, path h37 with zero knowledge | Verify | Prove | Verify, cold key |
|---|---|---|---|
| AVX2 (SIMDe for AVX-512), median of 3 | 9,618 ms | 14,864 ms | 9,610 ms |
| portable x86-64 (no AVX, AES-NI, POPCNT), 1 run | 16,848 ms | 26,987 ms | 16,925 ms |
| wasm32 SIMD128, node 26 WASI, 1 run | 221,343 ms | 621,944 ms | 224,314 ms |
| paper, i7-11850H AVX-512, height 64 [published] | 900 ms | 1,800 ms | |

Where the verify time goes (h32, `replay38-timing`, one run): Dachshund verifier 8–16 ms; the packed LaBRADOR
verifier 9.6 s, of which the `LNP-Lite` round 2.47 s, three Labradoodle rounds 0.5–0.9 s each, three LaBRADOR rounds
1.73 / 0.59 / 0.25 s and the tail 0.27 s. Per round the cost is the JL collapse (`jlproj_collapsmat32`: 256
projection rows times that round's witness) and the constraint aggregation, both linear in the round's witness, which
LaBRADOR's own packing keeps at ≈ 2,000–8,000 ring elements whatever the input. Hence the slope: from h16 to h64 the
input grows by 491,520 coefficients and verify by 1.18 s (≈ 2.4 s per million input coefficients), prove by 2.2 s
(≈ 4.5 s per million) [estimate from measured], on top of ≈ 8.8 s and ≈ 13.6 s fixed.

wasm32 needed one patch: LaBRADOR keeps a squared norm in `size_t` (`dachshund.c`, `normsq_req`), which is 32 bits on
wasm32, so parameter generation refused the statement. `wasm32.sed` makes that one variable `uint64_t` on a private
copy; nothing else was needed for this statement [measured]. Other `size_t` quantities may overflow on larger
statements; nothing here checks them.

### 2.3 Lifting gadget cost

The gadget alone (one ciphertext, 152,576 coefficients) costs what the depth-16 path costs: its input is small next
to LaBRADOR's fixed recursion. Added to the withdraw proxy, it adds ≈ 0.4 s verify and ≈ 0.7 s prove at the slope
above [estimate]. A withdraw that opens or produces more than one ciphertext scales the same way. The gadget's cost is
real but secondary; the fixed recursion dominates.

### 2.4 The pool's own hash

The proxy above uses the paper's SIS hash mod 256, not the pool's Poseidon2-type hash over `F_q` (t = 16, x^3,
R_F = 10, R_P = 35 at `n2304-kmax4096`; ≈ 40 permutations per withdraw: 3 for the key chain, 1 precommit, ≈ 3 for the
leaf sponge, 32 for the path, 1 nullifier, counted from `pqzh/ligero/src/pool/rel.rs`).
- Keeping Poseidon2 in arm A means every `F_q` value as a binary polynomial `x(Y)` with `x(2) = x`, and every product
  as `x·y − z − k·Q(Y) = (Y − 2)·e(Y)`: 3,394 ring elements (868,864 coefficients) per permutation [measured count],
  ≈ 85 times one level of the paper's hash, ≈ 34.8 M coefficients for 40 permutations [estimate].
- Measured: one permutation verifies in 11.6 s and proves in 18.1 s; four in 15.9 s and 32.2 s. The slope between
  them is ≈ 1.7 s of verify and ≈ 5.4 s of prove per million coefficients. Forty permutations
  (≈ 34.8 M coefficients) extrapolate to verify ≈ 69 s and prove ≈ 200 s on this machine, proof ≈ 130 KB
  [estimate].
- Changing the pool hash to the paper's SIS hash instead changes the hash, the note, the node size (512 B per node,
  8 binary polys of degree 512, against one `F_q` element), and the on-chain insert: no cheap Solidity path
  (≈ 14 M gas per node in Solidity [published, choices note]), so the insert would need a native op.

### 2.5 Soundness, zero knowledge, security [measured unless noted]

- Rank rule. LaBRADOR takes each commitment rank κ as the least with `log2 β < 2 sqrt(LOGQ · log2 δ · N · κ)`,
  `δ = 1.00444` (`data.h`, `proofsystem.c`). The vendored lattice-estimator (53da598, Sage 10.7 image) on the worst
  instance that rule accepts (MSIS, ℓ2, `n = 256 κ`, `m = 16 n`), `q' = 2^38 − 107`, κ = 1…5: BKZ β 341–342,
  core-SVP (ADPS16) 2^99.6–2^99.9, MATZOV 2^126.3–2^128.0. Same at `2^32 − 99`.
- The PQZ sets' bar is `pqz_delta = 1.00366` (MSIS β ≥ 450, `set.toml`). LaBRADOR as shipped sits below it.
  `replay38-d366` reruns the rule at 1.00366: the proof grows from 123,117 B to 131,319 B (+6.7 %), one more reduction round (13 against 12), verify 10.7 s against 9.6 s on AVX2.
- `LNP-Lite`'s MLWE (the zero-knowledge masking; 7 polys of degree 256 for this statement, ternary secret and
  error, `q'`): primal uSVP β 429, core-SVP 2^125.3, MATZOV 2^152.5.
- Norm slacks: `LNP-Lite` ≈ 79.6 (Theorem 1) [published]; the JL ℓ∞-to-ℓ2 slack 9.75 / 0.49 ≈ 19.9
  (`JL_INF_SLACK`); LaBRADOR's `SLACK = 2` per round (`data.h`). The lifting gadget's budgets in §2.1 already use the
  extractor's (slack-inflated) bounds.

### 2.6 Gas [estimate]

| Basis | Verify | Execution gas | Calldata gas | Total | Against 2^24 |
|---|---|---|---|---|---|
| this machine, AVX2, h37 | 9,618 ms | 3,588 M | 7.88 M | 3,596 M | × 214 |
| paper, AVX-512, h64 [published] | 900 ms | 336 M | 8.02 M | 344 M | × 20.5 |
| Ligero proven today: withdraw proof 186,264 B, verify p99 10.8 ms (`R_TX`) [measured] | 10.8 ms | 4.0 M | 11.9 M | 16.0 M | fits, 0.8 M left |

The 123 KB proof's calldata alone is 7.88 M gas (47 % of 2^24); what is left allows ≈ 24 ms of verify. LaBRADOR's
fixed recursion is ≈ 40 times that on AVX-512 and ≈ 400 times on this machine.

## 3. Arm B: LNP22 (`pqzl`) with quadratic input constraints, in front of LaBRADOR at the set's `q`

In progress.
