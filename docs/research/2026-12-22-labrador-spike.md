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

## 0. Answer in brief

- **Do not move the pool to LaBRADOR.** Confidence high. Both arms fail requirement 3 (an on-chain verifier) by more
  than an order of magnitude, for a reason no specialised verifier removes: ≥ 99.8 % of LaBRADOR's verify time is its
  own packed recursion (the JL projections and aggregations of ≈ 12 rounds), most of it a fixed cost that does not
  depend on the statement; the statement-dependent verifier (Dachshund) takes 8–16 ms of it.
  - Arm A measured, one withdraw proxy (depth-37 path of the paper's hash, zero knowledge): proof ≈ 123 KB, verify
    9.62 s on AVX2 (AVX-512 emulated), 16.8 s portable x86-64, 221 s wasm32; prove 14.9 s / 27.0 s / 622 s.
    The paper's own AVX-512 figure is 0.9 s [published]: 336 M gas, 20 times 2^24.
  - To fit 2^24 with a 123 KB proof, verify must take ≤ 24 ms. Ligero proven today: 10.8 ms p99.
  - With the pool's own Poseidon2 hash kept, the whole withdraw extrapolates to verify ≈ 69 s and prove ≈ 200 s
    here (§2.4). The only gain is proof size: ≈ 123–131 KB against 186,264 B.
- **Which ZK round: neither is ready; if the question returns (block-level aggregation), `LNP-Lite` (arm A).**
  Confidence medium. Arm A runs end to end today at LaBRADOR's own modulus. Arm B produced no proof.
  - LaBRADOR's arithmetic is fixed to `2^LOGQ − QOFF` with `LOGQ ≤ 38`. A port to `2^46 − 635` using upstream's own
    table generator compiles and passes the witness check, but its honest proofs are rejected [measured]. The set's
    `q` (2^45.8, not of that form) needs a new arithmetic layer.
  - `pqzl`'s LNP22 has only per-relation quadratic equations at degree 64. Taking LaBRADOS's output relation is a
    protocol change with a new `proofSystemId`.
  - At the set's `q`, the masking MLWE of arm A's size drops to core-SVP 2^97.2.
  - Arm B would save the lifting gadget (§2.3), but not the verifier's fixed cost.
- **Security.** LaBRADOR picks its ranks at root-Hermite factor 1.00444: BKZ block size ≈ 340, core-SVP 2^99–2^100
  (ADPS16), 2^126–2^128 (MATZOV) on the worst instance its rule accepts [measured, vendored lattice-estimator]. The PQZ
  sets use 1.00366 (MSIS β ≥ 450). At 1.00366 the same withdraw proof grows from 123,117 B to 131,319 B, with one
  more reduction round (§2.5).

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

Arm B produced no proof. It stopped at wall 1; walls 2 and 3 were read from the code, not run.

### 3.1 Wall 1: LaBRADOR at the set's `q` [measured]

- LaBRADOR's arithmetic is fixed at compile time to `q = 2^LOGQ − QOFF`, `LOGQ ∈ {32, 36, 38}`,
  `QOFF ∈ {99, 243, 107}` (`data.h`). Coefficients are `L = 3` limbs of 14 bits; products use `K = 6` CRT primes of
  ≈ 13.5 bits; and the SIMD reductions multiply by `QOFF < 2^13`. The set's `q = 61275424977257` is 2^45.80 and
  `2^46 − q ≈ 2^43.05`, so it is not of that form at all: it needs a general 46-bit reduction.
- The nearest modulus of that form, `2^46 − 635`, was tried with upstream's own table generator (`data256.py 256 46`:
  `K = 8`, `L = 4`). Positive control: the generator reproduces the shipped `data38.c` byte for byte. The patch is
  `q46.sed` plus the generated `data46.c`, on a private copy; the build is `replay46`.
- The test statement was the ciphertext lifting gadget. Its coefficients are below 2^8 and its equations hold over Z,
  so it replays unchanged at any modulus (`REPLAY_LIFT=1` centres them).
  - The witness check passes at `2^46 − 635`.
  - Without zero knowledge, the honest proof is **rejected** at reduction round 2. The same statement at
    `2^38 − 107` is accepted: 106,723 B, prove 3.3 s, verify 3.0 s.
  - With zero knowledge, the prover aborts in `LNP-Lite`: "cannot decompose Pi*s + umask as 2^k*v1 + v0".
- So a table-only port is not enough. LaBRADOR needs a new arithmetic layer before any proof at a 46-bit modulus,
  and a general reduction for the set's `q` itself. Not attempted.
- The Poseidon2 cost-model statement cannot be lifted this way. It was recorded mod `2^38 − 107`, and its MDS
  constants (up to 2^46) were reduced there, so its witness check fails at 46 bits [measured]. That is expected, not
  a LaBRADOR fault.
- Parameter generation still runs at 46 bits: the gadget's proof estimate grows by 1.9 %, from 106,723 B to
  108,730 B, without zero knowledge.

### 3.2 Wall 2: LNP22 as the zero-knowledge round [inference, from the code]

- The paper names this cost (§1, §5.1, cost 3): LaBRADOS hands its zero-knowledge round quadratic constraints, and
  LaZer's LNP lacks them [published].
- `pqzl`'s LNP22 does have quadratic equations, `sᵀR₂s + r₁ᵀs + r₀`, but only in a restricted form:
  - code generated per relation, with dimensions fixed at compile time;
  - ring degree 64;
  - at most 3 non-zero polys in a quadratic term (`lnp-tbox.h`, `QUADEQ_*_MAXQ`).
- What LaBRADOS hands over is thousands of polys of degree 256 with quadratic garbage terms (the parameter dump of
  §2: 1,216–2,772 ring elements, `nquad` 32).
- Taking that relation means:
  - a new generated relation family;
  - the degree-256 ring as a rank-4 module over degree 64;
  - a new `proofSystemId`, new vectors and a full gate.
- Not attempted.
- The masking of LNP22 needs its own MLWE. At arm A's dimension (7 × 256, ternary), the set's `q` drops it to
  core-SVP 2^97.2 (uSVP β 333), against 2^125.3 at `2^38 − 107` [measured, estimator]. So at the set's `q` the
  masking needs a larger dimension, and more witness.

### 3.3 Wall 3: no NTT slots for a scalar circuit [inference]

`q ≡ 9 (mod 16)`, chosen so LNP22's challenges split four ways, makes `Y^256 + 1` split into four factors of degree
64 mod `q`. One ring element therefore carries at most four `F_q` values, through the subring `Z_q[Y^64]`.

### 3.4 What a built arm B would cost [estimate]

- **Statement.** The hash and the ciphertexts are native mod `q`, so no lifting gadget is needed. Poseidon2 with four
  `F_q` wires per ring element and a digit decomposition (the values are not short):
  - ≈ 957 ring elements per permutation, against arm A's 3,394;
  - ≈ 9.8 M coefficients for 40 permutations, plus the slot zero-constraints.
- **Proof.** ≈ 125–135 KB: arm A's sizes, plus ≈ 2 % for 46 bits (§3.1) and the δ 1.00366 step (§2.5) if the PQZ
  bar applies.
- **Time on this machine.** At arm A's slope between 1 and 4 permutations:
  - verify ≈ 9.6 s + 9.8 × 1.7 s ≈ 26 s;
  - prove ≈ 15 s + 9.8 × 5.4 s ≈ 68 s.
- **Gas.** The fixed recursion is unchanged: 0.9 s on AVX-512 is 20 times 2^24, so arm B removes nothing from the
  verifier wall.
- **Security at the set's `q`.** Under LaBRADOR's rank rule (estimator, `q = 61275424977257`, κ = 1…5): BKZ β 339,
  core-SVP 2^99.0, MATZOV 2^126.0–2^127.4 [measured].

- **Closed at the estimate (owner 2026-12-22).** Arm B is not built further: debugging the port of LaBRADOR to 2^46−635 (§3.1) would not move the verifier wall, which is LaBRADOR's fixed recursion in both arms. The figures in this section stay [estimate].

## 4. What either arm would change

| Item | Arm A | Arm B |
|---|---|---|
| Pool hash | Poseidon2 costs ≈ 85 times a SIS hash level: in practice the paper's SIS hash mod 256 | Poseidon2 kept, native mod `q` |
| Note, tree node | 512 B per node (8 binary polys of degree 512); a new note commitment | unchanged |
| Ciphertext link | lifting gadget, ≈ 152 k coefficients per ciphertext | native |
| On-chain tree insert | SIS hash insert, ≈ 14 M gas per node in Solidity: a native op needed | unchanged |
| Ops 8–14 | every pool relation rewritten for LaBRADOS constraints; new `proofSystemId`s | same, plus LNP22 with quadratic constraints (also a new `proofSystemId` for `pqzl`'s fork) |
| Precompile | a LaBRADOR verifier op (≈ 0.9 s AVX-512 per call, over 2^24) and the SIS-hash insert op; ops 8–14 rows repriced | a LaBRADOR-at-`q` verifier op (new arithmetic), same verify wall |
| Prover | withdraw proxy 15 s AVX2 / 27 s portable / 10 min wasm32; ≈ 200 s AVX2 with Poseidon2; against Ligero's 0.5 s / 1.4 s (op 9) | ≈ 68 s AVX2 with Poseidon2 (§3.4) |

## 5. Recommendation

1. **Pool proof: stay on `pqzh` (Ligero proven).** Confidence high: the verifier cost is structural (LaBRADOR's
   recursion is linear in each round's witness, and that witness is ≥ 2,000 ring elements whatever the statement),
   measured at ≥ 99.8 % of verify, and published at 0.9 s on AVX-512. The 2^24 budget left after LaBRADOR's own
   calldata is ≈ 24 ms. The prover is also 30 times (native) to 450 times (wasm32) Ligero's.
2. **ZK round, for later block-level aggregation (where one proof covers many withdraws and the fixed cost is shared):
   `LNP-Lite` at LaBRADOR's modulus with a lifting gadget (arm A).** Confidence medium: it runs today, and the gadget
   is cheap next to the recursion. Arm B needs three things before a single proof: a new arithmetic layer in
   LaBRADOR (a table-only port fails, measured), a new relation family in `pqzl` (a protocol change), and a larger
   masking MLWE. Its gain (no gadget, native Poseidon2: ≈ 3.5 times fewer coefficients) sits under the same fixed
   verifier cost.
3. Not measured:
   - a native AVX-512 host (the paper's figures stand in);
   - a verifier rewritten outside LaBRADOR's code;
   - the full withdraw with Poseidon2 in one statement (extrapolated from 1 and 4 permutations);
   - arm B in code beyond the 46-bit port.
