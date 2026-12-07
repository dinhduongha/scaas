> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The PQZ pool hash: an algebraic hash over `F_q` and the SIS hash as the second choice (research, 2026-11-30)

Written 2026-11-30 for the PQZ anonymity research spike (plan
[2026-11-30-pqz-anonymity-spike.md](../superpowers/plans/2026-11-30-pqz-anonymity-spike.md), tasks H1 and H2), on the
owner's direction [ARCH-POS-0031](../decisions.md#ARCH-POS-0031): the pool's tree hash is "an algebraic hash over `F_q`
(Poseidon2-type, S-box `x^3`), with its own cryptanalysis study and review before a spec", and an SIS (Ajtai) hash as a
precompile op "is the second choice, which a chain enables or disables". **This is research, not a spec and not a rule;
nothing is decided here.** The parameters below are a proposal for review; the code is research code and UNAUDITED.

Tags: **[measured]** this repository measured it (file named), **[cited]** published by others (source named),
**[computed]** a formula over stated inputs, **[estimate]** a figure from stated assumptions.

Code: `pqz-core/research/pool-spike/` (generator `gen_params.py`, reference `src/hash.rs`, vectors writer `pool_kat`),
Solidity `smartcontracts/evm/test/research/pool/` (per set and variant the generated `Poseidon2Q<TAG>[P2].sol` and
`PoolHash<TAG>[P2].t.sol` on the shared `PoolHashBase.sol`, the vectors `poseidon2q-kat-<set>[-p2].json`). Runs:
`pqz-core/research/pool-spike/runs/2026-11-30-fix-*.txt` (the review fix round, current), `2026-11-30-h1-*.txt` and
`r3-*.txt` (earlier, kept as the record).

**Review fix round (2026-11-30, after the Fable review of the spike, areas F, A, E):** the figures below are the fix
round's unless marked as the record. Changes that move them: the Solidity permutation refuses words `≥ q` (+506 gas,
§6); the sponge's capacity carries an IV and domain words (§3.2); the generator checks the internal layer's powers up to
`R_P` (§5) and cross-checks the vectors itself; the Poseidon2-matrix variant is generated beside the default (§4.5);
the SIS path is measured in Ligero (§7). All code is research code, UNAUDITED.

**Hash review fix round (2026-11-30, after the Codex review of this study, its parameters, generator and
implementations, findings `CF-n`; and the pool spec's review):** the owner ruled (ARCH-POS-0031 Change, "PQZ pool spec
review answers") that the two inputs which absorbed two sponge blocks, the precommitment `H_7(a ‖ ρ)` and the `LINEAGE`
nullifier `H_2(nk ‖ ρ)`, use the one-permutation compression with its own domain tag (§3.2, the tagged compression);
the generic levels per input are in §3.3 (CF-1); the identity between compression and sponge is stated (§3.2, CF-5);
per-matrix and per-mode estimates (§4.5, CF-3); the nonlinear-subspace Gröbner model and the Slipway matrices
(§4.2, §5, CF-4); the SIS conclusion qualified and its 46-bit node price corrected (§7, CF-10, CF-11); §8.1 follows the
owner's ruling on the review (CF-12). Code: the Solidity `root()` before the first insert, `TreeFull` at depth 32 in
Rust and Solidity, the harness's non-canonical sponge input, and vectors for every tag the spec uses
(`runs/2026-11-30-hashfix.txt`; CF-2, CF-7, CF-9). The figures of §6 are the record before the `TreeFull` guard, which
adds 19 gas per insert [measured, same file].

**Re-review fix round (2026-11-30, Fable's re-review R-1, R-2):** the `LINEAGE` nullifier was `C_10(nk, ρ)`, the
capacity shift (with the leaf index) added to the payer's `ρ`: a payer that chose `ρ = κ_3 − κ_10` read the payee's `nk`
as `nf − a` from its first spend, and a `ρ` shifted by the index difference gave two notes one nullifier. It is now
`C_10(ρ, nk; π + idx)`, the shift on the owner's `nk`, under a rule for every tag (§3.2); the argument per use is
rewritten (§3.3); vectors and negatives in `runs/2026-11-30-rerev.txt`.

## 1. Result

1. **Proposal (the default)**: a permutation `P` on `F_q^16`, `q = 2^42 − 215`, S-box `x^3`, **`R_F = 10` full rounds
   and `R_P = 32` partial rounds** (192 S-boxes), an **MDS (Cauchy) external layer** and Poseidon2's internal layer
   `J + diag(μ)`;
   tree nodes by Poseidon2's compression mode `C(l, r) = first 8 of P(l ‖ r) + l`, other hashes by a sponge of rate
   8 and capacity 8 (336 bits), and 16-word inputs by the tagged compression (§3.2). The round numbers are the Poseidon2 reference inequalities' minimum at 128 bits,
   `(R_F, R_P) = (6, 25)` [computed], plus an explicit margin of 4 full rounds and 25 % partial rounds (§4).
2. **Two external layers, a token-creation option** (owner 2026-11-30, ARCH-POS-0031 Change): the default's MDS matrix
   instead of Poseidon2's `circ(2M_4, M_4, M_4, M_4)`, and that Poseidon2 matrix with full rounds added (§4.5). Round
   skipping through the non-MDS layer skips about `t / 4` full rounds at `t = 16` (Merz, Rodríguez García, ePrint
   2026/306), the reason the Ethereum Foundation's Poseidon Initiative moved its 2026 programme to Poseidon1 with an MDS
   matrix [cited, §4.3]. The variant is `(14, R_P)`: cheaper in Solidity (89,490 against 138,147 gas per permutation at
   the default set [measured]), dearer in the circuit (259 against 195 S-boxes), and the circuit side is what the
   withdraws pay (§6).
3. **Measured** (every PQZH set and both variants, §6): the Rust reference, the generator's own Python permutation
   (`gen_params.py --check`) and the Solidity agree on every vector row (12 permutations including all-zero, all
   `q − 1` and unit vectors, 4 compressions, a sponge per tag with its domain, the depth-32 tree roots after 0–5
   inserts); a mutated constant in the Solidity turns the vector tests red, and words `≥ q` are refused. Forge
   (Amsterdam, `isolate = true`) at the default set `n2304-kmax4096`, rounds (10, 35): **138,147 gas per permutation**,
   142,423 per compression, **5.48–5.55 M gas per depth-32 insert** into a storage tree (frontier + 30 roots)
   [measured, `runs/2026-11-30-fix-forge.txt`]; the variant (14, 35): 89,490 and 3.93–3.99 M. That is 2–4× the
   note's estimate of 35–60 k: the 11 dense 16 × 16 products of the MDS layer are about half of the default's (§6).
4. **Circuit**: 576 committed slots per permutation in Ligero (input, square and cube of each of the 192 S-boxes; the
   other state words stay linear forms) at `n2048-kmax1024`, 585 at `n2304-kmax4096`, 594 at `n2560-kmax16384`
   [computed]; the measured relations are in the anonymity note §6 and §9, one table per set: a public depth-32
   withdraw is 38 rows, 186,264 B, 11.97 M regular gas at the default set `n2304-kmax4096`, where its two sides are
   balanced (the standard side above the calldata floor by 516 gas); the floor binds at `n2560-kmax16384`, the insert's
   execution at `n2048-kmax1024` (A-2, the anonymity note §6).
5. **SIS hash (H2)**, sized in §7 and its path **measured** in Ligero (§7.1): ring rank 1 already gives BKZ block size
   774 [estimate], but a tree level costs 5 slots per input bit position, so a depth-32 path alone is 569 rows,
   **569,064 B of proof, 36.47 M regular gas** at `n2304-kmax4096` [measured bytes, computed gas], over 2^24; the deepest
   tree that fits is 6 levels with the 1 M headroom, 7 within 2^24. It helps only the contract side, as a precompile.
6. **Open**: an external review (a gate before `scaas-mainnet`, §8.1), quantum algebraic attacks (unstudied in the literature). The hash is per
   set (§4.4): generated and measured at the three PQZH sets; `n2816-kmax65536` has no PQZH and no permutation `x^3`.

## 2. What is fixed and what this study chooses

| Item | Value | From |
|---|---|---|
| Field | the set's `F_q` (§4.4; one hash per PQZH set); the analysis of §4.1 is written at `q = 2^42 − 215` (`n2048-kmax1024`), prime, `q − 1 = 2^3 · 19 · 43 · 431 · 1,561,243` | the Ligero field, so the hash is native to the proof (note §5) |
| S-box | `x ↦ x^3`, a permutation since `gcd(3, q − 1) = 1` (checked by the generator and `tests/hash.rs`) | ARCH-POS-0031 |
| Width, rate, capacity | `t = 16`; sponge rate 8, capacity 8; digests of 8 elements (336 bits) | note §5; kept (§3.3) |
| Rounds | `R_F = 10`, `R_P = 32` (variant: `R_F = 14`) | this study, §4 |
| External layer | 16 × 16 Cauchy matrix, MDS by construction (variant: Poseidon2's `circ(2M_4, M_4, M_4, M_4)`, §4.5) | this study, §3.1; owner 2026-11-30 |
| Internal layer | `J + diag(μ)` (Poseidon2) | Poseidon2 |
| Constants | SHAKE256 of the label `SCAAS-POOL-HASH-Q42-T16-X3-V0` | this study, §5 |

## 3. Construction

### 3.1 The permutation

`P(s)`: `s ← M_E s`; then `R_F / 2` full rounds; `R_P` partial rounds; `R_F / 2` full rounds. A full round adds 16
constants, cubes every word and multiplies by `M_E`; a partial round adds one constant to word 0, cubes word 0 and
multiplies by `M_I = J + diag(μ)` (`y_i = μ_i x_i + Σ_j x_j`). This is Poseidon2's layout (Grassi, Khovratovich,
Schofnegger, ePrint 2023/323, §5), the initial linear layer included, with one change: `M_E` is a Cauchy matrix
`M_E[i][j] = 1 / (x_i + y_j)` (32 distinct `x_i, y_j`, every `x_i + y_j ≠ 0`), MDS by construction (every square
submatrix of a Cauchy matrix is a Cauchy matrix, hence nonsingular), as in Poseidon (Grassi et al., ePrint 2019/458,
§2.3). `M_I` is Poseidon2's internal layer, not MDS; Poseidon2's argument for the partial rounds rests on the condition
that no `M_I^i` has an invariant subspace (§5), which the generator checks.

### 3.2 Modes

- **Tree node**: `C(l, r) = first 8 words of P(l ‖ r) + l` (Poseidon2's compression mode, the truncated
  permutation with feed-forward of the left input; ePrint 2023/323 §2). Empty leaf `0^8`, empty subtree roots `z_(h+1) = C(z_h, z_h)`.
- **Sponge** `H_tag(m)` for fixed-length inputs: state 0 except the capacity, word 8 = tag, word 9 = `len(m)`, words
  10–15 = `IV + dom` (the generator's six-word IV from `SHAKE256(L ‖ "/iv")`, plus six domain words); absorb 8 words
  by addition, permute; output the first 8 words. Tags 1 = leaf, 2 = nullifier, 3 = address, 4 = commitment `c_w`,
  5 = association leaf, 6 = label. The length in the capacity removes any need for padding; the tag separates the uses.
- **Domain words** (review E-4, F-1): `dom` is the pool's constant `π` (six words the contract derives once from its
  chain and token) for the leaf, `c_w`, the label and the association leaf; the nullifier's is `π` with the leaf index
  added to its word 0; the address `H_3(nk)` has `dom = 0`, so one static address serves every pool. The index in the
  capacity is a full-state first block: generically a collision still needs a collision of the capacity after the
  first permutation, so no slot, row or permutation is spent on it (in the circuit the capacity words are constants or
  the linear form `Σ 2^i b_i` of the committed path bits).
- **Tagged compression** (owner 2026-11-30, CF-1): for a 16-word input `(x, y)`, `C_tag(x, y; dom) = C(x, y + κ)` with
  `κ = (tag, 16, IV + dom)`, the sponge's capacity with length word 16: one permutation where the sponge needs two.
  Its tags (7, 9, 10, 11, 12) are never sponge tags (1–6, 8), and the length word 16 differs from every one-block sponge's.
  **The shift rule** (Fable re-review R-1): the additive domain gives `C_tag(x, y; dom) = C_tag′(x, y + κ − κ′; dom′)`
  and `C_tag(x, y) = C(x, y + κ)`, so whoever chooses the shifted block `y` chooses which domain, and which
  compression or one-block sponge input, the value lands in. The shifted block is therefore chosen only by a party
  that knows every input of the hash, or fixed by the relation: tag 7 `p = C_7(a, ρ)` shifts `ρ`, chosen by the payer,
  who knows `a`; tag 9 `C_9(ρ′, nf; π + salt)` shifts `nf` with the withdrawer's salt, and the withdrawer knows `ρ′`;
  tag 10 `C_10(ρ, nk; π + idx)` shifts the owner's `nk` (the payer chooses only `ρ`, the unshifted block); tag 11
  `C_11(p, (β, 0^7))` shifts `(β, 0^7)`, fixed by the relation up to one bit; tag 12, the auditor link's commitment
  `C_12(ρ_l, (n, 0^7))` (added with the owner's answer on the link, spec PQP-0036), shifts `(n, 0^7)`, chosen by the
  withdrawer, who knows `ρ_l`.
- **The identity, stated** (CF-5; test `sponge_and_tagged_compression_identities`): for every one-block message `m`,
  `H_tag(m) = C(m, κ_8) − m` with `κ_8 = (tag, len, IV + dom)`, and `C_tag(x, y) = C(x, y + κ)`. So the IV does **not**
  make the compression and the sponge independent functions: all three modes are the one compression on different
  inputs, and a tree node equals a sponge or tagged-compression output whenever its children are chosen so, which anyone
  can do. The pool does not need independent domains; it needs, per use, the property of §3.3 on the inputs that use
  takes, and that no value is read in another use's position: tree nodes are compared only along a path of fixed depth
  32 whose bottom is a leaf the relation computes as `H_1(…)` (or the contract computes), nullifiers only in the
  nullifier set, `p`, `c`, labels and pads only as inputs of the one hash that consumes them. A value of one use that
  equals a value of another therefore never satisfies a check of the other. Distinct tags alone do **not** keep two
  uses of one input apart: a party that chooses a shifted block can cancel the difference of two capacities (with
  `C_10(nk, ρ)` the payer's `ρ = κ_3 − κ_10` made the nullifier `H_3(nk) + nk`, Fable re-review R-1); the shift rule
  above does. The earlier test (a one-block sponge is not `C(m, (tag, len, 0^6)) − m`) stays: it shows the IV is in the capacity, no
  more.
- Uses, the pool spec's (`docs/superpowers/specs/2026-11-30-pqz-anonymity.md` PQP-0011; the spike's relations keep
  the earlier 26-word leaf and two-block nullifier, measured as such): `a = H_3(nk)` (1 permutation),
  `p = C_7(a, ρ; π)` (1), leaf `cm = H_1(v_lo, v_hi, β, label, p)` (19 words, 3), `LINEAGE` nullifier
  `C_10(ρ, nk; π + idx)` (1), `CREATOR` nullifier `H_2(ρ; π + idx)` (1), `c_w = H_4(w_lo, w_hi, ρ_w)` (10 words, 2),
  the association leaf `H_5(label)` (1), the label `H_6(n)` (1), the `CREATOR` chain `H_8(ρ)` (1), the value pad
  `C_9(ρ′, nf; π + salt)` (1), the step-1 commitment `c = C_11(p, (β, 0^7); π)` (1), the link commitment `C_12(ρ_l, (n, 0^7); π)` (1), a tree level (1). Every tag has a
  vector row per set and variant (CF-7).

### 3.3 Width and capacity

**Generic levels per input** (CF-1) [computed; ideal-permutation model; `c = 8 log2 q` bits, the digest the same]:

| Input form | Generic attack | Classical | Quantum | `n2048` | `n2304` | `n2560` |
|---|---|---|---|---|---|---|
| any digest | collision (birthday / BHT) | `2^(c/2)` | `2^(c/3)` | 168 / 112 | 183.2 / 122.1 | 200 / 133.3 |
| one block (sponge ≤ 8 words, a tree node, a tagged compression) | preimage | `2^c` | `2^(c/2)` (Grover) | 336 / 168 | 366.4 / 183.2 | 400 / 200 |
| two or more sponge blocks | preimage (meet in the middle on the inner state) | `2^(c/2)` | `2^(c/3)` | 168 / 112 | 183.2 / 122.1 | 200 / 133.3 |

Superseded in part (2026-12-02, the key chain of PQP-0011 in the core spec): the address is `a = C_3(o, d_k)` with `o =
C_14(ak, nk)` and `ak = H_13(ask)`, no longer `H_3(nk)`. As PQP-0011 uses them, tags 13, 14 and 3 need preimage
resistance (the one-block row above), and tags 14 and 3 collision resistance as well, the collision level, so that an
address has one `(ak, nk, d_k)`.

Per use, the property the pool needs and the input it takes (the "restricted application inputs"): the address
`H_3(nk)` (one block; superseded, above) hides `nk` by preimage resistance; `p = C_7(a, ρ)`, the `LINEAGE` nullifier `C_10(ρ, nk)`, the
`CREATOR` nullifier `H_2(ρ)`, the chain `H_8(ρ)`, the pad `C_9(ρ′, nf)`, the commitment `c = C_11(p, (β, 0^7))` and the
link commitment `C_12(ρ_l, (n, 0^7))` hide
secret 8-word inputs by preimage resistance and pseudorandomness, one block each: the one-block level, 183.2 bits
quantum at the design set (before the owner's ruling, `H_7` and the `LINEAGE` `H_2` absorbed two blocks: 122.1 bits,
112 at `n2048`). The leaf `H_1` (19 words) and `c_w = H_4` (10 words) absorb several blocks, but neither needs
preimage resistance: their low-entropy parts (an amount `< 2^64`, `β`, a public label) sit beside a uniform 8-word
secret (`p`, `ρ_w`), so for every candidate amount some secret gives the same digest and a preimage attack finds *a*
preimage, not the opening; they need collision resistance (binding), the collision level. The label `H_6(n)` (`n <
2^32`), the association leaf `H_5(label)` and the tree need collision resistance only.

**The wallet's derivation bounds these levels end to end** (Codex ALL-24) [computed, generic]. The one-block preimage
figures above describe a secret drawn uniformly from the whole 8-word domain (336–400 bits). A wallet derives `nk`,
`ρ`, `ρ′`, `ρ_w`, `ρ_l` and the pads from `poolSeed` through HKDF-SHA256 (pool spec PQP-0090): the extract key has 256
bits and the expansion to 336–400 field bits adds no entropy, while a public address `H_3(nk)` or nullifier checks each
candidate. Recovering a wallet's secrets is therefore a search over its seed: at most ≈ 2^256 classical and ≈ 2^128
quantum (Grover over the 256-bit key), lower for a seed source of less entropy (a 12-word BIP-39 seed has 128 bits:
≈ 2^128 classical, ≈ 2^64 quantum). So the end-to-end level of a wallet's pool secrets is
`min(the permutation's one-block level, the seed search)`, ≈ 128 bits quantum at every set for a 24-word seed, not the
183.2 bits of the design set's one-block row; the permutation figures stay the hash's own level, the one that matters
for a secret not derived from a seed (the sink has none; `p` and the pads inherit `ρ`'s). No figure of the pool spec
claims more for a wallet's secrets.

**The nullifiers, per mode** (rewritten after Fable's re-review R-1, R-2). `LINEAGE`: `nf = C_10(ρ, nk; π + idx) =
first8(P(ρ ‖ nk + κ_10)) + ρ`, `κ_10 = (10, 16, IV + π + idx·e_0)`. The payer chooses `ρ`, the left block, and nothing
of the right block `nk + κ_10`, which the owner's seed fixes and the index shifts. (i) *Hiding `nk` from the payer*: `a`
is `P(nk ‖ κ_3)[0..8]` and `nf − ρ` is `P(ρ ‖ nk + κ_10)[0..8]`; the two inputs are equal only for `ρ = nk` and `nk +
κ_10 = κ_3`, which needs `nk`; otherwise they are two outputs of the permutation on distinct inputs containing the
secret `nk`, so the payer learns nothing of `nk` beyond the pseudorandomness assumption (with the old order the payer's
`ρ` reached the block next to `nk`, R-1). (ii) *Uniqueness*: two notes of one owner at indices `i ≠ j` have right blocks
that differ in word 2 whatever `ρ` the payer picks, so equal nullifiers need a collision of the compression on distinct
inputs, the collision level (183.2 / 122.1 bits at the design set); one note in two pools differs in words 2–7. Two
owners collide only if their `nk` differ by exactly a capacity difference, a `q^−8` event for seed-drawn keys, or an
owner's own choice of `nk` (its own loss). `CREATOR`: `nf = H_2(ρ; π + idx)`, the index and the pool in the sponge's
capacity, which no input word reaches: two notes at two indices or in two pools differ in the capacity, so equal
nullifiers need a collision; the creator chooses `ρ`, but one index holds one note. In both modes the wallet also
compares a received note's nullifier with its own notes' (spec PQP-0093), as defence in depth.

Capacity 8 words of 42 bits is 336 bits: the generic sponge bound `2^(c/2) = 2^168` for collisions and the digest's
`2^168` birthday bound classically; under the quantum collision bound `2^(n/3)` (Brassard, Høyer, Tapp) 2^112, and
Grover preimages `2^168` [computed]. A smaller field cannot carry 128 bits in fewer words: CICO with one constrained
word is solved by exhausting `F_q` (2^42), so the security of a small-field sponge rests on constraining several words;
8 words keep every generic bound above 2^112 even quantum. Width 16 is the smallest power of two that holds a
compression of two 8-word digests in one permutation. No better choice was found: a width of 12 would need a
capacity of 4 words (168 bits, 2^56 quantum collisions).

## 4. Round numbers: the argument per attack

### 4.1 The published bounds (Poseidon, Poseidon2)

The Poseidon2 reference script (`HorizenLabs/poseidon2`, `poseidon2_rust_params.sage`, `sat_inequiv_alpha`, which
carries the Poseidon paper's inequalities and the Ashur–Buschman–Mahzoun bound) evaluated at `M = 128`,
`p = 2^42 − 215`, `t = 16`, `α = 3` (`gen_params.py`, function `sat`) [computed]:

| Attack | Condition | Value at `q` | Bound on rounds |
|---|---|---|---|
| Statistical (differential, linear, truncated differential): Poseidon §5.5.1 | `R_F ≥ 6` if `M ≤ (⌊log2 p − (α−1)/2⌋)(t + 1)` | `40 · 17 = 680 ≥ 128` | `R_F ≥ 6` |
| Interpolation: Poseidon §5.5.2 | `R_F + R_P ≥ 1 + ⌈log_α 2 · min(M, log2 p)⌉ + ⌈log_α t⌉` | `1 + 27 + 3` | `R_F + R_P ≥ 31` (**binding**) |
| Gröbner basis 1: Poseidon §5.5.2 | `R_F + R_P ≥ log_α 2 · min(M, log2 p)` | `26.5` | met |
| Gröbner basis 2 | `R_F + R_P ≥ t − 1 + log_α 2 · min(M / (t + 1), log2 p / 2)` | `15 + 4.75` | met |
| Gröbner basis 3 | `R_F ≥ (t − 2 + M / (2 log2 α) − R_P) / (t − 1)` | `1.96` at `R_P = 25` | met |
| Gröbner basis (Ashur, Buschman, Mahzoun, ePrint 2023/537; the script's conservative `ω = 2`) | `2 log2 C(over, under) ≥ M` | 255 bits at `(6, 25)`; 383 at `(10, 32)` | met |

The least `16 R_F + R_P` meeting all of them is `(6, 25)`, 121 S-boxes [computed]; `(6, 24)` fails the
interpolation bound. The reference margin (`R_F + 2`, `R_P × 1.075`) gives `(8, 27)`, 155 S-boxes. **Calibration**: the
same function returns Plonky3's published Poseidon2 instances, KoalaBear (`α = 3`) `t = 16 → (8, 20)`, `t = 24 →
(8, 23)`, BabyBear (`α = 7`) `t = 16 → (8, 13)`, Goldilocks (`α = 7`) `t = 8, 12 → (8, 22)` [computed; the instances
cited from Plonky3's field crates], so the transcription of the inequalities is the reference's.

What a 42-bit field changes: every degree bound saturates at `min(M, log2 p) = 42` bits, so the interpolation and the
first Gröbner bound need only `⌈26.5⌉` rounds of degree growth. The security of the hash is then carried by the number
of constrained words (8), not by the degree in one word (§3.3), exactly the regime of the small-field instances
(KoalaBear, BabyBear) that the recent cryptanalysis targets.

### 4.2 Attacks after the Poseidon2 paper

| Work | What it does | Reach | Covered by |
|---|---|---|---|
| Bariant, Bouvier, Leurent, Perrin, *Algebraic attacks against some arithmetization-oriented primitives*, ToSC 2022(3) | CICO by univariate root finding; the trick that makes the first full round(s) linear by fixing inputs ("round skipping") | reduced-round Poseidon; the skip of one or two full rounds | the `+4` full rounds (§4.3) |
| Ashur, Buschman, Mahzoun, ePrint 2023/537 | Gröbner complexity of HADES designs lower than claimed (one 1024-bit instance at 731.77 bits) | the designers updated the arguments: the binomial term above | in §4.1 |
| Bariant et al., *The algebraic FreeLunch*, CRYPTO 2024 (ePrint 2024/347); Bak et al., *The algebraic CheapLunch*, ePrint 2025/2040 | Gröbner bases "for free" for CICO-1, extended to CICO-k; applied to Poseidon, Neptune, XHash8 | the authors: no threat to any full-round function | margin on `R_P` |
| Grassi, Koschatko, Rechberger, ePrint 2025/954 | Gröbner attacks with subspace trails through partial rounds, sponge and compression modes | the original analysis "under- or overestimates" rounds per instance; Poseidon / Poseidon2 still secure against these attacks | margin on `R_P`; a review should rerun their model at this `q` (§8) |
| Sanso, Vitto, ePrint 2025/937; Zhao, Ding, ePrint 2025/950; Zhao, Sanso, Vitto, Ding, ePrint 2025/1916 | Graeffe-transform root finding: interpolation attacks 2^13 faster in time, 2^4.5 in memory | reduced-round bounty instances; the authors ask designers to account for interpolation attacks explicitly | the binding bound here **is** interpolation; margin on `R_P` |
| Bak, Bariant, Boeuf, Hostettler, Jazeron, ePrint 2026/150; Bak, Hostettler, ePrint 2026/1905 | resultant-based CICO; bivariate resultants in quasi-linear time (CICO-2) | the 2024–25 bounty: Poseidon2-31 (M31, KoalaBear) levels 24–40 bits, e.g. KoalaBear `t = 16` at `(R_F, R_P) = (6, 4)`, full `(8, 20)` | far below full rounds; margin on `R_P` |
| Sanso, Vitto, ePrint 2026/1254 | "degree annihilation": cancels dominant terms, combined with round skipping (cubic S-box, six full rounds: degree bound ÷ 3) | new reduced-round CICO-2 attacks | the `+4` full rounds and the `R_P` margin |
| Bhati, Tariq, Ashur, ePrint 2026/1692 | S-box skipping by subspace restriction, bidirectional collapsing | KoalaBear, the `(4, 23, 4)` configuration: up to 28 of 31 rounds for CICO-1, 25 of 31 for CICO-2 with GSR (complexity estimates, not a full-round break) | the largest erosion seen; it motivates 25 % rather than 7.5 % on `R_P` |
| Li, Liu, Wang, ePrint 2026/1792 | Gröbner attacks with **nonlinear** subspace trails, extending 2025/954's linear model: up to `2E_c` internal rounds where the linear trail covers `E_c`, about twice as many partial rounds analysed at the same cost | for several instances it "reaches or even exceeds the recommended number of internal rounds" in sponge or compression mode; no full-round claim | the 25 % `R_P` margin; the per-mode substitution below (CF-4) |
| Vitto, *Slipway*, ePrint 2026/1579 | MDS matrices **constructed together with** a constrained input family and the round constants (round-constant dependent) that pass the Poseidon designers' matrix checks yet carry the family through the four initial full rounds into a finite subspace trail | a complete CICO-2 solution of the full-round KoalaBear Poseidon `(t, α, R_F, R_P) = (16, 3, 8, 20)` with its chosen matrix | this generator's matrix selection (§5): the matrix is not chosen, and not chosen after the constants |
| Merz, Rodríguez García, *Skipping Class*, ePrint 2026/306 | round skipping through Poseidon2's non-MDS external layer (`t = 12, 16, 20, 24`), preimage and collision models in sponge and compression mode; one 128-bit set's collision attack improved by 2^106 | about `t / 4` full rounds skipped (4 at `t = 16`); "does not break recommended parameters outright, but substantially erodes the security margin" (Poseidon Initiative 2026) | **the MDS external layer** (§4.3) |

**The nonlinear-subspace model at this `q`** (CF-4) [cited, the Codex review of 2026-11-30; an estimate, not a lower
bound]: the review substituted 2026/1792's doubled partial-round coverage into 2025/954's model for both modes at the
three sets and both matrices and stayed above 2^128 for sponge and compression mode. Read with the doubling: a linear
trail of `E_c` partial rounds becomes `2E_c`, so the partial rounds the model leaves unconstrained shrink by `E_c`; at
`R_P = 35` against the base 28 (design set), the 25 % margin is what that shrink eats first. The review's computation is
a substitution, not a run of the authors' tooling; the external review (§8.1) runs the models with their tooling.

Sources for the bounty records: the Poseidon Initiative's bounty page (`poseidon-initiative.info`) and D. Khovratovich's
Poseidon Initiative 2026 slides (Eurocrypt 2026, May 2026): 2025 records reached `R_P = 10` on Goldilocks and 9 on
BLS12-381 by interpolation; the 2026 programme targets Poseidon1 over KoalaBear (`d = 3, t = 16, R_F = 6`), record
`R_P = 6` claimed and `R_P = 8` submitted (May 2026) [cited].

### 4.3 The margin and the external layer

- **External layer MDS.** An informal argument [cited, informal, unpublished]: a trail skipping `m` rounds of an SPN
  with branch number `b` needs `b ≤ …`; an MDS layer (`b = t + 1`) rules out a 4-round skip, and a 3-round skip "is
  still open"; none is known. It is stated on D. Khovratovich's Poseidon Initiative 2026 slides, which say they were
  generated by an AI assistant from prompts; Rodríguez García's own deck calls the MDS argument "informal (and
  incomplete!)". It is not a theorem of Merz and Rodríguez García (review F-7: the earlier wording credited it to
  them). Poseidon2's `circ(2M_4, M_4, M_4, M_4)` is not MDS, and the published attack skips about `t / 4` full rounds
  through it. Replacing it removes the attack's lever at no circuit cost.
- **`R_F = 6 + 4 = 10`.** The standard 2 extra full rounds, plus 2 so that an open 3-round skip under MDS leaves 7 ≥ 6
  effective full rounds (the statistical bound). These 2 rounds are this note's own margin argument, resting on the
  informal argument above, for the external review.
- **Neither family's record transfers by itself** (review F-7): the default (a Cauchy external layer with Poseidon2's
  internal layer) is neither Poseidon1 nor Poseidon2, so the bounty records of either apply only as evidence, not as
  the instance's own (§8.1).
- **`R_P = ⌈1.25 · 25⌉ = 32`.** The reference adds 7.5 %. The binding bound at this `q` is interpolation, which the
  Graeffe papers made 2^13 cheaper in practice, and the CICO records of 2025–26 (2026/150, 2026/1692) move faster on
  partial rounds than on full ones; 25 % is this study's judgment, to be checked by the review.
- **Cost of the margin**: 192 S-boxes instead of 155 (+24 %): 576 instead of 465 circuit slots per permutation
  [computed], and ≈ +22 % Solidity gas [estimate from the per-round counts of §6].

### 4.4 Per parameter set

The hash is per field: a pool token at a set hashes over that set's `q` (the field of its Ligero proofs), with its own
constants and vectors. `gen_params.py` reads `q` from `pqz-core/params/sets/<set>/set.toml` and applies the same rule and
margin to every set (R3, 2026-11-30) [computed]:

| Set | `q` | `x^3` a permutation | Base `(R_F, R_P)` | Reference margin | This study | S-boxes |
|---|---|---|---|---|---|---|
| **`n2304-kmax4096`** (default) | 61,275,424,977,257 (46 bits) | yes | (6, 28) | (8, 31) | **(10, 35)** | 195 |
| `n2560-kmax16384` | 2^50 − 42,310,535 (50 bits) | yes | (6, 30) | (8, 33) | **(10, 38)** | 198 |
| `n2048-kmax1024` | 2^42 − 215 (42 bits) | yes | (6, 25) | (8, 27) | **(10, 32)** | 192 |
| `n2816-kmax65536` | 2^54 − 327 (54 bits) | **no**: `gcd(3, q − 1) = 3` | — | — | not generated | — |

The binding bound is interpolation at every generated set (`min(M, log2 p)` grows with the field, so `R_P` grows by one
round per ≈ 1.6 bits). `n2816-kmax65536` is reported, not forced: it has no PQZH (`set.toml`: `pqzh = false`), so no pool
withdraw proof exists there, and `x^3` is not a permutation of its field (a pool there would need `α = 5` or `7` and a
study of its own).

### 4.5 The Poseidon2-matrix variant (owner 2026-11-30: a token-creation option)

Poseidon2's own external layer `circ(2M_4, M_4, M_4, M_4)` (`M_4 = [[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]`, ePrint
2023/323 §5.1), the default's internal layer, constants and IV from its own label `SCAAS-POOL-HASH-Q<bits>-T16-X3-P2-V0`.

- **`R_F = 10 + 4 = 14`.** The published round skipping through this non-MDS layer removes about `t / 4 = 4` full rounds
  at `t = 16` (ePrint 2026/306) [cited]; the variant adds those 4 to the default's 10, so after the published skip it
  keeps the default's 10 effective full rounds and with them the default's whole margin (the statistical 6, the
  reference's +2, and the +2 against a further open skip). A skip longer than the published one would eat into that
  margin as an open 3-round skip would under MDS; §8.1 asks the review for both.
- **`R_P` as the default**: the skip acts on full rounds through the external layer; the partial rounds and the
  internal layer are the default's, and so is the argument for them (the interpolation bound, +25 %).
- **Equal effective rounds, unequal margins** (CF-3). The added 4 full rounds equalise the rounds left **after the
  published skip**, not the margins: the two external layers differ in branch number (Cauchy MDS 17, Poseidon2's
  `circ(2M_4, M_4, M_4, M_4)` 8 in Poseidon2's own analysis), so every bound that counts active S-boxes or diffusion
  per round is weaker per round for the variant, and a skip longer than the published one is more plausible through
  the weaker layer. Per matrix and per mode [computed where stated; else estimate]:

  | Matrix | Mode | Statistical: active S-boxes per two full rounds, `× log2(q/2)` at `n2304` | Full rounds after the published skip | Algebraic (§4.1 bounds; interpolation binding) |
  |---|---|---|---|---|
  | Cauchy (10, 35) | sponge (CICO-8: 8 capacity words fixed) | ≥ 17: ≥ 761 bits per pair [computed]; 2 full rounds pass 128 | 10 (no published skip) | met with margin 4 / 7; the 2025–26 mode-level models (2025/954, 2026/1792, 2026/306) give no break, per-mode level not computed here |
  | Cauchy (10, 35) | compression (8 output words with feed-forward; 16 input words free) | the same | 10 | the same; the attacker has 8 more free input words than in a one-block sponge, which 2026/306 shows can lower the cost below CICO |
  | Poseidon2 (14, 35) | sponge | ≥ 8: ≥ 358 bits per pair [computed]; 2 full rounds pass 128 | ≈ 10 (`t / 4 = 4` skipped) | as the default after the skip; a longer skip eats the margin first |
  | Poseidon2 (14, 35) | compression | the same | ≈ 10; 2026/306 improved one 128-bit set's collision attack by 2^106 | the same, compression the weaker mode |

  The statistical rows use the wide-trail count with `x^3`'s differential uniformity 2 (probability ≤ `2/q` per active
  S-box): neither variant is bound by statistics, both by algebra. So the variant is "the default plus the published
  skip", not "as strong as the default": a stated difference for the external review (§8.1).
- **Checks** (`gen_params.py`): `M_4` is MDS mod `q` (every square minor nonzero), the external layer is invertible mod
  `q`, and the internal layer passes the default's invariant-subspace check for every power up to `max(2t, R_P)`. The
  external layer is not MDS (that is the attack's lever, which the added rounds cover) and needs no subspace check: every
  word passes an S-box in a full round.

| Set | Variant rounds | S-boxes | Permutation, Solidity | Depth-32 insert, Solidity |
|---|---|---|---|---|
| **`n2304-kmax4096`** | (14, 35) | 259 | 89,490 | 3,926,547–3,988,468 |
| `n2560-kmax16384` | (14, 38) | 262 | 92,862 | 4,034,535–4,096,444 |
| `n2048-kmax1024` | (14, 32) | 256 | 86,118 | 3,818,619–3,880,516 |

[measured, `runs/2026-11-30-fix-forge.txt`] In the circuit each S-box is 3 slots, so the variant costs 64 more S-boxes
(192 slots) per permutation; at the default set the relations grow by 9 rows ((a)) to 12 rows ((b)), and the floor
binds, so its withdraws are dearer (the anonymity note §6: (a) 12.37 M against 11.97 M, (e) 16.46 M against 16.00 M);
its cheaper insert gains on the standard side only.

## 5. Constants and matrices (deterministic)

`gen_params.py` (stdlib only) derives everything from the set's label `L = SCAAS-POOL-HASH-Q<bits>-T16-X3-V0` (`bits` =
the bit length of `q − 1`, `pqz-stmt`'s `LOG2Q`: `Q42`, `Q46`, `Q50`):

- **Round constants**: `SHAKE256(L ‖ "/rc")` read as 8-byte big-endian words, the low `bits` bits taken, accepted below `q`
  (rejection sampling, as `pqzh`'s transcript reads field elements); 160 full-round constants (rounds 0–4 before the
  partial rounds, 5–9 after), then 32 partial-round constants.
- **`M_E`**: try `k = 0, 1, …`: `x, y` = the first 32 elements of `SHAKE256(L ‖ "/me" ‖ be32(k))`; accept if all 32 are
  distinct, every `x_i + y_j ≠ 0`, and the matrix condition below holds. Accepted at `k = 15` (`n2048`), 8 (`n2304`),
  12 (`n2560`).
- **`μ`**: try `k = 0, 1, …`: 16 elements of `SHAKE256(L ‖ "/mu" ‖ be32(k))`; accept if the condition holds. Accepted at
  `k = 20` (`n2048`), 27 (`n2304`), 6 (`n2560`).
- **Condition** (Poseidon2's `check_minpoly_condition`, applied to both matrices): for every `i = 1 … max(2t, R_P)`
  (review F-8: before, `2t = 32`, below `R_P` = 35 and 38; the accepted matrices do not change), the
  characteristic polynomial of `M^i` (Faddeev–LeVerrier) is irreducible of degree 16 over `F_q` (Rabin's test:
  `x^(q^16) ≡ x mod f` and `gcd(x^(q^8) − x, f) = 1`). Then the minimal polynomial is that polynomial, and no `M^i` has
  a nontrivial invariant subspace, which rules out the infinitely long subspace trails of Grassi, Rechberger,
  Schofnegger (*Proving resistance against infinitely long subspace trails*, ePrint 2020/500) for the linear layers.
  Rejection rates (6 to 27 tries) agree with the ≈ 1/16 chance that a random degree-16 polynomial is irreducible.
- **Why Slipway's matrices do not apply** (CF-4): its matrices are constructed with knowledge of the round constants
  and a chosen input family, so that the matrix maps that family into a finite trail through the first full rounds;
  they pass the designers' checks because those checks test the matrix alone. Here nobody chooses the matrix: it is
  the first SHAKE256 candidate of the fixed label's `/me` stream that passes the acceptance rule, the constants come
  from the same label's `/rc` stream, and neither can be adapted to the other short of a SHAKE256 preimage. The
  argument is one of selection, not a proof that no finite trail exists for the generated matrix; the external review
  checks the generated matrices against Slipway's trail conditions.
- **Controls** run on every generation: Rabin's test rejects products of factors of degrees 8 + 8 and 3 + 13; the
  characteristic polynomial annihilates its matrix (Cayley–Hamilton). `gen_params.py --check` regenerates every set's
  outputs (Rust constants, Solidity library, forge test) and requires them byte-identical.
- **IV**: six elements of `SHAKE256(L ‖ "/iv")` (§3.2).
- **Cross-checks** (review A-6: now committed): `gen_params.py --check` evaluates every permutation, compression,
  sponge and tagged-compression row and every tree root of each set's vectors (both variants) with the generator's own
  Python permutation and refuses any difference; it also requires the exact tag sets, the sponge rows' `(tag, input
  length)` cases and exactly five tree leaves with six roots (Codex ALL-25, RR-18), so a dropped or swapped **sponge
  case, tagged-compression use, tree leaf or tree root** is refused, not skipped. The plain permutation and ordinary
  compression rows are each recomputed but not counted: dropping one of them leaves the check green (Codex R2-11,
  zero differences with one such row removed); their coverage rests on the rows the uses above evaluate through the
  same permutation. Forge reads the same rows, and the Solidity's empty root and five tree roots equal the Rust tree's.

## 6. Measured costs

**Per set and variant** (the review fix round; Foundry 1.9.0; one harness at every set, the shared `PoolHashBase.sol`
bound per set by the generated `PoolHash<TAG>[P2].t.sol`; every permutation refuses words `≥ q`, which adds 506 gas
per permutation against R3) [measured, `runs/2026-11-30-fix-forge.txt`]:

| Set | Variant, rounds | Permutation | Compression | Depth-32 insert (1st; 2nd–8th) | Circuit slots per permutation |
|---|---|---|---|---|---|
| **`n2304-kmax4096`** (default) | MDS (10, 35) | **138,147** | 142,423 | 5,545,492; 5,483,571–5,525,026 | 585 [computed] |
| **`n2304-kmax4096`** | P2 (14, 35) | 89,490 | 93,766 | 3,988,468; 3,926,547–3,968,002 | 777 [computed] |
| `n2560-kmax16384` | MDS (10, 38) | 141,519 | 145,795 | 5,653,468; 5,591,559–5,633,014 | 594 [computed] |
| `n2560-kmax16384` | P2 (14, 38) | 92,862 | 97,138 | 4,096,444; 4,034,535–4,075,990 | 786 [computed] |
| `n2048-kmax1024` | MDS (10, 32) | 134,775 | 139,051 | 5,437,540; 5,375,643–5,417,098 | 576 [computed] |
| `n2048-kmax1024` | P2 (14, 32) | 86,118 | 90,394 | 3,880,516; 3,818,619–3,860,074 | 768 [computed] |

The cost grows with the partial rounds only for a given variant (the external layer is the same at every set). The
first measurement (H1, `runs/2026-11-30-h1-forge.txt`, 134,240 / 5.29–5.35 M at `n2048-kmax1024`) used a direct
harness that is no longer in the tree (review A-5); every figure in these notes is the shared harness's.

Where the default's Solidity gas goes [estimate from the code's shape]: 11 products by the dense `M_E` (256
multiply-adds each) ≈ half, the partial rounds (16 multiply-adds and a sum each) ≈ a sixth, the cubes and constants the
rest; the variant's structured layer replaces the first part (35 % less per permutation, measured). Levers:
(a) the Poseidon2-matrix variant: built (§4.5), a token-creation option; (b) a hash precompile op (the same permutation
natively: microseconds) would make the insert a few hundred thousand gas; its gain on a withdraw is small where the
calldata floor binds (review A-2): at the default set the public withdraw's two sides are within 516 gas, so a free
insert lowers it to the floor, ≈ nothing; at `n2560-kmax16384` the floor binds already; at `n2048-kmax1024` it saves
≈ 0.59 M; its real gain is the public deposit and every other insert (≈ 5.5 M each); (c) a proof-checked insert (the
withdraw proves the new root from the stored frontier, the contract writes it without hashing): **unsound as
written and dropped** (review F-9): the relation output only the new root, and nothing bound the new frontier node the
contract must store at the lowest zero bit of the index; it also cost more than the plain insert (R1: +27 rows,
12.23 M against 11.53 M at `n2048-kmax1024` [the record]). Taking it up again needs that node bound.

## 7. The SIS (Ajtai) hash, the second choice: sizing (H2)

ARCH-POS-0031 keeps an SIS hash as a precompile op that a chain enables or disables. Sizing only, no code; the model is
`pqz-core/research/pool-spike/sis_size.py`, its output `runs/2026-11-30-h2-sis.txt`; every figure [estimate].

**Construction sized.** A node `h(l, r) = A · bits(l ‖ r) mod q` over the PQZ ring `R_q = Z_q[X]/(X^64 + 1)`,
`q = 2^42 − 215`: a digest is `n` ring elements (`N = 64 n` coefficients), the input the binary decomposition of two
digests, `m = 2 · N · 42` bits; `A` is `n × (m / 64)` uniform ring elements expanded from a seed (as PQZ's `A`). A
collision is a nonzero `x ∈ {−1, 0, 1}^m` with `A x = 0`: Module-SIS with `ℓ2 ≤ √m` (the `ℓ∞ = 1` bound only makes it
harder; `ℓ2` is the conservative model). Hardness by the standard SIS estimate: the least BKZ block size `b` with
`min_d δ(b)^d · q^(N/d) ≤ √m`.

| `n` | Digest | Input bits | BKZ `b` (core-SVP classical / quantum) | Ring products per node | Native per node | Precompile gas per node | Per depth-32 insert | Circuit slots per level | Withdraw path, depth 32: rows / proof |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 64 coefficients (2,688 bits) | 5,376 | 774 (226 / 205 bits) | 84 | 344 k additions: 172–344 µs scalar, ≈ 30 µs with 256-bit vector adds | 62–124 k scalar, ≈ 11 k vector | 2.0–4.0 M scalar, ≈ 0.35 M vector | 13,440 | 619 / ≈ 594 KB |
| 2 | 128 | 10,752 | 1,567 | 336 | 1.4 M additions | 0.25–0.49 M | 7.9–15.8 M | 26,880 | 1,238 / ≈ 1.04 MB |
| 4 | 256 (the note's §5 node) | 21,504 | > 3,000 | 1,344 | 5.5 M additions | 1.0–2.0 M | 31.6–63.2 M | 53,760 | 2,476 / ≈ 1.94 MB |

Inputs of the model: native cost = `n · m / 64` products of a dense by a binary polynomial, `64 × 64` conditional
additions each, at 1–2 additions per ns scalar (no NTT: `q − 1` has only `2^3` of 2-adic order); precompile price =
0.359 M gas per ms, the repository's calibration (`docs/contracts/pq-zero-knowledge.md` §9.3, `t_ecMul` = 17 µs)
[cited]; circuit per level = the sibling's bits, the next node's input bits (the output's decomposition, a canonical
check left out) and one path-select product per bit position (bit replica, difference, product): 5 slots per bit
position, `42 N` positions; proof = 144.7 KB fixed + 726 B per row of 695 slots (note §6) [measured inputs].

### 7.1 The path measured in Ligero (the review fix round)

The ARCH-POS-0031 Change asks a spike to measure the SIS relation in Ligero. `pool-spike/src/sis.rs` builds the path at
`n = 1` at the default set `n2304-kmax4096` (64 coefficients of 46 bits, `A` of 92 ring elements): per level the path
bit, the sibling's bits and the current node's bits (the previous output's decomposition) as boolean slots, one
selection product per bit position, and the ring row `A x = y` (5 slots per bit position, as the model); the
decomposition is not proven canonical, as in the model, so the figures are a lower bound for a full check. Proved
and verified [measured bytes, computed gas; `runs/2026-11-30-fix-sis.txt`; execution: H2's scalar 123,519 gas per
node, an estimate; CF-11: that is the model's 42-bit price, the 46-bit price is 135,283 per node (`2 · 46` ring products
of `64 × 64` additions, 1 per ns, 0.359 M gas per ms) [computed], now in `pool_measure.rs`; every row is floor-bound
(the standard side at depth 32 is ≈ 16.9 M against a 36.5 M floor), so the figures below do not move]:

| Depth | Rows | Proof | Regular gas | Fits 2^24 with 1 M headroom |
|---|---|---|---|---|
| 32 | 569 | **569,064 B** | **36.47 M** | no |
| 6 (the largest with the headroom) | 109 | 237,256 B | 15.24 M | yes |
| 7 (the largest within 2^24, by its bound 252,328 B) | 125 | — | 16.20 M | no headroom |

It replaces the estimate of ≈ 594 KB / ≈ 38 M / ≈ 8 levels (H2 at `n2048-kmax1024`): the measured path is a little
smaller per level than the model's rows, and the deepest tree that fits is 6 levels with the headroom. The path alone:
a withdraw adds its leaf, nullifier and conservation rows.

**Reading.**

1. `n = 1` is ample **by the BKZ (core-SVP) estimate** of the standard SIS model: block size 774 against the
   repository's 450 target for PQZ's lattice instances; larger `n` buys nothing and costs `n^2` (CF-10: an estimate, not
   a bound; the combinatorial / generalised-birthday attacks on SIS with a binary `ℓ∞ = 1` solution, which can beat
   lattice reduction at small rank and large `m`, are not priced here, so the conclusion holds under the model only). The note's §5 node (`n = 4`) is far beyond what collision resistance needs.
2. **The circuit is the obstacle, not the contract.** Even at `n = 1` a tree level costs ≈ 13,440 Ligero slots
   against ≈ 610 for the algebraic hash (576 for the permutation, the rest the selection), ≈ 22×: a depth-32 withdraw
   path is ≈ 594 KB of proof, over the 261,909 B calldata ceiling of 2^24 under EIP-7976. At `n = 1` only a tree of
   about 8 levels fits the ceiling with nothing else in the proof [estimate; measured since, §7.1: 6 levels with the
   headroom, 7 within 2^24]. Ligero's linear cost per bit is why: the SIS hash is
   linear over `F_q` but its input must be committed bit by bit.
3. **The contract side gains little**: a vectorised precompile at ≈ 11 k gas per node would make the insert ≈ 0.35 M
   against 5.3 M for the Solidity algebraic hash (§6); a precompile for the algebraic permutation itself (≈ 3,500
   field products, a few µs, ≈ 1–2 k gas per node [estimate]) gains the same and keeps the circuit small.
4. So the SIS row of ARCH-POS-0031 does not give a pool that fits 2^24 on its own; it would need a different proof
   system for membership (a lattice-native one, the note's §6 says LNP22 does not fit either) or a tree of depth ≤ 6
   (§7.1).
   This is a finding for the owner, not a decision.

## 8. Open points

1. **Review (owner 2026-11-30, ARCH-POS-0031 Change, "the pool hash's review").** The review before the spec is the AI
   review: Fable's review of this study (the spike review, area F) and Codex's review of the study, its parameters,
   generator and implementations (CF-1 … CF-12, fixed in the hash review fix round). An **external cryptanalysis
   review is a gate before `scaas-mainnet` only**, with the other production gates, not before the spec or a testnet
   build (CF-12; this point used to ask it before any spec). Its scope: both variants' round numbers and margins (§4,
   §4.5 and the unequal margins there), the MDS change of §4.3 and its informal basis (the 2 extra full rounds rest on
   an unpublished, informal argument, F-7), that the default is neither Poseidon1 nor Poseidon2 so neither family's
   bounty record is its own, the modes of §3.2 (the identity stated there, the tagged compression with its additive
   domain, the index in the nullifier's domain; 2025/954, 2026/1792 and 2026/306 show that mode-level attacks can be
   cheaper than CICO), the 2025–26 Gröbner models run with their authors' tooling at each `q`, the generated matrices
   against Slipway's trail conditions, the constants' generation of §5, and what the pool needs beyond collision
   resistance (spec review F-9): preimage resistance and pseudorandomness with a secret 8-word input (`p`, the
   nullifiers, `c`, `c_w`, the `H_8` chain, the value pad, the link commitment), the 19-word leaf, tags 7–12, and the shift rule of §3.2
   with the per-mode nullifier argument of §3.3 (Fable re-review R-1, R-2: a domain added to a block another party
   chooses gave the payee's `nk` away).
2. **Quantum algebraic attacks**: Grover-accelerated algebraic or hybrid attacks on arithmetization-oriented hashes are
   "largely unexplored" (Poseidon Initiative 2026 slides) [cited]; the generic quantum bounds of §3.3 hold, the
   algebraic margin against a quantum adversary is not argued here.
3. **Gröbner models at this `q`**: 2025/954 reports instance-dependent errors of the original model, and 2026/1792
   doubles the partial rounds a subspace trail covers; their tooling (TU Graz, Poseidon Initiative grant list) should be
   run at each set's `(q, 16, 3)`, sponge and compression mode, both matrices (§4.2: the Codex substitution is an
   estimate).
4. **The field per set** (§4.4): one hash per `q`, generated for the three PQZH sets; `n2816-kmax65536` would need another
   S-box and its own study, and has no PQZH anyway.
5. **Gas**: 138 k per permutation (the default) is above the note's estimate; the variant is the built lever (§4.5),
   the hash precompile the other (§6); the proof-checked insert is dropped.

## 9. Sources

- Grassi, Khovratovich, Rechberger, Roy, Schofnegger, *Poseidon: A New Hash Function for Zero-Knowledge Proof
  Systems*, USENIX Security 2021, ePrint 2019/458.
- Grassi, Khovratovich, Schofnegger, *Poseidon2: A Faster Version of the Poseidon Hash Function*, AFRICACRYPT 2023,
  ePrint 2023/323; reference parameters `github.com/HorizenLabs/poseidon2` (`poseidon2_rust_params.sage`).
- Grassi, Rechberger, Schofnegger, *Proving Resistance Against Infinitely Long Subspace Trails*, ePrint 2020/500.
- Bariant, Bouvier, Leurent, Perrin, *Algebraic Attacks against Some Arithmetization-Oriented Primitives*, IACR ToSC
  2022(3), 73–101.
- Ashur, Buschman, Mahzoun, *Algebraic Cryptanalysis of HADES Design Strategy: Application to Poseidon and Poseidon2*,
  ePrint 2023/537.
- Bariant, Boeuf, Lemoine, Manterola Ayala, Øygarden, Perrin, Raddum, *The Algebraic FreeLunch*, CRYPTO 2024, ePrint
  2024/347; Bak, Bariant, Boeuf, Briaud, Øygarden, Phanse, *The Algebraic CheapLunch*, ePrint 2025/2040.
- Grassi, Koschatko, Rechberger, *Poseidon and Neptune: Gröbner Basis Cryptanalysis Exploiting Subspace Trails*, ePrint
  2025/954.
- Sanso, Vitto, ePrint 2025/937; Zhao, Ding, *Breaking Poseidon Challenges with Graeffe Transforms*, ePrint 2025/950;
  Zhao, Sanso, Vitto, Ding, *Graeffe-Based Attacks on Poseidon and NTT Lower Bounds*, ePrint 2025/1916.
- Bak, Bariant, Boeuf, Hostettler, Jazeron, *Claiming bounties on small scale Poseidon and Poseidon2 instances using
  resultant-based algebraic attacks*, ePrint 2026/150; Bak, Hostettler, ePrint 2026/1905.
- Sanso, Vitto, *Top Gun: Degree Annihilation Attacks on Poseidon*, ePrint 2026/1254.
- Bhati, Tariq, Ashur, *How to Attack Poseidon via Smart Subspace Restriction*, ePrint 2026/1692.
- Li, Liu, Wang, ePrint 2026/1792 (Gröbner basis attacks with nonlinear subspace trails; Poseidon, Poseidon2, Neptune).
- Vitto, *Slipway*, ePrint 2026/1579 (finite subspace trails in full-round Poseidon with constructed MDS matrices).
- Merz, Rodríguez García, *Skipping Class: Algebraic Attacks exploiting weak matrices and operation modes of
  Poseidon2(b)*, ePrint 2026/306; Rodríguez García's slides on round skips (2026).
- Poseidon Initiative: bounty page `poseidon-initiative.info` (read 2026-11-30); D. Khovratovich, *Poseidon Initiative
  2026* slides (Eurocrypt, May 2026).
- Brassard, Høyer, Tapp, *Quantum cryptanalysis of hash and claw-free functions*, LATIN 1998.
- Repository: [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §5–§6, [pqzh-ligero.md](pqzh-ligero.md).
