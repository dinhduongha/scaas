> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# `fndsa1024-multi` with a committed key set: Merkle root or Akita commitment, at degree 1024 (2026-12-23)

The owner's request (2026-12-23): a spike on aggregate Falcon-1024 (`fndsa1024`) signatures with the group's keys
committed instead of passed, starting from [2026-12-17-aerie-akita-explained.md](2026-12-17-aerie-akita-explained.md)
§10 onwards. §11.1 of that note is the core: it argues that a plain Merkle tree of keys does not help and names an
Akita commitment to the key table (`C_keys`) as the direction that could. This note checks the first claim with a gas
table, then tests the second: R1 (feasibility, read from the pinned code) and R2 (a stand-alone prototype at degree
1024). Status: **research**; the runs of 2026-12-23 (Q1, R2 and the addendum's) are in. It decides nothing, adds no rule,
and every line of code it describes is research code, UNAUDITED.

- Code: `pqz-core/research/fndsa1024-merkle-spike/` (`gas.py`, the Rust crate, `run.py`; raw results as small JSON
  in `results/`).
- Tags: [measured] = run in this spike, under load, indicative only; [derived] = computed from measured or pinned
  figures by a stated formula; [published] = the upstream authors' own figure; [estimate] = a guess with its basis;
  [pin] = read in the vendored Aerie `49b6c21` or Akita `e023b6a`; [ours] = an argument of this note, not proved.
- Ruled earlier and not reopened: `fndsa1024-multi` needs a proof soundness above 128 bits, so Aerie's published
  parameter set is not enough (owner 2026-12-17, [CTR-UA-0076](../decisions/CTR-UA-0076.md)).

## Q1. Degree 1024 against 512, measured

Real round-3 keys and signatures from falcon-rs (the registry's signer), one 32-byte message, Aerie's per-record proof
and verify, one thread, `results/2026-12-23-agg.json` [measured; machine load 10 to 12, so times are indicative and
only their ratios inside the run are used]:

| N | proof 512 (B) | proof 1024 (B) | verify 512 (ms) | verify 1024 (ms) | ratio 1024/512 | prove 512 / 1024 (s) |
|---|---|---|---|---|---|---|
| 8 | 60,548 | 60,752 | 29.3 | 26.9 | 0.92 | 0.33 / 0.28 |
| 64 | 63,310 | 63,753 | 36.2 | 47.2 | 1.30 | 0.36 / 0.42 |
| 256 | 73,115 | 73,448 | 67.2 | 100.8 | 1.50 | 0.77 / 0.99 |
| 1,024 | 104,294 | 105,322 | 167.5 | 303.8 | 1.81 | 1.07 / 1.90 |

- **The proof barely grows with the degree**: 0.3 % to 1 % more at 1024. The 40-byte salts are most of the growth
  in N (40,960 of the 105,322 B at N = 1,024).
- **The verify grows with the degree**, more as N grows: 1.81 times at N = 1,024. The gas model scales the
  calibrated `fndsa512-multi` rows (Task 23, CTR-PQZ-0053) by this ratio. Absolute times are about ten times the
  calibrated row's (16.9 ms at k = 10 against 167.5 ms here, under load, one thread), so only the ratio is used.
- Every negative (changed message, key, salt, proof byte, one signer missing, a wrong signature at the prover) is
  refused beside its accepted honest twin, at both degrees and every N.

## The gas table: five ways to bring the keys, measured inputs

`python3 gas.py results/2026-12-23-agg.json results/2026-12-23-keys.json results/2026-12-23-big.json` (`gas.json`).
Ways: (a) SSTORE2 key blobs (CTR-UA-0077 as built); (b) a Merkle root, the keys and a multiproof in calldata,
checked in the EVM; (c) the same, checked in the precompile; (d) `C_keys`, opened by a second, stand-alone Akita
proof (the sum of the two measured proofs, an upper bound); (e) `C_keys` batched into the aggregate's opening, an
estimate (no catalog row exists; stage 4 measured, a fifth group guessed at 4,096 B). Million gas, charged =
max(standard, EIP-7976 floor); "over" = above 2^24 [ours, derived from measured inputs; the cost schedule is spec
§7's, the single verifies CTR-UA-0040's]:

| N (group) | (a) blobs | (b) Merkle, EVM | (c) Merkle, precompile | (d) C_keys, second proof | (e) C_keys, batched (estimate) | N singles, precompile | N singles, Solidity |
|---|---|---|---|---|---|---|---|
| 8 (8) | 3.90 | 4.82 | 4.82 | 6.71 | 4.19 | 0.67 | 38.1 |
| 16 (16) | 4.02 | 5.77 | 5.77 | 6.74 | 4.22 | 1.33 | 76.1 |
| 64 (64) | 5.95 | 11.45 | 11.45 | 7.64 | 5.78 | 5.26 | 304.2 |
| 128 (128) | 6.56 | 19.01 over | 19.01 over | 7.85 | 6.02 | 10.50 | 608.3 |
| 256 (256) | 9.42 | 34.12 over | 34.12 over | 9.25 | 8.05 | 20.99 | 1216.6 |
| 512 (512) | 13.28 | 64.21 over | 64.21 over | 10.63 | 9.52 | 41.96 | 2433.2 |
| 1024 (1024) | 24.43 over | 124.39 over | 124.39 over | 14.61 | 13.44 | 83.90 | 4866.4 |
| 8 (1000) | 3.93 | 4.94 | 4.94 | 7.71 | 4.22 | 0.67 | 38.1 |

Largest N under 2^24 and break-even N against N single verifies, with the verify row scaled (0.5 to 4 times) and the
proof without its salts scaled (1 to 2 times, a proof above 128 bits, §"Above 128 bits"):

| Way | verify x proof | max N | gas at 1,024 (M) | vs precompile | vs precompile, no floor | vs Solidity |
|---|---|---|---|---|---|---|
| (a) | 0.5 x 1.0 | 915 | 18.67 | 50 | 84 | 1 |
| (a) | 1.0 x 1.0 | 512 | 24.43 | 76 | 194 | 1 |
| (a) | 2.0 x 1.0 | 256 | 35.93 | 190 | 656 | 2 |
| (a) | 2.0 x 1.6 | 256 | 36.84 | 199 | 681 | 2 |
| (a) | 4.0 x 2.0 | 16 | 60.46 | 667 | None | 3 |
| (b) | 0.5 x 1.0 | 109 | 124.39 | None | 634 | 1 |
| (b) | 1.0 x 1.0 | 109 | 124.39 | None | None | 1 |
| (b) | 2.0 x 1.0 | 109 | 124.39 | None | None | 2 |
| (b) | 2.0 x 1.6 | 89 | 126.86 | None | None | 2 |
| (b) | 4.0 x 2.0 | 16 | 128.51 | None | None | 3 |
| (c) | 0.5 x 1.0 | 109 | 124.39 | None | 635 | 1 |
| (c) | 1.0 x 1.0 | 109 | 124.39 | None | None | 1 |
| (c) | 2.0 x 1.0 | 109 | 124.39 | None | None | 2 |
| (c) | 2.0 x 1.6 | 89 | 126.86 | None | None | 2 |
| (c) | 4.0 x 2.0 | 16 | 128.51 | None | None | 3 |
| (d) | 0.5 x 1.0 | 2553 | 10.56 | 95 | 100 | 2 |
| (d) | 1.0 x 1.0 | 1250 | 14.61 | 95 | 202 | 2 |
| (d) | 2.0 x 1.0 | 256 | 26.44 | 200 | 578 | 2 |
| (d) | 2.0 x 1.6 | 128 | 27.70 | 215 | 605 | 3 |
| (d) | 4.0 x 2.0 | 16 | 52.21 | 642 | None | 4 |
| (e) | 0.5 x 1.0 | 2748 | 7.65 | 53 | 78 | 1 |
| (e) | 1.0 x 1.0 | 1372 | 13.44 | 73 | 174 | 1 |
| (e) | 2.0 x 1.0 | 256 | 25.01 | 180 | 540 | 2 |
| (e) | 2.0 x 1.6 | 256 | 25.70 | 188 | 555 | 2 |
| (e) | 4.0 x 2.0 | 16 | 49.31 | 600 | None | 3 |

**The Merkle claim of §11.1 holds** [ours, derived]: (b) and (c) are the most expensive at every N from 64 on and
stop at N = 109, because each key's 1,793 B crosses calldata (at 64 gas a byte under the floor), whoever hashes it.
A Merkle root saves only state, which (a) pays once at forming.

**Forming a group and changing one member** (state and regular gas, [ours, estimate]; (a)'s list from Task 21):

- G = 256: (a) 8.50 M state + 1.80 M; (d) 8.89 M state + 3.47 M, `COMMIT_KEYS` 1.67 M; one use (a) 9.42 M, (d)
  9.25 M, so (d) pays back one member change after 10 uses.
- G = 1,024: (a) 33.70 M state + 7.20 M; (d) 34.09 M + 18.56 M, `COMMIT_KEYS` 11.36 M (fits 2^24); one use (a)
  24.43 M (over 2^24), (d) 14.61 M, payback after 2 uses.
- (d) keeps (a)'s key list (the contract needs every key to recompute `C_keys`), so its state is (a)'s plus four
  slots. At G = 64 and below (d) never pays back: its fixed second proof (43 to 59 KB) costs more than the key
  copies it saves.

## R1. Is way (d) feasible with the pinned code?

**Where the verifier uses the keys** [pin]. Only in two places:

- **The ring functional.** Stage 3's `ring_functional` terminal is `w_ring(r3)·σ(r3)·M(r3)` with
  `w_ring(r3) = Σ_i J_i Σ_a h_{i,a} Λ_a` (falcon.md (8.11);
  `crates/aerie-falcon/src/protocol/stage3/ring_functional.rs`). Here `Λ_a` comes from the two points `r_Π` and
  `r3` alone (the prefix trie (8.9)–(8.10)), and `J_i = eq(r_Π,sig, i)·eq(r3_sig, i)`.
- **The record digest.** Under our round-3 framing the target `c_i = HashToPoint(salt ‖ m)` does not read the key
  (CTR-PQZ-0046 item 1). So the record digest is the second place: it keeps `hpk_i = SHAKE256(pk_i)` as the key's
  binding to the transcript (CTR-PQZ-0046 item 2). It needs no coefficients, but it needs a replacement (below).

**The convolution does not become a product of two committed tables.** §11.1 of the 2026-12-17 note expected one.
But `h ⊛ S2` never reaches the verifier: stage 1 to 3 already reduce it to the scalar `w_ring(r3)`, and that scalar
is linear in the key table `H(a, m)`.

So way (d) adds one stage after stage 3:

1. **The claimed value.** The prover sends `v_w`. The transcript absorbs it before any stage-4 challenge. Stage 3's
   terminal uses this same `v_w` in place of the `w_ring(r3)` it computes today.
2. **Stage 4.** It proves `v_w = Σ_{a,m} H(a,m)·Λ(a)·J'(m)`, where `J'(m) = J_i` if the bitmap's i-th signer is
   member `m`, and 0 otherwise.
   - The sumcheck has `10 + log2 G` rounds and degree 2 (a product of two multilinear tables). Each round sends 2
     elements of `K = F_{p²}`.
   - Its terminal is `H(ρ)·Λ~(ρ_a)·J'~(ρ_m)`. The verifier evaluates `Λ~(ρ_a)` in O(n) and `J'~(ρ_m)` in O(N·log G).
3. **The opening.** `H(ρ)` is opened from `C_keys` by Akita.

The verifier's key work falls from O(n·N) coefficient reads to O(n + N·log G) field operations. The group may be
larger than the signer set: 8 of 1,000 costs the same proof as 8 of 8, apart from `log2 G` rounds.

**What Akita supports as pinned** [pin]:

- **A group committed earlier can join the batched opening.** Akita's book (`how/architecture.md`, step 3): "a group
  committed under a scalar row may later be supplied as a precommitted group". Its `batched_verify` takes one point
  per group.
- **The commitment is deterministic.** It is computed from a public seed, with no randomness, and its compressed
  payload is 128 B: four storage slots.
- **What is missing is data, not configuration.** Opening `C_keys` beside the four Aerie groups needs an exact
  grouped row in the trusted width-4 catalog. The pinned catalog was built for four groups; R2 tests whether a
  fifth resolves. Such a row comes from Akita's planner (`catalog-gen`) and the catalog audit. Both are offline, and
  the row is new data that needs an audit.
- **The table's width.** Width-14 signed covers [-8192, 8191]. Key residues go up to 12,288, so the table holds the
  keys in upstream's own centred form, `[-6144, 6144]`. That is the form Aerie's canonical verifier already uses
  (`CanonicalPublicKeyBytes::centered_coefficients`, `functional.rs` `unpack_centered_14`), so this is no change of
  ours. Padding rows are zero, as upstream pads key rows.

**Updating `C_keys`** [pin + ours].

- **Recomputation always works.** A precompile op `COMMIT_KEYS` takes every member key and returns the 128 B.
- **An incremental update for one changed member is our argument, not built.**
  - Akita's inner tier `t_b = A·G⁻¹(block)` is linear in the digits of a block's cells, so one member's change moves
    only the inner images of the blocks that hold its 1,024 cells.
  - The outer gadget `t̂ = G⁻¹(t_b)` and the two compression maps are not linear. An update must therefore know the
    old `t_b` of those blocks, and the contract would have to store them and trust them.
  - Their size is not measured here.

**What binds `C_keys` to the registered keys.**

- **The construction.** The contract builds the `COMMIT_KEYS` input itself, from the registry's key blobs
  (`keyPtr`), exactly as CTR-UA-0077 items 2 and 6 build a use's keys today. It stores the returned payload. The
  keys behind `C_keys` are then the registry's, each with the proof of possession checked at its registration.
- **No proof binds them.** Nothing proves that `C_keys` commits to those keys: the trust is in the deterministic op
  and in the contract's own input.
- **Distinct keys.** "One key once per list" stays CTR-UA-0077 item 4, checked when the list changes.
- **Out-of-range bits.** A bitmap bit at or beyond the member count is refused before any work.

**What replaces `hpk_i` in the transcript** [ours]. The instance must absorb, before the first challenge:

- `C_keys` (128 B);
- the table's shape (degree, `G` padded);
- the member count `G`;
- the signers' member indexes (or the bitmap).

The record digest then carries the member index instead of `hpk_i`.

**What CTR-PQZ-0046's statement needs then** [ours]. The claim "an aggregate forgery is as hard as one `fndsa512`
signature forgery under the same signer, plus `ε_ext + δ`" changes its middle term. It now needs three more things:

- **The stage-4 sumcheck error.** `2·(10 + log2 G)/|K|` before grinding: about 2^-122.7 at G = 1,024. That is above
  the 2^-128 per site of Aerie's ledger, so the new site needs grinding like the others.
- **Evaluation binding of `C_keys` under MSIS.** No prover can open the committed table to a false `H(ρ)`. This adds
  the key group's own MSIS occurrences to the ledger.
- **Binding of the 128 B payload in the transcript**, as for the other four commitments (`ε_bind`).

It also needs a premise the statement does not have today: `C_keys` is the honest commitment of the registered table.
`hpk_i` bound each key by hash, whoever chose it. With `C_keys`, a key the table does not hold is refused only by
Akita's binding, and only if `C_keys` was formed by the op. None of this is proved.

**Where R1 lands.** No blocker. Arguments of ours without a proof:

- the stage-4 soundness term and its grinding;
- the evaluation binding of an honest, verifier-trusted commitment (it should follow from Akita's MSIS binding, but
  the reduction is not written);
- the transcript replacement of `hpk_i`;
- the incremental update.

Way (d) is a new relation: a new `proofSystemId`, a spec (Fable), a review (Codex), and UNAUDITED.

## R2. The prototype

`src/main.rs` mode `keys`, `results/2026-12-23-keys.json` and the two G rows of `results/2026-12-23-big.json`
[measured; load 12 to 17, one thread]. It commits a degree-1024 key table of G members with Akita, runs stage 4 and
the stand-alone opening at stage 3's points, and checks `v_w` against upstream's own `functional_evaluation`:

| G = N | table vars | stage 4 (B) | opening (B) | commit (ms) | prove (ms) | verify (ms) | stage-4 verify (µs) |
|---|---|---|---|---|---|---|---|
| 8 | 13 | 448 | 43,460 | 3.2 | 67 | 2.8 | 353 |
| 64 | 16 | 544 | 54,831 | 29.9 | 504 | 5.0 | 440 |
| 256 | 18 | 608 | 56,724 | 14.8 | 458 | 5.9 | 987 |
| 1,024 | 20 | 672 | 58,658 | 35.7 | 923 | 8.6 | 1,797 |
| 2,048 | 21 | 704 | 58,624 | 88.4 | 1,266 | 11.2 | 3,389 |
| 4,096 | 22 | 736 | 59,442 | 95.2 | 1,622 | 11.2 | 4,435 |
| 8 of 1,000 | 20 | 672 | 58,602 | 38.3 | 1,150 | 7.9 | 611 |

- **It works as R1 says.** The prefix trie matches its definition, `v_w` matches upstream, and all eight negatives
  are refused beside their accepted honest twins in every run: a key not in the table (opened from the committed
  table, and the claimed one), another member's row at the index, a bitmap bit at the member count, a changed
  `C_keys`, the challenges changing with `C_keys` and with the bitmap, a wrong `v_w` with an honest stage 4, and a
  wrong `v_w` with round 0 patched.
- **Sizes.** `C_keys` is 128 B. Stage 4 is `32·(rounds) + 32` B, 448 to 736 B. The stand-alone opening is 43 to
  59 KB and nearly flat in G.
- **No grouped row.** The trusted width-4 catalog has no schedule for the key table as a fifth group ("no trusted
  schedule row matches the exact committed profiles"). Way (d) therefore carries the stand-alone opening (the upper
  bound); (e) needs a new catalog row from Akita's planner and its audit.
- 8 signers of 1,000 members cost the proof of 1,024 members (58.6 KB) and a third of its stage-4 verify.

## Recommendation

- **The way.** (d), `C_keys` with a second Akita proof, is the cheapest use from G ≈ 256 up to about 1,250 signers
  a transaction: 14.61 M at 1,024 against 24.43 M for (a), which no longer fits 2^24 there. (a) stays the cheaper
  way at G = 64 and below. A Merkle root, in the EVM or in the precompile, is never the cheaper way. (e) would save
  about 1.2 M more a use, but needs a new grouped catalog row.
- **For whom.** Groups of a few hundred to about a thousand signers, on a chain with the aggregate precompile (an
  aggregate has no software path on an EVM chain without it, as [pq-mpc-threshold.md](pq-mpc-threshold.md)
  estimates for `fndsa512-multi`; the Solidity singles column is the cost of not aggregating there). For 10,240 signatures: ten groups of 1,024,
  about 146 M against 840 M of precompile singles.
- **Confidence.** Medium for sizes (measured), low to medium for gas: the binding term is the verify row, a
  calibrated `fndsa512-multi` row scaled by ratios measured under load on one thread. Half the row doubles the
  largest N (2,553); twice the row cuts it to 256.
- **What is missing.** A calibrated degree-1024 verify row; the parameters above 128 bits (CTR-UA-0076), which
  scale both the row and the proof; the stage-4 soundness term with its grinding, the evaluation binding of
  `C_keys` and the `hpk_i` replacement, written and reviewed; a grouped catalog row for (e); a `COMMIT_KEYS` for
  groups above about 1,300 members.
- **What would change the view.** A calibrated verify row well below the one used here (the calldata and the floor
  would bind, and the salt options would start to matter); a grouped row (e would replace d); upstream parameters
  above 128 bits that grow the verify more than twice (then (d) fits only a few hundred signers).

## Above 128 bits: the five items of the 2026-12-17 note §10, against the pinned code

The working target is 192 bits classical (ROM). 256 bits classical, which is also the parameter set a 128-bit QROM
claim would need (§13 there), is the same list with larger figures. **No parameter below is presented as secure.**
Each row names what has to change, whether the pin can be set to it, and the size and work that follow [derived]
from the pinned formulas.

| # | Item | Where 128 sits in the pin | Configurable? | What 192 takes and what follows |
|---|---|---|---|---|
| 1 | The challenge field | `OpeningField = Ext2<Fp64>` (`aerie-falcon/src/substrate.rs`), `|K| = (2^64 − 59)² ≈ 2^128` | **No.** It is a type, used throughout the stage code. jolt-field has `FpExt4` (Akita's fp32 preset uses it), but no fp64 preset with a degree-4 extension. | `K = F_{p⁴}`, `|K| ≈ 2^256` (jolt-field has no cubic extension, so `F_{p³}` would also be new code). Every `K` element doubles from 16 B to 32 B. The PIOP messages (three stages × R rounds × 3, 4 and 3 elements, plus the claims) double: about 2 KB → 4 KB at R = 20. Every field multiplication costs about 3 to 4 times as much (Karatsuba over 4 limbs against 2) [estimate]. |
| 2 | Grinding | `aerie-falcon/src/protocol/grinding.rs`: `g` is the least value with `2^g ≥ 2^128·L/|K|`; Akita's `transcript_grinding` targets "Akita's 128-bit security target" | **No** (constants). | With `|K| ≈ 2^256` most sites need no grinding at all (`L/|K|` ≤ 2^-247). With `F_{p³}` (2^192) they need about 5 to 9 bits each, as at 128 today. |
| 3 | Akita's SIS | `akita-sis-estimator` `SisSecurityPolicy` has one variant, `Quantum128BitADPS16` (`minimum_log2_rop: 128.0`). The Euclidean width table has a `target_bits` knob (default 128.0). | **Partly**: the estimator takes a target, but the policy enum, the planner and the shipped catalogs know only 128. | A 192 policy, the planner rerun and new catalogs (width 14 and width 4), then the catalog audit. Larger ranks or ring dimensions follow; under a lattice cost model, 192 bits takes roughly 1.5 times the dimension [estimate]. So larger commitments, openings and setup: the opening payload, about 59–65 KB today, perhaps 1.5 to 2.5 times [estimate; only the planner can say]. |
| 4 | The projection certificate and the ledgers | The Falcon-1024 certificate totals 2^-136.4 (`falcon-1024-ledger.md` §2), and its moment caps set the cap of 2^16 records | **No.** Needs new mathematics upstream. | 2^-192 needs more projection outputs (156 norm and 31 residual today) and a new certificate. `y` grows in proportion; every ledger is re-derived. |
| 5 | Hashes and digests | 32-byte transcript-state, record and terminal digests (Akita's `dev-protocol` last-block digests, `ε_bind`) give 128-bit collision resistance | **No** (wire constants). | 48-byte (or 64-byte) digests: a new wire version. |

**Two more that the 2026-12-17 note did not list:**

- Aerie's `ρ ≤ 2^-128` per-query address weight (`falcon-1024-ledger.md` §3) is the paper's theorem at 128. A 192
  version needs the theorem restated, by its authors.
- Akita's terminal-digest loss (`book/src/how/verifying/terminal.md` eq. (11)) has to be re-derived at the new
  digest length.

**What follows for `fndsa1024-multi`** [derived/estimate]:

- **Proof size.** About 1.3 to 2× today's 62–66 KB of opening plus about 2× the PIOP messages. Our estimate is about
  90–140 KB at N = 1,024, plus the salts.
- **Verify work.** About 2 to 4× (the extension-field arithmetic, and the larger Akita opening). On chain this raises
  the row; at 2× it is the "2×" line of the gas table below.
- **No knob in the pin reaches 192.** Items 1, 2, 4 and 5 need code. Item 3 needs a policy and new catalogs. Item 4
  and the per-query bound need new upstream theorems.

**What a review must check:**

- the new ledger, site by site;
- the projection certificate (upstream's script `falcon_projection_certificate.json`, and its order-46/60 moments);
- the SIS estimate (the tool: `akita-sis-estimator` under ADPS16 at the new target, beside the
  `lattice-estimator-53da598` the repository already vendors);
- the digest lengths on every binding;
- that the 192 claim is stated in the ROM only.

This is the upstream's work, or a fork of ours. A fork of ours puts us against CTR-PQZ-0048's "no parameter is
ours".

## §13, the QROM: what the committed table changes

Way (d) adds one more Fiat–Shamir round (stage 4) and one more commitment, `C_keys`, but no new kind of step. Its
sumcheck rounds fall under the same measure-and-reprogram argument as stages 1 to 3, with a loss that grows with the
round count. Binding an honestly formed `C_keys` needs Akita's commitment to be collapse-binding, the same property
the four prover-made commitments need.

What way (d) removes is a hash: today the keys are bound by `hpk_i = SHAKE256(pk_i)`, which in the QROM is a
collapsing-hash argument of its own. Way (d) moves that binding from SHAKE256 to MSIS. For a QROM proof that is a
change of tool, not a new gap.

A Merkle root checked inside the proof (a Keccak or SHAKE circuit) would add a hash evaluated inside the relation.
Its QROM treatment is the hardest of the three (extraction through a hash circuit). Nothing here changes that the
whole system has no QROM claim today.

## The addendum (owner 2026-12-23): does way (d) reach 10,240 signatures?

Tags in this section: **[pin]** read in the vendored Aerie `49b6c21`, Akita `e023b6a` or this repository's chain
profile; **[paper]** a published result, cited; **[ours]** this note's measurement, derivation or argument (a
measurement says "measured", an argument is not proved).

### A1. Way (d) at N = 2,048 and 4,096

`results/2026-12-23-big.json` [ours, measured; load 12 to 13, one thread]. Way (d) is the aggregate plus the
stand-alone opening of `C_keys`, so its figures are the sums of the two proofs:

| N = G | aggregate proof (B) | (d) proof (B) | prove, aggregate + keys (s) | verify, aggregate + keys (ms) | verify / N = 1,024 |
|---|---|---|---|---|---|
| 1,024 | 105,322 | 164,652 | 1.90 + 0.92 | 303.8 + 8.6 | 1 |
| 2,048 | 146,429 | 205,757 | 3.17 + 1.27 | 544.6 + 11.2 | 1.79 |
| 4,096 | 230,118 | 290,296 | 5.64 + 1.62 | 1,063.8 + 11.2 | 3.50 |

The aggregate's prover peaked at 447 MB RSS at N = 4,096, and every negative was refused beside its accepted twin at
both N. Without the salts the aggregate proof is 64,362, 64,509 and 66,278 B: almost flat, so the proof grows with
N only through the salts.

**The model past k = 10** (`gas.py`, the third input) [ours]: the verify row at N > 1,024 is the k = 10 row of
degree 1024 (the calibrated 512 row times the measured ratio 1.81) scaled by the measured verify time `t(N)/t(1,024)`:
**measured** at 2,048 and 4,096, **interpolated** linearly in N between the points, **extrapolated** linearly in N
beyond 4,096 (to Aerie's cap of 2^16 records [pin]). The second proof's opening is extrapolated linearly in
`log2 G` past G = 4,096. So (d) charges 14.61 M at N = 1,024, 24.52 M at 2,048 and 45.64 M at 4,096 [derived from
measured points], and 109.0 M at 10,240 [extrapolated].

**What binds is the verify, not the calldata.** At N = 2,048 the verify row alone is 21.0 M, above 2^24, while the
calldata (206,013 B) costs 13.2 M at the floor. The verify grows about 1.8 times a doubling of N. So way (d) does
not reach 10,240 in one transaction, nor 2,000 to 4,000 as estimated before the run: its largest N is about
**1,250** per-record and **1,344** with one salt (at the calibrated row; 2,553 if the row is half, 256 if it is
twice) [ours, interpolated between measured points].

### A2. 10,240 signatures in batches under one `C_keys`

The batch is the largest equal size whose use fits 90 % of 2^24 (the rows are estimates); the group is G = 10,240
(bitmap 1,280 B, table padded to 16,384 members). Singles: as many signatures to a transaction as fit the same bound
(183 on the precompile, at the floor's 81,920 gas a 1,280 B signature; 3 on the Solidity verifier) [ours, derived]:

| Way, salt | batch | txs | gas each (M) | no floor (M) | total (M) | row | singles precompile txs / total (M) | singles Solidity txs / total (M) |
|---|---|---|---|---|---|---|---|---|
| (d) per | 1024 | 10 | 14.76 | 14.76 | 147.6 | measured | 56 / 840 | 3414 / 48834 |
| (d) common | 1138 | 9 | 15.09 | 15.09 | 135.8 | interpolated | 56 / 840 | 3414 / 48834 |
| (e) per | 1138 | 9 | 14.70 | 14.70 | 132.3 | interpolated | 56 / 840 | 3414 / 48834 |
| (e) common | 1138 | 9 | 13.95 | 13.95 | 125.5 | interpolated | 56 / 840 | 3414 / 48834 |

- **Per use**: ten transactions of 1,024 at 14.76 M, 147.6 M in all (135.8 M in nine with one salt), against
  **840 M** in 56 transactions of single precompile verifies (472.5 M if there were no floor) and **48.8 G** in 3,414
  transactions of the Solidity verifier. The precompile singles cost 5.7 times as much as (d).
- **But one `C_keys` for 10,240 cannot be formed in one call.** `COMMIT_KEYS` with every key in its input costs
  about 692 M, nearly all of it the memory of an 18.4 MB input; the largest group one call fits is G = 1,308
  [ours, estimate]. One `C_keys` of 10,240 needs a commit that does not take every key in one input (R1's
  incremental update, or the precompile reading the key blobs itself): not built, not designed. What fits today is
  **ten groups of 1,024, each its own `C_keys`**: 146.1 M in ten transactions, each `COMMIT_KEYS` 11.36 M. The key
  list of 10,240 members costs about 336 M of state gas to form, in either case [ours, estimate].

### A3. Does the EIP-7976 floor apply on the SCaaS chains?

Yes [pin]. The SCaaS testnet runs Amsterdam from block 1 on Nethermind 2.2.0 (NET-EVM-0006), and Nethermind caps
a transaction's regular gas, intrinsic, the EIP-7976 calldata floor `15,000 + 64` a calldata byte and execution
together, at 2^24 ([networks/evm.md](../networks/evm.md), the `TxPool.MaxTxSize` paragraph); the sender pays
`max(standard, floor)` (the EIP-8037 paragraph there). Every EVM deploy target runs Amsterdam (NET-EVM-0006's Change
of 2026-12-21), so the floor holds on every chain these contracts run on. A pre-Amsterdam chain would charge the
EIP-7623 floor, `21,000 + 40` a non-zero byte, instead; it is kept in `gas.json` as `floor7623`. The tables give the
charged figure and, beside it, the standard figure without any floor (`16` a non-zero calldata byte plus execution).

For way (d) the floor does not bind at any N in the tables: at N = 1,024 the standard figure is 14.61 M against a
floor of 10.56 M, at 4,096 45.64 M against 18.63 M, so the charged and standard figures are equal and the largest N
is 1,250 with or without it [ours, derived]. The floor binds the single verifies: 840 M charged against 472.5 M
standard for 10,240 precompile singles. It binds (d) only if the verify row falls well below the calibrated one.

### A4. Salts out of calldata

**Where the salt enters the pinned verifier** [pin]:

- **The transport.** The proof frame carries the `N` live 40-byte salts in record order right after its 27-byte
  header (`specs/falcon.md` §10.2, magic `aerie/falcon/v1p`), so 40 B of every record's calldata is salt.
- **The statement.** The public-record digest (§2.3, cSHAKE256 leaves with customization
  `aerie/falcon/v1/public-records-binding`) hashes every record with its salt, before the first challenge; the
  instance record (§10.1) binds a salt-mode byte beside it.
- **The target.** The verifier derives each target itself, `C_i = HashToPoint(r_i ‖ m_i)` under our round-3
  framing (`vendor/aerie-49b6c21.local/0004-round3.patch`, CTR-PQZ-0046 item 1; upstream absorbs
  `r_i ‖ hpk_i ‖ 0x00 ‖ 0x00 ‖ m_i`), "never from prover-supplied rows" (§10.1); `C` enters the target evaluation.
  So the verifier needs the salt bytes themselves, once per record, in both the digest and the target.

**The four options.** Bytes saved are `40·N` (or `40·(N − 1)`): 40,960 B at N = 1,024, 163,840 B at 4,096 and
409,600 B at 10,240 [ours, derived], which is 2.62 M, 10.49 M and 26.21 M gas at the floor's 64 a byte. The new
largest N under 2^24 is in the table after the list.

1. **Salts committed inside the proof** (the verifier never sees `r_i`). The verifier can then no longer derive
   `C_i`, so the proof must show `C_i = HashToPoint(r_i ‖ m_i)` for a committed `r_i`: a SHAKE256 (Keccak-f[1600])
   relation with HashToPoint's rejection sampling (16-bit draws below `5q = 61,445`, reduced mod `q`). At degree
   1,024 that is about `2·1,024·65,536/61,445 ≈ 2,185` B of output, so about 17 permutations a record: about 17,400
   at N = 1,024 and 174,000 at 10,240 [ours, derived]. Neither Aerie nor Akita has a hash relation [pin]. Committing
   the salts or the targets **without** proving the hash is unsound: the prover then picks the target, and anyone
   forges by choosing short `s1, s2` and setting `c = s1 + s2·h mod q` [ours, elementary]. Soundness cost: a new
   relation with its own error terms and grinding in the ledger, a new `proofSystemId`, and knowledge extraction
   through a hash circuit, which is the hardest case for a QROM argument (§13 below) [ours, not proved]. It saves the
   40 B a record and adds an unmeasured proof and verify cost; not prototyped.
2. **Salts in a blob, the contract checking only their versioned hash.** The EVM cannot read a blob: it sees only
   `BLOBHASH` and the point-evaluation precompile `0x0a` (EIP-4844, 50,000 gas an opening of one 32-byte field
   element) [paper: EIP-4844]. A 40 B salt spans two elements, so about 100,000 gas a salt through `0x0a`, against
   2,560 gas of calldata at the floor [ours, derived]: 40 times worse. The other route, a KZG opening checked inside
   the proof, needs a BLS12-381 pairing relation. **KZG is not post-quantum**: its binding rests on pairing
   assumptions that Shor's algorithm breaks, so a quantum adversary could open the blob to other salts and the
   aggregate would lose the binding its 128-bit ledger assumes [paper: KZG10 binding under q-SDH; ours: the
   consequence]. Blobs are also pruned after about 18 days, and whether the SCaaS testnet's Clique sealer includes
   type-3 transactions is not documented (its chainspec has Cancun active, `networks/evm.md`; not checked). Not viable.
3. **Salts derived from a short seed or from the message (deterministic salts).** The proof needs no change: the
   salts stay public inputs, and our precompile could expand them before it calls the verifier [ours]. What
   changes is Falcon's security argument, and the facts are:
   - The only ROM proof of Falcon draws a fresh salt on every signing attempt (inside the retry loop), and proves
     unforgeability under that change; Falcon-1024 meets its claimed level, Falcon-512 barely [paper: Fouque,
     Gajland, de Groote, Janneck, Kiltz, *A Closer Look at Falcon*, ePrint 2024/1769].
   - Two calls of Falcon's sampler on the same target, with small floating-point differences between them (for
     example the "dynamic" and "tree" signing paths), output two lattice points whose difference reveals the
     secret key about once in a few thousand calls; the salt is what normally prevents the same target twice
     [paper: Lin, Tibouchi, Yu, Zhang, *Do Not Disturb a Sleeping Falcon*, ePrint 2024/1709].
   - A deterministic Falcon (fixed salt, sampler randomness derived from the key and the message) returns the same
     signature for the same target, so it never gives two preimages; that is Lazar and Peikert's deterministic
     Falcon, used by Algorand with one fixed salt [paper: Lazar, Peikert, *Deterministic Falcon Signatures*, cited
     by `specs/falcon.md` §10.2 [pin]]. A single fault in its PRNG gives two signatures on one input, and the key
     follows by lattice reduction [paper: Bauer, De Santis, *A Differential Fault Attack against Deterministic
     Falcon Signatures*, ePrint 2023/422].
   So a salt chosen by anyone but the signer at signing time needs a derandomized signer, and its unforgeability
   is then an assumption, not covered by 2024/1769 [paper; pin: §10.2 says so of the common salt]. A seed per
   batch saves 40·N − 32 B; a salt from the message saves 40·N, but it fixes one target per key and message for
   ever. A per-signer seed shorter than 40 B lowers the salt's entropy below Falcon's 320 bits; no source read here
   shows a shorter salt is enough. Neither is a mode of the pinned wire: both need our own frame expansion.
4. **One common salt per batch.** This is a mode of the pin [pin]: frame magic `aerie/falcon/v1c`, exactly one
   40-byte salt in the frame, the digest's customization `…/public-records-binding/common-salt`, the mode byte 1
   in the instance, and re-encoding a proof under the other mode fails (`specs/falcon.md` §10.1–10.2,
   `README.md`). The proof system is unchanged, so its soundness and the 128-bit ledger are unchanged [pin]. The
   signer changes: it hashes with the supplied salt, retries at that fixed target, and MUST derive its sampler
   randomness from a dedicated 256-bit secret (independent of the Falcon key), the salt and the message, so a
   repeated request returns the same signature; one key signs with one implementation, version and feature set
   (floating-point bit-identity). The pin states plainly: "Unforgeability under fixed-target retries is an
   assumption of common-salt mode; no attack on it is known" [pin, citing 2024/1769 and Lazar–Peikert]. For us it
   adds a coordination step (the salt is fixed before anyone signs), a derandomization secret beside each
   `fndsa1024` key in `ua-rs`, and a bit-stability requirement on falcon-rs's round-3 signer, none of which exists
   [ours]. CTR-PQZ-0046's claim would carry that assumption. It saves `40·(N − 1)` B.

Bytes saved and the largest N of way (d) under 2^24 at the calibrated row [ours, derived; the table above for
`per`, `common` and `none`]:

| Option | saved at N = 1,024 / 4,096 / 10,240 (B) | largest N | what it rests on |
|---|---|---|---|
| per-record salts (today) | 0 | 1,250 | [pin] |
| committed in the proof | 40,960 / 163,840 / 409,600 | below 1,344 (the hash relation's own proof and verify not counted) | a new relation [ours, not proved] |
| a blob | the same, out of calldata | about 92 (100,000 gas a salt through `0x0a`) | KZG, not post-quantum [paper] |
| a seed per batch | 40·N − 32 | 1,344 | fixed-target signing, an assumption [paper, pin] |
| from the message | 40·N | 1,344 | fixed target per key and message, an assumption [paper] |
| one common salt (`v1c`) | 40·(N − 1) | 1,344 | the pinned mode; fixed-target signing, an assumption [pin] |

| Way | per | common | none | per, no floor |
|---|---|---|---|---|
| (d) | 1250 | 1344 | 1344 | 1250 |
| (e) | 1372 | 1467 | 1467 | 1372 |

**Prototype: the common salt** (the cheapest; it is the pin's own mode and fits the harness). `aggc 10 <N>`,
`results/2026-12-23-common.json` [ours, measured]: every signer hashes one batch salt and seeds its sampler from a
dedicated 32-byte secret, the salt and the message. The proof is 60,486 B at N = 8 and **64,338 B at N = 1,024**,
against 60,752 and 105,322 B per-record (40,984 B less at 1,024, the 1,023 salts plus 64 B of Akita's own
variation). The verify is the same work (287.6 against 303.8 ms, inside the load's noise): the verifier still
hashes every record with the salt. All six negatives are refused beside their accepted twins.

**What it buys is small**, because the verify row binds: 1,250 to 1,344 signers a transaction, 147.6 to 135.8 M for
10,240. Its price is a new signer (the derandomized, bit-stable one, with a coordination round) and an assumption
in CTR-PQZ-0046's claim. Per-record salts stay the simpler choice until the verify row falls.

### A5. Recursive aggregation

Open research only, no design here: proving the verification of one aggregate (or of several batches under one
`C_keys`) inside another proof, so that one short proof stands for many batches and the calldata and verify rows
no longer grow with N. Nothing in the pin does it, and it would add a new relation with its own soundness ledger.
