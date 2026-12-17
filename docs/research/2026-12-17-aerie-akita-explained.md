> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Falcon aggregation: LaZer, Orthus, Akita and Aerie compared, how Aerie uses Akita, and the hash-based route (leanXMSS, leanSTARK) (2026-12-17)

The owner's request (2026-12-17): the difference between the LaZer aggregate, Orthus, Akita and Aerie, how Akita
and Aerie combine into the proof that `fndsa512-multi` checks, and a comparison with Ethereum's hash-based route
(leanXMSS, leanSTARK). A Vietnamese copy is
[2026-12-17-aerie-akita-explained.vi.md](2026-12-17-aerie-akita-explained.vi.md); this English text is the reference.
Status: **research**. This note decides nothing. It gathers figures already measured in two earlier notes, explains
Aerie's protocol as its own specification states it, and reads the hash-based route from its upstream repositories.

- Measurements: [2026-12-10-aggregate-signatures-spike.md](2026-12-10-aggregate-signatures-spike.md) (LaZer, Orthus)
  and [2026-12-12-lattice-aggregation-candidates.md](2026-12-12-lattice-aggregation-candidates.md) (Akita, Aerie).
  Every figure "measured here" in them is a functional run under load: an indication, not a calibration.
- The rules of `fndsa512-multi`: [pq-zero-knowledge.md §9.8](../contracts/pq-zero-knowledge.md#fndsa-multi),
  `CTR-PQZ-0046` to `CTR-PQZ-0055`; the spec
  [2026-12-13-fndsa-multi-l01.md](../superpowers/specs/2026-12-13-fndsa-multi-l01.md).
- Tags: [pin] = read in Aerie's `specs/falcon.md` at `49b6c212c209286c536196f53618823ffdf0e899`; [published] = the
  papers' own figures; [functional] = measured in this repository under load; [repo] = this repository's code or
  rules; [web] = read in the upstream repository at the commit named in §7.

## 1. In brief

- **LaZer's aggregate and Orthus** are both built on LaBRADOR. Their proofs are small, but each verify takes
  **seconds**, which no transaction can pay for. The owner closed both as candidates (2026-12-12).
- **Akita is not an aggregator.** It is a lattice **polynomial commitment scheme** (PCS): it commits to polynomials and
  proves their values at a point.
- **Aerie is the Falcon aggregator.** It is an interactive oracle proof (PIOP) for "N Falcon signatures are valid",
  compiled with Akita as its commitment scheme. Its verify takes **milliseconds**. It is the candidate the owner
  carried forward (2026-12-12), and `fndsa512-multi` is Aerie adapted to the registry's round-3 Falcon.
- The pairing has the same shape as Plonk with KZG: Aerie plays the part of Plonk, Akita the part of KZG. Both rest
  on lattice assumptions, so the pair is meant to be post-quantum.
- **leanXMSS and leanSTARK are the other road** (§7): Ethereum's hash-based signatures, aggregated by a hash-based
  zkVM (leanVM). They need hashes only, but their proofs are about four times Aerie's, and EIP-8288's 30,000-gas
  leanSTARK price rests on a protocol change (the builder verifies off-chain) that no customer chain has.

## 2. The four systems side by side

| | LaZer aggregate | Orthus | Akita | Aerie |
|---|---|---|---|---|
| What it is | The aggregate-signature demo of the LaZer library, on LaBRADOR proofs | LaBRADOR improved for aggregation (ePrint 2026/398, Crypto 2026) | Lattice PCS (ePrint 2026/1983, LayerZero Labs) | Falcon aggregator over Akita (ePrint 2026/2501, a16z) |
| Aggregates real Falcon signatures | The demo **does not**: one key, one fixed target, no message, no salt, no `HashToPoint`; `agg_sig_dec_all.py` proves a relaxed norm (about 1.44·β). The spike's `real` mode does. | Yes: N keys, N messages, N salts | **No**: it commits polynomials only | Yes: Falcon-512 and Falcon-1024 |
| Code | C and Python | C, in LaBRADOR `18b6814` (LaZer's submodule) | Rust; AVX-512, AVX2, NEON and scalar kernels, a Metal back-end | Rust; MIT or Apache-2.0 |
| Proof size | About 104–111 KiB [functional]; 74 KB [published] | 111–113 KiB, 2.4 GB of memory at N = 10,000 [functional] | 58–68 KB [published] | About 61–66 KiB, plus 40 B of salt per signature [functional] |
| Verify | **Seconds**: 2.65 s at 10,000 [published]; 2.3 s already at N = 1 [functional] | **Seconds**: best 1.05 s at 16K on an AVX-512 core [published] | 7.5 ms at 2^22 and 32.5 ms at 2^30 coefficients [published] | **Milliseconds**: 6.5 / 10.1 / 12.3 / 41.3 ms at N = 64 / 512 / 1,024 / 10,000, one AVX2 thread [functional] |
| On-chain price (PQZ rule, 375,000 gas per ms) | About 994 M gas, 59 times the 2^24 transaction cap; no break-even | Pays only in the thousands of signatures, and then only with a native-speed verify [hypothetical] | Not applicable | Breaks even at N ≈ 130; 10,013 gas per signature at N = 512, against 28,336 for one single verify |
| Portability | | Builds for wasm32 but traps at run time | | NEON and wasm32 run (wasm about 8–9× slower than native) |
| Weak point | About 14% of honest proofs rejected at N = 512 | Akita's Appendix F reports Orthus's binding before its fix as low as 27.4 bits [unverified] | Not an aggregator by itself | A "research release": its parameter sets have not met the authors' own production criteria; no zero knowledge |

**Owner rulings (2026-12-12).** Aerie is carried forward; LaZer and Orthus are closed as candidates. Aerie is adapted
to the registry's round-3 Falcon (`HashToPoint(salt ‖ msg)`, as in `smartcontracts/evm/src/ua/FnDsa.sol`). No FN-DSA
kind is added.

## 3. Who does what: Aerie the PIOP, Akita the PCS

| | Aerie (PIOP) | Akita (PCS) |
|---|---|---|
| Job | Turns "N Falcon signatures are valid" into tables of polynomials, and proves the constraints on them by sumcheck | Commits to those tables, and proves "the committed polynomial has value X at point r" |
| Mathematics | The field F_p with p = 2^64 − 59, challenges in F_{p²}, multilinear extensions [pin] | A two-tier Ajtai commitment (SIS hardness), folding, a sumcheck-based opening |
| Knows about Falcon | Everything: the ring equation, the norm, the encoding | Nothing; it sees polynomials only |

## 4. The proof, step by step

**Step 0. Public inputs.** The keys `h_i`, the messages `m_i` and the salts. The verifier computes every target
`c_i = HashToPoint(salt_i ‖ m_i)` itself. The hash is outside the proved relation, and "nothing target-shaped is ever
trusted from the prover" [pin, spec §0].

**Step 1. The witness becomes tables.** Each table runs over (coefficient × signature); the signature count is padded
to a power of two, at least 8 rows [pin §3.2]:

| Table | Holds |
|---|---|
| `S1` | the coefficients of `s1_i` |
| `e` | four slack values per signature, so that `‖s1‖² + ‖s2‖² + Σ e² = ⌊β²⌋` exactly |
| `a0, a1, a2, σ` | the balanced digits and the sign of `s2`, giving `S2 = σ·(a0 + 8·a1 + 128·a2 + 1,092)` |
| `u0, u1, u2` | budget digits that prove the compressed encoding fits Falcon's 666 bytes |
| `C`, `h` | public: the targets and the keys |

**Step 2. Akita commits, before any challenge.** Four groups, one commitment each [pin §5]:

| Group | Width (bits) | Opened at |
|---|---|---|
| `[S1]` | 14 | `r⁽³⁾` |
| `[e]` | 14 | `r⁽³⁾_e` |
| `[a0, a1, a2, σ]` | 4 | `r⁽³⁾` |
| `[u0, u1, u2]` | 4 | `r⁽³⁾_sig` |

All four commitments enter the transcript before the projection seed. A width only sizes the commitment parameters:
"a PCS width alone MUST NOT be used as an extracted range guarantee". The ranges are proved by the PIOP.

**Step 3. Aerie's PIOP.** Random structured projections (for the norm) and a three-stage sumcheck prove [pin §6–§8]:

- the **ring equation** `s1_i + h_i·s2_i − c_i ≡ 0 (mod q)`. The verifier computes the negacyclic weights of `h_i`
  from the public keys itself (§8), so neither `s2` nor the residual is committed;
- the **exact norm equality**, with no relaxation;
- the ranges of the digits, the sign, and the encoding budget.

The sumcheck reduces every constraint to **nine values** of the committed polynomials at a random point `r⁽³⁾`
(equation 7.16).

**Step 4. One Akita opening.** A single opening, batched over the four groups with one point per group, proves that
those nine values match the four commitments. The verifier puts them into the final terminal equation and accepts or
rejects [pin §7.5].

```mermaid
flowchart TD
  P[keys h_i, messages m_i, salts] --> T[verifier computes c_i = HashToPoint]
  W[signatures s1_i, s2_i] --> X[tables S1, e, a0..a2, sigma, u0..u2]
  X --> C[Akita: commit 4 groups]
  C --> S[Aerie: projections + three-stage sumcheck]
  T --> S
  S --> E[nine values at r3]
  E --> O[one Akita opening]
  O --> V{accept / reject}
```

## 5. Why the verify is milliseconds and the proof barely grows with N

- The signatures never reach the verifier. The proof is four commitments, the projection outputs, the sumcheck
  rounds, nine values and one opening.
- Akita's grouped opening is almost flat in N [pin §5, planner estimates]: 58,926 B at a padded batch of 8, 60,877 B
  at 1,024, 64,842 B at 65,536 (Falcon-512).
- Akita's verify is succinct: 7.5 ms at 2^22 coefficients [published]. At 2^30, Greyhound (LaBRADOR's PCS) takes
  1,423 ms and Akita 32.5 ms. This is where the LaBRADOR path, and so LaZer and Orthus, loses.
- The sumcheck's verifier work grows with the number of variables, that is with log N, not with N. The per-record work
  left to the verifier is hashing: the targets `c_i` and the key digests `hpk_i`.

## 6. In this repository [repo]

- Akita `e023b6a` is vendored with its `dev-protocol` feature; the catalog picks the ring dimensions at each fold
  level. Aerie `49b6c21` is vendored beside it (CTR-PQZ-0049).
- The patches that touch the Akita side:
  - `0001-integer-min-entropy`: Akita's `f64` min-entropy check replaced by exact integers, so that every validator
    reaches the same verdict (CTR-PQZ-0051);
  - the join of the two workspaces, so that no build resolves an `akita-*` package from git;
  - the catalog audit accepts the vendored Akita by a pin check (`0003-audit-vendored-akita`).
- `pqz-ffi` keeps one Akita setup per `k` (3 to 10); at `k` ≤ 9 the cold first call took 71.5–85.9 ms and 175–185 MiB.
- The round-3 adaptation (CTR-PQZ-0046) **does not touch** Akita, the commitments, the PIOP or the opening. It changes
  only the framing of the target `c_i` (three sites in `preprocess.rs`) and renames the transcript root and the frame
  magic (`aerie/falcon/r3`, `aerie/falcon/r3p`).
- Status: the code is **UNAUDITED**. Aerie's parameters are its own, with 128-bit knowledge soundness in the classical
  random-oracle model and no quantum random-oracle claim (CTR-PQZ-0048). Use where value is at stake needs the
  mainnet bar of [CTR-UA-0076](../decisions/CTR-UA-0076.md).

## 7. The hash-based route: leanXMSS, leanVM and leanSTARK [web]

Ethereum's Lean roadmap aggregates **hash-based** signatures with a **hash-based** proof. The names:

- **leanXMSS** ([lean-xmss](https://github.com/ethereum/lean-xmss) at `58a2b86`): a **stateful** hash-based
  signature. One Merkle tree of height 32 over WOTS+C; 2^32 signatures, one per leaf, never two at one leaf.
  Signature 2,260 B, public key 40 B; 159-bit SUF-CMA in the random permutation model; Lean 4 security proof.
  A direct EVM verify costs at most 19,983 gas (warm). Upstream marks it "under audit, do not use in production".
  It is meant for validators, who sign once per slot anyway.
- **leanSPHINCS** ([lean-sphincs](https://github.com/ethereum/lean-sphincs) at `27c690a`): the stateless sibling for
  users. Signature 6,772 B; at most 91,330 gas to verify directly; also "under audit".
- **leanVM**, formerly leanMultisig ([leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) at `1dc254984`): a
  minimal hash-based zkVM whose first job is aggregating those signatures. WHIR PCS (also called Ligerito) over a
  192-bit binary tower field, Keccak-256 proved by GKR, Binius-style ring switching. Claims 128-bit soundness in the
  ROM (64-bit in the QROM) with no proximity-gap conjecture; formal verification in Lean is under way. README:
  "not (yet) production ready".
- **leanSTARK**: the Lean Ethereum STARK verifier, as [EIP-8288](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8288.md)
  (Draft, at `7188434ff`) names it. EIP-8288 lets a frame transaction (EIP-8141) declare dependencies (a leanSPHINCS
  signature or a leanSTARK proof); mempool nodes and the builder fold them into **one recursive STARK per block**,
  carried beside the block. Each dependency is charged a fixed price: 3,000 gas for a leanSPHINCS signature,
  30,000 gas for a leanSTARK proof. Those are not the on-chain verify cost: "the actual STARK verification is
  performed off-chain by the builder". The leanSTARK mode is still **reserved**: a frame that uses it is invalid
  until the EIP defines it.

**leanVM figures** (upstream README, M4 Max, CPU only; leanVM's own benchmarks):

| Run | Proof | Prove | Verify | Peak memory |
|---|---|---|---|---|
| 1,300 leanXMSS signatures (rate 1/4) | 252.2 KiB | 0.746 s (about 1,743 signatures/s) | 7.8 ms | 4.8 GiB |
| 500 leanSPHINCS signatures (rate 1/2) | 362.0 KiB | 1.238 s (about 404/s) | 8.3 ms | 7.4 GiB |
| 2-to-1 recursion over two leanXMSS leaves | 321.4 KiB | 0.158 s | 12.3 ms | 1.1 GiB |

**Against Aerie.**

| | Aerie / Akita (`fndsa512-multi`) | leanVM / leanXMSS / leanSTARK |
|---|---|---|
| Signatures aggregated | Falcon-512 / -1024, stateless; the registry's round-3 form after our patch | leanXMSS (stateful) and leanSPHINCS; in principle any program the zkVM runs |
| Assumptions | Lattices (SIS for Akita, Falcon's NTRU) plus Fiat–Shamir in the ROM; no QROM claim | Hashes only (Keccak-256); 64-bit QROM claimed |
| Proof at about 1,000 signatures | About 102 KiB with the salts (about 61 KiB without) [functional] | 252.2 KiB at 1,300 |
| Verify at about 1,000 signatures, M4 Max | 5.5 ms at 1K, one thread [published] | 7.8 ms at 1,300 (threads not stated) |
| Recursion | None | 2-to-1 in 0.158 s |
| Formal verification | None | In progress (Lean) |
| Status upstream | "Research release"; parameter sets short of the authors' production criteria | "Not (yet) production ready"; the signatures under audit |
| Where it is checked | A precompile on any chain that installs it (CTR-PQZ-0051) | EIP-8288: inside Ethereum's block validity, after EIP-8141 |

**What follows for SCaaS** [inference, nothing decided]:

- The 30,000 gas of leanSTARK is the price of a **protocol** path: the builder verifies one recursive proof for the
  block. A SCaaS contract cannot use it on a chain without EIP-8141 and EIP-8288, and the repository's rule is to
  assume nothing of a chain. A leanVM proof checked by a contract would need its own precompile, like
  `fndsa512-multi`.
- Calldata alone for a 252.2 KiB proof is about 16.5 M gas at EIP-7976's floor of 64 gas per byte, about 98% of
  the 2^24 transaction cap [estimate]. Aerie's proof at the same scale is about a quarter of that.
- leanXMSS is stateful. A wallet that signs twice at one leaf is broken, which the registry's stateless kinds
  avoid. It suits a signer that keeps strict state (a validator, a service key), not an end-user wallet.
- The registry's only hash-based kind is `slhdsa128s` (SPECIFIED, CTR-UA-0023); background on the Ethereum
  drafts: [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md).
- Worth watching: leanVM's QROM claim, its formal verification, its recursion, and whether leanSTARK reaches a
  final specification. A leanVM aggregate of `slhdsa128s` signatures would be a new relation and a new kind, and so
  an owner decision.
