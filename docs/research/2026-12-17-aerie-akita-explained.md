> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Falcon aggregation: LaZer, Orthus, Akita and Aerie compared, how Aerie uses Akita, the hash-based route, and the directions from here (2026-12-17)

The owner's request (2026-12-17): the difference between the LaZer aggregate, Orthus, Akita and Aerie, how Akita
and Aerie combine into the proof that `fndsa512-multi` checks, and a comparison with Ethereum's hash-based route
(leanXMSS, leanSTARK); then (same day) Aerie in Ethereum's execution and consensus layers and whether Ethereum has
settled on leanXMSS (§8), recursion (§9), security above 128 bits (§10), more members (§11), Falcon-1024 (§12), and the ROM and the QROM (§13).
A Vietnamese copy is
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

## 8. Aerie in Ethereum's execution and consensus layers [inference]

Nothing here is decided. The figures are those of §2, §7 and §9 to §12.

**Execution layer: the better fit.**

1. **An aggregate-Falcon precompile**, the shape `fndsa512-multi` already has on our chains. A contract verifies N
   signatures in one call. It serves multisig wallets, accounts, and ERC-4337 signature aggregators: a bundler folds
   the Falcon signatures of many UserOperations into one Aerie proof, as BLS aggregators do today. It breaks even
   near N ≈ 130 against single Falcon-512 precompile verifies (§2), and much earlier against `fndsa1024`, whose
   single verify is 4.73 M gas in Solidity (§12).
2. **Aerie as a dependency scheme in an EIP-8288-like frame.** The builder makes one Aerie proof per block over
   every Falcon-signed transaction, and nodes verify it in milliseconds. Three obstacles:
   - Aerie has **no merge** (§9). Mempool nodes cannot combine partial aggregates; the builder needs every
     signature and proves once.
   - EIP-8288 chose another route for schemes other than leanSPHINCS: wrap them client-side in a leanSTARK, that
     is, prove the Falcon verification inside leanVM (about 146,664 cycles per signature, §9).
   - Framing: upstream Aerie proves FN-DSA framing, closer to FIPS 206 than our round-3 patch; a Keccak-based
     hash-to-point variant would need another change.

**Consensus layer: a poor fit.**

- Ethereum's plan is hash-based signatures aggregated by leanVM (§7). It is the only scheme being built, but it is
  **not final** (§8.1).
- Attestation aggregation is **layered**: subnet, aggregator, block. EIP-8292 specifies an aggregate of aggregates.
  BLS adds aggregates; leanVM recurses; Aerie does neither, so a block would carry one proof per committee of about
  65 KiB each.
- Per-record salts grow with N: 40 B a signature, 2.6 MB at 65,536 (§11). The common-salt mode removes them and
  suits consensus, where many validators sign the same data, but it needs a deterministic fixed-target signer with
  no known reduction to a standard lattice assumption.
- Falcon signing uses floating point and is hard to protect from side channels, across a very large validator set.
- A plausible niche: a private chain or rollup whose validators use Falcon keys. The SCaaS testnet runs Clique, and
  consensus PQ is out of its scope.

### 8.1 Has Ethereum settled on leanXMSS? No [web, 2026-12-17]

- leanXMSS is the only consensus signature being built, but every EIP that carries it is a **Draft** with no fork
  assigned: EIP-8530 "Replace BLS with XMSS" (created 2026-12-03), EIP-8483 preregistration (2026-11-02), EIP-8450
  key registry (2026-10-15), EIP-8292 aggregators (2026-06-07), EIP-8310 keystore (2026-06-19).
- The reference code says "under audit … may change for security reasons … do not use in production".
- The parameters differ between documents (signature 2,260 B at `58a2b86`, 2,264 B in later READMEs and EIP-8483,
  2,404 B in EIP-8450; EIP-8310 says Poseidon1 is "still being evaluated"). pq.ethereum.org states "the parameter
  set is not fixed" (2026-11-25) and "the consensus choice and fork placement are open" (2026-12-12).
- Fork: the planning page (dated 2026-12-15, itself marked a review draft) names the fork Izar, about April 2027
  for PQ Orbit (no aggregation) or about August 2027 for PQ Gasper (leanVM aggregation): "neither is chosen yet".
- What is settled is the **direction**: hash-only, no lattices, with recursive aggregation as a hard requirement.
  No single EF document explains why hashes over lattices; the stated reasons are minimal assumptions and the need
  to merge aggregates [secondary].

## 9. Recursion [web]

- **Aerie has none and plans none.** The paper's abstract: "a single proof covers the whole batch, with no
  recursion". Its authors argue that recursion "is intricate and bug-prone" and that its security "can't be
  established even in the random oracle model" (a16z, 2026-10-16). `specs/falcon.md` §12.2 lists no merge item.
- **Akita has recursion work, all through the Jolt zkVM:** a harness that verifies Akita inside Jolt (about 65.3 M
  cycles at 2^20 variables; the full run at 2^32 is open), and an accumulation scheme (ePrint 2026/3289, 2026-12-09)
  that merges two proofs in about 768 M RISC-V cycles, proved in the classical ROM only. None of it is applied to
  Aerie aggregates.
- **Lattice folding** (LatticeFold+, Neo/SuperNeo, Cyclo, PikkuFold, SALSAA) is active, mostly with estimates or
  per-step costs; the one benchmarked lattice IVC (ePrint 2026/1127) takes about 24 minutes a step [secondary].
- **Falcon inside leanVM** (PR #490, branch `riscv-exploration`, 2026-10-05; Ryzen 9 9950X3D, 32 threads):
  28 signatures in 1.902 s, proof 355.5 KiB, verify 3.33 ms, 10.8 GiB. Far slower than Aerie per signature, but it
  joins leanVM's existing 2-to-1 recursion.
- **For SCaaS:** nothing in `fndsa512-multi` needs recursion: one proof per call, the group's members known.
  Recursion matters only if partial aggregates from several parties must merge (consensus, a mempool). The two
  routes are an Akita accumulation applied to Aerie (research nobody has published) or a Falcon verifier inside a
  hash-based zkVM (measured, slow).

## 10. Security above 128 bits

**Where it stands** [pin]:

- Aerie's PIOP: 128-bit knowledge soundness in the **classical** ROM. Challenges live in `K = F_{p²}`, so
  `|K| ≈ 2^128`; the transcript grinds every challenge site so that its weight is at most 2^-128.
- Akita's commitments: SIS sized to at least 128 bits under the ADPS16 **quantum** cost model (Akita
  `sis-quantum128-scalar-n-table.md`). That is an attack-cost estimate, not a proof in the QROM.
- No QROM claim for the Fiat–Shamir transform (CTR-PQZ-0048). leanVM claims 128 bits in the ROM and **64 bits in
  the QROM**; neither system is above 128 bits today.
- The aggregate is only as strong as its weakest part: the signature, the proof, and the hashes. Falcon-1024 alone
  (NIST level V) does not raise an Aerie aggregate above 128 bits (§12).

**What a 192- or 256-bit version would take** [inference; nothing measured]:

1. A larger challenge field, `F_{p³}` or `F_{p⁴}` (`|K|` about 2^192 or 2^256): every sumcheck message grows, and
   the transcript and the wire change (a new wire version).
2. Grinding targets raised to the new level at every site: more prover work.
3. Akita's SIS policy at 192 or 256 bits: larger ring dimensions or ranks, so larger commitments, openings and setup,
   and the catalogs regenerated and audited.
4. The soundness ledgers (`falcon-ledger.md`, `falcon-1024-ledger.md`) re-derived; the projection certificate
   re-checked.
5. A QROM argument, if "post-quantum" is to mean more than the SIS estimate. Nobody has one for these systems.

This is upstream research, not a local patch: CTR-PQZ-0048 says no parameter is ours. It would be a new proof
system id, a new kind, and an owner decision.

## 11. More members

**Limits** [pin, README]:

- Aerie accepts 1 to 65,536 records (`N*_sig ≤ 2^16`); the verifier rejects more. The bound comes from the
  projection certificate (order-46 moment caps); going above needs a new certificate upstream.
- At 65,536 (README, M4 Max, Falcon-512): prove 1,071 ms on 16 threads, verify 101.2 ms on one thread (15.8 ms on
  16), aggregate 2,627 KiB with per-record salts or 67 KiB with a common salt, peak memory 4.1 GiB.

**Our cap is 1,024 (`k` ≤ 10, owner 2026-12-15).** The verify is never the obstacle; the keys are
([2026-12-15-fndsa-multi-larger-n.md](2026-12-15-fndsa-multi-larger-n.md) §3, estimates). Aerie's verifier needs
every key (the ring weights are built from them), and a precompile reads no state, so every key is in its input.
With each member's key as an SSTORE2 blob (CTR-UA-0077), one transaction costs about 6.4 M at 512, **9.7 M at
1,024 (fits)**, 17.0 M at 2,048 (just over 2^24) and 41 M at 4,096.

**Levers above 1,024** [inference]:

- The common-salt mode removes 40 B per record, at the cost of the fixed-target signer assumption (refused today,
  CTR-PQZ-0047).
- Several proofs in several transactions: no merge without recursion (§9), so one decision needs one transaction or
  an on-chain tally across proofs.
- Keys committed instead of passed: the proof would show each key belongs to a committed list (for example a
  Merkle root the registry holds). That changes the relation: new research, a new proof system id (§11.1).
- The calldata per record is the salt only (40 B); keys and messages are the verifier's inputs.


### 11.1 Keys committed instead of passed [inference]

Nothing here is prototyped or measured.

**Why a plain Merkle tree of keys does not help.** At large N the obstacle is the key data, not the verify: every
key goes through EVM memory into the precompile's input, and memory costs `3w + w²/512` (1.7 M gas at 1,024 keys,
6.6 M at 2,048, 26 M at 4,096; [2026-12-15-fndsa-multi-larger-n.md](2026-12-15-fndsa-multi-larger-n.md) §3). Aerie's
verifier uses the keys twice: the ring weights `w_ring` are built from every coefficient of every `h_i` (spec §8), and
`hpk_i = SHAKE256(pk_i)` enters the record digest (CTR-PQZ-0046). With only a Merkle root on chain, the caller still
sends every key with its path, and the verifier still reads every coefficient; calldata costs more than blobs
(897 B at 16 to 64 gas a byte, about 14k to 57k gas a key). Proving "this key is under the root" inside the proof needs
Keccak or SHAKE in the circuit, which Aerie does not have (the same gap that blocks ML-DSA).

**The direction that could work: an Akita commitment to the key table.** The verifier never needs the keys one by one.
It needs one value that is a linear function of the whole key table at a random point: the negacyclic convolution is
linear in `h`, and the verifier already computes its tensor weights by a prefix trie (§8). That is exactly what a PCS
opens.

1. **When the group is formed:** compute an Akita commitment `C_keys` to the table `h(j,i)` of every member (width
   14 bits, since coefficients are below q = 12,289). The contract stores `C_keys` in place of N blobs.
2. **When the group signs:** the prover adds an inner-product sumcheck `Σ h(x)·T(x)`, with `T` the negacyclic tensor
   the verifier evaluates itself. It reduces to **one opening of `C_keys` at one point**, batched into the existing
   Akita opening as a fifth group.
3. **`hpk_i`** in the record digest is replaced by `(C_keys, index i)`.
4. **Who signed:** the bitmap is a public selector; the verifier evaluates its MLE from N bits (128 B at 1,024).

The precompile's input becomes `C_keys` (a few KB, copied from a blob), the bitmap, the message, the salts (40 B a
signer) and the proof (about 65 KiB). **No key is in the input**, EVM memory stays small, and the verify barely
depends on N. The cap is then set by the salts: per-record salts at 4,096 signers are 164 KB of calldata (about
2.6 to 10.5 M gas), so a few thousand; with a common salt, up to Aerie's 65,536, at the cost of the fixed-target
signer assumption (refused today, CTR-PQZ-0047).

**Open points and risks.**

- **Computing `C_keys` on chain.** An Ajtai commitment is linear, so adding a member could update its block alone;
  but Akita has two tiers and the outer gadget decomposition `G⁻¹` is not linear: a per-block update must be
  checked. Otherwise a precompile op `commitKeys` run once when the group is formed.
- **The convolution in the sumcheck.** The ring relation uses `h` as public data today; with `h` committed,
  `h ⊛ S2` becomes a product of two committed tables and needs its own convolution sumcheck (perhaps at degree 3
  or 4; not worked out).
- **Soundness:** a new ledger for the fifth group and a binding argument for `C_keys`. It is our own change to the
  protocol, well beyond the framing patch, against CTR-PQZ-0048's "no parameter is ours": a new proof system id,
  a new wire, a cryptography review, and UNAUDITED.
- **Drift from upstream:** every new Aerie pin needs the change ported.

**Steps, if taken:** R1, a feasibility note (the convolution sumcheck; whether Akita commits a fixed key table, opens
it at a transcript point and batches it with the other four groups; whether `C_keys` updates per block). R2, a
prototype on an Aerie fork in the research directory, measuring proof size, verify time and estimated gas at
N = 1,024, 4,096 and 16,384. Then a spec (Fable), its review (Codex and Fable), a plan and the build: an owner
decision, since the protocol and the proof system id change.

## 12. Falcon-1024

- Aerie supports Falcon-1024 (parameter byte 10, the same wire version 1, a padded minimum of 4 rows).
  `fndsa512-multi` refuses degree byte 10 (CTR-PQZ-0047); `fndsa1024-multi` is named in the spec and not built.
- The registry's kind `fndsa1024` (0x0135, round-3, NIST level V, CTR-UA-0040) exists. Its single verify is
  4.73 M gas in pure Solidity (no EIP defines a Falcon-1024 precompile), so an aggregate pays from a few signatures
  [inference].

| Signatures | Falcon-512: prove (16 threads) / verify (1 thread) / aggregate / memory | Falcon-1024: same |
|---|---|---|
| 1,024 | 132 ms / 5.5 ms / 102 KiB / 198 MiB | 169 ms / 7.2 ms / 103 KiB / 286 MiB |
| 8,192 | 263 ms / 16.9 ms / 385 KiB / 658 MiB | 384 ms / 26.9 ms / 385 KiB / 1,126 MiB |
| 65,536 | 1,071 ms / 101.2 ms / 2,627 KiB / 4,127 MiB | 1,861 ms / 177.0 ms / 2,627 KiB / 7,947 MiB |

(Aerie README, M4 Max, per-record salts.)

- The proof is the same size: signatures never reach the verifier. Verify is about 1.3 to 1.75 times slower.
- What doubles is the key data: 1,793 B against 897 B. With keys as blobs, the member cap at the same gas falls to
  about half [estimate]. The precompile needs its own calibration and input limit (`35 + 1,793·N + 27 + 40·N +
  MAX_BODY`).
- **Security:** the signature is level V, but the aggregate proof stays at 128 bits in the classical ROM (§10). The
  gain is the key and the single-verify path; the aggregate's bound is unchanged until §10's work exists.
- Build path [inference]: the round-3 patches are shared between the two degrees (the framing sites are the same
  functions); upstream ships Falcon-1024 catalog rows; then the L1 calibration at each `k`, the input limit, vectors,
  and an L2 kind. An owner decision.
- **Owner ruling (2026-12-17):** `fndsa1024-multi`, when built, must have a proof soundness above 128 bits; it is
  not built on the published 128-bit parameter set. The level and its model are set by its spec
  ([CTR-UA-0076](../decisions/CTR-UA-0076.md), its Change of 2026-12-17). The trigger is unchanged: real groups
  holding Falcon-1024 keys. So the kind waits on §10's work, and on §13's if the level is to hold in the QROM.

## 13. ROM and QROM

The papers named in this section are cited from the literature as background; this note did not re-check their
statements.

**ROM, the random oracle model.** A proof treats the hash function (here SHAKE256 / cSHAKE256) as an ideal random
function that the adversary can only query, one input at a time. The proof may **record** every query, **program**
answers, and **rewind** the adversary (the forking lemma) to extract a witness. Fiat–Shamir, which turns an
interactive proof into a non-interactive one with a hash, is usually proved in the ROM. Aerie's "128 bits in the
classical ROM" means a classical adversary making `q` hash queries forges with probability about `q / 2^128`.

**QROM, the quantum random oracle model** (Boneh, Dagdelen, Fischlin, Lehmann, Schaffner, Zhandry, 2011). A quantum
adversary can run the hash circuit on a superposition of inputs, so the oracle answers quantum queries. Two ROM
techniques fail:

- queries cannot be recorded: measuring them disturbs the state, and the state cannot be copied (no-cloning);
- rewinding fails for the same reason, and the forking lemma depends on it.

A ROM proof therefore does not carry over by itself. Where a QROM proof exists, its bound is often quadratic,
`q² / 2^λ` in place of `q / 2^λ`, like Grover's speed-up: that is why leanVM states 128 bits in the ROM and 64 bits
in the QROM.

**Where each piece stands.**

| Piece | QROM |
|---|---|
| Falcon (one signature) | Proved: GPV hash-and-sign signatures are secure in the QROM (Boneh et al., 2011) |
| ML-DSA | Proved (Kiltz, Lyubashevsky, Schaffner, 2018) |
| leanVM | Claimed: 64 bits (README) |
| Aerie / Akita | **None**: classical ROM only (CTR-PQZ-0048); Akita's SIS sizing uses a quantum attack-cost model, which is not a QROM proof |
| Our round-3 argument (CTR-PQZ-0046) | ROM only |

The gap matters only against a large fault-tolerant quantum computer that runs SHAKE in superposition. It is still a
gap in the claim "post-quantum".

**What a QROM version of Aerie would take** [inference]:

1. **New proofs**, with known techniques:

   | Part | Technique |
   |---|---|
   | Multi-round Fiat–Shamir (the three sumcheck stages) | Measure-and-reprogram (Don, Fehr, Majenz, Schaffner, 2019; the multi-round form, Don, Fehr, Majenz, 2020): an attack on the non-interactive proof becomes one on the interactive proof, at a loss of order `q²` times a factor in the round count |
   | Soundness of the PIOP | Round-by-round or state-restoration soundness, which sumcheck has; the QROM results for succinct arguments (Chiesa, Manohar, Spooner, 2019) build on it |
   | Akita's commitments | Collapse-binding (Unruh's notion); SIS-based hash functions are collapsing (Liu, Zhandry, 2019) |
   | Extraction (knowledge soundness) | Quantum rewinding or Zhandry's compressed oracle (2019), as in post-quantum Kilian (Chiesa, Ma, Spooner, Zhandry, 2021); the hardest part |

2. **New parameters** to absorb the quadratic loss. 128 bits in the QROM needs targets of about 256 bits in the
   classical count: a challenge field `F_{p⁴}` (about 2^256) in place of `F_{p²}`, twice the grinding bits, and
   Akita's SIS and catalogs at the matching level. This is §10's list; 128-bit QROM and 256-bit ROM share one larger
   parameter set. The cost in proof size and prover time is not measured anywhere.
3. **The process:** the upstream authors write the proofs, a cryptography review checks them, then the parameters
   and the wire version change.

For SCaaS: no parameter is ours (CTR-PQZ-0048), so the repository cannot claim QROM security for `fndsa512-multi`. It
can follow upstream. A QROM version would be a new proof system id and a new kind: an owner decision.
