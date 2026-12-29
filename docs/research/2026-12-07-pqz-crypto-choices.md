> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PQ cryptography choices of SCaaS: signatures, homomorphic encryption, proofs, anonymity (2026-12-07)

The owner asked on 2026-12-07 for one note on the post-quantum cryptography SCaaS uses, in four parts:

- the signatures of the Universal Account (UA) kinds,
- the homomorphic encryption of PQZ balances,
- the proof systems of PQZ ops 1–7,
- the anonymity pool (ops 8–14).

For each part the note gives the requirements, the chosen scheme with its figures, and the alternatives with the reason
each was not chosen. It gathers facts from earlier notes and the component docs. Nothing in it is newly measured, and it
decides nothing. Where a source does not say why an alternative was not chosen, the note says "no recorded reason".

**Status of this note**

- Research only. The normative rules are the ids linked; on any difference they win.
- Scope: PQZ only for parts 2–4. Zether ≠ PQZ; classical Zether appears only as a one-line contrast.
- Every implementation named here (the UA verifiers, `pqz-core`'s `pqzl` and `pqzh`, the pool relations and hash) is
  **UNAUDITED**. No source read for this note records an AI audit round covering them at their current commit
  ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)).

**Evidence tags** (used for every figure that has one)

| Tag | Meaning |
|---|---|
| **[measured]** | a figure this repository measured (run or note named) |
| **[estimate]** | a figure computed from a model |
| **[inference]** | a conclusion drawn in the source |
| **[published]** | a figure published by others (source named in the cited note) |
| **[computed]** | a figure computed from a stated formula |
| no tag | a parameter, a size or a rule, or a figure whose source does not say how it was obtained |

## In short: what was chosen and why

1. **Signatures.** Six post-quantum UA kinds: ML-DSA-44 / -65 / -87, Falcon-512 / -1024 and SLH-DSA-SHA2-128s. ML-DSA is
   the FIPS 204 standard that the precompile drafts and the NEAR and Soroban host functions target. Falcon is the
   smallest in bytes. SLH-DSA is the hash-based backup if lattice assumptions fall. Each kind has to verify within one
   transaction.
2. **Homomorphic encryption.** MLWE-BFV-add, our own code, default set `n2304-kmax4096`. It adds credits without
   decrypting, keeps balances exact, and BFV is "the simplest to prove" because its decryption relation has independent
   bounds on `M` and `e`.
3. **Proofs for ops 1–7.** `pqzl` (LNP22 through a fork of LaZer) for every on-chain form. `pqzh` (Ligero over `F_q`,
   proven regime) as the second `proofSystemId`, so soundness does not rest on lattices alone.
4. **Anonymity, ops 8–14.** A note-tree pool modelled on Privacy Pools, proved with `pqzh` and hashed with a
   Poseidon2-type permutation over `F_q`. Ligero proven meets every requirement of §4.2 (post-quantum, zero knowledge, proven
   128-bit soundness, proof of at most about 256 KB, a mobile prover, the same `q`). With today's
   tree insert in Solidity, ops 9 (WITHDRAW-COMMIT) and 10 do not fit 2^24 gas (§4.3, §4.4). With the tree hash in the
   precompile, specified and not built, op 9 is estimated to fit; op 10 with the default matrix is undecided (§4.3).

## Glossary

| Term | Meaning in this note |
|---|---|
| UA | Universal Account. Each key of an account has a *kind* (a signature scheme with an id such as `0x0130`). |
| PQ | post-quantum: believed safe against quantum computers. |
| PQZ | SCaaS's post-quantum confidential token. Not Zether, which is classical (not post-quantum). |
| MLWE, MSIS, SIS | lattice problems. MLWE (module learning with errors) is what encryption and zero knowledge rest on. MSIS / SIS (short integer solution) is what signature and proof soundness rest on. |
| β, core-SVP | β is the block size of the best known lattice attack; core-SVP turns it into a cost. A larger β is harder to attack. "β ≥ 450" is the floor of the design (as hard as Kyber-512). |
| hints | extra partial information about the secret that an attacker may get. Security figures are also given "with 80 hints"; DDGR20 and "dual hybrid" are two ways to estimate the attack. |
| precompile | a verifier built into the chain host, priced in gas. Used only where a probe proves it exists. |
| 2^24, EIP-7825 | the limit on one transaction's regular gas: 16,777,216. "Over 2^24" means the transaction cannot run on chain. State gas does not count here; it counts against the block's limit. |
| regular gas, state gas | EIP-8037 splits cost into regular gas and state gas. Storing data in contract state costs state gas (≈ 1,530 gas per byte). |
| calldata floor | the minimum gas a transaction pays for its calldata bytes, before any code runs. |
| p99 | the time within which 99 % of the measured calls finished. |
| SSTORE2 | storing data as the code of a small contract, so it can be read back cheaply. |
| expanded-key cache | the registry's stored, expanded form of an ML-DSA public key, which it derives itself from the FIPS 204 key and keeps in SSTORE2 parts. |
| `proofSystemId` | the id of a proof system and its relation; any change to a transcript or relation means a new one. |
| proven / conjectured regime | proven: the soundness bound is a theorem. Conjectured: it rests on an unproven conjecture. |
| ring block | one of the ring-arithmetic sums that the pool verifier computes (§4.4). |
| levers A, B, C, F | speed-ups of the pool verify named in §4.4: A = LTO build, B = pool circuit cache, C = faster combination of the ring blocks, F = parameter levers. |
| Fiat–Shamir round | one round of the transformation that makes a proof non-interactive. |
| note, nullifier | a pool note is a coin in the Merkle tree. A nullifier marks it as spent. |
| `F_q` | the field of integers modulo the set's prime `q`, the same `q` as the PQZ ciphertexts. |
| KAT | known-answer test (a published test vector). |

Main sources: [2026-12-02-pqz-crypto-inventory.md](2026-12-02-pqz-crypto-inventory.md) (the inventory),
[pq-signatures-per-family.md](pq-signatures-per-family.md), [mldsa87-evm-gas.md](mldsa87-evm-gas.md),
[pq-eips-vs-scaas.md](pq-eips-vs-scaas.md), [2026-12-02-naest-faest.md](2026-12-02-naest-faest.md),
[pq-fhe.md](pq-fhe.md), [pqz-parameters-e-s0.md](pqz-parameters-e-s0.md), [pqz-n-study.md](pqz-n-study.md),
[pqz-proof-alternatives.md](pqz-proof-alternatives.md), [pqzh-backend-comparison.md](pqzh-backend-comparison.md),
[2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md), [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md);
the rules in [accounts.md](../contracts/accounts.md) and [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md).

## Summary

| Part | Chosen | Main alternatives not chosen |
|---|---|---|
| 1. Signatures | ML-DSA-44 / -65 / -87 (FIPS 204), Falcon-512 / -1024 (round-3 v1.2), SLH-DSA-SHA2-128s (FIPS 205); a precompile where one is probed, else pure Solidity (ML-DSA on an expanded-key cache) | FAEST / NAEST, SPHINCS- and leanSPHINCS, stateful hash-based keys, multi-transaction verification |
| 2. Homomorphic encryption | MLWE-BFV-add: additive-only module-LWE with BFV-style encoding, our own code; default set `n2304-kmax4096` | BGV, CKKS, TFHE / FHEW, full BFV stacks, ML-KEM as-is, Paillier, commitments |
| 3. Proofs, ops 1–7 | `pqzl` (LNP22 through a fork of LaZer) for every on-chain form; `pqzh` (Ligero over `F_q`, proven regime) as the second `proofSystemId` | FRI STARK, ZK WHIR, Ligero conjectured, LaBRADOR / Greyhound, RingCT proofs, MPC- and VOLE-in-the-head, pairing SNARKs |
| 4. Anonymity, ops 8–14 | a note-tree pool modelled on Privacy Pools, `pqzh` (Ligero proven) for every pool relation, a Poseidon2-type hash over `F_q` | LNP22 for membership, FRI STARK, ZK WHIR, SMILE, ring signatures, Keccak or an SIS hash in the circuit |

## 1. Signatures (the UA kinds)

**In short.** The UA kinds sign with six post-quantum schemes. ML-DSA is the FIPS 204 standard that the precompile
drafts target. Falcon is the smallest in bytes. SLH-DSA is the hash-based backup. Every check must fit one transaction.

### 1.1 Requirements

From [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023) and the owner rulings it records:

1. Post-quantum, and standardised or pinned by vectors (FIPS 204, FIPS 205; Falcon round-3 v1.2 until FIPS 206 is final).
2. Every check, the registration proof of possession included, completes **in one transaction** within the chain's
   `UA_VERIFY_BUDGET = min(12,000,000, ⌊0.7 × per-transaction cap⌋)` (12 M on EIP-7825 chains, 10.5 M on Hedera).
3. A kind's measured cap is at most **75 %** of that budget (owner 2026-11-15; 66 % before). Otherwise the kind is
   disabled on that chain, never "registrable but unusable".
4. A precompile is used only where a probe proves it, never by an assumed address. Everywhere else there is a software
   path ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md), maximal support).
5. One message form that the drafted precompiles verify unchanged: `pq_msg = keccak256(TAG(kind) ‖ ua_msg)`, 32 bytes,
   empty FIPS 204 / 205 context (owner 2026-10-11).
6. A backup that does not rest on lattices, in case lattice assumptions fall.

### 1.2 Chosen

Six PQ kinds ([accounts.md §1.6](../contracts/accounts.md#kinds); sizes from the inventory §4, gas from CTR-UA-0023,
[CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039), [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040)). The verify
gas figures are [measured]; the caps are set values.

| No. | Kind | Scheme, assumption | pk / sig | Verify gas, pure Solidity | Cap without a precompile |
|---|---|---|---|---|---|
| `0x0130` | `mldsa44` | ML-DSA-44 (FIPS 204), MLWE + MSIS | 1,312 / 2,420 B | 4.1 M cached; 11.63 M on the FIPS key | 4,250,000 |
| `0x0131` | `mldsa65` | ML-DSA-65 (FIPS 204) | 1,952 / 3,309 B | 5.8 M cached; 19.30 M on the FIPS key (note a) | 5,950,000 |
| `0x0134` | `mldsa87` | ML-DSA-87 (FIPS 204, level V) | 2,592 / 4,627 B | 8.64 M cached; 32.55 M on the FIPS key | 8,850,000 (note b) |
| `0x0132` | `fndsa512` | Falcon-512 v1.2 (note c); SIS over NTRU lattices | 897 / 666 B (padded) | 2.3 M | 2,500,000 |
| `0x0135` | `fndsa1024` | Falcon-1024 v1.2 (level V) | 1,793 / 1,280 B (padded) | 4.73 M; 4.93 M at the largest NIST KAT | 5,250,000 (note d) |
| `0x0133` | `slhdsa128s` | SLH-DSA-SHA2-128s (FIPS 205), hash functions only | 32 / 7,856 B | 0.79 M valid, 1.32 M worst case | 1,400,000 |

Notes to the table:

- "Cached" is the cost on the cached expanded key; "FIPS key" is the cost on the FIPS 204 key.
- **a.** 19.30 M is over 2^24.
- **b.** 8,850,000 is 73.75 % of 12 M. The kind is off on Hedera by the 75 % rule.
- **c.** EIP-8052 SHAKE256 hash-to-point.
- **d.** Provisional until T-GAS.

**Paths**

- ML-DSA verifies through the chain's EIP-8355-layout precompile where the probe passes. On the SCaaS testnet:
  `MLDSA44` / `MLDSA65` cost 59,000 / 100,000 gas + 6 per message word. `verify` through the wrapper costs ≈ 175 k / 236 k
  [measured, `estimateGas`], CTR-UA-0023.
- Otherwise ML-DSA verifies through the registry's expanded-key cache: 1 / 2 / 3 SSTORE2 parts for 44 / 65 / 87. Each
  part is derived on chain from the stored `pk` (CTR-UA-0023 Change 2026-11-15).
- For `mldsa87` the three part transactions cost 9.19 / 9.19 / 9.68 M regular and 33.2 / 33.2 / 34.8 M state gas
  [measured, CTR-UA-0039].

**Why these**

- ML-DSA is the FIPS 204 standard that the precompile drafts (EIP-8051, EIP-8355) and the NEAR and Soroban host
  functions target.
- Falcon is the smallest in bytes (the cheapest calldata, [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md) §4) and matches
  EIP-8052.
- SLH-DSA is "the hash-based backup if lattice assumptions fall, in line with the Ethereum Foundation's hash-based
  direction" (CTR-UA-0023).
- ML-DSA-87 and Falcon-1024 add NIST level V (owner 2026-11-04).

**Per family** ([pq-signatures-per-family.md](pq-signatures-per-family.md) Summary, read 2026-10-29; these facts move
fast)

- NEAR's host function `ml_dsa_verify` fits `mldsa65` exactly.
- Soroban's CAP-0087 `verify_sig_ml_dsa_{44,65,87}` fits the ML-DSA kinds (BUILT for `mldsa87` on Soroban, CTR-UA-0039).
- Algorand's `falcon_verify` takes only deterministic Falcon-1024 today.
- The other families verify in their own software path or wait for their proposals.

**Classical kinds** (ECDSA, Ed25519, BLS, Schnorr, MuSig2, FROST; inventory §4) stay for existing keys and devices. An
`msig` is post-quantum only if its PQ members alone can reach the threshold.

### 1.3 Alternatives not chosen

| Id | Alternative | Figures | Source |
|---|---|---|---|
| 1-a | FAEST-128f (NIST additional-signatures round 3) | pk 32 B, sig 5,170 B, verify 0.239 ms [published, spec v3.0]; ≈ 105–200 M gas in Solidity [estimate] | `2026-12-02-naest-faest.md` §1 |
| 1-b | NAEST (nested FAEST) | ≈ 7,210 B and ≈ 8,570 B signatures [published, the authors' estimates] | same note |
| 1-c | SPHINCS- (Keccak, non-FIPS) | 3,704–6,512 B; 94–276 k gas in Solidity [published, ethresear.ch] | `pq-eips-vs-scaas.md` §4, §7 Q4 |
| 1-d | leanSPHINCS through EIP-8288 aggregation | 30,000 gas and 96 B per dependency, signature never on chain [published] | `pq-eips-vs-scaas.md` §4, §1, §8 |
| 1-e | Stateful hash-based keys (XMSS / WOTS, leanXMSS) | — | `pq-eips-vs-scaas.md` §7 Q4, §8 |
| 1-f | Deterministic Falcon-1024 for Algorand (`fndsa1024-det`) | pk 1,793 B, sig ≤ 1,423 B, opcode cost 1,700 [published]; AVM v14 (unreleased, `vFuture` only) adds deterministic Falcon-512: pk 897 B, sig ≤ 713 B, cost 850 [published] | `pq-signatures-per-family.md` (table, §AVM v14, scheme / encoding) |
| 1-g | ML-DSA with `ctx = kind tag` | — | `pq-eips-vs-scaas.md` §7 Q1 |
| 1-h | ML-DSA key data as EIP-8051's expanded key, supplied by the caller | 20,512 B per ML-DSA-44 key [published, EIP-8051] | CTR-UA-0023 |
| 1-i | ML-DSA verified on the FIPS 204 key in Solidity | 19.30 M (65), 32.55 M (87) [measured] | CTR-UA-0023 Change, MD-2 |
| 1-j | Multi-transaction or chunked verification | — | CTR-UA-0040, closing paragraph |
| 1-k | `PQ_COMMITMENT` ("verify off chain") | — | CTR-UA-0023 |

Why each was not chosen:

- **1-a FAEST-128f.** It is 6–12× EIP-7825's 2^24 and 12–22× the 9.0 M per-kind cap. No cache can move the per-signature
  work. The note recommends no kind now (research only).
- **1-b NAEST.** Nothing is benchmarked and there is no security proof yet (same note).
- **1-c SPHINCS-.** No recorded reason. The owner's 2026-10-11 ruling took the FIPS 205 `slhdsa128s` as the hash-based
  kind (`pq-eips-vs-scaas.md` §7 Q4).
- **1-d leanSPHINCS.** It is a draft that needs EIP-8141 frames. The note's stance is "watch" (§1, §8).
- **1-e Stateful hash-based keys.** They need a leaf-state discipline (EIP-8310) that SCaaS clients do not have. The
  note says: "do not add a stateful hash-based kind without a leaf-state store" (§7 Q4, §8).
- **1-f `fndsa1024-det`.** No recorded reason. The note lists it as a new kind that would fit Algorand today; nothing
  is decided. What the source adds: Algorand's `falcon_verify` accepts only signatures with the fixed deterministic salt
  and the header bit set, so a standard randomized round-3 / FIPS 206 Falcon signature is refused. The source's own
  inference (marked "mine, not in a source"): a deterministic Falcon-512 signature is a valid standard Falcon-512
  signature with a known salt, so it can be re-encoded to the 666 B padded EIP-8052 form without the secret key, and
  one signer output could feed both Algorand (v14) and EVM [inference].
- **1-g ML-DSA with `ctx = kind tag`.** An empty-context verifier such as EIP-8355 could not check it. The owner chose
  the empty context with the tag in the message (2026-10-11).
- **1-h EIP-8051's expanded key from the caller.** The registry stores the FIPS 204 `pk`. The expanded key is only a
  cache it derives itself, "never one from a caller" (owner 2026-10-12).
- **1-i ML-DSA on the FIPS 204 key in Solidity.** It is over 2^24, which Nethermind applies to `eth_call` too. It is
  never a registry path.
- **1-j Multi-transaction or chunked verification.** Rejected: resumable state is a new replay and griefing surface and
  a second audit target.
- **1-k `PQ_COMMITMENT`.** Retired.

## 2. Homomorphic encryption (PQZ balances)

**In short.** PQZ encrypts balances with MLWE-BFV-add, our own additive-only code. Credits are added without
decrypting, balances stay exact, each user holds their own key, and BFV is "the simplest to prove".

### 2.1 Requirements

From [pq-zero-knowledge.md §3](../contracts/pq-zero-knowledge.md#constraints) and [pq-fhe.md](pq-fhe.md) §10:

1. Post-quantum.
2. Exact integers: a balance is conserved, never approximate.
3. `Enc`, `Add` (credits added without decrypting) and a decryption **relation** a prover can show in zero knowledge.
   No ciphertext multiplication, rotation or bootstrapping.
4. Each user holds their own key: no network key, no threshold key-management quorum.
5. Never a decryption oracle ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)): an accepted state never fails to
   decrypt, so there is no failure oracle.
6. The ciphertext stays in contract state, so its size is state gas (EIP-8037, ≈ 1,530 gas per byte).
7. The same ring as the proof system, so the proof works on the ciphertext directly.
8. Every lattice instance at least as hard as Kyber-512 under core-SVP classical and quantum (β ≥ 450).

### 2.2 Chosen

**MLWE-BFV-add** ([CTR-PQZ-0002](../contracts/pq-zero-knowledge.md#CTR-PQZ-0002)): additive-only module-LWE with
BFV-style encoding (`v − u·s = Δ·M + e`), implemented in `pqz-core`, not taken from an FHE library.

- BFV is "the simplest to prove" because the decryption relation has independent bounds on `M` and `e`.
- A transfer adds a credit to the receiver's ciphertext and re-encrypts the sender's new balance fresh.
- The plaintext is a 64-bit value as 16 base-16 digits.

Default set **`n2304-kmax4096`** (our chains; inventory §1, `pqz-core/params/sets/n2304-kmax4096/SET.md`):

| Figure | Value | Source |
|---|---|---|
| Ring, rank | `Z_q[X]/(X^64 + 1)`, `k = 36` (LWE dimension 2,304) | inventory §1 |
| Modulus | `q` = 61,275,424,977,257 ≈ 2^45.80, prime, `q ≡ 9 mod 16` (LNP22's challenge invertibility) | `pqz-n-study.md` |
| Scale, noise | `Δ = ⌊q / 2^18⌋`; secrets CBD(1), errors CBD(20); `K_MAX` = 4,096 credits between refreshes | inventory §1 |
| Security, encryption without hints | β 496 | inventory §1 |
| Security, 80 hints (DDGR20 / dual hybrid) | 468.5 / 458.5, no exception needed [measured] | `pqz-n-study.md` finding 3 |
| `pk`, ciphertext | 18,432 B, 18,560 B (stored packed 13,340 B) [measured] | SET.md, `2026-11-28-pqz-anonymity.md` §3 |
| Total shielded supply | `maxShielded ≤ 2^62` units | [CTR-PQZ-0017](../contracts/pq-zero-knowledge.md#CTR-PQZ-0017), inventory §5 |

Noise bounds are worst-case over proven witness norms, so decryption of an accepted state cannot fail
([CTR-PQZ-0003](../contracts/pq-zero-knowledge.md#CTR-PQZ-0003)).

The other sets exist for customer chains: `n2560-kmax16384` and `n2816-kmax65536` (PQZL only). `n2048-kmax1024` is the
frozen first set, not recommended.

### 2.3 Alternatives not chosen

| Id | Alternative | Figures | Source |
|---|---|---|---|
| 2-a | BGV (RLWE, LSB encoding `m + t·e`) | — | pq-zero-knowledge.md §3 |
| 2-b | CKKS | ≈ 110 KB per ciphertext at N = 2^12, ≈ 170 M state gas [estimate] | `pq-fhe.md` §10.1 |
| 2-c | TFHE / FHEW (tfhe-rs, fhEVM) | tens of KB per `euint64` [estimate]; bootstrapping ≈ 10–12 ms on a 192-core CPU [published, Zama] | `pq-fhe.md` §10.2, §6; pq-zero-knowledge.md §3 |
| 2-d | A full BFV / BGV stack (OpenFHE, SEAL, Lattigo, fhe.rs) | hundreds of KB and up [estimate] | `pq-fhe.md` §10.2; CTR-PQZ-0002; ePrint 2024/127 |
| 2-e | ML-KEM (FIPS 203) as-is | `q` = 3,329 | pq-zero-knowledge.md §3 |
| 2-f | Paillier | ≈ 512 B at a 2,048-bit modulus [estimate] | `pq-fhe.md` §10.2 |
| 2-g | Class groups (Castagnos–Laguillaumie) | a few hundred B [estimate] | `pq-fhe.md` §10.2 |
| 2-h | Homomorphic commitments (lattice BDLOP / Ajtai) | small | `pq-fhe.md` §10.2 |
| 2-i | Exponential ElGamal (classical Zether, one-line contrast) | ≈ 64 B | `pq-fhe.md` §10.2; pq-zero-knowledge.md §3 |

Why each was not chosen:

- **2-a BGV.** It is equivalent for additions. Its relation couples `m` and `e` through `t`, which makes the norm
  argument and the integer-carry relation less direct. No gain.
- **2-b CKKS.** It is approximate, so it breaks conservation. Published approximate decryptions leak the key
  (Li–Micciancio 2021), against ARCH-POS-0013.
- **2-c TFHE / FHEW.** Balances sit under one network key held by a threshold quorum, not the owner's key. Zama's input
  proof is pairing-based, so not PQ-sound. Commercial use needs Zama's patent licence.
- **2-d Full BFV / BGV stack.** It brings relinearisation keys and decryption-failure probabilities that PQZ must not
  have (CTR-PQZ-0002). Exact schemes with failures allow key recovery (ePrint 2024/127). PQZ needs about 200 lines of
  K-PKE-style code.
- **2-e ML-KEM as-is.** The FO re-encryption check destroys the homomorphism. `q` leaves no headroom for additions (its
  inner K-PKE is the base scheme with a larger modulus).
- **2-f Paillier.** Not post-quantum. No gain over Zether.
- **2-g Class groups.** Not post-quantum. No need here.
- **2-h Homomorphic commitments.** A commitment does not decrypt: the receiver would need the amount out of band, and
  "never lose ciphertext" still needs the ciphertext. It is a building block of proofs, not a replacement.
- **2-i Exponential ElGamal.** Not post-quantum. A quantum computer decrypts recorded balances, which is why PQZ exists.

**Parameter sets that were not made the default** ([pqz-n-study.md](pqz-n-study.md),
[pq-zero-knowledge.md §4.1](../contracts/pq-zero-knowledge.md#parameters)):

| Id | Set or cell | Figures | Source |
|---|---|---|---|
| 2-j | `n2048-kmax1024` (`q = 2^42 − 215`, k = 32) | op 7's shared randomness under 64 hints: DDGR20 β 451.92, dual hybrid 443.92 / 444.92 [estimate] | CTR-PQZ-0003 |
| 2-k | `n2560-kmax16384` (`q = 2^50 − 42,310,535`) | `n2304-kmax4096` has 10 % smaller keys, ciphertexts and state [measured] | `pqz-n-study.md` finding 3 |
| 2-l | n = 2304 / `K_MAX` 8,192; n = 2176 / 4,096 | 441.9 and 432.6 at 80 hints [measured] | `pqz-n-study.md` |
| 2-m | n = 2432 / `K_MAX` 16,384 | DDGR20 450.5, dual hybrid 442.5 [measured / estimate] | `pqz-n-study.md` |
| 2-n | Bare-budget primes (margin 1.2–1.4×) | +8 to +14 β [measured] | `pqz-n-study.md` |

Why each was not the default:

- **2-j** It needs an owner-accepted exception. It is documented as not recommended (owner 2026-10-25).
- **2-k** A larger credit cap at a larger cost. Customer chains only.
- **2-l** They need new exceptions below the 446.0 precedent.
- **2-m** It fails the dual-hybrid view and saves only 5 %.
- **2-n** Not recommended: the design keeps a 4× margin (the v1 ℓ2 bug once took it to 1.12×).

A direction kept, not built: compressing PQZ ciphertexts Kyber-style (a study of 5–10 agent-days; a new relation and
`proofSystemId`) [estimate, `pq-fhe.md` §10.3].

## 3. Proofs for PQZ ops 1–7 (`pqzl` and `pqzh`)

**In short.** `pqzl` (LNP22 through `pqz-core`, a fork of LaZer) proves every on-chain form. `pqzh` (Ligero over `F_q`,
proven regime) is the second `proofSystemId` for the same relations, so soundness does not rest on lattices alone.

### 3.1 Requirements

From [pqz-proof-alternatives.md](pqz-proof-alternatives.md) §3, [pqzh-backend-comparison.md](pqzh-backend-comparison.md)
§4 and [CTR-PQZ-0009](../contracts/pq-zero-knowledge.md#CTR-PQZ-0009):

1. Post-quantum; zero knowledge (owner 2026-10-13).
2. Publicly verifiable on chain, by the PQZ precompile ([CTR-PQZ-0010](../contracts/pq-zero-knowledge.md#CTR-PQZ-0010));
   no designated verifier.
3. Verify ≤ 60 ms p99 on the chain host, also bounding wasm32 (50 ms until owner 2026-10-14).
4. Proof within `MAX_PROOF`: 98,304 B for PQZL; 327,680 B for PQZH; the whole transaction within 2^24.
5. A prover in the browser and on mobile.
6. Proves the lattice relations over the ciphertexts directly (`As = t mod q`, exact ℓ2 norms, binary digits, carries).
7. Portable and deterministic: no AVX-512, no floating point, no GMP / MPFR, no `abort` in the node (CTR-PQZ-0009).
8. Every Fiat–Shamir round 128-bit sound on its own ([pqz-parameters-e-s0.md](pqz-parameters-e-s0.md) §6).

### 3.2 Chosen

**`pqzl`: LNP22 ("Lantern", ePrint 2022/284) through `pqz-core`, a fork of LaZer.**

- Its arithmetic layers are rewritten: integer-only constant-time C99, our own NTT, an integer sampler, fixed-point
  rejection, a caller arena, error returns (CTR-PQZ-0009).
- Soundness rests on MSIS, zero knowledge on MLWE.
- Why LNP22 (pq-zero-knowledge.md §3, "Chosen"): our relations are linear with exact norms, and the witness is about 8 k
  short coefficients.
- Published sizes of LNP22 itself: a reference statement of about 14 KB (LaZer abstract); an MLWE-secret proof of about
  29 KB in the TU Graz Sage implementation, which takes about 35 s; the C code takes fractions of a second (Lether)
  [published, pq-zero-knowledge.md §3].
- Prior art: Lether (ePrint 2026/076, ACM CCS 2026) is a lattice account-model protocol of the same family, with LNP22
  through LaZer and moduli ≤ 60 bits. About 68 KB per transaction, of which about 51 KB proof; refresh overhead about
  1.3 % amortized [published; only the abstract was available to the source, which says the full text is reconciled
  with these parameters before they freeze]. PQZ is the same family without anonymity, "which is why its proof should
  be smaller" [inference, same source].
- One implementation serves the prover, the client verifier and the precompile.
- There is a specialised verifier (SV) per relation, in C and Rust.

**`pqzh`: Ligero over `F_q`, proven regime** ([CTR-PQZ-0044](../contracts/pq-zero-knowledge.md#CTR-PQZ-0044)).

- It is the second `proofSystemId` for the same relations (owner 2026-10-13: "two configuration values of one PQZ"), so
  soundness does not rest on lattices alone.
- A PQZH value token is offered only at `n2048-kmax1024` (`PqzSet.PQZH_VALUE`; `init` refuses PQZH elsewhere).
- At `n2304-kmax4096` and `n2560-kmax16384` every PQZH debit is over 2^24 (17.6–22.0 M and 21.0–21.5 M regular
  [measured], pq-zero-knowledge.md, unsupported combinations).

**Which relation uses which** (pq-zero-knowledge.md §8.1, proof systems and op table):

| Op | Form | Relation | `PQZL_ID` | `PQZL_SPLIT_ID` (note e) | `PQZH_ID` |
|---|---|---|---|---|---|
| 1 | TRANSFER | `R_TX` / `R_TX0` (auditor on / off) | yes | `R_TXS` / `R_TXS0` | yes |
| 2 | BURN, REFRESH | `R_BURN` | yes | yes | yes |
| 3 | REGISTER | `R_REG` | yes | no | yes |
| 4 | DISCLOSE-SENDER | `R_DS` | yes | yes | yes |
| 5 | DISCLOSE-RECEIVER, -AUDITOR | `R_DR` | yes | no | yes |
| 6 | SELFTEST | none (no statement, no proof) | — | — | — |
| 7 | TRANSFER-MULTI | `R_TXM`, M legs | M ∈ {1, 2, 4, 8} | no | M ∈ {1, 2, 4} |
| 8–14 | the pool | part 4 | no | no | yes (pool relations) |

- **e.** `PQZL_SPLIT_ID` is for `OFFCHAIN` tokens, never the precompile.

**Figures**

| Figure | Value | Source |
|---|---|---|
| PQZL proof, `n2304-kmax4096`, PQZL v7 vectors | TRANSFER 46,698 B, BURN 45,838, REGISTER 30,386, DISCLOSE 30,811–31,562, op 7 M = 8 80,321 (17,983 B under `MAX_PROOF`) [measured] | SET.md (one honest proof each, a point measurement) |
| PQZL prove, `R_TX` | 965 ms native C, 529 ms Rust; 1,304 ms wasm32 [measured] | `pqz-core/README.md` §5.1 (runs `tx0c`, 2026-10-14, before the parameter sets) |
| PQZL SV verify p99, `R_TX` | 8.73 ms portable, 5.40 ms x86-64-v3, 14.76 ms wasm32 [measured] | same |
| PQZL regular / state gas, op 1 `R_TX` with auditor, `n2304-kmax4096` | 9.17 M / 21.44 M; burn 6.85 M; register 4.56 M [measured] | pq-zero-knowledge.md gas table (`runs/2026-10-26-t8d2b-gas-<set>.txt`) |
| PQZL security, proof MSIS / hiding MLWE, `n2304-kmax4096` | β 463–472 / uSVP 472, dual hybrid 465 / 466 [measured] | SET.md (`e-s1.txt`) |
| PQZH proof, `R_TX` (proven preset, 2026-10-14) | 231,000–235,470 B [measured] | `pqzh-backend-comparison.md` §2 |
| PQZH prove / verify p99, `R_TX` | 0.65 s, 43 MB / 10.8 ms native, 18.7 ms wasm32 [measured] | same |
| PQZH aggregate soundness, `n2304-kmax4096` | 127.40 bits (t = 120 with 16 grinding bits) | CTR-PQZ-0044 |

Every built PQZL form fits 2^24 at every set with an ML-DSA-65 (precompile) or ECDSA envelope and a single-key holder
[measured, pq-zero-knowledge.md gas findings]. Op 7 M = 8 with the auditor needs a block limit of at least its regular
plus state gas (79.0–79.7 M at `n2304-kmax4096`).

### 3.3 Alternatives not chosen

| Id | Alternative | Figures | Source |
|---|---|---|---|
| 3-a | LaZer upstream, linked as is | — | pq-zero-knowledge.md §3, "Why LaZer" |
| 3-b | Generic LaZer verifier | 6.6 s upstream, 7–11 s fork [measured]; ≈ 790 M gas equivalent [estimate] | `pqz-proof-alternatives.md` §6 |
| 3-c | FRI + ZK STARK, Goldilocks⁵ | 340,431–622,448 B; prove 20 s, 2.82 GB; verify p99 15.5–19.1 ms [measured] | `pqzh-backend-comparison.md` §2 |
| 3-d | ZK WHIR, Goldilocks⁵ | 1,948,901 B; prove 43 s, 2.42 GB; verify p99 46.5 ms [measured] | same |
| 3-e | Ligero, conjectured regime | 92,072 B; verify p99 3.5 ms [measured] | same |
| 3-f | Ligero, Johnson-bound preset | 257,592 B; verify p99 12.2 ms [measured] | same |
| 3-g | LaBRADOR / Greyhound | LaBRADOR ≈ 58 KB at 2^20 R1CS constraints, ≈ 50 KB floor; Greyhound 53 KB at degree 2^30 [published] | pq-zero-knowledge.md §3 |
| 3-h | MatRiCT / MatRiCT+ / SMILE (lattice RingCT) | SMILE ≈ 30 KB for 2-in / 2-out with 2^15 anonymity [published] | `pqz-proof-alternatives.md` §3 |
| 3-i | LNS20 integer relations | — | pq-zero-knowledge.md §3 |
| 3-j | Other hash-based IOPs (Aurora, Fractal, Brakedown / Orion, Binius) | — | `pqzh-design.md` (Binius); `pqz-proof-alternatives.md` §3 |
| 3-k | MPC-in-the-head, VOLE-in-the-head (ZKBoo, KKW, Limbo, FAEST-style) | MB-class proofs for `R_TX` [inference] | `pqz-proof-alternatives.md` §3 |
| 3-l | Designated-verifier VOLE ZK (Wolverine, QuickSilver, Mac'n'Cheese) | — | `pqz-proof-alternatives.md` §3 |
| 3-m | Pairing SNARK around a PQ statement (Groth16, PLONK) | small proofs, cheap on chain | `pqz-proof-alternatives.md` §3 |
| 3-n | Lattice SNARKs with a preprocessed CRS | — | `pqz-proof-alternatives.md` §3 |

Why each was not chosen:

- **3-a LaZer upstream.** It needs AVX-512 (the SCaaS testnet host, phones and wasm have none), GMP and MPFR (LGPL; not
  constant-time, not bit-exact), `double` sampling, Intel HEXL, and `abort` on error. So it is forked, not linked.
- **3-b Generic LaZer verifier.** The seconds are LaZer's generic quadratic-form machinery. It is replaced by the
  specialised verifier (≈ 9 ms portable C).
- **3-c FRI + ZK STARK.** The proof is over 256 KB. The prover is too heavy for browser and mobile. The calldata floor
  alone is ≈ 21.4 M gas. A further obstacle named in `pqz-proof-alternatives.md` §2: STARK libraries work over small
  fields (Goldilocks 2^64 − 2^32 + 1, BabyBear 2^31 − 2^27 + 1), while PQZ needs arithmetic mod `q` (written for
  `q = 2^42 − 215`, the earlier set), which has to be emulated with limbs and range checks, so the circuit grows several
  times [inference].
- **3-d ZK WHIR.** Largest and slowest. Re-examined at the owner's request and still behind Ligero proven on every axis
  but native verify; "build no more ZK WHIR".
- **3-e Ligero, conjectured regime.** Its soundness rests on the up-to-capacity conjecture, disproved in general
  (Crites–Stewart, ePrint 2025/2046). Reference only (owner 2026-10-14).
- **3-f Ligero, Johnson-bound preset.** Larger than the proven preset, and relies on a property not verified for this
  setting. Reference only.
- **3-g LaBRADOR / Greyhound.** The floor gives nothing for small statements. LaBRADOR is not zero knowledge in its
  original form. Greyhound is a polynomial commitment needing a SNARK around it. LaBRADOR stays the later
  block-aggregation path.
- **3-h MatRiCT / MatRiCT+ / SMILE.** Built for UTXO ring transactions. PQZ ops 1–7 are account-model without
  anonymity, so the membership part is unused.
- **3-i LNS20.** A technique, not a library: its digit-carry relation is expressed inside LNP22.
- **3-j Other hash-based IOPs.** Binius: no zero knowledge, costly ring products (`pqzh-design.md`). The others: no
  recorded reason beyond being listed as candidates. Their description in `pqz-proof-alternatives.md` §3: Aurora (R1CS,
  polylog proof, verifier linear in the circuit); Fractal (preprocessing, recursion); Brakedown / Orion / Blaze
  (linear-time prover, larger proofs). The source's first judgement is "candidates beside STARK / Ligero" [inference].
- **3-k MPC- and VOLE-in-the-head.** The proof grows linearly with the circuit. It fits small statements only.
- **3-l Designated-verifier VOLE ZK.** It needs interaction or a designated verifier; a chain cannot be one.
- **3-m Pairing SNARK.** Not post-quantum: soundness is pairing-based (rejected by the spec). Classical Zether uses
  pairing and discrete-log proofs.
- **3-n Lattice SNARKs with a preprocessed CRS.** Research only; no mature implementation.

## 4. Anonymity: the PQZ pool (ops 8–14)

**In short.** The pool keeps notes in a Merkle tree, spent with a nullifier and an association-set proof. Every pool
relation is proved with `pqzh` (Ligero proven), which meets all the requirements of §4.2. The hash is a Poseidon2-type
permutation over `F_q`.

Scope: the PQZ pool only (PQZ ≠ Zether; the Zether pool uses PLONK on BLS12-381 and is classical).

The pool's ops:

- 8 NOTE-IN
- 9 WITHDRAW-COMMIT and WITHDRAW
- 10 WITHDRAW-HIDDEN
- 11 NOTE-OUT
- 12 RAGEQUIT (HID, PUB)
- 13 the self-test (no statement, no proof)
- 14 LINK

### 4.1 The pool model and the hash

**Chosen model:** notes in a Merkle tree, spent with a nullifier and an association-set proof, modelled on Privacy
Pools, as a separate token property chosen at creation. Stealth payments are notes owned by a hash address and
delivered by the hybrid KEM (ML-KEM-1024 + X25519) ([2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §1, §4).

**Chosen hash:** a Poseidon2-type permutation over the set's `F_q`
([2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) §1).

- Width 16, S-box `x^3`, `R_F = 10`, `R_P = 32`.
- An MDS (Cauchy) external layer as the default, and Poseidon2's matrix with `R_F = 14` as a token-creation option.
- Figures at `n2304-kmax4096`: 585 circuit slots per permutation [computed, same §1]; 138,147 gas per permutation and
  5.48–5.55 M per depth-32 insert in Solidity (the option: 89,490 and 3.93–3.99 M) [measured, same §1].
- Its parameters are ours: no outside cryptanalysis of these instances exists, and an external review is a gate before
  `scaas-mainnet` (same §8).

**Native tree hash (research, then specified).** The Solidity insert costs 5.48–5.55 M gas per depth-32 insert (above).
A batched insert as one precompile op was measured as research code
(`pqz-core/research/pool-insert-spike/RESULTS.md`, from branch `pqz-pool-ring-spike` at `a049caed7`; owner-approved
measurement of 2026-12-07, UNAUDITED).

- The op does decode, 32 compressions and encode. Single thread, LTO build, 2,000 calls per batch, load below 6 at each
  batch start (3.50–4.59). n2304 ran 6 batches per row, the other sets 3 [measured].
- Time of one op call at `n2304-kmax4096`, µs: p50 range, p99 range, largest batch p99 (the value priced) [measured]:

| Implementation | Matrix | p50 | p99 | p99 priced |
|---|---|---|---|---|
| `ref` (pqzh-ligero's `pool::compress`, reduces every product) | Cauchy MDS | 278–282 | 383–575 | 575 |
| `ref` | Poseidon2 | 361–380 | 504–718 | 718 |
| `opt` (sums the 16 products of the external matrix in a `u128`, reduces once) | Cauchy MDS | 142–143 | 196–235 | 235 |
| `opt` | Poseidon2 | 173–174 | 237–346 | 346 |

- Price at the calibration's 0.373 M gas per ms [estimate]: `opt` 88,000 (MDS) and 130,000 (Poseidon2) at p99; `ref`
  215,000 and 268,000. `opt` equals `ref` on every op call of the vectors (2 × 1,013 inserts × 2 modes).
- The owner then ruled on 2026-12-07 that the PQZ precompile gains op 15 `OP_POOL_MERKLE_HASH` (two modes, `APPEND` and
  `PATH`; the Solidity insert stays as the software path, with byte-identical storage). Status: SPECIFIED, nothing built;
  its prices are set by the calibration (ARCH-POS-0031, Change of 2026-12-07, and PQP-54 in
  `docs/superpowers/specs/2026-11-30-pqz-anonymity-verify.md`; on branch `pqz-anonymity-build` at `e331a5d29`).
  The same ruling made frontier writes lazy: only the node at the lowest zero bit of the index is written. Measured at
  index 0: 68 → 6 slots, 6,071,040 less state gas and 854,656 less regular gas.
- Not measured: the price of the `PATH` mode (an estimate from the same per-compression time).

Alternatives to the model and the hash:

| Id | Alternative | Figures | Source |
|---|---|---|---|
| 4-a | Ring signatures (direction 2) | ChipmunkRing 20.5–279.7 KB for rings of 2–64 [published] | `2026-11-28-pqz-anonymity.md` |
| 4-b | Stealth notes without the pool | the membership proof adds only ≈ 40 KB / ≈ 2.5 M gas [estimate] | same, §1 |
| 4-c | A pool over ciphertext notes in `pqzl` alone | ≈ 0.7 MB or more of proof [estimate] | same, §6 |
| 4-d | Keccak-256 inside the circuit | ≈ 150 k quadratic constraints per permutation; megabytes per withdraw [estimate] | same, §5 |
| 4-e | SIS (Ajtai) hash mod `q` | depth-32 path 569 rows, 569,064 B, 36.47 M regular gas [measured bytes, computed gas]; ≈ 14 M gas per node in Solidity [estimate] | `2026-11-30-pqz-pool-hash.md` §7.1 |

Why each was not chosen:

- **4-a Ring signatures.** Excluded by the owner: a ring hides only the signer among a small listed set, the verifier is
  linear in the ring, and the amount flow between listed accounts stays visible.
- **4-b Stealth notes without the pool.** Spending without membership names the leaf and links payer to spend. With
  Ligero's fixed overhead a stealth mode without the pool saves little.
- **4-c Pool in `pqzl` alone.** Infeasible: over `MAX_PROOF` 98,304 B. `pqzl` notes work only without membership
  (mode 2B).
- **4-d Keccak-256 in the circuit.** The proof is far too large.
- **4-e SIS hash.** Over 2^24. A precompile op with no software path. Kept as the second choice for the contract side
  only.

### 4.2 Proof system: requirements

A proof system for the pool must meet all of these:

1. Post-quantum.
2. Zero knowledge (owner 2026-10-13).
3. Publicly verifiable on chain, by anyone; no designated verifier.
4. 128-bit soundness that is **proven**, not resting on a conjecture.
5. Proof of at most about 256 KB.
6. A prover that runs on mobile and in a browser (time and memory).
7. Works modulo the same `q` as the PQZ ciphertexts, so no cross-scheme gadget joins the proof to the ciphertext.
8. Proves general arithmetic circuits: the pool proves a Merkle path of depth 32 (a hash inside the circuit).

### 4.3 Chosen: Ligero over `F_q`, proven regime (`pqzh`)

| Figure | Value | Source |
|---|---|---|
| Proof (`R_TX`) | 231,000–235,470 B [measured] | `pqzh-backend-comparison.md` §2 |
| Pool withdraw proof, depth-32 tree, `n2304-kmax4096` | 186,264 B (38 rows) [measured] | `2026-11-28-pqz-anonymity.md` §6 |
| Prove, native | 0.65 s, 43 MB [measured] | `pqzh-backend-comparison.md` §2 |
| Verify p99, native / wasm32 | 10.8 ms / 18.7 ms [measured] | same §2 |
| Mutated proofs accepted | 0 of 4,800 [measured] | same §2 |
| Solidity verifier, no precompile | ≈ 530 M gas for `R_TX`, over 2^24 on every chain [measured] | same §2 |

It meets every requirement in §4.2. The one it misses, verifying in Solidity without the precompile, no candidate meets
in one transaction.

**Pool prover cost** (`pqz-core/nethermind/runs/2026-12-07-pool-prove-cost-n2304.txt`, branch `pqz-anonymity-build` at
`19e25e615`; [measured], UNAUDITED). The figures above are for `R_TX`, measured on 2026-10-14. These are the pool's own,
at `n2304-kmax4096` on 2026-12-07:

- n = 30 proofs per case after one checked proof; fat-LTO release build; wasm32 under Node 26.8.1; 1-minute load at
  each case's start 2.0–3.8 native and 1.7–3.6 wasm32.
- Tree `0c4a83c71` plus uncommitted, unreviewed edits (the wasm32 entry `prove_with_host_randomness`; the virtual-slot
  limit `VIRT` from 2^48 to 2^30, since 2^48 does not compile for wasm32).
- "Peak" is the process's VmHWM natively (the fixture build included) and the instance's linear memory on wasm32.
- Every wasm32 proof of the 18 rows verified natively (18 valid, 0 not valid).

| Row | Matrix | Native proof B | Native p50 / p99 ms | Native peak MiB | wasm32 p50 / p99 ms | wasm32 peak MiB |
|---|---|---|---|---|---|---|
| op 8 NOTE-IN | Mds | 202,952 | 585.2 / 676.3 | 44.4 | 1,714.6 / 1,900.2 | 61.0 |
| op 8 NOTE-IN | P2 | 205,816 | 605.2 / 677.3 | 46.6 | 1,721.7 / 2,092.4 | 63.0 |
| op 9 WITHDRAW | Mds | 185,644 | 443.5 / 496.9 | 41.1 | 1,247.8 / 1,676.1 | 52.3 |
| op 9 WITHDRAW | P2 | 193,000 | 507.9 / 638.5 | 45.9 | 1,379.0 / 1,615.6 | 58.5 |
| op 9 WITHDRAW-COMMIT | Mds | 206,696 | 632.1 / 753.1 | 60.8 | 1,829.7 / 1,972.8 | 76.7 |
| op 9 WITHDRAW-COMMIT | P2 | 219,208 | 747.2 / 819.1 | 70.4 | 2,244.2 / 2,467.1 | 89.6 |
| op 10 WITHDRAW-HIDDEN | Mds | 228,008 | 822.8 / 892.9 | 69.0 | 2,370.8 / 2,537.2 | 90.3 |
| op 10 WITHDRAW-HIDDEN | P2 | 236,104 | 907.5 / 998.5 | 75.1 | 2,607.0 / 2,818.9 | 98.8 |
| op 11 NOTE-OUT | Mds | 202,696 | 571.4 / 649.3 | 45.0 | 1,664.6 / 1,916.5 | 61.0 |
| op 11 NOTE-OUT | P2 | 203,688 | 572.0 / 753.2 | 44.3 | 1,669.7 / 1,829.9 | 61.0 |
| op 12 RAGEQUIT-PUB | Mds | 165,176 | 200.2 / 352.2 | 19.7 | 564.5 / 795.9 | 49.1 |
| op 12 RAGEQUIT-PUB | P2 | 165,400 | 200.1 / 409.1 | 20.2 | 554.3 / 694.1 | 49.3 |
| op 12 RAGEQUIT-HID | Mds | 204,720 | 614.3 / 771.9 | 47.4 | 1,693.9 / 2,293.0 | 63.4 |
| op 12 RAGEQUIT-HID | P2 | 207,688 | 607.0 / 672.2 | 48.9 | 1,772.8 / 1,947.4 | 65.4 |
| op 14 LINK | Mds | 203,272 | 567.3 / 697.5 | 45.1 | 1,646.8 / 1,899.4 | 60.7 |
| op 14 LINK | P2 | 203,048 | 579.4 / 684.4 | 44.7 | 1,660.7 / 1,996.2 | 60.8 |
| op 1 TRANSFER, `pqzl` (comparator) | — | 46,624 | 778.4 / 3,005.0 | 78.5 | 3,390.4 / 15,456.2 | 84.4 |
| op 1 TRANSFER, `pqzh` (comparator) | — | 248,344 | 885.1 / 959.9 | 65.1 | 2,432.1 / 3,441.5 | 70.8 |

- Native: pool rows 200 to 908 ms p50. The dearest is op 10 P2 (908 / 999 ms, 75 MiB).
- wasm32 is 2.7 to 3.0 times native on the pool rows: 554 to 2,607 ms p50, at most 2,819 ms p99.
- `pqzl` Transfer's native p99 (3,005 ms) is its rejection sampling's tail.
- A phone browser: the largest wasm32 peak is 98.8 MiB (op 10 P2), 9.6 % of the about 1 GiB of linear memory a mobile tab
  can be expected to get. Memory is not the limit there. Time is, since a phone's core is slower than this machine's; that
  is not measured.
- wasm32 memory after the fixture, before any proof: 8.8–9.6 MiB on the pool rows.
- A first native attempt stopped when another process took the load to 8.7; its five finished cases are discarded in
  the record.

**Pool verify time** (`pqz-core/nethermind/runs/2026-12-07-pool-verify-timing.txt`, same branch and commit;
[measured], UNAUDITED). The raw output was not kept: the record joins a computed table with the builder's report. It
is not a calibration; no schedule price is set from it.

- Build as for the image (the circuit cache's preload provider, fat LTO), with spike C and the path factoring.
  200 calls per row after 3 warm-up calls; load below 4 before every batch.
- n2304-kmax4096 ran two batches; n2048-kmax1024 and n2560-kmax16384 one batch each, so nothing shows how their p99
  repeats.
- Whole call at `n2304-kmax4096`, ms. p50 is batch 1 and batch 2; p99 is batch 1 and batch 2:

| Op, row | Matrix | p50 | p99 |
|---|---|---|---|
| 8 NOTE-IN | mds | 12.22, 13.62 | 16.68, 17.76 |
| 8 NOTE-IN | p2 | 12.41, 12.37 | 14.52, 15.71 |
| 9 WITHDRAW-COMMIT | mds | 21.84, 21.87 | 25.16, 27.86 |
| 9 WITHDRAW-COMMIT | p2 | 26.09, 26.31 | 30.33, 33.36 |
| 9 WITHDRAW | mds | 13.94, 13.71 | 17.53, 18.22 |
| 9 WITHDRAW | p2 | 15.94, 16.07 | 18.44, 18.40 |
| 10 WITHDRAW-HIDDEN | mds | 20.89, 21.42 | **28.27, 35.55 (undecided)** |
| 10 WITHDRAW-HIDDEN | p2 | 23.48, 23.32 | 26.25, 27.25 |
| 11 NOTE-OUT | mds | 11.95, 12.05 | 14.64, 15.01 |
| 11 NOTE-OUT | p2 | 11.99, 12.01 | 13.59, 15.12 |
| 12 RAGEQUIT-HID | mds | 13.44, 13.33 | 16.25, 16.50 |
| 12 RAGEQUIT-HID | p2 | 13.67, 13.73 | 18.45, 17.82 |
| 12 RAGEQUIT-PUB | mds | 5.92, 5.98 | 7.19, 7.24 |
| 12 RAGEQUIT-PUB | p2 | 6.11, 6.14 | 7.49, 6.89 |
| 14 LINK | mds | 11.73, 11.53 | 15.78, 13.73 |
| 14 LINK | p2 | 11.53, 11.53 | 15.01, 15.09 |

- **Op 10 WITHDRAW-HIDDEN mds at n2304 is undecided.** Its two batches give p99 28.27 ms and 35.55 ms. The disagreement
  is not resolved and the rerun has not been done. The record's entry-gas estimate with the batched insert of the
  native tree hash (not built): at 35.55 ms the entry is 17,710,301 gas, +933,085 over 2^24; at 28.27 ms it is
  16,014,232 (the calldata floor), −762,984 under 2^24 but short of the 1 M margin (+237,016 over 2^24 − 1 M). With
  today's Solidity insert the row is over 2^24 at either p99 (22,920,450 or 20,205,010) [estimate].
- **The other op 9 and op 10 rows at n2304**, same record, each at its larger p99 [estimate]:

| Op, row | Matrix | Entry gas, today's Solidity insert | Entry gas, batched insert (not built) | Batched, against 2^24 |
|---|---|---|---|---|
| 9 WITHDRAW-COMMIT | mds | 19,407,472 | 14,197,323 | fits, 1 M margin kept |
| 9 WITHDRAW-COMMIT | p2 | 20,109,308 | 16,498,183 | fits by 279,033; misses the 1 M margin by 720,967 |
| 9 WITHDRAW | mds | 15,500,456 | 12,190,616 | fits, 1 M margin kept |
| 9 WITHDRAW | p2 | 14,129,428 | 12,606,360 | fits, 1 M margin kept |
| 10 WITHDRAW-HIDDEN | p2 | 18,405,766 | 16,567,192 (the calldata floor) | fits by 210,024; misses the 1 M margin by 789,976 |

- These entry figures use the calldata of `pool-ceilings.json`, before the packed output ciphertext and the counted ABI
  of §4.6.
- Spike C (§4.4) timed op 10 WITHDRAW-HIDDEN earlier the same day at p99 28.1 ms (p2) and 24.6 ms (mds). This later record
  gives 26.25–27.25 ms (p2) and the undecided 28.27 / 35.55 ms (mds). Other rows also differ from the spike's table
  (for example op 9 WITHDRAW-COMMIT p99 25.3 / 21.6 ms there against 30.33–33.36 / 25.16–27.86 ms here, p2 / mds).
  They are different batches and builds, and both are kept; the record gives no reason for the differences.

**Its known cost.**

- Ligero's verifier is linear in the circuit's size.
- The pool circuit is large because it hashes a depth-32 Merkle path inside the proof.
- Before the pool circuit cache, the verifier also rebuilt the circuit on every call. This is the root of the
  2026-12-07 gap between measured verify time and the 2^24 cap
  (`pqz-core/nethermind/runs/2026-12-07-pool-gap-diagnosis.txt` on branch `pqz-anonymity-build`).

### 4.4 Spike C results: the faster ring combination (2026-12-07)

**State measured on 2026-12-07, before later work.** Later the same day the verifier's path factoring and new timings
were committed on branch `pqz-anonymity-build` (`pqz-core/nethermind/runs/2026-12-07-pool-verify-timing.txt`), and a
precompile op for the tree hashes was specified there.

Source: `pqz-core/research/pool-ring-spike/RESULTS.md` (from branch `pqz-pool-ring-spike`).

**Scope and method**

- Research code, UNAUDITED, never linked by a product crate.
- The owner's ruling of 2026-12-07 built B (the pool circuit cache, the circuit kept between calls) and A (LTO)
  elsewhere, and spiked C (a faster combination of the ring blocks) and F (parameter levers) there. Nothing is chosen in
  it.
- Verify times are p99 over 30 calls on a shared host, LTO build, B in force [measured].
- The entry gas is the spike's `gas.py`: calldata and execution from `pool-ceilings.json`, the precompile at
  p99 × 0.373 M gas per ms [estimate].
- The 1 M margin is 2^24 − 1,000,000.

**What C is**

- Today's `comb` sums `rows × cols × kk × 64` products per ring block (5.3 M at n2304 for the `u` block).
- PQZH's own recurrence (`cs::Bld::ring`) does it in `rows × cols × 64`.
- On op 8 the ring part falls from 24.6 ms to 0.45 ms p50 (`RecSkip`) [measured, RESULTS §3].
- Every form computes the same field values. This is checked by a differential test, 10 of 10 mutants killed, and the
  calibration corpus at three sets with 0 differences [measured, RESULTS §2].
- C and the verify options (`eta_pow`, `sparse_own`, `fold_s`, `Csr`) need **no** new `proofSystemId`: the proof bytes,
  the circuit and the vectors are unchanged (RESULTS §7).

**Result at `n2304-kmax4096`** with B, A, C and the verify options (RESULTS §6). Each cell reads "p2 / mds".

| Op, row (p2 / mds) | Verify p99 | Entry gas at p99 | vs 2^24 |
|---|---|---|---|
| 8 NOTE-IN A0C1L0U0 | 15.3 / 13.7 ms | 13.58 M / 14.13 M | fits, margin kept |
| 11 NOTE-OUT A0C0L0U1 | 15.2 / 15.0 ms | 14.42 M / 14.42 M | fits, margin kept |
| 12 RAGEQUIT-HID A0C0L0U1 | 16.6 / 15.3 ms | 14.92 M / 14.78 M | fits, margin kept |
| 12 RAGEQUIT-PUB A0C0L0U0 | 7.6 / 8.7 ms | 11.14 M / 11.01 M | fits, margin kept |
| 14 LINK A0C0L0U0 | 14.5 / 12.8 ms | 14.42 M / 14.42 M | fits, margin kept |
| 9 WITHDRAW-COMMIT A1C1L1U0 | 25.3 / 21.6 ms | 17.09 M / 17.06 M | **+0.31 M / +0.28 M over** |
| 10 WITHDRAW-HIDDEN A0C1L0U1 | 28.1 / 24.6 ms | 18.72 M / 18.82 M | **+1.94 M / +2.04 M over** |

**So:**

- Ops 8, 11, 12 and 14 fit 2^24 with the 1 M margin.
- **Op 9 is +0.28–0.31 M over.** It has no ring block, so C does not apply. The options take 2.7 ms off its p50. A
  quiet default-build batch fit at 22.61 ms; the loaded LTO batches did not.
- **Op 10 is +1.9–2.0 M over.** Its calldata floor (16.57 M p2 and 16.01 M mds) is already above 2^24 − 1 M at n2304, so
  no speed-up keeps the margin. Its p99 needs about 5 ms more.
- These are measured times with estimated gas.
- Untimed: WITHDRAW A0C0L0U0 mds and RAGEQUIT-PUB A0C1L0U0 mds (host load stayed above 6).

**At `n2560-kmax16384`, from calldata alone** (`pool-ceilings.json` `over-cap`: the floor 15,000 + 64 × calldata is
above 2^24 before any execution):

- Op 10 WITHDRAW-HIDDEN, every listed row, is +1,559,448 to +2,378,648 gas over.
- Two op 12 rows, RAGEQUIT-HID A0C0L0U0 / A0C0L0U1 p2, are +118,488 each over (263,761 B of calldata).
- These are [computed from the floor formula, RESULTS §6].
- No verify speed-up changes the floor; only a shorter proof does.

**What F would give** [estimate, RESULTS §5]:

- Committing each Merkle level's output to fresh slots takes 253,056 terms off each depth-32 path (about 2.5 ms of
  `comb` on op 9, about 2 ms / 0.75 M on op 10).
- A smaller `t` saves 0.137 ms per column on op 9 (t = 100: 2.83 ms, 1.05 M) but moves bits to grinding.
- For op 10, both together give about 4.8 ms, about the 5 ms its p99 needs, with nothing to spare.
- Every F lever is a new circuit or preset, so a new `proofSystemId`, vectors and provers. Parameters and soundness are
  the owner's.

**What followed on the same day, in the product path** (commit messages of `6748bcac7`, `5e0347ebe` and `cf809c018` on
branch `pqz-anonymity-build`; UNAUDITED; none of them changes a transcript, statement, relation or `proofSystemId`).

*The pool circuit cache* (`6748bcac7`).

- The pool verifier no longer builds its circuit from a zero witness on every call. Each variant's circuit (relation,
  flags, matrix) is cached: the terms of its linear constraints and ring forms, plus the triples. A verify runs only the
  statement's constants-only pass and combines over the cached terms. Same combination field for field, same verdicts.
- Four modes, chosen at compile time: **preload** (the default; all 62 variants built at load), **on-demand** (per
  variant at first use), **file** (loaded from the bytes of the `pool_circuit_file` generator, keccak256 pinned per set
  in `FILE_DIGEST`; no set pins one yet, so a load answers `FileUnpinned`) and **off** (a per-call rebuild, the
  reference).
- Exact dedup: every distinct linear form is stored once per process and shared by every variant and mode. Resident
  memory 56 / 58 / 58 MiB at n2048 / n2304 / n2560, down from 445 / 454 / 461 MiB. File format v2: 48,602,346 /
  49,727,066 / 49,778,602 B [measured, commit message].
- `pool::init()` builds or loads the cache at start (op 13, the plugin's start-up probe, and the verifier service's
  start). Before init a pool verify is a node fault, never a verdict at another cost.
- Tests at n2304: 38 honest proofs and 767 refusals answer the same cached and rebuilt.

*Spike C in the product path* (`5e0347ebe`).

- Ported with the same values and verdicts, under owner rulings of 2026-12-07 and with no new `proofSystemId`. The
  verify options `eta_pow`, `sparse_own` and `fold_s` live in the shared Ligero verifier, so they also serve PQZH ops
  1–7 (expected to get cheaper; not measured).
- `Csr` is left out by an owner ruling: the slot-major copy of the sparse constraints would hold about 430 MiB in the
  cache, against about 56 MiB with exact dedup, and gained at most 1.7 ms p50 on op 9 mds and nothing on p2.
- Spike C measured about 1.5 ms p50 off op 8 and 2.7 ms off op 9 [measured, spike].

*Path factoring* (`cf809c018`; the verifier only).

- In the cache's factored build, a linear form of two or more terms gets a virtual slot, and the Merkle path gadget names
  the leaf and each level's output. Each level's constraints then carry 8 virtual terms instead of every earlier
  level's flattened terms. The prover and every other build are unchanged.
- Terms the cached combination visits at n2304, before → after: op 9 WITHDRAW-COMMIT p2 1,010,421 → 479,237; op 10
  WITHDRAW-HIDDEN p2 543,150 → 277,558; op 10 mds 495,150 → 229,558. Not timed in that commit; the timings are in §4.3.
- Memory, before → after: preload 56 → 37 MiB (n2048), 58 → 39 MiB (n2304), 58 → 40 MiB (n2560). File 48,602,346 →
  28,066,818 B, 49,727,066 → 29,344,082 B and 49,778,602 → 30,685,466 B. On-demand, all variants at n2304:
  468,920 → 123,028 KiB. File format v3.

### 4.5 Alternatives and why each was not chosen

| Id | System | Figures | Source |
|---|---|---|---|
| 4-f | Ligero, conjectured regime | 92,072 B; verify p99 3.5 ms [measured] | `pqzh-backend-comparison.md` §1–§2 |
| 4-g | LNP22 (`pqzl`, used for ops 1–7) | membership of depth 20 ≈ 0.7 MB [estimate] | `2026-11-28-pqz-anonymity.md` §6 |
| 4-h | FRI + ZK STARK, Goldilocks⁵ | 340–622 KB; prove 20 s, 2.82 GB [measured] | `pqzh-backend-comparison.md` §1–§2 |
| 4-i | ZK WHIR, Goldilocks⁵ | 1,948,901 B; prove 43 s, 2.42 GB [measured] | same |
| 4-j | LaBRADOR / Greyhound (lattice, recursive) | ≈ 50 KB floor [estimate] | `pqz-proof-alternatives.md` §3–§4 |
| 4-k | SMILE / MatRiCT / MatRiCT+ (lattice RingCT) | SMILE ≈ 30 KB for 2-in / 2-out with a ring of 2^15 [published] | `pqz-proof-alternatives.md` §3 |
| 4-l | MPC-in-the-head, VOLE-in-the-head (ZKBoo, KKW, Limbo, FAEST-style) | proof linear in the circuit [inference] | `pqz-proof-alternatives.md` §3 |
| 4-m | Designated-verifier VOLE ZK (Wolverine, QuickSilver, Mac'n'Cheese) | — | same |
| 4-n | Binius | — | `pqzh-design.md` |
| 4-o | Lattice SNARKs with a preprocessed CRS | — | `pqz-proof-alternatives.md` §3 |
| 4-p | Groth16 / PLONK (pairing) | ≈ 2 KB; ≈ 0.5 M gas | `pqz-proof-alternatives.md` §3 (the reason; no source recorded for the figures) |

Sources of this table: [pqzh-backend-comparison.md](pqzh-backend-comparison.md) §1–§2 (2026-10-14),
[pqz-proof-alternatives.md](pqz-proof-alternatives.md) §3–§4, [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §6,
[pqzh-design.md](pqzh-design.md) (Binius).

Why each was not chosen:

- **4-f Ligero, conjectured regime.** Its soundness rests on the up-to-capacity conjecture, disproved in general
  (Crites–Stewart, ePrint 2025/2046). It fails requirement 4 (proven soundness).
- **4-g LNP22.** Over `MAX_PROOF` 98,304 B. The left/right choice by path bit is a quadratic relation. It fails
  requirement 5 (proof size) for membership. It stays the system for relations without membership.
- **4-h FRI + ZK STARK.** The prover is too heavy for mobile and browser (requirement 6). The proof is over 256 KB. The
  calldata floor alone is ≈ 21.4 M gas.
- **4-i ZK WHIR.** Largest and slowest. Re-examined at the owner's request (2026-10-14) and still behind Ligero proven
  on every axis but native verify.
- **4-j LaBRADOR / Greyhound.** Not zero knowledge in its original form (requirement 2). No implementation here. Kept
  as the later block-level aggregation path.
  - **Zero-knowledge LaBRADOR, re-checked 2026-12-21** (Biasioli, Bolboceanu, Lyubashevsky, Merino-Gallardo, Osadnik,
    Seiler, Steuer, "A Toolkit for Succinct Lattice-Based Zero Knowledge Proofs", ePrint 2026/1289). The first
    concrete construction and implementation: LaBRADOS rounds, then one `LNP-Lite` round (a modified LNP22, at
    LaBRADOR's small modulus) for zero knowledge, then LaBRADOR rounds. Code: `lazer-crypto/labrador` and
    `lazer-crypto/lazer` (C, AVX-512 through Intel HEXL). Figures [published], one core of an Intel i7-11850H:
    - Proof 115–125 KB with zero knowledge (95–105 KB without), nearly constant in the statement size (§4).
    - Merkle membership, tree height 64, their SIS-type hash mod 256 over binary witnesses (Table 3): one path prove
      1.8 s, verify 0.9 s; 32 paths verify 4.36 s; 128 paths verify 13.3 s. The smallest statement of any table
      verifies in 0.44 s (Table 1).
    - Knowledge soundness with a norm slack of ≈ 79.6 for `LNP-Lite` (Theorem 1) on top of LaBRADOR's own slack.
  - Against §4.2, for this pool [inference]:
    - Requirement 3 in practice: the verifier is not succinct in time. 0.9 s at the calibration's 0.373 M gas per ms
      is ≈ 336 M gas [estimate, other CPU], about 20 times 2^24, against Ligero proven's 10.8 ms p99 (`R_TX`).
    - Requirement 6: the prover needs AVX-512 for these times; no mobile or wasm32 figures.
    - Requirement 7: the proof system works at its own small modulus, and the membership hash is an Ajtai/SIS hash
      mod 256, not the pool's Poseidon2-type hash over `F_q`: the pool's hash, notes and ciphertext link would all
      change.
    - The gain is ≈ 60–70 KB of proof (≈ 120 KB against 186,264 B).
  - The verify times are LaZer's generic frontend (Python wrapper, `Dachshundv2`, generic dot-product constraints).
    The precedent is 3-b: LaZer's generic LNP22 verifier took 6.6 s, and the specialised `pqzl` verifier ≈ 9 ms. A
    verifier specialised to the pool statement may close most of the gap; nothing here measures it [unknown].
    Requirements 6 (an AVX-512-free prover) and 7 (the modulus and the hash) are design changes, not speed.
    Requirement 7 cuts both ways: the Ajtai/SIS hash, rejected for `pqzh` as 4-e because it is costly inside Ligero, is
    native to LaBRADOR, but costs ≈ 14 M gas per node in Solidity, so the software path would need a native op.
  - Conclusion on the published figures: not a replacement for `pqzh` in the pool now. It stays the later block-level
    aggregation path. A spike would settle it: a verifier specialised to one pool withdraw (depth-32 path, nullifier,
    note) measured native and in wasm32, the prover without AVX-512, and the proof size at the set's parameters.
  - **Is `LNP-Lite` required, or does LNP22 as `pqzl` runs it do?** Not required in principle: the earlier works the
    paper cites (Albrecht et al., Eurocrypt 2024; del Pino et al., Crypto 2025) compose plain LNP with LaBRADOR. The
    paper names three costs of plain LNP as a round (§1, §5.1) [published]:
    1. Masking the random projection the plain way needs a modulus too large for LaBRADOR's single-precision
       arithmetic. `LNP-Lite`'s two-step projection is what lets it run at LaBRADOR's small modulus.
    2. LNP's inner prover messages are large, and its masking grows the witness LaBRADOR must then compress (slow).
       `LNP-Lite` wraps the messages in commitments and runs once, after LaBRADOS rounds have shrunk the witness.
    3. LaBRADOS needs quadratic input constraints, which LaZer's LNP implementation (the root of the `pqzl` fork)
       lacks.
    For this repo [inference]: `pqzl` runs at the set's `q`. A LaBRADOR written at that `q` may soften cost 1, at the
    price of a larger LaBRADOR proof. The pool proof stays a separate system either way; ops 1–7 keep `pqzl`.
  - **Must the moduli match?** Two pairs [inference]:
    - The ZK round and LaBRADOR: in practice yes. The ZK round's output and its verifier checks become LaBRADOR's
      constraints over LaBRADOR's ring. A relation mod `q₁` inside a system mod `q₂` needs a quotient witness
      (`Ax = q₁·k + r`) and a `q₂` large enough not to wrap; this is why `LNP-Lite` was built at LaBRADOR's modulus.
    - The pool proof and the PQZ ciphertexts (requirement 7): not strictly, but a different modulus needs a lifting
      gadget. The paper does this for mod 256 and mod 257 inside its larger ring modulus, the easy direction. The pool
      needs the hard direction: the set's `q` is larger than LaBRADOR's small modulus, so each coefficient splits into
      limbs, with carry witnesses at every product. Arm B below avoids the gadget by running LaBRADOR at the set's `q`;
      arm A must count the gadget's cost, not only the Merkle path.
  - **The spike (owner 2026-12-21: one agent, after the matrix-coverage run).** One statement, one pool withdraw
    (depth-32 path, nullifier, note), two arms:
    - A: `LNP-Lite` as the paper builds it (`lazer-crypto/labrador`), plus the lifting gadget that ties the proof to
      ciphertexts mod the set's `q`;
    - B: the `pqzl` fork's LNP22, with quadratic input constraints added, in front of LaBRADOR at the set's `q`.
    Each arm reports a verifier specialised to the statement (native and wasm32), a prover without AVX-512, and the
    proof size. The answer decides both questions: whether the pool moves to LaBRADOR, and with which ZK round.
    Result (2026-12-22, [2026-12-22-labrador-spike.md](2026-12-22-labrador-spike.md), UNAUDITED research code):
    arm A measured a 123 KB proof and a 9.6 s verify (AVX2; 221 s wasm32); ≥ 99.8 % of that is LaBRADOR's own
    recursion, not the statement. Arm B stopped at LaBRADOR's fixed modulus: a 46-bit port's honest proofs are
    rejected. The pool stays on `pqzh`; `LNP-Lite` (arm A) is the ZK round to keep for later block-level aggregation.
- **4-k SMILE / MatRiCT / MatRiCT+.** Built for a UTXO ring model with a bounded ring, not a depth-32 tree pool. No
  implementation here.
- **4-l MPC- and VOLE-in-the-head.** MB-class proofs for circuits of this size (requirement 5, proof size).
- **4-m Designated-verifier VOLE ZK.** It needs interaction or a designated verifier; a chain cannot be one
  (requirement 3, public verification).
- **4-n Binius.** No zero knowledge; costly ring products.
- **4-o Lattice SNARKs with a preprocessed CRS.** Research only; no mature implementation.
- **4-p Groth16 / PLONK.** Not post-quantum (requirement 1). This is what the classical Zether pool uses.

### 4.6 Paths that change the architecture, not the proof system

None is proposed. Each is a fallback if ops 9 and 10 do not fit after the current work (§4.4: the pool circuit cache,
LTO, the faster ring combination, and the F levers the owner may rule on).

| Path | What changes | Cost |
|---|---|---|
| Split the proof or the transaction | one operation as several proofs, each under 2^24 | more transactions and calldata per operation |
| Aggregate per block (LaBRADOR or STARK recursion) | the chain verifies one proof per block | an aggregator and latency; changes the transaction model |
| SMILE for a small pool | a bounded ring instead of a tree | a bounded anonymity set; research and an implementation first |
| Verify off chain (a committee or a TEE) | removes on-chain verify | changes the trust model; not compatible with the current spec |

What the repository records about splitting (the first row):

- ARCH-POS-0031, Change of 2026-11-29 (owner): the hidden-amount deposit is two transactions, one action. Step 1 (op 1 to
  the sink, ≈ 9.17 M regular gas [measured]) and step 2 (`R_NOTE_IN`, ≈ 13.5–14.8 M [estimate], bound by the calldata
  floor of a ≈ 210–230 KB Ligero proof) do not fit one transaction under 2^24, precompile or not. The hidden withdraw is
  split into two transactions only if it does not fit 2^24 with about 1 M headroom.
- Same entry: the SCaaS testnet keeps the 2^24 cap and does not raise it to 32 M for the pool. Under 2^25 the hidden
  deposit (≈ 23–24 M) and the hidden withdraw (two proofs ≈ 27–28 M, one merged circuit ≈ 17–18 M) would each fit one
  transaction [estimate], but the split path stays on every chain and gas is not saved.
- ARCH-POS-0031, Change of 2026-12-07 (owner; on branch `pqz-anonymity-build` at `e331a5d29`): the two-step hidden
  withdraw stays the fallback form. At `n2304-kmax4096`, at the calldata floor [estimate]: the merged form with the
  Cauchy matrix is 15,678,360 gas on the spike's argument bytes, 15,772,568 with the counted ABI and 15,891,352 with a
  `CREATOR` pass delivery, and stays merged. With the Poseidon2 matrix it is 16,231,320, 16,325,528 and 16,444,312, inside
  2^24 by 332,904 gas in the last case, and stays two-step until the final ABI's bytes, the calibrated price and the
  wire codec's gas are measured. An association path, the auditor link, an `OFFCHAIN` token and `n2560-kmax16384` stay
  two-step.
- The Poseidon2 matrix stays a token-creation option (same entry; already in §4.1).
