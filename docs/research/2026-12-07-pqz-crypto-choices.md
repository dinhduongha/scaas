> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PQ cryptography choices of SCaaS: signatures, homomorphic encryption, proofs, anonymity (2026-12-07)

The owner asked on 2026-12-07 for one note on the post-quantum cryptography SCaaS uses, in four parts: the signatures
of the Universal Account (UA) kinds, the homomorphic encryption of PQZ balances, the proof systems of PQZ ops 1–7, and
the anonymity pool (ops 8–14). For each part: the requirements, the chosen scheme with its figures, and the
alternatives with the reason each was not chosen. This note gathers facts from earlier notes and the component docs;
nothing in it is newly measured, and it decides nothing. Where a source does not say why an alternative was not
chosen, the table says "no recorded reason".

Tags: **[measured]** a figure this repository measured (run or note named), **[estimate]** a figure computed from a
model, **[inference]** a conclusion drawn in the source, **[published]** a figure published by others (source named in
the cited note). The normative rules are the ids linked; on any difference they win. Scope: PQZ only for parts 2–4
(Zether ≠ PQZ; classical Zether appears only as a one-line contrast). Every implementation named here (the UA
verifiers, `pqz-core`'s `pqzl` and `pqzh`, the pool relations and hash) is **UNAUDITED**: no source read for this note
records an AI audit round covering them at their current commit ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)).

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

### 1.1 Requirements

From [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023) and the owner rulings it records:

1. Post-quantum, and standardised or pinned by vectors (FIPS 204, FIPS 205; Falcon round-3 v1.2 until FIPS 206 is final).
2. Every check, the registration proof of possession included, completes **in one transaction** within the chain's
   `UA_VERIFY_BUDGET = min(12,000,000, ⌊0.7 × per-transaction cap⌋)` (12 M on EIP-7825 chains, 10.5 M on Hedera).
3. A kind's measured cap is at most **75 %** of that budget (owner 2026-11-15; 66 % before), else the kind is disabled on
   that chain, never "registrable but unusable".
4. A precompile is used only where a probe proves it (never by assumed address); everywhere else a software path
   ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md), maximal support).
5. One message form that the drafted precompiles verify unchanged: `pq_msg = keccak256(TAG(kind) ‖ ua_msg)`, 32 bytes,
   empty FIPS 204 / 205 context (owner 2026-10-11).
6. A backup that does not rest on lattices, in case lattice assumptions fall.

### 1.2 Chosen

Six PQ kinds ([accounts.md §1.6](../contracts/accounts.md#kinds); sizes from the inventory §4, gas from CTR-UA-0023,
[CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039), [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040)):

| No. | Kind | Scheme, assumption | pk / sig | Verify gas, pure Solidity | Cap without a precompile |
|---|---|---|---|---|---|
| `0x0130` | `mldsa44` | ML-DSA-44 (FIPS 204), MLWE + MSIS | 1,312 / 2,420 B | 4.1 M on the cached expanded key; 11.63 M on the FIPS 204 key [measured] | 4,250,000 |
| `0x0131` | `mldsa65` | ML-DSA-65 (FIPS 204) | 1,952 / 3,309 B | 5.8 M cached; 19.30 M on the FIPS key, over 2^24 [measured] | 5,950,000 |
| `0x0134` | `mldsa87` | ML-DSA-87 (FIPS 204, level V) | 2,592 / 4,627 B | 8.64 M cached; 32.55 M on the FIPS key [measured] | 8,850,000 (73.75 % of 12 M; off on Hedera by the rule) |
| `0x0132` | `fndsa512` | Falcon-512 v1.2, EIP-8052 SHAKE256 hash-to-point; SIS over NTRU lattices | 897 / 666 B (padded) | 2.3 M [measured] | 2,500,000 |
| `0x0135` | `fndsa1024` | Falcon-1024 v1.2 (level V) | 1,793 / 1,280 B (padded) | 4.73 M; 4.93 M at the largest NIST KAT [measured] | 5,250,000 (provisional until T-GAS) |
| `0x0133` | `slhdsa128s` | SLH-DSA-SHA2-128s (FIPS 205), hash functions only | 32 / 7,856 B | 0.79 M valid, 1.32 M worst case [measured] | 1,400,000 |

- **Paths.** ML-DSA verifies through the chain's EIP-8355-layout precompile where the probe passes (the SCaaS testnet:
  `MLDSA44` / `MLDSA65` at 59,000 / 100,000 gas + 6 per message word; `verify` through the wrapper ≈ 175 k / 236 k
  [measured, `estimateGas`], CTR-UA-0023), else through the registry's expanded-key cache: 1 / 2 / 3 SSTORE2 parts for
  44 / 65 / 87, each part derived on chain from the stored `pk` (CTR-UA-0023 Change 2026-11-15). For `mldsa87` the
  three part transactions cost 9.19 / 9.19 / 9.68 M regular and 33.2 / 33.2 / 34.8 M state gas [measured, CTR-UA-0039].
- **Why these.** ML-DSA is the FIPS 204 standard that the precompile drafts (EIP-8051, EIP-8355) and the NEAR and
  Soroban host functions target; Falcon is the smallest in bytes (the cheapest calldata, [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md)
  §4) and matches EIP-8052; SLH-DSA is "the hash-based backup if lattice assumptions fall, in line with the Ethereum
  Foundation's hash-based direction" (CTR-UA-0023). ML-DSA-87 and Falcon-1024 add NIST level V (owner 2026-11-04).
- **Per family** ([pq-signatures-per-family.md](pq-signatures-per-family.md) Summary, read 2026-10-29; these facts move
  fast): NEAR's host function `ml_dsa_verify` fits `mldsa65` exactly; Soroban's CAP-0087 `verify_sig_ml_dsa_{44,65,87}`
  fits the ML-DSA kinds (BUILT for `mldsa87` on Soroban, CTR-UA-0039); Algorand's `falcon_verify` takes only
  deterministic Falcon-1024 today; the other families verify in their own software path or wait for their proposals.
- **Classical kinds** (ECDSA, Ed25519, BLS, Schnorr, MuSig2, FROST; inventory §4) stay for existing keys and devices;
  an `msig` is post-quantum only if its PQ members alone can reach the threshold.

### 1.3 Alternatives not chosen

| Alternative | Figures | Why not chosen |
|---|---|---|
| FAEST-128f (NIST additional-signatures round 3) | pk 32 B, sig 5,170 B, verify 0.239 ms [published, spec v3.0, via `2026-12-02-naest-faest.md` §1]; ≈ 105–200 M gas in Solidity [estimate, same note] | 6–12× EIP-7825's 2^24 and 12–22× the 9.0 M per-kind cap; no cache can move the per-signature work; the note recommends no kind now (research only) |
| NAEST (nested FAEST) | ≈ 7,210 B and ≈ 8,570 B signatures [published, the authors' estimates] | nothing benchmarked and no security proof yet (same note) |
| SPHINCS- (Keccak, non-FIPS) | 3,704–6,512 B; 94–276 k gas in Solidity [published, ethresear.ch, via `pq-eips-vs-scaas.md` §4] | no recorded reason; the owner's 2026-10-11 ruling took the FIPS 205 `slhdsa128s` as the hash-based kind (`pq-eips-vs-scaas.md` §7 Q4) |
| leanSPHINCS through EIP-8288 aggregation | 30,000 gas and 96 B per dependency, signature never on chain [published, `pq-eips-vs-scaas.md` §4] | a draft that needs EIP-8141 frames; the note's stance is "watch" (§1, §8) |
| Stateful hash-based keys (XMSS / WOTS, leanXMSS) | — | they need a leaf-state discipline (EIP-8310) that SCaaS clients do not have; "do not add a stateful hash-based kind without a leaf-state store" (`pq-eips-vs-scaas.md` §7 Q4, §8) |
| Deterministic Falcon-1024 for Algorand (`fndsa1024-det`) | pk 1,793 B, sig ≤ 1,423 B, opcode cost 1,700 [published, `pq-signatures-per-family.md`] | no recorded reason; the note lists it as a new kind that would fit Algorand today, nothing decided |
| ML-DSA with `ctx = kind tag` | — | an empty-context verifier such as EIP-8355 could not check it; the owner chose the empty context with the tag in the message (2026-10-11, `pq-eips-vs-scaas.md` §7 Q1) |
| ML-DSA key data as EIP-8051's expanded key, supplied by the caller | 20,512 B per ML-DSA-44 key [published, EIP-8051] | the registry stores the FIPS 204 `pk`; the expanded key is only a cache it derives itself, "never one from a caller" (owner 2026-10-12, CTR-UA-0023) |
| ML-DSA verified on the FIPS 204 key in Solidity | 19.30 M (65), 32.55 M (87) [measured] | over 2^24, which Nethermind applies to `eth_call` too; never a registry path (CTR-UA-0023 Change, MD-2) |
| Multi-transaction or chunked verification | — | rejected: resumable state is a new replay and griefing surface and a second audit target (CTR-UA-0040, closing paragraph) |
| `PQ_COMMITMENT` ("verify off chain") | — | retired (CTR-UA-0023) |

## 2. Homomorphic encryption (PQZ balances)

### 2.1 Requirements

From [pq-zero-knowledge.md §3](../contracts/pq-zero-knowledge.md#constraints) and [pq-fhe.md](pq-fhe.md) §10:

1. Post-quantum.
2. Exact integers: a balance is conserved, never approximate.
3. `Enc`, `Add` (credits added without decrypting) and a decryption **relation** a prover can show in zero knowledge;
   no ciphertext multiplication, rotation or bootstrapping.
4. Each user holds their own key: no network key, no threshold key-management quorum.
5. Never a decryption oracle ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)): an accepted state never fails to decrypt,
   so there is no failure oracle.
6. The ciphertext stays in contract state, so its size is state gas (EIP-8037, ≈ 1,530 gas per byte).
7. The same ring as the proof system, so the proof works on the ciphertext directly.
8. Every lattice instance at least as hard as Kyber-512 under core-SVP classical and quantum (β ≥ 450).

### 2.2 Chosen

**MLWE-BFV-add** ([CTR-PQZ-0002](../contracts/pq-zero-knowledge.md#CTR-PQZ-0002)): additive-only module-LWE with
BFV-style encoding (`v − u·s = Δ·M + e`), implemented in `pqz-core`, not taken from an FHE library. BFV is "the
simplest to prove" because the decryption relation has independent bounds on `M` and `e`. A transfer adds a credit to
the receiver's ciphertext and re-encrypts the sender's new balance fresh; the plaintext is a 64-bit value as 16
base-16 digits.

Default set **`n2304-kmax4096`** (our chains; inventory §1, `pqz-core/params/sets/n2304-kmax4096/SET.md`):

| Figure | Value | Source |
|---|---|---|
| Ring, rank | `Z_q[X]/(X^64 + 1)`, `k = 36` (LWE dimension 2,304) | inventory §1 |
| Modulus | `q` = 61,275,424,977,257 ≈ 2^45.80, prime, `q ≡ 9 mod 16` (LNP22's challenge invertibility) | `pqz-n-study.md` |
| Scale, noise | `Δ = ⌊q / 2^18⌋`; secrets CBD(1), errors CBD(20); `K_MAX` = 4,096 credits between refreshes | inventory §1 |
| Security, encryption without hints | β 496 | inventory §1 |
| Security, 80 hints (DDGR20 / dual hybrid) | 468.5 / 458.5, no exception needed | [measured] `pqz-n-study.md` finding 3 |
| `pk`, ciphertext | 18,432 B, 18,560 B (stored packed 13,340 B) | [measured] SET.md, `2026-11-28-pqz-anonymity.md` §3 |
| Total shielded supply | `maxShielded ≤ 2^62` units | [CTR-PQZ-0017](../contracts/pq-zero-knowledge.md#CTR-PQZ-0017), inventory §5 |

Noise bounds are worst-case over proven witness norms, so decryption of an accepted state cannot fail
([CTR-PQZ-0003](../contracts/pq-zero-knowledge.md#CTR-PQZ-0003)). The other sets exist for customer chains:
`n2560-kmax16384` and `n2816-kmax65536` (PQZL only); `n2048-kmax1024` is the frozen first set, not recommended.

### 2.3 Alternatives not chosen

| Alternative | Figures | Why not chosen |
|---|---|---|
| BGV (RLWE, LSB encoding `m + t·e`) | — | equivalent for additions, but the relation couples `m` and `e` through `t`, which makes the norm argument and the integer-carry relation less direct; no gain (pq-zero-knowledge.md §3) |
| CKKS | ≈ 110 KB per ciphertext at N = 2^12, ≈ 170 M state gas [estimate, `pq-fhe.md` §10.1] | approximate, so it breaks conservation; published approximate decryptions leak the key (Li–Micciancio 2021), against ARCH-POS-0013 |
| TFHE / FHEW (tfhe-rs, fhEVM) | tens of KB per `euint64` [estimate, `pq-fhe.md` §10.2]; bootstrapping ≈ 10–12 ms on a 192-core CPU [published, Zama, via `pq-fhe.md` §6] | balances under one network key held by a threshold quorum, not the owner's key; Zama's input proof is pairing-based, so not PQ-sound; commercial use needs Zama's patent licence (pq-zero-knowledge.md §3) |
| A full BFV / BGV stack (OpenFHE, SEAL, Lattigo, fhe.rs) | hundreds of KB and up [estimate, `pq-fhe.md` §10.2] | brings relinearisation keys and decryption-failure probabilities PQZ must not have (CTR-PQZ-0002); exact schemes with failures allow key recovery (ePrint 2024/127); PQZ needs about 200 lines of K-PKE-style code |
| ML-KEM (FIPS 203) as-is | `q` = 3,329 | the FO re-encryption check destroys the homomorphism; `q` leaves no headroom for additions (its inner K-PKE is the base scheme with a larger modulus) |
| Paillier | ≈ 512 B at a 2,048-bit modulus [estimate, `pq-fhe.md` §10.2] | not post-quantum; no gain over Zether |
| Class groups (Castagnos–Laguillaumie) | a few hundred B [estimate, same] | not post-quantum; no need here |
| Homomorphic commitments (lattice BDLOP / Ajtai) | small | a commitment does not decrypt: the receiver would need the amount out of band, and "never lose ciphertext" still needs the ciphertext; a building block of proofs, not a replacement (`pq-fhe.md` §10.2) |
| Exponential ElGamal (classical Zether, one-line contrast) | ≈ 64 B | not post-quantum; a quantum computer decrypts recorded balances, which is why PQZ exists |

Parameter sets that were not made the default ([pqz-n-study.md](pqz-n-study.md), [pq-zero-knowledge.md §4.1](../contracts/pq-zero-knowledge.md#parameters)):

| Set or cell | Figures | Why not the default |
|---|---|---|
| `n2048-kmax1024` (`q = 2^42 − 215`, k = 32) | op 7's shared randomness under 64 hints: DDGR20 β 451.92, dual hybrid 443.92 / 444.92 [estimate, CTR-PQZ-0003] | needs an owner-accepted exception; documented as not recommended (owner 2026-10-25) |
| `n2560-kmax16384` (`q = 2^50 − 42,310,535`) | `n2304-kmax4096` has 10 % smaller keys, ciphertexts and state [measured, `pqz-n-study.md` finding 3] | a larger credit cap at a larger cost; customer chains only |
| n = 2304 / `K_MAX` 8,192; n = 2176 / 4,096 | 441.9 and 432.6 at 80 hints [measured, `pqz-n-study.md`] | need new exceptions below the 446.0 precedent |
| n = 2432 / `K_MAX` 16,384 | DDGR20 450.5, dual hybrid 442.5 [measured / estimate, same] | fails the dual-hybrid view and saves only 5 % |
| Bare-budget primes (margin 1.2–1.4×) | +8 to +14 β [measured, same] | not recommended: the design keeps a 4× margin (the v1 ℓ2 bug once took it to 1.12×) |

A direction kept, not built: compressing PQZ ciphertexts Kyber-style (a study of 5–10 agent-days; a new relation and
`proofSystemId`) [estimate, `pq-fhe.md` §10.3].

## 3. Proofs for PQZ ops 1–7 (`pqzl` and `pqzh`)

### 3.1 Requirements

From [pqz-proof-alternatives.md](pqz-proof-alternatives.md) §3, [pqzh-backend-comparison.md](pqzh-backend-comparison.md)
§4 and [CTR-PQZ-0009](../contracts/pq-zero-knowledge.md#CTR-PQZ-0009):

1. Post-quantum; zero knowledge (owner 2026-10-13).
2. Publicly verifiable on chain, by the PQZ precompile ([CTR-PQZ-0010](../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)); no designated verifier.
3. Verify ≤ 60 ms p99 on the chain host, also bounding wasm32 (50 ms until owner 2026-10-14).
4. Proof within `MAX_PROOF`: 98,304 B for PQZL; 327,680 B for PQZH; the whole transaction within 2^24.
5. A prover in the browser and on mobile.
6. Proves the lattice relations over the ciphertexts directly (`As = t mod q`, exact ℓ2 norms, binary digits, carries).
7. Portable and deterministic: no AVX-512, no floating point, no GMP / MPFR, no `abort` in the node (CTR-PQZ-0009).
8. Every Fiat–Shamir round 128-bit sound on its own ([pqz-parameters-e-s0.md](pqz-parameters-e-s0.md) §6).

### 3.2 Chosen

**`pqzl`: LNP22 ("Lantern", ePrint 2022/284) through `pqz-core`, a fork of LaZer** with its arithmetic layers rewritten
(integer-only constant-time C99, our own NTT, an integer sampler, fixed-point rejection, a caller arena, error returns;
CTR-PQZ-0009). Soundness rests on MSIS, zero knowledge on MLWE. One implementation serves the prover, the client
verifier and the precompile; a specialised verifier (SV) per relation, C and Rust.

**`pqzh`: Ligero over `F_q`, proven regime** ([CTR-PQZ-0044](../contracts/pq-zero-knowledge.md#CTR-PQZ-0044)): the
second `proofSystemId` for the same relations (owner 2026-10-13: "two configuration values of one PQZ"), so soundness
does not rest on lattices alone. A PQZH value token is offered only at `n2048-kmax1024` (`PqzSet.PQZH_VALUE`; `init`
refuses PQZH elsewhere): at `n2304-kmax4096` and `n2560-kmax16384` every PQZH debit is over 2^24 (17.6–22.0 M and
21.0–21.5 M regular [measured], pq-zero-knowledge.md, unsupported combinations).

**Which relation uses which** (pq-zero-knowledge.md §8.1, proof systems and op table):

| Op | Form | Relation | `PQZL_ID` | `PQZL_SPLIT_ID` (`OFFCHAIN` tokens, never the precompile) | `PQZH_ID` |
|---|---|---|---|---|---|
| 1 | TRANSFER | `R_TX` / `R_TX0` (auditor on / off) | yes | `R_TXS` / `R_TXS0` | yes |
| 2 | BURN, REFRESH | `R_BURN` | yes | yes | yes |
| 3 | REGISTER | `R_REG` | yes | no | yes |
| 4 | DISCLOSE-SENDER | `R_DS` | yes | yes | yes |
| 5 | DISCLOSE-RECEIVER, -AUDITOR | `R_DR` | yes | no | yes |
| 6 | SELFTEST | none (no statement, no proof) | — | — | — |
| 7 | TRANSFER-MULTI | `R_TXM`, M legs | M ∈ {1, 2, 4, 8} | no | M ∈ {1, 2, 4} |
| 8–14 | the pool | part 4 | no | no | yes (pool relations) |

Figures:

| Figure | Value | Source |
|---|---|---|
| PQZL proof, `n2304-kmax4096`, PQZL v7 vectors | TRANSFER 46,698 B, BURN 45,838, REGISTER 30,386, DISCLOSE 30,811–31,562, op 7 M = 8 80,321 (17,983 B under `MAX_PROOF`) | [measured] SET.md (one honest proof each, a point measurement) |
| PQZL prove, `R_TX` | 965 ms native C, 529 ms Rust; 1,304 ms wasm32 | [measured] `pqz-core/README.md` §5.1 (runs `tx0c`, 2026-10-14, before the parameter sets) |
| PQZL SV verify p99, `R_TX` | 8.73 ms portable, 5.40 ms x86-64-v3, 14.76 ms wasm32 | [measured] same |
| PQZL regular / state gas, op 1 `R_TX` with auditor, `n2304-kmax4096` | 9.17 M / 21.44 M; burn 6.85 M; register 4.56 M | [measured] pq-zero-knowledge.md gas table (`runs/2026-10-26-t8d2b-gas-<set>.txt`) |
| PQZL security, proof MSIS / hiding MLWE, `n2304-kmax4096` | β 463–472 / uSVP 472, dual hybrid 465 / 466 | [measured] SET.md (`e-s1.txt`) |
| PQZH proof, `R_TX` (proven preset, 2026-10-14) | 231,000–235,470 B | [measured] `pqzh-backend-comparison.md` §2 |
| PQZH prove / verify p99, `R_TX` | 0.65 s, 43 MB / 10.8 ms native, 18.7 ms wasm32 | [measured] same |
| PQZH aggregate soundness, `n2304-kmax4096` | 127.40 bits (t = 120 with 16 grinding bits) | CTR-PQZ-0044 |

Every built PQZL form fits 2^24 at every set with an ML-DSA-65 (precompile) or ECDSA envelope and a single-key holder
[measured, pq-zero-knowledge.md gas findings]; op 7 M = 8 with the auditor needs a block limit of at least its regular
plus state gas (79.0–79.7 M at `n2304-kmax4096`).

### 3.3 Alternatives not chosen

| Alternative | Figures | Why not chosen |
|---|---|---|
| LaZer upstream, linked as is | — | needs AVX-512 (the SCaaS testnet host, phones and wasm have none), GMP and MPFR (LGPL; not constant-time, not bit-exact), `double` sampling, Intel HEXL, `abort` on error; so it is forked, not linked (pq-zero-knowledge.md §3, "Why LaZer") |
| Generic LaZer verifier | 6.6 s upstream, 7–11 s fork [measured, `pqz-proof-alternatives.md` §6]; ≈ 790 M gas equivalent [estimate] | the seconds are LaZer's generic quadratic-form machinery; replaced by the specialised verifier (≈ 9 ms portable C) |
| FRI + ZK STARK, Goldilocks⁵ | 340,431–622,448 B; prove 20 s, 2.82 GB; verify p99 15.5–19.1 ms [measured, `pqzh-backend-comparison.md` §2] | proof over 256 KB; a prover too heavy for browser and mobile; the calldata floor alone ≈ 21.4 M gas |
| ZK WHIR, Goldilocks⁵ | 1,948,901 B; prove 43 s, 2.42 GB; verify p99 46.5 ms [measured, same] | largest and slowest; re-examined at the owner's request and still behind Ligero proven on every axis but native verify; "build no more ZK WHIR" |
| Ligero, conjectured regime | 92,072 B; verify p99 3.5 ms [measured, same] | its soundness rests on the up-to-capacity conjecture, disproved in general (Crites–Stewart, ePrint 2025/2046); reference only (owner 2026-10-14) |
| Ligero, Johnson-bound preset | 257,592 B; verify p99 12.2 ms [measured, same] | larger than the proven preset, and relies on a property not verified for this setting; reference only |
| LaBRADOR / Greyhound | LaBRADOR ≈ 58 KB at 2^20 R1CS constraints, ≈ 50 KB floor; Greyhound 53 KB at degree 2^30 [published, pq-zero-knowledge.md §3] | the floor gives nothing for small statements; LaBRADOR is not zero knowledge in its original form; Greyhound is a polynomial commitment needing a SNARK around it; LaBRADOR stays the later block-aggregation path |
| MatRiCT / MatRiCT+ / SMILE (lattice RingCT) | SMILE ≈ 30 KB for 2-in / 2-out with 2^15 anonymity [published, `pqz-proof-alternatives.md` §3] | built for UTXO ring transactions; PQZ ops 1–7 are account-model without anonymity, so the membership part is unused |
| LNS20 integer relations | — | a technique, not a library: its digit-carry relation is expressed inside LNP22 (pq-zero-knowledge.md §3) |
| Other hash-based IOPs (Aurora, Fractal, Brakedown / Orion, Binius) | — | Binius: no zero knowledge, costly ring products (`pqzh-design.md`); the others: no recorded reason beyond being listed as candidates (`pqz-proof-alternatives.md` §3) |
| MPC-in-the-head, VOLE-in-the-head (ZKBoo, KKW, Limbo, FAEST-style) | MB-class proofs for `R_TX` [inference, same §3] | proof grows linearly with the circuit; fits small statements only |
| Designated-verifier VOLE ZK (Wolverine, QuickSilver, Mac'n'Cheese) | — | needs interaction or a designated verifier; a chain cannot be one |
| Pairing SNARK around a PQ statement (Groth16, PLONK) | small proofs, cheap on chain | not post-quantum: soundness is pairing-based (rejected by the spec); classical Zether uses pairing and discrete-log proofs |
| Lattice SNARKs with a preprocessed CRS | — | research only; no mature implementation |

## 4. Anonymity: the PQZ pool (ops 8–14)

Scope: the PQZ pool only (PQZ ≠ Zether; the Zether pool uses PLONK on BLS12-381 and is classical). The pool's ops: 8
NOTE-IN, 9 WITHDRAW-COMMIT and WITHDRAW, 10 WITHDRAW-HIDDEN, 11 NOTE-OUT, 12 RAGEQUIT (HID, PUB), 13 the self-test (no
statement, no proof), 14 LINK.

### 4.1 The pool model and the hash

**Chosen model:** notes in a Merkle tree, spent with a nullifier and an association-set proof, modelled on Privacy
Pools, as a separate token property chosen at creation; stealth payments are notes owned by a hash address and
delivered by the hybrid KEM (ML-KEM-1024 + X25519) ([2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §1, §4).

**Chosen hash:** a Poseidon2-type permutation over the set's `F_q`, width 16, S-box `x^3`, `R_F = 10`, `R_P = 32`, an
MDS (Cauchy) external layer as the default and Poseidon2's matrix with `R_F = 14` as a token-creation option
([2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) §1). Figures at `n2304-kmax4096`: 585 circuit slots per
permutation [computed, same §1]; 138,147 gas per permutation and 5.48–5.55 M per depth-32 insert in Solidity (the
option: 89,490 and 3.93–3.99 M) [measured, same §1]. Its parameters are ours: no outside cryptanalysis of these
instances exists, and an external review is a gate before `scaas-mainnet` (same §8).

| Alternative | Figures | Why not chosen |
|---|---|---|
| Ring signatures (direction 2) | ChipmunkRing 20.5–279.7 KB for rings of 2–64 [published, via `2026-11-28-pqz-anonymity.md`] | excluded by the owner: a ring hides only the signer among a small listed set, the verifier is linear in the ring, and the amount flow between listed accounts stays visible |
| Stealth notes without the pool | the membership proof adds only ≈ 40 KB / ≈ 2.5 M gas [estimate, same §1] | spending without membership names the leaf and links payer to spend; with Ligero's fixed overhead a stealth mode without the pool saves little |
| A pool over ciphertext notes in `pqzl` alone | ≈ 0.7 MB or more of proof [estimate, same §6] | infeasible: over `MAX_PROOF` 98,304 B; `pqzl` notes work only without membership (mode 2B) |
| Keccak-256 inside the circuit | ≈ 150 k quadratic constraints per permutation; megabytes per withdraw [estimate, same §5] | proof far too large |
| SIS (Ajtai) hash mod `q` | depth-32 path 569 rows, 569,064 B, 36.47 M regular gas [measured bytes, computed gas, `2026-11-30-pqz-pool-hash.md` §7.1]; ≈ 14 M gas per node in Solidity [estimate] | over 2^24; a precompile op with no software path; kept as the second choice for the contract side only |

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
| Proof (`R_TX`) | 231,000–235,470 B | [measured] `pqzh-backend-comparison.md` §2 |
| Pool withdraw proof, depth-32 tree, `n2304-kmax4096` | 186,264 B (38 rows) | [measured] `2026-11-28-pqz-anonymity.md` §6 |
| Prove, native | 0.65 s, 43 MB | [measured] `pqzh-backend-comparison.md` §2 |
| Verify p99, native / wasm32 | 10.8 ms / 18.7 ms | [measured] same §2 |
| Mutated proofs accepted | 0 of 4,800 | [measured] same §2 |
| Solidity verifier, no precompile | ≈ 530 M gas for `R_TX`, over 2^24 on every chain | [measured] same §2 |

It meets every requirement in §4.2. The one it misses, verifying in Solidity without the precompile, no candidate
meets in one transaction.

**Its known cost.** Ligero's verifier is linear in the circuit's size. The pool circuit is large because it hashes a
depth-32 Merkle path inside the proof. Before the pool circuit cache, the verifier also rebuilt the circuit on every
call, which is the root of the 2026-12-07 gap between measured verify time and the 2^24 cap
(`pqz-core/nethermind/runs/2026-12-07-pool-gap-diagnosis.txt` on branch `pqz-anonymity-build`).

### 4.4 Spike C results: the faster ring combination (2026-12-07)

Source: `pqz-core/research/pool-ring-spike/RESULTS.md` on branch `pqz-pool-ring-spike` (not on `dev`). Research code,
UNAUDITED, never linked by a product crate; the owner's ruling of 2026-12-07 built B (the pool circuit cache, the
circuit kept between calls) and A (LTO) elsewhere and spiked C (a faster combination of the ring blocks) and F
(parameter levers) there; nothing is chosen in it. Verify times are p99 over 30 calls on a shared host, LTO build, B
in force [measured]; the entry gas is the spike's `gas.py`: calldata and execution from `pool-ceilings.json`, the
precompile at p99 × 0.373 M gas per ms [estimate]. The 1 M margin is 2^24 − 1,000,000.

- **What C is.** Today's `comb` sums `rows × cols × kk × 64` products per ring block (5.3 M at n2304 for the `u` block);
  PQZH's own recurrence (`cs::Bld::ring`) does it in `rows × cols × 64`. On op 8 the ring part falls from 24.6 ms to
  0.45 ms p50 (`RecSkip`) [measured, RESULTS §3]. Every form computes the same field values; checked by a differential
  test, 10 of 10 mutants killed, and the calibration corpus at three sets with 0 differences [measured, RESULTS §2].
  C and the verify options (`eta_pow`, `sparse_own`, `fold_s`, `Csr`) need **no** new `proofSystemId`: the proof bytes,
  the circuit and the vectors are unchanged (RESULTS §7).
- **Result at `n2304-kmax4096`** with B, A, C and the verify options (RESULTS §6):

| Op, row (p2 / mds) | Verify p99 | Entry gas at p99 | vs 2^24 |
|---|---|---|---|
| 8 NOTE-IN A0C1L0U0 | 15.3 / 13.7 ms | 13.58 M / 14.13 M | fits, margin kept |
| 11 NOTE-OUT A0C0L0U1 | 15.2 / 15.0 ms | 14.42 M / 14.42 M | fits, margin kept |
| 12 RAGEQUIT-HID A0C0L0U1 | 16.6 / 15.3 ms | 14.92 M / 14.78 M | fits, margin kept |
| 12 RAGEQUIT-PUB A0C0L0U0 | 7.6 / 8.7 ms | 11.14 M / 11.01 M | fits, margin kept |
| 14 LINK A0C0L0U0 | 14.5 / 12.8 ms | 14.42 M / 14.42 M | fits, margin kept |
| 9 WITHDRAW-COMMIT A1C1L1U0 | 25.3 / 21.6 ms | 17.09 M / 17.06 M | **+0.31 M / +0.28 M over** |
| 10 WITHDRAW-HIDDEN A0C1L0U1 | 28.1 / 24.6 ms | 18.72 M / 18.82 M | **+1.94 M / +2.04 M over** |

- **So:** ops 8, 11, 12 and 14 fit 2^24 with the 1 M margin; **op 9 is +0.28–0.31 M over** (it has no ring block, so
  C does not apply; the options take 2.7 ms off its p50; a quiet default-build batch fit at 22.61 ms, the loaded LTO
  batches did not) and **op 10 is +1.9–2.0 M over** (its calldata floor, 16.57 M p2 and 16.01 M mds, is already above
  2^24 − 1 M at n2304, so no speed-up keeps the margin; its p99 needs about 5 ms more) [measured times, estimated gas].
  Untimed: WITHDRAW A0C0L0U0 mds and RAGEQUIT-PUB A0C1L0U0 mds (host load stayed above 6).
- **At `n2560-kmax16384`, from calldata alone** (`pool-ceilings.json` `over-cap`, the floor 15,000 + 64 × calldata
  above 2^24 before any execution): op 10 WITHDRAW-HIDDEN, every listed row, +1,559,448 to +2,378,648 gas; and two op
  12 rows, RAGEQUIT-HID A0C0L0U0 / A0C0L0U1 p2, +118,488 each (263,761 B of calldata) [computed from the floor formula,
  RESULTS §6]. No verify speed-up changes the floor; only a shorter proof does.
- **What F would give** [estimate, RESULTS §5]: committing each Merkle level's output to fresh slots takes 253,056 terms
  off each depth-32 path (about 2.5 ms of `comb` on op 9, about 2 ms / 0.75 M on op 10); a smaller `t` saves 0.137 ms
  per column on op 9 (t = 100: 2.83 ms, 1.05 M) but moves bits to grinding; for op 10, both together give about
  4.8 ms, about the 5 ms its p99 needs, with nothing to spare. Every F lever is a new circuit or preset, so a new
  `proofSystemId`, vectors and provers; parameters and soundness are the owner's.

### 4.5 Alternatives and why each was not chosen

| System | Figures | Why not chosen |
|---|---|---|
| Ligero, conjectured regime | 92,072 B; verify p99 3.5 ms [measured] | its soundness rests on the up-to-capacity conjecture, disproved in general (Crites–Stewart, ePrint 2025/2046); fails requirement 4 |
| LNP22 (`pqzl`, used for ops 1–7) | membership of depth 20 ≈ 0.7 MB [estimate] | over `MAX_PROOF` 98,304 B; the left/right choice by path bit is a quadratic relation; fails requirement 5 for membership. It stays the system for relations without membership |
| FRI + ZK STARK, Goldilocks⁵ | 340–622 KB; prove 20 s, 2.82 GB [measured] | prover too heavy for mobile and browser (requirement 6); proof over 256 KB; the calldata floor alone ≈ 21.4 M gas |
| ZK WHIR, Goldilocks⁵ | 1,948,901 B; prove 43 s, 2.42 GB [measured] | largest and slowest; re-examined at the owner's request (2026-10-14) and still behind Ligero proven on every axis but native verify |
| LaBRADOR / Greyhound (lattice, recursive) | ≈ 50 KB floor [estimate] | not zero knowledge in its original form (requirement 2); no implementation here; kept as the later block-level aggregation path |
| SMILE / MatRiCT / MatRiCT+ (lattice RingCT) | SMILE ≈ 30 KB for 2-in / 2-out with a ring of 2^15 [published] | built for a UTXO ring model with a bounded ring, not a depth-32 tree pool; no implementation here |
| MPC-in-the-head, VOLE-in-the-head (ZKBoo, KKW, Limbo, FAEST-style) | proof linear in the circuit [inference] | MB-class proofs for circuits of this size (requirement 5) |
| Designated-verifier VOLE ZK (Wolverine, QuickSilver, Mac'n'Cheese) | — | needs interaction or a designated verifier; a chain cannot be one (requirement 3) |
| Binius | — | no zero knowledge; costly ring products |
| Lattice SNARKs with a preprocessed CRS | — | research only; no mature implementation |
| Groth16 / PLONK (pairing) | ≈ 2 KB; ≈ 0.5 M gas | not post-quantum (requirement 1); this is what the classical Zether pool uses |

Sources of this table: [pqzh-backend-comparison.md](pqzh-backend-comparison.md) §1–§2 (2026-10-14),
[pqz-proof-alternatives.md](pqz-proof-alternatives.md) §3–§4, [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §6,
[pqzh-design.md](pqzh-design.md) (Binius).

### 4.6 Paths that change the architecture, not the proof system

None is proposed; each is a fallback if ops 9 and 10 do not fit after the current work (§4.4: the pool circuit cache,
LTO, the faster ring combination, and the F levers the owner may rule on).

| Path | What changes | Cost |
|---|---|---|
| Split the proof or the transaction | one operation as several proofs, each under 2^24 | more transactions and calldata per operation |
| Aggregate per block (LaBRADOR or STARK recursion) | the chain verifies one proof per block | an aggregator and latency; changes the transaction model |
| SMILE for a small pool | a bounded ring instead of a tree | a bounded anonymity set; research and an implementation first |
| Verify off chain (a committee or a TEE) | removes on-chain verify | changes the trust model; not compatible with the current spec |
