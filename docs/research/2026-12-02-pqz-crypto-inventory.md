> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Cryptographic primitives of PQZ, the PQZ pool and the Zether pool (inventory, 2026-12-02)

An overview of every cryptographic primitive the PQZ token, the PQZ anonymity pool (watch-only O4) and, beside them, the
classical Zether pool use, with the assumption each rests on. The normative definitions are in the documents linked per
row; on any difference they win. Everything listed is `UNAUDITED` unless an AI audit round covers it at its current
commit (ARCH-POS-14).

## 1. PQZ token (confidential balances)

| Role | Primitive | Assumption | Source |
|---|---|---|---|
| Balance, credit and auditor-copy encryption | **MLWE-BFV-add**: additive-only module-LWE encryption with BFV-style encoding, implemented in `pqz-core` (no FHE library) | MLWE; IND-CPA only | [CTR-PQZ-02](../contracts/pq-zero-knowledge.md#CTR-PQZ-02) |
| Proofs over the ciphertexts (well-formed, range, conservation, key) | **PQZL**: lattice zero-knowledge proofs, LNP22 as built in LaZer, ABDLOP commitment | MSIS (knowledge soundness, binding), MLWE (hiding, zero knowledge) | [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md) |
| Second proof system | **PQZH**: Ligero over `F_q`, Merkle commitments | the hash as a random oracle | [PQZH transcript](../contracts/pq-zero-knowledge.md#pqzh-transcript) |
| Fiat–Shamir transcripts, ids, digests | Keccak-256 (e.g. `SCAAS-PQZH-LIGERO-V1`, `proofSystemId`), SHAKE128 (the public matrix `A`), SHAKE256 (constants, prover randomness) | random oracle / collision resistance | same |
| Amount memo | HKDF-SHA256 keystream (`PQZ/memo/v1`, the 32-byte `sendCounter` word, owner 2026-12-02) | PRF | `pqz-core/ffi/src/memo.rs` |
| Key model | registry key `PRECOMPILE`; shared `OFFCHAIN` key with a sealed opening and holder-signed rollover; optional per-token `OFFCHAIN` key | the owner's three-key ruling | CTR-PQZ-41 and the three-key spec |

**The homomorphism.** MLWE-BFV-add is additively homomorphic only: `Enc(a) + Enc(b) = Enc(a + b)`. A transfer adds a
credit to the receiver's ciphertext and subtracts from the sender's without decrypting; the PQZL proof shows the new
ciphertexts are well formed and that the amounts balance. No ciphertext multiplication, so no relinearisation keys and
no bootstrapping; CKKS (approximate, decryption leaks noise) and TFHE were rejected (CTR-PQZ-02). The plaintext is a
64-bit value as 16 base-16 digits in the low coefficients; `K_MAX` bounds how many credits an account takes between
refreshes so the accumulated noise always decrypts (the noise budget).

**Parameters (default set `n2304-kmax4096`, our chains;** [SET.md](../../pqz-core/params/sets/n2304-kmax4096/SET.md)**):**
ring `R_q = Z_q[X]/(X^64 + 1)`, module rank `k = 36` (LWE dimension 2304), `q ≈ 2^45.80` prime with `q ≡ 9 mod 16`
(a 4-way NTT split, which LNP22's challenge invertibility needs), `Δ = ⌊q / 2^18⌋`, secrets CBD(1), errors CBD(20),
`K_MAX = 4096`. Security target: every estimated attack on the encryption MLWE and on the proofs' MSIS / MLWE costs at
least Kyber-512's (core-SVP block size β ≥ 450); the encryption without hints estimates at β 496. The other sets
(`n2048-kmax1024`, `n2560-kmax16384`, `n2816-kmax65536`) are for customer chains.

**Why the no-oracle rule.** IND-CPA lattice encryption gives no protection against chosen ciphertexts: about 288 crafted
decryption queries recover the key. Hence ARCH-POS-13: nothing decrypts a ciphertext someone else chose and lets them
learn anything about the result.

**MSIS and MLWE in one line each.** MSIS: given a random public matrix `A` over the ring, find a short `z ≠ 0` with
`A·z = 0 mod q`; a prover that cheats or opens a commitment two ways yields such a `z`. MLWE: `A·s + e` with small `s, e`
is indistinguishable from uniform; it hides the plaintexts and the committed witnesses. The estimator's β is the BKZ
block size the best known attack needs; the 2026-12-02 rerun (early audit PQL-1/2) moved no parameter and no β.

## 2. PQZ anonymity pool (O4) adds

| Role | Primitive | Assumption | Source |
|---|---|---|---|
| In-circuit hash: note tree, nullifiers, key chain `ask → ak → o → a`, memo pads | **Poseidon2 over `F_q`** in two instances: a Cauchy MDS matrix (`hashMatrix = 0`) and the Poseidon2 matrix (`= 1`); constants from SHAKE256 by label | one-way, PRF on a secret input, collision resistance | [pool hash note](2026-11-30-pqz-pool-hash.md), PQP-10 |
| Pool proofs (withdraw, ragequit, in-pool transfer, link) | PQZH (Ligero) over the pool relations, 31 opTags per set | as PQZH | `2026-11-30-pqz-anonymity-core.md`, `-verify.md` |
| Payment KEM (private receiving) | **ML-KEM-1024 + X25519** hybrid, clients only | IND-CCA of the combination (broken only if both parts are) | PQP-80, ZAP-54 |
| Delivery and creator-memo sealing | **AES-256-GCM-SIV**, zero nonce, single-use key, AAD with `chainUid` and the token | AEAD (nonce-misuse resistant) | PQP-81 |
| Key tree: `poolSeed`, `fvkSeed`, `ivkSeed`, `ivkSeed_v`, the payment KEM root | labelled derivations (HKDF) from the BIP-39 seed | seed entropy; one-way and mutually separated outputs (assumptions A1–A5) | PQP-11, PQP-90 |
| Signatures on payment requests and KEM records | the UA's own kind (section 4) | EUF-CMA | PQP-80 |

What each view tier can and cannot compute is stated as guarantees G1–G6 under those assumptions (PQP-11), with a
non-exhaustive list of known disclosures in the overview.

**The point to watch:** Poseidon2 over our own field `F_q` is a parameter choice of ours. Its analysis is the pool hash
note above and the specs' review rounds; no outside cryptanalysis of these instances exists.

## 3. Zether pool (classical, not post-quantum; Zether is not PQZ)

| Role | Primitive | Assumption | Source |
|---|---|---|---|
| Account balances | ElGamal on BLS12-381 | DDH in the BLS12-381 groups | [zether.md](../contracts/zether.md) |
| Transfer proofs | Bulletproofs (range) and Σ-protocols, one merged MSM over EIP-2537 | discrete log | CTR-ZTH-* |
| Pool proofs | PLONK (BLS12-381) and LegoGroth16 for the commitment link | pairing assumptions, trusted setup where stated | `2026-11-30-zether-anonymity-core.md` |
| In-circuit hash | `hash2` with domain tags (`OWNER`, `NF`, `RHO`, `LEAF`, …) | as section 2 | ZAP-28 |
| Payment KEM, sealing | the same ML-KEM-1024 + X25519 and AES-256-GCM-SIV, family 1 | as section 2 | ZAP-54, ZAP-55 |
| Keys | EIP-2333 derivation | discrete log | [zether.md](../contracts/zether.md) |

A quantum computer breaks Zether's confidentiality (and the pool's discrete-log parts) retroactively; PQZ exists for
that case.

## 4. UA signatures (every operation, PQZ and Zether)

ML-DSA-65 / ML-DSA-87, Falcon-512, secp256k1 ECDSA, P-256 (WebAuthn), BLS12-381 multi-signatures, MuSig2, FROST, and
`msig` quorums of these. Rules: [accounts.md](../contracts/accounts.md).

## 5. Amount limits: PQZ and Zether

Amounts are counted in **shielded units**. **Decimals** below are the shielded side's decimals,
chosen per token and at most the underlying token's; `shieldScale = 10^(underlying decimals − decimals)` raw units make
one shielded unit (CTR-ZTH-04, which PQZ takes as is). Example: an 18-decimal token with 6 decimals shielded has
`shieldScale = 10^12`.

**Three figures per design.**

| | PQZ | Zether |
|---|---|---|
| Total shielded supply of one token (the cap) | `maxShielded ≤ 2^62` ≈ 4.61·10^18 units (CTR-PQZ-17) | `maxDecryptableShielded ≤ 2^54` ≈ 1.80·10^16 units (CTR-ZTH-26) |
| One transfer, proof bound | `< 2^64` ≈ 1.84·10^19 units (16 base-16 digits) | `< 2^64` ≈ 1.84·10^19 units (64-bit range proof) |
| One transfer, in practice | the sender's balance, so at most the cap: 2^62 units | the sender's balance, so at most the cap: 2^54 units |

**In whole tokens, by decimals:**

| Decimals | PQZ supply | PQZ one transfer, proof bound | PQZ one transfer, in practice | Zether supply | Zether one transfer, proof bound | Zether one transfer, in practice |
|---|---|---|---|---|---|---|
| 0 | ≈ 4.61·10^18 | ≈ 1.84·10^19 | ≈ 4.61·10^18 | ≈ 1.80·10^16 | ≈ 1.84·10^19 | ≈ 1.80·10^16 |
| 2 | ≈ 4.61·10^16 | ≈ 1.84·10^17 | ≈ 4.61·10^16 | ≈ 1.80·10^14 | ≈ 1.84·10^17 | ≈ 1.80·10^14 |
| 6 | ≈ 4.61·10^12 | ≈ 1.84·10^13 | ≈ 4.61·10^12 | ≈ 1.80·10^10 | ≈ 1.84·10^13 | ≈ 1.80·10^10 |

Neither design has a separate per-transfer cap: one transaction moves any amount up to the sender's balance, so a large
payment is not split and its size is not revealed by a count of transactions.

**Why the proofs accept up to `2^64` although the supply is smaller.** Both designs prove each amount and each new
balance in the range `[0, 2^64)` (PQZ: 16 base-16 digits; Zether: a 64-bit range proof). That range is a soundness
check, not a business limit: it stops a negative amount that wraps around modulo `q` (PQZ) or the group order `r`
(Zether) from minting value. The usable limit is the stricter supply cap, which every balance, and so every transfer,
stays under. The cap sits below `2^64` on purpose:
- **PQZ (`2^62`):** balance + amount + fee must stay below `2^64` for every honest state, so the range proofs always have
  room (completeness), and values fit a signed 64-bit integer in clients.
- **Zether (`2^54`):** Zether decrypts by solving a discrete logarithm (BSGS), so every balance must stay small enough to
  search: `2^54` takes ≈ 1.3·10^8 steps, minutes on one CPU core; `2^64` would take about 50 minutes per core
  (zether.md, "Raising the bound further").

PQZ decrypts its 16 digits directly and has no decryption bound; its total is therefore `2^8` = 256 times Zether's.

For scale: with 0 decimals, a VND token on Zether holds about 1.8·10^16 đồng, roughly 1.6 times Vietnam's annual GDP
(about 1.1·10^16 đồng); on PQZ about 4.6·10^18 đồng.

### 5.1 Widening PQZ amounts to 128 bits (estimate, 2026-12-02; not measured)

Raising `maxShielded` towards `2^64` gains only a factor of 4 (balance + amount + fee must stay below `2^64`) and loses
signed 64-bit values in clients. The real option is a 128-bit plaintext: 32 base-16 digits in coefficients 0..31 of `v`.
`v` has 64 coefficients, so the ciphertext, the keys, `q`, `Δ`, `K_MAX` and the per-coefficient noise budget stay as
they are (the budget is still to be recomputed to confirm).

**Witness growth** (`R_TX` at `n2304-kmax4096`; the binary part of the witness, from the set's `tx_params.sage`):

| Part | 64-bit (now) | 128-bit |
|---|---|---|
| amount and new-balance digits | 64 + 64 bits | 128 + 128 bits |
| digit sums `M_i` (16 bits each) | 16 × 16 | 32 × 16 |
| carries (13 bits) | 15 × 13 | 31 × 13 |
| per-coefficient noise `e_T` (27 bits) | 16 × 27 | 32 × 27 |
| **binary bits** | **1,011** (16 polynomials) | **≈ 2,035** (32 polynomials) |
| `m1` (witness polynomials) | 163 | ≈ 179 (+10 %) |

The bulk of the witness (key and encryption noise, 144 polynomials; the `e2` blocks) does not change.

**Basis.** Across the set's relations a witness polynomial adds about 210–250 B of proof (codegen figures in `e-s1.txt`:
`tx` m1 163 → 48.7 KB, `txm40` m1 168 → 50.0 KB, `txm80` m1 248 → 67.5 KB, `txm8` m1 328 → 84.0 KB).

| | Now (64-bit) | 128-bit (estimate) | Change |
|---|---|---|---|
| TRANSFER proof | 46.7 KB | ≈ 50–51 KB | ≈ +8 % |
| BURN proof | 45.8 KB | ≈ 49–50 KB | ≈ +8 % |
| REGISTER, DISCLOSE proofs | 30–31.5 KB | about the same | ~0 (no amount digits) |
| op 7, M = 8 proof (largest) | 80.3 KB | ≈ 85–86 KB | ≈ +6 %; still under `MAX_PROOF` 98.3 KB |
| ciphertext, public key | 18.6 KB / 18.4 KB | the same | 0 |
| prover and verifier time | — | ≈ +5–10 % | in proportion to `m1`; not measured |
| calldata gas per transfer | — | ≈ +60,000–250,000 | the ≈ 4 KB of extra proof only; depends on the chain's calldata price |
| PQZH (Ligero) proof | 293 KB (M = 4) | perhaps +10–25 % | the range constraints double; hard to estimate, to be measured |
| security (β) | 464–472 | about the same | `kmsis` may step once on the large relations; the codegen run would show it |

**Verdict.** Technically cheap (proofs +6–8 %), because the amount digits are a small part of the witness. The cost is
the work: byte formats change at every layer (`uint64` → `uint128` in contracts, statements, ffi, node, `ua-rs`,
clientkeys, every `ua-*` client, the SDK), the pool relations need more limbs (amounts are `F_q` elements, `q ≈ 2^45.8`),
a new `proofSystemId`, every vector regenerated, the full gate at the four sets, and a new audit of the changed code. Not
planned; 2^62 with per-token decimals covers every currency token in view. The owner decides if a use case appears.

## 6. Summary of assumptions

PQZ and its pool rest on MLWE and MSIS (lattices), Poseidon2 over `F_q`, Keccak-256 / SHAKE / SHA-256, ML-KEM-1024 with
X25519, AES-256-GCM-SIV, and the UA's signature kind. Zether and its pool rest on discrete log and pairings over
BLS12-381 plus the same KEM and AEAD.
