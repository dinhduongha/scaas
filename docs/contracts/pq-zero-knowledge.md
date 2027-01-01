# PQZ — Post-Quantum Zero-knowledge — on private/PoA chains

**Name (owner 2026-10-15):** PQZ stands for **Post-Quantum Zero-knowledge**: a post-quantum zero-knowledge proof engine (two proof systems, PQZL on lattices and PQZH on hashes, behind one precompile). Its first application is the confidential token specified here, which follows the Zether model (encrypted balances and amounts, visible identities); "PQ Zether" was the historical name. The proof system is not a general-purpose ZK system: each operation has its own fixed relation. This file was `pq-zether.md` before the pqz-core layout move; generated strings that still cite that name change with the next vector generator pass.

Status: **SPECIFIED, UNAUDITED**; nothing of PQZ is deployed on a public chain; the proof engine (`pqz-core`,
both proof systems), the precompile boundary `pqz-ffi` and the frozen vectors are built (P6d, P6e; byte layouts in
[serialization v1](#serialization)), and the token contracts are built on the test chains, including the state redesign of plan 5h
part A (ciphertexts in state, unbounded ordered queue, proof-free shield, `SHIELD_POOL`, `mtx*` names; today's parameters, §7);
the 16k parameters and their one `proofSystemId` bump (part B), node integration and clients are not (classical Zether is BUILT,
unaudited, [CTR-ZTH-0052](zether.md#CTR-ZTH-0052)). The PQZ verifier mode (group 3f, [§9.5](#pqz-verifier-mode)) is BUILT in the contracts
(`OFFCHAIN` tokens on chains without the precompile), and its node rows, `clientkeys` and the PQZ verifier (off-chain) are BUILT
(T46–T48). Every size, proof length and gas figure below marked *estimate* is replaced by
measurement before the parameters freeze. Notation: `R = Z[X]/(X^64 + 1)`, `R_q = R/qR`; `s`, `r`, `e` are vectors in
`R^32` (2048 integer coefficients); `a^T b` for vectors in `R_q^32` is `Σ_j a_j·b_j ∈ R_q`; `x[i]` is coefficient `i`
of a ring element; `‖·‖` is the ℓ2 norm over all integer coefficients (centred representatives); `be8(x)` = 8-byte
big-endian; everything else as in [zether.md](zether.md) (`‖`, `be32` = a 32-byte word, `be4` = 4 bytes, `u8`, ASCII strings without
terminator).

**Contents**

1. [Overview](#1-overview)
2. [Scope and gate](#2-scope-and-gate)
3. [Constraints and research](#3-constraints-and-research)
4. [Encryption scheme MLWE-BFV-add](#4-encryption-scheme-mlwe-bfv-add)
   - 4.1 [Parameters](#parameters)
   - 4.2 [Algorithms](#42-algorithms)
   - 4.3 [Noise and digit budget (worst case)](#43-noise-and-digit-budget-worst-case)
   - 4.4 [Sizes](#44-sizes)
   - 4.5 [Shared randomness against malicious recipients](#45-shared-randomness-against-malicious-recipients)
5. [Encodings shared by contract, precompile and clients](#5-encodings-shared-by-contract-precompile-and-clients)
6. [Keys, the UA attribute and authorization](#6-keys-the-ua-attribute-and-authorization)
7. [Protocol](#7-protocol)
   - 7.1 [State (per `(UA, token)`)](#71-state-per-ua-token)
   - 7.2 [Register (the UA registry)](#72-register-the-ua-registry)
   - 7.3 [Shield](#73-shield)
   - 7.4 [Transfer](#transfer)
   - 7.5 [Burn and refresh](#75-burn-and-refresh)
   - 7.6 [Rollover](#76-rollover)
   - 7.7 [Statement layout](#77-statement-layout)
   - 7.8 [Events and indexing](#78-events-and-indexing)
   - 7.9 [Disclosure](#disclosure)
   - 7.10 [Authorization check](#authorization-check)
   - 7.11 [Meta-transactions](#711-meta-transactions)
   - 7.12 [PQZ proof path](#pqz-proof-path)
8. [Proof engine `pqz-core`](#8-proof-engine-pqz-core)
   - 8.1 [Serialization v1](#serialization)
9. [On-chain verifier](#9-on-chain-verifier)
   - 9.1 [Precompile `PQZ`](#91-precompile-pqz)
   - 9.2 [Precompiles `MLDSA44` and `MLDSA65`](#92-precompiles-mldsa44-and-mldsa65)
   - 9.3 [Gas model](#93-gas-model)
   - 9.4 [Contracts](#94-contracts)
   - 9.5 [PQZ verifier mode (OFFCHAIN)](#pqz-verifier-mode)
   - 9.8 [Precompile `FNDSA_MULTI` and its core (`fndsa512-multi`)](#fndsa-multi)
   - 9.9 [The anonymity pool: the rules it changes here](#pqz-pool)
10. [Chain integration (Nethermind precompile on the SCaaS testnet)](#10-chain-integration-nethermind-precompile-on-the-scaas-testnet)
11. [Provers](#11-provers)
12. [Threats](#threats)
13. [Hybrid path and migration](#13-hybrid-path-and-migration)
14. [Vectors and tests](#14-vectors-and-tests)
15. [References](#15-references)

## 1. Overview

<a id="overview"></a>

**What it is.** A second confidential-token class, `PqzToken`, with the classical Zether *shape* (identity visible,
ring size 2, amounts and balances encrypted, fee as a public scalar, sender/receiver/auditor disclosure), rebuilt on
module-lattice assumptions:

| Layer | Classical Zether (BUILT) | PQZ (this file) |
|---|---|---|
| Balance encryption | lifted ElGamal on bn254 / BLS12-381 G1 | additive module-LWE, BFV-style scaling `Δ`, digit-packed plaintext ([encryption](#encryption)) |
| Validity proofs | Σ-protocol + 2 Bulletproofs (`n_v = n_b = 64`) | one LNP22 lattice proof per op ([proof engine](#proof-engine)): key, encryption, decryption and integer-carry relations with exact norms |
| Verification | Solidity + bn254/BLS precompiles | per token at creation ([CTR-PQZ-0027](#CTR-PQZ-0027)): `PRECOMPILE`, a native precompile on the SCaaS testnet (`PQZ`, `0x5caa5…0f01`), same PQZL core as the prover: the C core today, the byte-equal Rust crate `pqzl` once its port is verified (owner 2026-10-18) ([CTR-PQZ-0009](#CTR-PQZ-0009), [CTR-PQZ-0010](#CTR-PQZ-0010)); or `OFFCHAIN`, a verdict signed by the token's verifier UA, which replaces soundness by trust in that UA ([§9.5](#pqz-verifier-mode), threat T27); confidentiality on an `OFFCHAIN` token depends on its key class ([CTR-PQZ-0037](#CTR-PQZ-0037)): `offchain-shared` and an `offchain-token` with the sealed opening expose no key if the wallet follows the holder check, an `offchain-token` without it exposes that token's key to its verifier (accepted, [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)'s Change) |
| Authorization | the key is the UA; its spends need the proof alone (the legacy registry's 8 `AuthScheme`s are in `legacy/ua3/`) | the PQ signing UA that carries the PQZ key: `mldsa65` (default), `mldsa44`, `fndsa512` or a PQ-dominant `msig` (hybrid, t-of-n), signing `authDigest` through `requireAuthorized` ([CTR-PQZ-0012](#CTR-PQZ-0012)) |
| Relaying | ERC-20 on the one base `ERC20MetaTx`: allowlisted self-calls through `mtxExecute`, outer fee `NONE`/`FIXED` from the public balance, `envelopeBinding` in the statement ([CTR-ZTH-0034](zether.md#CTR-ZTH-0034); built: `ZetherMetaTx` with `OP_ZTRANSFER`/`OP_ZBURN`) | the same base, self-call and rules ([CTR-PQZ-0015](#CTR-PQZ-0015), [CTR-PQZ-0021](#CTR-PQZ-0021)), plus the UA path's `UAMetaTransaction` so a PQ UA pays the outer fee |
| Decryption | BSGS discrete log, device cache, `zether-read-balance` | direct rounding, microseconds, exact; no BSGS, no cache needed ([CTR-PQZ-0016](#CTR-PQZ-0016)) |
| State | points in storage | every ciphertext in contract state (one SSTORE2 op blob per debit, one slot per pending entry, a materialised `acc`), an unbounded ordered pending queue; public amounts (`mtxShield`) as TRIVIAL queue entries, value held in `SHIELD_POOL`; public keys in SSTORE2 ([CTR-PQZ-0007](#CTR-PQZ-0007), [CTR-PQZ-0006](#CTR-PQZ-0006)) |
| Chains | any chain with the BLS12-381 precompiles ([CTR-ZTH-0052](zether.md#CTR-ZTH-0052)) | no chain-id allowlist (owner ruling 2026-10-31): `PRECOMPILE` tokens need the constructor self-test through the precompile, `OFFCHAIN` tokens run on any EVM chain (never Hedera); both carry the registry's `chain_uid` in every statement ([CTR-PQZ-0001](#CTR-PQZ-0001), [CTR-PQZ-0027](#CTR-PQZ-0027), [NET-ALL-0022](../networks/README.md#NET-ALL-0022)) |

**Cost.** Ciphertext 16,512 B, public key 16,384 B at `n2048-kmax1024` (18,432 / 20,480 / 22,528 B at the other sets), transfer proof 42,762 B in PQZL and ≈ 231 KB in PQZH (the
frozen vectors, [sizes](#44-sizes)). A PQZL transfer is ≈ 77 KB of
calldata and ≈ **2.8 M gas** while the p99 verify time stays under ≈ 11 ms (the EIP-7623 calldata floor binds,
[gas](#gas)), rising to ≈ 7.5 M at the former 50 ms kill threshold (the limit is 60 ms since 2026-10-14; gas is
recalibrated in P6f) — the same order as classical Zether's measured 3.29–3.36 M.
Since plan 5h the ciphertexts are in contract state, so a debit carries no `acc` or `inline` calldata and a received credit is
rolled in by a permissionless `mtxRollOver(ua, n)` at ≈ 36 k gas per entry ([rollover](#rollover-op); contract-side gas of
every operation in [gas](#gas-state), numbers measured on the built token). Security of the encryption: primal-uSVP block size β ≈ 476 (core-SVP 139 classical / 126
quantum; Kyber-512 is 406 → 118 / 107 under the same script, [parameters](#parameters)).

**What it protects.** Amounts and balances stay confidential against a future quantum adversary (no
harvest-now-decrypt-later (HNDL) on ciphertexts, [threats](#threats)), and validity (no money printing) rests on
MSIS/MLWE instead of discrete log — a quantum adversary against classical Zether does not only *read* balances, it can
*forge* Σ/Bulletproof proofs and mint. What stays classical is listed under [threats](#what-stays-classical) (Clique
block signer, relayer lane keys, public ERC-20 legs, and a v1 envelope signer, which can only spend its public balance
and nonces).

## 2. Scope and gate

<a id="scope"></a>
<a id="scope-gate"></a>
<a id="CTR-PQZ-0001"></a>**CTR-PQZ-0001** — **Scope and gate** (owner). PQZ is a separate token class (`PqzToken`, plus kind
`0x0142` in the [UA registry](accounts.md#registry)), never an upgrade of `ZetherToken`.
No chain-id allowlist (owner ruling 2026-10-31: PQZ is open on every chain that meets the requirements): the gate is
capability only — every `PRECOMPILE` token's `initialize` runs the precompile self-test ([self-test](#self-test)), whatever the
chain id; a chain without the precompile (today every chain but the SCaaS testnet), or with one built for another set,
fails it. An `OFFCHAIN` token ([CTR-PQZ-0027](#CTR-PQZ-0027)) runs no self-test and never calls the precompile, on any chain: its
proofs are accepted on its verifier UA's signed verdict, with the trust model stated there. **And** the chain is identified by its `chain_uid` ([NET-ALL-0022](../networks/README.md#NET-ALL-0022); derived from the genesis
hash and the chain id from 2026-12-02, BUILT):
`PqzToken.initialize` copies `registry.chainUid()` (a registry constructor immutable, `≠ 0`) into an
immutable `chainUid`, which enters every statement and `entryRef`, so no proof, authorization or disclosure verifies on
another chain with the same chain id; the UA registration PoP is portable and carries no chain (UA-8, [CTR-UA-0007](accounts.md#CTR-UA-0007)); the chain binding lives in the statements and tokens above and in the registry's `UAAuth` domain.

The node binds registry, `chainUid()` and the word derived from the RPC's block 0 and chain id per chain profile (BUILT 2026-12-02) and refuses a mismatch.
`OpenFactory.tokenKindEnabled(NORMAL_PQZ / WRAPPED_PQZ)` starts `false` (`setTokenKindEnabled`, plan 5g-Z2; was `pqzEnabled`). NatSpec and docs: **UNAUDITED**. The SCaaS testnet is
the owner's named target and runs our client. The owner moved the private chain off its former id 9000 because 9000
is also Evmos Testnet, a public chain; 22779 is not assumed unique either, hence `chain_uid`. The self-test is what
keeps `PRECOMPILE` tokens off chains whose client is not ours. **Public chains** (owner, 2026-10-08; 2026-11-06, O1): PQZ is
meant for public chains too, and the route there is a lattice-verification precompile **on that chain**, which SCaaS waits
for, **or `OFFCHAIN` mode** with [CTR-PQZ-0027](#CTR-PQZ-0027)'s trust model — no
Solidity verifier split over transactions, no STARK-wrapped proof and no SCaaS appchain is planned. Once a chain
offers such a precompile and passes the self-test, PQZ runs there with no code change; the price calibration of its
precompile ([CTR-PQZ-0011](#CTR-PQZ-0011)) is that chain's part.

**Release gates before any production or commercial use** (owner): **licence/patent clearance**, gate **G-LIC** (LaZer is MIT without
an explicit patent grant; LNP22-family techniques come from IBM Research; GMP/MPFR are LGPL and must be absent from
every shipped artifact after the engine rewrite; plus the chosen ML-DSA implementations' licences) **and** a
cryptographic audit ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)). Development and research continue without them; nothing holds
real funds until both are recorded as passed. Classical Zether is a separate item with its own rule
([CTR-ZTH-0052](zether.md#CTR-ZTH-0052)). `OFFCHAIN` mode discharges neither gate: G-LIC and the cryptographic audit apply to it as
to `PRECOMPILE` (the PQZ verifier (off-chain) runs the same `pqz-ffi` verifier).

The licence gate **G-LIC**: legal review of LaZer (MIT, no patent grant) and any code retained from it; LNP22-family IP (IBM
Research); GMP (LGPLv3/GPLv2) and MPFR (LGPLv3): confirm from link maps that no shipped artifact (`libpqz.so`, WASM
module, iOS/Android libraries) contains them, or else record the static-linking/relinking duties — the CI-only
upstream cross-check runner ships nothing; HEXL Apache-2.0 notice if any of its code is retained; ML-DSA and WASM
toolchain licences; written clearance. It may start any time and does not block development.

Owner requirements addressed here: implement-grade post-quantum confidential balances like Zether, on lattice
homomorphic encryption (BFV/BGV, compared with TFHE/CKKS) plus lattice ZK proofs; target private/PoA chains (gas
limit, block size, precompiles are ours) but keep gas reasonable; gate off public chains like classical Zether, label
UNAUDITED; decide Solidity lattice ops vs a custom precompile vs an off-chain co-processor; a hybrid classical-now +
PQ migration path against HNDL; key, ciphertext, proof sizes and verify cost; an account/key model consistent with
the Universal Account (kind-tagged ids, one key = one purpose, hardened per-kind derivation); authorization by
ML-DSA/Falcon verified on chain by precompile; interaction with existing Zether (curves, `n_v = 64`, registry,
`ITransferDisclosure`, BSGS/balance cache), relayer/meta-tx, node, clientkeys, prover; `PqzToken` follows
`IERC20MetaTx`; per-family availability, private EVM first.

## 3. Constraints and research

<a id="constraints"></a>

**Why classical Zether cannot be patched.** ElGamal and Bulletproofs both rest on discrete log in G1; Shor breaks both,
and breaks every ciphertext already recorded (*"no PQ path; a new protocol is required, not a new signature"*). The
legacy registry's `PQ_COMMITMENT` auth scheme (#6) protects only future control of an account, never past amounts. A
private chain lowers exposure (only participants see state) but does not remove it: any participant that archives the
chain holds the ciphertexts. Hence a new protocol, deployed beside the classical one.

**Homomorphic encryption candidates.** What Zether needs from the encryption is small: `Enc`, `Add` (credits), and a
decryption **relation** a prover can show in zero knowledge. No ciphertext multiplication, no rotations, no
bootstrapping.

| Scheme | Arithmetic | Fit for "owner-key confidential balance" | Why not / why |
|---|---|---|---|
| **BFV** (Brakerski/Fan–Vercauteren, RLWE) | exact mod `t`, MSB encoding `Δ·m + e` | yes | Decryption relation `v − u·s = Δ·M + e` has independent bounds on `M` and `e`: simplest to prove. **Chosen in its additive-only, module form** ([CTR-PQZ-0002](#CTR-PQZ-0002)) |
| **BGV** (RLWE) | exact mod `t`, LSB encoding `m + t·e` | yes | Equivalent for additions; the relation couples `m` and `e` through `t`, which makes the norm argument and the integer-carry relation less direct. No gain |
| **CKKS** (RLWE) | approximate | **no** | Money must be exact; CKKS decryption leaks noise and is broken in the IND-CPA^D model ([Li–Micciancio](https://eprint.iacr.org/2020/1533)) |
| **TFHE / FHEW** (LWE + bootstrapping) | gate/LUT, comparisons on ciphertexts | **different model** | Enables fhEVM-style tokens: balances under one **network** key held by a threshold KMS, comparisons done homomorphically. Confidentiality then rests on the KMS quorum, not on the owner's key — not Zether. Zama's input ZKPoK (`tfhe-zk-pok`) is pairing-based ([docs.rs](https://docs.rs/crate/tfhe-zk-pok/latest), [fhEVM inputs](https://docs.zama.ai/protocol/solidity-guides/smart-contract/inputs)), so input validity is not PQ-sound; `tfhe-rs` is BSD-3-Clause-Clear and **commercial use needs Zama's patent licence** ([docs.rs/tfhe](https://docs.rs/crate/tfhe/)) |
| ML-KEM (FIPS 203) as-is | KEM with FO transform | no | The FO re-encryption check destroys homomorphism; `q = 3329` leaves no headroom for additions. Its inner K-PKE is exactly our base scheme with a larger modulus |

Exact-FHE implementations with a *noticeable* decryption-failure probability allow key recovery
([Cheon–Choe–Passelègue–Stehlé–Suvanto 2024](https://eprint.iacr.org/2024/127)). PQZ parameters are therefore set by
**worst-case** noise bounds over proven witness norms ([noise](#noise)): decryption of an accepted state **cannot**
fail, so there is no failure oracle ([CTR-PQZ-0003](#CTR-PQZ-0003)).

**Lattice zero-knowledge proof systems.**

| System | Statement form | Proof size (published) | Prove / verify | Maturity, code | Fit |
|---|---|---|---|---|---|
| **LNP22 "Lantern"** ([ePrint 2022/284](https://eprint.iacr.org/2022/284), CRYPTO 2022) | short `s` with `As = t mod q`, exact ℓ2 norms, binary/quadratic relations, linear relations | ~14 KB reference statement (LaZer abstract); MLWE-secret proof ~29 KB in the TU Graz Sage implementation ([Lantern notebook](https://lattice-zk.isec.tugraz.at/)) | C: fractions of a second (Lether); Sage: ~35 s | **LaZer** C + Python, MIT ([GitHub](https://github.com/lazer-crypto/lazer), [ePrint 2024/1846](https://eprint.iacr.org/2024/1846), CCS 2024); **x86-64 + AVX-512 + AES-NI only**; links GMP, MPFR and Intel HEXL | **Chosen** ([CTR-PQZ-0009](#CTR-PQZ-0009)): our relations are linear with exact norms, witness ≈ 8 k short coefficients |
| **LaBRADOR** ([ePrint 2022/1341](https://eprint.iacr.org/2022/1341), CRYPTO 2023) | R1CS / dot-product constraints, recursive | ~58 KB for R1CS of 2^20 constraints | verifier linear-ish, recursion-heavy prover | in LaZer | Floor ≈ 50 KB gives nothing for small statements; original is not zero-knowledge. Future: block-level aggregation of many transfers |
| **Greyhound** ([ePrint 2024/1293](https://eprint.iacr.org/2024/1293), CRYPTO 2024) | polynomial commitment (with LaBRADOR) | 53 KB at degree 2^30 | `O(√N)` verifier | research code | A PCS, needs a full SNARK around it; no gain at our size |
| **MatRiCT / MatRiCT+** ([2019/1287](https://eprint.iacr.org/2019/1287), [2021/545](https://eprint.iacr.org/2021/545)) | UTXO RingCT, binary proofs | tens of KB (MatRiCT+ 2–18× shorter than MatRiCT) | sub-second | research | UTXO + ring anonymity; Zether is account-model with ring size 2 |
| **LNS20 integer relations** ([2020/1183](https://eprint.iacr.org/2020/1183), CCS 2020) | additions/multiplications of committed integers with carries | smallest PQ for 512-bit integers (abstract) | fast | research | The digit-carry technique used for `b' + v + fee` ([transfer](#transfer)), expressed inside LNP22 |
| Hash-based (Ligero, STARK) | arbitrary circuits | 100–300 KB class | prover seconds to tens of seconds for ring arithmetic in-circuit | mature Rust (Plonky3, Winterfell) but zero-knowledge is not the default mode | Fallback only (kill criterion, [CTR-PQZ-0009](#CTR-PQZ-0009)) |
| "PQ inside a pairing SNARK" | — | small | cheap on chain | — | **Rejected**: soundness is pairing-based |

**Prior art for the whole protocol.** **Lether** ([ePrint 2026/076](https://eprint.iacr.org/2026/076), ACM CCS 2026;
Wang, Esgin, Steinfeld, Yiu) is the first practical lattice account-model protocol in the Anonymous Zether paradigm:
verifiable *refreshable* additively-homomorphic multi-message multi-recipient encryption (mmPKE), LNP22 via LaZer,
moduli ≤ 60 bits, ~68 KB per transaction of which ~51 KB proof, refresh overhead ~1.3 % amortized, prove and verify
each a fraction of a second. PQZ is the same family **without anonymity** (no ring, no linkable tags), which is why
its proof should be smaller. Only Lether's abstract was available (the ePrint PDF refused automated download); the full
text is reconciled with these parameters before they freeze. Multi-recipient shared randomness is the mKEM technique
of [Katsumata–Kwiatkowski–Pintore–Prest 2020](https://eprint.iacr.org/2020/1107).

**Signatures for authorization.**

| Scheme | pk | sig | Standard | EVM verification |
|---|---|---|---|---|
| **ML-DSA-65** | 1,952 B | 3,309 B | FIPS 204 (final 2024) | Solidity 1.23 M gas for ML-DSA-44 ([Fireblocks](https://www.fireblocks.com/blog/post-quantum-signatures-ethereum-cheaper-gas)), 8.09 M (ZKNox ETHDILITHIUM); precompile drafts [EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) (0x12/0x13, 4,500 gas, expanded pk) and [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355) (0x12–0x14, ML-DSA-65 9,000 gas, `pk ‖ sig ‖ msg`, pure ML-DSA, empty context) — **both drafts claim 0x12/0x13** |
| ML-DSA-87 | 2,592 B | 4,627 B | FIPS 204 | as above |
| FN-DSA-512 (Falcon) | 897 B | ~666 B | **FIPS 206 still a draft** (submitted for approval 2025-08-28; final expected late 2026/early 2027, [pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/1HXzjlMUU6Y/m/KNSPqC02BgAJ)); FN-DSA ≠ original Falcon encoding | [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) draft; floating-point signing is hard to make constant-time |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | FIPS 205 | ~0.6 M in Solidity |

**Libraries.**

| Library | Language, licence | Scope | Use in PQZ |
|---|---|---|---|
| LaZer | C + Python, MIT; links GMP (LGPLv3/GPLv2), MPFR (LGPLv3), HEXL (Apache-2.0) | LNP22, LaBRADOR, codegen (Sage + lattice-estimator) | **forked** into `pqz-core`: protocol logic and codegen kept, integer, NTT, sampler, rejection, allocator and error layers rewritten ([CTR-PQZ-0009](#CTR-PQZ-0009)) |
| Lantern notebook (TU Graz) | Python/Sage | LNP22 reference | second oracle for transcript-level tests |
| [fhe.rs](https://github.com/tlepoint/fhe.rs) | Rust, MIT, unaudited | RNS-BFV | reference only — we need ~200 lines of K-PKE-style code, not a BFV stack |
| [OpenFHE](https://github.com/openfheorg/openfhe-development) / [openfhe-rs](https://github.com/fairmath/openfhe-rs) | C++ BSD-2 / Rust bindings (young) | BFV/BGV/CKKS/FHEW | none |
| [Lattigo](https://github.com/tuneinsight/lattigo) | Go, Apache-2.0 | BFV/BGV/CKKS, multiparty | none (Go) |
| tfhe-rs | Rust, BSD-3-Clause-Clear + patent licence | TFHE, fhEVM | none (different trust model, licence) |
| ML-DSA | `pqcrypto`/`fips204`-class Rust crates, liboqs (C) | FIPS 204 | precompile and clients; pick one audited/ACVP-tested implementation |
| [lattice-estimator](https://github.com/malb/lattice-estimator) | Sage | security estimates | parameter freeze |

<a id="why-lazer"></a>
**Why LaZer, and why no equivalent replaces it** (summary of the two tables above; owner asked for it on record,
2026-10-13). PQZ needs additive encryption, a lattice zero-knowledge proof of a valid transfer (non-negative balance,
correct addition, correct key) and proofs small enough for calldata. LNP22 proves exactly those lattice statements
(`As = t mod q`, exact ℓ2 norms, binary/quadratic/linear relations) at tens of KB, and **LaZer is LNP22's reference C
implementation by its authors**, with codegen from relation specifications and lattice-estimator integration, under MIT.
**Lether** (CCS 2026), the closest prior art (account-model lattice Zether), runs LNP22 through LaZer at ~51 KB of proof
and sub-second prove/verify; PQZ drops anonymity, so its proof should be smaller. No other library is a drop-in:
LaBRADOR has a ~50 KB floor and is not zero-knowledge in its original form (kept for later block-level aggregation);
Greyhound is a polynomial commitment needing a SNARK around it; MatRiCT/MatRiCT+ target UTXO ring signatures;
LNS20 is a technique (the digit-carry relation, expressed inside LNP22), not a library; hash-based systems (Plonky3,
Stwo, Winterfell) are mature, and the PQZH design study estimates `R_TX` at ≈ 105–225 KB with sub-second provers and a
hiding mode still to confirm (research note `pqzh-design.md`) — no longer only a fallback: PQZH is the
second proof-system value next to PQZL (owner 2026-10-13, TODO P6-PQZH); a PQ statement inside a pairing SNARK is
rejected (pairing soundness). On the encryption side, OpenFHE / Lattigo / fhe.rs are full FHE stacks where PQZ needs ~200 lines of
K-PKE-style code, and tfhe-rs (fhEVM) is a different trust model (a threshold network key) with a pairing-based input
proof and a patent licence. LaZer is **forked, not linked**: its protocol logic, specifications and codegen are kept,
and the six layers below are rewritten. The landscape was surveyed on 2026-10-06 and re-surveyed on 2026-10-13
(research note `pqz-proof-alternatives.md` §3, §7: prior art and proof backends).

**Hardware fact that drives the build.** LaZer requires AVX-512 and AES-NI and has no portable code path. The
SCaaS testnet host is an **AMD Ryzen 5 7235HS (Zen 3+): AVX2 and AES-NI, no AVX-512** (`/proc/cpuinfo`, 2026-10-06), as
are most phones and every WASM runtime. A verifier that needs AVX-512 cannot run in the node. Hence the portable fork
instead of linking LaZer. The AVX-512 kernels are not the only problem. LaZer `main` at `3330e48` (2026-09-28), read
through the GitHub API on 2026-10-06, depends on:

| Layer | Upstream | Why it cannot ship as is |
|---|---|---|
| Build | `Makefile`: `LIBS = -lm libhexl.a -lstdc++ -lmpfr -lgmp`; `CFLAGS_DEFAULT … -march=native` | host-specific code; C++ runtime; LGPL libraries |
| Integers | `src/int.c`: `int_t` arithmetic on GMP (`mpn_sec_*`, `mpz_t`), multi-limb | GMP in a consensus path and in WASM; LGPL relinking duties |
| Rejection sampling | `src/rejection.c`: `mpfr_exp((−2⟨z,v⟩ + ⟨v,v⟩)/(2σ²))` | MPFR on a secret-dependent value: not constant-time, not bit-exact across platforms |
| Gaussian sampler | `src/grandom.c`: `double` (`exp_small`, `BerExp`) | floating point: x87/FMA/libm differences break byte-exact proofs |
| NTT | Intel HEXL (C++, AVX-512-oriented, Apache-2.0) | no portable path |
| Errors, memory | `ERR()` = `fprintf(stderr, …); abort();` (`src/lazer-in2.h:1680`); `ASSERT_ERR` empty in release; `malloc`/`realloc` | an abort in the node halts the SCaaS testnet ([CTR-PQZ-0010](#CTR-PQZ-0010)); no fixed memory bound |

So the fork keeps LaZer's protocol logic, specifications and codegen, and **rewrites** those six layers for the fixed
PQZ parameters.

**The SCaaS testnet limits that bind the design.**

| Fact | Value | Consequence |
|---|---|---|
| Client | Nethermind 1.39.0, Clique, one signer, 5 s, base fee 0 (chainspec 2026-08-31) | gas is free in money, but still meters block capacity |
| Forks live | through Fusaka + BPO2, incl. EIP-2537, EIP-7951 (secp256r1 at `0x100`), **EIP-7825**, **EIP-7623**, **EIP-7934** | — |
| [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) tx gas cap | 16,777,216 per transaction, independent of block limit | rules out a Solidity lattice verifier ([verifier](#verifier)) |
| Chain id | **22779** (owner 2026-11-26, [NET-EVM-0002](../networks/evm.md#NET-EVM-0002); an earlier id, 9000, is **also Evmos Testnet**, a public chain: [chainlist](https://chainlist.org/chain/9000), [Sequence chainlist](https://docs.sequence.xyz/solutions/chainlist/non-integrated/evmos-testnet)). Chain ids are a registry convention, so 22779 is not assumed unique either | `chainid == 22779` does not prove "our chain"; the precompile self-test, the registry's `chain_uid` ([NET-ALL-0022](../networks/README.md#NET-ALL-0022): derived from the genesis hash and the chain id, BUILT 2026-12-02) in every statement and the node's genesis-hash binding do |
| Block gas limit | 200,000,000 since the reset of 2026-10-22 (genesis `gasLimit` `0xbebc200`, `TargetBlockGasLimit` 200,000,000); 16,777,216 at the time of this table, then an 80 M target (P6f) | gas meters block capacity ([CTR-PQZ-0011](#CTR-PQZ-0011)) |
| [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) calldata floor | `10 × tokens`, token = zero byte 1 / non-zero byte 4 ⇒ 40 gas per non-zero byte | dominates PQZ cost once verification is native |
| [EIP-7934](https://eips.ethereum.org/EIPS/eip-7934) | RLP block ≤ 8,388,608 B | a block can carry at most `gasLimit / 10` calldata bytes (all-zero calldata at the floor); the former 80 M target kept that ≤ 8.0 MB; at today's 200 M limit the gas limit alone no longer bounds a block under 8,388,608 B, so the block producer's own EIP-7934 check is what holds it |
| Tx-pool size limit | 128 KiB is the common client default (geth/reth); Nethermind default `TxPool.MaxTxSize` 131,072; the SCaaS testnet runs 2,097,152 (2 MiB, owner 2026-10-31, [NET-EVM-0010](../networks/evm.md#NET-EVM-0010)) | transfers with inline credits exceed it ([CTR-PQZ-0011](#CTR-PQZ-0011)) |
| Missing transition keys | Nethermind silently ignores unknown keys; `eip1108Transition` was once missing and made `ecMul` 6.4× dearer with no symptom | every PQZ activation is **probed**, never trusted ([CTR-PQZ-0010](#CTR-PQZ-0010)) |

## 4. Encryption scheme MLWE-BFV-add

<a id="encryption"></a>
<a id="CTR-PQZ-0002"></a>**CTR-PQZ-0002** — **Encryption = additive-only module-LWE with BFV-style encoding** ("MLWE-BFV-add"),
implemented in `pqz-core`, not taken from an FHE library. CKKS and TFHE rejected ([constraints](#constraints)). We use
Enc/Add/Dec only; a BFV stack brings relinearization keys and failure probabilities we must not have. The owner's
BFV/BGV (RLWE) choice is met in substance: RLWE `n = 2048` and MLWE `d = 64, k = 32` have the same LWE dimension; the
module form matches the LNP22 proof ring.

### <a id="parameters"></a>4.1 Parameters

> **Built per parameter set (plan 5h Task 8b–8d):** the sets are `pqz-core/params/sets/<set>/` (`n2048-kmax1024` the frozen
> set, whose values CTR-PQZ-0003 below states; `n2304-kmax4096` the default of the node, the library and the contracts;
> `n2560-kmax16384`; `n2816-kmax65536` PQZL only), one set per build, the contracts' set the generated `PqzSet.sol`
> ([§8.1](#serialization)). History: the owner ruled (2026-10-20, CTR-PQZ-0006 Change) `K_MAX = 16,384` with n = 2560 (k = 40),
> Δ = ⌊q / 2^20⌋ and, after owner question Q1, **q = 2^50 − 42,310,535** (prime, q ≡ 9 mod 16, q − 1 = 2^3·19·43·431·5659·70627, so
> PQZH's Ligero domains exist; the first ruled q = 2^50 − 71 has none), Δ = 2^30 − 41, under **one** new `proofSystemId` that
> also carries the B-1 transcript fix, A-2 and the `R_REG` message bound to the UA id ([CTR-PQZ-0009](#CTR-PQZ-0009)). Part A (the
> state redesign, §7) is built on the parameters below; part B regenerates every relation and constant. Derivation, security
> and size tables: spec [`2026-10-20-pqz-state-redesign.md`](../superpowers/specs/2026-10-20-pqz-state-redesign.md) §6.

<a id="parameters"></a>
<a id="CTR-PQZ-0003"></a>**CTR-PQZ-0003** — **Parameters**: `d = 64`, `k = 32`, `q = 2^42 − 215` (prime, `q ≡ 9 mod 16`, so
`X^64 + 1` splits into `l = 4` irreducible factors), `Δ = 2^26 − 1 = ⌊q/2^16⌋`, secrets and encryption randomness
CBD(1), errors CBD(20), norm thresholds 36 / 164 / 64, plaintext = 16 digits base 16, credit cap `K_MAX = 1024`.
Security target, pinned cost model: every attack the pinned lattice-estimator runs on the encryption MLWE and on the
proof's MSIS/MLWE instances costs at least Kyber-512's, under core-SVP **classical** (`0.292β`) **and quantum**
(`0.265β`); in block-size terms β ≥ 450 (Kyber-512 is 406). **One owner-accepted exception (2026-10-15; restated 2026-10-25 with the R0 review fix, finding F-6):** at this set the shared encryption randomness `(r_g, e1_g)` of a multi-recipient transfer `R_TXM` (op 7) carries up to 64 adversarial hints — groups of `s_aud = 2` legs with the auditor (2 legs + their 2 auditor copies, each copy at its own coefficient window, 16 hints per key and window; [CTR-PQZ-0026](#CTR-PQZ-0026)) and of 4 legs without it. DDGR20 gives β 451.92 there (core-SVP 2^132.0 / 2^119.8), the dual_hybrid estimate on the hinted instance 443.92 classical / 444.92 quantum — below the 450 margin, still above Kyber-512's 406. That dual figure is dual_hybrid on LWE(n − h) minus the primal offset uSVP(n − h) − DDGR20(h) [estimate]: the lattice-estimator has no hints, so no hinted dual estimate exists. The exception before the fix read "β 446.0 at 80 hints (groups of 4 + the auditor copy), dual_hybrid not measured"; the hint study measured 437.97 / 438.97 there. The owner widened the exception to dual ≈ 444 and documents `n2048-kmax1024` as **not recommended** (owner 2026-10-25; `pqz-core/params/sets/n2048-kmax1024/SET.md`); the other sets need no exception (`pqz-core/research/code-review-2026-10-25/R0-1-auditor-shared-randomness.md`). Every other instance keeps β ≥ 450 (encryption without hints 476, single-recipient `R_TX` 463.9 with 32 hints, the PQZL proof's MSIS 452–461). Evidence: `pqz-core/pqzl/params/anon/hints-anon.txt`; explanation: `docs/research/pqz-anonymity.md`. **Records per set** (core L0 review 2026-12-02): the numbers of this rule are `n2048-kmax1024`'s; every set's are in `pqz-core/params/sets/<set>/SET.md`, taken from that set's `e-s0.txt` (noise budget, exactness of every norm proof, the Fiat–Shamir rounds), its `e-s1.txt` (the proof's MSIS / MLWE, every relation spec) and, for the encryption instance with hints, `pqz-core/pqzl/params/anon/hints-s.txt` (all four sets at their own `q` and `s_aud`; the hint study, which also states the dual estimate of the exception above). Noise bounds are worst-case over proven norms, so an
accepted state never fails to decrypt. An earlier `q = 2^50 − 1791` reached only β ≈ 374 (core-SVP 109 / 99), below
Kyber-512, and split fully, which defeats LNP22's challenge invertibility. Parameters change **only** with a new
`proofSystemId` and a recomputed noise budget.

**Note (2026-10-13): the v2 verifiers did not enforce the MSIS bound the β ≥ 450 above is for, until the z21 fix.**
LaZer's verifier ([lazer#26](https://github.com/lazer-crypto/lazer/issues/26)), and `pqz_verify_fast` with it, never
bounded `z21`, the part of the commitment opening the proof carries; LNP22 (Fig. 18) and the parameters bound the
whole `z2 = (z21, z22)`. Bounded only by `MAX_PROOF`, `z21` let the extracted MSIS solution grow from ≈ 2^35.3–2^36.0
to ≈ 2^41: the proof's MSIS instances fell to β 286–311 (core-SVP classical 2^83.5–2^90.8), below Kyber-512. No known
attack, nothing deployed; the guarantees that rest on the proofs' knowledge soundness (key uniqueness, the noise
budget, no mint) held only at that weaker level. Both verifiers now check `‖z21‖² + ‖w − γ·w1‖² ≤ B²`; honest proofs
and the transcript are unchanged, so the parameters and the β above stand.

| Name | Value | Note |
|---|---|---|
| Ring | `R_q = Z_q[X]/(X^64 + 1)`, module rank `k = 32` | LWE dimension `n = 2048` |
| `q` | `2^42 − 215 = 4,398,046,510,889` (`0x3FFFFFFFF29`), prime, `q ≡ 9 mod 16` (`2l + 1 mod 4l` with `l = 4`) | `X^64 + 1 = Π_{j<4} (X^16 − ζ_j)`, each factor irreducible ([LS18](https://eprint.iacr.org/2017/523) Cor. 1.2); incomplete NTT, below |
| `Δ` | `2^26 − 1 = 67,108,863 = ⌊q / 2^16⌋` | |
| Secret `s`, randomness `r` | CBD(η = 1) per coefficient (values −1, 0, 1 with probability ¼, ½, ¼) | σ² = ½ |
| Errors `e`, `e1`, `e2` | CBD(η = 20) (σ = √10 ≈ 3.16) | HE-standard error width |
| Norm thresholds | `‖s‖, ‖r‖ ≤ β_s = 36`; `‖e‖, ‖e1‖ ≤ β_e = 164`; `‖e2_j‖ ≤ β_2 = 64` (16 coefficients) | key generation and encryption resample above them; proofs show them exactly |
| Plaintext | `L = 16` digits base 16 in coefficients 0..15 of `v` | 64-bit values |
| `K_MAX` | 1024 units per account between refreshes (proven credits, the account's `acc` units and one reserved plain term, [CTR-PQZ-0006](#CTR-PQZ-0006)) | [noise](#noise) |
| Matrix `A` | global, `A[i][j] ∈ R_q`, from `SHAKE128("SCAAS-PQZ-A-V2" ‖ u8(i) ‖ u8(j))`: read 8-byte BE words, keep the low 42 bits, accept if `< q`, coefficient 0 first | nothing-up-my-sleeve; implementations cache `NTT(A)` (512 KB) at start |

**Multiplication.** `R_q` products use a Kyber-style **incomplete** NTT: two negacyclic layers map a polynomial to its
four residues mod `X^16 − ζ_j`, products there are degree-16 schoolbook (or Karatsuba) mod `X^16 − ζ_j`, and two
inverse layers return. The encryption ring and the proof ring are then the same `R_q`, with no lift to a larger proof
modulus. The challenge-invertibility bound of LS18 Cor. 1.2 is `q^{1/l}/√l ≈ 724` in ℓ∞ for `l = 4`, against the
`‖c − c'‖∞ ≤ 2κ` of LaZer-style challenges (κ a small constant). `l = 2` (`q ≡ 5 mod 8`, bound ≈ 1.5·10^6) and `l = 8`
(`q ≡ 17 mod 32`, bound ≈ 13.5) are the alternatives the engine measurements may choose for proof size or NTT speed. The
primes closest below `2^42` are `2^42 − 11` (`l = 2`) and `2^42 − 143` (`l = 8`); `Δ`, the noise budget and the sizes
are identical for all three. A full split (`l = 64`) gives an empty bound (`q^{1/64}/8 < 1`).

**Security.** The HE-standard tables use the "realistic" BKZ cost `0.265β + 16.4 + log2(8d)`, not core-SVP, and are not
relied on. **Pinned cost model:** core-SVP, classical `2^{0.292β}` and quantum `2^{0.265β}`, primal uSVP in the 2016
estimate ([ADPS16](https://eprint.iacr.org/2015/1092): success when `σ_e·√β ≤ δ_β^{2β−d−1}·Vol^{1/d}`, secret rescaled
by `σ_e/σ_s`, best number of samples `m`). Script output (scratch Python, 2026-10-06), calibrated on Kyber-512:

| Instance | β | Core-SVP classical / quantum |
|---|---|---|
| Kyber-512 (n = 512, q = 3329, CBD(3)/CBD(3)) — reference | 406 (published 406) | 118.6 / 107.6 |
| earlier draft: n = 2048, q = 2^50 | 374 | 109.2 / 99.1 |
| review option A: n = 2560, q = 2^50 | 508 | 148.3 / 134.6 |
| review option B: n = 2048, q = 2^41 | 492 | 143.7 / 130.4 |
| **chosen: n = 2048, q = 2^42 − 215** | **476** | **139.0 / 126.1** |
| chosen with 32 perfect hints on `(r, e1)` ([shared randomness](#shared-randomness)), DDGR20 worst case (maximal-norm mixed forms; the 32-dimensions-removed approximation gave 466) | 463.9 | 135.5 / 122.9 |
| `R_TXM` (op 7): ≤ 64 hints on one `(r_g, e1_g)` (2 legs + 2 auditor copies at their own windows, `s_aud = 2`; or 4 legs without the auditor), DDGR20 worst case; dual_hybrid − offset [estimate] — owner-accepted exception to the 450 margin ([CTR-PQZ-0003](#CTR-PQZ-0003), 2026-10-15 / 2026-10-25) | 451.9 (dual 443.9 / 444.9) | 132.0 / 119.8 (dual 129.6 / 117.9) |
| before the R0 review fix: ≤ 80 hints (4 legs + the auditor copy, every copy of a group at coefficients 0..15) | 446.0 (dual 438.0 / 439.0) | 130.2 / 118.2 |

`q ≈ 2^42` rather than `2^41` buys a 4× accounting margin ([noise](#noise)) for 16 β-units. Option A keeps
`K_MAX = 4096` but adds 25 % to every key and ciphertext; with public plain amounts ([CTR-PQZ-0006](#CTR-PQZ-0006)) the cap
no longer needs that headroom. The margin over Kyber-512 (≥ 60 β-units, ≥ 17 bits) absorbs dual and hybrid attacks
(MATZOV 2022 takes a few bits off for small secrets), CBD(1)'s lower variance than uniform ternary (≈ 0.5 β-units), and
a few percent of estimator generosity. Hybrid meet-in-the-middle does not apply (Hamming weight ≈ 1024 of 2048). The
parameter freeze runs the [lattice-estimator](https://github.com/malb/lattice-estimator) pinned at `53da598` (main,
2026-08-19) with `LWE.estimate` under `RC.ADPS16` classical and quantum on the encryption MLWE (key and `u` instances),
on the proof's MSIS/MLWE instances, and on Kyber-512 through the same commit as the baseline. The first record,
`pqz-core/pqzl/params/estimator.txt`, is `n2048-kmax1024`'s; the records per set are the files named at the end of
[CTR-PQZ-0003](#CTR-PQZ-0003), regenerated by `pqz-core/params/sets/make.sh <set>` (steps `e_s1`, `e_s0`), not by the gate. **Target:** every attack costs ≥ Kyber-512's under both models. A miss is a
parameter ruling before vectors freeze.

### 4.2 Algorithms

```text
CBD_η(stream):           per coefficient: a = Σ_{i<η} bit, b = Σ_{i<η} bit;  coeff = a − b    (bits LSB-first, FIPS 203 style)
KeyGen(seed32):          for ctr = 0,1,…: st = SHAKE256("SCAAS-PQZ-KEYGEN-V2" ‖ u8(len(set)) ‖ set ‖ seed32 ‖ be4(ctr))
                           (set = the parameter set's directory name in ASCII, e.g. "n2304-kmax4096": one seed gives
                           unrelated keys at two sets; V2 since the R0 review fix, review R2-C3; V1 without the set retired)
                           s ← CBD_1^{2048}(st), e ← CBD_20^{2048}(st)  (same stream, s first)
                           if ‖s‖ ≤ 36 and ‖e‖ ≤ 164: break         (ctr ≥ 64 ⇒ error; thresholds sit ≥ 10 s.d. above the mean norm)
                         pk = A·s + e ∈ R_q^32;  sk = seed32
Enc({(pk_j, m_j)}, seed_enc):
                         for ctr: st = SHAKE256("SCAAS-PQZ-ENC-V1" ‖ seed_enc ‖ be4(ctr))
                           r ← CBD_1^{2048}, e1 ← CBD_20^{2048}, e2_j ← CBD_20^16 for each j in recipient order
                           accept if ‖r‖ ≤ 36, ‖e1‖ ≤ 164, every ‖e2_j‖ ≤ 64
                         (before any draw: two recipients with equal pk bytes at an equal window ⇒ error Input, since
                          v_j − v_k = Δ·(m_j − m_k) + noise would be public; one key at two windows is allowed)
                         u = A^T·r + e1
                         v_j[i] = (pk_j^T·r)[i] + e2_j[i] + Δ·m_j[i]  mod q,   i < 16
                         output u and (v_j)_j
                         (an op 7 auditor copy of leg j sits at its own window w = j mod s_aud of one pk_a^T·r_g:
                          v_{a,j}[i] = (pk_a^T·r_g)[16w + i] + e2_{a,j}[i] + Δ·m_j[i], CTR-PQZ-0026 row 5; w = 0 elsewhere)
Add(ct, ct'):            coefficient-wise mod q on u (2048) and v (16)
Sub(ct, ct'):            coefficient-wise mod q
Trivial(m):              u = 0, v[i] = Δ·m[i]                      (built only inside a debit's T, from shieldIn; a shield's TRIVIAL entry is the same form)
Dec(s, (u, v)):          w_i = centre(v[i] − (u^T·s)[i] mod q)  ∈ (−q/2, q/2]   (an auditor copy at window w: (u^T·s)[16w + i])
                         M_i = ⌊(2·w_i + Δ) / (2Δ)⌋ (rounding, ties up),  noise_i = w_i − Δ·M_i
                         value = Σ_{i<16} M_i · 16^i    (as an integer; M_i may exceed 15 before a refresh)
digits(x):               m[i] = (x >> 4i) & 0xF, i < 16;  x < 2^64
```

`(u^T·s)[i]` for `i < 16` is 16 dot products of length 2048 with negacyclic signs — microseconds. The block shows
`n2048-kmax1024`'s sizes (2048, CBD widths, thresholds 36 / 164 / 64); every set's are in §4.1 and its `SET.md`. `Dec` is used by the
owner only and its `noise_i` never leaves the device ([CTR-PQZ-0014](#CTR-PQZ-0014)).

<a id="decryption"></a>
<a id="CTR-PQZ-0016"></a>**CTR-PQZ-0016** — **Direct decryption.** `Dec` is rounding of 16 coefficients; no BSGS, no discrete
log, no `zether-read-balance`. A balance cache is a UX convenience only (offline display). The single largest UX
simplification over classical Zether.

### 4.3 Noise and digit budget (worst case)

<a id="noise"></a>

For a ciphertext encrypted to `pk_t = A·s_t + e_t`, decryption by `s_t` gives `v − u^T s_t = e_t^T r + e2 − e1^T s_t +
Δ·m`. With norms bounded as proven (registration proves `‖s_t‖ ≤ 36`, `‖e_t‖ ≤ 164`; every encryption proves
`‖r‖ ≤ 36`, `‖e1‖ ≤ 164`, `‖e2‖ ≤ 64`), Cauchy–Schwarz per coefficient gives

```
B_FRESH = β_e·β_s + β_s·β_e + β_2 = 164·36 + 36·164 + 64 = 11,872      (< 2^13.54)
```

B_FRESH needs each bound **per block**: every exact-ℓ2 bound is its own equation of the proof with its own
Schwartz–Zippel challenges (since `proofSystemId` v2, [CTR-PQZ-0009](#CTR-PQZ-0009)). A proof of only the sums
(`‖s_t‖² + ‖e_t‖² ≤ 36² + 164²`, and so on) would let a sender and a recipient under one control reach
`√(28,192 + 1) · √68,672 ≈ 44,001` per credit.

**Note (2026-10-13): PQZL v1 did not enforce the per-block bounds.** v1 (LaZer `tbox` as released,
[lazer#25](https://github.com/lazer-crypto/lazer/issues/25)) gave all exact-ℓ2 equations of a proof one
Schwartz–Zippel challenge domain, so the verifier checked only the sum of the block norms (`R_REG` 28,192, `R_TX`
68,672). For accounts whose keys the attacker controls that allowed ≈ 44,001 of noise per credit (3.7 × B_FRESH) and
≈ 45.0 M over `K_MAX` units, beyond `2^24` and `Δ/2`: such an account could fail to debit or decrypt wrongly. The
mint threshold below was not reached, but its margin fell from 4.1× to ≈ 1.12×; honest accounts stayed inside `2^24`.
v2 checks each bound on its own, so the numbers in this section hold as written; v1 is retired and was never deployed
(analysis and proof of concept: `docs/research/pqz-l2-domain.md`; regression check `pqz-core/pqzl/check_tbox_fixes.sh`).

The trivial plain term has noise 0. A sum of at most `K_MAX = 1024` units has
`|noise| ≤ 1024 · 11,872 = 12,156,928 < 2^24 = 16,777,216`, and digit sums `M_i ≤ 1024 · 15 = 15,360 < 2^14`. Since the plain term has noise 0, the reachable maximum is 1,023 · 11,872 = 12,145,056 (an
attacker-registered key at the norm bounds; `smartcontracts/vectors/pqz/worstcase_noise.json` proves and verifies the
debit over it in both proof systems: 1.38× below `2^24`, 4.14× below the mint threshold below). The debit
proof shows `e_T[i] ∈ [−2^24, 2^24)` and `0 ≤ M_i < 2^14` (complete for every honest state). Honest decryption rounds correctly
because `2^24 < Δ/2`, and `Δ·M_i + e < q/4 + 2^24 < q/2` stays inside the centred range.

**Uniqueness (soundness of the decryption relation).** Suppose `Δ·M + e ≡ Δ·M' + e' (mod q)` with both pairs in the
proven ranges. Then `|Δ(M − M')| ≤ Δ·(2^14 − 1) < q/4` and `|e − e'| ≤ 2^25 − 1 < Δ/2` (the ranges are half-open, `[−2^24, 2^24)`), so the congruence is an integer
equation, `|Δ(M − M')| < Δ`, hence `M = M'`.

**Soundness depends on accounting, not only liveness.** Uniqueness assumes that the *true* noise of `T` is inside the
range the cap guarantees. If an accounting bug let it grow to `|e| ≥ Δ − 2^24 ≈ 3·2^24 ≈ 50.3 M`, a malicious prover
could claim `M' = M + 1` with an in-range `e' = e − Δ`, which mints. That threshold is **4.1×** the cap's bound
(12.16 M) with per-block norm proofs (v2; ≈ 1.12× in v1, note above). The cap is therefore enforced twice: at every credit ([CTR-PQZ-0006](#CTR-PQZ-0006)) and at every debit
(`unitsOf(T) ≤ K_MAX`, [transfer](#transfer)), and a forge invariant checks that every reachable `T` has ≤ `K_MAX`
units. The key is unique too: two short preimages `(s, e) ≠ (s', e')` of the same `pk` give a non-zero kernel vector
of `[A | I]` of norm ≤ `2·√(36² + 164²) ≈ 336`, while the Gaussian-heuristic shortest vector of that 4096-dimensional
lattice of determinant `q^2048` is ≈ `15.5 · q^{1/2} ≈ 2^25`. That is a statistical fact, not only MSIS: the number of
integer vectors of norm ≤ 336 in dimension 4096 is a negligible fraction of the lattice index `q^2048`, so for all but
a negligible fraction of `A` no such kernel vector exists. The same argument makes `(r, e1)` unique for a given `u`
(sender disclosure). So a proven decryption is **the** decryption, and an accepted state never decrypts wrongly or
fails.

If the relations work finds that a norm proof has extraction slack `γ > 1` for some bound, every `β` above is
multiplied by `γ` in this derivation, `K_MAX` is recomputed, and the change is a new `proofSystemId`.

### 4.4 Sizes

Sizes per parameter set (`pqz-core/params/sets/<set>/set.json` `lengths`, `PqzSet.sol` `STMT_*`; k = 32 / 36 / 40 / 44
polys at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536`):

| Object | `n2048-kmax1024` | `n2304-kmax4096` | `n2560-kmax16384` | `n2816-kmax65536` | Encoding |
|---|---|---|---|---|---|
| PQZ secret | 32 (seed) | 32 | 32 | 32 | never leaves the device / key oracle |
| PQZ public key `pk` | 16,384 | **18,432** | 20,480 | 22,528 | k polys × 64 coeffs × `be8`, coefficient 0 first, poly 0 first; each `< q` |
| Ciphertext `ct = u ‖ v` | 16,512 | **18,560** | 20,608 | 22,656 | `u` as `pk`; `v` = 16 × `be8` |
| Transfer outputs `u ‖ v_t ‖ v_f ‖ v_a` (auditor off: no `v_a`) | 16,768 (16,640) | 18,816 (18,688) | 20,864 (20,736) | 22,912 (22,784) | as `ct` |
| Statements `R_TX` / `R_TX0` / `R_BURN` / `R_REG` / disclosure | 83,072 / 66,560 / 50,048 / 16,480 / 33,184 | 93,312 / 74,752 / 56,192 / 18,528 / 37,280 | 103,552 / 82,944 / 62,336 / 20,576 / 41,376 | 113,792 / 91,136 / 68,480 / 22,624 / 45,472 | [serialization v1](#serialization) |
| ML-DSA-65 pk / sig | 1,952 / 3,309 | same | same | same | FIPS 204 |

Proofs ([serialization v1](#serialization)) per set: PQZL as measured by each set's gate (the vector files
`smartcontracts/vectors/pqz/<set>/proof_pqzl.json` differ by a few bytes, `rnd32`); PQZH the exact per-form maximum the
verifier accepts (`max_proof_len`; honest proofs are 3–5 KB smaller). Source: `pqz-core/params/sets/README.md` (the
per-set PQZL and PQZH tables); the limits from `set.toml` (`[pqzh_preset] max_proof`):

| Form | PQZL `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536` | PQZH maximum `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` |
|---|---|---|
| Transfer `R_TX` | 42,783 / 46,670 / 50,382 / 54,880 | 235,470 / 251,608 / 304,266 |
| Auditor off `R_TX0` | 42,424 / 46,343 / 50,045 / 54,541 | 234,744 / 251,608 / 304,266 |
| Burn / refresh `R_BURN` | 41,934 / 45,857 / 49,558 / 54,001 | 234,744 / 251,608 / 303,412 |
| Registration PoP `R_REG` | 28,207 / 30,371 / 32,546 / 35,503 | 190,458 / 207,688 / 234,238 |
| Disclosure `R_DS` / `R_DR` (receiver, auditor) | 28,967 / 29,078; 30,813 / 31,551; 32,970 / 33,867; 35,942 / 36,830 | 190,458 / 207,688 / 234,238 |
| op 7 `R_TXM` M = 4, auditor | 58,285 / 63,907 / 54,847 / 59,502 | 279,756 / 296,248 / 305,120 |
| op 7 `R_TXM` M = 8, auditor (the largest PQZL form) | 85,138 / 80,289 / 72,745 / 79,207 | not offered (368,328 / 340,168 / 375,148 > the limit) |
| Limit `MAX_PROOF(id)` | 98,304 at every set (kill criterion 96 KB, [CTR-PQZ-0009](#CTR-PQZ-0009)); 147,456 under the two ids with the second auditor ([SAU-0025](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0025), SPECIFIED) | `MAX_PROOF_PQZH` 327,680 at every PQZH set (none at `n2816-kmax65536`) |

History: PQZL v3 figures: the vectors regenerated in plan `pqzl-fs3` Task 5 (`8af584b`,
`pqz-core/ffi/vectors/runs/fs5-write-generate.txt`); op 7 at `M` = 1 / 2 / 4 / 8 with the auditor 42,775 / 43,603 /
45,270 / 61,763 B, without it 42,392 / 42,901 / 43,932 / 59,000 B. The retired v2 vectors differed by at most 20 B per
form (`R_TX0` 42,431, `R_BURN` 41,904 / 41,915, `R_REG` 28,093, `R_DS` / `R_DR` 28,977 / 28,996, 28,986), the
`rnd32` noise noted above: v3 changes the transcript and the prover's rejection, not the layout or the parameters.

`be8` coefficients waste 64 − ⌈log2 q⌉ bits each (22, ≈ 34 %, at `n2048-kmax1024`; 18 at `n2304-kmax4096`) against tight
packing; accepted **on the wire** (calldata, the
statement, the precompile input, the proofs): the Solidity `Add` works on aligned 64-bit lanes, and bytes 0–1 of each
word are zero (cheap calldata tokens: ≈ 25.2 tokens per coefficient against 32 for random bytes). Boring wins.
**The pool's exception** (SPECIFIED, not built; owner 2026-12-07, [ARCH-POS-0031](../decisions/ARCH-POS-0031.md)): the
output ciphertext fields `u`, `vRecipient` and `vAuditor` of the PQZ pool's ops 10 and 11, the hidden ragequit of op
12 and op 14's link travel in calldata in the stored form below, are stored as received after validation, and the
token expands their coefficients into the `be8` statement ([PQP-0027](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027)); op 14's `ctx` hashes the packed link.
Every other calldata field, ops 1 to 7 included, keeps `be8`.

<a id="stored-form"></a>**Stored form P46 (owner 2026-10-21; built in plan 5h Task 8d part 2).** What a token **stores** — the
op blobs (SSTORE2) and a materialised `acc` — holds every coefficient in `PACK_BITS = ⌈log2 q⌉` bits: one 64-bit-lane word
of four coefficients `c0 ‖ c1 ‖ c2 ‖ c3` becomes `PACK_BITS / 2` bytes, so the stored stream is the coefficients'
`PACK_BITS`-bit fields concatenated big-endian, coefficient 0 first, byte-aligned, with `u` and each `v` packed apart
(their coefficient counts are multiples of 4). The token packs `out` into the blob (the pool's specified output fields
arrive packed and are stored as received: the exception above) and expands what it reads (`T`, the
statement, the views `pqzAcc` / `pqzPendingCt`, disclosure), so the statement, `pqz-stmt`, the precompile and the
proofs are unchanged. State gas is paid per stored byte (EIP-8037), hence the format (research note `docs/research/pqz-pack.md`, decisions [CTR-PQZ-0007](#CTR-PQZ-0007)).
Sizes per parameter set (the contracts' set is the generated `PqzSet.sol`, [§8.1](#serialization)):

| Set | `PACK_BITS` | stored `pk`-size `u` / `v` / `ct` (B) | `acc` slots | 64-bit-lane `ct` (B) |
|---|---|---|---|---|
| `n2048-kmax1024` | 42 | 10,752 / 84 / 10,836 | 339 | 16,512 |
| `n2304-kmax4096` (committed) | 46 | 13,248 / 92 / 13,340 | 417 | 18,560 |
| `n2560-kmax16384` | 50 | 16,000 / 100 / 16,100 | 504 | 20,608 |
| `n2816-kmax65536` | 54 | 19,008 / 108 / 19,116 | 598 | 22,656 |

### 4.5 Shared randomness against malicious recipients

<a id="shared-randomness"></a>
<a id="CTR-PQZ-0004"></a>**CTR-PQZ-0004** — **Multi-recipient shared randomness.** One `(r, e1)` per operation: the transfer's `u` is shared by the receiver's credit, the sender's new balance and the auditor copy; only `v` differs per recipient. This saves two 16 KB `u` per transfer (mKEM). Revealing `r` would reveal the sender's new balance, so disclosure never reveals `r` ([CTR-PQZ-0014](#CTR-PQZ-0014)). The **auditor** is as classical ([CTR-ZTH-0009](zether.md#CTR-ZTH-0009)): one immutable registered PQZ UA per token, set at `initialize` (or none, by `auditorMode`, [CTR-PQZ-0024](#CTR-PQZ-0024)); it reads exactly the per-transfer `v_a`; it reads no balance directly (no `acc` or `pending` ciphertext is encrypted to it), but under `FULL` (and `OPTIONAL` until the first opt-out) it rebuilds every balance by bookkeeping the `v_a` it reads ([CTR-PQZ-0024](#CTR-PQZ-0024), [CTR-ZTH-0049](zether.md#CTR-ZTH-0049)). The security of shared `r` against **malicious** recipients is an explicit assumption, not KKPP's honest-key theorem: MLWE with at most 16 adversarially chosen integer linear hints on the **joint** secret `(r, e1)` per recipient key, 32 when receiver and auditor collude. For the multi-recipient transfer `R_TXM` (op 7) the bound is **≤ 32·s hints per
`(r_g, e1_g)` with the auditor** (groups of `s = s_aud` legs, each leg's auditor copy at its own 16-coefficient window
`w = j mod s` of `pk_aᵀ r_g`) and **16·4 = 64 without it** (groups of 4): `s_aud` = 2 / 3 / 4 / 4 at `n2048-kmax1024` /
`n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536` (owner 2026-10-25, R0 review fix R0-1). At `n2048-kmax1024`
the 64-hint instance is the owner-accepted exception to [CTR-PQZ-0003](#CTR-PQZ-0003)'s 450 margin (DDGR20 451.9,
dual_hybrid − offset ≈ 444). At `n2304-kmax4096`, `s_aud = 3` rests on the dual_hybrid − offset heuristic with a
**3-β margin** (96 hints: DDGR20 463.04, dual − offset 453.04 / 456.04; `s = 4` would give 443.21 / 445.21); no hinted
dual estimate exists (the lattice-estimator has no hints), the heuristic's direction is conservative and the smaller
`s` was chosen. `n2560-kmax16384` / `n2816-kmax65536`: 128 hints at DDGR20 467.60 / 483.09, dual − offset 458.60 /
475.09. Every other instance keeps β ≥ 450. **Before the R0 fix** every auditor copy of a group used coefficients
0..15 of the same `pk_aᵀ r_g`, so `v_{a,j} − v_{a,k} = Δ·(d_j − d_k) + (e2_{a,j} − e2_{a,k})` gave every digit difference
of the legs to anyone (finding R0-1, P1; no deployment affected). **The auditor is never a party** (finding F-4): with the
auditor copies on, a sender or recipient key equal to `pk_a` meets the copy in window 0 under the same `r` and cancels
the mask (`v − v_a = Δ·(d − d_a) + noise`), so the token refuses `fromUA = auditorUA` and a recipient (op 1's `toUA`,
every op 7 leg) `= auditorUA` with `AuditorAsParty(ua)` on every transfer form, relayed and direct. The check compares UAs, so a related key such as a
ring rotation `X^c·pk_a` under another UA passes it and can meet an auditor copy the same way; only the auditor can
register one (the `R_REG` proof of possession needs `s_a`), and what it opens the auditor already decrypts, so related
keys are out of scope (review of fix part b, M-3). If the estimate misses the target, the fallback is **split randomness**: `(r, e1)` shared by `v_t` and `v_a` only, and the sender's `v_f` under its own `(r_f, e1_f)` and `u_f` (+16,384 B, ≈ +0.5 M gas per transfer), so hints only open ciphertexts of amounts the hinting parties already know.

**Change (owner 2026-11-13, three-key model; BUILT: `pqz-core/pqzl/rust/tests/split.rs`, `proof_pqzl_split.json`; `test/pqz/PqzThreeKeys.t.sol` `test_opening_op1_class2`, `test_opening_off_unchanged`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** On an **opening token** (`pqzOpening = true`) split randomness is the rule, not the fallback: the sender's `v_f` under its own `(r_f, e1_f)` and `u_f`, the legs under `seed_leg`, relation `R_TXS` and `PQZL_SPLIT_ID` ([CTR-PQZ-0038](#CTR-PQZ-0038)); the hint assumption above is not used there. Tokens without the opening (`registry`, `offchain-token` with the opening off) keep the shared `(r, e1)` as stated.

KKPP-style mKEM security holds for honestly generated keys. `R_REG` proves only the ℓ2 norms of `(s, e)`, not their
distribution, and every recipient learns its own decryption-noise term. For a registered `pk = A s + e` the recipient
decrypts `d` and computes, per plaintext coefficient `i < 16`, the **integer** (centred, `|·| ≤ B_FRESH`)

```
h_i = (v_t − Δ·d − u^T s)[i] = (e^T r − s^T e1)[i] + e2_t[i]
```

a linear form in the **joint** secret `(r, e1)` (4096 coefficients) with coefficients the recipient chose at
registration, plus fresh `e2_t[i]` (CBD(20), `|e2| ≤ 20`). Counting hints on `r` only and calling this term harmless
was wrong. Examples of malicious keys that pass the norm checks:

- `s = 0`, `e = 164·X^0` in poly `j`: `h_i = 164·r_{j,i} + e2_t[i]`, 16 exact ternary coefficients of `r`;
- `s = 36·X^0` in poly `j`, `e = 0`: `h_i = −36·e1_{j,i} + e2_t[i]`, 16 exact coefficients of `e1` (`|e2| < 18` except
  with probability 1.5·10^-9), each turning one sample of `u = A^T r + e1` into a noise-free equation on `r`;
- mixed or dense `(s, e)`: arbitrary short integer forms on `(r, e1)`.

A colluding receiver and auditor register complementary keys and get 32 forms per operation; recovering `r` would open
`v_f`, the sender's new balance. A distribution proof on keys does not close this: even an ℓ∞ proof (`‖s‖∞ ≤ 1`,
`‖e‖∞ ≤ 20`) leaves `20·r_{j,i} + e2` decodable with probability 0.998 per coefficient. What bounds the leak is the
**count** (16 coefficients per recipient ciphertext; an op 7 auditor copy uses its own window `[16w, 16w + 16)` of
`pk_aᵀ r_g`, so a group's copies give 16·s distinct forms and never one form twice), not the key shape.

**Assumption (stated, tracked for the audit):** MLWE on `(A^T, u = A^T r + e1)` stays hard given ≤ 32 adversarially
chosen **perfect** integer linear hints on `(r, e1)`. In the Dachman-Soled–Ducas–Gong–Rossi framework ("LWE with side
information", 2020) a perfect hint on the embedding secret removes one dimension (plus a volume change that depends on
the hint direction), whether it falls on `r`, on `e1` or on a mix. The DDGR20 `leaky-LWE-Estimator` (`0a9caf8`,
pinned beside lattice-estimator `53da598`; `pqz-core/pqzl/params/anon/hints-anon.txt`, P6-ANON S1) gives, for the worst
directions (orthogonal maximal-norm mixed forms allowed by `β_s`/`β_e`; unit hints on `r` or `e1` cost less), β 463.9
at 32 hints (135.5 / 122.9; the 32-dimensions-removed approximation gave 466), 451.9 at 64 (`R_TXM` at this set since
the R0 review fix, the [CTR-PQZ-0003](#CTR-PQZ-0003) exception with dual_hybrid − offset ≈ 444) and 446.0 at 80 (`R_TXM`
before the fix). `r, e1` are fresh per operation, so hints do not accumulate across transfers. **If any direction misses the target**, PQZ switches to split randomness:
`(r, e1)` shared by `v_t` and `v_a` only (both encrypt the same `d`, which both holders know) and `v_f` under its own
`(r_f, e1_f)`, `u_f`; `R_TX` gains row 2′ (`u_f = A^T r_f + e1_f`) and its row 4 moves to `(r_f, e1_f)` (relation
`R_TXS`, [CTR-PQZ-0038](#CTR-PQZ-0038)), the transfer output grows by 16,384 B (≈ +0.5 M gas), and the
change is a new `proofSystemId`. Built since the three-key round for opening tokens only (`PQZL_SPLIT_ID`). Hints then open only ciphertexts of amounts the hinting parties already know.

## 5. Encodings shared by contract, precompile and clients

<a id="encodings"></a>

- Integers in statements: `be32` (`uint256` ABI words) unless stated; coefficients `be8`, in normal form (`< q`); any
  other value ⇒ reject (`NonCanonical`). Every byte layout and the canonical rules of the precompile decoder:
  [serialization v1](#serialization).
- `ctHash(ct) = keccak256(ct)` over the 16,512 bytes.
- Polynomial vectors are never compressed. Lengths are fixed by the op; no length fields inside the cryptographic
  objects.
- **Statement prefix (every op):** the first 64 bytes of every statement are `opTag ‖ proofSystemId`, with
  `opTag = keccak256("SCAAS-PQZ-OP-<NAME>-V1")` for `TRANSFER`, `BURN`, `REFRESH`, `REGISTER`, `DISCLOSE-SENDER`,
  `DISCLOSE-RECEIVER`, `DISCLOSE-AUDITOR`. The precompile requires the `opTag` to belong to the input's `op` byte and
  the `proofSystemId` to be one it implements, for every op.
- <a id="transcript"></a>**Transcripts (as implemented; P6e D7, 2026-10-14; PQZL v3 P6-FS, 2026-10-19; B-1 / A-2, 5h
  Task 8a, 2026-10-21).** Both proof
  systems absorb `op` and the whole statement (with its `opTag ‖ proofSystemId` prefix) **before** any prover message
  (strong Fiat–Shamir, as classical); every challenge is derived from the transcript. One is also carried: PQZL's final
  challenge `c` is a proof field, which the verifier recomputes (step 6 below) and requires equal, else invalid. `op` is the
  input's op byte (1 for both `R_TX` and `R_TX0`).
  - **PQZL v3** (`pqz_rel.c` `pqz_stmt_hash`, then LaZer's `tbox` with two added rounds, `PQZ (P6-FS, lazer#28)` in
    `lnp-tbox.c`, `pqz_sv.c` and the Rust crate's `proof/tbox.rs`, `sv.rs`): `hash0 =
    SHAKE128("SCAAS-PQZ-TRANSCRIPT-V1" ‖ u8(op) ‖ be4(len(stmt)) ‖ stmt)`, 32 bytes (the tag's ASCII bytes, no length
    prefix). `hash0` seeds LaZer's tbox transcript: each prover message (including the ones the verifier recomputes
    instead of reading from the proof), encoded with LaZer's coder as the proof fields are
    ([serialization v1](#serialization)), is absorbed as `hash ← SHAKE128(hash ‖ encoded message)[0..32)`, and each
    challenge is derived after every prover message it is combined with, the masking commitment `tg` included (`tg`
    before V3 / V4 and γ; review B's B-2), expanded from the current `hash`; there are no labels
    or length fields (lengths are fixed per relation; the `z` encoding is self-delimiting). The rounds, in order:
    1. the commitment `tA1` (`abdlop_hashcomm` absorbs `tA1` and the first `l` polynomials of `tB`; `l = 0` in every
       relation, so this step absorbs `tA1` alone, and the other `tB` polynomials enter in steps 2, 4 and 6);
    2. `ty3 ‖ ty4 ‖ tbeta` → `cseed`: the seed of the JL rows `R` (`cseed`, row `i`) and `R'` (`cseed`, `256 + i`);
    3. **`z3 ‖ z4` (new in v3)**, absorbed after the verifier's norm checks on them: one coder session of
       `grandom3(z3, log2stdev3)` then `grandom3(z4, log2stdev4)` over centred copies (the proof's encoding of these
       fields), `hz = SHAKE128(cseed ‖ enc)`, the input of the next round; `R` / `R'` stay on `cseed`, because the
       prover computes `z3` / `z4` from them;
    4. `tg` → `hash1`: the Schwartz–Zippel challenges γ of the evaluation step, domains: input equations 0, β3 rows
       `M + i`, β4 rows `M + d − 1 + i` (`i = 1..d−1`), υ `M + 2(d−1) + 1`, binary `+ 2`, exact ℓ2 block `i` `+ 3 + i`;
       and the matrices V4 (domain `M + 2(d−1) + 3 + Z`) and V3 (that `+ 256`), which fold the 256 equations
       `z = y + β·R·s` of each (B-1: before 8a they came from `hz`, before `tg`; A-2: υ, binary and ℓ2 sat one lower,
       υ on the last β4 row's domain);
    5. **`h` (new in v3)**, as `urandom3(h mod q ∈ [0, q), q, LOG2Q)` (its proof encoding; `LOG2Q` the set's) → `hash2`: the seed of `μ`
       (`lnp-quad-many.c`);
    6. `t ‖ v ‖ w1` → `SHAKE128(hash2 ‖ t ‖ v ‖ w1)`, the seed of the final challenge `c` (`lnp-quad.c`); `z1`, `z21`,
       `hint` and `c` are the response. `c` is the η-filtered challenge (R0-C3): for `dom = 0, 1, …, 255` the autostable
       sample `c ∈ [−8, 8]^64` of `(seed, dom)`, the first with `‖σ(c)·c‖₁ ≤ η² = 140²` (σ: `X ↦ X^{−1}`); none ⇒ the
       verifier rejects, the prover retries (`arith/poly.rs` `urandom_challenge`, C `poly_urandom_challenge`).

    **Commitment keys.** Each relation shape has its own ABDLOP matrices `A1, A2′, B′`, expanded from
    `SHAKE128("SCAAS-PQZ-ABDLOP-PP-V1" ‖ u8(code))` (`pqzl/rust/src/rel.rs` `rel_keys`, C `pqz_rel.c`), so no two shapes share
    a key even where their parameters are equal (op 7 at `M = 1` and op 1): `R_REG` 3, `R_TX` 1, `R_TX0` `0x81`, `R_BURN` 2
    (also refresh), `R_DS` 4, `R_DR` 5 (also the auditor), `R_TXS` `0x41`, `R_TXS0` `0xc1`, `R_TXM`
    `0x70 | auditorOn << 3 | log2 M`. The code is part of the shape: changing it is a new `proofSystemId`.

    v2 lacked rounds 3 and 5: V3 / V4 came from `cseed`, fixed before `z3` / `z4` exist, and `μ` and `c` from
    `hash1`, which `h` does not enter, so a prover could choose those messages after seeing the challenge that checks
    them (lazer#28, [CTR-PQZ-0009](#CTR-PQZ-0009)).
  - <a id="pqzh-transcript"></a>**PQZH Ligero (v4, T-35)** (`pqz-core/pqzh/ligero/src/transcript.rs`, `merkle.rs`): a
    Keccak-256 chain. Every Keccak-256 input of the protocol but the seed starts with one byte naming its role, so no two
    roles ever hash the same input:

    | Role | Tag | Keccak-256 input |
    |---|---|---|
    | Merkle leaf | `0x00` | `0x00 ‖ salt_j ‖ column j` ([§8.1](#serialization) "PQZH proof") |
    | Merkle node | `0x01` | `0x01 ‖ left ‖ right` |
    | absorb `x` | `0x02` | `state ← keccak256(0x02 ‖ state ‖ x)`; then `ctr ← 0` and unread squeeze words are dropped |
    | squeeze | `0x03` | `keccak256(0x03 ‖ state ‖ be64(ctr))`, then `ctr ← ctr + 1` |
    | proof of work | `0x04` | `keccak256(0x04 ‖ state ‖ be64(nonce))` |

    The seed has no tag (its first byte is `'S'`): `state = keccak256("SCAAS-PQZH-LIGERO-V1" ‖ u8(op) ‖ be4(len(stmt)) ‖
    stmt)`, `ctr = 0`. A squeeze gives four 8-byte big-endian words, used first word first before the next squeeze; an
    `F_q` element is a word masked to the set's `LOG2Q` bits (42 at `n2048-kmax1024`, 46 at `n2304-kmax4096`, 50 at
    `n2560-kmax16384`), drawn again if `≥ q`; an `F_{q^4}` element is four `F_q` draws, `X^0` first; an index in `[0, n)`
    is a word masked to `2^⌈log2 n⌉ − 1`, drawn again if `≥ n` (both redraws are uncapped: each word is accepted with
    probability above 1/2, [CTR-PQZ-0010](#CTR-PQZ-0010)). Order: absorb the Merkle root; draw every `a_i` (one `F_{q^4}`
    per witness row), then every `b_i`, then `c_lin`, `c_quad`, `ρ`, then `r_t` (one per multiplication triple); absorb
    the bytes of `w ‖ q ‖ h`; grinding: the proof-of-work hash must start with 16 zero bits (its first 8 bytes, read
    big-endian, have at least 16 leading zeros); absorb the 8 nonce bytes; draw the `t` column indices. v3 (retired with
    its `PQZH_ID`) hashed the same inputs untagged, with `0xff` after the state in a squeeze and the ASCII `"PoW"` before
    the nonce.

  Earlier text here described a labelled SHAKE256 transcript (a 1-byte label length, label and `be32` length per
  message) that was never implemented; the code and the vectors are normative (P6e gap G3: changing the code instead
  would be a `proofSystemId` bump).
- **Round-by-round soundness.** LNP22 has several challenge rounds (commitment, JL projection, the amortization or
  "garbage" challenges, the final challenge). Under Fiat–Shamir a prover can grind each round separately, so the
  soundness of the non-interactive proof is about `Q ×` the **worst single round** error, not the product.
  Each set's `e-s0.txt` §5 lists the soundness error of each round (with its repetitions), each ≤ `2^-128` (the final
  challenge at `2/|C|`, e.g. `2^-129.67` at `n2304-kmax4096`; the codegen headers' knowledge error, `2^-127`, is the sum
  over the rounds, not one round); no parameter of the fork may rely on multiplying errors across rounds.

## 6. Keys, the UA attribute and authorization

<a id="keys"></a>
<a id="ua-kind"></a>
<a id="CTR-PQZ-0013"></a>**CTR-PQZ-0013** — **The PQZ key is an attribute of a PQ signing UA; `0x0142` `pqz-mlwe` is its scheme id, not a UA
kind** (owner, CTR-UA-0030 in [decisions.md](../decisions.md)). Tag `scaas.ua.pqz-mlwe.v1`, `pk` of `PqzCt.PK` bytes (16,384
now), keyHash group `pqz-mlwe`. A UA is the actor that signs a write; the PQZ key cannot sign compactly (an `R_REG` proof
is ≈ 40 KB), so it rides on a PQ signer: the signer's id is the PQZ account (`fromUA`, `toUA`, `auditorUA`), its public
balance on the UA ledger and its confidential balance share it, and the PQZ key is **not** in the id. The key is supplied
in the signer's `register(kind, keyData, attrs, pop, pqzPop)` (`attrs.pqzKey`; or later by the signed `setPqzKey`, [CTR-UA-0016](accounts.md#CTR-UA-0016)), is immutable and
belongs to one UA only (`UAKeyInUse` on the group `pqz-mlwe`, `msig` included, checked once the key is proven). The `R_REG` proof is over
`uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest(ua, kind, pqzKeyHash, kemRecordHash))` and the signer's PoP over the `registrationDigest` that covers the proof's hash
([CTR-UA-0007](accounts.md#CTR-UA-0007)): the proof is bound to the signer's id (a proof made for another UA fails) but **not to a chain or a registry**, so one
proof serves every chain with the PQZ precompile; nobody can strip or swap the key. The proof is **optional** in `register` (the key is then `proven = false` until
`storePqzPop` gives bytes that hash to the signed `pqzPopHash` and a registry with the verifier checks them); PQZ tokens accept only proven keys (`pqzKeyOf(ua).proven`). Key seed by the UA PQ rule `HKDF-SHA256(BIP-39 seed, "scaas.ua.pq.v1", tag ‖ u32 account ‖ u32 i)`, derived
**only in the key worker** ([CLI-APP-0024](../clients/scaas-sdk.md#CLI-APP-0024)) and sealed there as a 32-byte PQZ leaf that the
Zether worker and `pqz-cli` open (`sealPqKey` / `openPqKey`). PQZ adds no signing kind and no UA kind.

| No. | Name (tag `scaas.ua.<name>.v1`) | Key | keyHash group | Proof | Verifier (EVM) | Chains |
|---|---|---|---|---|---|---|
| `0x0142` | `pqz-mlwe` (scheme) | `pk` (`PqzCt.PK`) | `pqz-mlwe` | `R_REG` proof over `uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest(signerUA, kind, pqzKeyHash, kemRecordHash))` (`PURPOSE_PQZ_KEY` and `pqzKeyDigest` for a key added by `setPqzKey`) | `PqzKeyVerifier` → precompile `0x…0F01` op 3 | SCaaS testnet ([CTR-PQZ-0001](#CTR-PQZ-0001)) |

**Record storage.** The signer's UA `Record` is unchanged; the PQZ key is a second SSTORE2 pointer beside it
(`recordOf(ua)` returns it, 0 = none; `PqzKeyVerifier` refuses any key that is not exactly `PqzCt.PK` bytes with every
coefficient `< q`, so the registry hard-codes no length). `UARegistered` carries the pointer, not the key (≈ 0.13 M gas of
log data saved). Registration total: [gas](#gas). Wallets read the key with `eth_getCode(pointer)` minus the leading
`STOP` byte. The holder is also in the registry's list `0x0142` ([CTR-UA-0029](accounts.md#CTR-UA-0029)), the set PQZ decoys
are drawn from.

<a id="authorization"></a>
<a id="CTR-PQZ-0012"></a>**CTR-PQZ-0012** — **Only a PQ signing UA carries a PQZ key; it authorizes every spend** (owner). The holders are
a registered single-key `mldsa65` / `mldsa44` / `mldsa87` UA (`mldsa87` on a precompile, or on the cache where MD-13's bound fits
the set: `n2048-kmax1024` and `n2304-kmax4096`, owner 2026-11-04 and 2026-11-15, [CTR-UA-0039](accounts.md#CTR-UA-0039); `fndsa512` and `fndsa1024` where the registry enables them, the Falcon round-3 specification, owner 2026-11-04 for
`fndsa1024`, [CTR-UA-0040](accounts.md#CTR-UA-0040)), or a UA `msig`
whose non-PQ members' total weight is **below** its threshold — so no classical-only subset can authorize. That `msig`
rule is the hybrid (e.g. `mldsa65` w 1 + `p256` w 1, threshold 2) and the t-of-n ML-DSA form; the weight is summed over
members whose kind is not 0x0130–0x0135 and that are not an `msig` PQ-eligible itself: a forger of every classical key cannot reach such an inner's threshold, so a classical-dominant inner counts its whole outer weight as classical ([CTR-UA-0038](accounts.md#CTR-UA-0038)) (`slhdsa128s` counts as PQ weight in an `msig` but is not a direct holder: a
7,856-byte signature and a ≈ 1.4 M gas cap on every spend). Every other kind — classical signers, `slhdsa128s`, Zether,
a classical-dominant `msig` — reverts `UAPqzHolder`. **Authorization bound (review2 C0-5, controller proposal, owner may
override; for every holder kind since 2026-11-15, owner, MD-13: a single key counts its kind's cap as `w` and
`192 + ⌈sig / 32⌉ × 32` bytes, [CTR-UA-0016](accounts.md#CTR-UA-0016)'s Change):** an `msig` holder must also be usable — `register` reverts `UAPqzHolder` unless its worst-case authorization
(register step 4's bound `w`: the `c` largest member caps + `c` × `MSIG_MEMBER_GAS` + `MSIG_ACCEPTED_GAS` + the caller's hold; plus `w / 63 + SigCheck.GAS_MARGIN`, the hold of a gen-2 registry that forwards the authorization to this one; `setPqzKey` on a gen-2 host counts the native slots of a record gen 1 holds at 400 k, gen 1's clone cap, as a gen-1 inner's) plus
`PqzSet.PQZ_DEBIT_MIN_GAS` plus `PqzSet.PQZ_DEBIT_RETENTION_GAS` (963,000 / 936,000 / 952,000 / 945,000 at the four sets in order of `n`, owner 2026-12-31: the gap measured at each set between that one 1/63 hold and the holder's check nested in the relayed debit's frames on a chain, [CTR-UA-0016](../decisions/CTR-UA-0016.md#debit-retention-per-set)'s Change "debit-retention-per-set") plus 16 gas per byte of the authorization's calldata is at most 2^24 (the per-transaction cap of EIP-7825, not a chain's own block limit), and so is `PQZ_DEBIT_MIN_GAS` + 64 per byte, the EIP-7976 floor. The bytes `a` are the largest `MemberSig[]` a quorum signs, both levels: a signing slot `192 + ⌈sig / 32⌉ × 32`, an `msig` slot 192 and its leaves, each `128 + ⌈sig / 32⌉ × 32`, a PQ signature at its size, every classical kind and native at 1,024 B. The debit figure holds one holder signature, which is counted again, on the safe side.
<a id="debit-min-gas"></a>`PQZ_DEBIT_MIN_GAS` is generated from `set.toml` `debit_min_gas`: **at least** the full relayed transaction of the
cheapest PQZL debit (burn 1 under LOG) on the costlier relay path (`uaExecute`, the holder's and the ML-DSA-65 fee UA's
verification at 100,006 gas each, calibrated 2026-11-15; the `PQZ` precompile at the set's testnet row, `test/vectors/pqz-gas`:
the calibrated `chain/engine-pqz.json` at `n2304-kmax4096`, the provisional rows elsewhere),
**rounded up to the next multiple of 1,000** (owner 2026-11-12 option (b), [CTR-PQZ-0012](#CTR-PQZ-0012)'s Change;
`test_debitMinGas_isTheCheapestLogDebit` holds `set >= measured`, a multiple of 1,000, less than 1,000 above; BUILT) —
7,364,000 at `n2048-kmax1024`, 6,074,000 at `n2304-kmax4096`, 7,793,000 at `n2560-kmax16384`, 8,033,000 at
`n2816-kmax65536` (owner 2026-11-15, 3zh-core group 2, [CTR-PQZ-0012](#CTR-PQZ-0012)'s Change: measured 7,363,504 / 6,073,179 /
7,792,377 / 8,032,724 with ML-DSA-65 at 100,006 (+64,000: two verifications) and, at `n2304-kmax4096`, the calibrated
`BURN` row 3,335,000 instead of the provisional 4,840,000 (−1,505,000); the pins were 7,300,000 / 7,516,000 / 7,729,000 /
7,970,000, owner 2026-11-14, [CTR-PQZ-0012](#CTR-PQZ-0012)'s Change: measured 7,299,953 / 7,515,239 / 7,728,088 / 7,969,882
after the three-key build, +511 at each set; before that measured 7,299,442 / 7,514,728 / 7,727,577 / 7,969,371 on branch `ua-mtx-fix2-contracts`, +44 at each
set: the face selectors `renounceAdmin(bytes32)` and `transferAdmin(bytes32,bytes32)`, the payee-fee rename, the DEX merge;
the pins were 7,299,398 / 7,514,684 / 7,727,533 / 7,969,327, equal to the measurement), measured before that
on the body-module build ([CTR-TOK-0030](token-wrappers.md#CTR-TOK-0030); owner 2026-11-09, T66b spec §11 (j):
`test_debitMinGas_isTheCheapestLogDebit` at each set; before it 7,258,188 / 7,468,120 / 7,675,561 / 7,910,855: the stub to
P and the self-call's stub to Q add two frames; moved +963 / +972 / +980 / +989 after rounds 3r + 3s + 3t, owner
2026-11-11, from 7,298,111 / 7,513,388 / 7,726,229 / 7,968,014; moved +324 at each set after the Fable review fixes,
owner ruling 2026-11-11 to move the pin, from 7,299,074 / 7,514,360 / 7,727,209 / 7,969,003). So the worst-case authorization may not exceed about 9.41 M / 10.70 M / 8.98 M /
8.74 M (before 3zh-core group 2: 9.48 M / 9.26 M / 9.05 M / 8.81 M), less its calldata term (112,640 gas for two ML-DSA-65 slots; `test_register_msigHolderBoundary`); `{fndsa512 × 4, slhdsa128s}, t = 5` (≈ 11.6 M) and `{fndsa512 × 4}, t = 4` (≈ 10.2 M) are refused (since 3zh-core group 2
the second fits at `n2304-kmax4096`, room ≈ 10.70 M: `test_register_msigHolder_fndsa512x4_perSet`; a 2-of-2 `fndsa1024` at
5,250,000 is over the bound at every set, owner 2026-11-15), a 2-of-2
`mldsa65` quorum on the precompile is not. Single-key holders are unaffected (their cap is ≤ 2.5 M). A PQ-eligible `msig` registers with its m-of-n `pop`, so nobody
can fix it without a key. One key = one purpose: the PQZ key decrypts and proves, the signer's key authorizes; the UA's
PQ signing kinds ([CTR-UA-0023](accounts.md#CTR-UA-0023)) invite exactly this hybrid. A leaked PQZ key is a read-only breach
(spends need the signer's signature); for an `msig` holder it is one view / prove key held by an operator, every spend
needs the m-of-n.

Signing UAs that may carry a key: `mldsa65` `0x0131` (default), `mldsa44` `0x0130`, `fndsa512` `0x0132` once enabled, or a
PQ-dominant `msig` `0x0120`, e.g. hybrid `{mldsa65 w1, p256 w1}` threshold 2, or treasury `{mldsa65 ×3, w1 each}`
threshold 2 (on the ML-DSA precompile cap only: at the Solidity cap, `DeployBase`'s 5.95 M, the C0-5 bound refuses it as a holder, [CTR-PQZ-0011](#CTR-PQZ-0011)). The UA `msig` rules apply (members registered, sorted, one level, `count ≤ 16`). The UA keeps MuSig2 and FROST
as **separate kinds** (`musig2-*` `0x0110`/`0x0112`, `frost-*` `0x0111`/`0x0113`); they are classical aggregate Schnorr,
so they are no holders and count as non-PQ weight inside an `msig`.

**Derivation** (the PQ branch of the UA tree, [CLI-SGN-0030](../clients/signers-clientkeys.md#CLI-SGN-0030)):

```
PQZ key:     seed32 = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1",
                                  info = "scaas.ua.pqz-mlwe.v1" ‖ u32(account) ‖ u32(i));   pk = KeyGen(seed32)
ML-DSA auth: ξ = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1",
                             info = "scaas.ua.mldsa65.v1" ‖ u32(account) ‖ u32(i));         FIPS 204 KeyGen_internal(ξ)
hybrid member (p256 / bip340): the UA tree m/22776'/0'/<account>'/<kindNo>'/<i>'
```

Distinct tags in `info` give distinct keys per kind (one key = one purpose, [CLI-SGN-0029](../clients/signers-clientkeys.md#CLI-SGN-0029));
no PQ seed equals a BIP-32/SLIP-10/EIP-2333 scalar of the same seed, and the classical Zether trees `…/7`, `…/8` are
untouched. The PQ rule uses the same `account` and `i` indices as the `m/22776'/0'/<account>'/<kindNo>'/<i>'` paths,
with the kind tag in `info` instead of a `kindNo'` level, because PQ seeds are not curve scalars.

**Seed custody.** The BIP-39 seed lives only in the key worker, so `seed32` is derived there and nowhere else:

- `sealPqKey({account, index, version})` (key worker): derives `seed32` once and seals it as a 32-byte PQZ leaf in vault
  v2, label `pqz:registry:<account>:<index>:<version>` (AES-256-GCM with the device key and an AAD label of its own, the
  `sealConfKey` pattern; [CLI-SGN-0055](../clients/signers-clientkeys.md#CLI-SGN-0055)).
- `openPqKey({account, index, version})` (Zether worker): opens that leaf only, never the seed; every refusal is one class.
- `pqz-cli` (and `pqz-cli serve`) reads the 32-byte leaf from stdin, exported on the user's own machine, never the
  BIP-39 seed.
- Organizations keep the leaf in the key oracle (`conf_custody`) and the ML-DSA key in an HSM with FIPS 204 firmware
  where available (`auth_custody`).
- `sealPqKey`/`openPqKey` join the vault v2 API next to `sealConfKey`/`openConfKey`
  ([clients/signers-clientkeys.md](../clients/signers-clientkeys.md#zether-keys)).

## 7. Protocol

<a id="protocol"></a>

### 7.1 State (per `(UA, token)`)

State layout of plan 5h (spec [`2026-10-20-pqz-state-redesign.md`](../superpowers/specs/2026-10-20-pqz-state-redesign.md) §5.1,
built in `src/pqz/PqzCore.sol`, ERC-7201 namespace `scaas.pqz`, decisions D1–D9, D18, D24 in [decisions.md](../decisions.md)).
All ciphertext bytes an account needs are in contract state; logs and calldata are a convenience
([CTR-PQZ-0007](#CTR-PQZ-0007)). Since 3g the state below is kept per `(UA, key version, token)` and `sendCounter` per UA
([CTR-PQZ-0031](#CTR-PQZ-0031)).

| Slot | Type | Changed by | Role |
|---|---|---|---|
| `pendingCount` | uint64 | every credit and every appended shield entry (+1) | length of the ordered queue; **unbounded** |
| `rolled` | uint64 | rollover (+n′), debit (→ `p`) | entries `< rolled` are inside `acc` |
| `floor` | uint64 | debit (→ `p`), rollover (raised together with `cleared`) | entries `< floor` were consumed by the last debit; a debit needs `floor ≤ p` |
| `cleared` | uint64 | debit, rollover | pending slots `< cleared` are consumed (`cleared ≤ floor ≤ rolled ≤ pendingCount`); since 3h no slot is deleted ([CTR-PQZ-0033](#CTR-PQZ-0033)) |
| `pending[i]` | one slot: `blob(160) ‖ uOff(16) ‖ vOff(16) ‖ block(64)` | credit, shield; kept for good since 3h ([CTR-PQZ-0033](#CTR-PQZ-0033); before 3h deleted below `rolled − INLINE_MAX`) | where the credit's `u` and `v_j` sit inside the op blob (byte offsets) and the block it was made in; **TRIVIAL entry** (a shield): `blob = 0`, `vOff = 0`, the amount in the low 64 bits of the blob field |
| `acc` | `accBlob(160)`, the offsets of `u_0` and `v_f` in it, `accUnits` (uint32), `flags` | debit (→ a reference to the debit's blob, `accUnits = 1`), rollover (→ materialised) | the account's encrypted balance; flags `1` MATERIALISED, `2` / `4` the two prepared halves of `accWords` |
| `accWords[ACC_WORDS]` | `⌈CTP / 32⌉` slots (339 / 417 / 504 / 598 per set, [stored form](#stored-form)) | `mtxPrepareAcc` (placeholder), rollover (the sum) | the materialised `acc`, packed: each slot `not(stream word)`, so no slot is ever 0 (a full window holds at least one whole `PACK_BITS`-bit field and `2^PACK_BITS − 1 ≥ q`; the last slot's slack, `CTP mod 32` bytes, is less than one field at `n2560-kmax16384` and is stored as ones, `not` of the zero padding); overwritten in place |
| `accHash` | bytes32 | rollover | `keccak256` of the materialised `acc`'s packed stream (`CTP` bytes); the check of the optional calldata hint (that stream), meaningful only while `flags & 1` |
| `sendCounter` | uint64 | debit (+1) | in the statement; replay protection; [CTR-PQZ-0019](#CTR-PQZ-0019) |
| `lastDebit` | uint64 (account inner slot 2; `accHash` 3, pending 4, `accWords` 5) | debit | the `sendCounter` of the account's last debit (3h, [CTR-PQZ-0033](#CTR-PQZ-0033)) |
| `debitRec[ua][k]` | `PqzStorage` slot 19, `w0`, and `w1` at +1 when wide | debit | one record per debit `k`: `w0 = prevBlob(160) ‖ p(64) ‖ Δp(16) ‖ proofStore(8) ‖ flags(8)` (RECORD = 1, WIDE = 2), and, SPECIFIED, a third word `w2 = proofHash` at +2 on every record ([CTR-PQZ-0083](#CTR-PQZ-0083)), `w1 = shieldIn(64) ‖ keyVersion(64) ‖ prevCounter(64) ‖ 0` only when wide (a `shieldIn`, a key version other than 0, or a predecessor other than `k − 1`) ([CTR-PQZ-0033](#CTR-PQZ-0033)) |
| `proofStore` | uint8, slot 0 byte 23 (beside `pqzVerifyMode` at 22) | `init`, `setProofStore` | NONE (0) or LOG (1) ([CTR-PQZ-0035](#CTR-PQZ-0035)); with `pqzProofCarry` `HASH` only NONE ([CTR-PQZ-0082](#CTR-PQZ-0082), SPECIFIED) |
| `entryPtr[entryRef]`, `memos[entryRef]` | address, bytes | transfer | the **op blob** of the transfer (both storage modes) and, on commit-reveal, the sender memo ([CTR-PQZ-0023](#CTR-PQZ-0023)) |

An account that never debited has `acc = Trivial(0)` (no blob, `accUnits = 0`). The op blob is one SSTORE2 per debit,
written once and never deleted: a transfer's `R ‖ v_f` with `R = salt ‖ u_0 … u_{G−1} ‖ (v_j ‖ [v_{a,j}] ‖ UA_j)_{j<M}`
in the field order of [CTR-PQZ-0023](#CTR-PQZ-0023) / [CTR-PQZ-0026](#CTR-PQZ-0026), a burn's or refresh's `u′ ‖ v_f`, every `u` and
`v` in the [stored form](#stored-form) (so `R` here is the packed bundle; `pqzEntryBlob` and `transferEntry` return it as
stored, `transferCiphertextHash` is its keccak). Credits and `acc` point into it (byte offsets into the packed data), so a
ciphertext is stored once however many legs share it ([CTR-PQZ-0004](#CTR-PQZ-0004)).

Removed against the earlier layout: `pendingHash[i]`, `plainPending` ([CTR-PQZ-0006](#CTR-PQZ-0006)), the W-E base
(`baseHash`, `baseRolled`, `baseUnits`; [CTR-PQZ-0008](#CTR-PQZ-0008)), the `entry` hash map (the blob is the entry).

The slots above, as a flow:

```mermaid
flowchart LR
    TX["debit (transfer, multi, burn, refresh)"] -->|"one SSTORE2"| BLOB["op blob<br/>u_g, v_j, v_f"]
    TX -->|"one slot per leg"| PEND["pending[ua][i]<br/>(blob, uOff, vOff, block)"]
    SH["mtxShield (no proof, any account)"] -->|"TRIVIAL entry (amount, block),<br/>merged within one block"| PEND
    TX -->|"acc = reference, rolled = floor = p"| ACC0["acc (fresh)<br/>→ (blob, u_0, v_f)"]
    PEND -->|"mtxRollOver(ua, n): strict order,<br/>age ≥ ROLL_AGE, stops at K_MAX − 1"| ACCM["acc (materialised)<br/>ACC_WORDS packed slots + accHash"]
    ACC0 --> ACCM
    ACCM -->|"T = acc ± Σ pending[window)<br/>+ Trivial(shieldIn), read from state"| TX
```

Cap: `K_MAX = 1024` units (today's parameters; 16,384 under the 16k parameters of part B) bounds only `acc`: a rollover never
takes `acc` above `K_MAX − 1` units, and every debit checks `unitsOf(T) = accUnits + (p − rolled) + 1 ≤ K_MAX`
(a TRIVIAL entry counts one unit, like a credit; the `+ 1` is the `shieldIn` term). Credits and shields are never refused
([CTR-PQZ-0006](#CTR-PQZ-0006)). Token globals: `underlying`, `shieldScale`, `maxShielded ≤ 2^62`, `totalShielded`,
`confidentialFee` (the `txFee`), `minDecoyFee`, `auditorUA` (or 0), `registry`, `proofSystemId`, `chainUid`.
Public ledgers ([CTR-PQZ-0015](#CTR-PQZ-0015)): the ERC-20 balances (`wrap`/`unwrap` 1:1 in raw underlying units, as
`ZetherToken`), the UA ledger `_uaBalance[bytes32]` with `_uaTotal` shown as `balanceOf(UA_POOL)`
([CTR-UA-0018](accounts.md#CTR-UA-0018)), and one nonce map `_uaNonce[bytes32][batch]`. **Pool invariant**, tested on the
built token: `balanceOf(SHIELD_POOL) == totalShielded · shieldScale`, `totalSupply()` moves only with wraps and
unwraps, `Σ balanceOf == totalSupply`, escrow `underlying.balanceOf(this) ≥ totalSupply()` (the pool is part of
`totalSupply`), on a non-hybrid; a hybrid `WrappedPqzToken` (`maxSupply ≠ 0`) claims none ([CTR-GOV-0012](../decisions/CTR-GOV-0012.md)).

<a id="credit-cap"></a>
<a id="CTR-PQZ-0006"></a>**CTR-PQZ-0006** — **No credit is refused: an unbounded ordered queue, a capped `acc`, public amounts as
TRIVIAL entries, two fees and the verifier fee.** (Owner rulings 2026-10-19 and 2026-10-20, plan 5h; built in part A on today's
parameters; the verifier fee: owner 2026-11-11, [CTR-PQZ-0036](#CTR-PQZ-0036), group 3t.)

- **Credits.** An op 1 or op 7 credit appends one pending slot (≈ 26 k gas, ≈ 46 k for an account's first) and never reverts
  for the receiver's state: `RefreshRequired` and every cap check on a credit are gone, `pendingCount` is unbounded.
- **Strict order.** Every way an entry leaves the queue is a prefix: a rollover takes `[rolled, rolled + n′)`, a debit takes
  `[rolled, p)` inline. No operation can name, drop or skip one entry, so the set a debit absorbs is "all indexes below the
  cut", independent of values; a zero-amount decoy is absorbed exactly like a real credit, and nobody watching a recipient
  learns which ring members of past transfers were decoys. Clients prove at `p = pendingCount` or the largest `p` the
  inline window allows, never at a value-dependent cut.
- **Cap on `acc`.** A rollover takes `n′ = min(n, K_MAX − 1 − accUnits)` entries and reverts `CapReached(ua)` when
  `n′ = 0`; a debit re-encrypts the balance fresh and resets `accUnits` to 1, so a refresh (a burn of 0, [§7.5](#75-burn-and-refresh))
  frees a full account, which can always refresh with `p = rolled`. Head-of-line: a real credit behind `x` decoys becomes
  spendable after `⌈x / ROLL_MAX⌉` rollovers (`ROLL_MAX = 64` at `n2304-kmax4096`: 10,000 queued decoys take 157 rollovers, run by keepers,
  the owner or a relayer).
- **Public amounts never become ciphertexts.** `mtxShield` appends (or merges into) a **TRIVIAL entry** of the receiver's
  queue ([§7.3](#73-shield)); a TRIVIAL entry is the ciphertext `u = 0, v = Δ·digits(amount)`: one `K_MAX` unit, zero noise,
  added as its own `Trivial(digits(amount))` wherever it is summed (rollover, inline window, un-roll). Folding a run of
  entries as one normalised term is rejected: `Trivial(digits(a)) + Trivial(digits(b)) ≠ Trivial(digits(a + b))` as ring
  elements, so an un-roll could no longer subtract part of a run exactly. A per-account integer accumulator outside the
  queue (`plainPending`, removed) is rejected for the same reason: a rollover between prove and submit would make the
  contract's `T` differ from the proof's. `shieldIn` (formerly `plainUsed`) is the same-call top-up: public units moved from
  the signer into `SHIELD_POOL` and added as one `Trivial(digits(shieldIn))` term of `T`; the relation is unchanged.
- **Fees (owner 2026-10-20; group 3t), all paid out of `SHIELD_POOL` to public balances.** `txFee` = `confidentialFee`,
  per transaction on any op that names a beneficiary, to that beneficiary. `verifierFee`, `OFFCHAIN` tokens of kinds 4, 5,
  12, 13 only ([CTR-PQZ-0036](#CTR-PQZ-0036)): the token's current fee, once per proof-carrying debit (op 1, op 7, burn,
  refresh, unwrap), to the current verifier UA. `decoyFee`, op 7 only: an explicit
  sender-chosen payload word `d ≥ minDecoyFee`, the same `d` to **every** leg (the real recipient included, so it reveals
  no decoy); the statement's `fee` word is `txFee + verifierFee + M·d`; the proof binds `d` with the envelope's signature
  relayed and the binding word's `verifierFee` direct ([CTR-PQZ-0025](#CTR-PQZ-0025)), so the word's split is bound on both forms. `minDecoyFee` is immutable at
  `initialize`, may be 0, has no chain floor (`ConfidentialConfig.multiLegFee` is renamed `minDecoyFee`; the Zether
  kinds take the same rule on their multi-recipient format, [zether.md §7](zether.md#CTR-ZTH-0037)). `d < minDecoyFee` or `d ≥ 2^64` reverts `DecoyFeeOutOfRange(d, min)`. Op 1 never pays a decoy fee
  and **shields are free** (gas only; a tx fee only when relayed). A fee needs a registered beneficiary with a UA-ledger
  balance. This replaces the earlier per-credit fee and its chain floor.
- **Flood economics.** A decoy or shield costs its sender the op blob share and one slot and costs the receiver side one
  rollover share (≈ 36 k gas; a TRIVIAL entry less) paid by keepers or the owner; filling a queue no longer locks the
  account (it costs delay and rollover work), and the recipient is paid `d` per decoy leg. Gas on the SCaaS testnet is free, so
  permissioned submitters and node rate limits ([T7](#threats)) stay the control for a flood.

<a id="calldata-storage"></a>
<a id="CTR-PQZ-0007"></a>**CTR-PQZ-0007** — **Ciphertexts live in contract state; logs carry pointers.** (Owner 2026-10-19, built in
plan 5h part A.) The account can debit, roll over, decrypt and disclose from state alone, so history expiry (EIP-4444) cannot
strand funds. Layout: one SSTORE2 op blob per debit (stored packed at `PACK_BITS`, [stored form](#stored-form): an op 1 blob with
the auditor is 11,052 / 13,572 / 16,348 / 19,380 B at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` /
`n2816-kmax65536`; under EIP-8037 a whole op 1 with the auditor costs 17.58 / 21.44 / 25.69 / 30.33 M of state gas, an op 7 M = 8 with the
auditor 70.45 / 65.66 / 54.02 / 63.44 M, measured in plan 5h Task 8d part 2b, [§9.3](#93-gas-model) (a 60 M block holds an op 7 M = 8 only at `n2560-kmax16384` with the auditor: the client rule is `M ≤ 4` where the block gas limit is 60 M, review C0-10, controller proposal, owner may override; no cutoff in code); the test chains allow 64 KiB of code, so mainnet 22777 must keep
`maxCodeSize ≥ 64 KiB` or split op 7 blobs per group); one slot per pending entry; `acc` a reference to the last debit's
blob until a rollover materialises it in `ACC_WORDS` packed slots ([stored form](#stored-form); 516 unpacked words before
plan 5h Task 8d part 2). A debit **reads** `acc` and its inline window from state (`EXTCODECOPY` ≈ 4 k gas per 16 KB; a
cold materialised `acc` is `ACC_WORDS` SLOADs), so the debit entry points have no `acc` / `inline` argument; an optional
calldata `accHint` (the materialised `acc`'s packed stream, `CTP` bytes) replaces the SLOADs when `keccak256(hint) ==
accHash` and the MATERIALISED flag is set, and is ignored otherwise (a stale hint never reverts). Under the EIP-7976
floor (64 gas per calldata byte) the hint costs about what it saves (`CTP` × 64 ≈ `ACC_WORDS` × 2,100), so it pays only
when the transaction is not floor-bound: a PQZL op 1 saves 0.52–0.91 M with it; a PQZH debit (floor-bound) pays 0.69–1.04
M more, and at `n2048-kmax1024` the hint alone takes it over 2^24 (plan 5h Task 8d part 2b; clients send no hint with a
floor-bound debit).
Public keys (PQZ and ML-DSA) are written once with SSTORE2. Wallets restore from state alone (views of [§7.8](#78-events-and-indexing));
indexers follow events for "what changed" and read bytes from state. Contract code is split into four DELEGATECALL libraries in
the same namespace (D14): `PqzStateLib` (init, shield, rollover, prepare), `PqzTransferLib` (op 1, op 7), `PqzBurnLib`
(burn, refresh, unwrap debit), `PqzViewLib` (statement views, disclosure), over the internal `PqzCore` (types, constants,
the shared steps); the libraries return what the debit moved (`PqzCore.Paid`) and the token pays exactly that. Each library
is below 24,576 B and both tokens fit the hard 65,536 B limit (WrappedPqzToken 60,907 B, NormalPqzToken 48,412 B at
the 5h Task 3 fix; the earlier 4 KiB margin target was dropped by the owner, the size ratchet still applies).

<a id="limits"></a>
<a id="CTR-PQZ-0017"></a>**CTR-PQZ-0017** — **Limits.** `MAX_TOTAL_SHIELDED = 2^62`; transfer and burn amounts `< 2^64` (16
base-16 digits); `confidentialFee < 2^64`, `d < 2^64` and `confidentialFee + verifierFeeMax + 8·minDecoyFee < 2^64` and
`< maxShielded` at `initialize` (`BadInit`; `verifierFeeMax` 0 on every token but an `OFFCHAIN` one, group 3t,
[CTR-PQZ-0036](#CTR-PQZ-0036); the cap, so every value the setter can write keeps the row); `totalShielded ≤ maxShielded` (it equals `balanceOf(SHIELD_POOL) / shieldScale`); `shieldScale`
as classical ([CTR-ZTH-0004](zether.md#CTR-ZTH-0004)). No BSGS bound any more; 2^62 keeps `b' + v + fee < 2^64` for honest
states and values in signed 64-bit for clients. The classical 2^54 rationale (the BSGS decryption bound,
[CTR-ZTH-0026](zether.md#CTR-ZTH-0026)) does not carry over.

### 7.2 Register (the UA registry)

`register(kind, keyData, attrs, pop, pqzPop)` of a PQ signer follows the UA register steps
([registry](accounts.md#registry)); PQZ-specific content of each step (only when `attrs.pqzKey` is given):

1. Verifier slot: a generation deployed with `PqzKeyVerifier` in slot `0x0142` ([CTR-UA-0005](accounts.md#CTR-UA-0005),
   [CTR-UA-0023](accounts.md#CTR-UA-0023)) checks the proof; with the slot empty the key is accepted unproven (`proven = false`). A gen 2 whose
   gen 1 enables `0x0142` refuses a PQZ key (`UAKindDisabled(0x0142)`, before the holder check). A generation enables `0x0142` for at most one generation per chain.
2. Key data of the signer as for its kind (`UAKeyData`). The PQZ key's length is one of the four sets' `PqzCt.PK` (`UAKeyData(0x0142)`, step 5); every coefficient `< q` is checked by the verifier in step 7.
3. Id: `uaOf(kind, keyData)` of the signer, not in the native space, not registered. Its `pop` is verified in step 6.
4. `keyHash = keccak256(GROUP("pqz-mlwe") ‖ pqzKey)`; free here and in the predecessor (`UAKeyInUse`) only when the key becomes proven (step 7 or `storePqzPop`).
5. Holder rule of [CTR-PQZ-0012](#CTR-PQZ-0012) (`UAPqzHolder`); `attrs.pqzPopHash` ≠ 0 and not the hash of an empty proof (`UAPqzPopHash`); `pqzPop`, if given, hashes to it.
6. The signer's PoP over `registrationDigest(ua, kind, pqzKeyHash, kemRecordHash, pqzPopHash)` with its kind's verifier; a PQ-eligible `msig` signs with its m-of-n.
7. PoP of the PQZ key: `PqzKeyVerifier.verifyPop(pk, message, pqzPop)` = `PQZ(OP_REGISTER, stmt ‖ pop) == 1` with
   `stmt = opTag(REGISTER) ‖ proofSystemId ‖ message ‖ pk` (prefix as [encodings](#encodings); `proofSystemId` is an
   immutable of `PqzKeyVerifier`) and `message = uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest(ua, kind, pqzKeyHash, kemRecordHash))` — relation
   `R_REG`: `pk = A s + e`, `‖s‖ ≤ 36`, `‖e‖ ≤ 164`, the message absorbed into the statement. `portableRecordDigest` is
   the typed `UAPortableRecord{ua, kind, pqzKeyHash, kem}` ([CTR-UA-0007](accounts.md#CTR-UA-0007)): it binds the signer's id and
   the attributes, not a chain, a registry or the caller, so anyone may submit on any chain, nobody can strip or swap the key,
   and a proof made for another UA fails. The relation, the statement layout and the verifier do not depend on what the message
   commits to: UA-8 and `typed-signing` changed only the 32-byte message's pre-image (the `pqz-core/stmt` doc comment that still names `popDigest` is
   updated with the next core change, `TODO.md`). The step is optional in `register`: without `pqzPop`, or on a registry whose slot `0x0142` is empty,
   the key is stored with `proven = false`, claims no `keyOwner` or list entry, and `storePqzPop(ua, pqzPop)` completes it later.
8. Store the signer's record, `_pqzKey[ua] = SSTORE2(pk)`, `keyOwner` for the signer's key and, for a proven key, for `pqzKeyHash` and the
   `0x0142` list; emit `UARegistered(ua, kind, keyData, attrs, popHash, pqzPop, checkedPop, checkedPqzPop, checkedKem)` (it carries the
   whole PQZ key in `attrs`; [accounts.md §1.8](accounts.md#registry)).

An `msig` holder goes through `registerMsig` with the same steps ([CTR-UA-0036](accounts.md#CTR-UA-0036)). A registration with its proof and a KEM key that does not fit one
transaction's calldata commits the KEM key by hash ([CTR-UA-0032](accounts.md#CTR-UA-0032); today one case, `n2560-kmax16384`).

The signer's `register` without a PQZ key is the plain UA registration; it may add the key later, once, by the signed `setPqzKey` ([CTR-UA-0016](accounts.md#CTR-UA-0016); the PQZ key is not in the id).

<a id="key-versions"></a>**Key versions** (group 3g, spec [`2026-11-06-pqz-key-versions.md`](../superpowers/specs/2026-11-06-pqz-key-versions.md);
contracts BUILT on branch `ua-mtx-merge`: T51 `3f80f072`, T52 `7e8e2e6f`, `612971bd`, T53 `455f3e04`, T54; invariants J1–J6, J9,
J10 in `test/pqz/invariant/PqzVer{Handler,Invariants}.t.sol`, T56 `e1336e60`, 48 mutants killed; tests
`test/pqz/PqzKeyVersionsToken.t.sol`, `PqzKeyVersionsDisclosure.t.sol`, `test/as/confidential/PqzKeyVersionsKinds.t.sol`).
**UNAUDITED.** A UA rotates its PQZ key by adding a version: the registry keeps every version
([CTR-UA-0042](accounts.md#CTR-UA-0042)), and the token keeps its state per `(UA, version)`. Version 0 is the key `register` or
`setPqzKey` stored, unchanged and write-once.

<a id="CTR-PQZ-0031"></a>**CTR-PQZ-0031** — **PQZ state per `(ua, version)`; credits to `current`; a stale version only migrates**
(owner 2026-11-06, spec 3g). The account state of [§7.1](#71-state-per-ua-token) is kept per `(ua, keyVersion)`; `sendCounter`
is per UA (slot 12), so one counter spans every version. A credit (a leg, a shield) goes to the recipient's `current` version,
read once per op (KV-7). Every debit names its `keyVersion` after `fromUA` (captured once): above `current` it reverts
`KeyVersionUnknown(ua, keyVersion)`; a stale version (below `current`) may only migrate (op 1 to the UA itself, at `current`) or
refresh, anything else reverts `StaleKeyVersion(ua, keyVersion, current)`; a transfer to oneself at `current` reverts
`SelfTransfer()`; two parties of one op holding the same key bytes revert `KeyReused(ua)`. Rollover and prepare name the version:
`mtxRollOver(bytes32 ua, uint64 keyVersion, uint256 n)`, `mtxPrepareAcc(bytes32 ua, uint64 keyVersion, uint256 half)` (100 bytes
static; the rollover reads no key, the prepare's key check covers it; `ROLL_MAX` at `n2560-kmax16384` 12,581,335 gas, 1,577 under
0.75 · 2^24); events `PqzRolledOver(ua, keyVersion, rolled, accUnits, accHash)`, `Credited` / `Debited` with the version; the
disclosure ([§7.9](#disclosure)) takes `keyVersion`, which selects the key checked and does not attest which version a leg was for
(KV-11). Restore over versions: the wallet reads `pqzKeyLatest(ua)` and every version's state; additive sender recovery over
versions is BUILT as a reference test (`pqz-core/ffi/tests/recover_versions.rs`, trials `n + 2·m·n`); the wallet's own is
`ua-rs`'s round (SPECIFIED). Since 3h a restore reads the kept records first: no pending slot is deleted and every own debit
carries its key-version tail ([CTR-PQZ-0033](#CTR-PQZ-0033), [CTR-PQZ-0034](#CTR-PQZ-0034)), so the trial search of spec 3g
KV-11 is a fallback for what the records do not name; on an opening token the holder checks a credit by re-encryption
from the opening KEM seed and public data ([CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051)), never by a trial
decryption. PQZ no longer answers Zether's 68-byte forms: `mtxRollOver(bytes32,uint256)` moved to `IZetherToken`
(interface ids `IPqzToken` 0xd37edfc5 at 3g, `IZetherToken` 0xe65bc5f0).

<a id="CTR-PQZ-0032"></a>**CTR-PQZ-0032** — **No version word in a statement or a transcript** (owner 2026-11-06, spec 3g). BUILT by
absence: the statement binds the key bytes, not their version number; the `proofSystemId` is unchanged and the pqz vectors'
statements are unchanged (J8). Migration confidentiality assumes honest, independent keys.

**Rotation runbook** (operator note): read `pqzKeyLatest(ua)` and the `UAPqzKeyAdded` events on every chain the UA uses, replay an
existing `v + 1` record where it is missing, and generate a new key only for a number no chain holds; sign the
`UAPqzKeyVersionRecord` (an `msig` by its m-of-n), `setPqzKey(ua, v + 1, …)` and `storePqzPop(ua, v + 1, …)` on every chain in one
sitting (until its proof is stored the version is pending: decoys skip it, the node refuses debits to it by name); for an `msig`,
fresh shares of `v + 1` to the current members only; then migrate: op 1 from `(ua, v)` to the UA itself (drain a long queue by
rollovers or refreshes on `v` first), and unshield only after the migration. A 60 M chain at `n2816-kmax65536` cannot rotate
(KV-2). Rotate on an operator change or when a share holder leaves. A version's seed is `seed32_v`: HKDF with `be64(version)`
appended for `v ≥ 1`, version 0 unchanged (CLI-SGN-0049; `pq_kat.json` `pqzSeeds`).


### 7.3 Shield

`mtxShield(bytes32 toUA, uint256 amount)` (anyone, into **any** registered account with a PQZ key, no proof, free):
`0 < amount`, `totalShielded + amount ≤ maxShielded`; `amount·shieldScale` public units of the caller move to
`SHIELD_POOL` (the signer's ERC-20 balance, or its `_uaBalance` under a derived-UA signer; no burn); `totalShielded +=
amount`; then the **TRIVIAL entry** `(amount, block.number)` is appended to `pending[toUA]`, or merged into the tail entry
when the tail is TRIVIAL, was made in the same block and is still pending (index `≥ max(floor, rolled)`: never into an
entry a debit of the same block already spent); emit `Shielded(toUA, from, amount, index)`. A merge costs ≈ 52 k gas,
an append ≈ 74 k, an account's first entry ≈ 88 k (Task 3 measurement). No ciphertext, no proof, no cap check, never
refused ([CTR-PQZ-0006](#CTR-PQZ-0006)).

- **No loss.** The entry is rolled like any other (`ROLL_AGE`, strict order, the clamp) and an un-roll (`p < rolled`) makes
  it pending again with its amount intact.
- **No grief.** A debit proven on the state of an earlier block has a window `[.., p)` of entries that already existed; a
  merge only touches an entry created in the current block, whose index is `≥ p`, and an append lands after `p`. So no
  shield can change an entry inside a debit's window, and `ROLL_AGE` keeps new entries from being rolled past `p`.
  Residual (documented and tested, `test_trivial_sameBlockResidual`): a debit whose window includes an entry of its own
  block (its submitter predicted that entry, e.g. a shield and a debit bundled in one block) can be made to revert
  `ProofRejected` by a merge before it; wallets use the same-call `shieldIn` top-up for "shield and spend now".
- **Spendable** after `ROLL_AGE` and a rollover (anyone's), at once in the owner's own debit with `p` past it (the inline
  window), or in the same call as a debit's `shieldIn` top-up from the signer's public balance.
- **Wrap-shield.** On `WRAPPED_PQZ`, `mtxWrapShield(address underlying, uint256 amountIn, bytes32 toUA)` takes a leg's
  underlying, mints `minted` public units **to `SHIELD_POOL`** (`minted % shieldScale ≠ 0` ⇒ `AmountNotScaled`) and
  writes the same TRIVIAL entry. BUILT (P6g plan D1): an earlier text pulled the underlying with `transferFrom`; in the
  token tree the public ERC-20 balance is the layer below the confidential one, so a direct call and an envelope op both
  move public units.
- **The four flows** (research `shield-and-key-reuse.md` §3 (cited in [decisions.md](../decisions.md))): public → public (UA ledger /
  ERC-20), public → anyone's confidential (`mtxShield`), confidential → anyone's public (`mtxUnshield` with a recipient), confidential →
  confidential (`R_TX`, `R_TXM`).

### <a id="transfer"></a>7.4 Transfer

<a id="transfer"></a>

Caller: anyone, directly (`envelopeBinding` = the direct mode binding, [CTR-PQZ-0025](#CTR-PQZ-0025)) or as an envelope op ([CTR-PQZ-0015](#CTR-PQZ-0015); the signer's `shieldIn·shieldScale` is
pulled into the pool before everything below, C2-5; the outer fee is the base's step 6, after the call, [§7.11](#metatx)). Entry points (the shared signature of the `mtx*` interface,
[CTR-ZTH-0045](zether.md#CTR-ZTH-0045)): `mtxConfidentialTransferSingle(bytes payload, bytes proof, bytes auth, bytes32 beneficiary,
bytes accHint)` and `…SingleCompact` (op 1), `mtxConfidentialTransfer` / `…Compact` (op 7, [§7.4.1](#multi-transfer)). `auth` is
the signing UA's signature over `authDigest` (formerly `authSig`); `beneficiary` must equal the payload's beneficiary or the call reverts;
`accHint` is the optional materialised `acc` ([CTR-PQZ-0007](#CTR-PQZ-0007)). There is no `acc` and no `inline` argument:
both are read from state. `payload = be32(p) ‖ be32(validUntilBlock) ‖ be32(shieldIn) ‖ fromUA ‖ toUA ‖ beneficiaryUA ‖
salt(16) ‖ out` (a commit-reveal payload appends `memo`; `out = u ‖ v_t ‖ v_f ‖ v_a`).

Contract checks, cheap first: `block.number ≤ validUntilBlock`; both UAs registered with a PQZ key (`AccountNotRegistered`), and on a PQZH value token the receiver a single-key
`mldsa44` / `mldsa65` / `fndsa512` holder (`PqzhHolderKind(ua, kind)`, owner 2026-10-27, C0-2; likewise every shield target and every op 7 leg),
`from ≠ to`; with the auditor on, neither `fromUA` nor `toUA` is the token's `auditorUA` (`AuditorAsParty(ua)`, finding F-4,
[CTR-PQZ-0004](#CTR-PQZ-0004)); beneficiary 0 or any registered UA-ledger receiver (`kindOf ≠ 0`; no PQZ key; C0-7 option (1), controller proposal 2026-10-27, owner may override); `u` not all zero (`ZeroU`, Codex T2 CHAIN-01: such a credit would leave `acc`
unchanged while `rolled` advances); `floor ≤ p ≤ pendingCount` (`PendingRange`); with `n = |p − rolled|`: `n ≤ INLINE_MAX`
(`InlineTooFar`); the signer's public balance covers `shieldIn·shieldScale` (checked first: the token pulls it into the pool before the authorization and the precompile); every coefficient `< q`. There is **no receiver
cap check** (the receiver's queue is unbounded). Then `T` is built from state:

```
acc  = the materialised words (or the hint, if flags & MAT and keccak256(hint) == accHash),
       else the debit-blob reference (u_0, v_f), else Trivial(0) for a new account
T = acc + Σ window + Trivial(digits(shieldIn))    if p ≥ rolled   (window = pending[rolled..p))
T = acc − Σ window + Trivial(digits(shieldIn))    if p < rolled   (window = pending[p..rolled))
window entries: a credit's u ‖ v from its blob; a TRIVIAL entry as Trivial(digits(amount))
unitsOf(T) = accUnits + (p − rolled) + 1          (signed; p < rolled subtracts); require ≤ K_MAX (UnitsInvariant)
```

The `shieldIn` term is added even when `shieldIn = 0`; `+ 1` counts it either way. A debit takes **young** entries inline
(`ROLL_AGE` binds rollovers only). The contract then builds the statement ([statement](#statement)), verifies `auth`
([authorization check](#authorization-check)), calls `PQZ(OP_TRANSFER, statement ‖ proof)`, then:

```text
op blob      = SSTORE2(R ‖ v_f)                        (one write; R = salt ‖ u ‖ v_t ‖ [v_a] ‖ toUA)
acc[from]    = reference (blob, u_0, v_f);  accUnits = 1;  flags &= ~MAT
               rolled = floor = p                      (p < rolled un-rolls [p, rolled): those entries are pending again)
               debitRec[from][k] = (prevBlob, p, Δp, proofStore, …); lastDebit = k    (3h: no pending slot is deleted)
sendCounter[from]++
pending[to]  ← (blob, uOff of u, vOff of v_t, block.number)      (pendingCount++)
entryPtr[entryRef] = blob                (both storage modes); memos[entryRef] = memo   (commit-reveal)
totalShielded  = totalShielded + shieldIn − fee − amount     (checked; amount = 0 for a transfer)
```

and the token pays, from `SHIELD_POOL`, exactly what the library debited (`PqzCore.Paid`): `shieldIn` units from the signer
into the pool, the `txFee` to the beneficiary's public balance (and op 7's `decoyFee` to each leg, [CTR-PQZ-0025](#CTR-PQZ-0025)); and
emits `Debited(from, rolled, floor, blob)`, `ConfidentialTransfer(entryRef, fromUA, toUA, beneficiary, fee, sendCounter, blob)` and `Credited(toUA, index, entryRef)`. After a debit the stored `accHash` is stale and the MAT flag is clear; the hint path checks the flag first.
Since 3h no pending slot is deleted ([CTR-PQZ-0033](#CTR-PQZ-0033)): with the debit's record they let a holder or an auditor rebuild
any past debit's statement ([proof path](#pqz-proof-path)); slots `< floor` are never read again by the contract.

`txFee = confidentialFee` if `beneficiary ≠ 0`, else 0 (never a function of `v`). `entryRef =
keccak256(abi.encode(keccak256("SCAAS-PQZ-ENTRY-V1"), chainid, chainUid, token, fromUA, sendCounter))` (counter before
increment; `chainUid` per [CTR-PQZ-0001](#CTR-PQZ-0001)).

**Relation `R_TX`** (witness `s_f, e_f, r, e1, e2_t, e2_f, e2_a, d, d', M, c, e_T`; all mod `q` unless marked):

| # | Relation | Shows |
|---|---|---|
| 1 | `pk_f = A·s_f + e_f` | the sender holds **the** key of `fromUA` (unique, [noise](#noise)) |
| 2 | `u = A^T·r + e1` | well-formed shared encryption |
| 3 | `v_t[i] = (pk_t^T r)[i] + e2_t[i] + Δ·d_i`, `i < 16` | receiver credit encrypts `v = Σ d_i 16^i` |
| 4 | `v_f[i] = (pk_f^T r)[i] + e2_f[i] + Δ·d'_i` | new balance encrypts `b' = Σ d'_i 16^i` |
| 5 | `v_a[i] = (pk_a^T r)[i] + e2_a[i] + Δ·d_i` (auditor on) | auditor copy encrypts the same `v` |
| 6 | `v_T[i] − (u_T^T s_f)[i] = Δ·M_i + e_T[i]` | `T` decrypts to digits `M` |
| 7 | over Z: `M_i + c_{i−1} = d'_i + d_i + f_i + 16·c_i`, `c_{−1} = c_15 = 0`, `f = digits(fee)` | `Σ M_i 16^i = b' + v + fee` exactly |
| norms | `‖s_f‖, ‖r‖ ≤ 36`; `‖e_f‖, ‖e1‖ ≤ 164`; `‖e2_*‖ ≤ 64`; `d_i, d'_i ∈ [0, 16)`; `M_i ∈ [0, 2^14)`; `c_i + 64 ∈ [0, 2^11)`; `e_T[i] + 2^24 ∈ [0, 2^25)` | exact, via binary decomposition (917 bits = 2·16·4 + 16·14 + 15·11 + 16·25) and ℓ2 proofs |

The numbers in the table are `n2048-kmax1024`'s; every set proves the same rows with its own bounds, `β_s`, `β_e`,
`β_2` and the bit widths `MBITS` (digit sums), `CBITS` (carries + 64), `EBITS` (`e_T` + `E`) of its `pqz_set.h` /
`rust/set.rs` (at the default set `n2304-kmax4096`: 38, 173, 64; 16, 13, 27 bits, `E = 2^26`; `SET.md`), and every
integer argument below holds at each set with those values (`worstcase_noise.json` per set). Honest carries lie in `[−3, 1093]` (`M_i < 2^14`, `d, d', f < 16`), inside the proven `[−64, 1984)`. Row 7 telescopes:
`Σ 16^i M_i = Σ 16^i (d'_i + d_i + f_i) + 2^64·c_15 − c_{−1}`, so with `c_15 = c_{−1} = 0` the balance identity holds over
the integers; every term is `< 2^15`, far below `q`, so the modular proof implies the integer statement. `b' ≥ 0` is a
digit property, so `v + fee ≤ balance` — no overspend, no aliasing (the classical range-bit argument,
[CTR-ZTH-0018](zether.md#CTR-ZTH-0018), becomes a digit argument).

<a id="fresh-reencryption"></a>
<a id="CTR-PQZ-0005"></a>**CTR-PQZ-0005** — **Every debit re-encrypts the remaining balance fresh.** The sender proves that the
total ciphertext `T` decrypts to `M` with `Σ M_i·16^i = b' + v + fee` (digit-carry relation, row 7) and publishes a fresh
encryption of `b'`. No homomorphic subtraction on `acc`. This resets noise and digit growth at every spend; the
classical `C_deb` disappears. The proof carries a decryption relation, which the classical transfer statement also had
in another form.

<a id="derived-randomness"></a>
<a id="CTR-PQZ-0019"></a>**CTR-PQZ-0019** — **Encryption randomness is derived from the seed and a published salt**, so the sender can re-create it for disclosure (owner 2026-10-11: the classical salt rule, [CTR-ZTH-0030](zether.md#CTR-ZTH-0030), applies to PQZ): `seed_enc = HKDF-SHA256(ikm = pqzKeySeed, salt = "SCAAS-PQZ-ENC-V2" (controller ruling, pending the owner), info = chainUid ‖ token(20) ‖ fromUA ‖ sendCounter ‖ salt)`, `sendCounter` the 32-byte statement word `H_SEND_COUNTER` (big-endian `uint256`) as it stands, with no width conversion and no bound (owner 2026-12-02, final; [decisions](../decisions/CTR-PQZ-0019.md)), with `salt` = 16 fresh random bytes per build, carried in the payload and the statement header, hence in `ConfidentialTransfer`, the stored bundle, the commitment and the no-bundle calldata; the contract does not check it. A fresh salt per build means a re-proof at the same counter never reuses `r` (reusing `r` across two messages leaks `Δ·(m − m')` up to small noise), and the sender remembers no amount. Masking randomness *inside* the proof is hedged (`H(secret ‖ statement ‖ 32 B CSPRNG)`), as implemented (P6e D6): PQZL seeds the commitment randomness from `SHAKE128("SCAAS-PQZ-PROVER-RND-V2" ‖ rnd32 ‖ wh ‖ hash0)[0..32)` and every mask from the same with `"SCAAS-PQZ-PROVER-SUB-V2"`, `wh = SHAKE128("SCAAS-PQZ-PROVER-WIT-V2" ‖ wit)[0..32)`, `hash0` the statement digest ([transcript](#transcript)); PQZH draws all prover randomness from `SHAKE256("SCAAS-PQZH-LIGERO-RNG-V2" ‖ rnd32 ‖ u8(op) ‖ be4(len(stmt)) ‖ stmt ‖ wit)` (`wit` the prover-API witness bytes, [serialization v1](#serialization)); a repeated `rnd32` with another witness or statement gives unrelated masks, equal inputs give equal proofs. **Burn and refresh are outside this derivation** (owner 2026-10-13): their encryption randomness `r, e1, e2_f` is fresh CSPRNG output (hedging it with `pqzKeySeed` is allowed), never `seed_enc` or any other value fixed by the counter. Their header salt is 0 ([statement](#statement)), so a counter-derived seed would give two burns or refreshes built at one `sendCounter` for different balances `b' ≠ b''` (a re-proof after `InlineTooFar`, another `shieldIn`) the same `r` and `e2_f`, and `v_f − v_f'` would be `Δ·(b' − b'')` exactly. No disclosure re-derives them: the burned amount is public and `v_f` is the sender's own balance. Replaces the message-bound form (`info = be32(chainId) ‖ token ‖ fromUA ‖ be8(sendCounter) ‖ toUA ‖ be8(v) ‖ be8(b') ‖ u8(auditorOn)`, never built). **Op 7 groups** (P6-ANON D13): group 0 uses `seed_enc`; group `g ≥ 1` uses `seed_enc_g = SHAKE256("SCAAS-PQZ-ENC-GROUP-V1" ‖ seed_enc ‖ be4(g))[0..32)`; inside a group `Enc` draws `r_g, e1_g`, then `e2` for the group's legs, then (group 0) `e2_f`, then the group's auditor copies.

**Change (owner 2026-11-13, three-key model; BUILT: `pqz-core/ffi/src/opening.rs`, `ffi/tests/opening.rs`, `opening.json`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** On an opening token the legs of op 1 take their randomness from `seed_leg = SHAKE256("SCAAS-PQZ-ENC-LEG-V1" ‖ seed_enc ‖ be4(0) ‖ toUA ‖ keccak256(pk_t))[0..32)` (recipient and key inside, so a salt reused by a wallet fault never hands one recipient another's leg); `Enc` draws `r, e1`, then `e2_t`, then `e2_a` from it. `(r_f, e1_f, e2_f)` stay derived from `seed_enc`. `seed_leg` is one-way and reveals nothing of `seed_enc`, `v_f` or another transfer; the sender still re-derives everything from its seed and the published salt; release builds take no caller-supplied salt ([CTR-PQZ-0038](#CTR-PQZ-0038)).

<a id="pqz-storage-modes"></a>
<a id="CTR-PQZ-0023"></a>**CTR-PQZ-0023** — **Storage modes and the sender memo** (owner, 2026-10-11; built in plan 5h part A): `disclosureMode ∈ {BUNDLE, COMPACT}` at `initialize`, immutable ([CTR-ZTH-0048](zether.md#CTR-ZTH-0048)). The bundle is `R = salt ‖ P(u ‖ v_t) ‖ [P(v_a)] ‖ toUA`, with `P` the [stored form](#stored-form) (P46: every coefficient in `PACK_BITS` bits, `u` and each `v` packed apart; `P(v_a)` only with the auditor): 13,480 B with the auditor, 13,388 B without at the committed `n2304-kmax4096` (`n2048-kmax1024` 10,968 / 10,884 B, `n2560-kmax16384` 16,248 / 16,148 B, `n2816-kmax65536` 19,272 / 19,164 B; `16 + PKP + 2·VP + 32` / `16 + PKP + VP + 32`, [§4.4](#stored-form)). **Every transfer stores its op blob `R ‖ P(v_f)`** (one SSTORE2, [CTR-PQZ-0007](#CTR-PQZ-0007)); the mode decides only what else the entry holds. `entryPtr[entryRef]` = the op blob in both modes. `mtxConfidentialTransfer*` is the token's default mode: on a BUNDLE token `entryRef` resolves to `R` (the blob minus its trailing `PqzCt.VP` bytes of `P(v_f)`, `transferEntry(entryRef) = R`, packed as stored); on a COMPACT token it is commit-reveal and the entry is `keccak256(R) ‖ memo` (HASH). `…Compact` is commit-reveal on both. `transferCiphertextHash(entryRef) = keccak256(R)`, over the packed `R`, is read from the blob. **The NONE mode is retired on PQZ** (owner 2026-10-20, O5): `…NoBundle` (op 1 and op 7) and `TransferEntryDisabled`-on-NONE are gone, since the blob is written for the credits anyway and NONE saved nothing; Zether retired `mtxConfidentialTransferNoBundle` too (2026-10-27, C0-3). Salt and memo travel inside `payload`. The memo is [CTR-ZTH-0050](zether.md#CTR-ZTH-0050) with `pqzKeySeed` and `info = "PQZ/memo/v1" ‖ chainUid ‖ token(20) ‖ fromUA ‖ sendCounter ‖ salt` (`sendCounter` the 32-byte statement word as it stands, as in [CTR-PQZ-0019](#CTR-PQZ-0019); `pqz-core/ffi/src/memo.rs`): op 1 uses op 7's encoding with M = 1 (owner 2026-11-06, one encoder and one decoder, `pqz-core/ffi/src/memo.rs` `seal` / `open`): `ks = HKDF-Expand-SHA256(key, "PQZ/memo/ks/v1", 2 + 40·M)`, `memo = salt ‖ ((flags ‖ u8(M) ‖ (be8(a_j) ‖ toUA_j)_{j<M}) XOR ks)` (`flags` bit0 = `auditorOn`), 18 + 40·M B: 58 B for op 1's one recipient, of which `sealedMemo` is the 42 B after the clear salt (`PqzCore.SEALED = 2 + 40·1`; the old 57-byte form, 41 B sealed, is refused) (owner 2026-10-13: a 32-byte counter word, as classical Zether — it only enters the off-chain HKDF, so it costs nothing; built so since owner 2026-12-02, final, decisions [CTR-PQZ-0023](../decisions/CTR-PQZ-0023.md); `be8` amount, because amounts are `< 2^64` by the plaintext encoding and a wider field would only add calldata) (labels `"PQZ/memo/v1"`, `"PQZ/memo/ks/v1"` and `"SCAAS-PQZ-ENC-V2"`: owner-approved 2026-11-06, CTR-PQZ-0023 and [CTR-PQZ-0019](#CTR-PQZ-0019)), `memoHash` in the statement header. The sender recovers from storage alone: `sendCounter` → `entryRef` → memo → `seed_enc` → `r, e1, e2_t, e2_a` → `u ‖ v_t ‖ v_a` with `pk_t` from the registry → packed (`P`, as stored) into `R` → the hash check against `transferCiphertextHash` (over the packed `R`, never the `be8` form) → a `SENDER_S` proof. Receiver and auditor read `R` from the blob (`pqzEntryBlob`). Disclosure reads `R` from the blob, so `disclosureStatement(entryRef, leg, amount, kind)` has no bundle argument and `verifyTransferAmount(entryRef, leg, amount, kind, proof)` takes the proof alone as the opening (the W-I canonical-opening check is moot: nothing is decoded).

**Change (owner 2026-11-13, three-key model; BUILT: `PqzCore.sol` `_openings`; `test/pqz/PqzThreeKeys.t.sol` `test_opening_lengths`, `test_opening_blobSize`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** The op blob of an op 1 on an opening token is `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖ ownTag(32) ‖ kv(8·n) ‖ [origin] ‖ u8(n)` ([CTR-PQZ-0040](#CTR-PQZ-0040)); `R` is unchanged, so `transferEntry` and `transferCiphertextHash` keep their values. `sealedMemo` is unchanged and apart from the opening.

<a id="pqz-auditor-mode"></a>
<a id="CTR-PQZ-0024"></a>**CTR-PQZ-0024** — **Auditor modes as classical** (owner, 2026-10-11; BUILT: `PqzCore.sol`, `test/pqz/PqzNormal.t.sol` `test_auditorModes`): `auditorMode ∈ {NONE, FULL, OPTIONAL}` at `initialize`, immutable ([CTR-ZTH-0049](zether.md#CTR-ZTH-0049)), with `auditorUA`. NONE: `auditorUA = 0`, `auditorOn = 0` and no `v_a`. FULL: `auditorOn = 1` on every transfer, else `AuditorRequired`; the auditor reads every transfer from creation and can rebuild balances by bookkeeping. OPTIONAL: the sender's per-transfer choice, publicly visible as `auditorOn = 0` (no `v_a`), statement row 5 skipped. The auditor-off transfer is its own relation `R_TX0` (P6e D8): `R_TX` without `pk_a`, `v_a`, `e2_a`, every other row and norm kept; op 1 with a 66,560-byte statement, and the `auditorOn` word must be what the length says (1 for 83,072 B, 0 for 66,560 B; [serialization v1](#serialization)). The factory refuses FULL or OPTIONAL without `auditorUA`, NONE with one and unknown values (`BadAuditorMode`). A zero auditor UA under FULL or OPTIONAL is refused at the initialization of every token, `AccountNotRegistered(0)`: an own-key token (`offchain-token`) too, whose auditor's scoped key is read only later ([CTR-UA-0043](accounts.md#CTR-UA-0043); review row S1-01 of 2026-12-26; `test/pqz/PqzThreeKeys.t.sol` `test_config_zeroAuditor_everyKeyClass`).

**Change (owner 2026-11-13, three-key model; BUILT in the contracts: `test/pqz/PqzThreeKeys.t.sol` `test_reads_debitCurrentAndAuditor`, `test_reads_class3OwnScope`, `test/pqz/PqzAuditor.t.sol` `test_offchainToken_keyProvenKem`; the wallet side has its status in CLI-SGN-0051; [CTR-PQZ-0037](#CTR-PQZ-0037)).** On an opening token the auditor holds a key of the token's class and scope and an opening KEM key in that scoped record ([CTR-UA-0043](accounts.md#CTR-UA-0043)); it reads `v_a` from its opening `O_a`, never by applying its PQZ secret, and its outcomes per credit are public and named (`read`, `recipient-unreadable`, `unreadable`, `unreadable, taken`; [CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051)). The stated guarantee of `FULL` there: an honest recipient cannot spend a credit the auditor cannot read (owner 2026-11-13). On an `offchain-token` the auditor's key is not checked at `init` (the token address does not exist before creation): a transfer with the auditor on reverts `AccountNotRegistered(auditorUA)` until the auditor registers its key for that token.

**Change (owner 2026-11-17; BUILT at `eb05597c8`; [CTR-PQZ-0043](#CTR-PQZ-0043)).** `auditorMode` stays immutable; `auditorUA` is immutable
only on a token created without bit 32 `AUDITOR`. With bit 32 a holder replaces the auditor UA, with the new auditor's consent,
after `max(noticePeriod(), grantDelay)` ([§9.7](#auditor-replacement)); a FULL auditor named later reads from its epoch on, so it rebuilds balances only with
records handed over off chain.

#### <a id="multi-transfer"></a>7.4.1 Multi-recipient transfer (op 7)

Plan: [P6-ANON](../superpowers/plans/2026-10-14-p6-anon.md) (decisions D1–D21 in [decisions.md](../decisions.md)); the
classical design it mirrors: [zether.md CTR-ZTH-0037](zether.md#CTR-ZTH-0037) (Z1–Z13). Built: PQZL and PQZH relations,
`pqz-stmt`, `pqz-ffi`, vectors, fuzzing, the package (P6-ANON S1–S6); live in the `PQZ` precompile on the SCaaS testnet since
2026-10-17 (S8); the token entry points below are built (P6g op 7, 2026-10-17: `PqzTransferLib.transferMulti`, forge tests
`test/pqz/PqzMulti.t.sol`, e2e on the SCaaS testnet).

<a id="CTR-PQZ-0025"></a>**CTR-PQZ-0025** — **Two transfer paths, no switch** (owner 2026-10-14; classical Z7 / Z8). Every
PQZ token offers both: the **multi-recipient transfer** `mtxConfidentialTransfer` / `mtxConfidentialTransferCompact`
— always op 7 `R_TXM`, `M ≥ 1` legs, `M` in the built set of the token's `proofSystemId` (PQZL {1, 2, 4, 8}, PQZH
{1, 2, 4}; else `BadRecipientCount`) — and the **single-recipient transfer** `mtxConfidentialTransferSingle` /
`mtxConfidentialTransferSingleCompact`, today's op 1 `R_TX` / `R_TX0` path of §7.4, payload,
statement, proof and storage unchanged. `M` counts legs, real and decoy: a decoy is a leg of amount 0 (an `Enc(0)`
credit), indistinguishable on chain from a real leg; 7 real recipients ⇒ `M = 8` with one decoy (owner 2026-10-16).
Decoys are the wallet's choice (D16): no on-chain consent or decoy rule. **`decoyFee`** (owner 2026-10-20, replacing the
earlier `multiLegFee`): op 7 carries an explicit payload word `d` (after `M`, before the salt: `… ‖ be32(M) ‖ d ‖ salt(16) ‖ UA_0 …`);
`d ≥ minDecoyFee` (the token's immutable `ConfidentialConfig.minDecoyFee`, default 0; the Zether kinds take it too) and `d < 2^64`, else
`DecoyFeeOutOfRange(d, minDecoyFee)`. The statement's public `fee` word is `txFee + verifierFee + M·d` (`txFee =
confidentialFee` with a beneficiary; `verifierFee` on `OFFCHAIN` only, [CTR-PQZ-0036](#CTR-PQZ-0036); `≥ 2^64` ⇒
`AmountOutOfRange`), so the proof binds `d` (relayed by the envelope's signature over `decoyFee`, direct by the binding
word's `verifierFee` below). The beneficiary gets the `txFee` part and **every**
listed leg, real recipient included, gets `d` — the same for every leg, so it reveals nothing, and listing a victim as a
decoy costs the sender `d` paid to the victim (T22); all of it is paid out of `SHIELD_POOL` to the public UA-ledger
balances, from the amount the library debited; the verifier fee goes to the verifier UA. `confidentialFee + verifierFeeMax +
8 · minDecoyFee < 2^64` and `< maxShielded` (`BadInit`). Op 1 never charges `d`. The storage mode is the user's per
transfer through the entry they call: the contract never switches it, and nobody else can. A relayed call is bound by
the envelope signature over `data`, selector included, **and the mode is folded into the statement binding** (plan 5h D15,
review L1): `binding = keccak256(abi.encode(envelopeBinding, uint8(mode)))`; a **direct call** uses
`keccak256(abi.encode(keccak256("SCAAS-PQZ-DIRECT-MODE-V1"), uint8(mode)))` with mode HASH 0 (`…Compact`,
`mtxConfidentialTransfer*` on a COMPACT token) and BUNDLE 1 (NONE, 2, is retired); on an `OFFCHAIN` token (group 3t,
[CTR-PQZ-0036](#CTR-PQZ-0036), Fable P1-1) the direct binding also binds the verifier fee in force,
`keccak256(abi.encode(TAG_DIRECT_MODE_VF, uint8(mode), uint256(verifierFee)))` with `TAG_DIRECT_MODE_VF =
keccak256("SCAAS-PQZ-DIRECT-MODE-VF-V1")` = `0x822f04ee…76a8` (pinned), so a fee change of `M·k` met by `d ∓ k` on a built op
refuses; `PRECOMPILE` bindings and every relayed binding are unchanged. A proof built for one mode therefore does
not verify through the other entry, relayed or direct (review W-A, 2026-10-19; classical Zether puts the mode in `opTag`). An
unwrap's binding folds the leg and `minOut` the same way (`keccak256(abi.encode(envelopeBinding, unwrapBinding(u, minOut)))`
relayed; direct unchanged); burns and refreshes have no mode and keep the envelope binding. The statement views take `binding` 0
for a direct call in the payload's own mode (BUNDLE, or HASH with a memo). A BUNDLE shape that exceeds the per-tx gas
cap simply does not fit (no early revert; the wallet estimates and offers COMPACT or a split; owner 2026-10-16). PQZH
op 7 takes at most 10 inline credits (`INLINE_MAX_PQZH = 10`, under the node's 16 M; PQZL keeps 16; owner 2026-10-16).
One envelope carries one PQZ op; PQZ selectors stay refused in `mtxBatch` / `uaBatch` (`MtxNotBatchable`).

<a id="CTR-PQZ-0026"></a>**CTR-PQZ-0026** — **`R_TXM` and its contract rules.** Witness `s_f, e_f`; per group `g < G`
`r_g, e1_g`; per leg `j < M` digits `d_j`, `e2_j`; `e2_f`; with the auditor per leg `e2_{a,j}`; `d′`, `M_i`, carries
`c_i`, `e_T`. Legs are encrypted in groups that share one `(r_g, e1_g)`: groups of `s` legs, `s = s_aud` with the
auditor (`PqzSet.S_AUD`, pqz-stmt `S_AUD`: 2 / 3 / 4 / 4 at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` /
`n2816-kmax65536`) and `s = 4` without it (owner 2026-10-25, R0 review fix R0-1): `G = ⌈M / s⌉`, `g(j) = ⌊j / s⌋`, `v_f`
in group 0; leg `j`'s auditor copy sits at the coefficient window `w_j = j mod s` of `pk_aᵀ r_{g(j)}` (≤ 32·s hints per
group with the auditor, 64 without; [CTR-PQZ-0004](#CTR-PQZ-0004), the `n2048-kmax1024` exception of
[CTR-PQZ-0003](#CTR-PQZ-0003)).

| # | Relation | Rows |
|---|---|---|
| 1 | `pk_f = A·s_f + e_f` | as `R_TX` |
| 2 | `u_g = Aᵀ·r_g + e1_g`, `g < G` | G |
| 3 | `v_j[i] = (pk_jᵀ r_{g(j)})[i] + e2_j[i] + Δ·d_{j,i}`, `i < 16` | M |
| 4 | `v_f[i] = (pk_fᵀ r_0)[i] + e2_f[i] + Δ·d′_i` | as `R_TX` |
| 5 | `v_{a,j}[i] = (pk_aᵀ r_{g(j)})[16·w_j + i] + e2_{a,j}[i] + Δ·d_{j,i}`, `w_j = j mod s_aud` (auditor on; an `X^{−16w}` shift of the auditor key in the evaluation) | M |
| 6 | `v_T[i] − (u_Tᵀ s_f)[i] = Δ·M_i + e_T[i]` | as `R_TX` |
| 7 | over Z: `M_i + c_{i−1} = d′_i + Σ_j d_{j,i} + f_i + 16·c_i`, `c_{−1} = c_15 = 0` | as `R_TX`, with the leg sum |
| norms | `‖s_f‖, ‖r_g‖ ≤ 36`; `‖e_f‖, ‖e1_g‖ ≤ 164`; `‖e2‖ ≤ 64` for **every** e2 vector (each leg, `e2_f`, each auditor copy; owner 2026-10-15); digits, `M_i`, carries, `e_T` as `R_TX` | binary part `917 − 64 + 64·M` bits |

Row 7 over Z as `R_TX` (every term `< 2^15 ≪ q`; honest carries in `[−64, 1984)` for `M ≤ 63`: the lowest carry is
above `−(M + 2)`, which reaches −65 at `M = 64`; the upper end 1984 is `n2048-kmax1024`'s `CBITS` 11, per set
`2^CBITS − 64`; built `M ≤ 8`), so `Σ a_j + fee ≤
balance` and each `a_j < 2^64`. `R_TX` is `R_TXM` with `M = 1`: op 7 at `M = 1` uses `R_TX`'s / `R_TX0`'s parameters
with its own ABDLOP tag and the same body as op 1; only `opTag` and header words 192 / 320 differ. Statement layout and
lengths: [serialization v1, op 7](#serialization) (`recipientsHash = keccak256(UA_0 ‖ … ‖ UA_{M−1})` at word 192, `M` at
word 320; `(M, A)` is read from the words, the length alone is ambiguous at 83,072 B).

*Entry and payload:* `mtxConfidentialTransfer(payload, proof, auth, beneficiary, accHint)` (and `…Compact`), the same
arguments as the single entries, with `payload = be32(p) ‖ be32(validUntilBlock) ‖ be32(shieldIn) ‖ fromUA ‖
beneficiaryUA ‖ be32(M) ‖ be32(decoyFee) ‖ salt(16) ‖ UA_0 … UA_{M−1} ‖ out ‖ [memo]` (words as 32 bytes; the plan's separate
`recipients` / `out` arguments folded into the payload, so both families share one ABI shape); views
`transferStatement` (op 7) and `transferSingleStatement` (op 1), each `(payload, binding)`. Events `ConfidentialTransferMulti(entryRef indexed, fromUA
indexed, beneficiary indexed, fee, sendCounter, recipients, mode, blob)` and `Credited` per leg in leg order.

*Contract checks, cheap first:* `M` built (`BadRecipientCount`); the length fixes `auditorOn` for that `M` (else
`BadPayload`; the audited `out` is at least `128·M` B longer, so the two shapes never share a length); recipients pairwise
distinct, none = `fromUA`, all registered UAs holding a PQZ key (`DuplicateRecipient`, `SelfTransfer`,
`AccountNotRegistered`; **no recipient cap check**); with the auditor on, neither `fromUA` nor any leg is `auditorUA`
(`AuditorAsParty(ua)`, finding F-4); `decoyFee` in range (`DecoyFeeOutOfRange`); no group's `u` all zero (`ZeroU`);
then every §7.4 check on the sender (`validUntilBlock`, `p`, the inline window with `INLINE_MAX` /
`INLINE_MAX_PQZH`, `shieldIn`, beneficiary); `out` length `PK·G + 128·(M + 1) + 128·M·A` (`PK` the set's key size,
16,384 B at `n2048-kmax1024`, G by the auditor flag); every coefficient
`< q`. The contract builds the op 7 statement (keys by SSTORE2, `recipientsHash` from the payload's UAs), checks `auth`
as §7.4 and calls `PQZ(7, statement ‖ proof)`.

*Effects:* the sender exactly as §7.4 (`acc ←` a reference to the op blob, `rolled = floor = p`, `cleared`, `sendCounter++`);
per leg `pending[recipient_j] ← (blob, uOff of u_{g(j)}, vOff of v_j, block)`, `pendingCount++` (one slot, no hash); the
`txFee` once to the beneficiary and `decoyFee` to **every** leg, both from `SHIELD_POOL` to public UA-ledger balances;
the op blob as the entry in either mode; events `Debited`, `ConfidentialTransferMulti(entryRef, fromUA,
beneficiary, fee, sendCounter, recipients, mode, blob)` and `Credited(ua indexed, index, entryRef)` per leg. Roll-over is the existing
`mtxRollOver` (decoy credits included; keepers roll them, P6i).

*Storage and memo* (CTR-PQZ-0023 with `M` legs): bundle `R = salt(16) ‖ P(u_0 … u_{G−1}) ‖ (P(v_j) ‖ [P(v_{a,j})] ‖ toUA_j)_{j<M}`
(packed, [§4.4](#stored-form): `16 + PKP·G + (2·VP + 32)·M` B with the auditor, `16 + PKP·G + (VP + 32)·M` without) — for
`M = 1` exactly the single transfer's bundle, and `(G, M, auditorOn)` follow uniquely from the length for every `M ≤ 8` at
every set (`PqzCore._bundleShape`; the legs take fewer than `PKP` bytes; forge test `test_bundleShape_unique` proves the
16 lengths distinct at each set through `at-set.sh`); memo `salt ‖ ((flags ‖ M ‖ (be8(a_j) ‖
toUA_j)_{j<M}) XOR ks)`, `ks` from HKDF-SHA256 as CTR-PQZ-0023 expanded to `2 + 40·M` bytes; the sender recovers every
leg from storage alone.

*Auditor* (CTR-PQZ-0024): FULL = a copy `v_{a,j}` for every leg (the auditor reads every leg, decoys included);
OPTIONAL = the whole transfer in or out (`auditorOn` 0 / 1; per-leg mixes are unrepresentable); NONE = no copies.

*Disclosure by leg* (CTR-PQZ-0014): `verifyTransferAmount(entryRef, j, amount, kind, keyVersion, proof)` and
`disclosureStatement(entryRef, j, amount, kind, keyVersion)` (both read `R` from the op blob; a leg past `M`, or `AUDITOR` without the copies: false); `SENDER_S` re-derives
`r_{g(j)}, e1_{g(j)}, e2_j` from the seeds, `RECEIVER_X` and `AUDITOR` open leg `j`, with `R_DS` / `R_DR` and the
§7.9 statement (`(pk_j, v_j)` identifies the leg; for `AUDITOR` the kind word carries the copy's window,
`OpeningKind + 256·(j mod s_aud)`, and `R_DR` decrypts at coefficients `16·w + i`, R0-1). A disclosure reveals that leg's recipient and amount,
hence whether it was a decoy (T26). Single entries keep `j = 0`.

*Decoy credits* cannot exhaust the noise budget: each leg is a proven encryption and one unit under the cap
([CTR-PQZ-0006](#CTR-PQZ-0006)), so `K_MAX · 11,872 < 2^24` holds whatever the decoys. They can no longer lock a victim (credits
are never refused); they can bury real credits behind junk (head-of-line delay, T22, T23: `⌈x / ROLL_MAX⌉` rollovers for `x`
decoys ahead); the owner can always spend `acc` with `p = rolled`, keepers roll, the victim is paid `decoyFee` per decoy leg,
and the amplification over zero-amount single transfers is at most `M − 1` victims per transfer (P6-ANON plan §5.2).

**Change (owner 2026-11-13, three-key model; BUILT: `test/pqz/PqzThreeKeys.t.sol` `test_op7_unsupportedWithOpening`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** Op 7 is not available on an opening token: `mtxConfidentialTransfer` (multi) reverts `OpUnsupported()` there ([CTR-PQZ-0039](#CTR-PQZ-0039)). Tokens without the opening keep op 7 as stated.

### 7.5 Burn and refresh

**An unshield is not a burn** (owner O1, [CTR-GOV-0029](../decisions/CTR-GOV-0029.md); BUILT, build 3zb + 3zc, branch
`burner-wrap-caps`): the `R_BURN` path (`mtxUnshield`, and the refresh) moves units from `SHIELD_POOL`
to a recipient, `totalSupply()` does not move, and it is not gated by bit 30 `BURNER`; on a `BURNER` token a shielded holder
that wants to destroy units unshields to itself and burns under the role check. The flags valid on the PQZ kinds follow
[CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022): `MINTABLE` / `BURNABLE` or `BURNER` on `NORMAL_PQZ` (4, 12), `SUPPLY_CAP_ADJUSTABLE`
on `WRAPPED_PQZ` (5, 13), whose `mtxWrapShield` and `mtxUnshieldUnwrap` move `totalWrapped()` like any wrap and unwrap
([supply caps](token-wrappers.md#supply-caps)).

`mtxUnshield(bytes payload, bytes proof, bytes auth, bytes32 beneficiary, bytes accHint, uint256 amount, bytes32 recipient)` — the
same signature as Zether's ([CTR-ZTH-0045](zether.md#CTR-ZTH-0045)); `beneficiary` must equal the payload's — with `payload = be32(p) ‖
be32(validUntilBlock) ‖ be32(shieldIn) ‖ fromUA ‖ beneficiaryUA ‖ u' ‖ v_f`. `0 < amount ≤ maxShielded` (burn) or `amount = 0` and
`recipient = 0` (`refresh`, op tag `REFRESH`; `RefreshRecipient` otherwise). `recipient` is **one `bytes32` for native and UA
recipients** (owner ruling 2026-10-20: no separate `…ToUA` entry point): a native address is its zero-padded id (the statement
word is unchanged), a derived UA id (non-zero top bits) must be a registered SIGNING UA and is credited on the UA ledger;
`SHIELD_POOL` and `UA_POOL` are refused as recipient (`ShieldPoolNotPayable`, `UAPoolNotPayable`) in `prepareBurn`, so the
statement views refuse them too. `T`, `unitsOf(T)`, `shieldIn` and every transfer check on `p`, the inline window and the
hint ([§7.4](#transfer)) apply as for a transfer. Relation `R_BURN` = `R_TX`
rows 1, 2, 4, 6, 7 with `d = digits(amount)` **public** (no `d` witness, no rows 3/5). Effects: op blob `u' ‖ v_f`, `acc`
= its reference, `rolled = floor = p`, `cleared`, `sendCounter++` as for a transfer; `totalShielded = totalShielded + shieldIn −
fee − amount` (checked); the token then moves `amount·shieldScale` public units **from `SHIELD_POOL` to `recipient`** (no mint;
a UA recipient: pool → its ledger balance), the `txFee` from the pool to the beneficiary's public balance, and `shieldIn` into the pool. Events:
`Debited(ua, rolled, floor, blob)` and `Unshielded(ua, amount, recipient, blob)` (`amount = 0` for a refresh). The randomness of
`u' ‖ v_f` is fresh on every build, never derived from the counter ([CTR-PQZ-0019](#CTR-PQZ-0019)). On `WRAPPED_PQZ`,
`mtxUnshieldUnwrap` takes the same arguments plus the leg (`u`, `minOut`): it burns `amount·shieldScale` from `SHIELD_POOL` and the
leg pays the underlying (a UA recipient: a SCaaS ledger leg through `transferToUA`, else `UALegNotLedger`); the leg and
`minOut` are folded into the binding ([CTR-PQZ-0025](#CTR-PQZ-0025)).

### 7.6 Rollover

<a id="rollover-op"></a>

`mtxRollOver(bytes32 ua, uint256 n)` (shared with Zether, [CTR-ZTH-0045](zether.md#CTR-ZTH-0045); PQZ and Zether differ only in what `n`
means): anyone; `1 ≤ n ≤ ROLL_MAX` (the set's `PqzSet.ROLL_MAX`: 80 / 64 / 48 / 32 at `n2048-kmax1024` /
`n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536` since the three-key round, sized by the holder's signed rollover,
[CTR-PQZ-0041](#CTR-PQZ-0041); 96 / 80 / 64 / 32 before) (`RollOverRange`); `AccNotPrepared(ua)` until `mtxPrepareAcc` wrote both halves of the
account's `acc` words; `CapReached(ua)` when `accUnits ≥ K_MAX − 1`; `n′ = min(n, K_MAX − 1 − accUnits)`; `rolled + n′ ≤
pendingCount` (`RollOverRange`, no clamp to what is pending); every rolled entry must be at least `ROLL_AGE = 5` blocks old
(`RollTooYoung(index)`, TRIVIAL entries too). The entries `[rolled, rolled + n′)` are read **from state** (a credit's `u ‖ v`
from its blob, a TRIVIAL entry as `Trivial(digits(amount))` with no blob read), added lane-wise to `acc` (64-bit lanes, one
`mod q` per lane at the end; the stored credits are summed as loaded into two accumulators with a `PACK_BITS`-bit carry
gap above each field and spread once per rollover; every lane stays below 2^64 while `(ROLL_MAX + 1) · q < 2^64`, i.e.
up to 2^(64 − PACK_BITS) − 1 terms: 1,023 at `n2816-kmax65536`), and the packed sum is rewritten into the `ACC_WORDS`
slots in place, each stored as `not(stream word)` ([stored form](#stored-form)), so no slot is ever zeroed — not even by a
TRIVIAL-only first rollover, whose `u` is 0 (final review I1; its slots are all ones); `accHash = keccak256(packed
stream)` is updated, `flags |= MAT`, `rolled += n′`, `accUnits += n′`; `cleared` and, when passed, `floor` move to
`rolled − INLINE_MAX` and no slot is deleted (3h, [CTR-PQZ-0033](#CTR-PQZ-0033)); emit `RolledOver(ua, rolled, accUnits, accHash)`. No calldata besides
`(ua, n)`, no proof, no signature: rollover cannot hurt anyone. It is also an allowlisted envelope op on both paths (Task R, owner 2026-10-20, [CTR-PQZ-0021](#CTR-PQZ-0021)): anyone calls it
directly or through a relayer. **`ROLL_MAX` per set** (plan 5h Task 8d part 2b; `set.toml` `roll_max` → `gen_set.py` →
`PqzSet.ROLL_MAX`; rule of owner 2026-11-10): an **owner-set multiple of 16** whose rollover, as a **relayed full
transaction on both relay paths** (`mtxExecute`, the ECDSA envelope, and `uaExecute`, an `mldsa65` fee UA; outer fee FIXED)
on a prepared account with every entry from its own cold blob (every coefficient `q − 1`), fits `0.75 · 2^24 = 12,582,912`
regular gas; the largest fitting multiple of 16 is measured and reported, not required. The costlier path, `uaExecute`,
binds (3,360 B more calldata, the ML-DSA-65 verification, the fee UA's record and ledger: about
159,000 gas more per rollover, measured with ML-DSA-65 at 68,006; at the calibrated 100,006 of 2026-11-15, TODO 3zg, about 191,000). `PqzStatePinGasTest.test_gas_rollMax_relayedFullTx` asserts the fit on both paths and logs
the largest fitting multiple of 16 (the linear fit through a `ROLL_MAX / 2` rollover; a larger value needs a build with a
larger constant, since the token refuses `n > ROLL_MAX`) and the headroom; it stays red-capable: a build at
`n2304-kmax4096` with `ROLL_MAX` 112 fails it (`mtxExecute` 13,483,008). The values 96 / 80 / 64 / 32 stood (owner
2026-11-10) until the three-key round: the signed rollover of an opening token is costlier (one UA signature, the
`entriesHash` reads, up to `ROLL_MAX` skip marks), and the one `ROLL_MAX` of a set is now sized by it (80 / 64 / 48 / 32,
[CTR-PQZ-0041](#CTR-PQZ-0041)); the tables below are the public rollover's at the values of their dates. Today (T66b tree, Foundry 1.8.5, Amsterdam; `smartcontracts/evm/runs/2026-11-10-ua-mtx-merge-t66b-followup-rollmax.txt`):

| Set | `ROLL_MAX` | relayed full tx at `ROLL_MAX`, regular: `mtxExecute`; `uaExecute` | per entry | headroom (`uaExecute`) | largest fitting multiple of 16 |
|---|---|---|---|---|---|
| `n2048-kmax1024` | 96 | 10,697,626; 10,856,706 | 62,256 | 1,726,206 | 112 |
| `n2304-kmax4096` | 80 | 11,269,324; 11,428,404 | 69,178 | 1,154,508 | 96 |
| `n2560-kmax16384` | 64 | 11,733,066; 11,892,146 | 76,127 | 690,766 | 64 |
| `n2816-kmax65536` | 32 | 10,732,998; 10,892,078 | 83,097 | 1,690,834 | 48 |

The 8d2b measurement (2026-10-26, before the metatx split and T66b; the rule was then "the largest multiple of 16"),
with `ROLL_MAX + 16` measured by a build with a larger constant
(`smartcontracts/evm/runs/2026-10-26-t8d2b-fix-rollscan-<set>.txt`):

| Set | `ROLL_MAX` | relayed full tx at `ROLL_MAX` / at `ROLL_MAX + 16`: `mtxExecute`; `uaExecute` | direct: fixed + per entry (fit) | 1 / 16 entries (direct) | after a TRIVIAL-only rollover | `mtxPrepareAcc` half 0 / half 1 (relayed full tx, regular: `mtxExecute`; `uaExecute`; state) |
|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 96 | 11,711,856 / 12,872,336; 11,870,208 / 13,030,688 | 4.68 M + 72,530 | 4.72 M / 5.84 M | 11.49 M | 2.18 / 2.16 M; 2.33 / 2.32 M; 16.94 / 16.84 M |
| `n2304-kmax4096` | 80 | 12,119,170 / 13,390,402; 12,277,522 / 13,548,754 | 5.69 M + 79,452 | 5.74 M / 6.96 M | 11.90 M | 2.65 / 2.64 M; 2.81 / 2.79 M; 20.76 / 20.66 M |
| `n2560-kmax16384` | 64 | 12,418,528 / 13,800,944; 12,576,880 / 13,959,296 | 6.82 M + 86,401 | 6.87 M / 8.20 M | 12.20 M | 3.17 / 3.17 M; 3.33 / 3.33 M; 24.97 / 24.97 M |
| `n2816-kmax65536` | **32** | 11,089,680 / 12,583,604; 11,248,044 / 12,741,980 | 8.03 M + 93,371 | 8.09 M / 9.52 M | 10.87 M | 3.75 / 3.75 M; 3.90 / 3.90 M; 29.57 / 29.57 M |

The fixed part is the `ACC_WORDS` cold rewrites (EIP-8038: 2,100 + 10,000 each); a rollover writes no new slot, so its
state gas is only the envelope's (195,840). `n2816-kmax65536`'s `ROLL_MAX` is 32 since the review fix round of 2026-10-26
(48 held on `mtxExecute` alone, 7,296 gas under the cap, but not on `uaExecute`: 12,732,731; controller proposal, owner
may override). Margins on the binding `uaExecute` path on the metatx split bytecode: 712,704 / 305,390 / 6,032 / 1,334,868 gas (`runs/2026-10-27-metatx-split-gas-<set>.txt` and `...-rollscan-n2560-kmax16384.txt`); today's headroom is in the first table. The halves of `mtxPrepareAcc` are far under
`0.75 · 2^24` in regular gas on both paths; their new slots are EIP-8037 state gas (≈ 97,920 per slot), which counts
in the transaction's `tx.gas` (regular plus state), and that must fit the block gas limit for inclusion (both halves of `n2816-kmax65536` ≈ 59 M, so one half per transaction). Logs
`smartcontracts/evm/runs/2026-10-26-t8d2b-fix-gas-<set>.txt`.

**`mtxPrepareAcc(bytes32 ua, uint256 half)`** (PQZ only; permissionless, idempotent, `half ∈ {0, 1}`, else `BadPayload(half)`;
the account must be a registered PQZ holder, else `AccountNotRegistered`): writes a non-zero placeholder into one half of the
`ACC_WORDS` `acc` slots (`⌈ACC_WORDS / 2⌉`, then the rest), so the first rollover rewrites instead of creating them (which no
useful batch could share). Gas per set: the table above. Keepers (or the owner) run it once per `(UA, token)`; it is an allowlisted envelope op on both paths (Task R, like `mtxRollOver`), never batched.

<a id="rollover"></a>
<a id="CTR-PQZ-0008"></a>**CTR-PQZ-0008** — **Public rollover, strict order, race-free debits without a base.** (Built in plan 5h part A.)
Anyone may roll pending entries into `acc`. A debit proves over `T = acc ± Σ pending[window)` and the contract rebuilds that
**same** `T` from state whatever happened in between (addition mod `q` is exact and associative): a rollover never
invalidates a proof. With `acc` and every pending ciphertext in state ([CTR-PQZ-0007](#CTR-PQZ-0007)) no calldata can go stale,
so W-E's base (`baseHash`, `baseRolled`, `baseUnits`, the base branch of `_total`) is **removed**; its "rolled moves
backwards" behaviour survives only as the **un-roll**: a debit with `p < rolled` sets `rolled = floor = p`, the entries
`[p, rolled)` (credits and TRIVIAL entries) are pending again — their slots still exist (since 3h no slot is ever deleted) — and are rolled again later; nothing is lost or skipped, the price is re-rolling at most `INLINE_MAX`
entries. The one race left needs entries newer than the proof: **`ROLL_AGE = 5` blocks** (owner 2026-10-20, was 24 in the
first design; ≈ 25 s at 5 s blocks), enforced per rolled entry from the entry's own creation block (not from the proof), means entries `≥ p` made after the proof cannot be rolled for
`ROLL_AGE` blocks, so within that time `rolled ≤ p` at submission; after it the debit still settles while `rolled − p ≤
INLINE_MAX = 16`. **Residuals (bounded harm, no loss; review C0-6, owner ruling 2026-10-27: accepted):** (a) more than `INLINE_MAX` rolled entries past `p` (`InlineTooFar`, or
`PendingRange` since every rollover keeps `floor ≥ rolled − INLINE_MAX`): the client re-proves at a new `p`. A bystander can force this on an in-flight debit: append `INLINE_MAX + 1 = 17` entries above `p` (11 for PQZH op 7), one `mtxShield(victim, 1)` per block (about 74 k gas each, the unit goes to the victim), wait `ROLL_AGE`, and roll them with two `mtxRollOver`; the rollover raises `floor` to `p + 1` and the debit reverts `PendingRange` before any state change. `ROLL_AGE` protects only the first blocks after an entry is made; it does not protect a proof that takes longer to build and land. The attacker pays 17 units to the victim per attempt; a sustained flood blocks any prover slower than about 22 blocks. It is liveness only: nothing is lost, and the wallet re-proves at the new `p` on `PendingRange`. Busy accounts with prompt keepers meet the same case with no attacker. A client with a short queue is **not** immune; (b) a debit whose window holds an
entry of its own block can be made to revert by a merge before it ([§7.3](#73-shield)). A griefer can no longer force a
re-prove of a debit submitted within `ROLL_AGE` blocks of the entries it adds; a debit still in flight after that can be killed by (a). Clients prove at `p = pendingCount` (or the largest `p` the window allows)
and retry once on `InlineTooFar` or `ProofRejected`; the W-E race tests are regressions ("a rollover between prove and
submit still settles", `PqzStateTest`). No `OWNER_ONLY` mode, no `accSeq`.

**Change (owner 2026-11-13, three-key model; BUILT: `test/pqz/PqzThreeKeys.t.sol` `test_roll_publicRefusedWithOpening`, `test_roll_markAndRoll`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** The public rollover holds on tokens without the opening only. On an opening token `mtxRollOver` reverts `RollOverSignedOnly()`; only the holder rolls, by the signed rollover with skip marks ([CTR-PQZ-0041](#CTR-PQZ-0041)); `mtxPrepareAcc` stays permissionless.

### 7.7 Statement layout

<a id="statement"></a>

Header (640 bytes; `salt` and `memoHash` per [CTR-PQZ-0023](#CTR-PQZ-0023)):

| Offset | Field |
|---|---|
| 0 | `opTag` — `keccak256("SCAAS-PQZ-OP-TRANSFER-V1")`, `…-BURN-V1` or `…-REFRESH-V1` |
| 32 | `proofSystemId` ([CTR-PQZ-0009](#CTR-PQZ-0009)) |
| 64 | `chainId` |
| 96 | `token` (12 zero bytes ‖ address) |
| 128 | `registry` |
| 160 | `fromUA` |
| 192 | `toUA` (0 for burn/refresh) |
| 224 | `beneficiaryUA` (0 if none) |
| 256 | `fee`: `txFee + verifierFee (+ M·d)` (`verifierFee` on `OFFCHAIN`, [CTR-PQZ-0036](#CTR-PQZ-0036)) |
| 288 | `amount` (burn; else 0) |
| 320 | `recipient` (burn; else 0) |
| 352 | `sendCounter` |
| 384 | `p` |
| 416 | `validUntilBlock` |
| 448 | `auditorOn` (0/1) |
| 480 | `shieldIn` ([CTR-PQZ-0006](#CTR-PQZ-0006); named `plainUsed` before plan 5h, same word, same relation) |
| 512 | `chainUid` (the token's copy of `registry.chainUid()`, [CTR-PQZ-0001](#CTR-PQZ-0001)) |
| 544 | `envelopeBinding` ([CTR-PQZ-0015](#CTR-PQZ-0015)), per op and path. **Transfer** (op 1, op 7): `keccak256(abi.encode(b, mode))` with `b` = `TAG_DIRECT_MODE` direct, the envelope's v1 or v3 binding relayed (`_bindMode`, [CTR-PQZ-0025](#CTR-PQZ-0025)); direct on an `OFFCHAIN` token `keccak256(abi.encode(TAG_DIRECT_MODE_VF, mode, verifierFee))` (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)). **Burn / refresh** (`mtxUnshield`): 0 direct, the raw envelope binding relayed (`prepareBurn` never folds the mode). **`mtxUnshieldUnwrap`**: `unwrapBinding(leg, minOut)` direct, `keccak256(abi.encode(envelope, unwrapBinding(leg, minOut)))` relayed. A prover that uses the raw envelope binding for a relayed transfer gets `ProofRejected` |
| 576 | `salt` (16 zero bytes ‖ the build salt, [CTR-PQZ-0019](#CTR-PQZ-0019); burn/refresh 0, their randomness is fresh CSPRNG output) |
| 608 | `memoHash`: since 3h `keccak256(memo ‖ ownTag)` ([CTR-PQZ-0034](#CTR-PQZ-0034); HASH `memo = salt ‖ sealedMemo`, every other debit `keccak256(ownTag)`); before 3h `keccak256(memo)` on commit-reveal, else 0 |

Body: `pk_f ‖ [pk_t] ‖ [pk_a] ‖ T ‖ out` (`T` already includes the plain term). Transfer with auditor:
640 + 3·16,384 + 16,512 + 16,768 = **83,072 B**; without auditor: 640 + 2·16,384 + 16,512 + 16,640 = **66,560 B**;
burn: 640 + 16,384 + 16,512 + 16,512 = **50,048 B**. (Before the salt and memo rows, with the 576-byte header: 83,008 B and 49,984 B.) The contract
builds it from storage, SSTORE2 reads and calldata; the prover builds it identically (`smartcontracts/vectors/pqz/statement_*.json`).
Byte offsets of every object and the decoder's rule per header word: [serialization v1](#serialization).

`authDigest` is, since typed-signing C4 (TS-D19, TS-D20), the **typed `PqzAuth` digest** in the token's own domain: `PqzAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)` = the op byte, the 20 statement header words verbatim (op 7's `recipient` word holds `M`), `bodyHash = keccak256(statement[640:])` and `proofHash = keccak256(proof)` of the calldata proof (round `gas-8037`, [ARCH-POS-0033](../decisions/ARCH-POS-0033.md), owner 2026-11-30: on every PQZ token in both verify modes, hashed once and reused as the `OFFCHAIN` verdict's `proofHash`, so one signature authorizes the debit and binds its proof; the client signs after proving; typehash `0x380b0de6…42644e6f` → `0x9994af6d…cd2896b6`); then the auditor the sender names, its key version and the check flag, zeros without an auditor copy ([CTR-GOV-0037](../decisions/CTR-GOV-0037.md); typehash → `0x1fcc75ef…9c661458`); before C4: `authDigest = keccak256("SCAAS-PQZ-AUTH-V1" ‖ keccak256(statement))`. This is not a core change: the statement bytes, provers, verifiers and set parameters are untouched, so the affected steps run, not the full pqz-core gate; the token (`PqzCore.authDigest`, hashing the buffer in place), `e2e.py`, `pqz_kat.py` and the `pqz-vectors` generator compute it, and the statement vectors' `auth_digest` field is regenerated (debit rows only: the register and disclosure statements authorise nothing and lose the field). The authorization signature is over these 32
bytes, wrapped as the UA `ua_msg` and signed by ML-DSA as `pq_msg` with the empty context, as EIP-8355 requires ([CTR-UA-0023](accounts.md#CTR-UA-0023), BUILT: `src/ua/PqUA.sol`, `test/ua/UARegistryPq.t.sol`).

### 7.8 Events and indexing

Events carry pointers, not bytes (≈ 134 k gas less per transfer; the bytes are in state, [CTR-PQZ-0007](#CTR-PQZ-0007)), under the
names shared with Zether ([CTR-ZTH-0045](zether.md#CTR-ZTH-0045)):
`Shielded(bytes32 indexed toUA, address indexed from, uint256 amount, uint64 index)` (a shield, `index` = its queue index, merged
or appended), `Credited(bytes32 indexed ua, uint64 indexed index, bytes32 entryRef)` (a proven credit; its `u ‖ v` are in the op
blob of `entryRef`), `Debited(bytes32 indexed ua, uint64 rolled, uint64 floor, address blob)` (every debit: an indexer sees
`rolled` move; `acc` now references `blob`), `ConfidentialTransfer(bytes32 indexed entryRef, bytes32 indexed fromUA, bytes32
indexed toUA, bytes32 beneficiary, uint256 fee, uint64 sendCounter, address blob)` and `ConfidentialTransferMulti(bytes32 indexed
entryRef, bytes32 indexed fromUA, bytes32 indexed beneficiary, uint256 fee, uint64 sendCounter, bytes32[] recipients, uint8 mode, address blob)`
(as built in `IConfidentialToken`; `fee` = the proven fee word, `txFee + verifierFee + M·decoyFee` (`verifierFee` on `OFFCHAIN` only, group 3t; the word's three payees are split in the same transaction's pool moves, `Transfer` / `UATransfer` from `SHIELD_POOL`); the blob is the op blob, the salt its first 16 bytes; `recipients` replaces the
earlier `recipientsHash, legs`, both derivable from it),
`RolledOver(bytes32 indexed ua, uint64 rolled, uint32 accUnits, bytes32 accHash)`, `Unshielded(bytes32 indexed ua, uint256 amount,
bytes32 indexed recipient, address blob)` (burn or refresh, `amount = 0`; the as-built PQZ event of plan 5h Task 3 had an `address`
recipient, widened with the UA recipient in Task 3b). There is no `PqzRegistered` event: the PQZ key is in `UARegistered(…, attrs, …)` of the registry (or `UAPqzKeyAdded` for a key added by `setPqzKey`) ([accounts.md](accounts.md#CTR-UA-0017)). `PqzPlainCredit` is gone with `plainPending`.
`Shielded.from` is `_msgSender()`; for a UA signer (`uaExecute`) it is `UA_POOL`, not the UA (the UA is in the same transaction's
`UAMetaTransactionExecuted` and in the `UATransfer(ua, SHIELD_POOL, …)` of the pool move). `mtxUnshieldUnwrap` takes the leg as the calldata struct
`Unwrap(address underlying, bytes32 recipient, uint256 amount, uint256 minOut)`, pays through `WrappedLib.payOutTo` (native id: `quoteUnwrap` + `payOut`;
derived UA: `quoteUnwrapToUA` + `payOutToUA`, `UALegNotLedger` for an outside leg) after the debit and the pool burn. A `beneficiary` that differs from the payload's word
reverts `BeneficiaryMismatch(payload, given)`.

**Since 3h** (BUILT, [CTR-PQZ-0033](#CTR-PQZ-0033)–[CTR-PQZ-0035](#CTR-PQZ-0035)): `pqzDebitRecord(ua, k)` → `DebitRecordView(prevBlob, p, deltaP,
proofStore, shieldIn, keyVersion, prevCounter, hasPrev)` (a narrow record with a predecessor reads `prevCounter = k − 1`);
`pqzAccount` gains its tenth field `lastDebit`; `proofStore()`; `setProofStore(uint8)` (`setProofStore(uint8 next, bytes32 chainUid_)` from build 3zb + 3zc, BUILT: `IPqzToken.setProofStore`, `test/governance/GovProofBit.t.sol`, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change); events `PqzDebitProof(address indexed
blob, bytes32 indexed ua, uint64 indexed sendCounter, bytes header, bytes proof)` (LOG only: `header` = the verified
statement[0:640], `proof` = the calldata proof) and `ProofStoreSet(uint8 previous, uint8 next)`. Interface id 0x4c91dc6a →
0x3fef18ca.

**Views** (names unchanged by the `mtx*` rename; [CTR-ZTH-0045](zether.md#CTR-ZTH-0045) is about entry points):
`pqzAccount(ua)` → `AccountState{pendingCount, rolled, floor, cleared, accBlob, accUnits, flags, sendCounter, accHash}`
(`accHash` is meaningful only while `flags & 1`); `pqzAcc(ua)` → the `acc` bytes (the materialised words, or the
reference's `u_0 ‖ v_f`); `pqzPending(ua, i)` → the raw slot word `blob ‖ uOff ‖ vOff ‖ block`; `pqzPendingCt(ua, i)` → `u ‖ v`
(a TRIVIAL entry: `Trivial(digits(amount))`); `pqzShieldPayers(ua, keyVersion, index, from, max)` → who paid a TRIVIAL entry's
slot and what each paid ([PFS-0009](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0009)); `pqzEntryBlob(entryRef)` → `R ‖ v_f` (empty if unknown); `transferEntry`,
`transferCiphertextHash` (the blob bytes and the hash are of the [stored form](#stored-form); `pqzAcc`, `pqzPendingCt` and
the statements return 64-bit lanes), `minDecoyFee()`, `confidentialFee()`; `verifierAt(epoch)`, the verifier of each
`pqzVerifierEpoch` ([PFS-0031](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0031)); `verifierFeeVersion()` and
`verifierFeeAt(version)`, the verifier fee by version ([PFS-0015](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0015)). **Restore from state alone** (all `eth_call`, no logs): seed →
UA → `pqzAccount` → `pqzAcc` and `pqzPendingCt` for `[rolled, pendingCount)` → decrypt → balance = Dec(acc) + Σ Dec(pending)
(TRIVIAL entries: their public amount); fee income sits in the public balance (`balanceOf` / the UA ledger); sender
disclosure: `sendCounter` → `entryRef` → `pqzEntryBlob` (+ memo) → the leg. Indexers follow events for "what changed" and read
the bytes from state. The node's indexer normalizes `MetaTransactionExecuted`, `UAMetaTransactionExecuted`, `Transfer` and
`UATransfer` of a PQZ token like any meta token's, beside these events.

### <a id="disclosure"></a>7.9 Disclosure

<a id="disclosure"></a>
<a id="CTR-PQZ-0014"></a>**CTR-PQZ-0014** — **Disclosure by zero-knowledge proof**, never by revealing randomness or noise.
`ITransferDisclosure` is kept with **three kinds, `SENDER_S`, `RECEIVER_X`, `AUDITOR`; no `SENDER_CP`** (owner
2026-10-13). Classical Zether added `SENDER_CP` ([CTR-ZTH-0040](zether.md#CTR-ZTH-0040)) because its `SENDER_S` hands over `s`,
which opens every leg of a multi-recipient transfer, decoys included; PQZ's `SENDER_S` is already a zero-knowledge proof
that reveals neither `r` nor noise and opens one leg only (leg `j` of an op 7 multi-recipient transfer with decoys,
[CTR-PQZ-0025](#CTR-PQZ-0025) / [CTR-PQZ-0026](#CTR-PQZ-0026); leg 0 of an op 1 single transfer), so a one-leg sender proof would add nothing;
the opening is the proof alone (D11 / D13). The bundle bytes are read from state, the op blob (`pqzEntryBlob`, D11), and
`transferCiphertextHash(entryRef)` is the stored `R`'s hash. Shared randomness and decryption noise must not leak
([CTR-PQZ-0004](#CTR-PQZ-0004)).

**Change (owner 2026-11-17; BUILT at `eb05597c8`).** On a token with bit 32 `AUDITOR` the `AUDITOR` kind's owner is the entry's auditor,
`auditorUAOf(entryRef)`, not the current one ([CTR-PQZ-0043](#CTR-PQZ-0043)).

`verifyTransferAmount(entryRef, leg, amount, kind, keyVersion, proof)` (`keyVersion` since 3g, [CTR-PQZ-0031](#CTR-PQZ-0031); leg 0 for a single entry; leg `j` of an op 7 entry,
[CTR-PQZ-0026](#CTR-PQZ-0026)) reads `R` ([CTR-PQZ-0023](#CTR-PQZ-0023)) from the entry's op blob and expands it into the
statement, `amount < 2^64`; statement
(33,184 B, every scalar a 32-byte word as [encodings](#encodings), so `pk` starts word-aligned; owner 2026-10-13):

| Offset | Field |
|---|---|
| 0 | `opTag` — `keccak256("SCAAS-PQZ-OP-DISCLOSE-SENDER-V1")`, `…-RECEIVER-V1` or `…-AUDITOR-V1` |
| 32 | `proofSystemId` |
| 64 | `chainId` |
| 96 | `chainUid` |
| 128 | `token` (12 zero bytes ‖ address) |
| 160 | `registry` (12 zero bytes ‖ address) |
| 192 | `entryRef` |
| 224 | `amount` (`< 2^64`) |
| 256 | `kind` = `OpeningKind + 256·w` (`OpeningKind`: `SENDER_S` 0, `RECEIVER_X` 1, `AUDITOR` 2; `w` the window of the disclosed `v`: 0, but for `AUDITOR` of op 7 leg `j` `w = j mod s_aud`, R0-1) |
| 288 | `pk` (16,384) |
| 16,672 | `u` (16,384) |
| 33,056 | `v` (128; 16 coefficients `be8`) |

The contract loads `pk` from the **registry** (the PQZ key pointer of `recordOf(toUA)` for `SENDER_S`/`RECEIVER_X`, of the
token's `auditorUA` for `AUDITOR`), never from the opening; `v = v_t`, or `v_a` for `AUDITOR`:

| Kind | Prover | Relation |
|---|---|---|
| `SENDER_S` | sender, re-deriving `r, e1, e2_t` ([CTR-PQZ-0019](#CTR-PQZ-0019)) | `u = A^T r + e1`, `v_t[i] = (pk_t^T r)[i] + e2_t[i] + Δ·digits(amount)_i`, norms as [parameters](#parameters) |
| `RECEIVER_X` | receiver | `pk_t = A s + e` with `‖s‖ ≤ β_s`, `‖e‖ ≤ β_e` (two exact-ℓ2 blocks), `v_t[i] − (u^T s)[i] = Δ·digits(amount)_i + e'_i`, `e'_i ∈ [−E, E)` (`E` = 2^24 at `n2048-kmax1024`, 2^26 at `n2304-kmax4096`: `e'_i + E` in the set's `EBITS` bits) |
| `AUDITOR` | auditor | as `RECEIVER_X` with `pk_a`, `v_a`, the same two norms, at the window: `v_a[i] − (u^T s)[16w + i] = Δ·digits(amount)_i + e'_i` |

Uniqueness by [noise](#noise): the two norms make `(s, e)` the key's unique short preimage, so the disclosed amount is
bound. `verifyTransferAmount` is a view (the precompile runs in `eth_call`); a precompile call that fails (out of gas, no schedule, input over `MAX_INPUT`) reverts `UAVerifyGas`, it is never a verdict, and only the statement's shape errors read `false` (C2-6, here and on every debit);
there is **no on-chain attestation** — no `attestTransferAmount`, no `AmountAttested` (owner 2026-10-13, as classical
[CTR-ZTH-0039](zether.md#CTR-ZTH-0039): any contract can call the view, and one that needs a trace records the result
itself). `transferCiphertextHash(entryRef)` returns the hash of the stored (packed) bundle; the bundle bytes come from
state (`pqzEntryBlob`) and the disclosure statement expands them. Nothing reveals `r` (which would open `v_f`, the sender's balance) or
decryption noise. Client systems see PQZ like classical Zether: amounts known from their own documents, checked with
the `verifyTransferAmount` view ([integration.md](../integration.md#confidential-payments)).

**`OFFCHAIN` tokens** ([CTR-PQZ-0029](#CTR-PQZ-0029), BUILT, T45): the verdict-less `verifyTransferAmount(entryRef, leg, amount, kind,
keyVersion, proof)` reverts `PqzVerdictRequired()` — "cannot verify", never `false`, which would read "the amount is wrong"
(C2-6). The form with `PqzSignedVerdict pqzVerdict` last answers on a `PRECOMPILE` token as the precompile does (the verdict is
ignored); on an `OFFCHAIN` token it is `true` iff the verdict passes [§9.5](#pqz-verifier-mode)'s checks against
`disclosureStatement(…)` and the proof, `false` on a field mismatch, a refused signature, a revoked or changed verifier, an empty
proof or a statement shape error; `KeyVersionUnknown` and a starved check (`UAVerifyGas`) revert. It records nothing. It tells
only what the verifier signed: the check that needs no trust in the verifier runs `pqz-ffi` on `disclosureStatement(…)` and the
proof ([integration.md](../integration.md#pqz-offchain-checks)).

**Change (owner 2026-11-13, three-key model; BUILT: `PqzCore.sol`; `test/pqz/PqzThreeKeys.t.sol` `test_disclosure_senderOnlyWithOpening`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** **Disclosures per key class.** `registry`: unchanged. Every opening token (`offchain-shared`, `offchain-token` with the opening): **one kind**, `SENDER_S` (relation `R_DS`, knowledge of `r, e1, e2_t`), proven by any party that holds `seed_leg` (the sender by re-derivation, the recipient or the auditor from its opening); `RECEIVER_X` and `AUDITOR` revert `OpUnsupported()`, so no disclosure path applies a PQZ secret to a leg there. The kind identifies no party, and a disclosure proves the **encrypted amount, not receipt**: a sender that sealed a junk opening still proves the amount of a credit nobody can spend. Receipt is "not marked and spent": `pqzSkipped(ua, keyVersion, index)` false and a later debit of the recipient whose window holds the entry; with an auditor, the auditor's outcome `read` also says the opening was good. The verdict form is required as on every `OFFCHAIN` token ([CTR-PQZ-0029](#CTR-PQZ-0029)); the statement carries `PQZL_SPLIT_ID`. `offchain-token` without the opening: as an `OFFCHAIN` token today; a proving attempt on a crafted leg is part of the accepted exposure of that token's key. All classes: T-09 (one opaque prover error in `pqz-ffi`) is fixed in the same build.

### <a id="authorization-check"></a>7.10 Authorization check

<a id="authorization-check"></a>

`registry.requireAuthorized(fromUA, PURPOSE_ZETHER_AUTH, authDigest, authSig)` (`authSig` is the `auth` argument of the entry points) on the signing UA itself, which must hold a
PQZ key ([CTR-PQZ-0012](#CTR-PQZ-0012); `AccountNotRegistered` otherwise); a revert there is `AuthRejected`, except a starved registry, `UAVerifyGas` (its own, or its frame out of gas: no revert data and at most the 1/64 the token kept; T-AUTH-4, as `UAStore.via`). `PURPOSE_ZETHER_AUTH =
keccak256("scaas.ua.purpose.zether-auth.v1")`: `authSig = abi.encode(bytes keyData, bytes sig)` with empty `keyData` for
stored PQ kinds ([CTR-UA-0017](accounts.md#CTR-UA-0017)), `msig` member signatures in the UA format. The signed message is
**exactly** the UA tagged message ([CTR-UA-0012](accounts.md#CTR-UA-0012)), computed by the registry from the signer's
**actual** kind, never a kind fixed here:

```
ua_msg = keccak256(MSG_TAG ‖ TAG(authKind) ‖ PURPOSE_ZETHER_AUTH ‖ authDigest)
MSG_TAG = keccak256("scaas.ua.msg.v1");   authKind = kindOf(fromUA) ∈ {mldsa65, mldsa44, fndsa512, msig}
```

`mldsa65`/`mldsa44` sign `pq_msg = keccak256(TAG(authKind) ‖ ua_msg)` with the empty context ([CTR-UA-0023](accounts.md#CTR-UA-0023), BUILT: `src/ua/PqUA.sol`, `test/ua/UARegistryPq.t.sol`), `fndsa512` as the UA PQ kinds; for an `msig` each
member signs the UA `member` purpose over `keccak256(structureUA ‖ ua_msg)` with its own kind (native members inside
`UAAuth`), and the UA threshold rule plus the PQ-weight rule apply. PQZ adds no signing domain of its own: a signature
valid here is valid through `UARegistry.requireAuthorized(fromUA, PURPOSE_ZETHER_AUTH, authDigest, authSig)` and vice
versa (vectors). The UA `zether-auth` purpose covers the PQZ digest, which carries its own domain string. Both the
proof (knowledge of the PQZ key) **and** the signature (the signing UA) are required (classical invariant #1 does not
apply here: classical Zether spends by its proof alone). The auditor and every credited leg are holders too
(`AccountNotRegistered`); fees go to the beneficiary's public UA-ledger balance (CTR-PQZ-0006), which needs no PQZ key: any registered UA-ledger receiver can be named (C0-7, controller proposal 2026-10-27, owner may override). A PQZH value token (only at `n2048-kmax1024`, `PqzSet.PQZH_VALUE`; `init` refuses PQZH elsewhere, `PqzhValueUnsupported`) takes only single-key `mldsa44` / `mldsa65` / `fndsa512` holders on every entry that creates a pending entry (shield, op 1 credit, op 7 legs; `PqzhHolderKind`); the fee beneficiary is exempt. The auditor `auditorKey` of a FULL or OPTIONAL token must be a registered holder (the zero id is refused, `AccountNotRegistered(0)`); shield, `mtxPrepareAcc` and the auditor check the key as every debit does (`_keyPtr`: also its length).

### 7.11 Meta-transactions

<a id="metatx"></a>
<a id="CTR-PQZ-0015"></a>**CTR-PQZ-0015** — **`PqzToken` is an ERC-20 + `IERC20MetaTx` token exactly like `ZetherToken`**
(owner, 2026-10-07, replacing an earlier "no meta-tx envelope" design; relaying as Zether, 2026-10-08). A public ERC-20 ledger (`wrap`/`unwrap` of the underlying 1:1,
allowances per [CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001), escrow invariant) on the one token base `ERC20MetaTx`
([CTR-MTX-0007](metatx.md#CTR-MTX-0007)): the two structs, the 2D nonce, `cancelNonce`, `mtxExecute` and its alias,
`supportedModes() = MODE_KNOWN_MASK` (`0xF3`), `MetaTransactionExecuted` and the base's errors, EIP-712 domain
`("SCaaS PqzToken", "1", chainId, token, salt = chainUid)` ([CTR-GEN-0005](README.md#CTR-GEN-0005)).

**Shielded value sits in `SHIELD_POOL`, not burned** (owner 2026-10-20, plan 5h D19; both confidential layers):
`SHIELD_POOL = address(uint160(uint256(keccak256("scaas.shield.pool.v1"))))`, not payable and unable to spend (as `UA_POOL`;
`ShieldPoolNotPayable`). `mtxShield` moves `amount·shieldScale` from the signer to the pool; `mtxWrapShield` mints `minted`
to the pool; `mtxUnshield` moves it from the pool to the recipient; `mtxUnshieldUnwrap` burns it from the pool, then the leg
pays; every fee from a hidden balance (`txFee`, `decoyFee`) moves from the pool to the recipient's public balance. So
`totalSupply()` never moves on shield, unshield or fee, stays the true total, `Σ balanceOf == totalSupply` holds,
`balanceOf(SHIELD_POOL) == totalShielded·shieldScale` and the escrow invariant is `reserve ≥ totalSupply()` on a non-hybrid (a hybrid claims none, [CTR-GOV-0012](../decisions/CTR-GOV-0012.md)). The pool guard lives in
the shared base, `ERC20MetaTx._uaMove` (a native `SHIELD_POOL` side of a ledger move reverts, which covers outer fees,
`uaExecute` fee calls and payee fees); the confidential layers move the pool only through the **internal `_poolMove`**.
`_poolMove` is deliberately unguarded and is the inheritance trust boundary of the token tree: only layer code (`PqzLayer`,
`ZetherLayer`, the underlying variants) may call it, and any contract that inherits `ERC20MetaTx` and calls it can move the
pool. Relations and proofs are unchanged by the pool.

Every PQZ op —
`mtxShield`, `mtxConfidentialTransfer`, `mtxUnshield`, refresh — is reachable as a direct open call **and** as an allowlisted self-call
whose `m.data` is byte-identical to the direct call's calldata ([CTR-PQZ-0021](#CTR-PQZ-0021)), so a client builds one
calldata and either submits it or wraps it. Envelope ops take outer fee `NONE` or `FIXED` only, absolute; `PERCENT`
reverts (`FeePolicy.requireConfidentialSafe`, [CTR-ZTH-0007](zether.md#CTR-ZTH-0007)) and stays available only for plain
public transfers and payments, which are `MetaTransfer`s as on every token ([CTR-MTX-0023](metatx.md#CTR-MTX-0023)). The
outer fee is the base's step 6, after the call; a failing fee reverts everything.

Proof-carrying ops bind their
envelope as classical Zether ([CTR-ZTH-0006](zether.md#CTR-ZTH-0006)): `envelopeBinding` is a statement header field (a direct
call: 0, or its own binding on a transfer or an unwrap), read from the ticket, so the proof and the PQ `authSig` cover exactly one envelope. The inner
confidential fee (`beneficiaryUA`, `confidentialFee`) stays beside it, as classical. **Authority is split:**
confidential balances move only on the PQ `authSig` over the statement plus the PQZ proof
([CTR-PQZ-0012](#CTR-PQZ-0012), unchanged); the envelope signer authorizes only the public-ledger part — the outer fee
from its own public balance, its nonce, and for `mtxShield` the public amount it shields from that balance.

**PQ-complete
path:** the same selectors through the merged `mtxExecute(UAMetaTransaction, UASig)` ([CTR-MTX-0030](metatx.md#CTR-MTX-0030)) ([CTR-UA-0026](accounts.md#CTR-UA-0026)) on
`PqzToken`'s own `bytes32` UA ledger ([CTR-UA-0018](accounts.md#CTR-UA-0018)), whose UA allowlist holds the same selectors (the transfers, `mtxUnshield`, `mtxShield`; plus `mtxUnshieldUnwrap` on `WRAPPED_PQZ`; `mtxWrapShield` is not on it, the pool holds no leg: a UA source wraps with `mtxWrapOrder` ([CTR-TOK-0020](token-wrappers.md#CTR-TOK-0020)), then relays `mtxShield` through `mtxExecute` or its signed entry, [accounts.md](accounts.md#CTR-UA-0018)), so an `mldsa65`/`mldsa44` UA or a PQ-dominant `msig` pays the outer fee and signs the nonce, and no
classical key signs anything on the op path. Envelopes are not carried on the mesh, exactly as classical Zether
([NODE-MESH-0001](../node/mesh.md#NODE-MESH-0001)). Relayers, the node, the indexer and client systems handle PQZ with the
existing meta-tx path. An address-path envelope signer is ECDSA/1271, hence the UA path. A broken envelope key can
spend that signer's public balance and burn its nonces; it can never move confidential value. Envelope bytes add
≈ 0.6 KB (address path) / ≈ 4 KB (UA path with ML-DSA) and ≈ 0.2 M execution gas; a changed outer-fee quote needs a
new proof (the binding is in the statement).

**Two paths over one pipeline** (the base's, [CTR-MTX-0017](metatx.md#CTR-MTX-0017)):

| | Address path ("v1") | UA path ("v3") |
|---|---|---|
| Entry point | `mtxExecute(MetaTxLib.MetaTransaction m, bytes sig)` (alias `executeMetaTransaction`) | `uaExecute(UAMetaTransaction m, bytes auth)` |
| Struct, typehash | `MetaTxLib.MetaTransaction` ([CTR-MTX-0015](metatx.md#CTR-MTX-0015)) | `UAMetaTransaction` (`bytes32 from`) ([CTR-UA-0026](accounts.md#CTR-UA-0026)) |
| EIP-712 domain | `("SCaaS PqzToken", "1", chainId, token, salt = chainUid)` — the token shape ([CTR-GEN-0005](README.md#CTR-GEN-0005)), so the digest code of the SDK, the node ([NODE-JOB-0002](../node/job-api.md#NODE-JOB-0002)) and client-system builders serves it | the same domain; the typehash separates the structs ([CTR-UA-0019](accounts.md#CTR-UA-0019), [NET-ALL-0022](../networks/README.md#NET-ALL-0022)) |
| `from`, signature step | address: ECDSA low-s or ERC-1271 (50 k gas) | native id (`from >> 160 == 0`, classified per [CTR-UA-0024](accounts.md#CTR-UA-0024)); else a registered SIGNING UA through `registry.requireAuthorized(from, PURPOSE_METATX, digest, auth)`; ZETHER kinds (incl. `pqz-mlwe`) ⇒ `UAKindNotAccepted` |
| Pays the outer fee from | its ERC-20 balance | `_uaBalance[from]` (derived) or the ERC-20 balance (native) |
| Nonce | one map `_uaNonce[bytes32][batch]` for both paths (UA test T-V3-1); `mtxNonce(address, batch)` reads `pad(from)`; `cancelNonce(batch)` by the sender | the same map; `uaNonce(bytes32, batch)`; `uaCancelNonce(ua, batch, validUntil, auth)` for derived UAs (purpose `metatx-cancel`) |
| Event | `MetaTransactionExecuted` | `UAMetaTransactionExecuted` (its `digest` is the `intent_id`, [NODE-MESH-0018](../node/mesh.md#NODE-MESH-0018)) |
| Binding tag | `SCAAS-PQZ-ENVELOPE-V1` | `SCAAS-PQZ-UA-ENVELOPE-V1` |

Plus the UA ledger's `transferToUA(bytes32, uint256)`, `balanceOfUA(bytes32)`, `UA_POOL` and `UATransfer`, so a PQ UA can
hold the public fee float. Same surface as `ZetherToken` (owner check 2026-10-07): **`wrap`/`unwrap` exist as direct
calls** exactly as classical, and the envelope ops are the confidential ones. **Wrap/unwrap parity:** `wrap` and
`unwrap` are direct calls on both tokens and neither is an envelope op. The **gasless exit is the envelope `mtxUnshield`**,
which pays the underlying straight to `recipient`, so no envelope `unwrap` op is needed.

**Allowlisted selectors** (fee class `ABSOLUTE`, [CTR-MTX-0020](metatx.md#CTR-MTX-0020)):

| Selector | Effect | Statement binding |
|---|---|---|
| `mtxConfidentialTransfer`, `…Compact`, `…Single`, `…SingleCompact` `(bytes payload,bytes proof,bytes auth,bytes32 beneficiary,bytes accHint)` | [transfer](#transfer) | `envelopeBinding` = this envelope's, folded with the mode ([CTR-PQZ-0025](#CTR-PQZ-0025)) |
| `mtxUnshield(bytes,bytes,bytes,bytes32,bytes,uint256,bytes32)` (burn and refresh) | burn and refresh | `envelopeBinding` = this envelope's, raw: not folded with the mode (`prepareBurn` never calls `_bindMode`) |
| `mtxShield(bytes32,uint256)` | shield, source = the signer's public balance | none: no statement; the envelope signature covers `(ua, amount)` |
| `WRAPPED_PQZ`: `mtxWrapShield(address,uint256,bytes32)`, `mtxUnshieldUnwrap` | wrap-shield, unshield-unwrap | wrap-shield: none (no statement); the unwrap folds `(leg, minOut)` into the binding. `mtxWrapShield` is on the `mtxExecute` allowlist only, not the UA one; with the native coin as the leg it cannot be relayed at all (see below) |

`mtxRollOver(bytes32,uint256)` and `mtxPrepareAcc(bytes32,uint256)` are allowlisted on both paths (Task R, owner 2026-10-20: every `mtx*` write is relayable; `ABSOLUTE`, the outer fee may be 0; static 68-byte shape; unbatched like the other PQZ ops). **One exception** (C0-18, owner ruling 2026-10-27): `mtxWrapShield` with the native coin as the leg is not relayable, because the leg is paid from `msg.value` and a relayer cannot supply the signer's native coin; the holder wraps directly, then relays `mtxShield` (an ERC-20 leg is relayable on `mtxExecute`). Neither `mtxRollOver` nor `mtxPrepareAcc` needs an authority: the relayed call does what the direct call does, and the signer's only role is to pay the outer fee. BUILT, commit `b5e61c96`.

Any other selector ⇒ `MtxSelectorNotAllowed`. `supportedModes()` returns `0xF3` on both paths: flag bits
`MODE_RESTRICT_RELAYER` (`0x01`) and `MODE_RESTRICT_FEE_RECIPIENT` (`0x02`) apply to every op; fee nibble `NONE`
(`0x00`) and `FIXED` (`0x20`) apply to every op, `FIXED` absolute (no 1 % cap, the amount is hidden —
[CTR-ZTH-0007](zether.md#CTR-ZTH-0007)); `PERCENT` (`0x10`) applies to `MetaTransfer`s only and reverts
`MtxFeeClass`/`PercentFeeForbiddenOnConfidential` on the PQZ selectors. The PQZ functions run their cheap checks
(shape; the signer's public balance `≥ amount·shieldScale` for `mtxShield`; the payload's `shieldIn·shieldScale` pulled into `SHIELD_POOL` for a debit, review C2-5) before any SSTORE2 read, statement build or
precompile call. There is **no outer-fee pre-check** (C2-5, controller proposal, owner may override): `mtxUnshield` may pay its outer fee from its own output, so the fee is taken after verify; only the `shieldIn` pull is early. Then the op's own checks in transfer/burn order, the statement with `envelopeBinding`,
`requireAuthorized` (the PQ `auth`) and the `PQZ` verify; the pool movements last (the amount the library debited, paid by
the token), then the escrow check. Anything failing ⇒ the whole transaction reverts: no fee, nonce unspent; the relayer loses its gas (free on
SCaaS testnet) and protects itself by simulating on a follower.

<a id="CTR-PQZ-0021"></a>**CTR-PQZ-0021** — **`PqzToken` relays through the generic self-call, as classical Zether**
(owner 2026-10-08: the same path as Zether). `mtxConfidentialTransfer*`, `mtxUnshield`, `mtxShield(bytes32,uint256)` are allowlisted self-calls
through `mtxExecute`/`uaExecute` (`mtxRollOver` and `mtxPrepareAcc` too, Task R), and the proof-carrying
ones read the envelope binding from the ticket ([CTR-ZTH-0034](zether.md#CTR-ZTH-0034)); there is no separate PQZ mixin.
PQZ selectors are refused in `mtxBatch`/`uaBatch` (`MtxNotBatchable(selector)`: one op is ≈ 3 M gas and up to
≈ 340 KB). **Cost of the self-call:** one memory copy of `m.data` for the `CALL`, `3·w + w²/512` gas with `w` = words:
≈ 0.25 M at 340 KB (`w` = 10 625); the callee's arguments are `bytes calldata`, so nothing is decoded into memory
again. An earlier ≈ 2 M estimate, which had motivated a mixin reading `m.data` as calldata slices, assumed three copies
(decode, re-encode, call). A PQZ op is ≈ 3.25 M gas, below the EIP-7825 cap of 16,777,216.

**Typed-signing (C4; [CTR-MTX-0028](metatx.md#CTR-MTX-0028), [CTR-MTX-0029](metatx.md#CTR-MTX-0029); controller calls, owner may override).** The generic self-call above stays, and every op also has a named entry with its own struct and explicit parameters, signed in the token's domain and run through the same ticket: `PqzTransferSingle`, `PqzTransferSingleCompact`, `PqzTransfer`, `PqzTransferCompact`, `PqzUnshield`, `PqzUnshieldUnwrap`, `Shield`, `WrapShield`, `RollOver`, `PrepareAcc` and the `UA*` twins (`typed_ops.json`; every row runs on `NormalPqzToken` and `WrappedPqzToken`, `PqzTypedRowsTest`). The op parameters are `PqzTransferArgs` / `PqzMultiArgs` / `PqzBurnArgs` (`p`, `validUntilBlock`, `shieldIn`, `fromUA`, `beneficiaryUA`, `u`, `vFrom`, …), then `proof`, `UASig pqzAuth` and `accHint`, each its own named parameter: the contract assembles the statement and the op blob **byte-identically** to the packed `payload` (`test_pqzExplicitStatementBytes_*` against `PqzPackedRef`, the packed code kept live in the test tree and in `legacy/typed-signing/PqzPacked.sol`), and what is stored (the op blob, `acc`, pending entries, the memo) is exactly what the packed bytes were: `test_pqzStoredCiphertextUnchanged`, never only a hash plus calldata. A signed entry's struct shows the real recipient and legs, the amounts being encrypted, and `proof`, `u`, `v` as hashes. The signed unshield takes a `Payout` (`amount`, `recipient`) struct, the direct `mtxUnshield` stays flat. The signed overloads and `ua*` twins are on `PqzLayer` / `WrappedPqzToken`, not in `IPqzToken`, so the allowlist selectors stay unique. **Batching:** PQZ selectors stay refused in `mtxBatch` / `uaBatch` (`MtxNotBatchable`), and there is no typed batch of them (TS-D15; EIP-712 arrays are homogeneous, a PQZ op is up to ≈ 340 KB). **PQZH fits:** every PQZH `n2048-kmax1024` form fits 2^24 regular gas as a named entry on both relay paths, the tightest 23,656 gas (369 B) under (`test_pqzhN2048FitsBothPaths`). **Cost of the typed envelope:** `test_splitOverhead_dataSizeBound` takes the op's own direct cost off both sides; its bound is 8,000 on PQZL and 10,000 on PQZH (owner ruling 2026-11-01): PQZH op 7 M = 4 measures 8,938 to 9,807, PQZL 6,774 to 7,726, the relayed path's per-byte cost on a larger envelope, not a C4 code path (the same bytes padded into `accHint` on the C3 bytecode give the same rise within 40 gas; `runs/2026-11-01-typed-signing-c4-review-overhead.txt`). **`debit_min_gas`:** the pin is untouched (owner ruling 2026-11-01, until CG); it is on the generic `uaExecute`; measured, the named path adds +43 gas per set (C6) and C4's share of the gap is +1.65 to 1.72 k gas, the real typed cost; the task reports have the figures per set. `e2e.py` drives every PQZ op on its named entry (sections 5b, 6b) but has not run on a chain.

<a id="CTR-PQZ-0022"></a>**CTR-PQZ-0022** — **PQZ entry points share the `mtx*` names and one interface with classical Zether** (owner,
[CTR-ZTH-0045](zether.md#CTR-ZTH-0045), 2026-10-20; before that the `pqz*` prefix mirrored the `zether*` one). PQZ entry points are
`mtxShield`, `mtxWrapShield`, `mtxConfidentialTransfer` / `…Compact` / `…Single` / `…SingleCompact`, `mtxUnshield`,
`mtxUnshieldUnwrap`, `mtxRollOver` and the PQZ-only `mtxPrepareAcc`; they implement `IConfidentialToken` (one selector per shared function
across both layers) and `IPqzToken` (the PQZ-only functions, views and errors). Events: `Shielded`, `Credited`, `Debited`,
`ConfidentialTransfer`, `ConfidentialTransferMulti`, `RolledOver`, `Unshielded`. Views keep their `pqz*` names (`pqzAccount`, `pqzAcc`,
`pqzPending`, `pqzPendingCt`, `pqzEntryBlob`). Kinds `NORMAL_PQZ`, `WRAPPED_PQZ` are built; the combined kinds 6 and 7 are dropped
([CTR-TOK-0021](token-wrappers.md#CTR-TOK-0021)). There is no `pqzRegister`. Earlier names: `fund`, `pqzBurn`, `rollOver`, then
`pqzShield`, `pqzTransfer*`, `pqzUnshield`, `pqzRollOver`, `pqzPrepareAcc`. Multi-recipient transfers:
[CTR-PQZ-0025](#CTR-PQZ-0025) / [CTR-PQZ-0026](#CTR-PQZ-0026) (`mtxConfidentialTransfer*` = op 7, the single path `mtxConfidentialTransferSingle*`); Z9 is already PQZ ([CTR-PQZ-0014](#CTR-PQZ-0014)), Z10 is not needed (`SENDER_S` is per leg), Z12 is [CTR-PQZ-0024](#CTR-PQZ-0024).

**Binding** ([CTR-ZTH-0006](zether.md#CTR-ZTH-0006), plus `chainUid`; `m.data` excluded because it contains the proof;
`MetaTransaction` has no `to`/`value`):

```
envelopeBinding = keccak256(abi.encode(keccak256("SCAAS-PQZ-ENVELOPE-V1"), chainid, chainUid, token,
                    m.from, m.batch, m.nonce, m.validUntil, m.mode, canonRelayer, m.fee, canonFeeRecipient))
                  (UA path: tag "SCAAS-PQZ-UA-ENVELOPE-V1", `m.from` as bytes32; direct call: 0, or the
                   transfer's mode binding (CTR-PQZ-0025) or the unwrap binding)
```

Views `envelopeBinding(m)`, `uaEnvelopeBinding(m)`, `mtxDigest(m)`, `uaDigest(m)` and `transferStatement` /
`burnStatement(…, binding)` let clients cross-check before proving. As classical: stripping the op out of its envelope
and calling directly (the direct binding), re-wrapping it in another envelope (other `from`, nonce, validity, fee, relayer or fee
recipient), or using it on another token or chain changes the statement ⇒ `AuthRejected` (the `authSig` is checked
before the precompile; the proof would fail too); a replay after execution meets an advanced `sendCounter` and nonce.
The client fixes every envelope field **before proving**; a relayer quotes its fee first. `entryRef` and `authDigest`
keep their formulas (the binding enters through the statement).

**Who can do what with a broken key** (quantum adversary or leak):

| Broken key | Can | Cannot |
|---|---|---|
| v1 envelope signer (ECDSA EOA, or a 1271 wallet with classical validation) | sign envelopes as `from`: spend its public balance (public transfers, outer fees to a recipient it picks, `mtxShield` that shields that balance into any UA); spend or cancel its nonces, which kills its own bound in-flight PQZ ops (liveness only) | move confidential value (needs the PQ `authSig` and the PQZ proof); change a bound op's fee, relayer, recipient, nonce or validity; re-wrap or strip a signed op; touch another account's balance |
| relayer lane key (gas only) | delay or drop its own submissions; submit an envelope it saw (same effect as the owner's submission; with `feeRecipient` unbound it collects the fee, [NODE-LANE-0010](../node/submit-lanes.md#NODE-LANE-0010)) | anything else |
| v3 `from` = `mldsa*` UA or PQ-dominant `msig` (PQ-weight rule) | — (no classical key on the path) | — |

So the v1 path's exposure is bounded by the signer's public fee float. **Default (clients):** PQZ accounts relay
through the v3 path with a dedicated `mldsa65` **fee UA** (same derivation, its own index `i`, holding only the float);
the holder's signing key signs only `zether-auth`, one key per role ([CLI-SGN-0029](../clients/signers-clientkeys.md#CLI-SGN-0029)).
The v1 path serves existing EOA/1271 payers; a 1271 wallet whose own validation is ML-DSA is PQ on the v1 path too.

Choices taken with the owner rulings: one salted domain for both paths (the token shape; an earlier text had the v3
path at `("SCaaS PqzToken", "3", chainId, token, salt = chainUid)`); one `envelopeBinding` field (direct: 0 or the call's own binding) instead of
classical's tag + binding pair; a dedicated `mldsa65` fee UA, not the holder's signing key; no batching of PQZ ops and no
`unwrap` envelope op. The relaying itself follows classical Zether: the one base, `mtxExecute`, the transient ticket
and the `mtx` names ([CTR-PQZ-0021](#CTR-PQZ-0021)); an earlier text gave `PqzToken` its own mixin with arguments sliced
from calldata.

Relaying: envelope ops use the **existing** `metatx` (v1) and `ua_metatx` (v3) node jobs, with the node-computed digest
over the token's domain; the token row has `kind = pqz`; never batched ([NODE-LANE-0011](../node/submit-lanes.md#NODE-LANE-0011));
the job kind `pqz_call` stays for direct open calls only; the bus never exports a `metatx` or `ua_metatx` intent naming
a PQZ token. Node limits and the rollover keeper: [node/ops.md](../node/ops.md#pqz). Client systems push PQZ envelopes
as ordinary `metatx`/`ua_metatx` jobs (`m.data` is opaque to them) and book the outer fee from
`MetaTransactionExecuted`/`UAMetaTransactionExecuted` like any token's.

### <a id="pqz-proof-path"></a>7.12 PQZ proof path

Status: **BUILT** (group 3h, branch `ua-mtx-merge`: T58 `201d4c95`, `e35d1d16`; T59 `2a1f9d5e`, `0cc72669`, `90d857af`; T60
`6dbb5d3d`, `c9e9575c`; T61 `6fb7a845`, `d4ae676d`; vectors T62 `77e9ddf4`; node T63 `39fa296c`, `a6040f9a`; invariants T64
`f2bd37ba`; the integration gate with real proofs T65 `7d653925`). **UNAUDITED.** Design: spec
[`2026-11-06-pqz-proof-path.md`](../superpowers/specs/2026-11-06-pqz-proof-path.md).

<a id="CTR-PQZ-0033"></a>**CTR-PQZ-0033** — **Debit record: every pending slot kept, one record per debit** (owner 2026-11-07, spec
3h PP-1). No debit, rollover or clear deletes a pending slot ([CTR-PQZ-0007](#CTR-PQZ-0007)'s ciphertexts stay in state). Each debit
`(ua, k)` writes one record (`w0`, and `w1` when wide, [§7.1](#71-state-per-ua-token)) naming its predecessor blob, `p`, `Δp`, the
`proofStore` mode it ran under, and when wide `shieldIn`, `keyVersion`, `prevCounter`; the account's `lastDebit` is `k`. `T_k`
is rebuilt from the one record: `T = prevBlob's (u, v_f) + Σ pending[p − Δp, p) + Trivial(shieldIn)`. Readings (controller
2026-11-09): `lastDebit` sits in the account slot 3g's `sendCounter` left (inner slot 2), which moves `accHash` / pending /
`accWords` back by one; `deltaP`'s build check is `K_MAX − 1 ≤ 65,535` (`PqzSet.DELTA_P_MAX`): a first debit's `p` reaches
`K_MAX − 1` by the units rule. **`ROLL_MAX` is open (owner):** a rollover deletes nothing since 3h, so it is cheaper, and
`ROLL_MAX` (96 / 80 / 64 / 32 at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536` then; 80 / 64 / 48 /
32 since the three-key round, [CTR-PQZ-0041](#CTR-PQZ-0041)) is no longer the
largest multiple of 16 under 0.75 · 2^24 for a relayed full transaction (the 2026-10-27 rule would give 112 / 96 / 64 / 48); the
owner ruled the move and reversed it on 2026-11-09, so the values stay until the owner decides. `test_gas_rollMax_relayedFullTx`
is the one known red at `n2048-kmax1024`, `n2304-kmax4096` and `n2816-kmax65536`.

<a id="CTR-PQZ-0034"></a>**CTR-PQZ-0034** — **`ownTag` and the key-version tail on every own debit, bound by `memoHash`** (owner
2026-11-07, spec 3h PP-3). Every own debit carries `ownTag` (the holder's HMAC, `K = HKDF-SHA256(pqzKeySeed_v, "", "PQZ/owntag/v1",
32)`, `HMAC(K, chainUid ‖ token ‖ fromUA ‖ sendCounter ‖ keccak256(P(u) ‖ P(v_f)))`, `sendCounter` the 32-byte statement word as it
stands, as in [CTR-PQZ-0019](#CTR-PQZ-0019); the contract checks no value). The
blob tail of every own op blob is `… ‖ P(v_f) ‖ ownTag(32) ‖ kv(8·n) ‖ [origin] ‖ u8(n)` (the origin, where `n` is not 0: who paid at which counter, or
a pool payout's nullifier, [PFS-0003](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0003)); `rOf` reads `n` from the last byte (a burn's
`n = 0`; op 1 `n = 1` + auditor; op 7 `n = M` + auditor, the legs then the auditor); `transferEntry` and
`transferCiphertextHash` keep their values. `memoHash = keccak256(memo ‖ ownTag)`: HASH (commit-reveal) `memo = salt ‖
sealedMemo`; BUNDLE, burn, refresh and unwrap `memo` empty, so `keccak256(ownTag)` (they were 0 before 3h; a pre-3h release keeps
the old formula: clients probe `proofStore()`). Vectors: `typed_ops.json`'s six PQZ debit rows `release: "3h"` (typehashes
moved), `pq_kat.json`'s `ownTag` and `memoHash` rows.

**Change (owner 2026-11-13, three-key model; BUILT: `PqzCore.sol` (the openings in `memoHash`), `test/pqz/PqzThreeKeys.t.sol` `test_opening_swapRefused`; clients `clientkeys/src/pqzopen.js`, vectors `smartcontracts/vectors/ua/pqz3k_kat.json`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** On an opening token `ownTag` on op 1 covers `u_f`: `HMAC(K, chainUid ‖ token ‖ fromUA ‖ sendCounter ‖ keccak256(P(u_f) ‖ P(v_f)))`, the ciphertext the holder later decrypts; burn, refresh and unwrap keep `u′`. `memoHash = keccak256(memo ‖ ownTag ‖ keccak256(O_t ‖ [O_a]))` there, so the sender's signature and the verdict cover the openings ([CTR-PQZ-0040](#CTR-PQZ-0040)). A taxed payment hashes every opening in blob order, `keccak256(O_payee ‖ O_tax ‖ [O_aud] ‖ [O_fee ‖ [O_audF]])` in place of the inner hash ([PTX-0022](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0022); `PqzTaxLib.sol`). Tokens without the opening keep the formulas above.

<a id="CTR-PQZ-0035"></a>**CTR-PQZ-0035** — **`proofStore`: NONE or LOG** (owner 2026-11-07). `ConfidentialConfig.proofStore` (after
`pqzVerifierFixed`): 0 NONE, 1 LOG, 2 and above `ProofStoreInvalid(uint8)`; LOG on a token whose `pqzProofCarry` is `HASH` `ProofStoreNeedsProof()`, at `init` and at the setter
([CTR-PQZ-0082](#CTR-PQZ-0082), SPECIFIED); stored at slot 0 byte 23. The record keeps the mode
its debit ran under, 0 or 1; the proof's hash is in a third word of every record ([CTR-PQZ-0083](#CTR-PQZ-0083), SPECIFIED). Under LOG every debit (op 1, op 7, burn, refresh, unwrap; PQZL and PQZH; `PRECOMPILE` and `OFFCHAIN`) emits
one `PqzDebitProof` (the verified header and the calldata proof). A non-PQZ kind refuses a set value (`ConfigFieldForOtherKind(4)`;
on the Zether kinds a one-condition check, +37 B of `ZetherLib`, the Zether statement, vectors and gas pins unchanged). The
issuer changes it by `setProofStore(uint8 next, bytes32 chainUid_)` under governance bit 24 `PQZ_PROOF` (the holder's chain word: BUILT, build 3zb + 3zc; the router's `UASetProofStore` signs `bytes32 chainUid`)
(CTR-GOV-0022 in [decisions.md](../decisions.md)), from the next debit; through the router `mtxSetProofStore` over `UASetProofStore`, fee mode NONE. SSTORE2 for proofs was
dropped (owner 2026-11-07). `PQZ_DEBIT_MIN_GAS` is measured on the LOG form ([CTR-PQZ-0012](#CTR-PQZ-0012)).

**Rebuilding a past debit's statement** (spec §9; proven by T65 with real proofs at `n2304-kmax4096` and `n2048-kmax1024`):
the record (`pqzDebitRecord`); `T` as in CTR-PQZ-0033; the op blob (a transfer's `pqzEntryBlob(entryRef)`; a burn's the next
same-version record's `prevBlob`, else the account's `accBlob`); the keys by version (`pqzKeyAt(ua, kv)` for every `kv` of the
tail, the sender's at the record's `keyVersion`); the header (LOG: from the log; NONE: rebuilt from the transaction's calldata,
the record and the token: `sendCounter = k`, the record's `p` and `shieldIn`, the token's psid, chain, registry, `chainUid` and
fee); P (LOG: the log; NONE: the calldata's `proof`). The direct `envelopeBinding`: a transfer `keccak256(abi.encode(TAG_DIRECT_MODE,
uint8(mode)))` with `mode` the `TransferMode` (HASH = 0 with a sealed memo or on a COMPACT token, else BUNDLE = 1; not the
`disclosureMode` value), an unwrap `unwrapBinding(underlying, minOut)`, a burn 0. The reference rebuild is `script/pqz/e2e.py`'s
`rebuild` (test code). Tests: `test/pqz/invariant/ProofPath{Handler,Invariants}.t.sol` (P1–P7, P1′ at the four sets),
`test/pqz/PqzProofStore.t.sol`.

<a id="pqz-unsupported"></a>**Unsupported combinations** (owner 2026-11-07, spec 3h O13; the wizard refuses them; source
`smartcontracts/evm/runs/2026-11-08-ua-mtx-merge-proofpath-matrix.txt`, forge gas at the four sets; regular = the transaction's
regular gas, state = EIP-8037 state gas; limits regular ≤ 2^24, regular + state ≤ 60 M, ≤ 200 M (the SCaaS testnet block), ≤ 64 M
(its node's `max_gas_per_tx`); same verdict under NONE unless marked):

| Set | System | Form | Over | Note |
|---|---|---|---|---|
| n2048-kmax1024 | PQZH | op 7 M = 4, auditor (every path) | 2^24 | 20.45–20.70 M regular |
| n2048-kmax1024 | PQZH | op 7 M = 4, no auditor, `uaExecute` | 2^24 | 16,784,280 regular |
| n2048-kmax1024 | PQZL | op 7 M = 8, auditor (every path) | 60 M, 64 M | 84.2–85.0 M |
| n2304-kmax4096 | PQZH | every form (op 1, op 7 M = 1, 2, 4, burn, refresh, kind 13 unwrap) | 2^24 | 17.6–22.0 M regular |
| n2304-kmax4096 | PQZH | op 7 M = 4, auditor | also 60 M, 64 M | 65.1–65.5 M |
| n2304-kmax4096 | PQZL | op 7 M = 8, auditor | 60 M, 64 M | 79.0–79.7 M |
| n2560-kmax16384 | PQZH | every form | 2^24 | 21.0–21.5 M regular |
| n2560-kmax16384 | PQZL | op 7 M = 8, auditor | 60 M, 64 M | 66.8–67.5 M |
| n2560-kmax16384 | PQZL | op 7 M = 8, no auditor, `mtxExecute` / `uaExecute` | 60 M, 64 M | 64.8 / 64.9 M |
| n2560-kmax16384 | PQZL | op 7 M = 8, no auditor, **direct** | **LOG: 60 M, 64 M; NONE: 60 M only** | LOG 64,515,226; NONE 63,807,228 (measured 2026-12-28 at `d979580ed` with the blob origins, PFS-0003: `smartcontracts/evm/runs/2026-12-27-payment-from-state-pins.txt`; `911ca85a4` made the payment cheaper by hundreds of gas, no verdict moves) |
| n2816-kmax65536 | PQZL | op 7 M = 8, auditor / no auditor | 60 M, 64 M | 74.0–77.3 M |

Nothing is over 200 M. LOG − NONE regular: PQZL 380 k to 874 k (`n2048-kmax1024`), 419 k to 825 k (`n2304-kmax4096`), 456 k to
745 k (`n2560-kmax16384`), 501 k to 826 k (`n2816-kmax65536`); PQZH 0 at every set and form (the EIP-7976 floor hides it). LOG
changes exactly one verdict, the bold row: the spec's §5 claim "NONE and LOG fit wherever today's forms fit" holds for 281 of the
282 pairs and is refuted for that one (controller 2026-11-09); 2^24 holds for every PQZL row under LOG.

## 8. Proof engine `pqz-core`

<a id="proof-engine"></a>
<a id="CTR-PQZ-0009"></a>**CTR-PQZ-0009** — **Proof engine = LNP22 through `pqz-core`, a fork of LaZer whose arithmetic layers
are rewritten**: integer-only, constant-time C99 for the fixed parameters, with one 64-bit modulus (no multi-limb
`int_t`, no GMP), an incomplete negacyclic NTT of our own (no HEXL), an integer discrete-Gaussian or uniform-mask sampler
(no `double`), rejection in fixed-point integer arithmetic (no MPFR), a caller-provided arena (no `malloc`), and error
returns (no `abort`); optional AVX2 backend. LaZer's protocol logic, LaZer-format specifications and codegen are kept.
One implementation serves the prover, the client-side verifier mirror and the precompile.

No Solidity verifier.
LaBRADOR/Greyhound deferred to aggregation work. **Kill criterion**: stop and re-plan with the hash-based fallback if
the transfer proof exceeds 96 KB, if p99 adversarial verify exceeds 60 ms on the chain host (50 ms until 2026-10-14; owner raised it to 60 ms, which also bounds wasm32 verify, so the PQZH Ligero backend's measured 55.9 ms wasm32 p99 passes: that figure is `n2048-kmax1024`'s first preset; at the default set `n2304-kmax4096` PQZH verify is not measured yet, an open condition of `pqz-core/params/sets/n2304-kmax4096/PQZH.md` that the owner schedules with the timing run (owner 2026-12-02); the gas figures below quoted "at 50 ms" are the old threshold and are recalibrated on measured p99 in P6f), or if the rewritten layers
cannot reach arithmetic-layer KAT equality with upstream. Single implementation; LaZer is MIT and protocol logic stays
upstream-shaped. We own a C fork with six rewritten layers, a rewrite rather than a kernel swap; upstream protocol
fixes are merged by hand. **Versioning:** two proof systems, one `proofSystemId` word; since plan 5h Task 8d one PQZL
and one PQZH id **per parameter set** ([serialization v1](#serialization); `pqz-core/params/sets/<set>/set.toml`
`pqzl_id` / `pqzl_split_id` / `pqzh_id`, generated into `pqz_set.h` and `rust/set.rs` `PQZL_ID` / `PQZL_SPLIT_ID` / `PQZH_ID`;
since the header regeneration of 2026-12-02, owner-approved, after the three-key round of 2026-11-13, K3-0004b): PQZL
`keccak256("scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/v7")`,
`PQZL_SPLIT_ID` `keccak256("scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/split-v2")` (opening tokens only,
[CTR-PQZ-0038](#CTR-PQZ-0038)), PQZH `keccak256("scaas/pqz/pqzh/ligero-fq<log2q>-n<n>k<k>t<t>-keccak256-zk-proven/v4")`; each set's
labels and hashes: its `pqz-core/params/sets/<set>/SET.md` (table in [serialization v1](#serialization)). Retired: PQZL v6 /
`split-v1` (the three-key round's, 2026-11-13: v7 / `split-v2` carry the same relations and bytes; the 16 codegen headers per
set were regenerated after the early audit's Codex PQL-1 / PQL-2, comment lines only, which the id digest counts), PQZL v5 /
PQZH v3 (the R0 review fix's, 2026-10-25), and before them the plan 5h Task 8d ids PQZL v4 / PQZH v2. Those had replaced PQZL v3
`keccak256("scaas/pqz/lnp22/mlwe-d64k32-q42l4/v3")` (`0x8079d65b…16baef`, 2026-10-19, which had replaced v2, frozen by
P6e D2 at gate A) and PQZH `keccak256("scaas/pqz/pqzh/ligero-fq-r431-keccak256-zk-proven/v1")` (`0x0a47a768…2fead4`;
P6e D3, frozen at gate B). `MAX_PROOF` 98,304 B and the set's `MAX_PROOF_PQZH` (327,680 B at the three PQZH sets since
the owner's ruling of 2026-10-25, [decisions CTR-PQZ-0010](../decisions.md); no PQZH id at `n2816-kmax65536`: `pqz-stmt`
`HAS_PQZH` false, its zero-word `PQZH_ID` refused). The token stores its id at
`initialize` and the precompile accepts only ids it implements. **Bump rule** (P6e D4): any change, after a
deployment, to the parameters, presets, relation rows or statement layout of an existing form, the transcript, the
proof encoding or the accepted set ⇒ a new id. Prover-only changes must keep the frozen vectors' proof bytes
(`pqz-vectors --check`, the `proofs_fnv` lines); adding a statement form before the first deployment and tightening
the accepted set before any deployment need no bump (recorded case by case in decisions.md). The precompile may
implement several ids; retiring one is a chain activation (P6f), never silent.
v1 → v2 (2026-10-13): the two LaZer `tbox` Schwartz–Zippel fixes
([lazer#24](https://github.com/lazer-crypto/lazer/issues/24), [lazer#25](https://github.com/lazer-crypto/lazer/issues/25);
`pqz-core/pqzl/sz/README.md`) change the transcript; v1 is retired. lazer#24: v1 drew one challenge pair for all λ/2
evaluation accumulators (2 independent tests, soundness ≈ 2^-84 against the stated 2^-127); lazer#25: v1 used one
challenge domain for all exact-ℓ2 equations, so only the sum of the block norms was checked ([noise](#noise)). A v2
verifier bounds the whole `z2 = (z21, z22)` ([lazer#26](https://github.com/lazer-crypto/lazer/issues/26), 2026-10-13):
it changes which proofs are accepted, not the transcript or any honest proof, and no verifier without it was deployed.
The id stayed v2 (owner 2026-10-14: no bump for the z21 fix).
v2 → v3 (2026-10-19, P6-FS, [lazer#28](https://github.com/lazer-crypto/lazer/issues/28)): LaZer's `tbox` did not
absorb two prover messages before the challenges that check them: `z3`, `z4` (the approximate-range responses) before
V3 / V4, and `h` (the evaluation step's garbage polynomials) before `μ` and the final challenge. A prover that sees the
challenge before it fixes the message is not bound by the check, so **v2 proofs are forgeable**. The gap is upstream
LaZer's and was in all four verifiers (C generic and specialised, Rust generic and specialised) and in both provers
(C, Rust). v3 adds the two rounds ([transcript](#transcript), rounds 3 and 5); the proof layout, the parameters and the
relations are unchanged. **v2 is retired**: it leaves the accepted set and `pqz-stmt`, and the SCaaS testnet is reset from
genesis at the v3 roll-out (owner 2026-10-19, path B), since the PQZ tokens and `PqzKeyVerifier` hold their id
immutably and are redeployed. v3 also carries the two prover-side fixes below (z2 rejection, β signs), which change
honest proofs but no verifier rule. Regression check: `pqz-core/pqzl/check_tbox_fixes.sh` (P6-FS,
`pqz-core/pqzl/sz/README.md`); analysis `docs/research/pqz-tbox-soundness.md` §8.
B-1 and A-2 (5h Task 8a, 2026-10-21; reviews B and A of plan fs3; folded into the 16k `proofSystemId` bump, plan 5h
D23, made in Task 8d): v3 still drew V3 / V4 from `hz`, before the masking commitment `tg`, while `g` (masked by `tg`)
is what makes the evaluation accumulators' coefficients 0 and d/2 vanish; a prover could set those coefficients of `g`
to cancel the V-folded error of a false `z3` / `z4` (review A's cheating prover forged on all 14 relation codes in all
four verifiers). V3 / V4 now come from `hash1`, after `tg`, in all four verifiers and both provers; the
cheating prover is the regression fixture `pqz-core/pqzl/rust/tests/cheat_b1.rs`, and the binding tests mutate `tg`
(`sz/fs_bind.c`, `rust/tests/fs_bind.rs`). A-2 (not exploitable, review A): υ shared the last β4 row's domain, so the
accumulators checked only their sum; the domains from υ up moved by one (`check_tbox_fixes.sh` A-2: no shared dom).

- **Origin.** Fork of LaZer at a pinned commit (`main` was `3330e48`, 2026-09-28; the pin is recorded), MIT, repo path
  `scaas/pqz-core/`. Kept: LNP22 protocol logic, codegen (`scripts/lin-codegen.sage` with lattice-estimator), parameter
  headers. **Rewritten**, for the fixed parameters only:
  - integers: one 64-bit modulus `q < 2^42`, Montgomery/Barrett on `uint64` with 128-bit products (32-bit limbs on
    WASM); no `int_t`, no GMP;
  - NTT: the incomplete negacyclic NTT above in portable C99, optional AVX2; no HEXL, no C++;
  - masking sampler: integer discrete Gaussian (CDT with a constant-time full-table scan), or uniform masks with
    integer rejection if the proof-size cost is acceptable; no `double`;
  - rejection: the acceptance test in fixed-point integer arithmetic with a constant-time exp approximation whose error
    is inside the proof's statistical-distance budget; no MPFR (v3's z2 rejection and β signs: "Prover-side zero-knowledge fixes" below);
  - memory and errors: a caller-provided arena (`pqz_init(arena, len)`; `pqz-ffi` reserves it once at run time,
    2 GiB verify-only since ops 18 and 19 ([CTR-PQZ-0010](../decisions/CTR-PQZ-0010.md)), for proving per set; wasm32 one 512 MiB arena), every `ERR`/`ASSERT` an error return; no `malloc`,
    no `abort`, no stdio;
  - PRNG: AES-NI replaced by a bit-exact constant-time software AES (bitsliced; the T-table form is forbidden for
    secret-keyed streams) or by SHAKE where the fork changes the stream (then all KATs are fork-generated).

  Upstream cannot produce our transcripts once the samplers and PRNG change, so the only cross-check against upstream
  is at the **arithmetic layer** (NTT, ring products, norms on the same inputs), as a **one-shot golden dump** (owner
  2026-10-13): a static x86-64 harness `pqz-core/pqzl/kat/lazer_dump` links upstream LaZer at the pinned commit, runs fixed
  seeded inputs through that layer once — on any AVX-512 machine or under Intel SDE emulation — and writes
  `pqz-core/pqzl/kat/lazer-<commit>.json`; `pqz-core`'s tests check byte equality against that file, so CI needs no
  AVX-512 runner. The dump is regenerated only when the LaZer pin changes (a dump made under SDE gets one cross-check
  on real AVX-512 hardware). CI asserts
  that `libpqz.so`, the WASM module and the mobile libraries link no GMP, MPFR, libstdc++ or libm symbols and contain no
  floating-point instructions on the verify and prove paths (`nm`/`objdump` check).
- **Prover-side zero-knowledge fixes in v3** (whole-code review 2026-10-19, findings D-2 and D-3,
  `pqz-core/research/code-review-2026-10-19/D-lazer-fork.md`; implemented in plan `pqzl-fs3` Task 4, `c57381b`).
  Both are inherited from upstream LaZer, change honest proofs (the `proofs_fnv` lines, the vectors) and no verifier
  rule:
  - **z2 rejection (D-2).** `lnp-quad.c` ran the bimodal test for `z2` with `z1`'s variance σ1² and without a random
    sign: acceptance was ≈ 1/M2 almost independently of `z2`, and the published `z21` was not distributed as the
    zero-knowledge simulator assumes (estimated leakage about the fresh commitment randomness `s2` under 0.1 bit per
    proof). v3 uses **Rej1**, the one-time-commitment rejection of LNP22 / LNS21 that the codegen's `rejs2 = 2` and
    `M2 = exp(1/(2γ2²))` were generated for: with `v = c·s2`, reject if ⟨z2, v⟩ < 0, otherwise accept with
    probability exp((‖v‖² − 2⟨z2, v⟩)/(2σ2²))/M2 (σ2² = `stdev2sqr`, the existing `scM2`). One uniform draw per
    attempt also when the sign test rejects, so C and Rust consume the rng alike. No parameter changes; about twice
    the expected `z2` attempts (the params headers' `total` repetition rate, M1·M2·…, understates the expected tries
    by that factor 2: kept as generated; tries per R_REG proof ≈ 7 → 14). Rej1 outputs `z2` from D_σ2 restricted to the
    half-space ⟨z2, c·s2⟩ ≥ 0, so each proof reveals one sign bit about `s2`; LNP22 / LNS21 cover this with the
    extended-MLWE assumption (to be confirmed in review B, plan Task 11). `z3` / `z4` keep the bimodal test with their own β signs.
    Measured (`rej_onetime` unit tests, C `pqzl/test/pqz_ub_test.c` → `pqzl/test/runs/ub-fs4.txt`, Rust
    `rand::rejection::tests::onetime_rej1`, the same counts: 2^16 samples at `R_REG`'s `scM2` / `stdev2sqr`): equal to
    `rej_standard` OR the sign test on every sample, the same rng offset afterwards, acceptance 11,624 / 65,536 =
    0.17737 against 1/(2·M2) = 0.17628 (M2 = 2.8364453). Rejection attempts per proof (both loops, `relfix.sh fs4`):
    `R_REG` 14.0–16.2, `R_TX` 18.5–19.6, `R_TX0` 22.2–23.0, against 6.2–7.4, 6.1–12.6, 9.1–13.8 before (n = 5 / 10
    proofs). `PQZ_REJ_MAX` = 1000 (CTR-PQZ-0010) fails with probability ≈ e^-42.5 ≈ 2^-61 at worst (`R_TXM` M = 4,
    2·M1·M2 ≈ 24 expected attempts), a liveness bound only (the prover retries). The headers are unchanged
    (`params/to_rust.py --check`: 15 files equal).
  - **β signs (D-3).** The tbox sign sampler read β4 from a bit index that reached bit 8 of a `uint8_t` (β4 = +1 on
    every fourth attempt) and reused β4's bit as the next β3. v3: β3 reads bit `8 − nrbits`, β4 the next unused bit,
    a refill when fewer than two bits remain, and the sign byte is cleared at the end. Pinned by the `proofs_fnv`
    lines and C = Rust proof bytes (no separate unit test).
- **Relations.** Nine shapes: `R_REG`, `R_TX`, `R_TX0` (transfer without the auditor), `R_TXS` / `R_TXS0` (the split
  transfer, `PQZL_SPLIT_ID` only, [CTR-PQZ-0038](#CTR-PQZ-0038)), `R_BURN` (also REFRESH), `R_DS`, `R_DR` (also AUDITOR) and
  `R_TXM` (op 7, [CTR-PQZ-0026](#CTR-PQZ-0026); built for `M` ∈ {1, 2, 4, 8} with and without the auditor, each `(M,
  auditorOn)` its own ABDLOP code, [§5](#transcript), and for `M > 1` its own LaZer specification; `M = 1` takes `R_TX`'s /
  `R_TX0`'s parameters). Written as LaZer specifications per set,
  `pqz-core/params/sets/<set>/<rel>_params.sage` (generated by `gen_set.py` from `set.toml`) → LaZer codegen →
  `pqz_<rel>_params.h` and `codegen.txt` checked in, regenerated only on purpose by `pqz-core/params/sets/make.sh <set>
  codegen`; `gen_set.py --check` (gate step rust) ties each header's comment block to its spec, `codegen.txt`'s sha256
  and `id-digests.json` (the old per-relation `pqz-core/pqzl/params/legacy/regen.sh` compared nothing since the specs moved
  per set; it and the first specs are kept in `legacy/`, not run). The statement → equation builders are hand-written in
  `pqz_rel.c` / `pqz_sv.c` (Rust `rel.rs`, `sv.rs`) and pinned by the KATs and the generic-vs-specialised differential
  test (`pqzl/test/pqz_sv_diff.c`, Rust `tests/sv_diff.rs`, with z21-inflated and single-check fixtures). PQZH implements
  every shape but the split ones as Ligero constraint systems (`pqz-core/pqzh/ligero/src/cs.rs`) on the same statement
  and witness bytes, op 7 for `M` ∈ {1, 2, 4} ([CTR-PQZ-0044](#CTR-PQZ-0044)).
- **Proof modulus = `q`.** `q` was chosen for the proof system first: `q ≡ 2l + 1 mod 4l` with `l = 4` keeps differences
  of small challenges invertible, so the relation modulus is the proof modulus and no row is lifted. A lift to `q·q₁`
  would have added ≈ 4096 quotient witnesses of 11–12 bits, each range-proven, growing the binary witness from hundreds
  of bits to ≈ 50 k; it is not used. If `q` proves unusable as the proof modulus, that is a parameter ruling (new `q`,
  new `proofSystemId`), not a lift.
- **API (C ABI, stable):**
  ```c
  int pqz_prove(uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *wit, size_t wit_len,
                const uint8_t rnd32[32], uint8_t *proof, size_t *proof_len);   /* 0 = ok */
  int pqz_verify(uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *proof, size_t proof_len);
                                                                               /* 1 = valid, 0 = anything else */
  int pqz_verify_fast(uint8_t op, const uint8_t *stmt, size_t stmt_len, const uint8_t *proof, size_t proof_len);
                                        /* the specialised verifier: accepts exactly what pqz_verify accepts */
  int pqz_keygen(const uint8_t seed32[32], uint8_t pk[PQZ_POLYVEC_BYTES], int8_t s[PQZ_N], int16_t e[PQZ_N],
                 unsigned *ctr_used);
  int pqz_enc_seed(const uint8_t *const pks[], unsigned npk, const uint8_t msgs[][16], const uint8_t seed_enc[32],
                   uint8_t u[PQZ_POLYVEC_BYTES], uint8_t vs[][PQZ_V_BYTES], int8_t r[PQZ_N], int16_t e1[PQZ_N],
                   int16_t e2[][16], unsigned *ctr_used);
  int pqz_dec(const int8_t s[PQZ_N], const uint8_t ct[PQZ_POLYVEC_BYTES + PQZ_V_BYTES], int64_t M[16], int64_t noise[16]);
  ```
  (`pqz-core/pqzl/src/pqz.h`; `pqz_init(arena, len)` first.) The array sizes are the build's set constants
  (`params/sets/<set>/pqz_set.h`): `PQZ_N` = n (2,304 at the default set `n2304-kmax4096`), `PQZ_POLYVEC_BYTES` =
  8·n (18,432 there), `PQZ_V_BYTES` = 128; a caller sizes its buffers from them, never from `n2048-kmax1024`'s 2,048 /
  16,384 (C array parameters carry no capacity). `pqz_enc_seed_win`, `pqz_dec_win`, the R_TXM group and leg seeds and
  the raw `pqz_encrypt` / `pqz_decrypt_raw*` are in the same header. The core never sees untrusted bytes directly
  ([CTR-PQZ-0010](#CTR-PQZ-0010)): the node, the clients and the wallets reach it only through `pqz-ffi`
  (`pqz-core/ffi/`, C ABI `pqz_precompile` for the node, a Rust API, a `prove` feature for clients, wasm32), whose
  bounds-checked decoder `pqz-stmt` accepts exactly the encodings of [serialization v1](#serialization) before any C
  runs; the precompile path verifies PQZL with `pqz_verify_fast` only, and `pqz_verify` stays the reference in tests.
  The core uses a fixed arena reserved once at run time and a fixed stack (`pqz-ffi` runs every core call on one worker
  thread with a 16 MiB stack), has no recursion and no unbounded loop, and returns 0 on any malformed input or
  internal error.
- **Proof serialization v1**: [serialization v1](#serialization) (PQZL = LaZer's coder format, PQZH = the Ligero
  format), versioned by `proofSystemId`. The contract never parses a proof; it bounds its length by the token's id
  (`MAX_PROOF = 98,304` B for PQZL, 147,456 B under its two ids with the second auditor, SAU-0025; for PQZH the set's `MAX_PROOF_PQZH`, 327,680 B at every PQZH set).
- **Fiat–Shamir.** Transcript per [transcripts](#transcript): `op` and the statement (with its `opTag ‖ proofSystemId`
  prefix) are absorbed first; every challenge round must be ≥ 128-bit sound on its own (round-by-round), listed per set
  in `e-s0.txt` §5 ([§5](#transcript)). PQZH: [CTR-PQZ-0044](#CTR-PQZ-0044). Soundness of multi-round Fiat–Shamir with aborts in the quantum random-oracle model is less settled
  than for 3-move Σ-protocols; this is an explicit assumption of the threat model (T10).

<a id="CTR-PQZ-0044"></a>**CTR-PQZ-0044** — **PQZH (Ligero): the proven soundness regime, what its "128 bits" count, and zero
knowledge** (owner decisions of 2026-10-14 (1), (2), (a), (b), recorded in the research note `docs/research/pqzh-ligero.md`
§9; stated here as a rule by the core L0 review, 2026-12-02; decisions [CTR-PQZ-0044](../decisions/CTR-PQZ-0044.md)). BUILT (`pqz-core/pqzh/ligero/src/ligero.rs` `Params::proven()`, `verify_inner`; the generator
`pqz-core/params/sets/gen_set.py` refuses a preset below the bound of item 2). UNAUDITED.
1. **Regime: proven, unique decoding** (owner (a); Ligero Thm 4.7 form). Per opened column a cheating prover passes with
   probability at most `f = max(1 − e/n, (e + 2k − 2)/n)`, `e = ⌊(n − 2k + 1)/2⌋`, over the code `RS[n, 2k − 1]` with
   `n ≥ 4k`. The conjectured (up-to-capacity) figures and the Johnson-bound preset (owner (b)) are reference only, never a
   production preset; `Params::proven()` is the only preset of a production build.
2. **What "128 bits" counts.** `t` must satisfy `t·log2(1/f) + 16 ≥ 128` (`gen_set.py` refuses less): the 16 grinding bits
   (the proof of work of [§5](#pqzh-transcript)) are counted, so the query round alone is about 2^−112.5 / 2^−112.9 /
   2^−113.4 at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` (`t` = 121 / 120 / 122; preset B takes one
   column more than its least, owner 2026-10-22). Every term of the soundness sum is at least 128 bits (the query round with grinding;
   the proximity, linear and quadratic tests' field errors in `F_{q^4}`; Keccak-256 collisions at 128), and their sum,
   the aggregate, is **127.23 / 127.40 / 127.55 bits** at those sets (`ligero.rs` `soundness`, feature `bench`;
   `pqz-core/pqzh/README.md`), below 128 by under one bit: no PQZH figure is quoted as a 128-bit aggregate.
3. **Classical random-oracle bits.** The figures hold for a classical adversary in the random-oracle model. A quantum
   adversary gains on the grinding (Grover) and on Keccak-256 collisions (about 2^85); T10 states the assumption.
4. **Zero knowledge** (owner (2), the modified construction): `ℓ = k − t − 1` (`t` openings stay below `k − ℓ`), 12
   blinding base rows (three `F_{q^4}` blinds) at full degree inside the one proximity test, a 32-byte random salt on
   every Merkle leaf; honest-verifier zero knowledge, made non-interactive by Fiat–Shamir. The argument is background
   (`docs/research/pqzh-ligero.md` §4.1).
   The masks, blinds and salts are drawn by the prover (hedged per [CTR-PQZ-0019](#CTR-PQZ-0019)) in the order of
   `ligero.rs` `prove`; that order is a prover rule, not consensus, and `proof_pqzh.json` (fixed `rnd32`) pins it.
5. **The verifier's checks** (consensus), after the decode, the proof of work and the Merkle opening of the `t` columns: the
   linear test's sum over `H_k` (`k·(q_0 + q_k)` equals the combination's right side), then at each opened column the
   proximity test (`w` against the `a`-, `b`-weighted rows and the blinds), the linear test (`q` against the combination)
   and the quadratic test (`h` against the multiplication triples), each with its blind (`verify_inner`). The row layout
   per form (`cs::Layout`), the slot packing, the weights and the triple order are those of
   `pqz-core/pqzh/ligero/src/cs.rs`; that code and `proof_pqzh.json` are normative for them, as the code is for PQZL's
   expansions ([§5](#transcript)).

| Set | `n` | `k` | `ℓ` | `t` | query round, without / with grinding | aggregate |
|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 32,756 | 817 | 695 | 121 | 2^−112.5 / 2^−128.5 | 127.23 bits |
| `n2304-kmax4096` (preset B) | 45,752 | 952 | 831 | 120 | 2^−112.9 / 2^−128.9 | 127.40 bits |
| `n2560-kmax16384` | 32,756 | 817 | 694 | 122 | 2^−113.4 / 2^−129.4 | 127.55 bits |

### 8.1 Serialization v1

<a id="serialization"></a>

Every byte the precompile, the contracts and the clients exchange, frozen by P6e (gate A for PQZL, gate B for PQZH).
Normative sources, which agree byte for byte: the precompile decoder `pqz-core/stmt/src/lib.rs` (`pqz-stmt`), the C
core `pqz-core/pqzl/src/pqz.h` / `pqz_rel.c`, the Ligero crate `pqz-core/pqzh/ligero/src/` (`ligero.rs`, `merkle.rs`,
`fq.rs`, `transcript.rs`; design notes `docs/research/pqzh-ligero.md` §4, §13), the vectors
`smartcontracts/vectors/pqz/` and their independent checker `pqz_kat.py`. Where older text in this file disagreed,
the code and the vectors win (changes listed at the end of this section). All integers are big-endian; a *word* is 32
bytes; `be8` and `‖` as in the notation at the top.

**Proof systems** (the `proofSystemId` word, statement bytes 32..63; bump rule: [CTR-PQZ-0009](#CTR-PQZ-0009)). Three ids per
set, each `keccak256` of its label in `pqz-core/params/sets/<set>/set.toml`; the hashes of every set are in its `SET.md`
(not copied here, so they cannot go stale), `k` and `log2q` its module rank and `⌈log2 q⌉`:

| `proofSystemId` (label) | System | Forms served | `MAX_PROOF(id)` | Verifier | Since |
|---|---|---|---|---|---|
| `PQZL_ID`: `scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/v7` | PQZL v7 (v6's relations and bytes, the headers' comment lines regenerated 2026-12-02; v6: v5's relations, R0 review fix: R0-1 auditor windows and `s_aud` groups, R0-C2 `Bprime` 8, R0-C3 the η-filtered final challenge, KeyGen V2; and T-36, the disclosure `kind` low byte tied to the form) | every form but the split ones: ops 1 (`R_TX`, `R_TX0`), 2, 3, 4, 5, 7 | 98,304 B | precompile path: `pqz-ffi` `pqzl::verify_fast` (`pqz_verify_fast` in C) | header regeneration, 2026-12-02 (v6: three-key round, 2026-11-13, K3-0004b) |
| `PQZL_SPLIT_ID`: `scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/split-v2` | PQZL, opening tokens only ([CTR-PQZ-0038](#CTR-PQZ-0038)) | op 1 split (`R_TXS`, `R_TXS0`), op 2 (BURN, REFRESH), op 4 (`R_DS`); not ops 3, 5, 7 | 98,304 B | never the precompile: `pqz-stmt` decodes it, but `pqz-ffi` `verify_input` (the precompile path) answers `…00` for it; only the off-chain crate `pqz-offchain` `verify_offchain` dispatches it (`OFFCHAIN` tokens, [§9.5](#pqz-verifier-mode)) | 2026-12-02 with v7 (`split-v1`: K3-0004) |
| `PQZH_ID`: `scaas/pqz/pqzh/ligero-fq<log2q>-n<n>k<k>t<t>-keccak256-zk-proven/v4` | PQZH Ligero v4 (T-35 role tags, T-36): the set's field and preset ([CTR-PQZ-0044](#CTR-PQZ-0044)), the relations of `PQZL_ID` but op 7 for `M` ∈ {1, 2, 4} (backup only, not offered on chain) | as `PQZL_ID` | the set's `MAX_PROOF_PQZH` (327,680 B at the three PQZH sets since the R0 fix) | `pqz-ffi` `pqzh::verify`: Ligero's `verify_unwinding` with `Params::proven()`, so a panic reaches `pqz-ffi`'s catch (status 3) and out of memory is `NodeFault` (status 4), never a verdict ([CTR-PQZ-0010](#CTR-PQZ-0010)); not the boolean `pqzh_ligero::verify`, which folds both into `false` | the same round (K3-0004b) |

No PQZH id at `n2816-kmax65536` (`pqz-stmt` `HAS_PQZH` false, its zero-word `PQZH_ID` refused). Example, the default set
`n2304-kmax4096`: `PQZL_ID` `…/mlwe-d64k36-q46l4/v7` = `0x9c2af7b3…f1e0e2`, `PQZL_SPLIT_ID` `…/split-v2` = `0x63c37fa4…6a3194`,
`PQZH_ID` `…/ligero-fq46-n45752k952t120-…/v4` = `0x13c3adfc…ed70d6`. **Which form an op 1 statement is** is decided by the
id, then the length: under `PQZL_SPLIT_ID` the split forms (`R_TXS` / `R_TXS0`), under the other two `R_TX` / `R_TX0`; no
two lengths of op 1 are equal. An id that does not serve the statement's form is refused as `ProofSystemId`, before the
length is checked (`pqz-stmt` `forms(id)`); an op 7 `M` outside the id's built set is `Legs`.

**Retired** (refused as unknown ids by `pqz-stmt`, which lists them in `RETIRED_IDS`; every vector set has a negative row
per retired id): by the three-key round (2026-11-13), PQZL `…/v5` (`n2304-kmax4096` `0xef1ffbcb…90336e`) and PQZH `…/v3`
(`0x046859a8…944ead`) at every set; by the R0 review fix (2026-10-25), PQZL `…/v4` (`n2048-kmax1024` `0x19fad50a…9a326d`, `n2304-kmax4096`
`0x15d16d77…cb608a`, `n2560-kmax16384` `0xa3db21fc…70262d`, `n2816-kmax65536` `0x9d23a0de…bd53a3`) and PQZH `…/v2`
(`0x9d945089…a7dca4`, `0xe4bc6d17…885730`, `0xe83ad1da…109851`) — the plan 5h Task 8d ids; by plan 5h Task 8d, PQZL
`…/v3` = `0x8079d65b5e5c15e330f7e65c875776dfc1b0f6c93ced90c045e83865d116baef` and PQZH `…/v1` =
`0x0a47a7689250ba178a52ad5972cdd9153358c022cb694c08d2389e82de2fead4` (full labels: `pqz-core/params/sets/gen_set.py`
`RETIRED`, `params/sets/README.md`). **Label scheme** (owner 2026-10-25): the current labels stay during development; at the
production freeze every set switches to `scaas/pqz/<set>/pqzl/v1` / `scaas/pqz/<set>/pqzh/v1`, every older id stays
refused. Retired, **forgeable**: PQZL `…/v2` = `0x2e07e6ed1fd303a08c89b3eab6e8423fdfb8f31202958dd682a0619313798c2f`
(2026-10-19; [lazer#28](https://github.com/lazer-crypto/lazer/issues/28), [CTR-PQZ-0009](#CTR-PQZ-0009)): removed from
the accepted set and from `pqz-stmt`; SCaaS testnet, which runs it on image `pqz2` (a test chain), is reset from genesis
at the v3 roll-out. Retired, never deployed: PQZL `…/v1` (2026-10-13) and the STARK's provisional
`keccak256("scaas/pqz/pqzh/stark-d1-goldilocks5-fri-keccak256-zk/v1")` (`0xaa1f92dd…`). Any other id ⇒ `0`.

**Precompile input** (`pqz-stmt` `decode_input`, run by `pqz-ffi` before any proof code):

```text
input = u8(op) ‖ be4(L) ‖ stmt (L bytes) ‖ proof (all remaining bytes)     (be4: 4 bytes, a 5-byte frame head)
```

Op 13, the pool's Merkle hash (BUILT: `pqz-core/ffi/src/merkle.rs`, test `pqz-core/ffi/tests/pool_merkle.rs`;
UNAUDITED), is not framed so: after item 1, an input whose byte 0 is 13 goes
to its own price selection and decoder ([PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)), which
also gives its result lengths and how the library reports them. The pool's other ops are framed but leave this list
after item 2: the pool self-test, op 15, answers exactly `0f 00000000` with its own word
([PQP-0051](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0051)), and the pool proof ops 8–12 and 14
go to the pool decoder and verifier ([PQP-0050](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0050)).
Items 2–7 and the output below are the ordinary framed ops' (1–7).

1. `len(input) > MAX_INPUT` ⇒ revert (the only revert; `pqz-ffi` status 1, nothing parsed). `MAX_INPUT` is the
   parameter set's (`set.toml` `max_input`, exported by the library as `pqz_max_input()`, which the node reads; plan 5h
   Task 8d): 524,288 B at every set (owner 2026-10-25 with the R0 review fix: `n2048-kmax1024` was 393,216 B).
   Every built input fits at the proof limit: PQZL at `MAX_PROOF` 5 + 248,704 + 98,304 = 347,013 B at `n2048-kmax1024`
   (op 7 `M = 8` with the auditor, G = 4), 359,301 B at `n2304-kmax4096`, 367,493 B at `n2560-kmax16384`, 394,117 B at
   `n2816-kmax65536`; PQZH at `MAX_PROOF_PQZH` (327,680 B) up to 495,493 B (`n2304-kmax4096`, op 7 `M = 4` with the
   auditor, G = 2), while honest PQZH proofs stay within Ligero's exact bounds (P6e D5, P6-ANON S3; per-set table in
   `pqz-core/params/sets/README.md`).
2. `len(input) < 5`, or `L > len(input) − 5` ⇒ `0`.
3. `op = 6`: the input must be exactly `06 00000000` (self-test, below); `op = 6` with any statement or proof byte ⇒ `0`.
4. `op ∉ {1, …, 5, 7}` and not a pool op (above) ⇒ `0`; op 7 (`R_TXM`) only for a built `(id, M, auditorOn)` ([CTR-PQZ-0026](#CTR-PQZ-0026)).
5. The statement must decode under the rules below: its `opTag` one of the op's, its `proofSystemId` one of the set's
   three that serves the form (above), its length the form's, then the canonical rules of the form; else `0`.
6. `1 ≤ len(proof) ≤ MAX_PROOF(id)`, else `0`.
7. Dispatch on the id: `PQZL_ID` to `pqz_verify_fast(op, stmt, proof)`, `PQZH_ID` to Ligero (through `pqz-ffi`
   `pqzh::verify`), whose first check is its exact per-form length bound (below); `PQZL_SPLIT_ID` ⇒ `0` on the
   precompile path (it is served off chain only, `pqz-offchain` `verify_offchain`).

**Output** (32 bytes): `0x00…01` valid; `0x00…00` for everything else, including a panic caught in the decode or
verify logic (`pqz-ffi` status 3, the same on every node); for op 6 the self-test hash. A fault of the node itself
(status 4: arena exhaustion, worker or core unavailable) gives no output, and the node stops processing the block
([CTR-PQZ-0010](#CTR-PQZ-0010)).

**Ops and statement forms.** `opTag = keccak256("SCAAS-PQZ-OP-<NAME>-V1")`; op 1 is `R_TX` or `R_TX0` (under
`PQZL_ID` / `PQZH_ID`) or `R_TXS` or `R_TXS0` (under `PQZL_SPLIT_ID`) by the id, then the length; op 2 BURN or REFRESH and
op 5 RECEIVER or AUDITOR by the `opTag`.

| op | `<NAME>` | Relation | `opTag` | Statement |
|---|---|---|---|---|
| 1 | `TRANSFER` | `R_TX` (auditor on) / `R_TX0` (off) | `ef22f3d1c1fc2edc565522eb73ca8cb782e8780eaf9b1f677965dd0cd5275414` | 83,072 / 66,560 B |
| 1 | `TRANSFER` under `PQZL_SPLIT_ID` | `R_TXS` (auditor on) / `R_TXS0` (off), [CTR-PQZ-0038](#CTR-PQZ-0038) | the same | 99,456 / 82,944 B (`u_f` appended) |
| 2 | `BURN` | `R_BURN` | `7383374d83fbb89f84ee079bff7a2742e4acb70f64b0b1e2ef40c34fb4cc1407` | 50,048 B |
| 2 | `REFRESH` | `R_BURN` | `f118f2df0f018062e2d4c296a01707dcd7ad7c85f6981d68517ac8b2cd75eede` | 50,048 B |
| 3 | `REGISTER` | `R_REG` | `69562a9cd615eb3d906cb1934ad56c788c30228d2faf7c517e33d65b4a03c088` | 16,480 B |
| 4 | `DISCLOSE-SENDER` | `R_DS` | `868cc07c6ac389251ad6573f65fe35ee4dad66ee305f90c711af904bf5ceef3f` | 33,184 B |
| 5 | `DISCLOSE-RECEIVER` | `R_DR` | `d8356cfbd875acb80fe8a8127a57b5c549d20fd65b9acca8672186a1a4296456` | 33,184 B |
| 5 | `DISCLOSE-AUDITOR` | `R_DR` | `d6019aa47e04fe91c11df386ddc5bda2178a3f2506c46cdd59b16ef1d21daf81` | 33,184 B |
| 6 | `SELFTEST` | — | — | empty |
| 7 | `TRANSFER-MULTI` | `R_TXM`, M legs ([P6-ANON plan](../superpowers/plans/2026-10-14-p6-anon.md) D6) | `6f6a773a4c94af3a446a226ef43f6f5403d6a00b95de446149f484cc02726b90` | `50,048 + 16,640·M + 16,384·⌈M/s_aud⌉` B (auditor on) / `33,664 + 16,512·M + 16,384·⌈M/4⌉` B (off); decoded by `parse_multi` |

**Debit header** (`R_TX`, `R_TX0`, `R_TXS`, `R_TXS0`, `R_BURN`: 20 words, 640 B; §7.7). "Hashed" = any 32 bytes: the decoder and the core
do not read the word, it binds the proof through the [transcript](#transcript) and the contract writes it (e.g. an
address as 12 zero bytes ‖ address).

| Word | Offset | Field | Decoder rule |
|---|---|---|---|
| 0 | 0 | `opTag` | the op's (table above) |
| 1 | 32 | `proofSystemId` | one of the set's ids that serves the form ([proof systems](#serialization), per set) |
| 2–5 | 64, 96, 128, 160 | `chainId`, `token`, `registry`, `fromUA` | hashed |
| 6 | 192 | `toUA` | BURN, REFRESH: 0; transfers: hashed |
| 7 | 224 | `beneficiaryUA` | hashed |
| 8 | 256 | `fee` | `< 2^64` (read by every debit relation) |
| 9 | 288 | `amount` | `< 2^64` on every form; transfers and REFRESH: 0; BURN: read by `R_BURN` |
| 10 | 320 | `recipient` | transfers and REFRESH: 0; BURN: hashed |
| 11–13 | 352, 384, 416 | `sendCounter`, `p`, `validUntilBlock` | hashed |
| 14 | 448 | `auditorOn` | op 1: 1 with 83,072 B, 0 with 66,560 B, any other word ⇒ `0` (read by both relations); BURN, REFRESH: 0 |
| 15–17 | 480, 512, 544 | `shieldIn`, `chainUid`, `envelopeBinding` | hashed (word 15 is `H_SHIELD_IN` / `shieldIn` in `pqz-stmt`, the vectors and `pqz_kat.py` since the core L0 generator pass; `H_PLAIN_USED` stays a `pqz-stmt` alias of the name before plan 5h part A) |
| 18 | 576 | `salt` | bytes 576..591 zero (16 zero bytes ‖ the 16-byte salt); BURN, REFRESH: the whole word 0 |
| 19 | 608 | `memoHash` | hashed |

**Debit bodies** (offsets in the statement; `T = u_T ‖ v_T`):

| Form | Objects at offset | Length |
|---|---|---|
| `R_TX` | `pk_f` 640, `pk_t` 17,024, `pk_a` 33,408, `u_T` 49,792, `v_T` 66,176, `u` 66,304, `v_t` 82,688, `v_f` 82,816, `v_a` 82,944 | 83,072 |
| `R_TX0` | `pk_f` 640, `pk_t` 17,024, `u_T` 33,408, `v_T` 49,792, `u` 49,920, `v_t` 66,304, `v_f` 66,432 | 66,560 |
| `R_TXS` / `R_TXS0` | `R_TX`'s / `R_TX0`'s objects, then `u_f` at 83,072 / 66,560 | 99,456 / 82,944 |
| `R_BURN` (BURN, REFRESH) | `pk_f` 640, `u_T` 17,024, `v_T` 33,408, `u` 33,536, `v_f` 49,920 | 50,048 |

**Op 7 `R_TXM`** (P6-ANON S2; `pqz-stmt` `parse_multi` / `Multi::encode`, `pqz_kat.py` `build_multi` / `parse`). The
debit header with word 6 (192) = `recipientsHash = keccak256(UA_0 ‖ … ‖ UA_{M−1})` in leg order, each `UA_j` the full
32-byte UA id as the contract holds it (`bytes32`, any value; not an address padded with zero bytes; hashed by the decoder), word 10 (320) = `M`, `amount` = 0, `fee` `< 2^64` (0
allowed); body `pk_f ‖ pk_0 … pk_{M−1} ‖ [pk_a] ‖ T ‖ u_0 … u_{G−1} ‖ v_0 … v_{M−1} ‖ v_f ‖ [v_{a,0} … v_{a,M−1}]`
(`pk_j` at 17,024 + 16,384·j, `u_g` at 33,536 + 16,384·(M + A + g), then the `v`s at 128 B each), `G = ⌈M/s⌉`, leg j
in group `⌊j/s⌋`, `s = s_aud` with the auditor (2 / 3 / 4 / 4 per set, R0 review fix) and 4 without
([CTR-PQZ-0026](#CTR-PQZ-0026)); at M = 1 the body is `R_TX`'s / `R_TX0`'s byte for byte. Lengths at `n2048-kmax1024`
(on / off): M = 1 83,072 / 66,560; 2 99,712 / 83,072; 4 149,376 / 116,096; 8 248,704 / 198,528 (before the R0 fix 132,992
and 215,936 with the auditor; `PqzSet.multiLen`, pqz-stmt `multi_len`). Built `M` per id, either auditor mode: PQZL {1, 2, 4, 8}, PQZH {1, 2,
4} (owner D20). Order: `opTag`, id, header present (`< 640` B ⇒ `0`, length), `auditorOn` ∈ {0, 1}, `M` in the id's
set, length = the `(M, auditorOn)` length (the words pick the shape: `(1, on)` and `(2, off)` are both 83,072 B),
`fee`, `amount`, salt, `amount` = 0, coefficients.

**`R_REG`** (16,480 B at `n2048-kmax1024`; 18,528 / 20,576 / 22,624 B at the other sets, §4.4): `opTag` 0, `proofSystemId` 32, `message` 64 (hashed; §7.2 step 6 fixes its value), `pk` 96.

**Disclosure** (`R_DS`, `R_DR`; 33,184 B; §7.9): `opTag` 0, `proofSystemId` 32, `chainId` 64, `chainUid` 96, `token`
128, `registry` 160, `entryRef` 192 (hashed), `amount` 224 (`< 2^64`, read by both relations), `kind` 256 =
`OpeningKind + 256·w` (R0 review fix, R0-1; T-36): the word `< 2^16`; its low byte the form's `OpeningKind`
(DISCLOSE-SENDER 0 `SENDER_S`, DISCLOSE-RECEIVER 1 `RECEIVER_X`, DISCLOSE-AUDITOR 2 `AUDITOR`); `w < S_AUD` for
DISCLOSE-AUDITOR and `w = 0` for the others; else `0` (`Reject::Kind`). The relations read `w` (the auditor copy's
coefficient window); the contract writes `SENDER_S` 0, `RECEIVER_X` 1, `AUDITOR` 2 + 256·(leg mod S_AUD), as the
vectors' `disclosures` do. The low-byte tie is the decoder's (`pqz-stmt`): the cores' own `parse_disc` and both
specialised verifiers only hash that byte ([CTR-PQZ-0038](#CTR-PQZ-0038) "The existing ids move too"), so a caller of raw
`pqzl::verify_fast` must decode with `pqz-stmt` first. `pk` 288, `u` 16,672, `v` 33,056.

**Objects** (every polynomial byte of every statement is a coefficient and is checked `< q`):

- `pk`, `u`: 16,384 B = 32 polynomials × 64 coefficients × `be8`, polynomial 0 and coefficient 0 first, each `< q`;
  `v`: 128 B = coefficients 0..15 as `be8`, each `< q`.
- Ciphertext `ct = u ‖ v`, 16,512 B (also `acc`, the inline credits and `T = u_T ‖ v_T`); `ctHash = keccak256(ct)`.
- **Stored form** (contract state, and the calldata of the pool's specified output fields of ops 10, 11, the hidden
  ragequit of 12 and 14, [PQP-0027](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027); [P46](#stored-form)): every coefficient in `PACK_BITS = ⌈log2 q⌉` bits,
  concatenated big-endian, coefficient 0 first; a 64-bit-lane word (4 coefficients) → `PACK_BITS / 2` bytes. The op
  blob is `R ‖ v_f` with `u` / `v` so packed (`toUA` and the salt as they are); the hint is the materialised `acc`'s
  packed stream and `accHash` its keccak; `transferCiphertextHash` = `keccak256` of the packed `R`; `PqzSet.ZERO_HASH`
  = `keccak256` of the packed `Trivial(0)`. The statement and every object above keep `be8`.
- **The contracts' parameter set** (plan 5h Task 8d part 2; one set per build, owner 2026-10-21): every PQZ contract reads
  its sizes, `q`, `Δ`, `K_MAX`, `PACK_BITS`, its ids, the precompile's self-test hash and the `R_REG` probe hashes from the
  generated `smartcontracts/evm/src/pqz/PqzSet.sol` (`pqz-core/params/sets/gen_set.py`; committed: `n2304-kmax4096`);
  another set's build and tests: `smartcontracts/evm/script/pqz/at-set.sh <set>`. The sizes quoted in this section are
  `n2048-kmax1024`'s (the frozen set); every set's are in `pqz-core/params/sets/README.md`.
- `out = u ‖ v_t ‖ v_f ‖ v_a`, 16,768 B, 16,640 B without `v_a`; burn / refresh `u ‖ v_f`, 16,512 B.
- Secret: the 32-byte KeyGen seed ([algorithms](#42-algorithms)); never on the wire.
- Disclosure bundle `R = salt(16) ‖ P(u) ‖ P(v_t) ‖ [P(v_a)] ‖ toUA(word)`, every part in the stored form
  ([CTR-PQZ-0023](#CTR-PQZ-0023)): 10,968 B, without `v_a` 10,884 B; `transferCiphertextHash = keccak256(R)`, the vectors'
  `bundle_keccak`. The unpacked form of before P46 (16,688 / 16,560 B) is `pqz-stmt` `legacy_parse_bundle`, kept only
  as the base of the legacy opening rows.
- Legacy opening (before [CTR-PQZ-0014](#CTR-PQZ-0014) made the opening the proof alone): `abi.encode(bytes bundle, bytes
  proof)`, canonical only: `word(64) ‖ word(96 + P1) ‖ word(len(bundle)) ‖ bundle ‖ zero bytes to P1 ‖ word(len(proof))
  ‖ proof ‖ zero bytes to P2`, with `P1`, `P2` the two lengths rounded up to a multiple of 32, nothing after
  (`legacy_parse_opening`; `negative.json` keeps 8 rejected legacy openings). No contract or client decodes it.
- `entryRef = keccak256(keccak256("SCAAS-PQZ-ENTRY-V1") ‖ word(chainId) ‖ word(chainUid) ‖ word(token) ‖ word(fromUA)
  ‖ word(sendCounter))` (= the `abi.encode` of §7.4); `authDigest` = the typed `PqzAuth` digest (header words verbatim + `bodyHash = keccak256(stmt[640:])` + `proofHash = keccak256(proof)`, typed-signing C4, `proofHash` since ARCH-POS-0033; was `keccak256("SCAAS-PQZ-AUTH-V1" ‖ keccak256(stmt))`).

**Canonical encodings (P6e D15).** Every decoder accepts exactly one encoding of a given value: fixed lengths per form,
coefficients `< q` as `be8`, the scalars above `< 2^64`, `auditorOn` and the zero words as the tables say, the op's
`opTag`, a known id; the proof rules below; and for every accepted input `encode(decode(x)) = x` (`pqz-stmt`'s round
trip; fuzzed by the P6e Task 10 codec target). **The decoder is stricter than the core**: the C core checks the
form's length, every coefficient, `fee`, a BURN's `amount`, a disclosure's `amount` and `auditorOn` against the
length, but not `opTag`, `proofSystemId`, the salt form or the zero words, and it only hashes them; nothing reaches it
except through `pqz-stmt`. Ligero decodes every statement with `pqz-stmt` (same rules), then checks its own id.
Rejection order (the reason `negative.json` records): framing, op, `opTag`, id (known, then: serves the form), length,
`fee`, `amount`, `kind` (disclosures), salt, `auditorOn`, the zero words in header order, coefficients, then the proof
length; op 7 in the order of "Op 7 `R_TXM`" above.

**Prover API (not consensus).** Witness bytes are never on chain; `pqz-ffi` `prove` passes the same bytes to both
provers. `int8` and `int16` little-endian, `u8` digits (`pqz.h`): `R_REG` `s` (2,048 × `int8`) ‖ `e` (2,048 ×
`int16`) = 6,144 B; `R_TX` `s_f ‖ e_f ‖ r ‖ e1 ‖ e2_t ‖ e2_f ‖ e2_a` (16 × `int16` each) `‖ d ‖ d'` (16 × `u8`
each) = 12,416 B; `R_TX0` the same without `e2_a` = 12,384 B; `R_BURN` `s_f ‖ e_f ‖ r ‖ e1 ‖ e2_f ‖ d'` = 12,336 B;
`R_DS` `r ‖ e1 ‖ e2_t` = 6,176 B; `R_DR` `s ‖ e` = 6,144 B; `R_TXS` `s_f ‖ e_f ‖ r ‖ e1 ‖ r_f ‖ e1_f ‖ e2_t ‖ e2_f ‖
e2_a ‖ d ‖ d'` = `R_TX`'s + 3·n B (`R_TXS0` without `e2_a`); `R_TXM` `s_f ‖ e_f ‖ (r_g ‖ e1_g)_{g<G} ‖ (e2_j)_{j<M} ‖ e2_f ‖
[(e2_{a,j})_{j<M}] ‖ (d_j)_{j<M} ‖ d'` = `(1 + G)·3·n + 32·(M + 1 + A·M) + 16·M + 16` B (`A` = `auditorOn`; at `M = 1`
`R_TX`'s / `R_TX0`'s bytes). These sizes are `n2048-kmax1024`'s (n = 2,048); every set's: `pqz.h` `PQZ_*_WIT_BYTES`
with its `PQZ_N`. The PQZL prover also refuses an `R_REG` or `R_DR` witness whose `s[0]` has `‖s[0]‖₂ > 8` (the z4
filler bound `Bprime`, R0-C2; an honest key never has it, a caller that supplies raw witnesses must). `rnd32`: 32 bytes
of CSPRNG output, hedged per [CTR-PQZ-0019](#CTR-PQZ-0019).

**PQZL proof (one layout from v2 to v7 and `split-v1`, `split-v2`)** (`pqz_rel.c` `encproof` / `pqz_decproof`, `lazer/coder.c`; Rust
`coder.rs` `decode_proof`). One bit string, bits filled from the least significant bit of each byte; polynomials in
order, coefficient 0 first. Every width and count is the relation's, read from the set's
`params/sets/<set>/pqz_<rel>_params.h` (`LOG2Q` from `pqz_set.h`; `D` the header's `dcompress` field; `g` from its
`log2stdev*`); the numbers in brackets are `n2048-kmax1024`'s six first relations, an example only (at the default set
`n2304-kmax4096`, `R_REG` has `LOG2Q` 46, `D` 11 and `g` 9 for `z4`):

1. `tB`, then `h`: each coefficient `< q` in `LOG2Q` bits [42];
2. `tA1`: each coefficient in `LOG2Q − D` bits [`D` = 9 `R_REG`, 11 `R_TX` / `R_TX0` / `R_BURN`, 7 `R_DS`, 12 `R_DR`];
3. `c`: 64 challenge coefficients in `[−8, 8]`, each as `c mod 17` in 5 bits, `< 17`;
4. `hint`: per coefficient `00` = 0, `01` = 1, `10` = −1 (first bit written first); otherwise `11`, `j` zero bits,
   a one bit: `(j + 4)/2` for even `j`, `−(j + 3)/2` for odd `j`;
5. `z1`, `z21`, `z3`, `z4`: per coefficient `z = 2^(g+1)·z_hi + z_lo` with `z_lo ∈ [−2^g, 2^g)`: `z_hi` in unary
   (`2·z_hi − 1` one bits if `z_hi > 0`, `−2·z_hi` if `z_hi ≤ 0`, then a zero bit), then `z_lo` in `g + 1` bits two's
   complement; `g` = `log2(stdev/1.55)` of the vector, the header's `log2stdev*` [18 for `z1` and 12 for `z21` in every
   relation; for `z3` 13 (`R_REG`, `R_DS`, `R_DR`) or 14 (`R_TX`, `R_TX0`, `R_BURN`); for `z4` 6 (`R_REG`, `R_DR`) or 12
   (the others)];
6. end: one 1 bit, then zero bits to the byte boundary.

Canonical: fixed-width values `< ` their modulus; the last byte holds the end bit with nothing above it; the proof is
exactly the bytes consumed (no trailing byte); `≤ 98,304` B (147,456 B under the two ids with the second auditor, SAU-0025; the bound on `|z|` that follows is stated for 98,304 B only and the core task shows it at the larger limit), which also keeps every decoded `|z|` below `q/2` (at most
786,432 unary bits, `|z| < 2^38`), so the verifier's reduction mod `q` never changes a decoded value.

**PQZH proof (Ligero v4; one layout since v1)** (`ligero.rs`). Parameters fixed by the id (the set's preset, `set.json` `pqzh_preset`), never
read from the proof: `n = 32,756`, `k = 817`, `ℓ = 695`, `t = 121` at `n2048-kmax1024`; 45,752 / 952 / 831 / 120 at
`n2304-kmax4096`; 32,756 / 817 / 694 / 122 at `n2560-kmax16384`; 16 grinding bits (`Params::proven()`, every op); `m` witness rows per form
(`cs::Layout`) plus 12 blinding rows. `F_q` element: `EB = ⌈LOG2Q / 8⌉` bytes, `< q` (6 at `n2048-kmax1024` and
`n2304-kmax4096`, 7 at `n2560-kmax16384`); `F_{q^4} = F_q[X]/(X^4 − 3)`: 4 `F_q` elements, `X^0` first (`4·EB` bytes:
24 / 24 / 28).

```text
proof = root (32)
      ‖ w: 2k − 1 F_{q^4} coefficients (1,633 at k = 817)
      ‖ q: 2k − 1 F_{q^4} coefficients
      ‖ h: 2k − 1 − ℓ F_{q^4} coefficients (938 at n2048-kmax1024)
      ‖ nonce (be64)
      ‖ for each distinct queried column j, in increasing j: salt_j (32) ‖ (m + 12) F_q values
      ‖ Merkle multiproof: sibling digests (32 each)
```

Merkle tree (v4, role tags of [§5](#pqzh-transcript)): leaf `j = keccak256(0x00 ‖ salt_j ‖ column j's m + 12 values)`,
`n` leaves padded with zero digests (32 zero bytes, untagged) to the next power of two (2^15 at n = 32,756, 2^16 at
45,752), node `= keccak256(0x01 ‖ left ‖ right)`. The `t` column indices come from the [transcript](#transcript), sorted
with duplicates dropped; the proof carries no index. Multiproof: level by level from the leaves, the current set
starting as the sorted opened indices; within a level, by increasing index, a node whose sibling (index `x XOR 1`) is
the next node of the set is paired with it and nothing is sent, every other node takes its sibling's digest from the
proof, in that order; the parents (`x / 2`) form the next level's set. A sibling is sent whenever it is not in the set,
even when the verifier could compute it (a subtree of padding digests: at `n2304-kmax4096` the subtree `[49152, 65536)`
is the last 32 bytes of the `TRANSFER` proof of `proof_pqzh.json`); `merkle.rs` `multiproof` / `root_from`. Canonical: every element `< q`, the
proof consumed exactly; before parsing, `1 ≤ len ≤` the exact per-form maximum (`max_proof_len`, per set in the proof
table above: at `n2304-kmax4096` 207,688 B `R_REG`, `R_DS`, `R_DR`; 251,608 B `R_TX`, `R_TX0`, `R_BURN`), every offered
form below the set's `MAX_PROOF_PQZH` 327,680 (op 7 M = 8 is not offered).

**`OP_SELFTEST`** (P6e D13; `pqz-core/ffi/src/selftest.rs`): input exactly `06 00000000`; output
`keccak256(kat_digest ‖ u8(pqzl_valid) ‖ u8(pqzl_invalid) ‖ u8(pqzh_valid) ‖ u8(pqzh_invalid))` with `kat_digest =
keccak256(a_digest ‖ keccak256(pk) ‖ keccak256(u ‖ v) ‖ M ‖ keccak256(fft) ‖ u8(fft_ok))`: `a_digest` over `A[i][j]`
row by row (64 `be8` each), `pk` = KeyGen(`0x51` × 32), `u ‖ v` = Enc(`pk`, digits(123,456), `0x52` × 32), `M` = Dec as
16 bytes, `fft` a forward / inverse Ligero FFT over 1,634 points; the four results are the precompile path on
`opTag(REGISTER) ‖ id ‖ keccak256("SCAAS-PQZ-SELFTEST-V1") ‖ pk` with each id's compiled-in `R_REG` proof (the REGISTER
rows of `proof_pqzl.json` / `proof_pqzh.json`, `rnd32` = `0x53` × 32), valid, and under the statement with byte 95
flipped. The value is per set: the set's `PqzSet.SELFTEST`, equal to the `hash` of
`smartcontracts/vectors/pqz/selftest.json` (`n2048-kmax1024`) or `smartcontracts/vectors/pqz/<set>/selftest.json` (the other
sets) (the contracts read the generated constant; the node probes against
it). At `n2816-kmax65536`, which has no PQZH, `fft` is empty, `fft_ok` 0 and both PQZH results 0 (results 1, 0, 0, 0);
at the three other sets the results are 1, 0, 1, 0. Computed once per process, cached. Before the KAT the Rust backend
builds every relation's specialised-verifier tables, and a refusal there is a node fault (no self-test word, core-l0
F-CPZ-2). The C backend (`pqz-ffi` feature `pqzl-c`, the oracle, never production) has no such step: it builds a relation's
tables at that relation's first verification, so a relation whose setup refuses passes its self-test and shows only as a
reject of its first proof. A stated limit of the oracle (cx A-4), not a rule of the node. (The value
`0xed910a2c…d205` once given here predates the R0 review fix and the id moves.)

**Changes against earlier text of this file** (code and vectors win): §5's labelled SHAKE256 transcript → the v2
transcripts (PQZL: v3 since 2026-10-19, with the P6-FS rounds); §7.7's "amount (burn; else 0)", "recipient (burn; else 0)", `toUA` and salt notes are decoder rules now
(`pqz-stmt`'s zero words; the core only hashes those words); §8's C API (`pqz_keygen(seed32, pk)`, `pqz_enc(...)`, `pqz_dec(seed32, …)`) → the `pqz.h` signatures, and its
"compile-time arena" → an arena reserved once at run time; §8's "the engine's own" proof format and the one
`MAX_PROOF` → the two formats above and `MAX_PROOF(id)`; §9.1's `MAX_INPUT` 262,144 → 393,216; §14's vector
directories → the one directory `smartcontracts/vectors/pqz/` (P6e D9).

## 9. On-chain verifier

<a id="verifier"></a>

**Where lattice verification runs.**

| Option | Cost per transfer | Trust | Verdict |
|---|---|---|---|
| Solidity LNP22 verifier | `A` expansion with keccak instead of SHAKE ≈ 0.8 M; `A^T z` ≈ 65 k mulmods ≈ 1.5–2 M; commitment checks ≈ 5 M; NTTs, norms, transcript ≈ 1–3 M; plus calldata ⇒ **≈ 10–25 M (estimate)** | public | **No**: at or above the EIP-7825 16.78 M per-transaction cap; a second implementation of the verifier (Solidity + C) doubles audit surface and invites cross-language divergence |
| **Native precompile (SCaaS testnet)** | ≈ 0.12 M per ms of p99 verify time + calldata | every full node re-executes | **Chosen** ([CTR-PQZ-0010](#CTR-PQZ-0010)) |
| Off-chain verifier UA (`OFFCHAIN` mode, [§9.5](#pqz-verifier-mode)) | the statement and proof hashes + the verdict's calldata (576 B, EOA verifier) + one signature check, no precompile (an EOA verifier: the debit less the precompile row and 38–53 k more, §9.5) | the token's verifier UA (one UA, usually a k-of-n `msig`, classical or post-quantum, disclosed); every acceptance re-verifiable from chain data by replay | **Built as a per-token mode** (owner 2026-11-06, O1, O2), open on every chain, the SCaaS testnet included; replaces the earlier "later path for customer-run chains" |
| STARK proof of the lattice verifier | multi-M + prover minutes | public, PQ | Disproportionate |

<a id="precompile"></a>
<a id="CTR-PQZ-0010"></a>**CTR-PQZ-0010** — **On-chain verification is a native precompile on the SCaaS testnet**: `PQZ` at
`0x000000000000000000000000000000005caa0f01` (first input byte = op) — one precompile for both proof systems, PQZL and PQZH (Ligero), dispatched on the statement's `proofSystemId` (owner 2026-10-14) — and the ML-DSA precompiles
`MLDSA44` at `0x000000000000000000000000000000005caa0012` and `MLDSA65` at `0x000000000000000000000000000000005caa0013`
(EIP-8355's layout, empty context; [§9.2](#92-precompiles-mldsa44-and-mldsa65)), and `MLDSA87` at
`0x000000000000000000000000000000005caa0014` from the first schedule that carries the optional `mldsa87Gas` (owner 2026-11-04,
[CTR-UA-0039](accounts.md#CTR-UA-0039); plugin BUILT on branch `mldsa87`, price **135,000**, calibrated 2026-11-15 (was the provisional
estimate ≈ 102,000); the roll-out to the SCaaS testnet is the owner's step). These are the 32-bit form (owner
2026-10-21, spec `superpowers/specs/2026-10-20-pqz-state-redesign.md` §12 item 9; built in the node plugin and the
scripts in plan 5h Task 8d part 1, the contracts in part 2); they replace P6f D3's `0x5caa500000000000000000000000000000000f01` / `…0012` /
`…0013`, which the SCaaS testnet served until image `2.2.0-pqz4` replaced `2.2.0-pqz3` on 2026-10-25 (with provisional schedule rows until plan 5h Task 9). The addresses lie above `0xffff`
(outside EIP-1352), outside RIP-7587's `0x100`–`0x1ff` and the OP / Taiko / Arbitrum system ranges; the same addresses
on the SCaaS mainnet, 22777 (P6f D3, controller proposal, owner may override). They come from a Nethermind **plugin** `Nethermind.Pqz`
(no Nethermind patch: P6f D1) in the image `scaas/nethermind-pqz:1.39.0-pqz<n>` (built locally, never pushed: D13).
**Status mapping (D4):** `pqz-ffi` status 0 ⇒ the 32 bytes; 1 ⇒ a failed call (all gas, the §9.1 revert); 3 ⇒ `…00`
plus a `PQZ-INPUT-PANIC keccak(input)` warning (a panic in either verifier, PQZL or PQZH: review 3w u3-2); 2, 4 or any
other ⇒ `PQZ-NODE-FAULT` (critical) and the process exits with code 120 — the block in progress is never sealed or
imported and nothing is marked invalid; a restart re-processes it. The same exit for a managed exception in the
plugin's `PQZ` path outside the library's statuses and, in an ML-DSA call, any exception but `CryptographicException`
(which is `…00`, ruling W-R) (review 3w u4-1). **Termination is bounded** (review 3w-delta U3h-2 and its review, owner 2026-11-15; BUILT on branch `3zh-core`,
UNAUDITED): on a fault the **exit watchdog** starts first (`pqz-exit-watchdog`, a dedicated thread; bound 10,000 ms,
`PQZ_EXIT_WATCHDOG_MS` overrides it per node, consensus-irrelevant), then `Environment.FailFast` if the process still
runs; the whole ML-DSA operation (output allocation included) is inside the fault boundary; the `PQZ-NODE-FAULT` line is
built and written inside a `try`, a failure there writes one fixed fallback line; `Environment.Exit(120)` runs from a
`finally`. So a diagnostic or a shutdown handler that throws or blocks cannot keep the node running. **Exit code:** 120
normally; when the watchdog fires, the runtime's abort status (134 on Linux) with the line `PQZ-NODE-FAULT exit
watchdog: …; FailFast`, never a word and never a failed call. A FailFast can write a core dump: keep core dumps off on
a sealer (the dump would hold its signer key). A logger that throws on the `CryptographicException` or the input-panic
(status 3) path is swallowed: the word stays `…00` (W-R kept). **v1 runs only on our Nethermind chain** (owner). Other chains (customer-run Besu/geth/reth, public chains)
run PQZ without a client port in `OFFCHAIN` mode ([CTR-PQZ-0027](#CTR-PQZ-0027)); **no client ports in v1**. **Determinism and probing:** integer-only code, no threads in the computation (`pqz-ffi` runs every core
call serially on one worker thread, only for a fixed stack), no floating point, no CPU-feature-dependent
results, bounded loops (a capped rejection loop that hits its cap ⇒ invalid; the uniform samplers that expand a
transcript seed, PQZL's `urandom` refill in the generic and the specialised verifiers, C and Rust, and PQZH's field-element
and column-index draws, carry no cap: each candidate is accepted with probability at least 1/2 (a modulus `m` with
`2^(b−1) ≤ m < 2^b` drawn on `b`-bit chunks), so `j` extra rounds occur with probability at most `2^−j`, and an input
that forces them costs its author about `2^j` hash evaluations; the draws are a deterministic function of the input, so
every node runs the same loop; a cap would change which proofs verify and so needs a new `proofSystemId`; early audit
2026-12-02, Codex PQL-7; core L0 review 2026-12-02, Codex B-6); any parse error, panic or failed check ⇒
output `0x00…00`; a fault of the node itself, not of the input (arena exhaustion, the worker or the core unavailable,
failure to reserve the arena) gives no result at all: the node aborts processing the block and never treats the input
as invalid (`pqz-ffi` status `PQZ_FFI_NODE_FAULT`, controller 2026-10-14); the verifiers' buffers that scale with the
parameters and the relation are reserved fallibly, so out of memory there is the same node fault (the PQZL Rust core's
`Error::Memory`; the PQZH verifier's `Oom`, which `pqz-ffi` `pqzh::verify` takes from `pqzh_ligero::verify_unwinding`
with `Params::proven()`, review P-D 2026-10-19 and 3w u3-2; a direct caller of the crate supplies `Params` itself and must
pass `Params::proven()` for a fixed id, and must not use the boolean `pqzh_ligero::verify`, which turns `Oom` into `false`); any other failed Rust
heap allocation (the decoded statement, a few KB of fixed tables, the PQZH matrix A of 512 KiB built once per process, allocations inside std) or an OOM kill aborts the
process (not reportable); gas by formula regardless of validity; activation by the chainspec's `engine.Pqz` schedules (the first schedule's
timestamp; [CTR-PQZ-0011](#CTR-PQZ-0011)); contracts self-test and
the node probes (`has_pqz_precompile`), because a missing transition key looks exactly like an enabled one.

**The verify
path never crashes the node**: `pqz_verify` runs in-process, the SCaaS testnet has one Clique signer, and every
`eth_call`/`eth_estimateGas` reaches the precompile, so one abort, out-of-bounds access or stack overflow on crafted
input is a chain halt, not a split. Requirements: every upstream `ERR`/`ASSERT` becomes `return 0`; a bounds-checked
decoder (Rust, in front of the C core) accepts only the fixed lengths before any C code runs; fixed-size stack, no
recursion, a fixed arena reserved once at run time (`pqz-ffi`: 2 GiB verify-only since ops 18 and 19, [CTR-PQZ-0010](../decisions/CTR-PQZ-0010.md)); no timeouts (non-deterministic), only bounded loops; continuous ASan/UBSan fuzzing in
CI (P6e D12: clang 18 libFuzzer on stable Rust, the C core under ASan + UBSan, `pqz-ffi` and Ligero with sancov;
targets through `pqz_precompile`, over edited honest inputs of every form and id, and the codec round trip; long runs on
the owner's machine under `scripts/capped`, no CI job for now (controller 2026-10-14); P6e Task 10, `pqz-core/fuzz/`). Operationally a follower node serves all public RPC and pre-simulation, so `eth_call` never reaches the signer
process; a crashing input inside a transaction would still reach every node at its block, so never-crash is the
requirement and the follower is only defence in depth. Every node of the SCaaS testnet must run the PQZ client build.

### 9.1 Precompile `PQZ`

Address `0x000000000000000000000000000000005caa0f01` ([CTR-PQZ-0010](#CTR-PQZ-0010); before image `2.2.0-pqz4`, 2026-10-25: P6f D3's `0x5caa500000000000000000000000000000000f01`).

Input `u8(op) ‖ be4(len(stmt)) ‖ stmt ‖ proof`; output 32 bytes, `…01` valid, `…00` otherwise; never reverts on
cryptographic failure; reverts (consumes all gas) only on input `> MAX_INPUT` bytes, the set's limit `pqz_max_input()`:
524,288 at every set since the R0 review fix (`n2048-kmax1024` was 393,216; [serialization v1](#serialization) item 1;
plan 5h Task 8d: the node reads the library's limit). The cap applies to every op. Op 13, the pool's Merkle hash
(BUILT in the library and the plugin: `pqz-core/ffi/src/merkle.rs`, `Nethermind.Pqz/PqzPrecompile.cs`; tests
`pqz-core/ffi/tests/pool_merkle.rs` and the `MerkleHash_*` tests of `Nethermind.Pqz.Test/PqzPrecompileTests.cs`;
UNAUDITED), is not framed so and takes no statement and no proof: after the cap its decoder and lengths
are [PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)'s (a `PATH` input of 2,144 B; a 32-byte
result for a refusal within the cap, 64 or 128 B for a successful `APPEND`, 2,048 B for a successful `PATH`).

| op | Name | `stmt` |
|---|---|---|
| 1 | `OP_TRANSFER` | [statement](#statement): 83,072 B with the auditor (`R_TX`), 66,560 B without (`R_TX0`), told apart by the length |
| 2 | `OP_BURN` | [statement](#statement) (also REFRESH: `opTag` differs) |
| 3 | `OP_REGISTER` | `opTag ‖ proofSystemId ‖ message ‖ pk` |
| 4 | `OP_DISCLOSE_SENDER` | [disclosure](#disclosure) |
| 5 | `OP_DISCLOSE_RECEIVER` | [disclosure](#disclosure) (also auditor: `opTag` differs) |
| 6 | `OP_SELFTEST` | empty: the whole input is exactly `u8(6) ‖ be4(0)`, anything else ⇒ `0` at the same price; computed at the first call in a process and cached for the process's life (same binary ⇒ same output, so caching keeps determinism and turns repeated calls into a lookup); the first call recomputes the fixed KATs (matrix digest, keygen, enc/dec, one PQZH FFT round trip) **and** verifies two pairs of compiled-in `R_REG` vectors, one valid and one invalid per `proofSystemId` (PQZL, PQZH); returns `keccak256(kat_digest ‖ u8(pqzl_valid) ‖ u8(pqzl_invalid) ‖ u8(pqzh_valid) ‖ u8(pqzh_invalid))` (P6e D13, `pqz-core/ffi/src/selftest.rs`) |

For **every proof-verification op** (every op except the self-tests, 6 here and the pool's 15, whose input and result
rules are their own, and op 13 above) the precompile checks, before any cryptography, that `stmt` starts with an `opTag` that
belongs to `op` and a `proofSystemId` it implements, that the total length is one of the op's fixed lengths, every
canonical rule of [serialization v1](#serialization), and `1 ≤ len(proof) ≤ MAX_PROOF(id)` (98,304 B PQZL, 147,456 B under its two ids with the second auditor, SAU-0025; the set's
`MAX_PROOF_PQZH`, 327,680 B at the three PQZH sets, none at `n2816-kmax65536`); anything else returns `0`. It then dispatches on the `proofSystemId`. `pqz-core` does not repeat these checks: it reads only the
fields its equations use (of the disclosure `kind` word only its window `w`, which `pqz-stmt` has bounded), and `opTag`, `proofSystemId` and `kind` bind the proof because the whole statement is hashed
into the transcript.

**Start-up id check.** The node refuses to start (`PQZ-REFUSE`, exit 120) on a chainspec whose schedule in force at the
next block (the block-tree head's timestamp + 1, a child's timestamp being greater than its parent's; the head is the
genesis on an empty database) or any later schedule has a row with a `proofSystemId` other than its library set's
(`PqzSetIds`; code review 2026-10-25, precompile unit, finding C3). Earlier schedules are not checked: the node never
executes them again. Consequences for a `proofSystemId` change at T on a running chain: a node with the new library
starts only once its head has reached T − 1; a node with the old library is refused at any restart once the later
schedule is in the chainspec; a fresh node cannot full-sync across a past id switch (it would have to run the old ids)
— it needs a data copy past the switch. On a chain with a block period the last block before T usually lies below T − 1, so in practice the swap comes after T: the old-library nodes, still on the old chainspec, seal the first blocks at or after T under the old ids (send no PQZ call between T and the swap). Owner 2026-10-26 (review of fix part b, I-1;
re-review m-1).

### 9.2 Precompiles `MLDSA44` and `MLDSA65`

`MLDSA44` at `0x000000000000000000000000000000005caa0012`, `MLDSA65` at `0x000000000000000000000000000000005caa0013` (before image `2.2.0-pqz4`, 2026-10-25: `0x5caa50…0012` / `…0013`):
EIP-8355's layout and semantics. Input `pk ‖ sig ‖ msg` (`pk` 1,312 / 1,952 B, `sig` 2,420 / 3,309 B), FIPS 204
`ML-DSA.Verify(pk, msg, sig)` with the **empty context** (pure ML-DSA); a shorter input than `pk ‖ sig` ⇒ `…00`;
output always 32 bytes, `…01` / `…00`. The UA signs the 32-byte `pq_msg` with the empty context
([CTR-UA-0023](accounts.md#CTR-UA-0023)). Implementation: .NET 10 `MLDsa` on the OpenSSL 3.5 of the pinned base image
(`MLDsa.IsSupported` checked at start-up; P6f D5). Since the R0 review fix part b the plugin also runs a compiled-in
ML-DSA-44 / -65 known-answer set through this path at start-up (valid, c̃ bit flip, hint indices out of order, non-zero
hint padding, hint count over ω, z out of range, t1 at its maximum, message bit flip; the verdicts' SHA-256 against a
constant, `PQZ-REFUSE` on a mismatch; code review 2026-10-25, precompile unit, finding C4) and logs the OpenSSL version in `PQZ-START` (the start-up
proofSystemId check is in [§9.1](#91-precompile-pqz)). The low address bytes repeat EIP-8355's own `0x12` / `0x13`; the
`0x5caa5` prefix keeps them off the contested `0x12`–`0x15` (EIP-8051 / EIP-8355). The UA `mldsa44` / `mldsa65`
verifier for the SCaaS testnet (`MldsaVerifier`, an `IUAKindVerifier`) calls it; the address is an immutable constructor
argument checked by self-test, so a later standard precompile means a new verifier in a new registry generation.
Elsewhere the UA PQ kinds use a pure-Solidity verifier ([CTR-UA-0023](accounts.md#CTR-UA-0023)). Gas:
[CTR-PQZ-0011](#CTR-PQZ-0011).

<a id="fndsa-precompiles"></a>
**Falcon: `FNDSA512` and `FNDSA1024`** (plugin BUILT, UNAUDITED; [Falcon precompile spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) FP-2 to FP-5, owner rulings
[ARCH-POS-0044](../decisions/ARCH-POS-0044.md)). `FNDSA512` at `0x000000000000000000000000000000005caa0015` and
`FNDSA1024` at `0x000000000000000000000000000000005caa0016`, each active only under a schedule that carries its key
(`fndsa512Gas`, `fndsa1024Gas`). Input `pk ‖ sig ‖ msg`, split at 897 and 666 B (`fndsa512`) or 1,793 and 1,280 B
(`fndsa1024`): the headered key and the round-3 padded signature of [CTR-UA-0040](accounts.md#CTR-UA-0040), with a
message of any length. Output always 32 bytes: the word 1 iff the signature verifies, else 0 (a short input is 0); it
never reverts. This is round-3 Falcon as `FnDsa.sol` verifies it, not FIPS 206 and not EIP-8052's two-call form. The
verdict is computed in the pinned native library (`pqz_fndsa_verify` in `pqz-core/ffi/src/fndsa.rs`, over the vendored
falcon-rs); the precompile is a thin C# shell (`Nethermind.Pqz/FnDsaPrecompile.cs`). The export's fault status, an
illegal status or an exception in the shell is `PQZ-NODE-FAULT`, never a word ([CTR-PQZ-0010](#CTR-PQZ-0010),
"Termination is bounded"). At start-up, after the library pin check, the plugin runs compiled-in known answers
through the export (`FnDsaKat.cs`; `PQZ-REFUSE` on a mismatch) and logs `fndsa_kat` in `PQZ-START`. The rows are
`smartcontracts/vectors/fndsa/verify.json`. Tests: `pqz-core/ffi/tests/fndsa.rs`, `fndsa_vectors.rs`;
`Nethermind.Pqz.Test/FnDsaTests.cs`, `ScheduleRulesTests.cs`. Gas: [CTR-PQZ-0011](#CTR-PQZ-0011).
**The contract and deploy side** (FP-6, FP-9, FP-11, FP-16: `FndsaVerifier` on a precompile, `DeployBase`'s one
decider, the flag `FNDSA_PRECOMPILE`) is BUILT on branch `pqz-pool-l2-u`, UNAUDITED; its rule, files and tests are in
[accounts.md](accounts.md#fndsa-precompile-path). The SCaaS testnet's chain profile alone lists the Falcon addresses, for the
genesis of its next reset; on every other listed chain both Falcon kinds stay on the Solidity path. The path has run on a
local copy of the chain only. **SPECIFIED, not measured:** lower caps on the precompile path (kept at the Solidity caps) and
the published gas rows.

### 9.3 Gas model

<a id="gas"></a>
<a id="CTR-PQZ-0011"></a>**CTR-PQZ-0011** — **Gas.** Precompile prices are deterministic functions of the op and input length,
calibrated on the p99 verify time over adversarial inputs against `ecMul` on the chain host, frozen in the chainspec
(`engine.Pqz.schedules`: per schedule an activation timestamp, the `pqz` rows `(op, id, stmtLen, gas)`, `selftestGas`,
`mldsa44Gas`, `mldsa65Gas`; parsed strictly, a new price or op 7 is a new schedule with a later timestamp: P6f D2);
`OP_SELFTEST` has a fixed price of its own and is computed once per process. EIP-7623 and EIP-7825 stay enabled.
Operator change (P6f): Clique `TargetBlockGasLimit` **80,000,000** on the SCaaS testnet (no data reset): at the calldata floor a
block then carried at most 8.0 MB of calldata, under EIP-7934's 8,388,608-byte RLP limit even for all-zero calldata. Since the
reset of 2026-10-22 the SCaaS testnet runs **200,000,000** (genesis `gasLimit` `0xbebc200`, `TargetBlockGasLimit` 200,000,000), so that
bound no longer follows from the gas limit (the producer's EIP-7934 check holds it).

**Group 3f** (BUILT, T45 `2cce490d`): every proof-carrying entry takes the verdict last in both modes, so a `PRECOMPILE` debit
pays its empty calldata (480 B: +7,680 gas at 16 per byte, +30,720 at the EIP-7976 floor); the pins moved old → new, each naming
its mode. `OFFCHAIN` debits make no precompile call: with an EOA verifier, the same debit from the same state less the set's
precompile row and less 52,871 (op 1 with the auditor copy) / 38,008 (an unshield) gas more; another verifier kind (`p256`,
`webauthn-p256`, `mldsa44` / `mldsa65` on the precompile or cached in Solidity, a 2-of-3 `msig`) adds its `requireAuthorized` cost
above the EOA's (not measured per kind in 3f). The empty verdict's 480 B moved two bounds (owner 2026-11-08): the split-overhead
bounds PQZL 8,000 → 9,000 and PQZH 10,000 → 13,000 (raised again by T66b, [token-wrappers.md](token-wrappers.md#CTR-TOK-0030)), and
at `n2048-kmax1024` op 7 commit-reveal M = 4 without the auditor, fee paid by an `mldsa65` UA, no longer fits one transaction
(16,786,328 > 2^24): M ≤ 3 for that combination there, and since the named auditor's words for the plain form too
([the known limit](#pqzh-m4-limit)). `PQZ_DEBIT_MIN_GAS` and the `UAPqzHolder` bound keep the
precompile-inclusive figure. A pure-Solidity `mldsa65` verifier costs more than the precompile it replaces.

Node and client limits on the SCaaS testnet: Nethermind `TxPool.MaxTxSize`
2,097,152 since the node split (owner ruling 2026-10-31, [NET-EVM-0010](../networks/evm.md#NET-EVM-0010); 1,048,576 before): it
matches the 4 MiB `MaxRequestBodySize`, which carries at most a 2 MiB raw transaction as hex; it is headroom, not a
calldata enabler, since on Amsterdam the regular-gas cap of 2^24 against the EIP-7976 floor (15,000 + 64 per byte)
already refuses more than 261,909 B of calldata at pool admission (gas above 2^24 pays only state gas; the largest PQZ
e2e transaction is 107,268 B), and `Blocks.TargetBlockGasLimit` 200,000,000 in the node's `config.json` (80,000,000 at P6f), JSON-RPC defaults kept (P6f D8), node `max_gas_per_tx = 64_000_000` (owner 2026-10-22; `max_gas_per_tx = 16_000_000` at P6f), a job submission's gateway body
limit of 1.25 MiB on every chain ([NODE-GW-0008](../node/gateway.md#NODE-GW-0008)) — recommendations to node operators
([NODE-OPS-0015](../node/ops.md#NODE-OPS-0015)). This keeps gas an honest capacity meter: ≈ 28 transfers per 5 s block (at 80 M) while
the floor binds, ≈ 10 at the 50 ms verify kill threshold; ≈ 45 GB/day of archive growth at sustained full load. The
node's default `max_gas_per_tx` of 3,000,000 already rejects classical Zether transfers (3.36 M), so a PQZ chain
profile must raise it.

<a id="gas-per-set"></a>
**Measured gas per relation and set (plan 5h Task 8d part 2b; supersedes the older tables of this section, which are
kept as history).** Forge 1.8.5 (Amsterdam) through the real token and registry, each row its own cold transaction:
the relayed full transaction (`mtxExecute`, outer fee 7) for every `mtx*` write, a direct call for `UARegistry.register`
and the disclosure view `verifyTransferAmount` (an `eth_call`). The other relay path, `uaExecute` with an `mldsa65` fee
UA (review fix round of 2026-10-26), adds 3,360 B of calldata to every `mtx*` row and no state gas: +0.137–0.138 M regular
on the execution-bound PQZL rows (every PQZL form still fits 2^24, the largest op 7 M = 8 with the auditor 13.23 M at
`n2048-kmax1024`), +215,040 (3,360 × 64, the floor) on the PQZH debits. Proofs: PQZL the set's vector proof length, PQZH the
crate's bound; the `PQZ` precompile at its **provisional** testnet row + 3 per input word
(`pqz-core/nethermind/chain/engine-pqz-provisional-<n>.json`; Task 9's calibration replaces them), ML-DSA-65 at 68,006
[estimate] (the calibrated 100,000 of 2026-11-15, TODO 3zg, adds 32,000 per ML-DSA-65 verification; this table was measured before it). Cells: regular gas / EIP-8037 state gas, in M; ✗ = over EIP-7825's 2^24 (= 16.78 M). Regular gas =
max(15,000 + standard calldata (4 / 16) + precompile + execution, EIP-7976 floor 15,000 + 64 per calldata byte); every
PQZL row is execution-bound, every PQZH debit floor-bound. The per-row split into calldata (standard and floor),
precompile and execution: `smartcontracts/evm/runs/2026-10-26-t8d2b-gas-<set>.txt` (test
`PqzStatePinGasTest.test_gasTable_*`, table script `runs/2026-10-26-t8d2b-gas-table.py`; both relay paths in
`runs/2026-10-26-t8d2b-fix-gas-<set>.txt`, systems `pqzl-ua` / `pqzh-ua` for `uaExecute`, the `mtxExecute` rows equal
to ±24 gas, the stand-ins' loop granularity), the PQZH rows with both
calldata-floor regimes in `docs/research/pqzh-calldata-cap.md` (research, non-normative).

| System | Relation (form) | `n2048-kmax1024` | `n2304-kmax4096` | `n2560-kmax16384` | `n2816-kmax65536` |
|---|---|---|---|---|---|
| PQZL | op 1 `R_TX`, auditor, fresh ref | 8.99 / 17.58 | 9.17 / 21.44 | 9.35 / 25.69 | 9.55 / 30.33 |
| PQZL | op 1 `R_TX0`, no auditor | 8.70 / 17.46 | 8.88 / 21.30 | 9.05 / 25.53 | 9.25 / 30.16 |
| PQZL | op 1, materialised `acc`, no hint / packed hint | 9.93 / 9.41 | 10.28 / 9.64 | 10.65 / 9.88 | 11.05 / 10.14 |
| PQZL | op 7 M = 1, auditor / none | 6.69 / 7.07 | 6.87 / 7.25 | 7.05 / 7.42 | 7.25 / 7.62 |
| PQZL | op 7 M = 2, auditor / none | 6.89 / 6.99 | 7.08 / 7.17 | 7.26 / 7.34 | 7.51 / 7.54 |
| PQZL | op 7 M = 4, auditor | 8.39 / 35.54 | 8.70 / 43.29 | 8.05 / 27.34 | 8.27 / 32.05 |
| PQZL | op 7 M = 4, no auditor | 7.34 / 18.58 | 7.52 / 22.46 | 7.71 / 26.73 | 7.97 / 31.39 |
| PQZL | op 7 M = 8, auditor | 13.10 / **70.45** | 12.73 / **65.66** | 12.17 / 54.02 | 12.56 / **63.44** |
| PQZL | op 7 M = 8, no auditor | 10.24 / 36.52 | 10.57 / 44.27 | 10.91 / 52.80 | 11.28 / **62.11** |
| PQZL | burn / refresh | 6.68 / 6.67 | 6.85 / 6.84 | 7.02 / 7.01 | 7.21 / 7.20 |
| PQZL | register (`UARegistry.register`, mldsa65 UA + PQZ key) | 4.49 / 29.21 | 4.56 / 32.34 | 4.62 / 35.47 | 4.71 / 38.61 |
| PQZL | disclosure sender / receiver / auditor (op 1 entry) | 4.24 / 4.20 / 4.20 | 4.32 / 4.29 / 4.29 | 4.41 / 4.38 / 4.38 | 4.51 / 4.48 / 4.49 |
| PQZH | op 1 / op 7 M ≤ 2 / op 7 M = 4 no auditor / burn / refresh | 16.38–16.48 | 17.60–17.69 ✗ | 21.04–21.14 ✗ | — |
| PQZH | op 7 M = 4, auditor | 20.39 ✗ | 21.71 ✗ | 21.23 ✗ | — |
| PQZH | op 1, materialised `acc`, packed hint | 17.14 ✗ | 18.47 ✗ | 22.15 ✗ | — |
| PQZH | register / disclosure | 13.61 / 12.22 | 14.84 / 13.32 | 16.67 / 15.02 | — |

The "no hint / packed hint" and "auditor / none" cells give two regular-gas figures (state gas as the row above it).
State gas of the burn / refresh rows: 17.06 / 16.96, 20.89 / 20.79, 25.11 / 25.01, 29.73 / 29.63 M; disclosures have none.
**Findings for the owner** (no rule changed here): (1) every built PQZL form fits 2^24 at every set (asserted by the
test) **with an ML-DSA-65 (precompile) or ECDSA envelope and a single-key holder**: an `msig` holder admitted at the C0-5 bound is guaranteed burn / refresh only (its authorization is part of every debit), and an `fndsa512` / `slhdsa128s` fee UA is a client choice: measured (`runs/2026-10-27-review2-t2-holder-gas-<set>.txt`, valid verify 2.3 M / 0.79 M [estimate]) burn and op 7 M = 8 with the auditor fit with an `fndsa512` fee UA at every set (op 7 M = 8: 14.5–15.4 M; the review's estimate of +4.4 M is not reproduced, the verifier cap is 2.5 M), but not with an `slhdsa128s` fee UA at PQZH `n2048-kmax1024` (burn 1: 16,890,776 regular gas, over 2^24). **Accepted fee-UA kinds on `uaExecute` (C0-2 option (2), "a stated fee-UA list")**: at PQZH `n2048-kmax1024` an `mldsa65` (precompile) or `fndsa512` fee UA fits every built form and an `slhdsa128s` fee UA is the one excluded kind; at every PQZL set, and on the `mtxExecute` path (an ECDSA envelope has no fee UA), every enabled fee-UA kind fits. There is no client rule against an `fndsa512` fee signer for op 7 M = 8: the measurement (14.5–15.4 M, the verifier cap is 2.5 M) does not support one; (2) **op 7 M = 8 with the auditor carries more state gas than a 60 M mainnet-like block holds** at
`n2048-kmax1024`, `n2304-kmax4096` and `n2816-kmax65536` (and without the auditor at `n2816-kmax65536`): under EIP-8037
a transaction is included only if its `tx.gas` (regular plus state) fits the block gas limit, so such a transaction needs a block limit ≥ its regular plus state gas (the block's `gas_used`, max(Σ regular, Σ state), is accounting, not the inclusion test; the sender pays `max(total, floor)`) (the SCaaS
testnet's limit is 200 M; a 60 M block does not hold it) (spec 2026-10-20 §12 item 3 left "the total against a 60 M
block" to this measurement). **Client rule (C0-10, controller proposal, owner may override): `M ≤ 4` where the chain's block gas limit is 60 M**; the dependence on the block limit is accepted and there is no cutoff in code (a cutoff would hard-code one chain's block limit); (3) PQZH debits fit one transaction only at `n2048-kmax1024` (not op 7 M = 4 with the
auditor, not with the hint, and — owner 2026-11-08, group 3f's verdict adds 480 B of calldata to every debit — not op 7 M = 4 in
either form without the auditor when an `mldsa65` UA pays the fee (the plain form since the named auditor's words): 16,782,232
plain, 16,794,520 commit-reveal > 2^24, so **M ≤ 3** (M = 2, the next built `M`) for that combination at that set, asserted by `test_pqzhN2048FitsBothPaths`), on both relay paths: 0.30–0.39 M of headroom on `mtxExecute`, 0.09–0.18 M (1,361–2,769 B)
on `uaExecute`, so any envelope growth must re-check it; (4) the register row's `R_REG` verification (the precompile row
+ the verifier's 0.11–0.69 M) is 3.62–5.03 M, above the 3,000,000 PQZ verify cap the e2e (`script/pqz/e2e.py`) used
before 2026-10-26 (now 4,500,000, which covers PQZL only) and the 3,500,000 of the forge fixture at the provisional rows: a registry deployment needs a `PQZ_MLWE` cap above the
set's PQZL register row (≈ 3.7 M) plus margin; the PQZH ≈ 5.1 M and the PQZH register row above are from before
[CTR-UA-0043](accounts.md#CTR-UA-0043)'s Change of 2026-12-03, which refuses a PQZH `R_REG` (`PqzStateGas` no longer measures
that row).

**op 7 rows** (P6-ANON S8, plan D19): an op 7 row adds `(M, auditorOn)`, read from header words 320 / 448 without
validation (a word ≥ 256 or an unbuilt shape is a miss), because the length alone does not fix the shape. Calibrated
once on the chain host (`pqz-core/nethermind/runs/2026-10-17-calib-ops7.txt`, image `pqz2`, 0.357 M gas per ms) and live
on the SCaaS testnet since timestamp 1792205116 as the second `engine.Pqz` schedule:

| `G_7` | M = 1 | M = 2 | M = 4 | M = 8 |
|---|---|---|---|---|
| PQZL, auditor on | 3,625,000 | 3,710,000 | 4,121,000 | 6,177,000 |
| PQZL, auditor off | 3,953,000 | 3,827,000 | 3,972,000 | 5,339,000 |
| PQZH, auditor on | 3,864,000 | 4,001,000 | 4,935,000 | — |
| PQZH, auditor off | 4,314,000 | 4,415,000 | 4,892,000 | — |

Precompile price, frozen per activation:

```
gas(PQZ, op, len) = G_op + 3·⌈len / 32⌉
G_op = 1000·⌈ 6000 · t_op / t_ecMul / 1000 ⌉
```

`t_op` = **p99** verify time on the chain host inside Nethermind over 1,000 runs each of the op's valid KATs and of
**adversarial** inputs that pass decoding and fail only at the last check (the most work a caller can force), not the
median of valid KATs; `t_ecMul` = median of `0x07` (priced 6,000) on the same host and build — so the price is relative
to work the chain already meters. With `t_ecMul ≈ 50 µs` (to be measured) that is ≈ 0.12 M gas per ms. Inputs rejected
by the decoder or the prefix check cost the same formula (gas never depends on validity). **The rows are the
allowlist:** `G_op` is per `(op, proofSystemId, stmtLen)` row of the active schedule; an input with no row (short,
unknown op / id / length) returns `…00` at the smallest row's price without calling `pqz-ffi` (P6f D6); op 13's four
fixed prices (BUILT; calibrated 2026-12-13 at `n2304-kmax4096`: `poolAppendMdsGas` 78,000, `poolAppendP2Gas` 90,000,
`poolPathMdsGas` 71,000, `poolPathP2Gas` 87,000, in schedule 1 of `pqz-core/nethermind/chain/engine-pqz.json`) are no such rows
([PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)). The taxed payments' rows, ops 16 and 17, are
calibrated since 2026-12-26 at `n2304-kmax4096` (4,836,000 to 11,105,000,
[tax-calibration](../decisions/CTR-PQZ-0011.md#tax-calibration)), and those of the payments with the second auditor, ops 18 to 22
and that auditor's op 5, since 2026-12-31 at the four sets (2,163,000 to 13,016,000,
[aud2-calibration](../decisions/CTR-PQZ-0011.md#aud2-calibration)). The pool self-test, op 15, is not a row either
([PQP-0051](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0051)): under a complete pool schedule an
input within the cap whose byte 0 is 15 costs the fixed `poolSelftestGas`, exactly `0f 00000000` answering the cached
digest and any other op 15 input the zero word at that price; under a schedule without the pool it is a miss, the
zero word at `MinGas + 3` for its five bytes. `OP_SELFTEST`
has a **fixed** price `G_6` = `selftestGas` (no length term) = the smallest row's gas, not the cold price: the plugin
computes the self-test at node start-up, so every call in a block is a cache hit; the cold time is measured and recorded
(P6f D6, amended from "cold p99": priced cold it would be 39.0 M gas, above EIP-7825's per-transaction cap).
Contracts call it once at construction. Gas does not protect `eth_call`, which costs the caller nothing on any chain,
so CPU spam through the RPC is bounded by the follower's rate limits, for every op, not only op 6. `MLDSA44` /
`MLDSA65`: `max(EIP-8355 BASE, calibrated) + 6·⌈max(0, L − PK − SIG) / 32⌉`. `MLDSA87` (CTR-UA-0039): the same form, base 13,500,
`pk` 2,592 B, `sig` 4,627 B; `mldsa87Gas` optional per schedule (a schedule without it leaves the address inactive), its value
**135,000**, calibrated 2026-11-15 (`MlDsa.Calibrated87Gas`, `add-schedule.py --mldsa87`; was the provisional ≈ 102,000); the start-up known-answer set
covers the three levels. Since the run of 2026-12-13 the three bases are 111,712 / 151,712 / 203,712
([calibration-raise](../decisions/CTR-PQZ-0011.md#calibration-raise)), in the genesis schedule of
`pqz-core/nethermind/chain/engine-pqz.json`. `FNDSA512` / `FNDSA1024` ([§9.2](#fndsa-precompiles)): `fndsa<n>Gas +
64·⌈max(0, L − PK − SIG) / 32⌉`, the 64 a constant of the precompile and not a schedule key; each key optional per
schedule and positive; calibrated 2026-12-13 at **18,000** and **21,904** (`pq_price.py` over the run's passes,
`pqz-core/nethermind/runs/2026-12-13-t30-pq-prices.json`), first active in schedule 1 of that file. **Keep and no
rise** for the five PQ verify keys (BUILT: `PqzChainSpecEngineParameters.cs`, `chain/add-schedule.py`; tests
`ScheduleRulesTests.cs`): a later schedule of a chain never drops an optional key an earlier one carries
(`PQ_KEY_DROPPED`) and never raises a price (`PQ_PRICE_RAISED`); a higher calibrated figure enters at a genesis.

**Measured (P6f Task 6, 2026-10-15, one run, owner):** inside the built image on the chain host (AMD Ryzen 5 7235HS,
`--cpus 4`, `pqz1` library `12495e8b…7d87`), through `PqzPrecompile.Run` (the P/Invoke hop included); 1,000 calls per
set; valid = the vectors + 20 fresh proofs per form; adversarial = 1,000 distinct proof bit flips, the form's
`negative.json` rows and (PQZH) the statement's last word changed. `t_ecMul` = **17 µs** (Nethermind's own BN254 mul,
median of 10,000) ⇒ **0.359 M gas per ms** (not the ≈ 0.12 M estimated above). Log `pqz-core/nethermind/runs/2026-10-15-calib.txt`;
chainspec section of that calibration `pqz-core/nethermind/chain/engine-pqz.json` (its ids are retired: until the next
calibration, owner's go, a chain starts on `chain/engine-pqz-provisional-<n>.json`, checked by
`chain/check-provisional-ids.py`).

| op | Form | id | `stmtLen` | p99 valid ms | p99 adversarial ms | `G_op` (gas) | Direct tx, largest honest input |
|---|---|---|---|---|---|---|---|
| 1 | TRANSFER | PQZL | 83,072 | 11.50 | 15.05 | 5,409,000 | 7,163,326 |
| 1 | TRANSFER0 | PQZL | 66,560 | 14.54 | 12.26 | 5,223,000 | 6,762,049 |
| 2 | BURN + REFRESH | PQZL | 50,048 | 9.21 | 10.36 | 3,723,000 | 5,044,024 |
| 3 | REGISTER | PQZL | 16,480 | 7.50 | 6.93 | 2,695,000 | 3,373,242 |
| 4 | DISCLOSE-SENDER | PQZL | 33,184 | 7.24 | 6.85 | 2,601,000 | 3,503,653 |
| 5 | DISCLOSE-RECEIVER + AUDITOR | PQZL | 33,184 | 5.36 | 7.14 | 2,567,000 | 3,469,820 |
| 1 | TRANSFER | PQZH | 83,072 | 11.76 | 1.98 | 4,225,000 | 11,670,200 |
| 1 | TRANSFER0 | PQZH | 66,560 | 11.19 | 1.55 | 4,021,000 | 11,111,040 |
| 2 | BURN + REFRESH | PQZH | 50,048 | 10.40 | 1.27 | 3,738,000 | 10,616,430 |
| 3 | REGISTER | PQZH | 16,480 | 9.25 | 1.42 | 3,322,000 | 7,866,080 |
| 4 | DISCLOSE-SENDER | PQZH | 33,184 | 9.14 | 1.00 | 3,283,000 | 8,354,830 |
| 5 | DISCLOSE-RECEIVER + AUDITOR | PQZH | 33,184 | 8.02 | 1.07 | 2,881,000 | 8,386,170 |

Every `t_row` ≤ 60 ms (largest 15.05 ms, PQZL transfer under an adversarial statement); every honest input and every
input at `MAX_PROOF` fits a direct transaction under 16,777,216 (largest honest: PQZH transfer 11.67 M, bound by the
EIP-7623 floor). `selftestGas` = **2,567,000**; `OP_SELFTEST` cold p50 / p99 = 96.8 / 108.6 ms over 200 fresh
processes. ML-DSA p99 0.135 ms (44) / 0.189 ms (65) ⇒ `mldsa44Gas` **49,000**, `mldsa65Gas` **68,000** (EIP-8355 BASE
6,500 / 9,000 is lower). Re-calibrate before chain 22777 (the SCaaS mainnet) or when a later measurement differs by more than 15 %. The
estimates below predate this table.

**Measured, `MLDSA87` (TODO 3zd, 2026-11-15, two passes, owner):** the same tool and method in the calib image of the
`n2304-kmax4096` library `29c351ec…677c` (`--cpus 4`, no PQZ row, 1,000 calls over the 15 ACVP external inputs), host load
1.4–2.7 on 8 CPUs, nothing heavy beside it. `t_ecMul` 0.016 ms in both passes. ML-DSA-87 p50 0.249 / 0.249 ms, p99
0.358 / 0.328 ms ⇒ 135,000 / 123,000 (9.8 % apart, inside the 15 %); `mldsa87Gas` = the larger, **135,000** (was the
provisional 102,000). The p50 ratio to ML-DSA-65 is 1.52, the estimate's 1.5; the price is above it by the p99 tail, which
the same passes show for 44 / 65 too. ML-DSA-44: p99 0.156 / 0.154 ms ⇒ 59,000 / 58,000, `mldsa44Gas` **59,000** (was
49,000; owner 2026-11-15, the higher pass). ML-DSA-65: 100,000 / 88,000 in the same passes (over the 15 % bound against 68,000), `mldsa65Gas` **100,000** (was 68,000; owner 2026-11-15, TODO 3zg, the higher pass), moved with the next set-parameter change and its full gate (3zh-core group 2): the forge fixture caps of the 65 precompile path 100,000 → 200,000 (`DeployBase`'s `CAP_MLDSA65_PRECOMPILE`) and `debit_min_gas` at all four sets ([debit-min-gas](#debit-min-gas)). Summary `pqz-core/nethermind/runs/2026-11-15-mldsa87-calib.txt`.

**Measured on the SCaaS testnet (P6g e2e, 2026-10-16, before plan 5h: hashes in state, `acc` and `inline` in calldata; real PQZL proofs, `gasUsed` of the transaction; log
`smartcontracts/evm/runs/2026-10-16-p6g-7622.txt`).** Proofs from `pqz-ffi` (`examples/pqz_prove.rs`): transfer
42.4–42.8 KB, burn / refresh 41.9 KB, `R_REG` 28.1 KB, disclosure 29.0 KB, each 0.3–1.9 s native.

| Operation | Gas | Note |
|---|---|---|
| `register` `pqz-mlwe` (PoP `R_REG` + `mldsa65` co-sign) (pre-UA-6 shape; the kind 0x0142 is no longer registrable) | 7,239,088 | 48.2 KB calldata; SSTORE2 of the 16 KB `pk` |
| UA-6 `register(mldsa65, …, pqzKey, pqzPop)` (holder: PQZ key attribute) / PQ-eligible `msig` {mldsa65, p256} t=2 with a PQZ key | 4,438,075 / 3,894,160 | `UARegistryUA6.t` `test_UA6_holderWithKey` / `test_UA6_msigSquatting`, `--isolate`, **stand-in verifiers** (a lower bound: the real `R_REG` precompile prices more); 2026-10-20, `runs/2026-10-20-ua6-gas.txt` |
| `register` `mldsa65` / `mldsa44` (PoP on the precompile) | 687,743 / 509,018 | |
| `registry.requireAuthorized` `mldsa65` / `mldsa44` (`eth_estimateGas`) | 301,776 / 287,268 | incl. 21,000 and the 3.3 / 2.4 KB signature calldata |
| `mtxShield` | 97,801 | public units burned |
| `mtxWrapShield` (`WRAPPED_PQZ`) | 159,757 | |
| `mtxConfidentialTransfer` BUNDLE, auditor on, fee | 10,720,732 | precompile row 5,409,000 + SSTORE2 of the 16.7 KB bundle + 80 KB calldata |
| `mtxConfidentialTransfer` BUNDLE, auditor on, 1 inline credit | 11,039,035 | +16.5 KB calldata |
| `mtxConfidentialTransfer` commit-reveal, auditor off (`R_TX0`) | 7,142,520 | no SSTORE2; the 57-byte memo of the time (58 B since CTR-PQZ-0023's change of 2026-11-06) |
| `mtxConfidentialTransfer` in a v1 envelope (FIXED outer fee) / v3 envelope (`mldsa65` fee UA) | 11,278,161 / 11,406,642 | both with 1 inline credit |
| `mtxUnshield` burn / refresh | 5,548,745 / 5,529,570 | |
| `mtxUnshieldUnwrap` (leg payout) | 5,594,862 | |
| `mtxRollOver` (1 credit) | 710,370 | |
| `verifyTransferAmount` `SENDER_S` / `RECEIVER_X` / `AUDITOR` (`eth_estimateGas`) | 3,650,832 / 3,616,461 / 3,618,801 | views; op 4 / op 5 rows 2,601,000 / 2,567,000 |
| `setPqzEnabled(true)` (self-test) / `createToken` `NORMAL_PQZ` / `WRAPPED_PQZ` | 2,612,253 / 3,022,079 / 3,192,615 | each creation runs the self-test; measured before plan 5g-Z2, whose `setTokenKindEnabled` runs no self-test (the token's `initialize` does) |

A BUNDLE transfer with many inline credits approached the 16,777,216 cap (≈ +0.32 M per credit) before plan 5h; see below
for the state redesign, where an inline credit costs ≈ 36 k.

<a id="gas-state"></a>
**Contract-side gas of the state redesign (plan 5h part A, today's parameters; forge on the real token, precompile and ML-DSA
verification mocked, calldata and the 21,000 intrinsic excluded, every account and slot cold as in a new transaction,
refunds not subtracted).** Add the precompile row (5.2–5.4 M for op 1) and the calldata (no `acc` / `inline` bytes any more:
≈ 80 KB less than an op 1 with one inline credit before). Logs: `smartcontracts/evm/runs/2026-10-20-5h-b-gas.txt` (Task 2),
Task 3 numbers from `test/pqz/PqzStateGas.t.sol`.

| Operation | Gas | Note |
|---|---|---|
| op 1 BUNDLE, auditor, fee, `p = rolled`, `acc` = blob reference | 4,000,294 | Task 3 (4,131,760 in Task 2 before the fee became a balance write) |
| … materialised `acc` + valid hint / no hint | 4,131,335 / 5,357,164 | the hint saves 516 cold SLOADs (≈ 1.1 M); Task 3 / Task 2 |
| … 16 inline credits from cold blobs, hint | 4,843,937 | ≈ 36 k per inline credit (Task 2) |
| op 1 COMPACT / with `shieldIn` 100 | 4,072,031 / 4,141,055 | Task 3 / Task 2; NONE retired |
| op 7 M = 4 / M = 8, auditor, fee, first credits | 4,464,033 / 8,580,422 | Task 3 (`decoyFee` included) |
| burn / refresh | 3,856,419 / 3,831,003 | Task 3 |
| `mtxShield`: first entry / append / merge | 88,219 / 73,940 / 51,774 | final fix wave (88,221 / 73,942 / 51,776 in Task 3) |
| `mtxRollOver` 1 / 16 / 128 / **256** | 2,854,442 / 3,430,787 / 7,498,963 / **12,148,307** | final fix wave, each its own cold transaction (`ACC_MARK`); 72.4 % of 2^24; linear fit 2,849,619 + 36,323 per entry; 272 → 12,729,475 > 12,582,912 |
| `mtxRollOver` 256 after a TRIVIAL-only rollover | 12,088,219 | final review I1: 20,888,499 before `ACC_MARK` (the TRIVIAL rollover had zeroed 515 of 516 slots) |
| `mtxPrepareAcc` half 0 / half 1 | 5,757,946 / 5,757,946 | once per `(UA, token)`; writes `ACC_MARK` |

`ROLL_MAX = 256` (largest multiple of 16 with 0.75 · 2^24 ≥ cost) is pinned by `PqzStatePinGasTest`. The lanes after 16 + 256
terms of `q − 1` give `q − 272` in every coefficient (no wrap). A burn or refresh is ≈ 3.4 M dearer than before (the op blob,
`u′ ‖ v_f`: direct cost of ciphertexts in state, owner ruling O7); a COMPACT transfer ≈ 3.4 M dearer (it stores the blob too).
Op 7 with M = 8 and the auditor stays under the 16,777,216 cap with the mocked precompile only up to the proof sizes of today's
parameters; under the 16k parameters of part B it is re-measured (spec §5.4).

Estimates for a typical transfer (pre-5h) (auditor on, no inline credits, 40 KB proof), **to be replaced by measurements**.
Calldata: `out` 16,768 + `acc` 16,512 B at ≈ 25.2 tokens per `be8` coefficient, proof and signature at ≈ 3.99 tokens per
byte, ≈ 1.5 k tokens of ABI and header (scratch Python, 2026-10-06):

| Item | Gas |
|---|---|
| Calldata ≈ 77.2 KB ⇒ ≈ 279 k tokens: standard `4·tokens` | 1.12 M |
| `PQZ` verify, `0.12 M × t_p99[ms]` | ≈ 0.84–1.8 M at 7–15 ms (guess); **6.0 M at the 50 ms kill threshold** |
| Statement build: 3 × SSTORE2 reads, memory ≈ 83 KB, `T` add | ≈ 0.08 M |
| ML-DSA-65 auth | ≈ 0.01 M |
| Storage: `accHash`, `rolled`, `accUnits`, `floor`/`cleared`, `sendCounter`, `pendingHash`, `plainPending` ×2, `entry` | ≈ 0.09 M |
| Events (≈ 16.8 KB) | ≈ 0.13 M |
| Intrinsic | 0.021 M |
| **Total** = `max(standard + execution, EIP-7623 floor 2.81 M)` | **≈ 2.8 M** while `t_p99 ≲ 11 ms`; ≈ 3.3 M at 15 ms; **≈ 7.5 M** at 50 ms |

| Operation | Gas (estimate, floor-bound case) | Note |
|---|---|---|
| `transfer`, +1 / +4 / +16 inline credits | ≈ 3.3 M / ≈ 4.9 M / ≈ 11.1 M | +0.52 M per 16,512 B ciphertext; +16 stays under EIP-7825's 16.78 M even at 50 ms verify |
| `transfer` in a v1 envelope | ≈ 2.82 M while `t_p99 ≲ 9.7 ms`; ≈ 3.5 M at 15 ms; ≈ 7.7 M at 50 ms | +≈ 0.6 KB calldata (struct head, offsets, 65 B ECDSA; ≈ 1 k tokens, +0.01 M floor); +≈ 0.2 M execution (ecrecover, one copy of `m.data` for `keccak256`, nonce, fee transfer, event), which shrinks the floor-bound range |
| `transfer` in a v3 envelope, `mldsa65` fee UA | ≈ 2.95 M while `t_p99 ≲ 10 ms`; ≈ 3.5 M at 15 ms; ≈ 7.7 M at 50 ms | + the ≈ 3.4 KB ML-DSA `auth` (≈ 13.5 k tokens, +0.135 M floor) + verify via `0x…0F10` and the fee UA's SSTORE2 key read ≈ 0.02 M |
| envelope at +16 inline credits | ≤ 16.78 M at 50 ms (requirement) | args sliced in place; a decode-and-self-call copy of ≈ 340 KB would add ≈ 2 M; a forge gas test checks it |
| `mtxRollOver` of 16 credits | 3.43 M (measured, 5h) | from state, no calldata (the pre-5h estimate was ≈ 8.9 M calldata-bound); see the 5h table above |
| `mtxShield` | 0.05–0.09 M (measured, 5h) | proof-free: public units to `SHIELD_POOL`, a TRIVIAL pending entry, `totalShielded`; see the 5h table above |
| `mtxUnshield` / `refresh` | ≈ 2.6 M | one recipient, no auditor, ≈ 258 k tokens |
| `register` | ≈ 4.7–5.2 M once (pre-UA-8 estimate) | SSTORE2 of the per-set `pk` (16–22 KB; 16 KB ≈ 3.3 M) + `R_REG` verify + standard calldata ≈ 0.59 M + the signer's PoP verify ≈ 0.01 M (above its ≈ 1.46 M floor); one transaction with the signer's registration, no second record slot; +≈ 27 k for the `0x0142` list append; **UA-8 measured figures (the proof stored too, the `UARegistered` log carries the whole registration): [accounts.md#gas-ua8](accounts.md#gas-ua8)** (84.8–109.1 M with the proof in the call, or 39.2–51.8 M + `storePqzPop`) |
| Classical reference (measured) | 3.33 M / 3.41 M transfer, 0.115 M rollover | [zether.md](zether.md#gas-measured) |

**Note (2026-10-14).** Every "50 ms" figure in this section (and the "+16 inline at 50 ms" requirement) is at the
former verify kill threshold; the limit is 60 ms p99 since 2026-10-14 (owner, [CTR-PQZ-0009](#CTR-PQZ-0009)), and all
prices are recalibrated on measured p99 in P6f. The estimates are for PQZL; a PQZH transfer's ≈ 231 KB proof adds
≈ 9.2 M gas of EIP-7623 calldata floor (P6e D5), so its `INLINE_MAX` is a P6g question.

Per received payment PQZ costs ≈ 3.3 M (transfer plus the later roll of its credit) against classical ≈ 3.4–3.5 M,
while the floor binds. At the former 80 M block target (P6f): ≈ 28 transfers per 5 s block (≈ 10 at the 50 ms threshold); the 200 M
limit of today raises the gas bound ≈ 2.5×, and the 50 ms verify threshold stays the binding one. **Archive
growth** at sustained full load: ≈ 430 KB/s of calldata plus ≈ 95 KB/s of logs, ≈ 45 GB/day; operators size archive
disks for that or prune ([NODE-OPS-0015](../node/ops.md#NODE-OPS-0015)).

### 9.4 Contracts

| Contract | Role | Notes |
|---|---|---|
| `PqzSafety` (library) | [CTR-PQZ-0001](#CTR-PQZ-0001) self-test helper (no chain allowlist since the owner ruling of 2026-10-31) | BUILT (P6g D2): `selfTest` = op 6 answers exactly the build's set's hash (`PqzSet.SELFTEST`: `n2304-kmax4096` `0x23d7a1db…c97c0`, `n2048-kmax1024` `0xed910a2c…d205`, `n2560-kmax16384` `0x167c772e…45e7`, `n2816-kmax65536` `0x0aa1dfe2…1882`); the set's ids only, at `0x…5caa0f01` (plan 5h Task 8d part 2) |
| `PqzKeyVerifier` | UA `IUAPopVerifier` for `0x0142` | BUILT (P6g D3; plan 5h Task 8d part 2: the set's ids, sizes and probe hashes from `PqzSet`, so a new id or set is a new instance, hence a new `Env` version of `NORMAL_PQZ` / `WRAPPED_PQZ` and new releases): stateless; precompile and `proofSystemId` immutable; `pk < q` checked; constructor self-test + `R_REG` probe; also a PQZ release's `verifier` (D9; may be 0: a release for `OFFCHAIN` tokens only, [CTR-PQZ-0027](#CTR-PQZ-0027)): an implementation constructor argument, one of `OpenFactory`'s canonical PQZ verifiers (5g-Z1, [CTR-ZTH-0020](zether.md#CTR-ZTH-0020)) |
| `MldsaVerifier` | UA verifier for `mldsa44`/`mldsa65` (BUILT, P6a: EIP-8355 precompile by probe, else Solidity) | stateless; used by the UA `UARegistry` |
| `ERC20MetaTx` (the one token base) | ERC20 + EIP712 + `IERC20MetaTx`, both structs, the address and UA paths, UA ledger | [CTR-MTX-0007](metatx.md#CTR-MTX-0007); `PqzToken --sizes` ≤ 24,576 B, else the `ua*` entry points move to a `fallback` decoder as MetaToken v3 |
| `PqzToken` | shield, transfer, unshield, refresh, rollover, disclosure, meta-tx, `wrap`/`unwrap` | BUILT (P6g D1, state redesign plan 5h part A) as the kinds `NORMAL_PQZ` (`NormalPqzToken`) and `WRAPPED_PQZ` (`WrappedPqzToken`): `PqzLayer` on `MetaTokenBase` + four external libraries in the one namespace `scaas.pqz` over the internal `PqzCore` (`PqzStateLib` init / shield / rollover / prepare, `PqzTransferLib` op 1 and op 7, `PqzBurnLib` burn / refresh / unwrap debit, `PqzViewLib` statement views and disclosure; they are the release's `Env.libs`, code hashes checked by `deployTokenImplementation`, plan 5g-Z2); clones via `OpenFactory.createToken` behind the kind gate (`setTokenKindEnabled`); disclosure `verifyTransferAmount` on the token (D11); the verifier mode ([§9.5](#pqz-verifier-mode)): `pqzVerifyConfig()`, `pqzSetVerifier`, `pqzCancelVerifier`, `pqzRevokeVerifier`, the verdict last on every proof-carrying entry; op 7 entries and `minDecoyFee`. Sizes at the 5h Task 3 fix: `WrappedPqzToken` 60,907 B, `NormalPqzToken` 48,412 B (hard limit 65,536; the 4 KiB margin target was dropped), libraries 6,378 / 13,194 / 7,633 / 12,111 B (each < 24,576) |
| `PqzCt` (library) | `plus`/`minus` on 64-bit lanes, `addTrivial` for the `shieldIn` term and `subTrivial` / `addMem` / `subMem` / `loadBlob` / `isZero` for the queue, `reduce`, the `< q` check; the [stored form](#stored-form) (`packCd` / `packMem`, `expandAt`, `addBlob`, the rollover accumulators `addBlobEO` / `combineEO`) | BUILT (P6g; P46 and `PqzSet` in plan 5h Task 8d part 2): pure Solidity, no precompile; checked on the set's vectors (round trip, all `q − 1`, the bit layout) |
| `Sstore2` | existing pattern (classical generator blob) | reused |

Selectors (normative ABI, explicit parameters since typed-signing and the `ua*` / `mtx*` merge,
[CTR-MTX-0030](metatx.md#CTR-MTX-0030); as built in `src/pqz/IPqzToken.sol` and `src/confidential/IConfidentialToken.sol`, selectors pinned in
`ConfidentialSelectors.t.sol`): the direct `mtxShield(bytes32 toUA, uint256 amount)` and `mtxWrapShield(address underlying, uint256 amountIn, bytes32 toUA)`,
their signed entries `mtxShield(UAEnvelope, bytes32, uint256, UASig)` and `mtxWrapShield(Envelope, address, uint256, bytes32, bytes sig)` (no twin, so
`Envelope`); the proof-taking ones end in `(bytes proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)`:
`mtxConfidentialTransfer(PqzMultiArgs, …)` (op 7, [CTR-PQZ-0026](#CTR-PQZ-0026)) and `…Compact`, `mtxConfidentialTransferSingle(PqzTransferArgs, …)` and
`…SingleCompact` (op 1), `mtxUnshield(PqzBurnArgs, uint256 amount, bytes32 recipient, …)`, `mtxUnshieldUnwrap(PqzBurnArgs, Unwrap, …)`;
`mtxRollOver(bytes32,uint64,uint256)`, `mtxPrepareAcc(bytes32,uint64,uint256)` (the key version since 3g,
[CTR-PQZ-0031](#CTR-PQZ-0031)); views `pqzAccount(bytes32)` →
`AccountState{pendingCount, rolled, floor, cleared, accBlob, accUnits, flags, sendCounter, accHash}`, `pqzAcc(bytes32)`,
`pqzPending(bytes32,uint64)` (the raw slot word), `pqzPendingCt(bytes32,uint64)`, `pqzEntryBlob(bytes32)`,
`transferCiphertextHash(bytes32)`, `transferEntry(bytes32)`, `minDecoyFee()`, `confidentialFee()`;
meta-tx: `executeMetaTransaction`, `metaTxDigest`, `metaNonce`, `cancelMetaNonce`, `supportedModes`, `envelopeBinding`,
`uaExecute`, `uaDigest`, `uaNonce`, `uaCancelNonce`, `uaEnvelopeBinding`, `transferToUA`, `balanceOfUA`, `wrap(uint256)`,
`unwrap(uint256,address)`, the `transferStatement` (op 7) / `transferSingleStatement` (op 1) / `burnStatement` views
taking `binding`, `disclosureStatement(bytes32,uint256,uint256,uint8,uint64)`,
`verifyTransferAmount(bytes32,uint256,uint256,uint8,uint64,bytes)` and its verdict form (3f). There is no view `fallback`: views stay direct token functions (owner ruling).
Since group 3f every proof-carrying entry, direct and signed, ends with `PqzSignedVerdict pqzVerdict` ([CTR-PQZ-0029](#CTR-PQZ-0029)).

Errors (plus
`IERC20MetaTx`'s, the UA `UA*`, `PercentFeeForbiddenOnConfidential`, `MtxNotBatchable`, `ShieldPoolNotPayable`):
`SelfTestFailed`, `NonCanonical`, `PendingRange`, `InlineTooFar`, `UnitsInvariant` (the debit-time `unitsOf(T) > K_MAX` assert;
unreachable unless accounting is broken), `RollOverRange`, `CapReached`, `RollTooYoung`, `AccNotPrepared`, `ZeroU`,
`DecoyFeeOutOfRange`, `UnknownEntry`, `Expired`, `ProofRejected`, `AuthRejected`, `AmountOutOfRange`, `AmountNotScaled`,
`BadPayload`, and for op 7 `BadRecipientCount`, `DuplicateRecipient`. Gone with the old layout: `StaleSendCounter`, `AccMismatch`,
`InlineMismatch`, `RefreshRequired`, `PlainOverdraw`, `CiphertextOffState`. Group 3f: `PqzVerifyModeInvalid`,
`PqzVerifyConfigInvalid`, `PqzVerifierUnregistered`, `PqzVerifierKind`, `PqzVerifierFixed`, `PqzVerifierSame`,
`PqzVerifierChanged`, `PqzVerifierRevoked`, `PqzVerifierNotReady`, `PqzVerifierPending`, `PqzVerdictRequired`,
`PqzVerdictRejected`, `PqzVerdictMismatch` ([§9.5](#pqz-verifier-mode)). [CTR-PQZ-0082](../decisions/CTR-PQZ-0082.md):
`PqzProofMissing`, `PqzProofCarryInvalid(carry)`, `ProofStoreNeedsProof`. Round 3t ([CTR-PQZ-0036](#CTR-PQZ-0036)):
`VerifierFeeAboveMax(fee, max)`, `VerifierFeePending(pending)`, `VerifierFeeSame()`, `VerifierFeeNotReady(eta)`; the entry
`setVerifierFee(uint64, bytes32 chainUid_)` (kinds 4, 5, 12, 13: module Q on 4, 12, S on 5, 13; the word [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)), the events `VerifierFeeProposed(current, next,
eta)`, `VerifierFeeSet(previous, next)`, and `pqzVerifyConfig()`'s four appended fields `verifierFee`, `verifierFeeMax`,
`verifierFeePending`, `verifierFeeEta` (0 on `PRECOMPILE`; a dead pending reads 0, 0); `type(IPqzToken).interfaceId` `0xd87fe345`, `0x757d0753` since the four verifier setters took `chainUid_` ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md)).

<a id="CTR-PQZ-0042"></a>**CTR-PQZ-0042** — **The set identity is `PqzSet.SET_DIGEST`, the keccak256 of the generated constant block of
`PqzSet.sol`** (owner 2026-11-13, review finding T-26; BUILT: `PqzLayer.pqzSet`, `test/modules/Modules.t.sol`). `gen_set.py` writes
`SET_DIGEST` = keccak256 of the generated constant block of the set's `PqzSet.sol` (every generated constant but `SET_DIGEST`
itself); `pqzSet()` returns it, and the module checks of a PQZ kind (`ModuleMismatch(i)`) and every other set-identity
comparison use it instead of `SELFTEST`, so two builds that share a self-test hash but differ in any set constant (an id,
`ROLL_MAX`, a length) are told apart. `SELFTEST` stays the precompile's self-test answer. **UNAUDITED.**

### <a id="pqz-verifier-mode"></a>9.5 PQZ verifier mode (OFFCHAIN)

Status: contracts **BUILT** (group 3f, T44 + T45 `2cce490d`; kinds 4, 5, 12, 13); vectors writer BUILT
(`test/pqz/PqzVerdictVectors.t.sol`); `clientkeys` (T46 `134560c1`, `e452b88f`, `8563eb78`), the node (T47 `75ddccc4`, `fd2dfb2f`,
`e50251b4`, `b3b31560`, `062133b6`; the token view SPECIFIED) and the PQZ verifier (off-chain) (T48 `06e11d23`, `5d4a2780`)
**BUILT**; invariants I1–I6 BUILT (T49 `9d7c2576`). **UNAUDITED.** Design history: [spec 3f](../superpowers/specs/2026-11-06-attested-verify.md).
The *PQZ verifier* is a UA that signs a `PqzVerdict`; it is not `PqzKeyVerifier`, the registry's on-chain PoP verifier contract,
which is unchanged.

<a id="CTR-PQZ-0027"></a>**CTR-PQZ-0027** — **The mode: per token at creation, immutable; no chain detection** (owner rulings
of 2026-11-06, spec 3f AV-1, AV-2). `IFactoryToken.ConfidentialConfig` carries three named fields:

| Field | Type | `PRECOMPILE` (0, the default) | `OFFCHAIN` (1) |
|---|---|---|---|
| `pqzVerifyMode` | `uint8` | 0 | 1; any other value `PqzVerifyModeInvalid(uint8)` |
| `pqzVerifierUA` | `bytes32` | 0 | the verifier UA ([CTR-PQZ-0028](#CTR-PQZ-0028)) |
| `pqzVerifierFixed` | `bool` | false | true: fixed for ever; false: transferable |
| `verifierFee` | `uint64` | 0, else `PqzVerifyConfigInvalid()` | the verifier fee per debit, shielded units ([CTR-PQZ-0036](#CTR-PQZ-0036), group 3t) |
| `verifierFeeMax` | `uint64` | 0, else `PqzVerifyConfigInvalid()` | its immutable cap, `≥ verifierFee` (`VerifierFeeAboveMax`) |

A field set against the mode reverts `PqzVerifyConfigInvalid()`. Every other kind, the Zether kinds included, refuses any of the
five set (`ConfigFieldForOtherKind(4)`); the `TokenConfig` encoding moved for every kind. `pqzVerifyMode` is byte 22 of
`scaas.pqz` slot 0, beside `pqz` and the two mode enums (a `PRECOMPILE` debit reads no new slot), written by `init` only; no entry
or router op writes it. **Releases:** `validateEnv` admits `deps = [0]` (exactly one dep, never Hedera, a non-zero dep must be
code). `PRECOMPILE` init on a zero-dep release refuses `SelfTestFailed(address(0))` before any call, then runs today's reads and
self-test. `OFFCHAIN` init reads nothing from the release's verifier, sets `proofSystemId = PqzSet.PQZL_ID` (PQZL only; the set
is the release's) and stores the factory's `noticePeriod()`. An `OFFCHAIN` token never calls `0x…5caa0f01`, on any chain, the
SCaaS testnet included; the mode is never inferred from a missing dependency. `env.hedera` stays refused in both modes: a retained
exception to O1's wording, for a later Hedera item.

**Trust model** (AV-1; shown at creation, in wallets and before a shield into an `OFFCHAIN` token): soundness is replaced by trust
in the verifier UA. A verifier that signs a false proof can create value that does not exist and spend it: unshield up to
`totalShielded` and, on kinds 5 and 13, take the underlying in escrow. **Maximum loss: `min(totalShielded, maxShielded) ·
shieldScale` public units.** Unchanged: every debit still needs the subject's `PqzAuth` signature ([CTR-PQZ-0012](#CTR-PQZ-0012)), so
the verifier cannot spend a victim's balance; every ciphertext stays in contract state exactly as in `PRECOMPILE` mode
([CTR-PQZ-0007](#CTR-PQZ-0007)). **Confidentiality depends on the token's key class ([CTR-PQZ-0037](#CTR-PQZ-0037)).** Shared-key
token: a holder's keys are not exposed, provided its wallet follows the holder check ([CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051));
incoming amounts are as private as the holder's opening KEM key of that chain. Own-key token with the sealed opening: as a
shared-key token, with the key and the opening KEM key of that token only. Own-key token without it: whoever controls the
token's verifier can recover a key of that token from its holder's public reactions, and every observer learns it; the loss is
stated in [ARCH-POS-0013](../decisions/ARCH-POS-0013.md)'s Change; no other key is touched (Change of 2026-11-13; BUILT in the contracts: the key classes, [CTR-PQZ-0037](#CTR-PQZ-0037); the wallet controls keep the status of [CLI-SGN-0050](../clients/signers-clientkeys.md#CLI-SGN-0050), [CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051) and [clients/app.md](../clients/app.md)).
**The verifier fee** (group 3t,
[CTR-PQZ-0036](#CTR-PQZ-0036)): the token charges every debit up to `verifierFeeMax` for its verifier; the cap is the price a holder
accepts at shield (wallets show it first, the current fee beside it); an increase waits the stored notice, which helps only
while the verifier keeps answering; the maximum loss is unchanged (the verifier's fees leave the pool only as `totalShielded`
falls, T28). Liveness, censorship and containment: threat T27
([§12](#threats), [containment](#verifier-containment)).

<a id="CTR-PQZ-0028"></a>**CTR-PQZ-0028** — **The verifier UA** (owner rulings of 2026-11-06, spec 3f AV-3, AV-4). Accepted at init and at a proposal
only as one of:

| Kind | Id | Verify path without SCaaS precompiles |
|---|---|---|
| native EOA | `0x0001` (a padded address) | `ecrecover`; no code other than the EIP-7702 designator (a native id with code reads as `EVM_CONTRACT` `0x0002`: `PqzVerifierKind(2)`) |
| `secp256k1` | `0x0108` | `ecrecover` |
| `p256` | `0x0101` | EIP-7951 where probed, else OpenZeppelin's Solidity verifier |
| `webauthn-p256` | `0x0100` | as `p256`, plus SHA-256 |
| `mldsa44`, `mldsa65` | `0x0130`, `0x0131` | the SCaaS ML-DSA precompile where probed, else pure Solidity on the cached expanded key (`expandKey` first, [CTR-UA-0023](accounts.md#CTR-UA-0023)) |
| `mldsa87` | `0x0134` | **BUILT** (owner 2026-12-16, Task 24c, UNAUDITED): the ML-DSA-87 precompile where probed, else pure Solidity only on the cached expanded key (three parts, [CTR-UA-0039](accounts.md#CTR-UA-0039); an incomplete cache: `UAKeyNotCached`, the verdict refused) |
| `fndsa512`, `fndsa1024` | `0x0132`, `0x0135` | **BUILT** (owner 2026-12-16, Task 24c, UNAUDITED): pure Solidity (`FndsaVerifier`), no cache; the Falcon precompile where the deploy rule takes it ([accounts.md](accounts.md#fndsa-precompile-path)) |
| `slhdsa128s` | `0x0133` | **BUILT** (owner 2026-12-16, Task 24c, UNAUDITED): pure Solidity, no precompile, no cache |
| `msig` | `0x0120` | k-of-n of the kinds above, one level, within the registry's aggregate budget |

A derived verifier must be registered on this chain first (`kindOf = 0`: `PqzVerifierUnregistered(bytes32)`; `pqzSetVerifier(0)`
is refused the same way, so 0 is never a pending verifier); any other kind, an `msig` member included, reverts
`PqzVerifierKind(uint16)` (the EIP-2537 and bn254 kinds, `zether-bls12381`, `pqz-mlwe`, a nested `msig`). A listed kind
is no liveness guarantee: the registry's budget and the chain's gas limit still apply. Recommended: a transferable k-of-n `msig` of
derived keys held by separate parties (for example 2-of-3 `secp256k1` / `p256`, or `mldsa65` members for the post-quantum horizon).

<a id="verifier-bound"></a>**The verifier's gas bound** (**BUILT**, Task 24c, UNAUDITED; owner 2026-12-16, controller call T24c-2, [decisions](../decisions/CTR-PQZ-0028.md#verifier-kinds-2026-12-16):
the figures per kind and the known limit are there). Wherever the shape is taken strictly (init, a proposal, a confirm), a
verifier whose verdict check plus the rest of the operation cannot fit one transaction is refused `PqzVerifierGas`:
accepted only if `W + ⌊W / 63⌋ + 5,000 + REST + 21 · A ≤ cap` (the standard path, the verifier's execution on it) and
`REST_FLOOR + 64 · A ≤ cap` (the EIP-7976 floor path): a transaction pays 15,000 + max(standard, floor), so both lines together
bound it. The form of the PQZ holder's debit bound ([CTR-UA-0016](accounts.md#CTR-UA-0016)).

| Term | What it counts |
|---|---|
| `cap` | the registry's `txGasCap()`: EIP-7825's 2^24 per transaction on the SCaaS chains and Ethereum; not a block limit |
| `W` | the verdict's signature check at its worst: a single key's `verifyCap(kind)` on this chain; a native id the registry's native cap; an `msig` the sum of its members' caps over the dearest minimal authorizing set, as the registry's `msig` bound counts it; a key, member or `msig` that **another generation of the registry line holds** (`holderOf`) its holder's own worst there, + `⌊w / 63⌋` + 5,000 and 13,100 a generation walked, and, where this generation carries the kind verify-only, + its cap here + 60,000 (the holder is then the fallback), as the registry's `_slotCap` counts them: `verifyCap` answers for this generation only, `kindOf` for the line; an `msig` also + 6,000 for every slot of its structure, enabled or not (`MSIG_SLOT_GAS`: the shape read each verdict repeats, which the registry's bound does not know; re-review R2-1, [decisions](../decisions/CTR-PQZ-0028.md#verifier-msig-slots)) |
| `⌊W / 63⌋ + 5,000` | the hold of the call into the registry |
| `A` | the verdict signature's calldata bytes, as CTR-UA-0016 counts a signature (an `msig`: the largest `MemberSig[]` a quorum signs); 21 a byte on line 1: 16 of calldata and 5 (`SIG_EXEC_GAS`) for the signature's copies through the token, the clone and the registry (re-review R2-1) |
| `REST`, `REST_FLOOR` | per parameter set, generated (never hand-edited; `PQZ_VERIFIER_REST_GAS`, `PQZ_VERIFIER_REST_FLOOR_GAS`): over the full transactions a relayer sends (`mtxExecute` with a classical envelope signer for the debits, a direct call for the proof-authorized pool entries) of every verdict-carrying entry of an `OFFCHAIN` token at that set, each at its smallest form and in its dearest state variant, with a native EOA verifier and the holder's check at `PQZ_DEBIT_MIN_GAS`'s figure: `REST` = its measured part (`PQZ_VERIFIER_REST_MEASURED_GAS`: the largest standard term, 15,000 intrinsic + calldata 4 / 16 + execution, rounded up to 1,000) + `PQZ_VERIFIER_RETENTION_GAS` 328,000 (the 63/64 retention a chain's nested frames add, measured on a chain copy) + `PQZ_VERIFIER_REST_MARGIN_GAS` 50,000; `REST_FLOOR` the largest floor term (15,000 intrinsic + 64 a calldata byte), rounded up to 1,000 with nothing added; the intrinsic once in each. `REST` / `REST_FLOOR`: 9,954,000 / 14,112,000 (`n2048-kmax1024`), 10,168,000 / 14,897,000 (`n2304-kmax4096`), 10,829,000 / 16,324,000 (`n2560-kmax16384`), 7,263,000 / 11,685,000 (`n2816-kmax65536`), the entries with a second auditor and the taxed payments held, but the pool's taxed step B at `n2560-kmax16384`, outside by name as the hidden ragequit is ([the Change of 2027-01-01](../decisions/CTR-PQZ-0028.md#verifier-rest-second-auditor)); the parts and the chain measurement: [the decision's Change](../decisions/CTR-PQZ-0028.md#verifier-rest-parts); the variants, the states, the release build's faces and the limits left outside: [its Change of 2026-12-19](../decisions/CTR-PQZ-0028.md#verifier-rest-figures) |

The read that is not strict (every `OFFCHAIN` check) applies no kind list and no bound. At the measured figures every listed
single key at its cap passes at every set but cached `mldsa87` at the three sets with a pool and, at `n2560-kmax16384`,
`slhdsa128s` (line 2) and cached `mldsa65` (line 1, since `REST` holds its retention and margin) (`PqzVerifierGas`); a 2-of-3 cached `mldsa65` is refused at every set (the decision's tables). The bound is necessary, not
sufficient: a relayed debit checks three signatures (envelope signer, holder, verifier), and a holder verified in Solidity adds
its own cap; three cached `mldsa65` are 17,850,000, over 2^24, so on a chain without the precompile a PQ holder relays through a
classical envelope signer.

- **Frozen shape.** At each assignment (init, confirm) the token stores `pqzVerifierShape = keccak256` of: a native id's code hash
  (no code: `keccak256("")`); a derived single key's kind; an `msig`'s structure (threshold, each member's kind, id, weight) with
  each slot's accepted flag and each native member's code hash. Every `OFFCHAIN` check recomputes it; a difference refuses
  `PqzVerifierChanged()` until a transfer re-assigns.
- **Fixed** (`pqzVerifierFixed = true`): `pqzSetVerifier`, `pqzCancelVerifier`, `pqzRevokeVerifier` revert `PqzVerifierFixed()`.
- **Transfer** (transferable only): the governance owner (`_govSubject() == owner()`, identity by UA) calls
  `pqzSetVerifier(next)`. A proposal checks the kinds (strict shape), `next ≠` the current (`PqzVerifierSame()`), no live pending
  (another value while one is live: `PqzVerifierPending(pending)`), and sets `eta = now + noticePeriod`
  (`PqzVerifierProposed(current, next, eta)`). The confirm is the same call with the same `next` by the **same proposer**, still the
  owner, in the **same owner generation**, within `[eta, eta + noticePeriod]`: before `eta` `PqzVerifierNotReady(eta)`; a call on a
  live pending by anyone but its proposer `IGovernance.NotProposer(0, next, proposer)` (checked before the owner check, so a
  stranger learns the proposer). It writes the verifier, its shape and `pqzVerifierEpoch + 1` (`PqzVerifierSet(previous, next,
  pqzVerifierEpoch)`). With `noticePeriod = 0` the proposal applies at once. An owner change or a passed window leaves the pending
  dead. `pqzCancelVerifier()` deletes a live pending (`PqzVerifierCancelled(next)`; none live: nothing happens). Other refusals, in
  order: a caller who is not the admin `IGovernance.NotAdmin(bytes32)`, then a `PRECOMPILE` token `PqzVerifyConfigInvalid()`, then
  a fixed verifier `PqzVerifierFixed()`. **The chain word** ([CTR-GOV-0028](../decisions/CTR-GOV-0028.md), owner 2026-11-13; BUILT on
  branch `ua-mtx-fix3-chainuid`, UNAUDITED): the three entries are `pqzSetVerifier(next, chainUid_)`,
  `pqzCancelVerifier(chainUid_)`, `pqzRevokeVerifier(chainUid_)`; a word that is not the token's is `ChainUidMismatch(expected,
  got)`, the admin's before any write (after `NotAdmin` on the cancel and the revocation; on the transfer a non-admin is refused
  by the order above first), so a native admin's direct call made for a sibling with the same chain id is void.
- **The period** is the factory's `noticePeriod()` (set once by `configureChain`, [CTR-TOK-0029](token-wrappers.md#CTR-TOK-0029)),
  stored at init, so nothing later shortens it; never the creator's `grantDelay`. It may be 0 on a test chain; wallets show the
  stored value. Off chain, the wizard and the node submit a proposal only with a probe verdict signed by `next` (a typo would
  otherwise freeze the token for another notice).
- **Revocation** (owner 2026-11-06): `pqzRevokeVerifier()`, owner, transferable verifier, **at once**: verifier and shape 0,
  `pqzVerifierEpoch + 1`, any pending deleted, `PqzVerifierRevoked(previous, pqzVerifierEpoch)` (an event at file level of
  `IPqzToken.sol`, since `IPqzToken`'s error has the same name). Every proof-carrying op then refuses `PqzVerifierRevoked()` and
  the `OFFCHAIN` disclosure answers false, until a transfer through the notice sets a new verifier. A fixed verifier cannot be
  revoked (Q1, owner 2026-11-06: no).
- **No governance bit** (C4): moving the trust root is an ownership-level act. **Relayed** through the `GovernanceRouter`:
  `mtxPqzSetVerifier(UAEnvelope e, address target, bytes32 next, bytes32 chainUid, UASig auth)`, `mtxPqzCancelVerifier(UAEnvelope
  e, address target, bytes32 chainUid, UASig auth)`, `mtxPqzRevokeVerifier(UAEnvelope e, address target, bytes32 chainUid, UASig
  auth)` over `UAPqzSetVerifier(bytes32 from,address target,bytes32 next,bytes32 chainUid,uint256 batch,uint256 nonce,uint256
  validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)` and `UAPqzCancelVerifier` / `UAPqzRevokeVerifier`
  (the same without `next`; the word signed and forwarded, CTR-GOV-0028); fee mode `NONE`, relayable at fee 0.
- **Storage** (`scaas.pqz`, appended slots 13–18, read on the `OFFCHAIN` branch only): `pqzVerifierUA`, `pqzVerifierShape`,
  `{pqzVerifierEpoch uint32, pqzVerifierFixed bool, noticePeriod uint64, eta uint64}`, `pqzPendingVerifier`, `pqzProposer`,
  `pqzProposerGeneration`. View `pqzVerifyConfig()` → `PqzVerifyConfig {pqzVerifyMode, verifier, fixed_, pqzVerifierEpoch,
  pending, eta, noticePeriod}` (a dead pending reads as none). Layout pinned old → new.

<a id="CTR-PQZ-0029"></a>**CTR-PQZ-0029** — **The inline verdict** (owner 2026-11-06, spec 3f AV-5). Typed EIP-712 in the token's own domain
(`"SCaaS PqzToken"`, `"1"`, chainId, token, `chain_uid`), signed by the verifier through `IUARegistry.requireAuthorized(verifier,
PURPOSE_PQZ_VERDICT, digest, sig)`, `PURPOSE_PQZ_VERDICT = keccak256("scaas.ua.purpose.pqz-verdict.v1")` (no registry change):

```text
PqzVerdict(address token,uint256 chainId,bytes32 proofSystemId,bytes32 statementHash,bytes32 proofHash,uint32 pqzVerifierEpoch,uint64 validUntil)
```

`statementHash = keccak256` of the statement exactly as the statement views return it (`transferStatement`,
`transferSingleStatement`, `burnStatement`, `unshieldUnwrapStatement`, `disclosureStatement`: the bytes after the precompile's
5-byte prefix, hashed in place); `proofHash = keccak256(proof)` of the calldata bytes; both recomputed by the token, never taken
from the submitter, except `proofHash` on a token whose `pqzProofCarry` is `HASH` where the call carries no proof, which is then the verdict's own word
([CTR-PQZ-0082](#CTR-PQZ-0082), SPECIFIED). `validUntil` is unix seconds. The statement binds op, chain, token, parties, amounts, keys, `T`,
`sendCounter`, `validUntilBlock`, `envelopeBinding` and the outputs ([§7.7](#77-statement-layout)), so a debit's verdict fits one
transaction once; the verdict adds `proofHash` (a lying verifier is told apart from a swapped proof), the epoch, `validUntil`, and
the domain and purpose. Typehash pinned (`PqzVerdictTypehashIsPinned`).

- **Carried** as `PqzSignedVerdict { PqzVerdict pqzVerdict; UASig sig; }`, one parameter named `pqzVerdict` (one struct because the
  legacy code generator ran out of stack: the spec's fallback, still explicit; the array form `PqzSignedVerdict[]` was considered
  and withdrawn by the owner 2026-11-08), **last** on all twelve proof-carrying entries of kinds 5 and 13 (ten on 4 and 12, which
  have no unwrap): direct `mtxConfidentialTransfer`, `…Compact`, `…Single`, `…SingleCompact`, `mtxUnshield` (burn and refresh),
  `mtxUnshieldUnwrap`, and their signed `UAEnvelope` forms, where it follows `auth`, outside the `UA*` struct: no typehash moved,
  `PqzAuth` untouched. Like `relayer` / `feeRecipient` it is unbound: a relayer may swap it for another valid verdict over the same
  hashes, harmlessly (on a `HASH` token an entry nobody signs takes `proofHash` from the verdict, so another live verdict of the
  same statement lands another hash: CTR-PQZ-0082 point 3). Empty verdict: every field 0 and an empty `UASig` (480 B of calldata).
- **`PRECOMPILE`** tokens never read it: the precompile decides, as before.
- **`OFFCHAIN` `_check`**, after the subject's authorization, in order: verifier 0 ⇒ `PqzVerifierRevoked()`; shape recomputed ≠
  stored ⇒ `PqzVerifierChanged()`; then `PqzVerdictMismatch(uint8 field)`, `field` the index in `PqzVerdict`: 0 `token ≠ this`,
  1 `chainId ≠ chainid`, 2 `proofSystemId ≠` the token's, 3 `statementHash`, 4 `proofHash`, 5 `pqzVerifierEpoch ≠` the current,
  6 `validUntil < block.timestamp`; the signature refused ⇒ `PqzVerdictRejected()`; starved (the registry's `UAVerifyGas`, or its
  frame out of gas: no data, under `g/63` left) ⇒ `UAVerifyGas()`, never a refusal. Success emits `PqzVerified(statementHash,
  proofHash, verifier, pqzVerifierEpoch)`; the precompile is never called. No book and no record of a verdict is stored (the landing's `proofHash` is, once CTR-PQZ-0083 is built); a failed op
  reverts its event.
- **A fee change** (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)): the statement a verdict hashes carries the verifier fee in its `fee`
  word (and, direct, in the binding word 544), so every statement built before a `VerifierFeeSet` is stale: the op refuses
  `AuthRejected()` (and, with a re-signed `pqzAuth`, `PqzVerdictMismatch(3)`), and the holder re-proves; `PqzVerdict` and its
  typehash are unchanged.
- **Disclosure**: [§7.9](#disclosure).
- **A `HASH` token** ([CTR-PQZ-0082](#CTR-PQZ-0082), SPECIFIED): with an empty `proof` the hash is the verdict's and nothing is
  recomputed; with a carried `proof` its hash must equal the verdict's.

<a id="CTR-PQZ-0082"></a>**CTR-PQZ-0082** — **`pqzProofCarry`: an `OFFCHAIN` token's transactions always carry the proof, or always
name its hash and carry the proof by each transaction's choice** (owner 2026-12-30, two rulings, [decisions](../decisions/CTR-PQZ-0082.md); it closes W5 of
[SAU-0061](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0061)). Status: **SPECIFIED**, nothing built, UNAUDITED.
Reason: a pool payout is 198,000 to 346,000 B of transaction, over the 131,072 B a public node takes by default
([networks/evm.md](../networks/evm.md)); its proof is 75,000 to 300,000 B of that.

**1. The setting.** `IFactoryToken.ConfidentialConfig` gains one named field, `uint8 pqzProofCarry`, after `pqzOpening`:

| Value | Name | Meaning |
|---|---|---|
| 0 | `PROOF` (the default) | every proof-carrying transaction carries the proof, as built |
| 1 | `HASH` | every proof landing names the proof by `proofHash`, which the token writes to state; each transaction chooses whether it also carries the proof's bytes. The proof always goes to the verifier |

- **Fixed for the token's life.** Written by `init` only, at **byte 31 of slot 0** of `scaas.pqz`: bytes 0 to 30 are taken (`pqz`,
  the two mode enums, `pqzVerifyMode` 22, `proofStore` 23, `pqzOwnKey` 24, `pqzOpening` 25, `auditorEpoch` 26 to 29, `auditorList`
  30), and 31 is the last one free, so a debit reads no new slot and a later field of slot 0 opens a new one. It does not share
  `proofStore`'s byte: the two stay two named fields, in storage as in the interface (the layout pin moves old → new); no entry, router op or governance bit writes it. View
  `pqzProofCarry()`; `pqzVerifyConfig()` does not change.
- **What the factory and `init` refuse.** 2 and above: `PqzProofCarryInvalid(uint8)`. `HASH` on a `PRECOMPILE` token:
  `PqzVerifyConfigInvalid()`, the refusal of every field set against the mode ([CTR-PQZ-0027](#CTR-PQZ-0027)): the precompile
  needs the bytes, so a `PRECOMPILE` token always carries the proof. Set on a kind other than 4, 5, 12 and 13:
  `ConfigFieldForOtherKind(4)`. The `TokenConfig` encoding moves for every kind.
- **No switch of the mode exists.** `pqzVerifyMode` is written by `init` only (CTR-PQZ-0027), so a token never passes
  between `PRECOMPILE` and `OFFCHAIN` and the setting never meets another mode than the one it was created with.
- **`proofStore` `LOG` with `HASH` is refused by name: `ProofStoreNeedsProof()`**, at `init` and at `setProofStore(1, …)`
  (direct and through `mtxSetProofStore`), after the checks [CTR-PQZ-0035](#CTR-PQZ-0035) lists. A token cannot promise a log of proofs that
  its transactions need not carry. A `HASH` token's `proofStore` is `NONE` for its life, and it emits no `PqzDebitProof`.

**2. The entries: one entry per operation, unchanged faces.** No entry is added and no parameter changes type or meaning.

- `bytes proof` stays the proof and nothing else, and the hash is the named typed field that every `OFFCHAIN` entry already
  has, `pqzVerdict.pqzVerdict.proofHash` ([CTR-PQZ-0029](#CTR-PQZ-0029)). On a `HASH` token that field is required (0 is
  `PqzVerdictMismatch(4)`) and is the landing's `proofHash`. An empty `proof`: the hash is the verdict's, nothing compared.
  A non-empty `proof`: `keccak256(proof)` must equal the verdict's `proofHash`, else `PqzVerdictMismatch(4)` as on a `PROOF`
  token, and it lands with its bytes in the call. With that word the token rebuilds the holder's `PqzAuth` (or `PqzTaxAuth`,
  or the pool's ragequit authorization) as today, so a hash the holder did not sign is `AuthRejected()` wherever the holder
  signs a hash today. Neither field stands for the other: the hash is never read out of `proof`, and an empty `proof` is
  the plain statement that this transaction carries none.
- On a `PROOF` token of the `OFFCHAIN` mode `len(proof) ≥ 1`, else `PqzProofMissing()`. That check is new: an `OFFCHAIN`
  token checks no length of a proof today, and an empty one is refused only where its hash is not the signed one. No upper
  bound is added (the verifier's is the id's `MAX_PROOF`).
- **Who can leave a carried proof out** (a `HASH` token; availability only, no money, and the hash is written either way).
  A signed `mtx*` envelope's typed struct hashes the calldata's `proof` (`PqzViewLib`: `keccak256(proof)` is a word of
  every `UA*` struct), so the envelope's signer chooses, and a relayer that drops or adds the bytes breaks the signature.
  The direct entry of an account's debit is authorized by `PqzAuth` alone (`PqzCore._check`: `_auth(o, buf, ph, authSig)`),
  which signs the hash and not whether the bytes are there: whoever sends the direct call chooses. A pool operation that
  nobody signs (a withdraw, a payout, a link, step 2 of a deposit, op 17) is its sender's choice too, and so is a ragequit:
  its `poolAuth` signs the hash, not the bytes. An envelope signed by another party than the user is that party's choice.
  On those forms nothing the user signs covers the bytes, so the user's client cannot promise them: the review says so (PQP-0171
  point 5). No signature changes.
- **Covered:** every proof-carrying entry of kinds 4, 5, 12 and 13 on a `HASH` token: the twelve of CTR-PQZ-0029 (ten on 4 and
  12), direct and signed; the taxed payment (op 16); every proof op of the pool (ops 8 to 12 and 14, the link and the ragequit
  included) and the pool's taxed payment (op 17); and each of their forms with the second auditor
  ([SAU-0030](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0030)), which are written once with this rule. Every one
  stays relayable, at fee 0 too; the envelope's typed struct hashes the `proof` the call carries, empty or not, and no entry, selector or typehash moves.
- **Keep the proof:** every entry of a `PRECOMPILE` token; `verifyTransferAmount` on every token (a view, no transaction;
  its proof was never on the chain); the registry's proofs of possession (`storePqzPop`, the scoped keys), which no verifier
  stands behind and which stay in state (owner 2026-11-20). Zether has no `OFFCHAIN` mode and is not concerned.
- **Weighed and not taken: a second entry per operation without the `proof` parameter.** It would be about thirty more
  declared entries on faces that the size gate holds under 64 KiB only since the body-module split [not measured], two
  entry points for one operation, and a second row in every allow-list (`mtxSelectors`, the node's `typed.rs` and
  `guard.rs`, the selector audit). The form taken costs 64 B of calldata (the empty `bytes`) and no face.
- **Weighed and not taken: no choice at creation**, every `OFFCHAIN` token free to leave the bytes out. Then no `OFFCHAIN`
  token could promise that its proofs are on the chain.
- **Weighed and not taken: refusing a carried proof on a `HASH` token** (`PqzProofCarried()`, this rule's earlier text).
  It kept off the chain what a transaction with room could carry at no one's risk.
- **The verifier's gas bound** ([CTR-PQZ-0028](#verifier-bound)) stays measured over the whole-proof forms, the larger; its
  generated `REST` and `REST_FLOOR` figures move, old → new, with the storage write every landing gains (CTR-PQZ-0083).

**3. The proof's hash is in state: [CTR-PQZ-0083](#CTR-PQZ-0083).** Every proof landing of every PQZ token writes
`proofHash` to state, whatever this setting; that rule is its own. For a `HASH` token it means: the hash a landing names is
the one a view returns, with or without the bytes. **The hash locates a proof; verification accepts it.** On an entry nobody
signs (a pool withdraw, payout, link, step 2 of a deposit, op 17) that lands with an empty `proof`, the word is the
verifier's alone: a careless verifier, or a relayer that lands another live verdict of the same statement, leaves a hash that
the spender's valid proof does not have. Such a proof is still read. A landing without the bytes has 75,000 to 300,000 B less
calldata [derived] (1.2 to 4.8 M at 16 gas a byte, 4.8 to 19.2 M on the floor path at 64). Everything else a reader needs
later is where it is today: every ciphertext, copy, opening, tag and hint goes in the transaction and stays in contract state
([CTR-PQZ-0007](#CTR-PQZ-0007)); **only the proof may leave, and only by a transaction's choice.**

**4. Soundness: what moves.**

- **Unchanged.** The statement is rebuilt by the token from the call's arguments and state and hashed by the token, so a
  verdict fits one transaction once (`sendCounter`, `validUntilBlock`, the binding, the outputs); every debit needs the
  subject's signature; the maximum loss by a lying verifier is CTR-PQZ-0027's, `min(totalShielded, maxShielded) ·
  shieldScale`. A replay has nothing new: the proof was never what made a landing single-use.
- **Lost, on a landing without the bytes.** Where the call carries the proof, on a `PROOF` token always and on a `HASH`
  token by choice, the chain holds the bytes the verdict's `proofHash` names and the token compared them, so anyone verifies
  them later and a false verdict is public evidence against the verifier. Where a `HASH` token's call carries none, nobody
  on the chain tells a swapped or a missing proof apart: a hash is evidence of nothing by itself. A `HASH` token promises
  the hash, never the bytes.
- **A lying verifier, beyond today.** On a landing without the bytes it may sign a verdict over a hash that no proof stands behind, and nothing public
  shows it. It also cannot show its own honesty unless it kept the proof. Whoever needs the proof depends on what the
  verifier or the holder kept (accepted by the owner); the verifier states what it keeps and for how long
  ([VS-0081](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0081)).
- **A front-runner.** As today, whoever holds the arguments, the holder's authorization and a verdict may land the
  operation, within the envelope's relayer restriction, with the same effect and nothing else. On a `HASH` token it needs no proof to do
  so, may leave the bytes out where no signature covers them (point 2), and gains nothing from that: it cannot change `proofHash` under the holder's signature, nor under the verdict where
  an entry has no holder signature.
- **No decryption oracle** ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)). No reader decrypts anything it would not
  decrypt on a `PROOF` token. On an opening token a wallet never applies its PQZ secret to a credit
  ([CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051)) and needs no proof for it. Wherever a reader applies a
  secret only to bytes a proof authenticates, it still does, and refuses by name when it cannot find the proof (5).
  A proof from a store is public data, taken on no one's word: it is located by the hash state holds and accepted by verification (CTR-PQZ-0083).

**5. What read a proof from the chain, and what replaces it on a landing of a `HASH` token that carried no bytes.** A landing
that carried them is read as on a `PROOF` token with `proofStore` `NONE`: from the call.

| Reader | Today | A `HASH` token's landing without the bytes |
|---|---|---|
| a credit checked by its sender's proof (`ua-rs` path (B), `provenAdd`) | `registry` class, `PRECOMPILE` tokens only | not concerned: such a token always carries the proof |
| a credit on an opening token | the sealed opening from state, no proof | the same |
| a credit on an own-key token without the opening | none: the holder trusts the verifier (CTR-PQZ-0037's stated exposure) | the same; the holder also cannot check a credit by itself later, the proof not being public |
| an `msig` group's own part whose tag fails ([MOK-0017](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0017)) | a cosigner's kept container, else the log or the calldata | a cosigner's kept container, else the verifier's kept item by the hash in the debit's record; neither: `PQZ_OWN_PART_UNPROVEN` is final, where on a `PROOF` token an archive node is the last source. **It cannot do without the proof**, and what is lost is the ability to spend that key version, not a check |
| the second auditor's reader on an own-key token without the opening ([SAU §6](../superpowers/specs/2026-12-27-second-auditor.md#6-cs-reader-arch-pos-0013-and-what-c-may-conclude--specified)) | the payer or spender, else the log or the calldata | the payer or spender, else the verifier's kept item by the hash in state; neither: `ProofUnavailable`, and C concludes nothing it acts on. **It cannot do without the proof** |
| the state's auditor, the second auditor on an opening token, a payee | the copies and openings in state | the same |
| the auditor's reading of a pool link (PFS-0031; `ua-rs` applies the auditor's secret only after the op-14 proof verified) | the verifier's kept item by the hash in the link's record, else the landing's calldata | the kept item, or the auditor's own copy; neither: the link is not read, the secret not applied. **It cannot do without the proof**: a check is lost, no money |
| rebuilding a past debit's statement ([CTR-PQZ-0035](#CTR-PQZ-0035); `script/pqz/e2e.py` `rebuild`) | header and proof from the log or the calldata | the header's words from the calldata as on a `NONE` token, the proof from a kept item checked against the record's hash; none kept: the statement is rebuilt and nothing verifies it |
| a disclosure | the proof is the call's own | the same |
| the node's indexer | indexes no proof | the same |
| anyone checking the verifier after the fact | the calldata | nothing on the chain (4, accepted by the owner) |

**Three rows cannot do without the proof.** A landing without the bytes turns "a node may no longer serve the calldata" into
"the chain never had it"; a landing that carried them is as on a `PROOF` token. `HASH` is not refused on any such token; the exposure is stated at the token's creation, in the SDK's and the
console's review of a creation, and in the review before signing where it applies (PQP-0171).

- **The second auditor on an own-key token without the opening:** accepted by the owner (2026-12-30). C concludes nothing it
  acts on without the proof.
- **An `msig` holder, for a debit of a `HASH` token that carried no bytes:** **accepted by the owner (2026-12-30)**, asked again with the full
  facts, which are these. A cosigner cannot check `ownTag`, which is keyed from `seed32`
  ([MOK-0010](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0010)), so an honest quorum can sign and land an own
  part with a wrong tag by the operator's fault alone. Then an `msig` account whose own part has a wrong tag and of whose debit nobody kept the proof cannot spend that key version again: `PQZ_OWN_PART_UNPROVEN` is then final and the way out is MOK-0013's step 1.
  Two rules keep that from happening without a second fault (MOK-0017's Change, no contract change): the operator's client
  checks the tag of the own part right after its debit lands and, on a failure, repairs it at once with the proof it still
  holds; a cosigner keeps the container until a later debit of that account lands and drops it for no other reason. The loss
  then needs the operator's fault, a skipped check, and every copy gone: each signing cosigner's, the SDK's and the verifier's.
- **The auditor's reading of a pool link that landed without the bytes on a `HASH` token:** **accepted by the owner (2026-12-30)**: the token's
  auditor cannot read a pool link once its proof is lost; a check is lost, no money. The
  auditor's client keeps the proof of a link when it reads it in time.

The sentence shown, one for the three: where a landing of a `HASH` token carried no proof the chain holds none, so for that landing three readers depend on a copy that the holder, the payer, a cosigner, the auditor or the verifier kept: an `msig` account whose own part has a wrong tag and of whose debit no copy is left cannot spend that key version again; the token's auditor cannot read a pool link whose proof is lost; a second auditor on an own-key token without the opening concludes nothing without the proof.

**6. The layers.**

| Layer | What it holds | Status |
|---|---|---|
| L0 vectors | the `TokenConfig` rows with the field; a `HASH` row beside each `OFFCHAIN` known answer of an entry: the same statement, auth and verdict, once with an empty `proof` and once with the proof; negatives: a carried proof of another hash, a zero hash, a hash the holder did not sign | SPECIFIED |
| L1 cores, verifiers | nothing: a proof and its check do not change | no change |
| L2 contracts | points 1 and 2, and CTR-PQZ-0083; tests below | SPECIFIED |
| L3 `ua-rs`, `clientkeys`, the bindings | they sign the same `PqzAuth` over the same `proofHash`; `ua-rs` reads no chain, so the setting is a named input: byte 31 of the token's first `scaas.pqz` word, which the caller reads and `ua-rs` already takes for the other modes (`wallet/policy.rs`); the review of a debit on a `HASH` token says whether its transaction carries the proof; a holder keeps the proof of its own last debit of each account until a later one lands; the record reader takes the third word (CTR-PQZ-0083) | SPECIFIED |
| the creation path, every layer | the config struct gains the field, so every encoder of a creation moves, old → new, with its pin: the source by field (`IFactoryToken.sol`, `PublicWrapConfig.sol`) and the refusals that grow with it; the pins (`vectors/factory/create_config.json` and its known-answer, config-field and layout tests, `namespaces.json`); `clientkeys` (`src/factory.js`); the node's typed row of the factory's creation (`typed.rs`) and its e2e; the SDK's and the verifier service's test copies of the token config (the service's `src/abi.rs` holds only `PqzVerifyConfig`, which does not change; `ua-c` encodes no creation); the deploy and e2e scripts that create a PQZ token. **The operators' note** with the release: a creation job on the old shape is refused by name with zero sends; and the pool's `poolDeposits` and `poolSpends` pages return the grown records, so a reader of the old shape (the SDK's pages, the CLI's test world) misreads them and moves in the same release. No selector of a debit and no typehash of a debit moves | SPECIFIED |
| the other families | PLANNED: no family but EVM has a PQZ token in `OFFCHAIN` mode in its tree today; where one gets it, the same setting and the same rule | PLANNED |
| L4 SDK | [PQP-0171](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0171) | SPECIFIED |
| node | [NODE-JOB](../node/job-api.md#pqz-proof-carry): on a `HASH` token a job names `proof_hash` always and `proof` by choice; no new allow-list row | SPECIFIED |
| verifier service | VS-0081: the proof held before the verdict is signed, what is kept and for how long stated | SPECIFIED |
| L5 console, L6 CLI and bindings, L7 TUI and app | the token's setting shown at creation and on the token's page, the user's switch that turns the carried proof off on a `HASH` token (the SDK's named option, default on) with the saving the quote shows, the sentence of PQP-0171 before a signature, the kept proof exported by its hash. PLANNED: they follow the SDK's calls and add no rule; `docs/clients/app.md` is its own round | PLANNED |
| deploy, catalogue | the wizard's field with the trust sentence; the catalogue row of a token shows the setting; `LOG` not offered with `HASH` | SPECIFIED |
| gas rows | a `HASH` row without the bytes and one with them beside every `OFFCHAIN` row, measured with the others (it waits for the owner's word), never a figure in code | PLANNED |

**Tests** (`test/pqz/PqzProofCarry.t.sol`, each negative beside a control that lands): `init` refuses 2, `HASH` on
`PRECOMPILE`, `HASH` with `LOG`, the field on another kind; `setProofStore(1)` on a `HASH` token refused, on a `PROOF` token
accepted; every covered entry on a `HASH` token lands with an empty `proof` and with the proof, and writes in both cases the hash a view
returns (CTR-PQZ-0083); with a carried proof whose hash is not the verdict's `PqzVerdictMismatch(4)`; a signed envelope whose `proof` a relayer
emptied or filled is refused by the envelope's signature, while the direct entry lands either way under one `PqzAuth`, and a ragequit either way under one `poolAuth`; with a zero hash `PqzVerdictMismatch(4)`; with a hash other than the signed one
`AuthRejected()`; a `HASH` token with an own key and no opening is created and lands (no refusal of that pair); an empty `proof` on a `PROOF` token of the `OFFCHAIN` mode `PqzProofMissing()`, with the holder's and the verifier's signatures over
the empty hash so that nothing else refuses it; on an unsigned pool entry with an empty `proof` a second live verdict with another hash lands and that
hash is the one state holds; the bytes of each pool payout's transaction on a `HASH` token at the three pool sets logged in the
run's summary beside 131,072, a figure and no assertion on a chain's limit; the layout and the `TokenConfig` pins old → new; no typehash moved.

<a id="CTR-PQZ-0083"></a>**CTR-PQZ-0083** — **Every proof landing writes the proof's hash to state, on every PQZ token** (owner
2026-12-30, [decisions](../decisions/CTR-PQZ-0083.md)). Status: **SPECIFIED**, nothing built, UNAUDITED. A proof is never
kept in contract state. The calldata that carries it is history, which a node may prune, not state; and a
`HASH` token's transaction may carry none ([CTR-PQZ-0082](#CTR-PQZ-0082)). So every proof landing of kinds 4, 5, 12 and 13
writes `proofHash` into a word of the record it writes: `PRECOMPILE` and `OFFCHAIN`, `PROOF` and `HASH`, with one code path
and **no branch on the mode or the setting**. The hash is `keccak256(proof)` of the calldata's proof where the call carries
one, and the verdict's `proofHash` where a `HASH` token's call carries none. A reader that gets a proof from any source (the
call, a log, the holder, a cosigner, a verifier's store) finds it by that word, and takes it when it verifies as today, also a proof whose hash is not the word
(CTR-PQZ-0082 point 3): **the hash locates, verification accepts.** No reader requires the match.

| Landing | The word | The view |
|---|---|---|
| a debit of an account: every entry that writes a debit record, the taxed payment and a hidden deposit's step 1 included | a third word of `debitRec[ua][k]`, at +2. `w0` is full and `w1`'s low 64 bits stay 0, so neither holds it. Every record has the word, so no flag says so: `w0`'s `proofStore(8)` field stays 0 or 1, as built | `pqzDebitRecord(ua, counter)` |
| a pool withdraw, public or hidden, a ragequit, a step A | a field appended to the nullifier's `Spend` record. One operation writes it for a nullifier: a step A's record is of kind 3 and holds step A's hash, and the step B that writes into the same record later leaves that field alone | `poolNullifier(nf)` |
| a step B, or the pool's taxed payment (op 17) in its place | a field appended to the nullifier's `StepA` record. Op 17 requires a `Spend` of kind 3, which is step A's, so its hash cannot stand there; `consumed` admits only one of the two, so the field has one writer | `poolStepA(nf)` |
| a hidden deposit's step 2 (`mtxPoolDepositComplete`) | a field appended to the `Deposit` record. Step 1 (`mtxPoolDepositHidden`) carries a proof too and meets the same record: it is the depositor's debit, and its hash is in that debit's record, never in this field | `poolDeposit(n)` |
| a pool link | the `Link` record's `proofHash`, built for `OFFCHAIN` tokens ([PFS-0031](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0031)), now written on every token; the verifier's epoch beside it stays `OFFCHAIN` only | `poolLink(nf)` |


- **A reader that starts from a payout's blob.** A pool payout's payee, the auditor and a second auditor hold the entry's
  blob, and the blob ends with its nullifier: the origin of kind 2 directly before the count byte
  ([PFS-0003](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0003); every payout blob has it, since a payout
  always names at least one key version). The reader takes `nf` from that tail and calls `poolNullifier(nf)`,
  `poolStepA(nf)` and `poolLink(nf)` directly: one read each, no walk. The nullifier, the blob and the records are all
  public, so the read tells nobody anything new. The spend pages (`poolSpends(from, count)`: per spend its key
  `keccak256(abi.encode(nf))` with the `Spend`, `StepA` and `Link` records, the grown fields included) are for a reader
  that holds no blob yet, an auditor going through every spend; none of this rule's readers needs them to reach the word.
  Test: from the blob's bytes alone, each of the three views returns the landing's word, for a hidden withdraw, a step B and
  op 17, main and fee blob.
- **The views' structs gain the field.** `poolDeposits` and `poolSpends` return arrays of the grown records, so their readers
  change in the same release. No record has two writers of its field: a public deposit and an exclusion carry no proof.
- **The debit record** keeps its two built words and `w0`'s `proofStore` field its two values; the third word is always
  there, on a record written under this rule. The reader of a record takes three words.
- **Cost** (figures of `clients/scaas-sdk/gas/gas-8037-table.json`): one slot, 97,920 state gas a landing. A confidential
  transfer has 21.9 M of state gas, so 0.4 % more; a public pool withdraw has 0.69 to 1.57 M by where its change leaf is first
  inserted in the tree and by the token's options (rows `pqz_pool_mtxPoolWithdraw_firstInsert_*`, 685,440 to 1,370,880, and
  `pqz_pool_mtxPoolWithdraw_k4_precompile_*`, 1,272,960 and 1,566,720), so 6 to 14 % more. On a
  `PRECOMPILE` pool operation also one `keccak256` of the proof, which the token did not compute there before. The 97,920 is state
  gas and counts against the block limit (EIP-8037), where the taxed forms stand near 60 M; the write's regular part counts
  against 2^24. No ceiling is raised for it: a form that comes near either limit with the new word is reported by the builder
  with its numbers. The verifier's `REST` figures are among the pins that move.
- **Who may use the word:** the SDK, `ua-rs`, the auditor's and the second auditor's readers, the node's index and the
  verifier's kept-proof route ([VS-0081](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0081)), on every token.
  The entries with the second auditor write it too.
- **Weighed and not taken: the same word in Zether's state** (owner 2026-12-30). The contract checks a Zether proof itself,
  and no Zether reader needs a landed proof later.
- **Tests:** each proof-carrying entry on a `PRECOMPILE` token, on an `OFFCHAIN` `PROOF` token and on a `HASH` token with and
  without the bytes leaves the hash its view returns, equal to `keccak256` of the proof made; a link on a `PRECOMPILE` token
  has `proofHash` set and the verifier's epoch 0; `w0`'s field is 0 or 1 and never 2; one writer per field: after a step B the `Spend` record still holds step A's hash and
  `StepA` holds step B's; after a hidden deposit's step 1 the `Deposit` field is empty and step 2 sets it, step 1's hash being in
  the depositor's debit record; after op 17 its hash is in `StepA` and `Spend` still holds step A's; the gas pins move old → new with the
  word, per set; the layout pins old → new. Mutants: the write skipped on a `PRECOMPILE` token; the write skipped when the
  bytes are carried; the hash of another byte string written; step B's hash
  written into `Spend`; step 1's into `Deposit`; op 17's into `Spend`.

<a id="CTR-PQZ-0030"></a>**CTR-PQZ-0030** — **Keys in `OFFCHAIN` mode** (owner 2026-11-06, spec 3f AV-6; per version, 3g KV-12). Every key read of
a PQZ op (sender, recipients, auditor, shields, op 7 legs, rollover and prepare: `_keyPtr`, `_creditKey`) and the auditor check at
`init`: `PRECOMPILE` requires `proven` and this set's exact length (`PqzCt.PK + 1` bytes of code), `OFFCHAIN` the length only;
otherwise `AccountNotRegistered(ua)`. Which version is current is the registry's (3g, [CTR-PQZ-0031](#CTR-PQZ-0031)). **The PQZ
verifier's (off-chain) duties**, for every key the statement names: the registry holds that version's `pqzPop` **bytes** and they
hash to its `pqzPopHash` (a hash-only record cannot be re-verified: no verdict); the `R_REG` proof verifies over that path's
message (`register` key: `uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest(…))`; `setPqzKey` key: `uaMessage(0x0142,
PURPOSE_PQZ_KEY, pqzKeyDigest(…))`; version ≥ 1: `uaMessage(0x0142, PURPOSE_PQZ_KEY, typed(UAPqzKeyVersion))`; one path is never
evidence for another); no other UA and no other version holds the same `pqzKeyHash`; results cached by `(ua, version,
pqzKeyHash)`, never by `ua` alone. An op naming a key that fails gets no verdict. Given up: `keyOwner` uniqueness and the `0x0142`
list are not chain-readable for these holders (wallets ask the verifier before a send); a shield into a UA whose key the verifier
refuses lands (shields carry no proof) and stays undebitable until the key passes.

**Change (owner 2026-11-13, three-key model; BUILT: `test/pqz/PqzThreeKeys.t.sol` `test_reads_*`, `test/ua/PqzScopedKeys.t.sol`; [CTR-PQZ-0037](#CTR-PQZ-0037)).** Every current and historical key read of a token uses the token's scope ([CTR-UA-0043](accounts.md#CTR-UA-0043)): `registry` `pqzKeyOf` / `pqzKeyAt`; `offchain-shared` scope `address(0)`; `offchain-token` scope `address(this)`; one internal function takes the scope and no site reads the registry views directly. The verifier's duties above apply per scope: a scoped `R_REG` proof is over `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, digest(ua, keyClass, chainUid, token, version, pqzKeyHash))` and is checked under `PQZL_ID`, never the token's id; the proof bytes are stored for both scoped classes.

**Change (owner 2026-11-15, Codex U4h-1; BUILT on branch `3zh-mldsa`, UNAUDITED).** A scoped key of **another set** than the
registry's `0x0142` verifier checks (its length other than this build's `PqzSet.PK`): `storePqzScopedPop` stores the proof bytes
**unproven** even where the verifier is enabled — `proven` false, `UAPqzScopedPopStored` with `CHECKED_NONE`, no `keyOwner` — for
the off-chain check above (the verifier checks its own set only; before this Change the store reverted `UAPoP` and an
`OFFCHAIN` token of another set could never get its proof bytes). Every on-chain use knows the mark: a `PRECOMPILE` read requires
`proven`, an `OFFCHAIN` read takes the stored key by length and leaves `R_REG` to its verifier, which must not treat the record as
checked on chain (`CHECKED_NONE`). A key of the verifier's set still verifies on chain (`UAPoP` on a wrong proof). Tests
`test/ua/PqzScopedKeys.t.sol` `test_u4h1_*` (verifier enabled; at all four sets).

**The PQZ verifier (off-chain)** is a separately operated trust role, not a node module: [ops.md](../node/ops.md#pqz-verifier)
(BUILT, T48). It verifies public statements and proofs with `pqz-ffi` and signs; it decrypts nothing and holds no PQZ secret
([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)). Open (owner): who assembles the k member signatures of an `msig` verifier's one
verdict within its `validUntil` (the node and the reference service take one complete `UASig` from one endpoint). **UNAUDITED.**

**The reference verifier `scaas-pqz-verifier`** (BUILT, T48; Fable review C-1…C-6 fixed on branch `ua-mtx-fix-verifier`,
`64e95c0d`…`81a60931`, controller calls under the owner's leave; [decisions.md](../decisions.md) CTR-PQZ-0028, CTR-PQZ-0029
Changes). One process serves one chain, pinned in its configuration: `chain_id` (every RPC endpoint must answer it at
start), `chain_uid`, the UA `registry` and its `registry_generation`. It signs only the `UAAuth` digest of a `PqzVerdict`
(`UAKinds.uaAuthDigest` in the registry's domain: `"SCaaS UARegistry"`, the generation, the chain id, the registry, salt
`chainUid`), built locally from those pinned values; a hash an RPC or a contract returns is never signed. A token is served
only if it is an EIP-1167 proxy of a configured release whose code names the pinned registry and `chainUid` (else
`FOREIGN_REGISTRY`, `FOREIGN_CHAIN_UID`), is `OFFCHAIN`, names this verifier and is at the request's epoch; then the statement
length and word 32 (the token's own `proofSystemId`: `PQZL_SPLIT_ID` with the sealed opening, K3-0004), the token's own view
rebuilds the same bytes, `pqz-offchain` (pqz-ffi's verifiers plus `PQZL_SPLIT_ID` and `PQZL_TAX_SPLIT_ID`, which the precompile never serves)
answers `…01`, and every named key passes [CTR-PQZ-0030](#CTR-PQZ-0030) on its scoped record (class 2 scope 0, class 3 the
token; CTR-UA-0043); the verdict carries the token's `proofSystemId`. A payment's auditor key is the named auditor's at the named
version (`op.auditorUA`, `op.auditorKeyVersion`; ABS-0001), never the token's shared `auditorUA()`; its list entry, version and
assignment are judged by the token's statement view, before any proof is run (tests `named_list_auditor_signs`,
`named_auditor_refusals`, `named_auditor_key_checked`; what each refusal means for an operator:
[ops.md](../node/ops.md#pqz-verifier-auditor-refusals)). The probe signs only the fixed 27-byte probe statement (every statement a token
hashes is at least 640 bytes, so a real debit refuses it `PqzVerdictMismatch(3)`), for an `OFFCHAIN` token naming this verifier,
or, as a `proposal` probe (§4.2's typo guard of `next`), naming another verifier or none. Reads follow
[ARCH-POS-0015](../decisions/ARCH-POS-0015.md) by failover (one node, one block per request, the block by number), or with
`rpc_policy = "strict_majority"` ([CLI-RPC-0012](../clients/scaas-rpc.md#CLI-RPC-0012), BUILT) agreed by ⌊n/2⌋ + 1 endpoints at one
block by hash before the proof is checked. **Operator rule (owner 2026-11-11): under `failover` every `rpc_urls` endpoint must be a
node the verifier's operator trusts; under `strict_majority` the operator trusts that fewer than ⌊n/2⌋ + 1 lie together**: the option is deferred to the shared `scaas-rpc` crate (TODO 8b), and a lying RPC could pass a key check (§6, CTR-PQZ-0030: the key record, its stored `pqzPop` bytes, `keyOwner`) that `OFFCHAIN` tokens trust the verifier for. Known
limits: the key ownership record is in memory (bounded, `KEY_RECORD_FULL`), no factory lookup, one registry
generation per process ([README](../../scaas-pqz-verifier/README.md)). **UNAUDITED.**

<a id="pqz-verifier-tax"></a>**The taxed payment on the reference verifier** ([CTR-PQZ-0056](../decisions/CTR-PQZ-0056.md); BUILT on the route above, pqz-tax
Task B2, `scaas-pqz-verifier/tests/service.rs` `tax_*`; **UNAUDITED**). The request is the built one with entry
`mtxConfidentialPayWithTax` (op 16) and gains no field; `MAX_DEPTH` and the body limit are the built ones. The statement has one of
the eight taxed lengths of the set, of the token's opening flag, checked before its id; word 32 is the token's
`proofSystemIdTax()`, which the verdict then carries, never `proofSystemId()`; the token's `taxStatement(op.args, op.binding)`
builds the same bytes. Every key the statement names passes [CTR-PQZ-0030](#CTR-PQZ-0030): the sender's, the payee's, the tax
account's, the fee payee's with a fee leg, the auditor's when on. **A disclosure** (`verifyTransferAmount`) reads
the token's `kind()` and, on kinds 12 and 13 alone (the two that have the view), `taxedEntry(entryRef)`. A token of
another kind is not asked and takes the built lookup, as `part` 0 does. A revert of either read is a refusal by name
(`CHAIN_READ_REVERTED`), never taken for a token without the view
([CLI-RPC-0050](../decisions/CLI-RPC-0050.md) Q5; BUILT `b2da68128`, Codex catch-up row S3-1). With `part` 1
leg 0 is the payee and leg 1 the tax account in the main blob, leg 2 the fee payee in the fee blob, only with `feeLeg`;
kind 2's key owner is the record's `auditorUA`, only with `auditorOn`, never `auditorUAOf`, which answers for an entry that opted out too. The lookup
itself returns `UNKNOWN_ENTRY` for a leg or an auditor the record lacks; on this route the token's statement view refuses it first
(`STATEMENT_VIEW_REVERTED`). The disclosure's verdict keeps the token's `proofSystemId`. The service does not check the buyer's
`pqzAuth`: the token does. **PLANNED**, with the lean service ([its plan](../superpowers/plans/2026-12-09-pqz-verifier-service.md)),
since the built service has no authenticated request, no mailbox row and no subject roles: `pqzAuth` in the request, the row's
landing, and the auditor as the subject of a disclosure.

<a id="CTR-PQZ-0036"></a>**CTR-PQZ-0036** — **The verifier fee: an `OFFCHAIN` token pays its verifier UA from the fee word, capped,
raised only with notice** (owner 2026-11-11; group 3t; register entry and rulings
[decisions.md](../decisions.md) (CTR-PQZ-0036); design [spec 3t](../superpowers/specs/2026-11-11-verifier-fee.md)). Status: **BUILT**
on branch `ua-mtx-3t` (contracts, tests, vectors, clientkeys, ua-rs, the node, the PQZ verifier (off-chain), the matrix group
`pqoff`, its local run in the stacked gate; `smartcontracts/evm/runs/2026-11-11-ua-mtx-3t/summary.txt`), **UNAUDITED**. PQZ kinds 4, 5, 12, 13 in `OFFCHAIN` mode
only; `PRECOMPILE` tokens and every Zether kind keep their behaviour.

- **Config.** `ConfidentialConfig` gains `uint64 verifierFee` and `uint64 verifierFeeMax` after `proofStore`, the cap immutable,
  both in shielded units like `confidentialFee` and the fee word; the payout is `verifierFee · shieldScale` public units, so at
  `shieldScale ≠ 1` a creator types the public price divided by `shieldScale` (controller call 1, an interpretation of the
  ruling's "public units"). A `PRECOMPILE` token refuses either non-zero (`PqzVerifyConfigInvalid()`), every other kind
  `ConfigFieldForOtherKind(4)`; `verifierFee = 0` is off, with no flag. Init checks, in order: the range row
  `confidentialFee + verifierFeeMax + 8·minDecoyFee < 2^64` and `< maxShielded` (`BadInit()`; with the cap, controller call 2,
  so the setter needs no range check), the mode rows, then `verifierFee ≤ verifierFeeMax` (`VerifierFeeAboveMax(fee, max)`).
- **Payment.** Every proof-carrying debit (op 1, op 7, burn, refresh and a stale version's migration, the unwrap; direct and
  envelope forms) adds the current `verifierFee` once to the statement's public `fee` word, `txFee + verifierFee + M·d`; the
  relations and `proofSystemId` are unchanged (`fee` is a public input of every debit relation, so `verifierFee` comes out of
  the sender's proved hidden balance and the same call's `shieldIn`, as `txFee` does). On an `OFFCHAIN` token the direct
  transfer's binding word binds the fee in force ([CTR-PQZ-0025](#CTR-PQZ-0025), `TAG_DIRECT_MODE_VF`), so the word's split between
  `verifierFee` and `d` is bound on both forms (Fable P1-1). `totalShielded` falls by the whole word and the token pays from
  `SHIELD_POOL`, in order: `txFee` to the beneficiary, `verifierFee · shieldScale` to the current verifier UA's public balance
  (a native id's ERC-20 balance, a derived UA's ledger balance, created by its first payout; no PQZ key needed), `d` to every
  leg, then the amount; `balanceOf(SHIELD_POOL) == totalShielded · shieldScale` after every op. On 12, 13 the payee is checked
  as a fee recipient before any effect (CTR-AS-0025: frozen `FeeRecipientFrozen`, `R` under `KYC`, `L` under the lists) while the
  fee is not 0: such a verifier halts every debit of the token, exits included, while shields keep landing; the relief is the
  admin's `setVerifierFee(0)`, at once, or the cause lifted, and with admin 0 only the cause's own (T31). `verifyTransferAmount`
  charges nothing (a view); `confidentialFee` is unchanged.
- **Changing it.** The admin calls `setVerifierFee(uint64 next, bytes32 chainUid_)` (`governed`, `nonReentrant`; the token's
  chain word, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)) or the router's `mtxSetVerifierFee(UAEnvelope e, address target, uint64
  next, bytes32 chainUid, UASig auth)` over `UASetVerifierFee` (typehash `0x5f8c20d2…076e`, was `0xffa3baec…d14d` before
  CTR-GOV-0028; fee mode `NONE`, relayable at fee 0 by any submitter), within `[0, verifierFeeMax]`: a decrease, to 0
  included, applies at once and cancels a pending increase (controller call 3); an increase proposes with `eta = now +
  noticePeriod` (the factory's, stored at init; at once when it is 0, both events), and the same call by the same proposer in
  the same admin generation within `[eta, eta + noticePeriod]` confirms, as the verifier transfer of
  [CTR-PQZ-0028](#CTR-PQZ-0028); an admin change or a passed window leaves the pending dead; the current value with a live pending
  cancels it without moving the fee (`VerifierFeeSet(cur, cur)`, Fable P3-1), without one `VerifierFeeSame()`. Refusals in
  order: `NotProposer`, `NotAdmin`, `PqzVerifyConfigInvalid` (`PRECOMPILE`), `VerifierFeeNotReady(eta)`,
  `VerifierFeeAboveMax`, `VerifierFeeSame`, `VerifierFeePending(pending)`. A fixed verifier fixes the verifier, not its fee;
  admin 0 freezes the fee at its init value. Events `VerifierFeeProposed(current, next, eta)` (the indexer's alert) and
  `VerifierFeeSet(previous, next)`; `pqzVerifyConfig()` shows the fee, the cap and a live pending increase with its `eta`.
- **Built ops.** Every fee change, a decrease included, makes every op built at the old fee refuse (`AuthRejected`, then
  `PqzVerdictMismatch(3)`), so relayers simulate first; the node keeps such a job queued, `PQZ_FEE_MISMATCH`
  ([NODE-JOB-0022](../node/job-api.md#NODE-JOB-0022)), and the PQZ verifier (off-chain) refuses a request whose fee word is not the
  view's (`FEE_WORD_MISMATCH`, [ops.md](../node/ops.md#pqz-verifier)). An immediate decrease is a stranding lever (T32).
- **Storage.** `scaas.pqz` slots 20–22, appended (`verifierFee`, `verifierFeeMax`, the pending value and `eta` in slot 20; the
  proposer and its admin generation after), read on the `OFFCHAIN` branch only; pinned in `test/v2/layout/`.

**Measured at T45** (before the T66b body modules; current sizes under [CTR-TOK-0030](token-wrappers.md#CTR-TOK-0030);
`smartcontracts/evm/runs/2026-11-08-ua-mtx-merge-pqz-verifier-sizes.txt`; runtime bytes before → with 3f): kind 13
`WrappedPqzRegulatedToken` 70,437 → 72,402 (initcode 72,072 → 74,044), kind 12 56,487 → 58,361, kind 5 58,219 → 60,132, kind 4
48,846 → 50,804; `PqzTransferLib` 19,724 → 22,604, `PqzBurnLib` 10,697 → 14,020, `PqzStateLib` 9,460 → 13,763, `PqzViewLib`
19,886 → 23,319; `GovernanceRouter` 14,886 → 15,190. Release deploy gas (×1.05): kind 13 118.41 M → 121.70 M, 12 95.04 M →
98.18 M, 5 97.93 M → 101.14 M, 4 82.23 M → 85.51 M, the router 25.22 M → 25.73 M. Calldata: the empty verdict 480 B, an EOA
verifier's verdict 576 B. Gas (T50 probe, `smartcontracts/evm/runs/2026-11-08-ua-mtx-merge-pqz-verifier/PqzOffchainGas.t.sol`,
`n2304-kmax4096`, the same direct debit from the same state, the precompile mocked): op 1 with the auditor copy 23,045,891
(`PRECOMPILE`, less its precompile row) → 22,993,020 (`OFFCHAIN`, EOA verifier), an unshield 22,448,818 → 22,410,810 (both
figures include the EIP-8037 state gas). The relayed path's split overhead at `n2304-kmax4096` (`MtxSplitOverhead.t.sol`,
ecdsa / `mldsa65` / `fndsa512` fee payers): PQZL 5,909 / 6,013 / 6,027 → 7,579 / 7,689 / 7,699, PQZH 9,213 / 9,571 / 9,593 →
12,673 / 13,039 / 13,055 (bounds raised by the owner 2026-11-08 to PQZL 9,000 and PQZH 13,000, then by T66b's body modules,
owner 2026-11-09, to PQZL 99,000 and PQZH 335,000); at `n2048-kmax1024` PQZL 8,608 / 8,740 / 8,749, PQZH 11,879 / 12,217 / 12,233.

<a id="pqzh-m4-limit"></a>
**Known limit** (owner 2026-11-08; the plain form recorded 2026-12-25): at `n2048-kmax1024` (not recommended, owner 2026-10-25) a
PQZH op 7 with M = 4 and no auditor copies, its fee paid by an `mldsa65` UA, does not fit one transaction (the EIP-7976 floor, over
2^24 = 16,777,216): the commit-reveal form 16,786,328 -> 16,794,520 (262,180 B), the plain form 16,776,088 -> 16,782,232 (261,988 B),
over since the payment names its auditor (three words, 96 B, +6,144; [CTR-GOV-0037](../decisions/CTR-GOV-0037.md)). **M ≤ 3** for
that combination at that set, so M = 2 at most (PQZH builds M = 1, 2, 4): 16,741,272 plain, 16,747,416 commit-reveal. Paid by an
EOA, M = 4 fits in both forms (16,575,384; 16,587,672); every other row fits
(`test_pqzhN2048FitsBothPaths` asserts exactly this).

### <a id="pqz-key-classes"></a>9.6 PQZ key classes (three-key model)

Status: **BUILT** (owner rulings of 2026-11-13; spec [2026-11-13-pqz-three-keys.md](../superpowers/specs/2026-11-13-pqz-three-keys.md)):
`pqz-core` (the leg seed, the sealed opening and the holder check in `pqz-ffi` `opening.rs`; `R_TXS` / `R_TXS0` in both cores
and all four verifiers; `PQZL_SPLIT_ID` in `pqz-stmt` and `pqz-offchain`) and the contracts and factory (forge
`test/pqz/PqzThreeKeys.t.sol`, `PqzThreeKeysGas.t.sol`, `test/pqz/invariant/PqzMarkInvariants.t.sol`); each rule below
carries its own tag (status corrected by the core L0 review, 2026-12-02; it said "nothing built").
**UNAUDITED.** Scope: EVM; no other family has an `OFFCHAIN` PQZ token, and a family that gets one takes the same rules in its
own build. The problem it closes: on an `OFFCHAIN` token a false verdict can plant a crafted credit, and a holder that decrypts
it with its PQZ secret answers one question about that key by its next debit (T27's key recovery); with one registry key per
holder this exposed the key across every token.

<a id="CTR-PQZ-0037"></a>**CTR-PQZ-0037** — **Three key classes; a token's class is fixed at creation; the opening machinery is keyed
on `pqzOpening`** (owner 2026-11-13; spec K3-0001, K3-0001b). BUILT (`PqzThreeKeys.t.sol` config and read rows).

| Class (name in ids) | Token | Key | Credit evidence | Rollover |
|---|---|---|---|---|
| `registry` | `PRECOMPILE` | the registry PQZ key, unchanged ([CTR-UA-0016](accounts.md#CTR-UA-0016), [CTR-UA-0042](accounts.md#CTR-UA-0042)) | the on-chain proof | public ([CTR-PQZ-0008](#CTR-PQZ-0008)) |
| `offchain-shared` | `OFFCHAIN`, `pqzOwnKey = false` | one second PQZ key per holder per chain, common to all such tokens, never the registry key | a sealed opening on every credit ([CTR-PQZ-0040](#CTR-PQZ-0040)); the holder re-encrypts and compares, never decrypts a credit with `s` | holder-signed, with skip marks ([CTR-PQZ-0041](#CTR-PQZ-0041)) |
| `offchain-token`, opening off | `OFFCHAIN`, `pqzOwnKey = true`, `pqzOpening = false` | one PQZ key per `(holder, token)` | none: as an `OFFCHAIN` token before | public |
| `offchain-token`, opening on | `OFFCHAIN`, `pqzOwnKey = true`, `pqzOpening = true` | one PQZ key per `(holder, token)` | a sealed opening on every credit, as `offchain-shared` | holder-signed, with skip marks |

- **Config.** `IFactoryToken.ConfidentialConfig` gains `bool pqzOwnKey` and `bool pqzOpening` after `verifierFeeMax`, both
  immutable, written by `init` only and shown by `pqzVerifyConfig()`; the `TokenConfig` encoding moves for every kind. Valid:
  `PRECOMPILE` with both `false`; `OFFCHAIN` with `pqzOwnKey = false` and `pqzOpening = true` (`offchain-shared` always has the
  opening); `OFFCHAIN` with `pqzOwnKey = true` and `pqzOpening` either way. Anything else reverts `PqzVerifyConfigInvalid()`; a
  non-PQZ kind refuses either set (`ConfigFieldForOtherKind(4)`). No `OFFCHAIN` token on the registry key can be created any
  more; that path moves to `legacy/`. `init` sets `proofSystemId = PqzSet.PQZL_SPLIT_ID` with the opening on and `PQZL_ID` with
  it off ([CTR-PQZ-0038](#CTR-PQZ-0038)).
- **Opening token** = a token with `pqzOpening = true`: every `offchain-shared` token and an `offchain-token` created with it.
  On every opening token and on no other: split randomness and `PQZL_SPLIT_ID` ([CTR-PQZ-0038](#CTR-PQZ-0038)), op 7 unsupported
  ([CTR-PQZ-0039](#CTR-PQZ-0039)), the sealed openings and the deterministic auditor opening ([CTR-PQZ-0040](#CTR-PQZ-0040)), the
  opening KEM key in the holder's scoped record ([CTR-UA-0043](accounts.md#CTR-UA-0043)), the holder check
  ([CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051)), the signed rollover with skip marks ([CTR-PQZ-0041](#CTR-PQZ-0041)),
  the single disclosure kind ([CTR-PQZ-0014](#CTR-PQZ-0014)'s Change), `ownTag` over `u_f` and the `memoHash` that covers the
  openings ([CTR-PQZ-0034](#CTR-PQZ-0034)'s Change). The token reads one flag; the key class only selects the scope of the key
  record. An `offchain-token` with the opening differs from `offchain-shared` only in this: the key and the opening KEM key are
  per `(holder, token)`; an `msig` may hold the record; the auditor's key is not checked at `init`.
- **What each class guarantees.** `registry`: unchanged (provability does not depend on `s`). `offchain-shared`: no
  decryption oracle **if the wallet follows the holder check**, which the contract cannot enforce. `offchain-token` with the
  opening: as `offchain-shared`, and a wallet that breaks the check exposes that token's key only. `offchain-token` without the
  opening: none against that token's verifier: a dishonest or compromised verifier recovers the holder's key **of that token**
  from the holder's public reactions, and every chain observer learns it; the loss is the confidentiality of that holder's
  amounts in that token, nothing else. A holder accepts this per token by registering the key; the token's auditor, once named,
  has no such choice and its key of that token is exposed the same way ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)'s Change).
  Funds: unchanged in every class (every debit needs `PqzAuth`, [CTR-PQZ-0012](#CTR-PQZ-0012)); T27's maximum loss is unchanged.
- **Interim and roll-out.** No interim factory refusal (owner 2026-11-13). No migration: every chain is test-only; existing
  `OFFCHAIN` test tokens on the registry key are abandoned at the next chain reset, and finding T-01 stays open on them until
  then.
- **Open question (XPQZ2-5, core-l0 X-PQZ-2, recorded 2026-12-05; not settled).** An `msig` operator's held PQZ seed of an
  opening `offchain-token` record: is it drawn and released only by the ua-rs facade path (`facade/pqz.rs` `install` /
  `held`), with no holder check, or can `wallet::reconstruct_pqz_seed` serve it? Settled by naming where that seed is
  drawn and which path may release it, then a test that the other path refuses it.
  **Answer, SPECIFIED (owner 2026-12-23: an `msig` holder of an opening token is supported before the freeze); built in `ua-rs`,
  UNAUDITED ([CLI-SGN-0051](../clients/signers-clientkeys.md#pqz-opening-debits)), the SDK's part and the bindings not:**
  [2026-12-23-pqz-msig-opening-keys.md](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md). The seed is drawn in
  the operator's wallet store and serves a held handle with the holder check; the registry-class facade refuses it
  ([MOK-0001](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0001),
  [MOK-0003](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0003)); a rebuild from shares installs it
  only with its opening key checked ([MOK-0005](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0005)).
  No wallet puts the group's own value under a key version without an admitted handle and a stored proof, and a
  shield only under the latest version (MOK-0003).

<a id="CTR-PQZ-0038"></a>**CTR-PQZ-0038** — **Split randomness and `PQZL_SPLIT_ID` on opening tokens; the existing ids move in the same
build** (owner 2026-11-13; spec K3-0004, K3-0004b). BUILT (`pqz-core`: `pqzl/rust/src/rel.rs`, `pqzl/src/pqz_rel.c`, `pqz-stmt`
`SPLIT_FORMS`, tests `pqzl/rust/tests/split.rs`, vectors `proof_pqzl_split.json`; contracts: `PqzThreeKeys.t.sol` opening rows).
- **Op 1 on an opening token.** `(r_f, e1_f, e2_f)` from `seed_enc` ([CTR-PQZ-0019](#CTR-PQZ-0019)) give `u_f`, `v_f`; `seed_leg`
  (CTR-PQZ-0019's Change) gives `r, e1`, then `e2_t`, then `e2_a`, hence `u`, `v_t`, `[v_a]`; `v_f` shares `(r, e1)` with no leg
  ([CTR-PQZ-0004](#CTR-PQZ-0004)'s split fallback).
- **Relation `R_TXS`** (auditor on; `R_TXS0` without row 5, `pk_a`, `v_a`, `e2_a`). Witness, in the prover's byte order
  ([§8.1](#serialization) "Prover API"): `s_f, e_f, r, e1, r_f, e1_f, e2_t, e2_f, [e2_a], d, d′`; `M`, `c`, `e_T` derived by the
  prover. Mod `q` unless marked:

  | # | Relation | Randomness |
  |---|---|---|
  | 1 | `pk_f = A·s_f + e_f` | |
  | 2 | `u = Aᵀ·r + e1` | the leg's `(r, e1)` |
  | 2′ | `u_f = Aᵀ·r_f + e1_f` | the sender's own `(r_f, e1_f)` |
  | 3 | `v_t[i] = (pk_tᵀ r)[i] + e2_t[i] + Δ·d_i` | `(r, e1)` |
  | 4 | `v_f[i] = (pk_fᵀ r_f)[i] + e2_f[i] + Δ·d′_i` (replaces `R_TX`'s row 4, which used `r`) | `(r_f, e1_f)` |
  | 5 | `v_a[i] = (pk_aᵀ r)[i] + e2_a[i] + Δ·d_i` (auditor on) | `(r, e1)` |
  | 6, 7 | as `R_TX` ([§7.4](#transfer)) | |
  | norms | `R_TX`'s, plus two exact-ℓ2 blocks `‖r_f‖ ≤ β_s`, `‖e1_f‖ ≤ β_e` (the set's bounds) | |

  The norms on `r_f`, `e1_f` keep `B_FRESH` for the sender's own new balance. Two randomness groups (group 0 `(r, e1)`, group 1
  `(r_f, e1_f)`; `pqzl/rust/src/rel.rs` `Shape::split`, `build_debit`), ABDLOP code `0x41` (`R_TXS`) / `0xc1` (`R_TXS0`)
  ([§5](#transcript)). PQZL only: PQZH has no split form.
- **Statement.** The 640-byte header unchanged (word 19 `memoHash` per [CTR-PQZ-0034](#CTR-PQZ-0034)'s Change); body
  `pk_f ‖ pk_t ‖ [pk_a] ‖ T ‖ out` with `out = u ‖ v_t ‖ v_f ‖ [v_a] ‖ u_f` (`u_f` appended, earlier offsets unchanged). Calldata:
  `PqzTransferArgs` gains `bytes uFrom` beside `u`, `vTo`, `vFrom`, `vAuditor` (opening on: exactly `PqzCt.PK` bytes, canonical
  lanes, not zero, `ZeroU` applies; opening off: empty, else `BadPayload`); node JSON `u_from`. Size = today's + `PqzCt.PK`:
  99,456 / 111,744 / 124,032 / 136,320 B with the auditor, 82,944 / 93,184 / 103,424 / 113,664 B without (`n2048-kmax1024` /
  `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536`).
- **Ids.** A new id per set, `PqzSet.PQZL_SPLIT_ID = keccak256(set.toml pqzl_split_id)`, label
  `scaas/pqz/lnp22/mlwe-d64k<k>-q<log2q>l4/split-v1` (controller naming, owner may override; `split-v2` since 2026-12-02,
  `split-v1` retired, §8.1). Under it `pqz-stmt` accepts
  `R_TXS`, `R_BURN` / refresh and `R_DS`, and refuses `R_TX`, `R_TXM`, `R_REG` and `R_DR`; `PQZL_ID` refuses `R_TXS`. The proof
  must fit `MAX_PROOF` (98,304 B) and statement + proof `MAX_INPUT` (524,288 B), measured at the four sets. **The existing ids move
  too** (owner 2026-11-13): T-36 (the disclosure `kind` low byte tied to the form) is in the shared statement codec (the decoder,
  `pqz-stmt` `parse`, and `pqz_kat.py`; every production entry decodes with it first: `verify_input`, `verify_offchain`, the
  plugin; the cores' `parse_disc`, Rust and C, and both specialised verifiers only hash the byte, so a caller of
  `pqzl::verify_fast` alone does not get the tie: the same three-value check moves into `parse_disc` at the next id move,
  Fable P3-5), so `PQZL_ID`
  takes its next label (`…/v6`, controller naming); T-35 (one-byte role tags between Merkle nodes and transcript absorbs in PQZH's
  Ligero code) moves `PQZH_ID` at every set that has PQZH. Retired labels join `gen_set.py`'s `RETIRED`. Tokens without the
  opening run on the new `PQZL_ID`, and the precompile is rebuilt for it.
- **Roll-out of ids** (owner 2026-11-13): until mainnet 22777 a `proofSystemId` is switched by chain reset only; no token,
  registry or precompile serves an old and a new id side by side, and no migration path is built.
- Burn, refresh, unshield, unwrap: unchanged statements under the new id; fresh randomness, no opening. Shield unchanged. Every
  op 1 leg carries an opening, the migration to oneself ([CTR-PQZ-0031](#CTR-PQZ-0031)) included.

<a id="CTR-PQZ-0039"></a>**CTR-PQZ-0039** — **Op 7 is unsupported on an opening token at first** (owner 2026-11-13; spec K3-0005).
BUILT (`PqzThreeKeys.t.sol` `test_op7_unsupportedWithOpening`). `mtxConfidentialTransfer` (multi) on an opening token reverts `OpUnsupported()`, so there are no decoys on shared-key
tokens. A group's seed goes to each of its recipients, so legs sharing a group would read each other's amounts and tell decoys
from payments. The later form is one group per leg (each with its auditor copy), `M` extra `u` and a second new relation; not in
this build. Tokens without the opening keep op 7.

**Change (owner 2026-12-22; the token's entry BUILT on the kinds 12 and 13, `test/as/confidential/PqzTax.t.sol`, UNAUDITED; the layers above it SPECIFIED).** Op 7 stays unsupported on an opening token; the taxed
confidential payment `R_TX_TAX` is offered there with several randomness groups in one relation, one seed per group,
grouped by trust ([decisions](../decisions/CTR-PQZ-0039.md), [CTR-PQZ-0056](../decisions/CTR-PQZ-0056.md)).

<a id="CTR-PQZ-0040"></a>**CTR-PQZ-0040** — **The sealed opening** (owner 2026-11-13; spec K3-0006). BUILT (`pqz-ffi` `opening.rs`,
`ffi/tests/opening.rs`, `opening.json`; the contracts check the lengths and keep the openings in the op blob: `PqzThreeKeys.t.sol`
opening rows). One opening per reader
of the leg seed: the recipient (`O_t`) and, when `v_a` exists, the auditor (`O_a`). Explicit parameters in `PqzTransferArgs`
(empty with the opening off, else `BadPayload`):

```text
struct PqzOpening { bytes mlkemCt; bytes32 x25519Eph; bytes sealedSeed; }
PqzOpening openingTo;        // to toUA's opening KEM key
PqzOpening openingAuditor;   // to auditorUA's; empty when auditorOn = 0
```

`PqzTransferArgs` field order: `…, bytes vAuditor, bytes uFrom, bytes sealedMemo, PqzOpening openingTo, PqzOpening
openingAuditor` (`uFrom` the sender's `u_f`, [CTR-PQZ-0038](#CTR-PQZ-0038)); an empty opening has every field empty or 0. Its typed
form adds `PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)`, so its typehash and those of the signed single
transfers move for every class.

- **Deterministic from `seed_leg`**: `coins = SHAKE256("SCAAS-PQZ-OPEN-COINS-V1" ‖ seed_leg ‖ u8(role) ‖ keccak256(kemPk))[0..64)`,
  `role` 0 recipient, 1 auditor, `kemPk` the reader's 1,601-byte opening KEM key from its scoped record of the token's scope at
  the key version the leg is encrypted to; `m = coins[0..32)` is the ML-KEM-1024 encapsulation randomness, `e = coins[32..64)` the
  X25519 ephemeral secret; `ss` by the combiner of [CTR-UA-0032](accounts.md#CTR-UA-0032) (`SHA3-256(ss_M ‖ ss_X ‖ E ‖ pk_X ‖
  "scaas.kem.1")`). Each reader recomputes the other's opening byte for byte; no release build takes caller-supplied coins.
- `mlkemCt` 1,568 B, `x25519Eph` 32 B, `sealedSeed` 48 B = `AES-256-GCM(kek, nonce = 0^96, seed_leg, aad)`,
  `kek = HKDF-SHA256(ikm = ss, salt = ∅, info = "PQZ/opening/kek/v1")`, `aad = chainUid ‖ token(20) ‖ ua ‖ be8(keyVersion) ‖
  keccak256(P(u) ‖ P(v))` with the reader's `ua`, `keyVersion` and `v`. `fromUA` and `sendCounter` are not bound (no state path
  leads from a pending slot to them). The label `"PQZ/opening/kek/v1"` is used nowhere else, and no protocol outputs `ss` or a
  `kek`.
- **Contract checks**, nothing cryptographic: the lengths (1,568 / 48). No KEM lookup and no `kemVersion`: a recipient that
  rotates its scoped key between proof and landing fails the statement's key check.
- **In state.** Op blob `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖ ownTag(32) ‖ kv(8·n) ‖ [origin] ‖ u8(n)`, `O = mlkemCt ‖ x25519Eph ‖ sealedSeed`
  (1,648 B); `acc` points at `(u_f, v_f)`; `rOf` reads `n` from the last byte. With the auditor 25,149 / 30,165 / 35,693 /
  41,733 B at the four sets, under the 64 KiB ceiling, with a build assert beside `DELTA_P_MAX`'s.
- **Binding.** `memoHash` covers the openings ([CTR-PQZ-0034](#CTR-PQZ-0034)'s Change); the word is in the statement and in
  `PqzAuth`, so no relayer can swap one. `sealedMemo` is unchanged.
- The verifier cannot check an opening. A wrong `O_t`, or with the auditor on a wrong `O_a`, makes the credit unspendable for an
  honest wallet: the sender's loss (the debit stands, the units stay in `totalShielded`).
- **Seal-side repeat guard** (review 3w-delta U2 point 2 and its review, owner 2026-11-15; BUILT,
  `pqz-ffi` `opening::Sealer`, UNAUDITED): one `seed_enc` seals one credit only; a second credit under it is
  `SeedReused`, since its GCM key and nonce and its PQZ randomness (`u`, `u_f`, `v_f`) would repeat. The credit is its
  fingerprint `keccak256("SCAAS-PQZ-SEAL-GUARD-V1" ‖ chainUid ‖ token ‖ P(u) ‖ party(to) ‖ [party(auditor)] ‖ P(u_f) ‖
  P(v_f))`, `party = ua ‖ be8(keyVersion) ‖ keccak256(pk) ‖ keccak256(kemPk) ‖ P(v)`: every input the build's `seed_enc`
  fixes; both openings of one credit share it. A pool step B's `seed_out` is to take the auditor's UA and both opening KEM keys' hashes too ([PQP-0064](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0064)'s Change of 2026-12-23, SPECIFIED), so a rebuild to another opening key or auditor is another seed, never `SeedReused`. A `seed_enc` whose leg expansion does not give the credit's `u` is
  `Refused` (K3-0007 step 6), as are `seal`'s own refusals. In memory and caller-owned, at most 4,096 seeds, then `Full`
  (never evicts); every error gives no opening; it keeps a SHA3-256 hash of `seed_enc` only. Caller rule: one `Sealer`
  per wallet process, for its life. Limit: one process; a restart forgets, and across processes
  [CTR-PQZ-0019](#CTR-PQZ-0019)'s fresh salt stays the guarantee: a repeat needs the same counter and the same 16 random
  salt bytes (about 2^-128 with a working RNG). No deterministic per-credit `seed_enc` (owner 2026-11-15): it is already
  per credit and randomized; without the salt a re-proof at one counter with another amount would reuse `r`, and the
  amount in `info` would make the sender remember amounts. Openings are byte-identical to `seal`'s, which the holder
  check keeps using. **In `ua-rs`** (BUILT, UNAUDITED) the process has one `Sealer`
  (`src/facade/pqz_sealer.rs`; `tests/pqz_sealer.rs` holds the crate to it), used by the send of [CLI-SGN-0051](../clients/signers-clientkeys.md#pqz-opening-debits)
  and by the PQZ pool's payouts; `clientkeys` `sealOpening` has no guard.

<a id="CTR-PQZ-0041"></a>**CTR-PQZ-0041** — **On an opening token only the holder rolls, and the holder marks bad credits** (owner
2026-11-13; spec K3-0008). BUILT (`PqzThreeKeys.t.sol` roll rows, `test/pqz/invariant/PqzMarkInvariants.t.sol`); the wallet that signs it:
`ua-rs`, for a single key and for an `msig` ([CLI-SGN-0051](../clients/signers-clientkeys.md#pqz-opening-debits), BUILT, UNAUDITED).
- `mtxRollOver(ua, keyVersion, n)` on an opening token reverts `RollOverSignedOnly()`; `mtxPrepareAcc` stays permissionless.
  Tokens without the opening: unchanged, and the signed form reverts there.
- Entry point (direct, and relayed on both paths `mtxExecute` / `uaExecute`, fee 0 allowed, in `mtxSelectors` and `_uaAllowed`):
  `mtxRollOverSigned(bytes32 ua, uint64 keyVersion, uint64 n, uint64[] skip, uint64 validUntilBlock, IUARegistry.UASig ownerSig)`.
- Typed data in the token's EIP-712 domain, signed by the UA through `requireAuthorized` (the purpose `PqzAuth` uses; an `msig`
  by its m-of-n): `PqzRollOver(bytes32 ua,uint64 keyVersion,uint64 rollSeq,uint64 rolled,uint64 n,uint64[] skip,bytes32
  entriesHash,uint64 validUntilBlock,bytes32 chainUid)`. `rollSeq` is a per-`(ua, keyVersion)` counter beside `lastDebit`, +1 per
  accepted call; `rolled` the state value signed against; `entriesHash` binds contents, not positions:
  `h(i) = keccak256(abi.encode(i, slot_i with the skip bit cleared, codehash of slot_i's blob or 0 for a TRIVIAL entry))`,
  `entriesHash = keccak256(h(rolled) ‖ … ‖ h(rolled + n − 1) ‖ h(skip_0) ‖ …)`; the contract recomputes it from state and any
  difference is `AuthRejected`. The typehash is pinned; the storage layout pin moves. A wallet reads `rollSeq` as the last
  field of `pqzAccount(ua, keyVersion)` (`AccountState.rollSeq`); a signed rollover on a token without the opening reverts
  `OpUnsupported()`, as op 7 and the `RECEIVER_X` / `AUDITOR` disclosures on an opening token do.
- `skip`: strictly ascending absolute pending indices, length `≤ ROLL_MAX`, each in `[rolled, pendingCount)` and a credit
  (`SkipRange(index)`, `SkipTrivial(index)`). Each named slot gets the **skip mark**, bit 63 of the slot's `block` field, never
  cleared. A credit's block number so has the 63 bits below the mark; the writer stores `block.number` as it is,
  with no check, because no chain's height comes near `2^63` (review row S3-01 of 2026-12-26, no defect). One accessor returns `(block, skipped)` and every reader goes through it (`_window`'s `ROLL_AGE` test, `_trivial`'s
  same-block merge test, the `pqzPending` view, every client); view `pqzSkipped(ua, keyVersion, index)`.
- `0 ≤ n ≤ ROLL_MAX`; `n = 0` with a non-empty `skip` only marks; `n = 0` without one reverts `RollOverRange(0)`; for `n > 0`
  today's rules (`AccNotPrepared`, `CapReached`, `RollTooYoung`, order). A marked slot contributes zero to `_total` and to a
  rollover on every path, un-roll and re-roll included, and counts one unit (`unitsOf(T)` stays index arithmetic). The slot, its
  blob and its ciphertext stay in state ([CTR-PQZ-0033](#CTR-PQZ-0033)). Events: `PqzSkipped(ua, keyVersion, index)` per mark
  ascending, then `PqzRolledOver` when `n > 0`; an index already marked is accepted and emits nothing (Fable P3-3). Nothing
  periodic: a cold wallet checks, marks and rolls when it next spends. `pqzPendingCt` returns a marked entry's ciphertext
  unchanged (it stays in state); a reader that rebuilds `T` applies `pqzSkipped` (a marked slot adds zero), as `_window` does.
- **`ROLL_MAX`** (decision 2026-11-14, controller under the owner's standing go; measured, `test/pqz/PqzRollSignedGas.t.sol`):
  the one code bound of the set (`set.toml` `roll_max`), now sized by the signed rollover: the largest multiple of 16 whose
  relayed full transaction, worst case `n` entries + `n` skip marks each from its own cold blob, an `mldsa65` holder or a
  2-of-2 `mldsa65` `msig` with ML-DSA through its precompile (100,006 since 2026-11-15, TODO 3zg; the table below measured at 68,006 [estimate]), stays within `0.75 · 2^24 = 12,582,912`
  regular gas on both relay paths (`mtxExecute`; `uaExecute` with an `mldsa65` fee UA; fee 7). The test asserts the fit at
  `ROLL_MAX` on all four precompile cases.

  | Set | `ROLL_MAX` (was) | costliest case at `ROLL_MAX` (`msig`, `uaExecute`) | at `ROLL_MAX + 16` | Solidity ML-DSA-65 holder (cached key, 5.81 M), `mtxExecute`: largest `n` |
  |---|---|---|---|---|
  | `n2048-kmax1024` | 80 (96) | 11,813,484 | 13,155,770 | ≥ 16 (11,942,925 at 16) |
  | `n2304-kmax4096` | 64 (80) | 11,929,549 | 13,382,678 | 10 (12,523,377; 11: 12,614,149) |
  | `n2560-kmax16384` | 48 (64) | 11,936,882 | 13,501,299 | none (12,839,303 at 1) |
  | `n2816-kmax65536` | 32 (32) | 11,809,257 | over (the public rollover alone, 48) | none |

  **Client rule.** On a chain without the ML-DSA precompile the holder's verification runs in Solidity, and `ROLL_MAX` is only
  the upper bound: the holder's client signs the largest `n` (with its marks) whose relayed transaction fits `0.75 · 2^24`,
  and where no `n ≥ 1` fits, marks only (`n = 0` rewrites no `acc` word; not measured). A Solidity-ML-DSA holder with a PQ fee UA cannot
  relay a signed rollover through `uaExecute` at any set (an `fndsa512` fee UA: 14,035,181 at `n = 1`, `n2304-kmax4096`): it
  uses `mtxExecute` or a direct call. Such a holder still advances: each debit takes a window of up to `INLINE_MAX` entries.
  No client code picks `n` today (`ua-rs` `pqz3k`, `clientkeys` build the digest); a wallet that does follows this rule.

**Cost** (measured 2026-11-14, `test/pqz/PqzThreeKeysGas.t.sol` per set; each row ONE transaction, regular | state | sum;
op 1 and the refresh relayed with fee 7 on `uaExecute`, the costlier path, proof bytes of the set's vectors, ML-DSA-65 at
68,006 [estimate], before the calibrated 100,000 of 2026-11-15 (TODO 3zg: +32,000 per ML-DSA-65 verification); a record's `R_REG` check at the set's provisional op 3 row; UNAUDITED):

| Set | op 1, opening token, auditor off | op 1, opening token, auditor on | op 1, `offchain-token` without the opening, auditor on | refresh, opening token | `setPqzScopedKey` with `openKem` | `storePqzScopedPop` |
|---|---|---|---|---|---|---|
| `n2048-kmax1024` | 6.24 M \| 36.88 M \| 43.12 M | 6.51 M \| 39.54 M \| 46.05 M | 4.42 M \| 18.05 M \| 22.47 M | 4.31 M \| 17.40 M \| 21.71 M | 1.48 M \| 28.28 M \| 29.76 M | 5.34 M \| 43.79 M \| 49.13 M |
| `n2304-kmax4096` | 6.99 M \| 44.54 M \| 51.54 M | 7.12 M \| 47.22 M \| 54.34 M | 4.80 M \| 21.91 M \| 26.71 M | 4.69 M \| 21.23 M \| 25.92 M | 1.62 M \| 31.41 M \| 33.03 M | 5.48 M \| 47.15 M \| 52.63 M |
| `n2560-kmax16384` | 7.59 M \| 52.99 M \| **60.58 M** | 7.73 M \| 55.68 M \| **63.40 M** | 5.17 M \| 26.15 M \| 31.33 M | 5.06 M \| 25.46 M \| 30.52 M | 1.75 M \| 34.55 M \| 36.29 M | 5.62 M \| 50.46 M \| 56.08 M |
| `n2816-kmax65536` | 8.27 M \| 62.22 M \| **70.49 M** | 8.40 M \| 64.92 M \| **73.32 M** | 5.59 M \| 30.79 M \| 36.38 M | 5.48 M \| 30.07 M \| 35.55 M | 1.88 M \| 37.68 M \| 39.56 M | 5.81 M \| 55.25 M \| **61.06 M** |

Class 2 and class 3 with the opening cost the same bytes. Regular gas stays under 2^24 everywhere. **Inclusion requirement**
(EIP-8037: a transaction fits only if regular + state ≤ the block gas limit; the budget reference is a 60 M Ethereum-like block):
at `n2304-kmax4096` and `n2048-kmax1024` every row fits 60 M; an **opening token at `n2560-kmax16384` needs a chain whose block
gas limit is at least 63.40 M** (op 1 with the auditor, 63,402,676); **at `n2816-kmax65536` an opening token needs at least
73.32 M** (op 1 with the auditor, 73,319,716), and **every scoped key record (class 2 or 3, opening or not) needs at least
61.06 M** for its stored `R_REG` proof (`storePqzScopedPop` 61,057,539). Owner ruling 2026-11-14 (recorded in
[decisions.md](../decisions/CTR-PQZ-0037.md)): `n2560-kmax16384` and `n2816-kmax65536` are only for customer chains with larger blocks; no factory refusal, no design change. The node refuses by name what the connected chain cannot include
([NODE-JOB-0028](../node/job-api.md#NODE-JOB-0028) `TX_EXCEEDS_CHAIN_LIMIT`). The signed rollover adds one UA signature check and
up to `ROLL_MAX` skip marks ([CTR-PQZ-0041](#CTR-PQZ-0041)).

**Residuals** (accepted by the owner's rulings; spec §10): an `offchain-shared` key rests on a wallet rule (a wallet that
decrypts a credit with `s` is exposed as before, on the shared key, across that chain's shared-key tokens); incoming
shared-key amounts are as private as the opening KEM key; auditor evasion needs two modified wallets (T34); a dishonest
verifier can make holders pay gas to mark junk; anyone may credit a holder with junk on any shared-key token; a wrong opening
is the sender's loss; a disclosure proves an amount, not receipt; no keeper rolls for a holder of an opening token (N pending
entries cost ⌈N / ROLL_MAX⌉ signed rollovers); a signed scoped key record can be submitted by anyone until its
`validUntilBlock`.

### <a id="auditor-replacement"></a>9.7 Replacing the auditor (bit 32 `AUDITOR`)

Status: **BUILT** (owner 2026-11-17; spec [2026-11-17-set-auditor.md](../superpowers/specs/2026-11-17-set-auditor.md));
`eb05597c8`, matrix rows `db10fdd09`. **UNAUDITED.** The bit itself (kinds, holder, revoke): [CTR-GOV-0031](../decisions/CTR-GOV-0031.md); the
classical twin, whose state machine this one follows word for word: [CTR-ZTH-0095](zether.md#CTR-ZTH-0095).

<a id="CTR-PQZ-0043"></a>**CTR-PQZ-0043** — **A holder of bit 32 replaces the auditor UA with the new auditor's signed consent,
after `max(noticePeriod(), grantDelay)`; every audited entry keeps the auditor of its epoch; the new auditor must already hold
the token's keys** (owner 2026-11-17: build `setAuditor` on one bit, any UA as holder, the delay, at once when it is 0, kind
4's setter in `NormalPqzTokenQ`, since 2026-12-25 every kind's in the linked `PqzAuditorLib` (its Change); the other mechanics are controller calls, spec §4–§10, §15). On the kinds 4, 5, 12, 13
created with bit 32:

- **Entry.** `setAuditorUA(bytes32 newAuditor, uint32 epoch, IUARegistry.UASig consent, bytes32 chainUid_)`, the same order of
  checks, delay, 7-day confirm window, expiry, cancel, refusals and events as CTR-ZTH-0095 with the UA in place of the key
  (`AuditorUAProposed`, `AuditorUASet`, `AuditorProposalCancelled`; `auditorState()` names the proposed UA and its status). The
  delay is never read from `PqzStorage.noticePeriod`, which is 0 on every `PRECOMPILE` token. Router: `mtxSetAuditorUA` over
  `UASetAuditorUA(bytes32 from,address target,bytes32 newAuditor,uint32 epoch,bytes32 chainUid,…)`, `consent` forwarded
  beside it; fee mode `NONE`, relayable at fee 0.
- **Consent and checks** at the proposal and again at the apply: `consent` is `newAuditor`'s signature over the token-domain
  digest of `AuditorConsent(address token,bytes32 auditor,uint32 epoch,bytes32 chainUid)`, checked by
  `requireAuthorized(newAuditor, PURPOSE_AUDITOR_CONSENT, d, consent)` (a purpose of its own,
  `keccak256("scaas.ua.purpose.auditor-consent.v1")` in `UAKinds`; the registry is unchanged, `requireAuthorized` takes any
  purpose), so a UA that never signs is never named and nobody can veto the apply by crediting the proposed UA; the key
  checks a transfer with the auditor on makes on the auditor (`_keyPtrV`: a key of the token's class and scope,
  [CTR-PQZ-0037](#CTR-PQZ-0037); on an opening token also the opening KEM key in that scoped record,
  [CTR-UA-0043](accounts.md#CTR-UA-0043)), so a FULL token is never left with an auditor its transfers refuse; unlike `init`, this
  holds on an `offchain-token` too, so a replacement auditor has registered its key of that token (and accepted its exposure
  there, CTR-PQZ-0037) before it can be named; where the registry has a `0x0142` verifier (`kindEnabled(0x0142)`) the new
  auditor's current key record of the token's class and scope must be `proven` (`_usable`'s rule, "proven, or nothing"), and
  on a chain without that verifier no proven check is made, so there a consenting UA holding a copy of another holder's
  public key stops that holder's audited transfers (`KeyReused`) until the next replacement (a pool step B pending under
  that auditor's epoch beyond it: step B reads the recorded epoch's auditor, and the remedy there is the recipient's rotation
  landing first, PQP-0028), the three-key model's accepted
  risk for `OFFCHAIN` keys (spec §5.2, T3; CTR-PQZ-0043's Change of 2026-11-18). `AuditorAsParty` and `KeyReused` (F-4) stay.
  A consent is not withdrawn on chain: within its epoch any holder of the bit may reuse it after a cancel or an expired
  window (owner 2026-11-18, accepted residual, [CTR-GOV-0031's Change on the consent's reuse](../decisions/CTR-GOV-0031.md)).
- **Apply.** The outgoing UA is kept as `auditorUAs[epoch]`, `auditorUA` becomes the new one, `auditorEpoch` (a `uint32` in
  slot 0's free bytes) grows by one. The auditor's own PQZ key versions (CTR-PQZ-0031) are a separate counter: the op blob's
  `kv` tail keeps recording the auditor's version ([CTR-PQZ-0034](#CTR-PQZ-0034)).
- **Per entry.** Op 1 and op 7 with `auditorOn = 1`, at an epoch other than 0, write `entryAuditorEpoch[entryRef]`;
  `auditorUAOf(entryRef)` returns the entry's auditor. An old entry's auditor key is `(auditorUAOf(entryRef), kv_a)`.
- **Disclosure and readers.** On a token without the opening the `AUDITOR` kind ([CTR-PQZ-0014](#CTR-PQZ-0014)) checks against
  `auditorUAOf(entryRef)` (the leg's owner), `keyVersion` as today. On an opening token the one kind is `SENDER_S`, which names
  no auditor; each `O_a` stays sealed to the opening KEM key of its epoch's auditor. The sender's recovery rebuilds `v_a` with
  the entry's auditor key, passed in by its caller (no `pqz-core` change). An auditor's reader (`ua-rs` `auditRead`,
  `proveDisclose AUDITOR`) resolves each entry's auditor and refuses an entry of another epoch before it applies its secret
  ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).

No relation, statement or `proofSystemId` changes: the transfer statement already takes `pk_a` from the current auditor at
execution. The setter decrypts nothing and reacts to no ciphertext. Threat and residual: as CTR-ZTH-0095 (spec §11).

### <a id="fndsa-multi"></a>9.8 Precompile `FNDSA_MULTI` and its core (`fndsa512-multi`)

**Status: BUILT on branch `fndsa-multi-build` (not merged), `UNAUDITED`, the cap of 1,024 signers included
([below](#fndsa-multi-1024)), with two exceptions:** CI's arm64 job, the plugin suite at the other three sets on CI
and one longer fuzz run are pending ([CTR-PQZ-0055](#CTR-PQZ-0055), its last item; the full gate passed at the four
sets); and the registry kind itself (L2: the contract, the bitmap,
the threshold) is not built. The member list's library is built, linked into no contract ([CTR-UA-0077](../decisions/CTR-UA-0077.md)).
Ruling: [CTR-UA-0076](../decisions/CTR-UA-0076.md). These rules moved here from "the spec",
[2026-12-13-fndsa-multi-l01](../superpowers/specs/2026-12-13-fndsa-multi-l01.md), on 2026-12-14; the spec keeps the
fact about `HashToPoint` (its §0), the tests the plan holds (§8), the controller calls (§9) and the owner items (§10),
and "spec §n" below points there. This is not PQZ and not a confidential token: it is a signature check for a UA
group kind, and it sits here because the plugin's precompiles and their prices are this section's rules
([CTR-PQZ-0010](#CTR-PQZ-0010), [CTR-PQZ-0011](#CTR-PQZ-0011)). It is set-independent.

**What it is.** L0: one aggregate proof that N Falcon-512 signatures exist, with its prover and verifier
(`pqz-core/fndsa-multi`), from Aerie (ePrint 2026/2501) adapted to the registry's round-3 Falcon. L1: the precompile
`FNDSA_MULTI` of the plugin `Nethermind.Pqz`, its `pqz-ffi` export and its gas. `HashToPoint` is outside the proved
relation: the verifier computes each target itself from public inputs (spec §0), so the adaptation touches neither
the relation nor the wire grammar.

**Tags.** [pin] = read in Aerie at `49b6c212c209286c536196f53618823ffdf0e899`, paths relative to that repository;
[repo] = read in this repository; [functional] = measured by the spike under load, an indication and not a
calibration; [derived] = computed by a committed test; [estimate]; [inference].

#### <a id="fndsa-multi-1024"></a>The cap of 1,024 signers (owner 2026-12-15; BUILT)

Owner 2026-12-15: the cap of a proof rose from 512 to 1,024 signers (`k` ≤ 10) before this branch merges. It is built
(the plan's Tasks 18 to 23, 2026-12-15 and 2026-12-16), and each figure it moved stands in its rule below, old → new:
`count` and the key list (CTR-PQZ-0045, CTR-PQZ-0052), `k` and `MAX_BODY` (CTR-PQZ-0047), `FNDSA_MULTI_MAX_INPUT`, the
peak memory and the setups (CTR-PQZ-0051), `hi(count)` (CTR-PQZ-0052), the eight rows and their stops (CTR-PQZ-0053), the
vectors and the corpus (CTR-PQZ-0054), and the build record. The revision table that held them while the code held 512
is gone (Task 25). Nothing else in a rule changed: no transcript, relation, frame, identifier or `proofSystemId`
moved, so no proof made at `k` ≤ 9 changed. Nothing in the source stands against it [pin]: `count` is 16 bits on the
wire here and the frame's record count is `LE64`; Aerie admits every `N ≤ 2^16` and states its 128 bits for every
padded batch from 8 to `2^16` at Falcon-512 (`specs/falcon.md` §2.1, `:1339-1340`, `:1419-1420`); the catalog check of
every setup already covers every challenge family of the two installed catalogs: 12 combinations of ring dimension and
weights, nine of them outside Akita's production ladder and checked by the exact-integer patch
([CTR-PQZ-0051](#CTR-PQZ-0051)), three on the ladder and checked against its table of integers, among them (128, 31,
0), which `k` = 10 uses, and (256, 23, 0) (`akita-challenges` `config.rs`); the bound `δ` of
[CTR-PQZ-0046](#CTR-PQZ-0046) does not hold `N`.

What L2 gets from it, and the list of member keys it reads them from, are in the spec's §7 and in
[CTR-UA-0077](../decisions/CTR-UA-0077.md).

#### L0: the statement and the adaptation

<a id="CTR-PQZ-0045"></a>**CTR-PQZ-0045 — The statement (BUILT; UNAUDITED).** Public inputs: one 32-byte message
`m`, an ordered list of N keys `pk_i`, 1 ≤ N ≤ 1,024 (was 512 before the cap of 2026-12-15), and N salts `r_i` (40 B each) carried with the proof. `pk_i` is
the registry's `fndsa512` key, 897 B, `0x09 ‖ h_i` (512 × 14 bits, each `< q`). Record `i` is `(pk_i, m)`: L0 has the
statement L1 checks and no message per record (in Aerie's record digest every record carries the same `m`). A hashed
target takes 72 B and a hashed key 897 B, so the signature hash and the key hash never take the same input. The proof
shows knowledge, for every `i`, of integer polynomials `(s1_i, s2_i)` with:

1. `s1_i + h_i·s2_i = c_i` in `Z_q[X]/(X^512 + 1)`, `q = 12289`, `c_i = HashToPoint(r_i ‖ m)` by SHAKE256, 16-bit
   big-endian draws, kept below `61445`, reduced mod `q` (as `Falcon._hashToPoint` [repo]);
2. `‖s1_i‖² + ‖s2_i‖² ≤ 34,034,726`;
3. `s2_i` has a canonical compressed encoding of at most 625 B, the body of the 666-byte padded signature.

That is: for each record, a 666-byte signature `0x39 ‖ r_i ‖ comp(s2_i)` exists that `Falcon.verify(9, pk_i, m, ·)`
of `FnDsa.sol` accepts. **This equivalence is a required property, tested in both directions** (spec §8): every signature
`FnDsa.sol` and `falcon-rs` accept is a witness the prover takes, and every one they refuse the prover refuses. It is
not zero knowledge, and none is claimed [pin]. Signatures never reach the verifier.

**Where each input of the kind is bound.**

| Input | Bound by | How |
|---|---|---|
| The message | the proof | `m` enters every record of the digest and every target `c_i` |
| The signers' keys | the proof | each `pk_i` in full is a verifier input: `h_i` enters the ring equation, `hpk_i` the record digest. A commitment alone is not enough: the verifier needs `h_i` |
| Their order and count | the proof | the digest is over the ordered records and `LE64(N)` |
| The signer bitmap | L2, not the proof | the contract derives the ordered key list from its member list and the bitmap; one bitmap gives one list (ascending member index) |
| The threshold | L2, not the proof | the contract compares the bitmap's weight with it |

L0 and L1 do not require the keys to be distinct, and the proof accepts a repeated record. L2 does, by two rules: its
bitmap gives distinct member indexes, and its member list holds a key blob at most once
([CTR-UA-0077](../decisions/CTR-UA-0077.md) item 4). The bitmap alone does not make the keys distinct.

<a id="CTR-PQZ-0046"></a>**CTR-PQZ-0046 — The round-3 adaptation (BUILT; UNAUDITED).** The adaptation is exactly these four
changes, in the Aerie patch files `0004-round3` (items 1 to 3) and `0005-round3-fixtures` (item 4). They are not the
whole difference from the pin: CTR-PQZ-0049 lists all seven patch files, and one of the other five, Akita's
`0001-integer-min-entropy`, replaces arithmetic on the path of every verifier setup.

1. **The target.** At the three framing sites of `crates/aerie-falcon-native/src/preprocess.rs` the absorbed bytes
   become `salt ‖ message`: the segments `hpk` and `0x00 0x00` are removed. Nothing else in the target changes (draw
   width, byte order, the `5q` bound, the reduction are already the registry's).
2. **The record digest keeps `hpk_i`.** It is still computed, now only as the binding of the key. Removing it would
   unbind the keys from the transcript; a mutant does it and must be caught (spec §8).
3. **Identifiers.** The transcript root becomes `aerie/falcon/r3` (upstream `aerie/falcon/v1`,
   `crates/aerie-falcon/src/lib.rs:65`) and the per-record frame magic `aerie/falcon/r3p` (upstream
   `aerie/falcon/v1p`, `crates/aerie-falcon/src/protocol/wire.rs:43`), so a proof of one framing is never a proof of
   the other. Upstream's own rule asks for it: an incompatible transcript change takes a new identifier
   (`specs/release-policy.md`). The common-salt magic is not renamed: that mode is refused (CTR-PQZ-0047).
4. **Fixtures and the oracle.** Upstream's honest fixtures and its differential oracle sign with `fn-dsa` 0.3.0, which
   frames with `hpk`. Ours come from the repository's round-3 signer, `falcon-rs` 0.4.0 feature `round3` (the one
   `ua-rs` uses), and the oracle is `falcon-rs` plus the `FnDsa.sol` rows. Upstream's tests take three kinds of
   edit, tests only (spec §10 item 8): the fixtures, the assertions on the framing itself, and the identifiers of item 3
   with the digests they move.

Not changed: the relation, the encoding rule, the norm bound, the commitments, the PIOP, the projections, the Akita
catalog, the wire grammar, the public-record digest's layout and customization strings.

**Security statement** (owner 2026-12-13, spec §9 item 11). Aerie's unforgeability theorem does not cover the registry's
signer as published. Theorem 5.11 (Definition 5.10, App. C.6, Lemma C.6) assumes FN-DSA's retry policy: every signing
attempt draws a fresh uniform salt, and a failed attempt is thrown away with its salt. The registry's round-3 signer
draws one salt and retries at the same target: `clients/ua-rs/src/falcon/soft.rs:55-71` injects one nonce,
`falcon-rs` 0.3.1 `src/falcon.rs:561-567` restores the same hash state on an encoding retry, and `src/sign.rs:1150-1159`
retries the sampler on that target. This is the fixed-target signer of Falcon v1.2, for which Fouque et al.
(ePrint 2024/1769) give no proof. The single-signature kind `fndsa512` rests on the same signer today; the aggregate
does not add this. The key left out of the hash is not the gap: App. C.6 writes the hash input as an abstract
`Frame(pk, r, m)`, and key-prefixing is a premise only of the common-salt theorem (App. C.7), a mode refused here.

**The claim made:** forging an aggregate is as hard as forging one `fndsa512` signature under the same signer,

`Pr[aggregate forgery] ≤ Pr[EUF-CMA+ of the registry's fndsa512 signer] + ε_ext + δ`,

with `EUF-CMA+` the single-signature game of Theorem 5.11 (expected polynomial time), taken with the fixed-target
signer as Assumption C.8 does (Definition 5.10 is the aggregate game on the left),
`ε_ext` Aerie's extraction error (Theorem 5.9) and `δ ≤ (Q_S² + Q_S·Q_G)·2^-320`. `Q_S` bounds the signing
queries. `Q_G` bounds the distinct signature-hash streams exposed other than by a signing answer: hash queries,
partial ones included, the streams that verify the final list, and the targets assigned before a records digest
returns (Definition 5.10). Unforgeability of that signer is an assumption (Aerie's Assumption C.8, read
without the key prefix; no attack known), not a theorem. **The sketch below is the project's own argument: it is
not in the paper, and it is `UNAUDITED`** (the cryptography review of 2026-12-14 found no defect under the stated model,
CTR-PQZ-0055; a review is not an audit round). It re-runs App. C.6
for a signer that draws one uniform salt, unknown to the adversary before the signature is returned, and retries
the sampler at that salt's target. **Scope:** the claim covers signatures made by a signer that draws the salt
uniformly from a trusted random source and keeps it hidden until the signature returns, as the release signer of
`ua-rs` does (`clients/ua-rs/src/wallet/pqsign.rs:100-105`, `OsRng`, refused on failure); a signature that an
external device returns is under that device's own signer assumption, and the fixed-randomness entry points of the
test-only feature `vectors` are outside the claim.

1. **Model.** As Theorem 5.11: the classical random-oracle model, separate oracles for the signature hash and the
   key hash, the records digest an observed random oracle. Distinct hash inputs `r ‖ m` give independent uniform
   targets; a signature's law depends only on the key and the target. Retries are taken as independent (the ideal
   sampler of Lemma C.4); the implementation's retries read on in one seeded stream, which is an assumption here.
2. **Law of a signature.** A fresh salt gives a uniform target `y`; independent retries at `y` return coefficients
   with the conditional law `D_y` (Lemma C.4, eq. 20). The honest signer and the challenger run the same signer, so
   the challenger's presampled pairs have this same law.
3. **Simulation** (Lemma C.6 for this signer). A signing query draws a uniform salt and programs the next presampled
   target at `r ‖ m`; hash queries on other inputs take the presampled targets of the message never signed. A
   rejected attempt uses no new salt and exposes no new hash input, so every signature is one attempt and the
   attempt counts of Lemma C.6 are `N_I = N_E = Q_S`: the factors `1/ā` of eq. 8 and the lemma's third event (a
   rejected attempt's input exposed later) do not arise. Figure 6 draws two salt populations independently, and
   both are charged, as the lemma charges them: two of the `Q_S` external preparation salts collide (`badsig`), at
   most `Q_S²·2^-321`; two of the `Q_S` internal simulation salts collide, at most `Q_S²·2^-321`; an internal salt
   falls on an input exposed earlier other than by a signing answer (`badprog`; a collision with an earlier
   signing salt is the second event), at most `Q_S·Q_G·2^-320`. Their sum is the `δ` above.
4. **Extraction.** Unchanged: Theorem 5.9 with Lemmas C.5 and C.7. Neither needs uniform targets nor the key
   inside the hash; `hpk_i` in the records digest binds the keys (adaptation item 2).
5. **Conversion.** Unchanged: with one honest key and a 40-byte salt, `r ‖ m` fixes the message, so a fresh record
   under that key has a presampled target of the unsigned message, and its extracted preimage is a forgery against
   the challenger. A target shared by two keys helps an adversary only on keys it chose itself.

#### L0: proof format, parameters, prover

<a id="CTR-PQZ-0047"></a>**CTR-PQZ-0047 — Proof format and size (BUILT; UNAUDITED).** The proof is Aerie's per-record frame
[pin: `specs/falcon.md`, its sections 10.2 to 10.4]: the 16-byte magic of CTR-PQZ-0046, `LE16` wire version 1, the degree byte `9`,
the record count, the N salts, then the proof body. One opaque crypto object; its inner grammar is Aerie's and is not
restated here.

- **Refused:** the common-salt frame (it needs a signer that signs at a target the aggregator chose, with no known
  reduction [pin: `README.md` "Signers"]), the degree byte `10`, upstream's magics, a record count that differs from
  the statement's, trailing bytes.
- **Padding.** Aerie pads N to `2^k` rows, `k = max(3, ⌈log2 N⌉)`; here `k` is 3 to 10 (was 3 to 9).
- **Size.** Measured frames [functional], salts included: 63,337 / 66,239 / 73,095 / 83,653 B at N = 64 / 128 / 256 /
  512, so 60,777 to 63,173 B without the salts; an honest body at N = 1,024 is 63,307 B [derived, Task 18].
  **Bound:** `len(proof) ≤ 27 + 40·N + MAX_BODY`, `MAX_BODY = 68,604` (was 68,438, the largest at `k` = 9, before the
  cap of 1,024) [derived: `pqz-core/fndsa-multi/tests/max_body.rs`]. The body holds a variable-length Rice section, so
  the maximum comes from the wire grammar: the commitments 512 B, the fixed PIOP parts 3,392 B, the Rice section at its
  cap 1,471 B, every work nonce at its widest 124 B, the `LE64` length 8 B and Akita's schedule bound for the selected
  row 63,097 B; the largest is at `k = 10`, the same figure at N = 513 and at N = 1,024 (65,491 B at `k = 3`). One figure
  holds for every `k`. It replaced the estimate 65,536 before any vector was made.

<a id="CTR-PQZ-0048"></a>**CTR-PQZ-0048 — Parameters and their source (BUILT; UNAUDITED).** No parameter is ours. The core
runs Aerie's Falcon-512 parameter set at the pin, unchanged: challenge field `F_{p²}`, `p = 2^64 − 59`; the Akita catalog
of Akita `e023b6a46143f7b23199ccecb2684192baf7b640` under its `dev-protocol` feature; 128-bit knowledge soundness in
the classical random-oracle model for every admitted padded batch (`specs/falcon.md` §2.1 and §6.4,
`specs/falcon-ledger.md`). One check over these parameters is computed another way with the same result on them:
the min-entropy check of the nine challenge families of Aerie's catalog that are outside Akita's production ladder, in exact integers (Akita patch
`0001-integer-min-entropy`, CTR-PQZ-0049, CTR-PQZ-0051). No parameter, sampler or bound moves. What the source itself
says is missing [pin]:

- It is a research release: "Neither parameter set has passed the production acceptance criteria" (`README.md`,
  `specs/release-policy.md`). The open obligations are `specs/falcon.md` §12.2: acceptance evidence, the conditional
  extraction and the concrete MSIS, setup and sampler assumptions, an unpublished formalization, the release decision.
- **No quantum random-oracle claim** (`specs/falcon.md:1357`, `specs/falcon-pcs-extraction.md:247`).
- It keeps Falcon-512's level and not more; a Falcon-1024 proof is argued at 128 bits too.
- Its unforgeability theorem assumes a signer that draws a fresh salt on every retry; the registry's signer does not.
  The claim made here and its argument, the project's own and `UNAUDITED`, are in CTR-PQZ-0046.

So the code is built and gated on test chains under these parameters, and it stays `UNAUDITED`. Using it where value
is at stake needs the mainnet bar of [CTR-UA-0076](../decisions/CTR-UA-0076.md): the owner's acceptance of the list above, an AI
audit round covering the code at its commit, and the three dependencies of CTR-PQZ-0049's lock item named in it.

<a id="CTR-PQZ-0049"></a>**CTR-PQZ-0049 — Vendoring (BUILT).** By the rules of [vendor/README.md](../../vendor/README.md),
with the existing `scripts/vendor.sh` and no new tool:

- `vendor/aerie-49b6c21/` (git, MIT or Apache-2.0) and `vendor/akita-e023b6a/` (git, Apache-2.0 or MIT), each with
  its commit, sha256 and tree pin in `scripts/vendor.sh` and a `<name>.VENDORED.md`. Group `core`: `pqz-ffi` names
  the crates by path, and cargo refuses a missing path even behind a feature that is off.
- **Our changes are patch files,** five in `vendor/aerie-49b6c21.local/` and two in `vendor/akita-e023b6a.local/`.
  These seven are every difference from the two pins. `install` applies them in file order as recorded steps, as
  it already does for `falcon-rs-0.4.0`; the tree pin is of the patched tree, and `VENDORED.md` also records the
  pristine tree id. Each patch keeps the upstream licence notice. Nothing is edited in place.

  | Patch | What it changes | Reaches | Rests on |
  |---|---|---|---|
  | Aerie `0001-join-akita` | the workspace's `akita-*` entries point at the vendored Akita; the lock loses their git source lines; no version moves | the build graph | this rule (the join, below) |
  | Aerie `0002-lock-arch-pos-0030` | the lock moves [ARCH-POS-0030](../decisions/ARCH-POS-0030.md) takes at once, each a row of `aerie-49b6c21.VENDORED.md` | the lock | ARCH-POS-0030; this rule (the lock item, below) |
  | Aerie `0003-audit-vendored-akita` | upstream's catalog audit test also accepts the vendored Akita, by a pin check; any other tree fails by name | one upstream test; no library code | owner 2026-12-14, spec §10 item 7 |
  | Aerie `0004-round3` | the target framing at three sites, the two identifiers, the metrics clock behind a type that is a zero clock on wasm32 | `prove` and `verify` | CTR-PQZ-0046 items 1 to 3 (owner 2026-12-12); CTR-PQZ-0050 |
  | Aerie `0005-round3-fixtures` | upstream's tests on the round-3 tree: fixtures, framing assertions, identifiers and the digests they move, each old → new in `runs/2026-12-14-fndsa-multi-t5-pins.txt`; `falcon-rs` round-3 as a workspace path dependency of the tests | tests, and the fixture source behind the feature `honest-vectors`; no library code of `prove` or `verify` | CTR-PQZ-0046 item 4; owner 2026-12-14, spec §10 item 8 |
  | Akita `0001-integer-min-entropy` | the min-entropy check of a fold-challenge family in exact integers instead of `f64` with libm `log2` | **every verifier and prover setup** (the validation of Aerie's compiled-in catalog) | owner 2026-12-14, spec §10 item 6; CTR-PQZ-0051 |
  | Akita `0002-wasm32` | one constant made 64-bit so the crates compile for a 32-bit target (`crates/akita-params/src/sis/honest_fold_policy.rs`, `1usize << 52`), same value; the prover's metrics clock a zero clock on wasm32. No value and no proof byte changes | the build for wasm32; `prove` | CTR-PQZ-0050; owner 2026-12-13, spec §10 item 5 |
- **The Aerie patch also joins the two trees.** Aerie's workspace names every Akita crate by git URL and rev
  (`Cargo.toml:63-89`), and a crate taken by path inherits that: without a change the build fetches the unpatched
  Akita and never reads the pinned tree. The patch points those entries at `../akita-e023b6a/crates/<name>` (one
  place, every consumer) and carries the lock lines that the change of source moves; no version moves. No workspace
  that builds the crate resolves an `akita-*` package from git.
- Aerie's other git dependencies (`jolt-field`, `jolt-poly`, `spongefish`) and its crates.io dependencies stay cargo
  packages, held at the versions of Aerie's own `Cargo.lock` at the pin, with one kind of difference: a release that
  [ARCH-POS-0030](../decisions/ARCH-POS-0030.md) takes at once for a RustSec advisory (today `serde_json` 1.0.154 →
  1.0.157, RUSTSEC-2026-0649 and 0650), each listed in `aerie-49b6c21.VENDORED.md`. The owner's rule wins over the
  upstream lock. What the upstream lock still holds below the 14-day line of ARCH-POS-0030 is an exception written
  there, reason "upstream constraint: the pinned Aerie lock", ending with the next pin. The comparison is over the
  packages of the upstream lock. A package that only our lock holds below an Aerie or Akita crate is a second list
  in the same file, each row with its version and the feature that brings it: today what `getrandom`'s `js` feature
  adds (CTR-PQZ-0050: `wasm-bindgen`, `js-sys` and what they need; the upstream lock has neither). A package on
  neither list fails the comparison.
- **`pqz-ffi`'s lock.** `pqz-ffi` takes the crate behind its feature `fndsa-multi`, so its one lock holds Aerie and
  the packages it shares with Aerie's lock sit at Aerie's lower versions there, under code the feature does not touch
  (the PQZ verifier, ML-DSA, Falcon): `sha2` 0.11.0, `zeroize` 1.9.0 and `cc` 1.4.4 among eleven. The owner confirmed
  this for the test chains, on conditions, until the next Aerie pin: [ARCH-POS-0030](../decisions/ARCH-POS-0030.md),
  its Changes of 2026-12-14, which hold the rule. The three packages named are part of the mainnet bar
  ([CTR-UA-0076](../decisions/CTR-UA-0076.md)).
- A new pin is a new directory and a full rerun of the tests (spec §8) and the gates (CTR-PQZ-0055).

<a id="CTR-PQZ-0050"></a>**CTR-PQZ-0050 — The prover, native and wasm32 (BUILT; UNAUDITED).** One Rust crate,
`pqz-core/fndsa-multi`, over the vendored Aerie: `verify` always, `prove` behind a feature.

- `prove` takes the 32-byte message, the ordered keys and one 666-byte round-3 signature per key, and returns the
  frame of CTR-PQZ-0047. It refuses a message of another length. It first checks every signature as `FnDsa.sol` does
  and refuses with the index of the first bad one; it never emits a proof that the crate's `verify`, on the layout of
  CTR-PQZ-0052, has not accepted.
- It builds for `wasm32-unknown-unknown` (the target of `ua-rs` and `scaas-sdk`) with `simd128`, one thread, and
  gives the same accept and refuse results as native on every vector. The spike ran `wasm32-wasip1` only. Beside the
  32-bit constant of CTR-PQZ-0049, two things stop that target at the pin, so the plan tests it first:
  - Randomness: Akita's `akita-algebra/Cargo.toml:19` turns on `rand_core/getrandom`, and `getrandom` 0.2.17 of
    Aerie's lock refuses the target without its `js` feature, and the prover asks it for a seed that no proof byte
    reads, so the wasm32 module runs through `wasm-bindgen`'s glue. The crate's own `Cargo.toml` turns that feature on for
    wasm32 in one target-specific line, as `clients/ua-rs/Cargo.toml` does [repo]; features unify, so no patch file.
  - The clock, which the target lacks (a read compiles and panics when reached). It is read for metrics on both
    paths and in both trees [pin]: in Aerie the two entry points (`crates/aerie-falcon/src/protocol/transport.rs:151`,
    `crates/aerie-prover/src/protocol/transport.rs:141`), the `staged!` macro
    (`crates/aerie-falcon-statement/src/timing.rs:22`) and the prover's `protocol/pcs.rs:87`,
    `protocol/pcs/prover.rs:53,156` and `protocol/pcs/commit.rs:63`; in Akita, under the prover,
    `crates/akita-pcs/src/scheme/mod.rs:149` and `crates/akita-cpu-backend/src/opaque/compression.rs:186,219,355`.
    This list is what a search found, not the rule: the plan's inventory searches both trees, and every read that
    `prove` or `verify` reaches is patched (CTR-PQZ-0049) so that on wasm32 none is reached and on other targets
    the timing stays a metric. The proof is the run: both entry points complete on `wasm32-unknown-unknown`.
- Functional figures at N = 64 / 512, one thread: native prove 0.23 / 0.47 s; wasm32 prove 1.23 / 2.32 s and verify
  52 / 73 ms [functional: the spike's, an indication; nothing was timed in the build]. Peak resident memory, measured
  (`backends.sh peak`), at N = 1 / 64 / 512 / 1,024: verify 12,096 / 13,372 / 14,588 / 15,452 KB, prove 34,992 /
  40,452 / 78,176 / 94,432 KB (Task 18; was, at N = 1 / 64 / 512 by Task 9: verify 12,120 / 13,176 / 14,288 KB, prove
  34,084 / 40,188 / 77,420 KB).
- No node, SDK or wallet integration here: that is L3 and above.

#### L1: the FFI boundary and the precompile

<a id="CTR-PQZ-0051"></a>**CTR-PQZ-0051 — The FFI boundary (BUILT; UNAUDITED; the NEON row and the other three sets are pending on CI).** `pqz-ffi` gains one exported call for this
precompile, behind a cargo feature that the node's library enables and wallet builds leave off. It takes the
precompile's input bytes and writes 32 bytes. Its properties are those of `pqz_precompile`
([CTR-PQZ-0010](#CTR-PQZ-0010)) and it reuses that call's status codes:

| Status | Meaning |
|---|---|
| 0 | the 32-byte word is written |
| 1 | input longer than the limit below, the 32 bytes zeroed: the call fails (all gas, no output), CTR-PQZ-0052 |
| 2 | bad arguments, checked first, nothing written |
| 3 | a caught panic in decode or verify: input-caused, the word is `…00`, logged |
| 4 | a fault of this node, never a verdict |

- **Deterministic.** One thread (the verifier is built without Aerie's `parallel`); the verdict does not depend on
  the SIMD back-end chosen at run time; no floating point decides a verdict; the clock read is metrics only and
  never reaches the verdict.
  - **Back-ends, what is shown.** Every vector row gives the same word and the same refusal with Aerie's kernels
    scalar and AVX2 on x86-64 and scalar and NEON on AArch64, where every proof also regenerates byte for byte,
    and in wasm32 with and without `simd128`. The NEON run is CI's job `fndsa-multi-arm64` (spec §10 item 9); until
    that job is green the NEON row is "not run". The override that picks a back-end picks Aerie's kernels only: Akita's own run-time selection
    follows the CPU on a native host, and its scalar path is the wasm32 run without `simd128`.
  - **AVX-512: an accepted risk** (spec §10 item 10). Upstream's run-time selection of its AVX-512 kernels is kept, with
    no patch and no test. On a host with AVX-512 the verifier runs kernels that no run here covers; a kernel there
    that differs from the scalar one would split such a validator from the others.
  - **Floating point, the inventory's result.** The plan inventories floating point on the verify path before
    anything else is built. It found one use on the path of every verifier and prover setup: the min-entropy check
    of a fold-challenge family (`akita-challenges` `config.rs`, `log2_support_bits` in `f64` with libm `log2`), which
    the validation of Aerie's compiled-in catalog reaches for its nine families outside Akita's production ladder (the families on the ladder are checked against a table of integers). No input byte reaches it, and a
    refusal there refuses every proof. It is replaced by exact integers (Akita patch `0001-integer-min-entropy`,
    spec §10 item 6): the support `C(D, w)·C(w, p1)·2^w` is below `2^r` exactly when its bit length is at most `r`. The
    result equals the float check's on the nine catalog families and on the tested grid of the dimensions the
    run-time dispatch covers (64 to 2,048); it is not claimed for other dimensions, where the float can accept a
    support the exact test refuses. After the patch the path holds no float instruction.
- **Bounded.** The input limit is exported by the library, `FNDSA_MULTI_MAX_INPUT = 35 + 1,024·897 + 27 + 1,024·40 +
  MAX_BODY` (1,028,154 B; was `35 + 512·897 + 27 + 512·40 + MAX_BODY` = 548,244 B before the cap of 1,024); memory is
  bounded by it; the verifier's measured peak at N = 1,024 is 15,452 KB (14,588 KB at N = 512). The decoder checks
  every length before any allocation that depends on it. A valid proof at `count` = 1,024 through the export gives
  status 0 and `…01` (`pqz-core/ffi/tests/fndsa_multi.rs`, an ignored test that reads the calibration corpus; the
  vectors stop at N = 513).
- **Set-independent.** The call reads no PQZ set constant; the four sets' libraries carry the same code.
- **Verifier setup.** Aerie's verifier setup has two parts [pin]: the derived Akita setup, and a wrapper that holds
  the live record count and refuses any other count with `SetupSize` before decoding
  (`crates/aerie-falcon/src/protocol/pcs/setup.rs:99-103`, `protocol/transport.rs:163-169`). N = 1 and N = 8 share
  `k = 3`, so the wrapper is never kept: it is built for the call's N on every call, over the Akita setup
  (`FalconVerifierSetup::from_derived_setup`, `setup.rs:147-157`). Only the Akita setup is kept, one per `k` = 3 to 10
  (was 3 to 9), built at its first use; the cold first call and the peak memory at every `k` are the calibration's
  (CTR-PQZ-0053). The verdict never depends on the calls that came before, the self-test included; the plan tests
  first that the Akita setup of `2^k` serves every N of that `k`.

The core returns a named refusal for diagnostics and tests; on chain every one of them is the word `…00`:
`BAD_OP`, `BAD_LENGTH`, `BAD_COUNT`, `BAD_KEY` (with the record index), `BAD_FRAME`, `PROOF_TOO_LONG`, `REJECTED`.

<a id="CTR-PQZ-0052"></a>**CTR-PQZ-0052 — The precompile `FNDSA_MULTI` (BUILT; UNAUDITED).** A precompile of the plugin
`Nethermind.Pqz` at `0x000000000000000000000000000000005caa0f02` (fixed, owner 2026-12-13; spec §10 item 3), beside `PQZ` and the ML-DSA
ones; the same address on every chain that activates it; active from the first schedule that carries its prices, as
`MLDSA87` is. **Once active it stays:** a later schedule without `fndsaMulti` after one that carries it is refused at
start-up and by the schedule tool, `PQ_KEY_DROPPED fndsaMulti <timestamp>`, as for the other PQ verify keys
([ARCH-POS-0044](../decisions/ARCH-POS-0044.md) item 5, FP-4 of the Falcon precompile spec). Without the rule
such a schedule turns the address into an empty account: a call succeeds with empty return data, and every
immutable contract that holds the address is dead or, if it does not check the length, wrong.

Input, fixed offsets, every field named:

| Field | Bytes | Value |
|---|---|---|
| `op` | 1 | `1` = `OP_VERIFY_512`; `2` = `OP_SELFTEST`; anything else `…00` |
| `count` | 2, big-endian | N, 1 to 1,024 (was 1 to 512) |
| `message` | 32 | the one message every record carries |
| `keys` | 897 · N | the signers' `fndsa512` keys in record order |
| `proof` | the rest | the frame of CTR-PQZ-0047 |

- **Output:** 32 bytes, `…01` when the proof verifies for the N records `(keys[i], message)`, `…00` otherwise.
  Never a failed call on a cryptographic or format failure.
- **An input longer than `FNDSA_MULTI_MAX_INPUT` is a failed call:** it consumes the call's gas and returns no
  output, as the `PQZ` precompile's over-limit input does (CTR-PQZ-0010, status 1). This rule comes first, for every
  `op` and `count`, and it is the only failed call; the plugin applies it from the length alone, with no library
  call. Every rule below is about an input within the limit. So at `count = 1,024`, where
  `hi(1,024) = FNDSA_MULTI_MAX_INPUT`, an input of `hi(1,024) + 1` bytes is a failed call and never a miss. (Before the
  cap of 1,024 the limit was 548,244 B: every length from 548,245 to 1,028,154 B was the failed call, and is now judged
  like any other length; at `count` = 512 that is a priced call up to `hi(512)` = 548,410 B, the 166 B by which
  `MAX_BODY` rose, and a miss above.)
- **Length bounds of the whole input,** for a `count`: `lo(count) = 35 + 897·count + 27 + 40·count + 1` and
  `hi(count) = 35 + 897·count + 27 + 40·count + MAX_BODY`, that is the prefix and the keys, then a proof inside the
  bound of CTR-PQZ-0047. `hi(count) = FNDSA_MULTI_MAX_INPUT − 937·(1,024 − count)`: the plugin needs the one exported
  limit. `lo(count)` did not move with the cap; `hi(count)` is 166 B higher for every `count`.
- **Checked by the plugin before the charge:** `op`, `1 ≤ count ≤ 1,024` and `lo(count) ≤ len(input) ≤ hi(count)`.
  It reads the three header bytes and the length, and no other byte; it parses no key and no frame. An input
  within the limit that fails here is a miss (CTR-PQZ-0053).
- **Checked in `pqz-ffi` after the charge, before any cryptography:** the same three again, each key's header `0x09`
  and every coefficient `< q`, the frame's magic, version, degree byte and record count `= count`.
- **`OP_SELFTEST`:** the input is exactly the byte `0x02`. Output `keccak256("scaas/fndsa-multi/selftest/v1" ‖
  u8(valid) ‖ u8(invalid))`, from one compiled-in N = 1 vector and the same vector with the last message bit
  flipped, computed at the first call in a process and kept. The plugin compares it with its constant at start-up
  (`PQZ-REFUSE` on a mismatch).
- **Statuses, faults and the exit watchdog** are the `PQZ` precompile's, unchanged (CTR-PQZ-0010, D4).
- Reserved: `op = 3` for Falcon-1024 when `fndsa1024-multi` is built; refused until then.

<a id="CTR-PQZ-0053"></a>**CTR-PQZ-0053 — Gas (BUILT: the formula, the schedule keys, keep and no rise, the calibration
tool, the prices; UNAUDITED).** By [CTR-PQZ-0011](#CTR-PQZ-0011): a deterministic function of the input,
here of `op`, `count` and `len(input)` only, calibrated by `Calibrate` on the chain host against `ecMul`, on the
p99 over all runs of all inputs of the calibration corpus (CTR-PQZ-0054), frozen in the chainspec. One difference
from CTR-PQZ-0011: no adversarial input is timed (CTR-PQZ-0054, spec §9 item 12). The length term
`3·⌈len(input)/32⌉` is the pricing rule, a charge per word of input; it is not claimed to cover the work of
decoding a longer body.

```
gas(op 1) = row[k] + 3·⌈len(input)/32⌉        k = max(3, ⌈log2 count⌉)
            when 1 ≤ count ≤ 1,024 and lo(count) ≤ len(input) ≤ hi(count)
gas(op 2) = fndsaMultiSelftestGas
gas(miss) = min(row) + 3·⌈len(input)/32⌉      every other input within the limit
row[k]    = 1000·⌈6000·t_k / t_ecMul / 1000⌉   t_k measured at N = 2^k
```

- **The price reads `op`, `count` and `len(input)`, and nothing else.** Two inputs equal in those three cost the
  same, valid or not ("gas never depends on validity", CTR-PQZ-0011). A bad key, a bad frame and a false proof pay
  their row and are refused inside `pqz-ffi`, after the charge: no caller makes a node scan up to 1,024 keys
  (524,288 coefficients; was 512 keys, 262,144) before it has paid for the call.
- A miss returns `…00` and never reaches `pqz-ffi`. An input over `FNDSA_MULTI_MAX_INPUT` is not a miss and has no
  price: the call fails with all its gas (CTR-PQZ-0052).
- The schedule gains `fndsaMulti: [{k, gas}]` and `fndsaMultiSelftestGas`, parsed strictly. A schedule holds all
  eight rows `k` = 3 to 10, each once, and the self-test price, or none (was seven rows, `k` = 3 to 9); every row and
  the self-test price is an integer from 1 to `2^63 − 1`, and the self-test price is the smallest row.
- **The placeholder.** 8,000,000 at `k` = 10 is a placeholder that only test fixtures hold: a chainspec that held it
  would charge it, so every tool that writes a chainspec and the node's start-up refuse it by name,
  `PQ_PLACEHOLDER_ROW fndsaMulti[k=10]`, whatever the chain id or the reset mode, and whether the row is a JSON number
  or a string the plugin reads as that number (spec §9 item 21).
- **Later schedules: keep and no rise** ([ARCH-POS-0044](../decisions/ARCH-POS-0044.md) item 5, as written). Each
  schedule is checked against the one before it, over the whole list in timestamp order, at start-up
  (`PQZ-REFUSE`) and by the schedule tool, the two with the same verdict:
  - keep: the schedule before carries `fndsaMulti` and this one does not: `PQ_KEY_DROPPED fndsaMulti <timestamp>`
    (CTR-PQZ-0052);
  - no rise: a `row[k]` above the same `k`'s row in the schedule before, or a `fndsaMultiSelftestGas` above the one
    before: `PQ_PRICE_RAISED`, naming the key (for a row, its `k`), the timestamp, the old and the new figure. A
    lower figure is allowed.

  The rule binds a key that is active on a running chain, where an immutable contract may hold a cap; it never
  blocks computing a price. The calibrated rows enter with the first schedule that carries the key; a higher
  figure after that enters by a chain reset, as ARCH-POS-0044 item 5 says.
- One price per padded size, measured with every row live, so a batch just above a power of two pays the next size.
- **The calibrated prices** (the owner's three passes of 2026-12-16, the plan's Task 23, per row the highest gas
  over the passes, spec §9 item 15; all eight rows from these passes by the owner's ruling of 2026-12-16, spec §9
  item 16's Change): `k` = 3 / 4 / 5 / 6 / 7 / 8 / 9 / 10 → 3,060,000 / 3,148,000 / 3,384,000 / 3,499,000 /
  3,651,000 / 4,434,000 / 5,312,000 / 6,344,000; `fndsaMultiSelftestGas` 3,060,000, the smallest row (was, from
  Task 17's passes of 2026-12-15, `k` = 3 to 9 → 2,854,000 / 2,347,000 / 2,545,000 / 3,548,000 / 3,032,000 /
  3,603,000 / 4,553,000 and 2,347,000, never on a kept chain). They enter at schedule 2 of
  `pqz-core/nethermind/chain/engine-pqz.json` (`0x6b2221d8`), the first schedule that carries the key. Every `t_k`
  p99 is at most 17.010 ms (`t_10`); the cold first call 84.7 to 105.1 ms, the peak memory 210.3 to 217.9 MiB.
  Inputs: `pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-*`.
- **The calibration is L1's exit gate; it ran on 2026-12-15** (the plan's Task 17) **and, at `k` = 3 to 10, on
  2026-12-16** (Task 23). The owner schedules it; no agent runs a timing. Its inputs are the
  calibration corpus of CTR-PQZ-0054, not the committed vectors. It also records the cold
  cost of the verifier setup per `k` and the verifier's peak memory. What stops it and goes to the owner with the
  numbers, nothing installed: a `t_k` above the 60 ms row limit of CTR-PQZ-0011; a `row[10]` at or above 8,000,000 (a
  p99 of about 21.3 ms or more), because one use at 1,024 signers must fit 2^24 (spec §7), and the calibration tool
  writes no schedule file for such a pass, so the stop comes before any file holds the figure; a `row[10]` below the
  smallest of the other seven rows. Task 23 stopped at none: `t_10`'s p99 at most 17.010 ms, `row[10]` 6,344,000.

#### Vectors and negatives

<a id="CTR-PQZ-0054"></a>**CTR-PQZ-0054 — Vectors (BUILT).** `smartcontracts/vectors/fndsa-multi/`, written by one
generator in `pqz-core/fndsa-multi` with a `--check` mode, read by the crate's tests, the `pqz-ffi` tests, the wasm32
run and the plugin's tests. Editing one reader alone is a defect.

- **Known answers:** N = 1 (padded to 8), 8, 9 (padded to 16), 64, 513 (padded to 1,024; added with the cap of 1,024). Each row: the keys, the message, the 666-byte
  signatures (made once by `falcon-rs` round-3 and fixed in the file), the proof, the precompile input, the expected word. The
  signatures of each row are also checked by `FnDsa.sol` in a forge test, so the two paths agree on the same bytes.
- **Negatives.** Each row is one change to a valid row, names the refusal it must produce, and sits beside its
  unchanged control. A negative that fails for another reason is a failed test.

| Change | Refusal |
|---|---|
| one message bit | `REJECTED` |
| one salt bit in the frame | `REJECTED` |
| one key replaced by another valid key | `REJECTED` |
| two records swapped | `REJECTED` |
| `count` one less, last key dropped | `BAD_FRAME` |
| a key coefficient `= q`; a key header `0x0A` | `BAD_KEY` |
| upstream's magic `aerie/falcon/v1p` | `BAD_FRAME` |
| the common-salt frame; the degree byte `10` | `BAD_FRAME` |
| one trailing byte; the body cut by one byte | `BAD_FRAME` or `REJECTED`, named per row |
| `count` = 0; `count` = 1,025 (was 513) | `BAD_COUNT` |
| **a proof made by the unpatched pin over the same keys and message, with `fn-dsa` signatures** | `BAD_FRAME`; with its magic rewritten to ours, `REJECTED` |
| prover side: one signature valid only under FN-DSA framing | `prove` refuses, naming the index |
| prover side: one signature with a non-canonical body (`−0`, a coefficient of 2,048, a non-zero tail) | `prove` refuses, naming the index |

- **The calibration corpus is generated, not committed, and holds valid inputs only:** for each `k` = 3 to 10 (was 3 to 9), 32
  independent valid inputs at N = 2^k (each with its own keys, messages and salts, drawn by the generator from a
  fixed seed; the known answers stop at N = 513, was 64), and one more valid input with a long encoding: its body is at
  least as long as each of the 32. **Calibration prices valid inputs only** (spec §9 item 12): `t_k` is the p99 over
  all runs of all 33. A refused input runs the steps of a valid input of its `count`, in the same order, and
  returns at the first check that fails. The cost of those steps follows the input (the hash permutations, the
  challenge rejection draws, HashToPoint): the spread of the corpus samples it, and no proof bounds it.
  The return points relied on: Aerie's verify entry and its stages are straight-line and leave on the first error
  [pin: `crates/aerie-falcon/src/protocol/transport.rs:145-222`, `protocol/pcs/verifier.rs:67-109,131-235`,
  `protocol/stage3.rs:130-234`]; Akita's verifier does the same (Akita
  `crates/akita-verifier/src/fold/verify.rs:104-148`, `fold/terminal.rs:107-190`,
  `terminal/direct.rs:196-375,443-444`), and a failed receipt or proof-of-work check marks the channel so that every later read refuses at once (`akita-transcript/src/proof_stream/verifier.rs:29-41`,
  `akita-types/src/transcript_grinding/replay.rs:271-285,516-571`). No path there does work after a failure.
  The negative test that stays is the plugin's: a `REJECTED`, `BAD_KEY` or `BAD_FRAME` row that keeps its
  control's `op`, `count` and `len(input)` is charged the control's gas; a row that changes `count` or the length
  is charged the formula of CTR-PQZ-0053 at its own header and length, asserted against that value. It names no
  stage.

#### Gates

<a id="CTR-PQZ-0055"></a>**CTR-PQZ-0055 — Gates (BUILT: the step, the CI jobs, the fuzz target, the review, the full gate; PENDING: the runs named in the last item).**

- **A new step `fndsa-multi` in `pqz-core/gate.sh`,** in five resumable parts: the lock comparison and the
  `akita-*` source check of CTR-PQZ-0049 on every workspace that builds the crate; the crate's tests, the negatives
  among them; the back-end equivalence run with the generator's `--check`; the entropy grid of Akita patch
  `0001-integer-min-entropy`, native against wasm32; the wasm32 run. It is set-independent and runs once per gate
  run. No mutant runs in it: a task's mutants run with the task, and the round's whole-list sweep is CI's own
  dispatch ([ARCH-POS-0043](../decisions/ARCH-POS-0043.md), [ARCH-POS-0032](../decisions/ARCH-POS-0032.md)).
- **The four sets.** They do not apply to L0. For L1 they apply only because one `pqz-ffi` library is built per set:
  the existing per-set `ffi` step runs the self-test vector through the new export in each set's library, and the
  plugin's `run-tests.sh` runs at the four sets as for any plugin change. No contract changes; one forge test reads
  the vectors (CTR-PQZ-0054), so its directory runs at the default set.
- **The full gate.** `pqz-ffi/src` changes, so by the repository's rule the CI workflow `pqz-gate.yml` runs once, on
  the final core tree, as a post-check. The new step is in `gate.sh` before that run; the workflow runs it once per
  set (part b), with `wasm-bindgen` installed.
- **CI's `pqz` job** runs the new step; `scripts/vendor.sh check` covers the two new packages.
- **Fuzzing:** one target through the crate's `verify`, over edited valid inputs, beside the existing ones in
  `pqz-core/fuzz/`; its oracle refuses a panic and a node fault. The export's own code (the argument checks, the
  status mapping, the self-test branch, the caught panic) is covered by the `pqz-ffi` tests, not by this target.
- **Review:** a `scaas-review` round per layer with a cryptography area on CTR-PQZ-0046, looped until no P0 to P2 is
  open; then Codex on the cryptography. **Focus of that round:** the security statement of CTR-PQZ-0046, step by
  step against App. C.6: the law of a fixed-salt signature, the simulation and its bound `δ`, that extraction and
  conversion use neither a fresh salt per attempt nor the key inside the hash, and that the premise on the salt
  (uniform, one per signature, unknown before the signature is returned) holds for the release signer of `ua-rs`,
  the scope the statement gives itself. **Done, 2026-12-14** (reviewers: Fable in five areas, Codex on the
  cryptography; a fresh Fable verifier ruled each finding before its fix): no P0 and no P1; two P2 rows of spec
  wording, fixed; one P2 in code, the missing keep and no-rise checks for `fndsaMulti`, fixed with six mutants; the
  re-review of the fix diff by a fresh Fable agent and by Codex left no P0 to P2. Codex found the security
  statement clean under its stated model. A review is not an audit round: every label stays `UNAUDITED`.
- **Pending runs.** None of these is a claim of this section until its record is committed:
  1. **The full gate:** done 2026-12-16 (the plan's Task 24): `pqz-gate.yml` on the final core tree `cf011476c`, every
     step at the four sets, PASS, the per-set `ffi` step and the `fndsa-multi` step among them;
     `runs/2026-12-16-pqz-gate-all-summary.txt`. Task 25's review fixes after it change no core source (one
     `pqz-ffi` test added, ignored by default).
  2. **CI's job `fndsa-multi-arm64`** (the NEON row of CTR-PQZ-0051): not run; it runs with the full CI run
     dispatched on the branch before the merge ([ARCH-POS-0043](../decisions/ARCH-POS-0043.md)), as does the
     plugin suite at the other three sets (CI's job `nethermind-plugin`). Locally only the build check for
     `aarch64-unknown-linux-gnu` passed.
  3. **The calibration** (CTR-PQZ-0053; the owner's runs): done 2026-12-15 (the plan's Task 17, seven rows) and
     2026-12-16 (Task 23, the eight rows `k` = 3 to 10 that are installed). The cold cost of the verifier setup per
     `k` (first-call 84.7 to 105.1 ms; was 71.5 to 85.9 ms at `k` ≤ 9 by Task 17) and the peak memory (210.3 to
     217.9 MiB; was 175.3 to 185.2 MiB) are in the pass files; the plugin suite at the four sets under the new
     schedule is `runs/2026-12-16-fndsa-multi-t23-summary.txt`. Open: whether start-up builds the setups of `k` = 4
     to 10, decided from the cold column.
  4. **One longer run of the fuzz target** before the merge; the recorded run is 120 s (5,087 inputs, no finding).

#### Build record and measured figures

Counts and sizes only: nothing in this build was timed. Each figure is in the file named, under `runs/` unless a
path says otherwise. "Estimate" is what the spec held before the build.

| Figure | Estimate | Measured | Record |
|---|---|---|---|
| `MAX_BODY` | 65,536 B | **68,604 B** (at `k` = 10; was 68,438 B at `k` = 9 before the cap of 1,024); per `k` = 3 to 10: 65,491 / 65,657 / 65,823 / 65,989 / 66,371 / 68,194 / 68,438 / 68,604 | `2026-12-14-fndsa-multi-t6-summary.txt`, `2026-12-15-fndsa-multi-t18-summary.txt`; `pqz-core/fndsa-multi/tests/max_body.rs` |
| `FNDSA_MULTI_MAX_INPUT` = `hi(1,024)` | 545,342 B (at 512) | **1,028,154 B** (was `hi(512)` = 548,244 B) | the same |
| Proof body (the frame less its 27-byte header and the salts) | 60,750 / 61,092 / 62,828 / 63,146 B at N = 64 / 128 / 256 / 512 [functional, the spike's frames] | the 33 valid inputs per `k` of the calibration corpus, shortest to longest: `k` = 3: 60,166 to 60,211; 4: 60,346 to 60,400; 5: 60,497 to 60,586; 6: 60,679 to 60,770; 7: 61,040 to 61,141; 8: 62,814 to 62,886; 9: 63,079 to 63,146; 10: 63,238 to 63,327 | `2026-12-14-fndsa-multi-t8-summary.txt`, `2026-12-15-fndsa-multi-t19-summary.txt` |
| Peak resident memory, N = 1 / 64 / 512 / 1,024 | none | verify 12,096 / 13,372 / 14,588 / 15,452 KB; prove 34,992 / 40,452 / 78,176 / 94,432 KB (was, N = 1 / 64 / 512, Task 9: verify 12,120 / 13,176 / 14,288 KB; prove 34,084 / 40,188 / 77,420 KB) | `2026-12-14-fndsa-multi-t9-summary.txt`, `2026-12-15-fndsa-multi-t18-summary.txt` |
| The vector file | N = 1, 8, 9, 64 and the negatives of CTR-PQZ-0054; N = 513 with the cap of 1,024 | `vectors.json` 6,479,608 B: 5 known answers (was 4), 16 negatives (`count` = 1,025, was 513), 5 prover rows (was 3,615,036 B; 3,615,038 B at Task 18); `unpatched.json` 135,587 B (the pristine pin's proof) | `2026-12-14-fndsa-multi-t8-summary.txt`, `2026-12-15-fndsa-multi-t18-summary.txt`, `-t19-summary.txt` |
| The calibration corpus | 8 × 33 valid inputs (7 × 33 before the cap of 1,024) | 264 inputs (was 231; `k` = 10's 33 added at Task 19, the others byte-identical); each verifies (the corpus test, `k` = 3 to 10); in the calibration image, without a clock read, each returns `…01` | `2026-12-14-fndsa-multi-t8-summary.txt`, `-t14-summary.txt`, `2026-12-15-fndsa-multi-t19-summary.txt` |
| Upstream's suite (34 test binaries) | passes with three kinds of test edit | control tree 460 passed, 0 failed, 9 ignored; round-3 tree before the test edits 427 / 33 / 9 (24 fixture, 1 framing, 8 identifier); after them 460 / 0 / 9; 16 pins moved old → new, the four large-batch ones among them | `2026-12-14-fndsa-multi-t3-aerie-suite-summary.txt`, `-t5-aerie-suite-summary.txt`, `-t5-pins.txt` |
| Back-ends | one word per row on every back-end | x86-64 scalar and AVX2: every row and every regenerated proof identical; wasm32 with and without `simd128`: 21 verify rows (was 20, before kat-513) and 6 prove rows identical to native; the entropy grid 9,216 rows identical native and wasm32. NEON: not run. AVX-512: not tested (accepted risk) | `2026-12-14-fndsa-multi-t9-summary.txt`, `2026-12-15-fndsa-multi-t19-summary.txt` |
| `OP_SELFTEST` word | — | `0x1cf845ca2dffe15900ab1b2e5c5a2eeb18efffc6304766a40278b1cb15af4306` | `2026-12-14-fndsa-multi-t12-summary.txt` |
| The plugin suite at `n2304-kmax4096` | — | 156 passed (153 before the calibration tool's tests) | `2026-12-14-fndsa-multi-t13-summary.txt`, `-t14-summary.txt` |
| `SelfTest.ExpectedLibrarySha256`, the four sets | — | moved twice, each old → new in its file: when the library gained the export, and once after the review fixes | `2026-12-14-fndsa-multi-t13b-summary.txt`, `-t15-pins-summary.txt` |
| Mutants | — | 103 made, 103 killed, up to the review fixes at `6de65db7b`: 90 with the build's tasks, 13 with those fixes | `2026-12-14-fndsa-multi-t<n>-mutants.txt`, `-t15-fixes-mutants.txt` |
| Fuzz target `fndsa_multi` | — | 5,087 inputs in one 120 s run, no finding | `pqz-core/fuzz/runs/2026-12-14-fndsa_multi.txt` |
| `cargo audit`, the four locks that build the crate | — | 0 vulnerabilities in a package Aerie or Akita brought; on `pqz-core/ffi/Cargo.lock` one, RUSTSEC-2026-0620, in a package that predates the feature ([ARCH-POS-0030](../decisions/ARCH-POS-0030.md), its Changes of 2026-12-14); two allowed warnings on each | `2026-12-14-fndsa-multi-t15-audit-summary.txt` |
| Gas: `row[k]`, `fndsaMultiSelftestGas` | `k` = 6 / 7 / 8 / 9: 2,438,000 / 2,513,000 / 3,263,000 / 3,788,000 [estimate] | **calibrated and installed** (Task 23, schedule 2 at `0x6b2221d8`): `k` = 3 to 10 → 3,060,000 / 3,148,000 / 3,384,000 / 3,499,000 / 3,651,000 / 4,434,000 / 5,312,000 / 6,344,000, self-test 3,060,000 (was: not measured; Task 17's seven rows, never on a kept chain, in CTR-PQZ-0053) | `2026-12-16-fndsa-multi-t23-summary.txt`; `pqz-core/nethermind/runs/2026-12-16-calib-fndsa-multi-23b-*` |
| Prove and verify times | the spike's figures of CTR-PQZ-0050 [functional] | not measured | — |

Code: `pqz-core/fndsa-multi/` (the crate, its generator, `backends.sh`, `wasm32/`), `pqz-core/ffi/src/multi.rs`,
`Nethermind.Pqz/FnDsaMultiPrecompile.cs`, `PqzChainSpecEngineParameters.cs`, `Calibrate/FnDsaMulti.cs`,
`chain/add-schedule.py`; `vendor/aerie-49b6c21.local/`, `vendor/akita-e023b6a.local/`. Tests: the crate's `tests/`,
`pqz-core/ffi/tests/fndsa_multi.rs` and `fndsa_multi_selftest.rs`, `Nethermind.Pqz.Test/FnDsaMultiTests.cs`,
`FnDsaMultiCalibrateTests.cs` and `ScheduleRulesTests.cs`, `smartcontracts/evm/test/ua/FnDsaMultiVectors.t.sol`.
Licences: `pqz-core/NOTICE` items 5 and 6, and the four licence files beside the library in the node image
(`pqz-core/nethermind/NOTICE-pqz.txt`).

### <a id="pqz-pool"></a>9.9 The anonymity pool: the rules it changes here (BUILT on branch `pqz-pool-l2`, UNAUDITED)

The pool's own rules are the PQZ anonymity spec's ([contract layer](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md), [verify layer](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md)); this section
records, for each rule of this document that the pool changes, what is built and where. Code and tests on branch
`pqz-pool-l2` (plan `2026-12-05-pqz-anonymity-l2`, Tasks 2–27); every item UNAUDITED.

- **`ConfidentialConfig`** gains the `pqzPool` field ([PQP-0001](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0001)): BUILT, `IFactoryToken.sol`;
  tests `test/pqz/pool/PqzPoolCreate.t.sol`, `test/v2/PoolConfigField.t.sol`, the layout pin `test/v2/Layout.t.sol`.
- **[CTR-PQZ-0007](#CTR-PQZ-0007) and the credit path:** a credit to the pool's sink is a sink record, not a pending
  slot ([PQP-0005](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0005)); op 1's opening writer leaves the sink's `openingTo` empty
  ([PQP-0020](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0020)): BUILT, `PqzPoolDepositLib`, module O; tests
  `test/pqz/pool/PqzPoolDepositHidden.t.sol`, `PqzPoolStep1Base.sol`, `PqzPoolReserved.t.sol`. The sink key is
  PQP-0005's expansion of the chain word and the set, stored once per chain and set by SSTORE2 (`DeployBase._poolSink`,
  CREATE2 under a fixed salt; the book's `pqz_pool_sink_<set>`) and named by the release env's `deps[1]`.
- **[CTR-PQZ-0029](#CTR-PQZ-0029):** a pool entry's verdict carries the pool's PQZH id
  ([PQP-0061](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0061)): BUILT; tests `test/pqz/pool/PqzPoolOffchain.t.sol`, `PqzPoolDepositComplete.t.sol`,
  `PqzPoolRelay.t.sol`.
- **[CTR-PQZ-0021](#CTR-PQZ-0021) / [CTR-PQZ-0022](#CTR-PQZ-0022):** the pool's entries (module O, last in
  `modules()`; step 1's signed twin, `mtxPoolDepositHidden(UAEnvelope, …)`, alone runs in Q on kinds 5, 12 and 13 and in P
  on kind 4, [CTR-TOK-0030](../decisions/CTR-TOK-0030.md)'s Change of 2026-12-16) and their relay allow-lists (`mtxSelectors`, `_uaAllowed`, the node's `typed.rs` and `guard.rs` rows):
  BUILT; tests `test/pqz/pool/PqzPoolTyped.t.sol`, `PqzPoolRelay.t.sol`.
- **The precompile table of [§9.1](#91-precompile-pqz):** op 13 as stated there; ops 8–12 and 14 (the pool's proofs,
  [PQP-0050](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0050)) and op 15 (the pool self-test, [PQP-0051](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0051)) are read by the token as
  specified; in forge by the stand-in `test/pqz/pool/PqzPoolPrecompile.sol` (`test/pqz/pool/PqzPoolVerify.t.sol`,
  `PqzPoolCreate.t.sol`).
- **The release** ([PQP-0004](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0004), [PQP-0120](../superpowers/specs/2026-11-30-pqz-anonymity.md#PQP-0120)): kinds 4, 5, 12, 13 link the six pool
  libraries and the set's two hash libraries, each pinned with its code hash in the env, module O last
  (`test/v2/LinkClosure.t.sol` `test_closure_poolRelease_kinds_4_5_12_13`). The publish order of a kind 4 / 5 pool
  release (PWR-0016) is checked on-chain by the release's `validateEnv` (`test/pqz/pool/PqzPoolPublishOrder.t.sol`)
  and, before anything is sent, by the harnesses' guard: `script/pqz/PublishGuard.sol` (`DeployBase`) and
  `script/pqz/publish_guard.py` (`script/pqz/e2e.py`), with one set of refusal names (`PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`,
  `PUBLISH_PRECOMPILE_UNREAD`, `PUBLISH_POOL_SCHEDULE_NOT_IN_FORCE`, `PUBLISH_SINK_POINTER`,
  `PUBLISH_KIND5_NO_PROVEN_KEY`, `PUBLISH_HARNESS_ENV`). An env that names no `PqzKeyVerifier` publishes after the
  sink pointer check alone; kind 5 under a verifier waits for one proven PQZ key on the env's registry line (a fresh
  deployment leaves it to the continuation, `Deploy.s.sol` `continuePqz()`, which refuses a factory whose kind 4 env
  names no sink pointer). The deploy scripts read the precompile's two words from the node
  ([NET-EVM-0011](../networks/evm.md#NET-EVM-0011)). The harness publishers (`pq.py`, `PqzKeys.s.sol`, `WrapLimits.s.sol`,
  `docker/e2e.py`) publish only the one-dependency zero env, which holds no pool; their envs pin the same link closure
  (`script/PqzClosure.sol`, `test/v2/OnchainClosure.t.sol`). At the set without a pool (`HAS_POOL` false, `n2816-kmax65536`) none of this is entered: one dependency, the
  verifier. Tests `test/pqz/pool/PqzPoolRelease.t.sol`, `test/governance/GovDeploy.t.sol`,
  `script/test_publishers.py` (the inventory of every publisher), `script/pqz/test_e2e_linked.py`,
  `script/onchain/test_mldsa_on.py`. Each kind's pool creation fits the SCaaS testnet's block with a wide margin
  (forge, ops 6 and 15 at the chain's prices, `n2304-kmax4096`: regular 5.70 M to 6.06 M, regular + state 9.0 M to 11.1 M;
  `PqzPoolReleaseFitTest`, pinned as `pqz_pool_createToken_fresh_k<kind>`), and the deploy holds those rows to its own chain's
  block before it sends anything of these kinds (`DeployBase._checkPqzCreationFit`).
- **Exclusion under traffic** ([PQP-0071](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0071), a stated
  limit; owner 2026-11-30: neither `PAUSE` nor `FREEZE` is required, and creation refuses neither): where
  `poolAssocStep() = 1` an exclusion's path must reproduce the current association root, which every deposit moves, so
  a deposit landed between the path's read and the exclusion makes the exclusion `PoolPathMismatch()` with nothing
  written. The issuer's procedure is `PAUSE` → the exclusions (no deposit lands: each is `TokenPaused`, and the exclusion
  is open under `PAUSE`) → `FREEZE` of the parties → resume. BUILT; tests `test/pqz/pool/PqzPoolExclude.t.sol`
  (`test_exclude_depositAheadMismatches`, `test_exclude_underPause_depositRefused`; the Fable review's A-1).

## 10. Chain integration (Nethermind precompile on the SCaaS testnet)

<a id="chain-integration"></a>

**Build.**

- Library `libpqz_ffi.so` = `pqz-ffi` (`pqz-core/ffi/`, both proof systems, C ABI `pqz_precompile`; release build,
  no `prove`, no `test-hooks`, `cargo build --release --locked`), built inside the image from a pinned Rust image. Its
  SHA-256 is an image label (`scaas.pqz.ffi.sha256`) and printed at start (`PQZ-START`). ML-DSA is not in it: .NET 10
  `MLDsa` on the base image's OpenSSL 3.5 (P6f D5).
- **Never crash.** The C core sits behind a Rust decoder (`pqz-ffi`: no `unsafe` except the one FFI call; built with
  `panic = "unwind"` and every entry point wrapped in `catch_unwind` → output 0) that checks op, prefix, every length and
  every coefficient before any C code runs. The C core is built with stack-protector and a fixed arena; release builds
  keep the invariant checks as error returns (upstream's `ASSERT_ERR` compiles to nothing). Fuzzing: P6e Task 10
  (local runs). P/Invoke harness under the .NET host (P6f Task 4): 1 h, 8 threads + a GC-pressure thread, 1 MiB stacks,
  6,955,371 inputs through `PqzPrecompile.Run` / `MlDsa*.Run`, no fault, status 3 = 0, `…01` exactly for the inputs
  byte-equal to an honest one (`pqz-core/nethermind/runs/2026-10-15-harness-1h.txt`).
- Nethermind integration: the **plugin** `Nethermind.Pqz` (`pqz-core/nethermind/`, P6f D1): it registers an
  `IPrecompileProvider` (the Ethereum table + the three addresses) and an `ISpecProvider` (the Taiko pattern), and
  reads the strict chainspec section `engine.Pqz` ([CTR-PQZ-0011](#CTR-PQZ-0011)); `PQZ` calls `pqz_precompile` through
  P/Invoke, `MLDSA44` / `MLDSA65` call .NET `MLDsa`. No Nethermind patch. It ships as image
  `scaas/nethermind-pqz:1.39.0-pqz<n>` (local only, never pushed): `pqz1` = id
  `sha256:c53359a69bfae32a48412940fa98c744d06f55ab3e8da41e0b5ac82d2e8bea4f` (P6f Task 5,
  `pqz-core/nethermind/runs/2026-10-15-image-pqz1.txt`). A stock Nethermind image ignores `engine.Pqz` (the
  addresses stay empty accounts — shown on the copy), which is why contracts self-test and nodes probe.
- `reth` would make this trivial (Rust, `PrecompilesMap`) but has no Clique; switching clients is not in scope.

**Consensus rules.** Every node of the SCaaS testnet runs the same image ([CTR-PQZ-0010](#CTR-PQZ-0010)). A node without the
precompile executes a `STATICCALL` to `PQZ` as a call to an empty account: success with empty output. `PqzToken`
requires `returndata.length == 32` and value 1, so such a node reverts where others succeed — a visible state-root
split, never a silent acceptance (fail closed).

**Operational steps.**

1. Build the image; start a throwaway copy of the SCaaS testnet (the same chainspec parameters + `engine.Pqz` with a future
   first timestamp — path A — or from genesis — path B); runbook `pqz-core/nethermind/chain/RUNBOOK.md`.
2. Probe: `eth_getBlockByNumber(0).hash` equals the profile's genesis hash, and the word derived from it and the chain id
   ([NET-ALL-0022](../networks/README.md#NET-ALL-0022), BUILT 2026-12-02) equals the registry's `chainUid()` (chain id 22779 alone is not assumed unique); `eth_call` to `PQZ` with `OP_SELFTEST` returns the KAT hash; `eth_estimateGas`
   matches the gas formula; a valid and a one-bit-flipped transfer vector give 1 / 0; same for `MLDSA44` / `MLDSA65`. Compare with
   the formula, not with "it answered" (the `eip1108` lesson).
3. Roll the signer and every follower to the image before the timestamp (or reset the testnet with `engine.Pqz` from
   genesis, owner 2026-10-15); then repeat step 2 on the live chain.
4. Set `TargetBlockGasLimit` to 200 M (genesis `gasLimit` `0xbebc200` since the reset of 2026-10-22; 80 M at P6f) and `TxPool.MaxTxSize` to 2 MiB (2,097,152; matches `MaxRequestBodySize` 4 MiB) ([CTR-PQZ-0011](#CTR-PQZ-0011)).
5. **RPC topology.** The signer exposes no public RPC; a follower node serves all public `eth_call`, `eth_estimateGas`
   and node pre-simulation, and the signer peers only with our followers. A crash on a crafted `eth_call` then takes
   down a follower, not block production (defence in depth only, since an included transaction runs on every node).
   **Rate limits:** `eth_call` and `eth_estimateGas` are free to the caller, so each verify-class call (any op of
   `PQZ`, `MLDSA44`, `MLDSA65`) is CPU the follower gives away. The follower's RPC sits behind a reverse proxy (or the node
   gateway) with per-client rate limits and a concurrency cap on `eth_call`/`eth_estimateGas` (Nethermind's own JSON-RPC
   concurrency and gas-cap keys to be confirmed); public RPC is authenticated where the deployment allows it.
   Rehearsed on the copy (P6f Task 8): nginx `limit_req` 10 r/s, burst 20, `limit_conn` 8 in front of the follower;
   a burst of 200 PQZH-transfer `eth_call`s from 4 clients got 22 answers (all `…01`) and 178 × 429, and the signer kept
   its 5 s interval. **Chainspec for a follower:** with the SCaaS testnet's parameters as they were no follower can sync (P6f
   copy, 2026-10-15): `eip4844` from 0 without `eip4895` makes a syncing peer reject every block
   (`InvalidWithdrawalsRoot`), and without `maximumExtraDataSize` (default 32 B) it rejects every Clique header (97 B
   `extraData`); a follower needs `eip4895TransitionTimestamp` and `maximumExtraDataSize` `0xffff` in the chainspec.

<a id="self-test"></a>**Contract self-test.** The constructor of `PqzKeyVerifier` and
`PqzToken.initialize` (`PqzStateLib.init`) require the precompile to be exactly `PqzSafety.PQZ` and the proof system to be
the set's PQZL id or, where the set has PQZH, its PQZH id (`NotPqz`), then call `OP_SELFTEST` and require the expected
hash (`PqzSet.SELFTEST`, the set's, compiled into the contract; it folds in the precompile's own valid and invalid
`R_REG` verdicts for the set's ids). A token takes the precompile and the
id from its `verifier` (a `PqzKeyVerifier`) but never trusts that contract: a verifier naming another "precompile" that
answers 1 to everything is refused at creation (review W-B, 2026-10-19). Since plan 5g-Z1 the creator names no verifier
at all (plan 5g-Z2: `ConfidentialConfig` has no verifier field): it is an immutable of the implementation release, the
`deps[0]` of the env the factory deployed the release with (owner 2026-10-19 / 2026-10-20,
[CTR-ZTH-0020](zether.md#CTR-ZTH-0020)), so the proof system is an attribute of the release (`proofSystemId()`); the init
check stays as a second line. `PqzKeyVerifier`'s
constructor also takes the self-test's `R_REG` vector of its id (≈ 45 KB PQZL / ≈ 200 KB PQZH, too large to compile
into code under EIP-170) as an argument, requires `keccak256(psid ‖ message ‖ pk ‖ proof) == SELFTEST_VECTOR_HASH`
(`PROBE_PQZL` / `PROBE_PQZH`), requires `OP_REGISTER` on it to return 1, then flips one proof bit in memory and requires
0 (`UAPqzProbe`). `PqzToken.initialize` takes no vector: bound to `PQZ`, whose self-test already covers those verdicts,
the probe would add nothing (a 45–200 KB argument on every token creation). `MldsaVerifier` probes `MLDSA65` with one valid and one invalid vector and falls back to Solidity on a mismatch; the SCaaS testnet deploy requires the probe to pass. Any other mismatch ⇒ `SelfTestFailed`.
This self-test, not the chain id, is what keeps `PRECOMPILE` PQZ tokens off chains whose client is not ours (no chain allowlist
since the owner ruling of 2026-10-31). An `OFFCHAIN` token's release may have no verifier (`deps = [0]`) and its proofs are
accepted on its verifier UA's verdict, a UA the creator names: W-B's drain by a named party, disclosed with
[CTR-PQZ-0027](#CTR-PQZ-0027)'s maximum loss.

The chain profile, the private-chain runbook and the node's `pqz` profile flag
(`pqz = { genesis_hash = "0x…", registry = "0x…", tokens = ["0x…"] }`, probe `has_pqz_precompile`, genesis hash ==
registry `chainUid()` == each token's `chainUid`) are in [networks/evm.md](../networks/evm.md#private-chain) and
[node/ops.md](../node/ops.md#pqz).

## 11. Provers

<a id="provers"></a>
<a id="prover-platforms"></a>
<a id="CTR-PQZ-0018"></a>**CTR-PQZ-0018** — **Prover platforms** (owner: retail provers come early): native x86-64
(portable/AVX2) and aarch64 for desktops, servers and the organization key oracle, then **immediately** the
browser/mobile WASM prover: `pqz-core` compiled freestanding to `wasm32-unknown-unknown` inside `pqz-ffi`'s wasm32 build
(below), run in the app's Zether worker under the key-worker rule
([CLI-APP-0024](../clients/scaas-sdk.md#CLI-APP-0024)), single-threaded, with budgets
and a fallback to a **native prover service run by the user** (`pqz-cli serve`). Native iOS/Android libraries are the
same aarch64 C build. Retail on private chains is a near-term use. WASM lacks a 64×64→128 multiply, which the
single-prime `q < 2^42` needs; it is emulated on 32-bit limbs. The engine measurements fix the `q` form (`l`, the prime)
jointly for proof size and WASM speed before vectors freeze. There is no RNS fallback.

**What is built** (core L0 review, 2026-12-02; the earlier plan of a PQ module inside `zether-prover`, feature `pq`, and a
`pqz-cli`, never built and against [ARCH-POS-0013](../decisions/ARCH-POS-0013.md), is in
[history](../history/2026-12-02-pqz-prover-zether-prover-pq.md)). The PQ prover is `pqz-ffi`'s feature `prove`
(`pqz-core/ffi/`): key generation, encryption (`pqzl::enc_*`, the op 7 groups, the opening tokens' leg seed and split
encryption), `prove(op, stmt, wit, rnd32)` for both proof systems chosen by the statement's id, the sender memo
(`memo::{seal, open}`) and the opening code (`opening::*`); its API table is `pqz-core/ffi/README.md` "API". Its wasm32 builds:
`pqz-core/ffi/wasm/` (verify, and `prove` for a wallet that links it with an 8 MiB stack) and `pqz-core/ffi/wallet-wasm/` (the
browser wallet's holder check only, loaded by `clientkeys`). The signer that wallets and the SDK use is `ua-rs`
([CLI-UAL-0001](../clients/ua-libraries.md#CLI-UAL-0001)), which links `pqz-ffi` and keeps the PQZ secret behind its own
API; no API returns a decryption of a ciphertext someone else chose ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).
`zether-prover` holds no PQ code (features `bn254`, `hazmat` only); `zether-read-balance` and BSGS stay for classical
tokens, and PQZ never uses them ([CTR-PQZ-0016](#CTR-PQZ-0016)). The browser prover, its budgets and the user-run native
fallback below are the platform targets of this rule; where they name `zether-prover --features pq` or `pqz-cli`, read
`pqz-ffi` (feature `prove`) and its wasm32 builds.

**clientkeys.** The UA `deriveUAKey(seed, {kind: 'mldsa65', account, index})` / `signUA('zether-auth', authDigest)` with a
vetted JS/WASM ML-DSA package; `sealPqKey`/`openPqKey` as under [keys](#keys); an explicit export of the 32-byte leaf
(never the BIP-39 seed) feeds the native prover or the org key oracle — PQZ proving is **not** in JS. Envelopes: the
existing `MetaTransaction` EIP-712 builder (v1, domain `("SCaaS PqzToken", "1", …)`) and the UA `UAMetaTransaction`
builder (v3, `salt = chainUid`), with `signUA('metatx', digest)` by the dedicated `mldsa65` fee UA; no new signing code.
Details: [clients/signers-clientkeys.md](../clients/signers-clientkeys.md#zether-keys).

**Retail WASM prover.**

*Build target.* `pqz-core` compiled with clang `--target=wasm32-unknown-unknown -O2 -msimd128 -ffreestanding -nostdlib`
(no libc: after the rewrite the fork's portable path uses no stdio, threads, `malloc`, GMP, MPFR or floating point —
upstream LaZer uses all of them; memory comes from a caller-provided arena) and linked by `cc` into `zether-prover
--features pq` built with `wasm-bindgen --target web`, as a separate lazy module `pqz_bg.wasm` next to the classical one.
SIMD128 is a baseline in current browsers; a no-SIMD build is kept for the test matrix. Results are bit-identical to the
native builds (integer-only samplers and rejection, fixed `rnd32` vectors; a WASM/native sampler bit-exactness test).

*Worker isolation.* Proving runs in the app's Zether worker, which opens the sealed PQZ leaf itself (`openPqKey`; the key
worker derived and sealed it with `sealPqKey`), so neither the BIP-39 seed, the PQZ leaf nor the ML-DSA key crosses
`postMessage`; the main thread sends public inputs (statement parts fetched from logs, amount, recipient) and receives
`proof ‖ out`. The ML-DSA signature over `authDigest` comes from the **key worker** (`signUA('zether-auth', authDigest)`),
and so does the envelope signature (`signUA('metatx', uaDigest)` by the fee UA): the envelope fields are fixed before
proving (the binding is in the statement), the signature is made after it (its digest covers `m.data`, which holds the
proof). Both workers terminate on lock, 5 min idle or 5 min hidden. The app's Zether-worker chain list gains the SCaaS testnet for
configured PQZ tokens; the CSP already allows `'wasm-unsafe-eval'`.

*Budgets* (p95, per transfer; measured on reference devices, enforced in CI):

| Item | Desktop browser | Mid-range phone (2022, 8 GB) | Hard limit |
|---|---|---|---|
| Prove `R_TX` | ≤ 5 s | ≤ 15 s | 30 s ⇒ offer the fallback |
| Peak WASM memory | ≤ 128 MiB | ≤ 128 MiB | 256 MiB (iOS WebKit kills larger tabs) |
| Module size | ≤ 1.0 MB gzip for `pqz_bg.wasm` (the classical module keeps its 1.2 MB app budget) | same | — |
| Decrypt + state rebuild from logs | ≤ 200 ms for 64 ciphertexts | ≤ 1 s | — |
| Upload | ≈ 77 KB per transfer (≈ 81 KB in a v3 envelope) | same | — |

The prover streams commitment-matrix expansion from its seed (no tables beyond `NTT(A)`, 512 KB) and reports
rejection-sampling rounds to the UI; LNP22 retries make prove time variable, hence p95 budgets. Single-threaded in v1:
WASM threads need cross-origin isolation (COOP/COEP), which the app does not set. The engine exit target is prove ≤ 6 s
on a desktop (native; raised from 3 s by the owner on 2026-10-13).

*Fallback: native prover service run by the user.* `pqz-cli serve` holds the user's 32-byte PQZ leaf (stdin; never the
BIP-39 seed) and answers `POST /v1/prove` with the same request/response as the worker. **v1 binds loopback only**,
`127.0.0.1:8547` (a loopback origin is a secure context, so the app may call it); CORS limited to the app origin; a
pairing token printed at start, sent as a bearer header. So the fallback serves desktop browsers; a phone that misses
its budget proves through the user's desktop session or waits. LAN mode (TLS certificate, QR pairing) is PLANNED. The
service is the user's (or the organization's key oracle), never a third party's — a prover learns the balance.

*Parameter and proof-size implications.*

- Proof bytes and sizes are platform-independent. The `q` form is **not** an off-chain detail: `q`, `l` and `Δ` fix the
  contract's coefficient bound and plain-term encoding (`PqzCt`), the precompile, every vector and the `proofSystemId`,
  so any change is an on-chain change.
- The single prime `q < 2^42` needs 42×42→84-bit products, which WASM (no 64×64→128) emulates on 32-bit limbs (≈ 3–4×
  slower Montgomery/Barrett steps). `l ∈ {2, 4, 8}` and the prime are picked jointly for proof size and WASM speed before
  vectors freeze. **No RNS fallback**: two NTT-friendly primes of ≈ 2^21 would split fully again and shrink the
  challenge-invertibility bound and the soundness terms to the smallest prime. If the phone budget is missed with the
  chosen `q`, the phone WASM prover waits and phone users prove from a desktop session.
- The kill criterion (≤ 96 KB proof) also bounds phone upload and memory; a proof that passes native budgets but not
  the phone budget keeps native provers and the fallback, and the WASM prover waits.
- JIT-compiled WASM gives no constant-time guarantee; the code avoids secret-dependent branches and indices, the
  residual timing risk is stated (T11), and the native service is the choice for high-value treasury keys. Both
  provers are checked for it on x86-64 with valgrind memcheck (ctgrind: PQZL `pqzl/test/ct.sh`, PQZH
  `pqzh/ligero/runs/ct.sh`; 0 reports on the paths run) and by reading their wasm32 code for 64-bit divisions on
  secrets (`pqz-core/research/code-review-2026-10-19/E-constant-time.md`, `O-pqzh-constant-time.md`).

## <a id="threats"></a>12. Threats

<a id="threats"></a>

| # | Threat | Control |
|---|---|---|
| T1 | **HNDL on ciphertexts** (archive the chain, decrypt in 2035+) | MLWE ciphertexts at β ≈ 476, core-SVP 139 / 126 (target ≥ Kyber-512 under classical and quantum core-SVP); no classical encryption of amounts in PQZ; transports already X25519MLKEM768 |
| T2 | Quantum forgery of validity proofs (mint) | MSIS/MLWE-based LNP22; no pairing or DL anywhere in PQZ proofs; the verifier enforces the norm bounds the MSIS estimate assumes, incl. the whole `z2` (lazer#26, [parameters](#CTR-PQZ-0003)); in `OFFCHAIN` mode validity rests on the verifier UA instead (T27) |
| T3 | Quantum forgery of authorization | ML-DSA-65; a hybrid `msig` only adds a classical check, never replaces it |
| T4 | Malformed ciphertexts (out-of-range coefficients, wrong lengths, huge noise) | `< q` checks in Solidity and precompile; every ciphertext comes with a proof of exact norms; the only trivial term (the plain term of `T`) is built by the contract |
| T5 | Noise growth ⇒ wrong decryption or failure oracle | worst-case bound + `K_MAX`, enforced at credit **and** at debit (`unitsOf(T)`), 4.1× margin before soundness is at risk (per-block ℓ2 bounds, `proofSystemId` v2; v1 checked only their sum, ≈ 1.12×, [noise](#noise)); no bootstrapping needed; a failure is impossible, not merely unlikely ([2024/127](https://eprint.iacr.org/2024/127)) |
| T6 | Decryption-noise leakage (IND-CPA^D style) | the noise leaves the device never: disclosure is ZK ([CTR-PQZ-0014](#CTR-PQZ-0014)), no "decrypt and publish" API, and `ua-rs` returns no noise. Inside a process the raw entries return it: the C `pqz_dec` / `pqz_dec_win` and `pqz-ffi`'s `pqzl::dec` / `dec_win` return digits **and** noise, `pqzl::decrypt_raw*` the centred values; the owner's `hazmat` gate over them ([CLI-UAL-0042](../clients/ua-libraries.md#CLI-UAL-0042), 2026-11-06) is BUILT on branch `core-l0-spec` (core L0 review M7): nameable only under feature `hazmat` (Rust) or `PQZ_HAZMAT` (C), which `ua-rs`'s private decrypt path enables |
| T7 | Credit and shield flood: filling a victim's queue | credits and shields are **never refused** (plan 5h, [CTR-PQZ-0006](#CTR-PQZ-0006)), so a flood no longer locks an account; it costs the victim delay and rollover work. Measured cost of the work (plan 5h Task 8d part 2b, [§7.6](#76-rollover)): at `n2304-kmax4096` a rollover is ≈ 5.69 M + 79.5 k per entry (`ROLL_MAX = 80` ≈ 12.05 M direct, 12.11 M relayed through `mtxExecute`, 12.27 M through `uaExecute`; a TRIVIAL entry costs less), 10,000 queued decoys = 125 rollovers, run by keepers, the owner or a relayer; recovery of a full `acc` is one refresh (6.84 M regular as a relayed transaction, of which the precompile 4.85 M at its provisional row, and 20.79 M of EIP-8037 state gas, [§9.3](#93-gas-model)). The flooder pays per entry: a proven transfer (op 1, auditor: 9.17 M regular with the precompile 7.05 M and the proof's calldata, 21.44 M state, §9.3), a decoy leg `decoyFee` to the victim (`d ≥ minDecoyFee`, paid to every leg), a shield one TRIVIAL slot per account and block (a merge within the block ≈ 52 k, an append ≈ 74 k; at one per 5 s block ≈ 17,280 entries a day ≈ 0.16 G gas of rollover work). Shields are free for the sender (owner 2026-10-20, gas only), so on the SCaaS testnet, where gas is free, permissioned submitters and node rate limits remain the real control; rollover is public |
| T8 | Rollover grief against in-flight proofs | proofs: impossible by construction (the same `T`, [CTR-PQZ-0008](#CTR-PQZ-0008)); calldata: none left, since `acc` and the inline window are read from state and a stale optional hint is ignored; **`ROLL_AGE = 5` blocks** keeps entries made after the proof from being rolled past `p`, so entries made after the proof cannot be rolled past `p` for five blocks, and after that the debit settles while `rolled − p ≤ INLINE_MAX` (the un-roll keeps order and loses nothing). Residuals, bounded harm and no loss: more than `INLINE_MAX` entries above `p` rolled before the debit lands (re-prove at a new `p` on `PendingRange`; review C0-6, owner ruling 2026-10-27: an attacker's 17-entry flood plus two rollovers kills an in-flight debit at a cost of 17 units to the victim per attempt, liveness only, [CTR-PQZ-0008](#CTR-PQZ-0008) (a)), and a debit whose window holds an entry of its own block, revertible by a same-block merge ([§7.3](#73-shield)); clients prove at `p = pendingCount` and retry once on `InlineTooFar` or `ProofRejected` |
| T9 | Replay / proof transplant | `sendCounter`, `chainId`, `chainUid`, `token`, `registry`, `validUntilBlock`, UAs, fee, beneficiary and `envelopeBinding` in the statement; envelope 2D nonce and `validUntil`; strong FS |
| T10 | Fiat–Shamir for multi-round LNP22 (round-by-round grinding; QROM) | `op` and statement absorbed first; every challenge round ≥ 128-bit sound on its own, listed per set in `e-s0.txt` §5; QROM soundness an assumption, stated; tracked for the audit. PQZH (Ligero, [CTR-PQZ-0044](#CTR-PQZ-0044)): every term of the soundness sum at least 128 bits classical in the ROM (the query term counts 16 grinding bits), the aggregate 127.23 / 127.40 / 127.55 bits at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384`, never quoted as 128; QROM assumed likewise; a quantum Grover attack on the Fiat–Shamir grinding halves the query term (gate B review 2026-10-17, pqzh-ligero.md §5.1 and §12) |
| T11 | Side channels in the prover (timing of sampling, rejection, Gaussian masks; WASM JIT gives no constant-time guarantee) | constant-time CBD; masking sampler **rewritten** integer-only and constant-time (CDT full-table scan or uniform masks) — upstream uses `double` and MPFR on secret-dependent values; rejection test in constant-time fixed point, since rejected attempts would otherwise leak `⟨z, v⟩` through timing; no secret-indexed tables (software AES bitsliced) |
| T12 | Randomness reuse | salted derivation for transfers, fresh CSPRNG randomness for burn / refresh ([CTR-PQZ-0019](#CTR-PQZ-0019)); hedged proof masks |
| T13 | Precompile bug ⇒ consensus split or false accept | single C core shared with prover tests; continuous ASan/UBSan fuzzing of `pqz_verify`; fail-closed returndata check; deterministic integer code |
| T13a | Precompile **crash** (abort, OOB, stack overflow) on crafted input ⇒ the single signer dies ⇒ chain halt | never-crash requirement: Rust bounds-checked decoder, error returns instead of `abort`, fixed arena and stack, bounded loops, no timeouts ([CTR-PQZ-0010](#CTR-PQZ-0010)); follower-only public RPC and pre-simulation |
| T13b | Malicious recipient keys extract hints on the shared `(r, e1)` (forms `e^T r − s^T e1 + e2`) | assumption "MLWE with ≤ 32 adversarial perfect hints on `(r, e1)`" (DDGR20 worst case β 463.9); for `R_TXM` per `(r_g, e1_g)` see T21; fresh `(r, e1)` per operation; split-randomness fallback ([CTR-PQZ-0004](#CTR-PQZ-0004)) |
| T13c | Chain-id collision (former id 9000 = Evmos Testnet; 22779 not assumed unique) | owner move to the SCaaS testnet; precompile self-test; `chainUid` (NET-ALL-0022: genesis hash and chain id) in every statement, `entryRef` and `UAAuth`; node binds genesis hash, registry `chainUid()` and token |
| T14 | Rogue / stolen public key registration; claiming a victim's PQ signer for one's own PQZ key | `R_REG` PoP over the portable digest of the signer's UA and its attributes, beside the signer's own PoP over the `registrationDigest` that covers the proof's hash ([CTR-UA-0007](accounts.md#CTR-UA-0007)); keyHash group `pqz-mlwe`, held only by proven keys, so listing a victim's key without a proof blocks nobody; front-running yields the identical record |
| T15 | Leaked PQZ key | read-only breach (auth key separate, [CTR-PQZ-0012](#CTR-PQZ-0012)); move funds to a new UA |
| T16 | Leaked ML-DSA key | cannot spend without the PQZ key's proof; since 3g the PQZ key rotates by versions ([CTR-PQZ-0031](#CTR-PQZ-0031)): add a version and migrate, or move funds to a new UA |
| T17 | Implementation immaturity (research-grade LaZer, unaudited fork with six rewritten layers) | UNAUDITED label, allowlist, self-test, owner gates (licence clearance and the AI audit of [ARCH-POS-0014](../decisions/ARCH-POS-0014.md)) before any real funds |
| T18 | Broken v1 envelope key (quantum ECDSA, leaked EOA) | authority split ([CTR-PQZ-0015](#CTR-PQZ-0015)): the envelope signer authorizes only its public balance and nonces; confidential value needs the PQ `authSig` + proof; bound ops cannot be re-pointed (their amounts, recipients and outputs). Residual: loss of that signer's public float and liveness of its own relayed ops; on a relayed op the storage mode (BUNDLE / HASH / NONE) and an unwrap's leg / `minOut` are bound by the envelope signature only (the PQ `authSig` covers `envelopeBinding`, which excludes `data`), so the key holder can re-sign the same op with another mode (`…NoBundle`), as `mtxUnshield` instead of `mtxUnshieldUnwrap`, or with another leg / `minOut`, and front-run: at worst no entry is stored or the payout takes another form, with no value lost beyond the public float above (review 5g L1, 2026-10-19). **Closed by plan 5h D15:** the mode is folded into every relayed binding (`keccak256(abi.encode(envelopeBinding, uint8(mode)))`) and an unwrap's leg / `minOut` likewise, so a re-signed envelope with another mode or leg no longer verifies against the proof; NONE is retired, so `…NoBundle` no longer exists; v3 path with an `mldsa65` fee UA removes the classical key |
| T19 | Envelope stripping or re-wrapping (relayer takes the op out, or into an envelope with its own fee/recipient) | `envelopeBinding` in the statement (direct calls: 0, a transfer's mode binding, the unwrap binding), checked through the `authSig` before the precompile, as classical [CTR-ZTH-0006](zether.md#CTR-ZTH-0006) |
| T20 | Fee griefing: envelopes that fail late to burn relayer gas | the signer's `shieldIn·shieldScale` pulled before the authorization and the precompile (a cheap revert; C2-5, controller proposal 2026-10-27, owner may override); the outer fee and nonce taken after verify (§7.11), so a failing op reverts whole; relayers pre-simulate on a follower; gas on the SCaaS testnet is free, the cost is block capacity |
| T21 | Malicious recipient keys extract hints on a multi transfer's shared `(r_g, e1_g)` (16 per leg and auditor window) | `s_aud` legs per group with the auditor (2 / 3 / 4 / 4 per set), 4 without: ≤ 32·s_aud / 64 hints; every auditor copy at its own window, the auditor never a party (F-4); β ≥ 450 at every set but `n2048-kmax1024` (DDGR20 451.9, dual_hybrid − offset ≈ 444: the owner-accepted exception to CTR-PQZ-0003's 450); fresh randomness per operation ([CTR-PQZ-0004](#CTR-PQZ-0004), [CTR-PQZ-0026](#CTR-PQZ-0026)) |
| T22 | Decoy flood: listing victims as decoys (`M − 1` victims per transfer) | each unit is a proven leg; the cap on `acc` keeps the noise budget and is never a refusal (head-of-line delay only); **`decoyFee`**: the sender pays `d ≥ minDecoyFee` to every leg, the victim included, so a flood pays its victims for the rollover work; T7's permissioned submitters and rate limits; wallet load spreading (P6h) |
| T23 | Burying real credits behind junk (ordered roll-over) | strict order is deliberate (it hides which ring members were decoys); a real credit behind `x` decoys is spendable after `⌈x / ROLL_MAX⌉` rollovers (`ROLL_MAX = 80` at `n2304-kmax4096`: 10,000 decoys = 125 rollovers, ≈ 12.1–12.3 M gas each relayed), or at once in the owner's own debit with `p` within `INLINE_MAX` of `rolled`; the owner can always spend `acc` with `p = rolled`; keepers roll decoy credits (P6i); the decoy fee compensates the work |
| T24 | Decoy selection and intersection (inactive or fixed decoys, repeated payments with varying decoys, the real recipient's next activity, colluding decoys) | wallet policy (P6h): recently active candidates from the registry's per-kind list ([accounts CTR-UA-0029](accounts.md#CTR-UA-0029)), stable sets per payee and week, load spreading; anonymity set ≤ `M` minus colluders. The activity filter adds gas-level cost only (pending entries and rollovers are cheap and permissionless; a sybil picked once is credited by the honest op 7 for free), so the real sybil bound is the one-time PQ registration |
| T25 | Op confusion (op 1 vs op 7, sizes, groupings, auditor on / off) | distinct `opTag`, the length bound to `(id, M, A)`, `M` and `recipientsHash` in the statement; negative vectors |
| T26 | A disclosure reveals that its leg was a decoy (amount 0), narrowing the other recipients' set | by consent of the discloser, as classical |
| T27 | **Dishonest, censoring or compromised verifier UA** (`OFFCHAIN` tokens, [CTR-PQZ-0027](#CTR-PQZ-0027)) | A false verdict fabricates a balance under a signing UA the verifier controls and drains the pool through it: **maximum loss `min(totalShielded, maxShielded) · shieldScale` public units** (the whole shielded pool; on kinds 5 and 13 that much underlying); it cannot spend a victim's balance (every debit needs the subject's `PqzAuth`, [CTR-PQZ-0012](#CTR-PQZ-0012)). Outputs of a dishonest verdict need not be valid encryptions, correct auditor copies or recoverable balances. The verifier sees every debit **before inclusion** and can refuse or delay any party selectively; a relayer is replaced at once, a verifier only after the notice (a revocation stops everyone). A verifier that stops signing freezes every confidential balance (debits, unshield, refresh) while shields still land (the node's opt-in refusal, [NODE-JOB-0022](../node/job-api.md#NODE-JOB-0022)); a lost **fixed** verifier freezes them for ever. With an auditor on, it learns which ops are audited (public on chain anyway). Controls: the containment below; every acceptance auditable (the proof and the verdict in calldata, `PqzVerified` naming the verifier, both hashes and the epoch; the replay at the exact transaction position, [integration.md](../integration.md#pqz-offchain-checks)); the frozen shape and the epoch ([CTR-PQZ-0028](#CTR-PQZ-0028), [CTR-PQZ-0029](#CTR-PQZ-0029)); a k-of-n `msig` of derived keys recommended; the reference verifier rebuilds the statement from state and binds release → set. Not slashable. **Key recovery (own-key tokens without the sealed opening only)** (2026-11-13; BUILT in the contracts: the key classes, [CTR-PQZ-0037](#CTR-PQZ-0037); the wallet controls keep the status of CLI-SGN-0050, CLI-SGN-0051 and app.md). A false verdict can plant a crafted credit; the holder's next debit, or its absence, answers one question about its key of that token; the auditor's key of that token is exposed the same way and opens every audited amount. Accepted by the owner for class `offchain-token` with the opening off ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md) Change, with the loss as worded there). Controls: the per-token key ([CLI-SGN-0050](../clients/signers-clientkeys.md#CLI-SGN-0050)), registration per token as the holder's acceptance, the warning wallets show before it (the Change's loss sentence, word for word, [app.md](../clients/scaas-sdk.md#pqz-key-class-warnings)). Shared-key tokens: closed by [CTR-PQZ-0040](#CTR-PQZ-0040) and [CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051); the control is the planted-probe test (spec `2026-11-13-pqz-three-keys.md` §14 item 1). **UNAUDITED.** |
| T34 | (2026-11-13, [CTR-PQZ-0037](#CTR-PQZ-0037)) **Auditor evasion on shared-key tokens** | A sender can append a credit whose `O_a` is junk to anyone: the auditor reports it `unreadable`, and an honest recipient's wallet refuses it ([CLI-SGN-0051](../clients/signers-clientkeys.md#CLI-SGN-0051) step 9), so it is never spent. Only when the recipient's own rollover or debit takes such an entry unmarked (`unreadable, taken`) have both wallets been modified; that names both UAs: a compliance event for the issuer, no contract action (owner 2026-11-13). SPECIFIED. **UNAUDITED.** |
| T28 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **Drain of `SHIELD_POOL`** by continuous confidential transfers (controller A3) | An honest proof cannot pay out more than a hidden balance lost ([CTR-PQZ-0036](#CTR-PQZ-0036)): `vf` is inside the proved `fee`, and `totalShielded` moves with the pool (A2), its subtraction checked. **A lying `OFFCHAIN` verifier is the only path to a drain** (on a `PRECOMPILE` token only a broken proof system, T2), bounded by CTR-PQZ-0027's maximum loss `min(totalShielded, maxShielded) · shieldScale` public units; `verifierFee` does not widen it: every payout of a debit, the verifier's included, leaves the pool only as `totalShielded` falls, and the verifier's own fees count inside that bound, not beside it. `PRECOMPILE` tokens: `vf = 0`, unchanged |
| T29 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **Admin raises the fee as a hostage** (Fable P2-2, controller call) | **The real bound is the immutable cap**: no op pays more than `verifierFeeMax` to the verifier, whoever acts. The notice protects only against an admin who does not control the verifier: `VerifierFeeProposed` (an indexer alert, [indexer-feeds.md](../node/indexer-feeds.md#pqz-verifier-rows)) gives holders `noticePeriod` to leave at the old fee, but every exit is a debit that needs a verdict, so a verifier that is the admin, or sides with it, can withhold verdicts in the window and leave nobody able to go (inside CTR-PQZ-0027's trust, which already lets such a verifier take the pool). A confirm comes no earlier than `eta` and dies after `eta + noticePeriod` or at an admin change; a live pending past its `eta` is confirmable in one transaction, so wallets treat its value as the fee of any op not yet landed. With `noticePeriod = 0` there is no notice (disclosed). A transferable verifier lets the admin name itself the payee (with the verifier's own notice), still within the cap. A creator that wants no fee power sets `verifierFeeMax = 0` |
| T30 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **Dust below the fee** | A hidden balance below `txFee + vf` (with `M·d` on op 7) cannot be debited at all, unshield, refresh and a stale version's migration included, unless the same call tops it up with `shieldIn` from the holder's public balance of the same token, or the admin lowers the fee (at once). A top-up is public: a wallet tops up a round amount, never the exact shortfall, which would publish `v + fee − balance` (Fable P3-5). The largest unshield is `T − fee`. With admin 0 the fee never moves: such dust stays until topped up. Wallets warn ([clients/app.md](../clients/scaas-sdk.md#pqz-verifier-display)) |
| T31 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **The verifier as a payee fails a regulated check** (12, 13; Fable P2-1, controller call) | A frozen, `KYC`-lapsed (an expiry counts) or listed-out (3s) verifier halts every debit of the token while `vf ≠ 0`, transfers, unshields, refreshes and unwraps alike (CTR-AS-0025 refuses the leg), while shields keep landing: a token-wide stop that is not the pause and has no `pausedUntil`, in the hands of the freezer, the registry's KYC providers or the list holders. Relief: the admin sets the fee to 0 at once, or the cause is lifted; **with admin 0 there is no relief** (the fee never moves, the verifier is never replaced) but the cause's own. Under `ALLOWLIST` a verifier not yet listed makes every debit fail from the first block. Wallets and the wizard warn ([clients/app.md](../clients/scaas-sdk.md#pqz-verifier-display)); the matrix runs the frozen case and its relief (matrix group `pqoff`); no new mechanism. With `vf = 0` nothing is checked. A verifier nobody can sign for (a pool address as a native id) passes no op, so no fee reaches it |
| T32 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **A fee change strands built ops** | Every op proved and signed at the old fee refuses, op 7 in both forms included, and no fee change can move value between the legs and the verifier ([CTR-PQZ-0025](#CTR-PQZ-0025); Fable P1-1); funds are not at risk, the holder re-proves. Relayers simulate first; a queued job is `PQZ_FEE_MISMATCH`, back in the queue, never `dead` ([NODE-JOB-0022](../node/job-api.md#NODE-JOB-0022)). **The immediate decrease is a lever** (Fable P3-2): an admin can strand every in-flight debit by one-unit decreases, up to `verifierFee` times, on a fixed-verifier token too (a new admin power over debits there); liveness only, disclosed. A cancel (`setVerifierFee(cur)`) strands nothing. A wallet that sees a pending increase with `eta` before its op's deadline warns or waits |
| T33 | (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036)) **Forced refreshes** | A full `acc` needs a debit (CTR-PQZ-0006), which now costs `vf`. A griefer forces one refresh per `K_MAX − 2` credits into the victim, paying it at least `K_MAX − 2` units (shields) or `(K_MAX − 2)·minDecoyFee` (decoy legs) for each; the victim loses net only when `vf` exceeds that. Disclosed; the wizard shows the ratio for the chosen set |

<a id="verifier-containment"></a>**Containment of a dishonest verifier, by configuration** (T27; Codex #11):

| Configuration | On-chain answer |
|---|---|
| transferable, live owner | `pqzRevokeVerifier()` at once (freeze), then a new verifier after the notice period |
| fixed, or owner renounced (`owner() = 0`) | **none** on the plain kinds 4, 5 (no `PAUSE`); on 12, 13 the issuer's `PAUSE` / `FREEZE` **only if** those features were set at creation and their roles are live |
| regulated 12, 13 with live controls | `PAUSE` / `FREEZE` at once, in addition to the above |

<a id="what-stays-classical"></a>**What stays classical (stated, not hidden).**

- Clique block signing (secp256k1): a quantum adversary with the signer key could produce blocks; it cannot decrypt PQZ
  amounts or forge PQZ proofs, but it could censor or reorder. Consensus PQ is out of scope.
- Relayer lane keys (gas only) and the public ERC-20 underlying, `mtxShield`/`mtxUnshield` amounts (public by design).
- A v1 envelope signer (ECDSA/1271): it controls only its public `PqzToken` balance and its nonces (T18); the v3 path
  with a PQ fee UA has no classical key on the op path.
- Classical Zether tokens on the same chain keep their HNDL exposure; migration moves pilots off them.
- Metadata: identities and the transaction graph are visible (ring size 2), exactly as classical.
- An `OFFCHAIN` token's validity with a classical verifier UA (EOA, `secp256k1`, `p256`, `webauthn-p256`): a quantum adversary
  who forges its signature has T27's drain. An `mldsa44` / `mldsa65` verifier keeps it post-quantum; an `msig` is as strong as the
  cheapest set of members that reaches its threshold.

## 13. Hybrid path and migration

<a id="migration"></a>
<a id="CTR-PQZ-0020"></a>**CTR-PQZ-0020** — **Migration classical → PQZ** is `ZetherToken.mtxUnshield` to the owner's address then
`PqzToken.mtxShield`; the amount is public on the SCaaS testnet once. No cross-system equality proof in v1. Classical Zether holds
no production funds (unaudited), so only pilots migrate.

| Phase | What runs | HNDL status |
|---|---|---|
| H0 (today) | classical Zether, unaudited, on every chain with the BLS12-381 precompiles once the kind is enabled ([CTR-ZTH-0052](zether.md#CTR-ZTH-0052), owner ruling 2026-10-31) | exposed, but no production funds |
| H1 | PQZ on the SCaaS testnet behind [CTR-PQZ-0001](#CTR-PQZ-0001), dev and pilot only | amounts PQ-safe from first use |
| H2 | pilots migrate classical → PQZ: `ZetherToken.mtxUnshield(…, ownerAddress)` then `PqzToken.mtxShield(ua, amount)` with `approve(PqzToken)` (spender is a contract, [CTR-TOK-0001](token-wrappers.md#CTR-TOK-0001)) | each migrated amount is public once on the SCaaS testnet |
| H3 | release gates **G-LIC** (licence/patent clearance) and the AI audit of [ARCH-POS-0014](../decisions/ARCH-POS-0014.md) ([CTR-PQZ-0001](#CTR-PQZ-0001)) — both before any production or commercial use | — |

No dual-stack ciphertexts (ElGamal ⊕ lattice secret-sharing of every balance) and no cross-system equality proof: both
would make every transfer carry two proof systems for the benefit of balances that, by gate, do not exist.

Per-family availability: EVM SCaaS testnet (Nethermind, ours) **v1**; dev chains 31337/1337 tests only (anvil cannot host
the precompile: forge tests mock it with `vm.mockCall` on KAT inputs; end-to-end on a SCaaS testnet copy); other private
EVM chains and public EVM chains: open wherever the `PQZ` precompile passes the self-test, with no chain-id allowlist
(owner ruling 2026-10-31, [CTR-PQZ-0001](#CTR-PQZ-0001)) — today no other chain has the precompile; Cosmos SDK private
chains feasible later (a Go module calling `libpqz` via cgo); Hedera, Soroban, Sui, Aptos, Solana, GRAM no
([networks/README.md](../networks/README.md#availability)).

## 14. Vectors and tests

<a id="vectors"></a>

**KATs** in one canonical directory, `smartcontracts/vectors/pqz/` (P6e D9), read in place by every consumer (the
precompile and its fuzz targets, the forge tests, the clients; no copies). Written by one generator, `pqz-ffi`'s
`pqz-vectors` (`--check` regenerates and compares byte for byte), and checked file by file by the independent
`pqz_kat.py`; the directory's `README.md` documents every field. Built in P6e:

| File | Content |
|---|---|
| `matrix.json` | `keccak256` of `A` coefficient bytes + first/last 8 coefficients of `A[0][0]`, `A[31][31]` |
| `cbd.json` | SHAKE inputs → CBD(1), CBD(20) samples |
| `keygen.json` | seed32 → ctr used, `keccak256(pk)`, norms (no searched-resample row: ≈ 2^-70 per seed; the resample path and the ctr-64 error are pinned by test-hook KATs, `pqz-core/pqzl/test/pqz_keys_kat.c`) |
| `enc.json` | `seed_enc`, recipients, messages → `u`, `v_j`; `Add`/`Sub`/`Trivial`; `Dec` → `M`, value (noise omitted from public vectors) |
| `statement_{transfer,burn,refresh,register,disclose}.json` | header fields and objects → statement bytes ([serialization v1](#serialization); transfer with and without the auditor), `keccak256(statement)`, `authDigest` per id, `entryRef`, the disclosure bundle |
| `proof_pqzl.json`, `proof_pqzh.json` | per id the forms of `PQZL_ID` / `PQZH_ID` (`R_REG`, `R_TX`, `R_TX0`, `R_BURN` + REFRESH, `R_DS`, `R_DR` + AUDITOR, and the op 7 rows below): statement, prover-API witness, `rnd32`, proof, `expect: true` (fixed `rnd32`, so byte-exact across native and wasm32), disclosure openings |
| `fee0.json` | fee = 0 (owner 2026-10-14) for `TRANSFER`, auditor off, `BURN`, `REFRESH`, both ids |
| `negative.json` | precompile inputs that must give `0` (or revert at `MAX_INPUT + 1`): every canonical-encoding rule with its decoder reason, op / `opTag` / id confusion, lengths ± 1, the limits, framing, self-test misuse, truncated / extended / bit-flipped proofs, proof-encoding edits; non-canonical openings |
| `selftest.json` | the `OP_SELFTEST` hash and every input of it, including its valid and invalid `R_REG` verify per id |
| `statement_transfer_multi.json` (P6-ANON S4) | op 7 statements for every built `(id, M, auditorOn)` (decoy positions, a two-real-leg row, a group-boundary row); `proof_pqzl.json` / `proof_pqzh.json` carry 11 / 8 op 7 proof rows and `negative.json` 342 op 7 rows |
| `proof_pqzl_split.json` (three-key round, K3-0004) | PQZL proofs of `R_TXS` / `R_TXS0` under `PQZL_SPLIT_ID` ([CTR-PQZ-0038](#CTR-PQZ-0038)), fixed `rnd32`, from the `TRANSFER` / `TRANSFER0` scenario with `u_f` appended |
| `opening.json` (K3-0004, K3-0006) | the leg seed `seed_leg`, the split encryption (`u_f`, `v_f` from `seed_enc`; the leg from `seed_leg`) and the sealed openings with the holder check ([CTR-PQZ-0040](#CTR-PQZ-0040)) |
| `state.json` (not from `pqz-vectors`) | a token's raw storage words in several account states, written by the forge test `smartcontracts/evm/test/pqz/PqzStateVectors.t.sol`; `pqz_kat.py` `check_state` rebuilds every `T`, `entryRef` and leg from them |
| `<set>/verifier_fee.json` (group 3t, not from `pqz-vectors`) | the fee word and payouts of [CTR-PQZ-0036](#CTR-PQZ-0036), written per build set by `smartcontracts/evm/test/pqz/PqzVerifierFeeVectors.t.sol` (a `n2048-kmax1024` build writes it at the directory's root); only the default set's `n2304-kmax4096/verifier_fee.json` is committed |
| `<set>/wallet_state.json` | not a cross-language known answer: `ua-rs`'s own wallet rows (the directory's `README.md`) |
| `worstcase_noise.json` | completeness KAT: a receiver key at the norm bounds; `K_MAX − 1` credits whose `e2`, `e1`, `r` are aligned to maximise `e_t^T r − s_t^T e1 + e2` within the proven norms (noise 1,023 · 11,872 = 12,145,056); the debit over all of them proves and verifies in both systems |

Later phases add, in the same directory: `derive.json` (P6h), `register_pqz.json`, `auth_*.json`, `metatx_pqz.json`
(P6g), `mldsa65.json`, and the constructor vector with `SELFTEST_VECTOR_HASH` (P6g):

| File | Content |
|---|---|
| `derive.json` | BIP-39 seed → derivation seeds, PQZ pk, ML-DSA pk, UAs, keyHashes (rows also in the UA `kinds.json`) |
| `mldsa65.json` | NIST ACVP-style vectors via the chosen implementation |
| `auth_{mldsa65,mldsa44,msig}.json` | `authDigest` → the UA `ua_msg` (with `MSG_TAG`, `TAG(authKind)`, `PURPOSE_ZETHER_AUTH`) → signature, for an `mldsa65`, an `mldsa44` and a hybrid `msig {mldsa65 w1, p256 w1} t=2` holder; each verifies through `UARegistry.requireAuthorized(fromUA, PURPOSE_ZETHER_AUTH, …)`; rows shared with the UA vectors |
| `register_pqz.json` | the pre-UA-8 chain-bound form (`popDigest` with `chainKeyHash`, `chainUid`); UA-8 moved the registration rows to `smartcontracts/vectors/ua/portable.json` (`R_REG` message over `portableRecordDigest`, the signer's PoP over `registrationDigest`; the `pqzPop` bytes there are length-faithful filler, not proofs) |
| `metatx_pqz.json` | per op and path: envelope fields → `metaTxDigest` (v1 domain, no salt) / `uaDigest` (v3, `salt = chainUid`), `envelopeBinding` / `uaEnvelopeBinding`, the bound statement and `authDigest`, the signature (ECDSA, `mldsa65` fee UA); the direct form with binding 0; typehashes pinned to the classical meta-tx vectors and the UA `metatx3.json` |
| `verdict.json` (group 3f, BUILT) | `PqzVerdict` digests in a fixed token's domain (`SCaaS PqzToken`, the SCaaS testnet's chain id and `chain_uid`) over the `(stmt_keccak, proof_keccak)` pairs of the build's set's `proof_pqzl.json` (`REGISTER` left out), epochs 0–2, the typehash and `PURPOSE_PQZ_VERDICT`, and an EOA verifier's `UASig` over the registry's `uaAuthDigest`; written by `test/pqz/PqzVerdictVectors.t.sol` (`WRITE_VERDICT_VECTORS=true`), which otherwise recomputes every row as a pin (another set's build skips it); read by `clientkeys`, the node and `scaas-pqz-verifier` (T46–T48), and by `ua-rs` in its own round |

The UA `smartcontracts/vectors/ua/kinds.json` gains the `pqz-mlwe` row (seed → pk, UA, keyHash).

**Cross-language and cross-backend.** Same vectors through: `pqz-core` portable, AVX2, aarch64, freestanding `wasm32`
(bit-exact samplers: the same `rnd32` gives the same masks, rejection decisions and proof bytes on native and WASM);
upstream LaZer for the **arithmetic layer only** (NTT, ring products, norms) via the committed golden dump
`pqz-core/pqzl/kat/lazer-<commit>.json` ([CTR-PQZ-0009](#CTR-PQZ-0009); no AVX-512 runner in CI), since transcripts
differ once samplers and PRNG change; Rust reference `Enc/Dec`; Solidity `PqzCt` (add/sub/hash/`< q` check); JS
clientkeys (derivation, ML-DSA, `authDigest`); a pure-Python `pqz_kat.py` (no numpy) for encoding, `A`, CBD, keygen,
`Enc`/`Dec`, statements (`--check` reports drift, like classical `kat.py`).

**Negative cases** (each must give `0` from the precompile or a named revert):

- any single bit flipped in proof or statement; truncated/extended proof; wrong op for statement; wrong
  `proofSystemId`;
- a coefficient `= q` or `≥ 2^42` in `pk`, `acc`, inline, `out`; wrong lengths;
- **malicious-prover harness** (a debug build of `pqz-core` with checks disabled, never shipped): `v > balance`; digit
  16; `M_i = 2^14`; carry out of range; `e_T` at `2^24`; `‖r‖ = 37`, `‖e1‖ = 165`, `‖e2‖ = 65`; `v_t` and `v_a` with
  different `d`; `T` from a different `acc`; `T` without the `shieldIn` term or with another `shieldIn`; key of another UA;
- stale `sendCounter`; `validUntilBlock` passed; `|p − rolled| = 17`; `p > pendingCount`; `p < floor` (would subtract
  credits the last debit consumed); an all-zero shared `u` (`ZeroU`, op 1, each op 7 group, burn, refresh); a third-party
  `mtxShield` between prove and submit (must still succeed); self-transfer; unregistered receiver; auditor flag mismatch;
  `beneficiary == toUA`; credits and shields beyond the old 1,024 cap (never refused, op 1, op 7, shield);
- **state layout (plan 5h, `PqzStateTest`, 19 tests + the invariant):** cap clamp / `CapReached` / refresh reset /
  `UnitsInvariant`; a rollover past the queue reverts; `AccNotPrepared`; **RF1** the un-roll at `p = rolled − INLINE_MAX` right
  after a `ROLL_MAX` rollover with TRIVIAL entries and credits in the window (and `PendingRange` one below); **RF2** a stale
  hint, the old materialised `acc` as hint after a debit (the MAT flag is checked first), a malformed hint, a valid hint (each
  with `expectCall` on the exact precompile input); **RF3** `RollTooYoung` at `block_i + ROLL_AGE − 1`, a young inline entry in
  the owner's debit, the three W-E races as "a rollover between prove and submit still settles"; **RF9** shield merge / append,
  no merge into a same-block spent tail, TRIVIAL on both sides of `p`, `shieldIn`, and the documented same-block residual
  (`test_trivial_sameBlockResidual`); restore from state alone (credits, merged shields, an op 7 leg, a rollover, a burn
  reference, an un-roll); the op blob is the bundle. Pool tests (`PqzPoolTest`): free third-party shield to the pool, txFee
  on op 1 and burn, the pools refused as payee or spender, `decoyFee` uniform per leg and its bounds, the D15 folded binding
  (a pre-D15 proof and a `…NoBundle`-style proof both `ProofRejected`), every event's exact data;
- **invariants** (`PqzStateInvariantTest`, `PqzPoolInvariantTest`): each debit's `T` equals `ref + Σ entries [lastP, p)`, every
  pending ciphertext is in exactly one place, `cleared ≤ floor ≤ rolled ≤ pendingCount`; `balanceOf(SHIELD_POOL) ==
  totalShielded·shieldScale`, `totalSupply` moves only with wraps and unwraps, every fee is in a public UA balance;
- **chain uid**: a proof, authorization or disclosure valid on one SCaaS testnet copy is replayed on a second copy with the
  same chain id, token and registry addresses but another genesis/`chainUid` ⇒ 0 / `AuthRejected`; `initialize` with
  `registry.chainUid() == 0` reverts;
- **op / proofSystemId confusion:** each valid proof submitted under every other `op` byte, under its own op with another
  op's `opTag`, and with a `proofSystemId` the precompile does not implement ⇒ 0; register and disclosure statements
  without the 64-byte prefix ⇒ 0; a disclosure proof replayed against another registry ⇒ 0;
- rollover race: a debit proven at `p`, then `mtxRollOver` of 3 / 16 / 17 credits (aged by `ROLL_AGE`), then the debit ⇒ ok / ok /
  `PendingRange` for 17 (the rollover raised `floor` past `p`: the flood case of CTR-PQZ-0008 (a), accepted, the wallet re-proves), `InlineTooFar` only for a window of more than `INLINE_MAX` entries at proof time; then decrypt both accounts and check conservation;
- registry: PoP for another chain/registry/UA; same `pk` twice, on an `msig` and an ML-DSA UA (`UAKeyInUse`); a PQZ key on
  an EOA, a classical single key, `slhdsa128s`, a classical-dominant `msig` or a Zether UA (`UAPqzHolder`); ML-DSA
  signature with empty instead of kind-tag context; **key binding**: the PQZ key stripped or swapped by a front-runner,
  or `R_REG` made for another UA's digest ⇒ `UAPoP`; a PQ-eligible `msig` without its `pop` ⇒ `UAPoP`; an `authSig` over a
  message without `MSG_TAG`, or with `TAG(mldsa65)` for an `mldsa44` or `msig` signer ⇒ `AuthRejected`; a leg or auditor
  without a PQZ key ⇒ `AccountNotRegistered`;
- disclosure: right amount ⇒ true, amount ± 1 ⇒ false, wrong `entryRef`, bundle bytes not matching the hash;
- **burn / refresh randomness** (prover test): two burns, and two refreshes, built at one `sendCounter` for different
  balances (another `shieldIn`) carry different `u'`, and `v_f − v_f'` is not `Δ·(b' − b'')` ([CTR-PQZ-0019](#CTR-PQZ-0019));
- **meta-tx**, each on the v1 and the v3 path: `PERCENT` on a PQZ op ⇒ `PercentFeeForbiddenOnConfidential` (and accepted
  on a plain public transfer); an unknown selector ⇒ `MtxSelectorNotAllowed`; a PQZ selector in `mtxBatch`/`uaBatch` ⇒ `MtxNotBatchable`; outer fee above
  the payer's public balance ⇒ `MetaTxInsufficientForFee` **with the precompile mock asserting zero calls**; invalid
  proof or `authSig` ⇒ revert, no fee moved, nonce unspent; an op stripped from its envelope and called directly, or
  re-wrapped with another nonce / fee / `validUntil` / bound relayer / bound fee recipient / `from` ⇒ `AuthRejected`; v1
  binding presented on the v3 path (and vice versa) ⇒ `AuthRejected`; `cancelNonce` / `uaCancelNonce` kills a bound
  in-flight op; v1 and v3 share one nonce per native id; v3 `from` = a UA without a PQZ key on a PQZ op ⇒ `AccountNotRegistered`; a broken-key
  simulation (the test owns the v1 envelope key, not the holder's key) can drain the public float and burn nonces but
  every confidential op it builds reverts; envelope `mtxShield` debits the public balance and keeps the escrow invariant;
  relayed `+16` inline transfer at the mocked price of the verify limit (50 ms when written, 60 ms since 2026-10-14;
  recalibrated in P6f) stays ≤ 16.78 M gas;
- precompile absent (call an empty address) ⇒ `ProofRejected` / `SelfTestFailed`;
- determinism: 10^4 random valid and invalid inputs give identical outputs on portable, AVX2 and aarch64 builds; gas
  equals the formula for every input length;
- fuzzing (P6e D12): clang 18 libFuzzer on stable Rust (not `cargo fuzz`, which needs nightly; that stays the
  fallback) over ASan + UBSan builds of the C core with `pqz-ffi` and
  Ligero instrumented (sancov), targets through `pqz_precompile`, over edited honest inputs of every form and id (PQZL
  also generic vs specialised verifier) and over the codecs (`encode(decode(x)) = x`), **continuously** (long runs on
  the owner's machine, `pqz-core/fuzz/run.sh`; no CI job for now, controller 2026-10-14; crash inputs committed as
  regression cases, crashes block merges), plus a harness through the .NET P/Invoke boundary (P6f) and forge invariant tests of
  the Solidity decoders; any crash, sanitizer report or non-`0`/`1` output is a release blocker;
- self-test input other than `u8(6) ‖ be4(0)` ⇒ 0 at the same fixed `G_6`; 10^4 repeated self-test `eth_call`s give
  identical output and gas (cache hit), and the cold first call stays within the calibrated `G_6`;
- self-test: a precompile build whose valid-vector verify returns 0 (or whose invalid returns 1) fails `OP_SELFTEST`
  and the constructor check;
- **verifier mode** (group 3f, BUILT: `test/pqz/PqzOffchainCore.t.sol`, `PqzOffchainEntries.t.sol`, `PqzVerifier.t.sol`,
  `test/as/confidential/PqzVerdictKinds.t.sol`; positive control first, one change at a time): a verdict for another token, chain,
  `proofSystemId`, statement (another `fee`, `beneficiary`, `p`, `salt`, `envelopeBinding`, key), proof or epoch ⇒
  `PqzVerdictMismatch(field)`; `validUntil = now − 1` ⇒ field 6, `now` passes; a signature in another token's domain ⇒
  `PqzVerdictRejected`; starved ⇒ `UAVerifyGas`; A → B → A with A's old signature ⇒ refused; revoked ⇒ `PqzVerifierRevoked`;
  a native verifier or an `msig` native member that gains code, a slot accepted later ⇒ `PqzVerifierChanged`; the kinds
  (`mldsa87`, `zether-bls12381`, `bls12381-minsig`, `schnorr-bn254`, a native id with code, a nested `msig` ⇒ `PqzVerifierKind`;
  unregistered ⇒ `PqzVerifierUnregistered`; EOA, `secp256k1`, `p256`, `webauthn-p256`, `mldsa65` cached, 2-of-3 `msig` pass); the
  transfer (before `eta`, at `eta`, not the proposer, owner changed, fixed, same, notice 0); revocation (immediate, pending
  deleted, fixed refused); the mode (`PqzVerifyConfigInvalid`, `PqzVerifyModeInvalid(2)`, no setter); a zero-dep release
  (`PRECOMPILE` ⇒ `SelfTestFailed(address(0))` before any call, `OFFCHAIN` initializes); an `OFFCHAIN` token with a reverting
  precompile etched works; a garbage verdict on a `PRECOMPILE` token changes nothing; unproven keys (`PRECOMPILE` ⇒
  `AccountNotRegistered`, `OFFCHAIN` passes, another set's length ⇒ `AccountNotRegistered` in both, the auditor at init alike); the
  same ciphertexts in both modes; every entry direct and signed in both modes, the `UA*` typehashes unchanged, a relayer's verdict
  swap harmless; the disclosure forms (`PqzVerdictRequired`, true, wrong amount false, revoked false); the router's three ops;
  `mtxSelectors()` of 4, 5, 12, 13 with the verdict.
- the estimator records reproducible: `pqz-core/params/sets/make.sh <set>` (steps `e_s1`, `e_s0`) reruns the pinned
  lattice-estimator commit and rewrites each set's `e-s1.txt` / `e-s0.txt`; the gate does not rerun them, it checks the
  generated files and the recorded results (`gen_set.py --check`), so a green gate is no fresh estimator run (core L0
  review 2026-12-02, Codex A-11).

**Invariants** (forge, with mocked precompile and real `PqzCt`): (1) `Σ_ua decrypted(acc + pending) + Σ_ua (TRIVIAL amounts)
= totalShielded − fees paid` (decryption computed off-chain by the test harness from the op blobs and known test keys)
after every random sequence of shield/transfer/rollover/burn/refresh; (2) every reachable `T` has `unitsOf(T) ≤ K_MAX`
(a rollover never takes `accUnits` above `K_MAX − 1`); (3) `cleared ≤ floor ≤ rolled ≤ pendingCount`, and no
deleted pending slot is ever read; (4) `balanceOf(SHIELD_POOL) = totalShielded·shieldScale`, escrow `underlying.balanceOf(token) ≥
totalSupply()` and `balanceOf(UA_POOL) = Σ _uaBalance`, over random mixes of direct and envelope ops on both
paths. Group 3f (`test/pqz/invariant/PqzVerdict{Handler,Invariants}.t.sol`, T49, BUILT): (I1) `pqzVerifyMode` is written only by
`init`; (I2) an `OFFCHAIN` debit lands only with a verdict by the current, non-revoked, unchanged-shape verifier over exactly
`(this, chainid, psid, keccak256(statement), keccak256(proof), pqzVerifierEpoch)`, live at `now`; (I3) no verdict of an older epoch
is accepted after a transfer or a revocation, A → B → A included; (I4) a debit's state writes are identical in both modes; (I5) a
`PRECOMPILE` token never reads the verdict, an `OFFCHAIN` token never calls the precompile; (I6) public balances, `totalShielded`
and the escrow invariant hold in both modes. Runs: 64 runs × 32 calls, 0 reverts, green at the four sets; mutants: 10 of 10
killed on the final suite (`smartcontracts/evm/runs/2026-11-08-ua-mtx-merge-t49-summary.txt`).

**The verifier fee** (group 3t, [CTR-PQZ-0036](#CTR-PQZ-0036); BUILT, UNAUDITED): `test/pqz/PqzVerifierFee.t.sol` (init rows and
their order, the fee word of every form, the payouts, the setter and its refusals, the router op, a built op after a change,
the split case of [CTR-PQZ-0025](#CTR-PQZ-0025), the disclosure moves nothing), `test/as/confidential/PqzVerifierFeeKinds.t.sol`
(12, 13: a frozen, KYC-denied or list-denied verifier halts debits while the fee is set, shields land, fee 0 the relief, the
check before `_pullShieldIn`), the invariants F1–F6 and I-V1–I-V3 (`test/pqz/invariant/PqzFeeInvariants.t.sol`: the pool
equals `totalShielded · shieldScale`, payouts equal the debited words, no debit above a ghost balance, every landed word the fee
in force), real proofs at `fee ± 1` (`pqz-core/ffi/tests/fee_word.rs`), the vectors `smartcontracts/vectors/pqz/n2304-kmax4096/verifier_fee.json` (the set's own directory, T-05);
mutants: `smartcontracts/evm/runs/2026-11-11-ua-mtx-3t/mutants.txt`.

Build order (serial heavy builds, one at a time): parameter and literature spike (estimator, leaky-LWE, per-round
soundness) → engine rewrite and first measurements (incl. a WASM measurement of a toy relation) → relations, codegen and
frozen vectors → Nethermind precompile → contracts → clients → retail WASM prover → node; the licence gate and reviews
run beside them. Later: LaBRADOR aggregation, FN-DSA when FIPS 206 is final, `pqz-cli serve` LAN mode.

## 15. References

<a id="references"></a>

- Lether: Wang, Esgin, Steinfeld, Yiu, *Lether: Post-Quantum Private Blockchain Payments*, ACM CCS 2026,
  <https://eprint.iacr.org/2026/076>
- LNP22: Lyubashevsky, Nguyen, Plançon, CRYPTO 2022, <https://eprint.iacr.org/2022/284>
- LS18 (short invertible elements in partially splitting rings, Cor. 1.2): Lyubashevsky, Seiler, EUROCRYPT 2018,
  <https://eprint.iacr.org/2017/523>
- Core-SVP / primal uSVP 2016 estimate: Alkim, Ducas, Pöppelmann, Schwabe (NewHope), <https://eprint.iacr.org/2015/1092>;
  Kyber round-3 specification (Kyber-512 core-SVP 118), <https://pq-crystals.org/kyber/resources.shtml>
- MATZOV, *Report on the Security of LWE: Improved Dual Lattice Attack*, 2022, <https://doi.org/10.5281/zenodo.6412487>
- LWE with side information (hints): Dachman-Soled, Ducas, Gong, Rossi, CRYPTO 2020, <https://eprint.iacr.org/2020/292>;
  code <https://github.com/lducas/leaky-LWE-Estimator>
- LaZer source facts: `Makefile`, `src/int.c`, `src/rejection.c`, `src/grandom.c`, `src/lazer-in2.h` at `3330e48` via the
  GitHub API, 2026-10-06; Intel HEXL licence Apache-2.0 <https://github.com/intel/hexl>; GMP <https://gmplib.org/>
  (LGPLv3/GPLv2), MPFR <https://www.mpfr.org/> (LGPLv3)
- Former chain id 9000 = Evmos Testnet (reason for the move to the SCaaS testnet): <https://chainlist.org/chain/9000>
- LaZer: Lyubashevsky, Seiler, Steuer, CCS 2024, <https://eprint.iacr.org/2024/1846>; code (MIT, AVX-512 required)
  <https://github.com/lazer-crypto/lazer>
- Lantern Sage implementation (TU Graz): <https://lattice-zk.isec.tugraz.at/>
- LaBRADOR: Beullens, Seiler, <https://eprint.iacr.org/2022/1341>
- Greyhound: Nguyen, Seiler, <https://eprint.iacr.org/2024/1293>
- LNS20 integer relations: <https://eprint.iacr.org/2020/1183>
- MatRiCT: <https://eprint.iacr.org/2019/1287>; MatRiCT+: <https://eprint.iacr.org/2021/545>
- mKEM / shared randomness: Katsumata, Kwiatkowski, Pintore, Prest, <https://eprint.iacr.org/2020/1107>
- IND-CPA^D: Li, Micciancio <https://eprint.iacr.org/2020/1533>; Cheon et al. <https://eprint.iacr.org/2024/127>
- HE security standard: <https://homomorphicencryption.org/standard/>; lattice-estimator
  <https://github.com/malb/lattice-estimator>
- FIPS 203/204/205: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/fips/204/final>,
  <https://csrc.nist.gov/pubs/fips/205/final>; FIPS 206 status:
  <https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/1HXzjlMUU6Y/m/KNSPqC02BgAJ>
- EVM: EIP-8051 <https://eips.ethereum.org/EIPS/eip-8051>, EIP-8355 <https://eips.ethereum.org/EIPS/eip-8355>,
  EIP-8052 <https://eips.ethereum.org/EIPS/eip-8052>, Fireblocks ML-DSA-44 1.23 M gas
  <https://www.fireblocks.com/blog/post-quantum-signatures-ethereum-cheaper-gas>, EIP-7825
  <https://eips.ethereum.org/EIPS/eip-7825>, EIP-7623 <https://eips.ethereum.org/EIPS/eip-7623>, EIP-7934
  <https://eips.ethereum.org/EIPS/eip-7934>
- FHE libraries: tfhe-rs <https://docs.rs/crate/tfhe/>, tfhe-zk-pok <https://docs.rs/crate/tfhe-zk-pok/latest>, Zama
  fhEVM inputs <https://docs.zama.ai/protocol/solidity-guides/smart-contract/inputs>, fhe.rs
  <https://github.com/tlepoint/fhe.rs>, OpenFHE <https://github.com/openfheorg/openfhe-development>, openfhe-rs
  <https://github.com/fairmath/openfhe-rs>, Lattigo <https://github.com/tuneinsight/lattigo>
- Nethermind plugin precedent: <https://github.com/NethermindEth/nethermind-arbitrum>
- Repo: [zether.md](zether.md) (byte-exact classical design and limits), [accounts.md](accounts.md);
  design history in `docs/history/specs/` (`2026-10-03-zether-design.md`, `2026-10-05-zether-limits.md`,
  `2026-10-05-zether-consensys-max.md`); research notes `docs/research/02-account-registry.md` §2.6 (FALCON/PQ,
  HNDL), `docs/research/03-zether-crypto.md` §3.1.3 and the research corrections index
  `docs/research/_MANIFESTS.md`.
