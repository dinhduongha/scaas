> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Zether anonymity: a pool modelled on Privacy Pools for classical Zether tokens (research, 2026-11-28)

Written 2026-11-28 at the owner's request (TODO 2e0n, controller extension of the same day): direction 3, a pool, for
**classical Zether** (`NORMAL_ZETHER`, `WRAPPED_ZETHER`; BLS12-381, [zether.md](../contracts/zether.md)), as a separate
Zether token property chosen at creation (working name "Zether anonymity"). Zether ≠ PQZ: a Zether pool takes only
Zether notes, has its own tables, recommendation and open questions. The shared pool mechanics (note, leaf, nullifier,
tree and roots, partial withdraws with change notes, ragequit, entry points, association sets) are defined once in
[2026-11-28-pqz-anonymity.md §4](2026-11-28-pqz-anonymity.md#pool-mechanics) and used here by reference; only the
group, the hash and the proof system differ. **Research only, nothing decided.**

Tags: **[measured]** a figure this repository measured (file named), **[cited]** published by others, **[estimate]**
computed here from stated assumptions. Repository figures are read at `origin/dev` `c301e18fb`; §1–§10 ran no probe
(2026-11-28). The spike of 2026-11-30 (§11) measured the withdraw: where its figures replace an estimate below, the
estimate is kept and marked "§11".

## 1. Result

1. **The hidden-amount deposit is easy in-group.** A Zether transfer whose receiver key is a NUMS point `H_pool` (no
   known discrete log) outputs `C_out = [v]G + [s]H_pool`, a Pedersen commitment to the hidden debit `v`, proven by the
   **existing** transfer relation (E1–E8, CTR-ZTH-18) and verifier (≈ 3.0 M gas [measured]). No new Σ-protocol is
   needed for "the hidden debit equals the note value" on the Zether side.
2. **The hard part is the link from that G1 commitment to a SNARK-friendly leaf.** A Groth16 / PLONK circuit over
   BLS12-381 works in the scalar field `Fr`, but G1 points have coordinates in the 381-bit base field, so opening
   `C_out` inside the circuit is non-native and expensive. A commit-carrying SNARK (LegoGroth16, LegoSNARK, Campanelli,
   Fiore, Querol, CCS 2019) outputs a Pedersen commitment to its witness in the same G1; one small Σ-proof of equal
   representation links it to `C_out` at the deposit. Zether's amounts (≤ 2^54, CTR-ZTH-26) are native in `Fr`.
3. **Withdraw proofs: classical is cheap and consistent with Zether.** Groth16 over BLS12-381 with EIP-2537 is
   ≈ 0.17 M gas for the pairing check plus the public-input MSM [estimate from the EIP-2537 prices]; a whole withdraw
   ≈ 1–2.5 M [estimate], against ≈ 12 M for a `pqzh` withdraw on PQZ. **§11 (ARCH-POS-31: PLONK / KZG):** the PLONK
   verify is 442,952 gas in its own transaction and a whole withdraw 3,176,578 regular + 195,840 state gas [measured,
   §11.2]: the depth-32 Poseidon insert (≈ 2.69 M), not the proof, dominates.
4. **PQ proof systems for a Zether pool buy little.** `pqzh` over `F_q` cannot touch BLS12-381 relations, so it fits
   only public-amount deposits; its PQ soundness protects a pool whose deposits a quantum adversary could mint through
   Zether's own classical proofs anyway, and Groth16 is already perfectly zero-knowledge. Its one real argument is
   transparency: no trusted setup.
5. **The trusted setup is the open issue.** Groth16 needs a circuit-specific ceremony and PLONK/KZG a universal one;
   both are a dependency on the ceremony's participants for soundness, which touches the owner's "no outside group"
   constraint. Transparent in-group proofs (Bulletproofs R1CS, IPA) are over 2^24 on chain at a useful tree depth
   [estimate, §5].
6. **Maximal support.** Zether itself needs EIP-2537 today (CTR-ZTH-52); a software BLS12-381 Zether transfer verify is
   ≈ 50–130 M gas [estimate], over 2^24, so a Zether pool is meaningful only where Zether runs. A BN254 Groth16 pool
   (EIP-196/197) would run everywhere but uses a weaker curve than the Zether line chose.

## 2. What Zether hides today

Amounts and balances (lifted ElGamal on BLS12-381 G1); sender and receiver UAs are public; the multi-recipient
transfer (CTR-ZTH-37) hides the real receiver among M listed recipients with decoys at 0. A pool hides the link between
a deposit and a withdraw among the association set.

## 3. What the repository gives

| Item | Value | Source |
|---|---|---|
| Curve | BLS12-381 (the bn254 line is legacy, CTR-ZTH-32); scalar field `r ≈ 2^254.9` | zether.md §1, CTR-ZTH-18 |
| Amounts | `n_v = n_b = 64` range bits; every balance ≤ `totalShielded` ≤ 2^54 | zether.md §2, CTR-ZTH-26 |
| NUMS generators | specified for the Bulletproofs | zether.md §4 |
| `verifyTransfer` with the auditor | 3,004,284 gas | [measured] zether.md §19 |
| Transfer BUNDLE, M = 1, auditor on | 3,976,535 gas (execution, 6,948 B calldata) | [measured] zether.md §19 (a) |
| `mtxUnshield` / `verifyBurn` | 1,568,179 / 1,457,771 gas | [measured] zether.md §19 |
| `mtxShield` first credit / warm | 214,130 / 34,021 gas | [measured] zether.md §19 |
| EIP-2537 G1MSM | ≈ 6,230 gas per point at k ≥ 128 | [cited] zether.md §19 (derived from the EIP-2537 prices) |
| Software BLS12-381 | ≈ 150–400 gas per Fp multiplication; a pairing-based verify with 2 Miller loops ≈ 3–12 M | [estimate] `superpowers/specs/2026-11-19-bls12381-multi.md` §8.5 |
| State gas (EIP-8037) | 97,920 per new slot; SSTORE2 ≈ 1,530 per byte | [measured] `pqz-pack.md` |
| Hybrid KEM | ML-KEM-1024 + X25519, ciphertext 1,600 B | accounts.md CTR-UA-32 |

## 4. The Zether pool

### 4.1 Note and hash

Notes, leaves and nullifiers as the PQZ note's §4.1, with Poseidon over BLS12-381's `Fr` (published parameter sets exist
for this field [cited: Poseidon, Grassi et al., USENIX Security 2021]) for `cm = H(v, label, a, ρ)`, `nf = H(nk, ρ)`,
`a = H(nk)`, and the tree. On chain a Poseidon permutation over a 255-bit field is one `mulmod` per multiplication:
≈ 20–40 k gas per 2-to-1 hash, ≈ 0.65–1.3 M per depth-32 insert [estimate]. §11.2 measured 69,496 gas for one hash in
its own transaction and 2,689,664 regular gas per insert [measured]: the estimate was low by about 2–4×.

### 4.2 Deposits

| Grade | Deposit | Proofs | Gas |
|---|---|---|---|
| Z-c, public denomination | public units (`mtxShield`-like) or the existing Zether burn (`mtxUnshield`, public amount) into the pool | none new (burn: Zether's own) | burn 1,568,179 [measured] + insert ≈ 0.65–1.3 M [estimate] |
| **Z-a, hidden amount** | a Zether transfer to the pool sink `H_pool` (a token-held account whose "key" is a NUMS point), then the leaf | the existing transfer proof (`C_out = [v]G + [s]H_pool`, `D_out = [s]G`); a LegoGroth16 proof that `cm = H(v, …)` with commitment `D_cp` to `v`; a Σ-proof that `C_out` and `D_cp` hide the same `v` | ≈ 3.98 M [measured, transfer] + ≈ 0.2–0.3 M (LegoGroth16) + ≈ 0.05–0.1 M (Σ, a few G1 operations) + insert ⇒ ≈ 5–6 M [estimate] |

Notes on Z-a [inference]: `C_out` is binding because nobody knows `log_G H_pool`, and hiding under DDH given `D_out`
(computational, classical, as Zether's own ciphertexts). The sink credit stays in the sink's `pending` in state (never
rolled, never spent), so never-lose-ciphertext holds and `totalShielded` is unchanged: value moves from the depositor's
`acc` into the sink. The sink cannot sign or register, so, as on PQZ, the property is a token property, not an add-on.

### 4.3 Withdraws

| Withdraw to | Proof | Reveals | Gas |
|---|---|---|---|
| public address (ERC-20 leg) or a Zether UA as a public credit (`mtxShield`'s path) | Groth16: membership, `nf`, change leaf, `w + fee + change = v` (64-bit range checks), context word | recipient, `w`, fee, time | Groth16 BLS12-381 ≈ 0.17 M pairing (37,700 + 32,600 · 4) + ≈ 0.05–0.1 M public-input MSM + insert ≈ 0.65–1.3 M + nullifier slot ⇒ ≈ 1–1.6 M [estimate] |
| a Zether UA, hidden amount | LegoGroth16 as above with `D′_cp` committing to `w`; a Σ-proof that a fresh ElGamal credit `([w]G + [t]Y_R, [t]G)` and its auditor copy `[w]G + [t]Y_a` (CTR-ZTH-09) hide the same `w` | recipient UA, time, fee; `w` hidden | ≈ 1.5–2.5 M [estimate] |

The withdraw fee for the relayer is the public scalar of the PQZ note's §4.3, paid out of `w`; ragequit as its §4.4,
authorised by the depositor UA (`requireAuthorized`, as Zether's owner operations) plus the note opening.

### 4.4 What deposit and withdraw reveal; fixed vs hidden amounts

The same structure as the PQZ note's §9.2: Z-c reveals the denomination at both ends (set: that denomination); public
variable amounts link by amount matching; Z-a with a hidden withdraw leaves only depositor UA, recipient UA, timing,
counts and the fee (set: every deposit). Zether's deposit of Z-a also shows that the depositor's balance dropped (a new
`acc`), as any Zether debit does.

## 5. Proof systems for the withdraw

| System | Setup | PQ | Proof / verify on chain | Fits |
|---|---|---|---|---|
| Groth16 over BLS12-381 (EIP-2537) | circuit-specific ceremony | no | 2 G1 + 1 G2 (≈ 192 B compressed, 512 B in EIP-2537 encoding); ≈ 0.2–0.3 M gas [estimate] | yes; consistent with Zether's curve |
| Groth16 over BN254 (EIP-196/197) | ceremony | no | ≈ 0.23 M gas (45,000 + 34,000 · 4 pairing, EIP-1108, + 8 inputs × 6,150) [estimate] | yes, on every EVM chain incl. those without EIP-2537; ≈ 100-bit curve, below the BLS12-381 line (CTR-ZTH-32) |
| PLONK / KZG over BLS12-381 | universal ceremony; the Ethereum KZG ceremony's 4,096 G1 powers are too few for a ≈ 10–20 k-gate circuit [estimate]; §11: 8,173 gates need 8,195 G1 powers, so its 2^14 transcript or larger (§11.4) [measured] | no | ≈ 0.3–0.5 M gas [estimate]; §11: 1,984 B, 442,952 gas in its own transaction [measured] | yes; the owner's choice (ARCH-POS-31), built in §11 |
| Bulletproofs R1CS / IPA (transparent, Zether's own style) | none | no | verifier MSM ≈ 2 · 2^14 points for a ≈ 10 k-constraint circuit ⇒ ≈ 100–200 M gas at ≈ 6,230 per point [estimate] | **no** |
| One-out-of-many over ElGamal notes (Groth–Kohlweiss / Lelantus style) | none | no | log-size proof, verifier linear in the set N: N = 256 ⇒ ≈ 1.6 M+, N = 4,096 ⇒ ≈ 25 M [estimate] | only with a bounded window of recent notes (N ≲ 1,000) |
| `pqzh` (Ligero over `F_q`) | none | yes (soundness) | ≈ 190 KB, ≈ 12.2 M gas, needs the PQZ precompile [estimate, PQZ note §6] | public amounts only (Z-c); hidden amounts impossible (G1 relations are not over `F_q`) |
| `pqzl` (LNP22) | none | yes | membership ≈ 0.7 MB+ [estimate, PQZ note §6] | no |

**Do the PQ systems make sense for a Zether pool?** [inference] Little:

- Soundness: a quantum adversary forges Zether's Σ / Bulletproof proofs and ElGamal (pq-zero-knowledge.md §1), so it
  can mint Zether and deposit it; a PQ-sound pool does not protect a classically-sound token.
- Privacy against harvest-now-decrypt-later: Groth16 is perfectly zero-knowledge and Poseidon leaves are hash-hiding,
  so the pool hop's unlinkability does not rest on discrete log; but Z-a's deposit `C_out` and Zether balances do, and a
  quantum adversary reads amounts there. The part that matters for HNDL is note delivery: use the hybrid KEM
  (ML-KEM-1024 + X25519) for delivery records (PQZ note §7.2), not an ECDH stealth scheme.
- Cost: ≈ 12 M against ≈ 0.3 M per withdraw verify, and only on chains with the PQZ precompile.
- The one argument for `pqzh`: no trusted setup.

## 6. Fit with the repository's rules

| Rule | Zether pool |
|---|---|
| ARCH-POS-13 | the sink `H_pool` has no known discrete log, so nobody decrypts deposits; withdraw credits are proven; delivery records are IND-CCA KEM ciphertexts, dropped silently when malformed; the auditor decrypts only proven `C_aud` in state, CTR-ZTH-09's ordinary flow |
| Never lose ciphertext | the sink credit and every withdraw credit stay in state (Zether `pending` / BUNDLE); delivery records in SSTORE2 (≈ 2.66 M state gas each [estimate]) |
| Explicit parameters | the PQZ note's §4.5 entry shapes, with `bytes proof` the Groth16 proof and the Σ-proof as named fields (scalars and points), never a packed blob |
| Every `mtx*` relayable | yes; the withdraw fee comes from `w` and is bound by the context word |
| The subject signs every valuable write | deposit and ragequit: the depositor UA; withdraw: the proof of `nk` alone (deviation, owner question) |
| EIP-7825 / EIP-8037 | every form ≤ ≈ 6 M regular [estimate]; state gas: nullifier, leaves, optional delivery record |
| Maximal support | with EIP-2537 as today; without it a software Zether verify is ≈ 330 MSM points × ≈ 1,000 Fp multiplications (windowed MSM) × 150–400 gas ≈ 50–130 M [estimate], over 2^24: a matter for the owner under ARCH-POS-18 for Zether as a whole, not for the pool alone; a software BLS12-381 Groth16 verify ≈ 4 Miller loops + 1 final exponentiation ≈ 31,500 Fp multiplications ≈ 4.7–12.6 M [estimate] would fit at the low end |
| One rule on every chain | nothing chain-specific |

**Auditor and regulated kinds.** Z-a's deposit is a Zether transfer with `C_aud`: on an auditor token the auditor reads
depositor and amount; a hidden withdraw carries `C_aud` for recipient and amount. The deposit ↔ withdraw link is hidden
from the auditor unless the withdraw also encrypts `label` to the auditor key (a third Σ-linked ciphertext) — the same
token-property choice as on PQZ. Association sets follow the PQZ note's §4.6 (`ALL` by default; `CHAIN_DERIVED` from the
token's own freeze and `ComplianceRegistry` flags; a named ASP only when the token's admin or governance names one;
ragequit always).

**Legal context** (facts only, no legal advice): as the PQZ note's §12 — OFAC's Tornado Cash designation (2022-08-08),
the Fifth Circuit's *Van Loon* ruling (2024-11-26), Treasury's removal of the sanctions (2025-03-21), the Storm verdict
(2025-08-06).

## 7. Comparison

| Grade | Amount source | Reveals (deposit / withdraw) | Proofs | Size | Regular gas | Fit |
|---|---|---|---|---|---|---|
| Z-c | public units or Zether burn, fixed denominations | depositor, amount / recipient, amount, fee | Groth16 BLS12-381 withdraw; §11: PLONK / KZG | ≈ 192 B proof; §11: 1,984 B [measured] | deposit ≈ 0.7–2.9 M (insert, + burn 1.57 M [measured]); withdraw ≈ 1–1.6 M [estimate]; §11: insert 2.69 M, withdraw 3.18 M [measured] | trusted setup |
| Z-a, public withdraw | Zether balance, hidden | depositor UA / recipient, `w`, fee | Zether transfer + LegoGroth16 + Σ; Groth16 withdraw | 6,948 B transfer calldata [measured] + ≈ 0.3–0.5 KB | deposit ≈ 5–6 M; withdraw ≈ 1–1.6 M [estimate]; §11.3: deposit ≈ 7.1–7.3 M with the transfer [estimate], withdraw 3.18 M [measured] | setup; new Σ link; LegoGroth16 needs its own phase 2 (§11.3) |
| Z-a, hidden withdraw | Zether balance, hidden | depositor UA / recipient UA, fee | as above + Σ to an ElGamal credit | ≈ 0.5 KB + credit points | withdraw ≈ 1.5–2.5 M [estimate]; §11.3: ≈ 3.4 M [estimate] | full set |
| Z-pqzh | public only | as Z-c | `pqzh` withdraw | ≈ 190 KB | ≈ 12.2 M [estimate] | transparent; needs the PQZ precompile; little gain (§5) |
| Z-1ofN | ElGamal notes | depositor / recipient; set = a window of N | one-out-of-many | log N | N = 256: ≈ 1.6 M+ [estimate] | transparent; small set |

## 8. Recommended minimal first step

1. Owner ruling on the trusted setup (question 1 below); without one, the only transparent options are Z-1ofN (small
   sets) or Z-pqzh (public amounts, precompile chains).
2. If a setup is acceptable: a research spike of Z-c with Groth16 over BLS12-381 (circuit: depth-32 Poseidon tree,
   nullifier, change leaf, context word) measured in forge (verify gas, insert gas, state gas), then Z-a's LegoGroth16 +
   Σ link as a second spike. No product code before a spec. (Done 2026-11-30 under ARCH-POS-31 with PLONK / KZG: §11.)

## 9. Open questions for the owner (Zether)

**Answered 2026-11-29:** the owner's answers to every question below are recorded in
[ARCH-POS-31](../decisions.md#ARCH-POS-31); the questions stay as asked.

1. **Trusted setup**: accept a Groth16 ceremony (circuit-specific) or a PLONK/KZG universal ceremony for a Zether pool,
   and if so whose (our own multi-party ceremony, which keeps the "no outside group" rule only if we run it)?
2. **Curve of the pool**: BLS12-381 (Zether's line, EIP-2537 required) or BN254 (runs everywhere, weaker)?
3. **Hidden amounts**: build Z-a (the NUMS-sink transfer + LegoGroth16 + Σ link) or only Z-c?
4. **Spend authority by proof alone** on withdraws (as on PQZ), acceptable for Zether?
5. **Pool sink**: a token-held Zether account with a NUMS key, never rolled — acceptable as new token state?
6. **Auditor link**: may the Zether auditor learn the deposit ↔ withdraw link (`label` encrypted to it)?
7. **Transparent fallback**: is Z-1ofN (one-out-of-many over a window of recent notes, no setup, small set) worth a
   study, given the owner's exclusion of ring signatures (it is a membership proof, not a ring signature, but the set is
   similarly small)?
8. **Chains without EIP-2537**: Zether's own software path is over 2^24 (§6); confirm that a Zether pool follows
   wherever Zether is enabled and nowhere else.

## 10. Sources

- Bünz, Agrawal, Zamani, Boneh, *Zether: Towards Privacy in a Smart Contract World*, FC 2020.
- Campanelli, Fiore, Querol, *LegoSNARK: Modular Design and Composition of Succinct Zero-Knowledge Proofs*, CCS 2019
  (ePrint 2019/142).
- Groth, *On the Size of Pairing-based Non-interactive Arguments*, Eurocrypt 2016.
- Groth, Kohlweiss, *One-out-of-Many Proofs*, Eurocrypt 2015.
- Grassi, Khovratovich, Rechberger, Roy, Schofnegger, *Poseidon*, USENIX Security 2021.
- EIP-1108, EIP-196 / EIP-197, EIP-2537 (gas prices).
- Privacy Pools paper, 0xbow repository and the legal sources: see the PQZ note's §16.
- Repository: `docs/contracts/zether.md` (§1, §2, §4, §19, CTR-ZTH-09, -18, -26, -32, -37, -52),
  `docs/superpowers/specs/2026-11-19-bls12381-multi.md` §8.5, `docs/decisions.md` (ARCH-POS-13, ARCH-POS-18).

## 11. Spike, 2026-11-30

The research spike of §8 under ARCH-POS-31 (plan `docs/superpowers/plans/2026-11-30-zether-anonymity-spike.md`): the
withdraw of grade Z-c in PLONK / KZG over BLS12-381, measured; the hidden-amount deposit Z-a sized; the trusted-setup facts
the owner asked for on 2026-11-30. Code: `clients/zether-prover/research/anonymity/` (Rust: circuit, prover, generator) and
`smartcontracts/evm/test/research/zether-anonymity/` (Solidity verifier on EIP-2537, pool harness, forge gas). Research
code, UNAUDITED; every proof in it uses an insecure test SRS from a seeded RNG, no ceremony.

### 11.1 Library choice (controller call)

Surveyed 2026-11-30 from crates.io, the repositories and the audit reports named:

| Library | Release (date) | Licence (`deny.toml`) | BLS12-381 + KZG | Transcript | Audit history | Solidity verifier |
|---|---|---|---|---|---|---|
| **Jellyfish `jf-plonk`** (Espresso Systems; TurboPlonk / UltraPlonk) | git tag `jf-plonk-v0.8.0`, not on crates.io; repository pushed 2026-11-25 | MIT: passes | yes (generic over the pairing; arkworks 0.5) | `SolidityTranscript`: `keccak256(state ‖ appended bytes)`, big-endian, reproducible in Solidity | Common Prefix, *Turbo-PLONK verifier and BN254 audit*, 2024-05-22: the **Solidity** verifier of Jellyfish proofs (BN254), not the Rust library; the README: "its security has not been externally audited" [cited] | Espresso's `PlonkVerifier.sol` (BN254, EIP-196/197) in `espresso-network`; no licence file found there, so nothing is copied: the BLS12-381 verifier here is written from the Rust verifier (MIT) |
| `dusk-plonk` (Dusk) | 0.24.0 (2026-10-08) | MPL-2.0: **fails** the permissive allow list | yes (own `dusk-bls12_381`) | Merlin (STROBE over Keccak-f[1600]): the EVM exposes only the keccak256 sponge, so a verifier needs Keccak-f in software | Porter Adams, PLONK audit, 2023-12 (`dusk-network/audits`) [cited] | none |
| `halo2_proofs` (Zcash) | 0.4.2 (2026-11-26) | MIT / Apache-2.0 | **no**: IPA over Pasta, no KZG | Blake2b | not checked (out on KZG) | none |
| `halo2-axiom` (Axiom's fork of PSE halo2, KZG) | 0.5.3 (2026-08-14) | MIT / Apache-2.0 (crate); repository licence not asserted on GitHub | KZG over BN254; BLS12-381 not confirmed for the prover | Keccak (snark-verifier) | not checked | snark-verifier, BN254 only; a BLS12-381 / EIP-2537 port exists only as a draft pull request (EYBlockchain/snark-verifier #1) [cited] |
| arkworks | — | — | no maintained PLONK crate under arkworks on crates.io (`ark-plonk` is not published) | — | — | — |
| `gnark` (Consensys, Go; reference only, not Rust) | maintained | Apache-2.0 | PLONK and Groth16 on BLS12-381 | own | Kudelski 2022, Sigma Prime 2024 (KZG), Consensys Diligence 2023 and OpenZeppelin 2023 / 2024 (PLONK Solidity verifier, prover), others [cited, the README's list] | "Solidity verifier export support is curve-dependent (BN254 is the primary target)" [cited] |
| `legogroth16` (docknetwork/crypto; for Z-a) | 0.18.0 (2025-08-03) | MIT / Apache-2.0: passes | yes (arkworks **0.4**; `wasmer` for circom witnesses) | — | none found in the repository [not confirmed] | none |

**Pick: Jellyfish `jf-plonk` 0.8.0** (TurboPlonk, KZG, BLS12-381, `SolidityTranscript`). Reasons: the only Rust PLONK / KZG
over BLS12-381 that is maintained, permissive (passes `cargo deny`'s licence list) and has a transcript a Solidity verifier
reproduces with the `keccak256` opcode; its verifier algorithm (PLONK paper §8.3) is the one a Solidity verifier of the
same library was audited against (on BN254). Costs: git-only dependencies (cargo deny `sources` must allow the Jellyfish
repository), arkworks 0.5 (an ARCH-POS-30 exception, held by Jellyfish; zether-prover is on 0.6), the Rust library itself
unaudited, and the BLS12-381 Solidity verifier is new code here. `dusk-plonk` is the runner-up and fails on its licence and
its Merlin transcript. LegoGroth16 is §11.3's subject (Z-a), not built this round.

Sources: crates.io API (`dusk-plonk`, `legogroth16`, `halo2_proofs`, `halo2-axiom`); `github.com/EspressoSystems/jellyfish`
(README, `plonk/src/transcript/solidity.rs`, `plonk/src/proof_system/verifier.rs` at `jf-plonk-v0.8.0`);
`www.commonprefix.com/clients/espresso`; `github.com/dusk-network/plonk` README and `github.com/dusk-network/audits`;
`github.com/Consensys/gnark` README; `github.com/docknetwork/crypto` (`legogroth16/README.md`).

### 11.2 The withdraw of grade Z-c, measured

The relation of §4.3 and the PQZ note's §4.1 / §4.3 with Poseidon over `Fr` (t = 3, `x^5`, `R_F = 8`, `R_P = 57`, the
reference constants of `poseidonperm_x5_255_3.sage`, IAIK `hadeshash` [cited], checked against its KAT): `hash2(tag, x, y)
= perm([tag, x, y])[1]`; `a = hash2(OWNER, nk, 0)`, `cm = hash2(LEAF, hash2(PAIR, v, label), hash2(PAIR, a, ρ))`,
`nf = hash2(NF, nk, ρ)`, node `hash2(NODE, l, r)`, depth 32. Public inputs `root, nf, changeLeaf, w, fee, ctx` with
`ctx = keccak256(abi.encode(recipient, w, relayer, fee)) mod r`; `w`, `fee`, `change` in `[0, 2^64)`; the change leaf
keeps `label`. Jellyfish TurboPlonk, one custom gate per Poseidon round output.

| Figure | Value | Source |
|---|---|---|
| Gates | 8,173 (195 per `hash2`, 40 compressions: 32 path, 3 + 3 leaves, owner, nullifier) | [measured] `bin/gen` |
| Domain, SRS | 2^13 = 8,192; **8,195 G1 powers** (degree 8,194: Jellyfish adds 2 for the zero-knowledge masking) and 2 G2 powers | [measured] `bin/gen` |
| Proof | 1,984 B as the contract takes it (13 G1 × 128 B EIP-2537 + 10 scalars × 32 B); 977 B arkworks-compressed | [measured] `bin/gen` |
| Verify | 442,952 gas for its own transaction (intrinsic, calldata of the proof and 6 inputs, one G1MSM of 32 points, one PAIRING_CHECK of 2 pairs, one modexp) | [measured] `ZetherPoolSpike.t.sol` `test_gas_verify` |
| One Poseidon `hash2` on chain | 69,496 gas for its own transaction (Yul, literal constants) | [measured] `test_gas_hash2` |
| Insert (32 hashes, frontier, leaf in state, root ring) | 2,689,664 regular + 97,920 state gas (ring full; the first 30 inserts write a new ring slot: 195,840 state) | [measured] `test_gas_steady`, `test_gas_insert` |
| **Withdraw** (root window, nullifier, ctx, verify, change insert) | **3,176,578 regular + 195,840 state gas** (nullifier + leaf; 293,760 while the ring fills) | [measured] `test_gas_steady`, `test_gas_withdraw` |
| Runtime size | harness 45,292 B (Poseidon 32,926 B, verifier ≈ 11.3 KB) | [measured] `forge build --sizes` |

Forge 1.9.0 (`6056c584`), `isolate = true`, `vm.lastCallGas` (regular and EIP-8037 state gas apart), Amsterdam. The
insert, not the proof, dominates: of its 2.69 M, ≈ 2.4 M are the 32 Poseidon permutations and ≈ 0.25 M the storage
access (frontier, the zero subtrees, leaf, ring) [estimate of the split]. Levers, none applied [estimate]: Poseidon's
optimized partial rounds (sparse matrices, the reference's `*_optimized.sage` form) cut the partial rounds' mixing from 9
to ≈ 5 multiplications; the 32 zero subtrees as code constants instead of storage (≈ 67 k of cold reads); a root set as a
mapping beside the ring instead of the 30 cold reads of `knownRoot` in the withdraw (≈ 63 k); a Poseidon precompile (on
no chain here) would make the insert small. The domain is 19 gates under 2^13: the association set of §4.6 (+32 hashes,
≈ 6.3 k gates) moves it to 2^14 (16,387 G1 powers).

Tests: Rust 11 (the KAT, the gadget against the native hash, positive control, wrong path, overspend, each public input
changed against the constraints and at verification); forge 22 (the KAT, the contract's root equals the prover's,
positive control, amount, fee, recipient, relayer, change leaf changed, reused nullifier, unknown and stale root and the
window's edge, a scalar `≥ r`, swapped openings, a point off the curve, a short proof, a full withdraw inserting its zero
change). Mutants 11 / 11 killed, each by its named test (`runs/2026-11-30-zether-anonymity-z2c-*-mutants.txt`). The
withdraw needs no subject signature: its authority is the proof of `nk` (ARCH-POS-31); a relayer can refuse or delay
but not change recipient, amount, relayer or fee (ctx).

### 11.3 The hidden-amount deposit Z-a, sized (not built this round)

Not built: a commit-carrying proof plus the Σ link is a second circuit, a second proof system or a commit-and-prove
extension of Jellyfish, and a new Σ-protocol with its own transcript; that is more than this round (the plan's fallback),
so Z-a is a sized design. Every figure below is [estimate] unless tagged.

**Flow.** (1) The depositor UA sends an ordinary Zether transfer (CTR-ZTH-18, the existing verifier) to the pool sink, a
token-held account whose key is a NUMS point `H_pool`: `C_out = [v]G + [s]H_pool`, `D_out = [s]G`, `C_aud` as usual;
3,976,535 gas for M = 1 with the auditor, 6,948 B calldata [measured, zether.md §19 (a)]; the credit stays in the sink's
state. (2) The deposit entry carries the leaf `cm`, a proof that `cm = leaf(v, label, a, ρ)` for the `v` inside a
commitment `C_cp` the proof outputs, and a Σ-proof that `C_out` and `C_cp` open to the same `v`; the contract inserts
`cm`. The range of `v` is already Zether's (the transfer's Bulletproof), so the deposit circuit is three `hash2` (≈ 585
gates in TurboPlonk; ≈ 729 R1CS constraints: 81 S-boxes × 3 per permutation [estimate]) and no range check.

**The Σ link** (the same for both options below): knowledge of `(v, s, r)` with `C_out = [v]G + [s]H_pool` and
`C_cp = [v]B_1 + [r]B_2`, Fiat-Shamir over keccak256 with the statement absorbed first (as zether.md §5). Proof: 2 G1 +
3 scalars = 352 B in EIP-2537 form; verify two 3-point G1MSMs ≈ 2 × 3 × 12,000 × 0.9 ≈ 65 k gas plus hashing ≈ 0.07 M.
Binding needs no known relation among `G`, `H_pool`, `B_1`, `B_2`: `H_pool` is NUMS; `B_1`, `B_2` come from the proof
system's setup, so the link is as sound as that setup.

**Option 1: LegoGroth16** (the note's baseline of §4.2). LegoGroth16 is Groth16 with a commitment to part of the witness
(LegoSNARK, Campanelli, Fiore, Querol, CCS 2019). **It is Groth16-based, so the deposit circuit needs its own
circuit-specific phase-2 ceremony** on top of a phase 1 (powers of tau); ARCH-POS-31's universal PLONK / KZG ceremony is
named for the withdraw and does not cover it.

| | LegoGroth16 + its phase 2 | Commit-and-prove PLONK / KZG on the one universal SRS |
|---|---|---|
| Construction | Groth16 proof `A, B, C` + the witness commitment `D` + the CP-link (docknetwork's `legogroth16`: two commitments, one link proof) | the withdraw's PLONK with one extra commitment to the wires holding `v` and a proof that it opens consistently: LegoSNARK's CP-PLONK, or gnark's BSB22 commitment (one more G1 commitment, its proof of knowledge, one more evaluation) |
| Proof bytes | 5 G1 + 1 G2 = 896 B (EIP-2537) / 336 B compressed | ≈ 1,984 + 2 × 128 + 32 ≈ 2,270 B (EIP-2537) |
| Verify gas | one PAIRING_CHECK of ≈ 7 pairs (Groth16 4 + link ≈ 3): 37,700 + 7 × 32,600 ≈ 0.27 M, + a small input MSM ≈ 0.02 M ⇒ ≈ 0.29 M | the withdraw's ≈ 0.44 M [measured, its own transaction] + ≈ 2 MSM points and a pairing pair for the proof of knowledge ≈ 0.05–0.08 M ⇒ ≈ 0.5 M |
| Deposit entry, total (proof + Σ + insert) | ≈ 0.29 + 0.07 + 2.69 [measured insert] ≈ 3.1 M regular, + 97,920 state (leaf) | ≈ 0.5 + 0.07 + 2.69 ≈ 3.3 M regular, + 97,920 state |
| With the transfer in one transaction | ≈ 7.1 M (fits 2^24) | ≈ 7.3 M (fits 2^24) |
| Setup | a phase 1 with Groth16's terms (`τ^i` in G1 and G2, `ατ^i`, `βτ^i`) of ≥ 2^10 and a **phase 2 for this circuit**, rerun when the circuit changes; the EIP-4844 transcript does not serve (65 G2 powers, no `α`, `β` terms) [inference]; Zcash's Powers of Tau does (2^21 G2 powers) | **none beyond the withdraw's universal SRS** (§11.4): the deposit circuit is far smaller than the withdraw's |
| Implementation maturity | `legogroth16` 0.18.0 (docknetwork, MIT / Apache-2.0, arkworks 0.4, no audit found, no Solidity verifier) [cited §11.1] | no Rust implementation found: Jellyfish has no commit-and-prove; gnark (Go, audited PLONK and its Solidity verifier on BN254) has BSB22 commitments; building it on Jellyfish is new code here [inference] |

Options for the owner only, nothing decided; ARCH-POS-31 stays the baseline. Option 1 keeps the smallest deposit proof and
an existing Rust crate, at the cost of a second, circuit-specific ceremony; option 2 keeps one ceremony for the whole pool
at ≈ 0.2 M more verify gas and new commit-and-prove code. A hidden withdraw (§4.3, second row) needs the same choice for
its commitment to `w`, plus a Σ-proof to a fresh ElGamal credit and its auditor copy: ≈ 3.2 M [measured withdraw] +
0.1–0.2 M ≈ 3.4 M [estimate].

### 11.4 The setup question (owner, 2026-11-30): can an existing trusted setup be reused?

Facts, each from the source named (fetched 2026-11-30); "not confirmed" where no primary source was reachable.

**Tornado Cash's setup is not reusable here.** Its withdraw proof is Groth16 over BN254: the deployed `Verifier.sol` of
`tornadocash/tornado-core` works modulo BN254's base field and calls the BN254 pairing precompile `0x08` [cited, the
repository]. Its 2020 ceremony was a Groth16 **phase 2 for its own circuit**: completed 2020-05-13 with 1,114
contributions [cited, The Block, 2020-05-13]; its phase 1 was the Perpetual Powers of Tau (BN254), the 30th contribution
[not confirmed from a primary source]. A phase 2 binds one circuit; the curve is not BLS12-381; and PLONK / KZG needs no
phase 2 at all. Neither its phase 2 nor its BN254 phase 1 serves a BLS12-381 pool.

**A universal phase 1 can be reused and extended.** A powers-of-tau transcript `([τ^i]_1, [τ^j]_2)` serves every
circuit up to its size, for KZG directly (PLONK needs only `[τ^i]_1` and `[1]_2, [τ]_2`). Anyone can extend a finished
transcript with a new contribution (`τ′ = τ·s`: power `i` times `s^i`, with a proof of knowledge of `s` and the pairing
checks of consistency); the result is sound if **one** participant of the whole chain, our contribution included, was
honest and destroyed its share [cited: the Zcash Powers of Tau README, "Only one participant needs to do this
successfully"; Filecoin's "trusted setup complete" post: sound if the transcript is fully verifiable and at least one
participant did not leak its randomness]. A contribution of our own, open to others, is the multi-party ceremony
ARCH-POS-31 asks for, started from an existing chain instead of from `τ = 1`.

**Existing BLS12-381 transcripts:**

| Transcript | G1 powers | G2 powers | Contributions | Dates | Transcript | Verification |
|---|---|---|---|---|---|---|
| Ethereum KZG ceremony (EIP-4844) | four independent transcripts: 2^12, 2^13, 2^14, 2^15 = 4,096 / 8,192 / 16,384 / 32,768 | 65 each | 141,416 (many from linked addresses of single entities, as the wrap-up notes) | 2023-01-13 to 2023-08-08 | `ethereum/kzg-ceremony` `transcript.json`, 242 MB, IPFS `QmZ5zgyg1i7ixhDjbUM2fmVpES1s9NQfYBM2twgrTSahdy`, sha256 `8ed1c738…c848` | the browser verifier at ceremony.ethereum.org, the Rust `kzg-ceremony-verifier` |
| Zcash Powers of Tau | 2^22 − 1 (`TAU_POWERS_G1_LENGTH`), also `ατ^i`, `βτ^i` (2^21 each) | 2^21 | 87 | 2017-11 to 2018-04 | BitTorrent (the ceremony's S3 torrent) and archive.org `transcript_201804` | `verify.rs` of `ebfull/powersoftau` (transcript and final parameters); its security proof assumes a random beacon at the end |
| Filecoin phase 1 | "any Groth16 circuit up to 130 million constraints", so ≥ 2^27 [inference; the power not stated] | not stated | not stated (phase 2 lists 33 participants) | phase 1 finished end of 2019 | not confirmed (trusted-setup.filecoin.io unreachable on 2026-11-30) | `filecoin-project/powersoftau` (the Zcash tool, size made a parameter) [not confirmed as the ceremony's verifier] |

Sources: `github.com/ethereum/kzg-ceremony-specs` (README, `initialTranscript.json`: `numG1Powers` 4,096 / 8,192 /
16,384 / 32,768, `numG2Powers` 65); `blog.ethereum.org/2024/01/23/kzg-wrap`; `github.com/ebfull/powersoftau` (README,
`src/lib.rs`); `zfnd.org`, "Conclusion of the Powers of Tau ceremony"; `zodl.com/completion-of-the-sapling-mpc` (the
former electriccoin.co post); `filecoin.io/blog/trusted-setup-complete` and `…/participate-in-our-trusted-setup-ceremony`;
`github.com/tornadocash/tornado-core` (`contracts/Verifier.sol`, README); The Block, 2020-05-13.

**Against Z2's need** (§11.2: 8,195 G1 powers, 2 G2 powers; Jellyfish's masking adds 3 powers to the domain of 2^13):

| Transcript | Z-c withdraw today (8,195 G1) | With the association set (2^14 domain: 16,387 G1) | LegoGroth16 phase 2 for Z-a (Groth16 terms, G2 ≥ circuit size) |
|---|---|---|---|
| EIP-4844 2^12 | no | no | no |
| EIP-4844 2^13 | **no, 3 powers short** | no | no |
| EIP-4844 2^14 | yes | **no, 3 powers short** | no (65 G2 powers, no `α`, `β` terms) |
| EIP-4844 2^15 | yes | yes | no |
| Zcash Powers of Tau | yes | yes | yes (to 2^21) |
| Filecoin phase 1 | yes, if the transcript is obtained | yes | yes [inference] |

The "3 powers short" rows are Jellyfish's: a PLONK variant whose masking fits the domain exactly, or a circuit kept a few
gates smaller, changes them [inference].

**Options for the owner** (not decided; ARCH-POS-31's ruling, our own universal multi-party ceremony open to
contributors, stays until the owner changes it):

1. **Reuse an existing BLS12-381 phase 1, extended by our own contribution** (and anyone else's): sound if one of the
   prior contributors or ours was honest. For the withdraw the EIP-4844 2^15 transcript (141,416 contributions) covers
   every grade here; the work is to verify the transcript (existing verifiers), to run and publish the update with its
   proofs, and to fix the transcript's hash in the token release data. Zcash's (87) also covers a LegoGroth16 phase 2.
2. **A fresh ceremony of our own** from `τ = 1`, at the size we choose (2^15 G1 powers, 2 G2 powers for PLONK; more G2
   powers and the Groth16 terms if LegoGroth16 is kept for Z-a): sound if one of its participants was honest, with no
   dependency on any earlier chain, at the cost of running the ceremony and attracting contributors.

Either way a LegoGroth16 Z-a adds a circuit-specific phase 2 (§11.3); a commit-and-prove PLONK Z-a does not.
