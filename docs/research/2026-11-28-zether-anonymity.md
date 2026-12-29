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
estimate is kept and marked "§11". The spike's review (2026-11-30, areas F, A, E) and its fix round moved the §11
figures; the owner's rulings of 2026-11-30 (ARCH-POS-0031 Change) are written where the note stated the old position.

## 1. Result

1. **The hidden-amount deposit is easy in-group.** A Zether transfer whose receiver key is a NUMS point `H_pool` (no
   known discrete log) outputs `C_out = [v]G + [s]H_pool`, a Pedersen commitment to the hidden debit `v`, proven by the
   **existing** transfer relation (E1–E8, CTR-ZTH-0018) and verifier (≈ 3.0 M gas [measured]). No new Σ-protocol is
   needed for "the hidden debit equals the note value" on the Zether side.
2. **The hard part is the link from that G1 commitment to a SNARK-friendly leaf.** A Groth16 / PLONK circuit over
   BLS12-381 works in the scalar field `Fr`, but G1 points have coordinates in the 381-bit base field, so opening
   `C_out` inside the circuit is non-native and expensive. A commit-carrying SNARK (LegoGroth16, LegoSNARK, Campanelli,
   Fiore, Querol, CCS 2019) outputs a Pedersen commitment to its witness in the same G1; one small Σ-proof of equal
   representation links it to `C_out` at the deposit. Zether's amounts (≤ 2^54, CTR-ZTH-0026) are native in `Fr`.
3. **Withdraw proofs: classical is cheap and consistent with Zether.** Groth16 over BLS12-381 with EIP-2537 is
   ≈ 0.17 M gas for the pairing check plus the public-input MSM [estimate from the EIP-2537 prices]; a whole withdraw
   ≈ 1–2.5 M [estimate], against ≈ 12 M for a `pqzh` withdraw on PQZ. **§11 (ARCH-POS-0031: PLONK / KZG):** the PLONK
   verify is 487,432 gas as its own transaction and the **pool part** of a withdraw 3,176,735 regular + 195,840 state
   gas [measured, §11.2]: the depth-32 Poseidon insert (≈ 2.69 M, of which 2.21 M the 32 permutations), not the proof,
   dominates. The token leg, the change note's delivery record and the relay envelope come on top (§11.2).
4. **PQ proof systems for a Zether pool buy little.** `pqzh` over `F_q` cannot touch BLS12-381 relations, so it fits
   only public-amount deposits; its PQ soundness protects a pool whose deposits a quantum adversary could mint through
   Zether's own classical proofs anyway, and Groth16 is already perfectly zero-knowledge. Its one real argument is
   transparency: no trusted setup.
5. **The trusted setup is the open issue.** Groth16 needs a circuit-specific ceremony and PLONK/KZG a universal one;
   both are a dependency on the ceremony's participants for soundness, which touches the owner's "no outside group"
   constraint. Transparent in-group proofs (Bulletproofs R1CS, IPA) are over 2^24 on chain at a useful tree depth
   [estimate, §5]. **Ruled 2026-11-30** (ARCH-POS-0031 Change): the withdraw's reference string is the EIP-4844 KZG
   transcript of 2^15 G1 powers, extended by our own contribution and open to further contributors (§11.4).
6. **Maximal support.** Zether itself needs EIP-2537 today (CTR-ZTH-0052); a software BLS12-381 Zether transfer verify is
   ≈ 50–130 M gas [estimate], over 2^24, so a Zether pool is meaningful only where Zether runs. A BN254 Groth16 pool
   (EIP-196/197) would run everywhere but uses a weaker curve than the Zether line chose. **Ruled 2026-11-30**
   (ARCH-POS-0031 Change, NET-EVM-0006 Change): every EVM target has EIP-2537, so no software Zether verify on EVM; Zether
   and its pool run wherever EIP-2537 is.

## 2. What Zether hides today

Amounts and balances (lifted ElGamal on BLS12-381 G1); sender and receiver UAs are public; the multi-recipient
transfer (CTR-ZTH-0037) hides the real receiver among M listed recipients with decoys at 0. A pool hides the link between
a deposit and a withdraw among the association set.

## 3. What the repository gives

| Item | Value | Source |
|---|---|---|
| Curve | BLS12-381 (the bn254 line is legacy, CTR-ZTH-0032); scalar field `r ≈ 2^254.9` | zether.md §1, CTR-ZTH-0018 |
| Amounts | `n_v = n_b = 64` range bits; every balance ≤ `totalShielded` ≤ 2^54 | zether.md §2, CTR-ZTH-0026 |
| NUMS generators | specified for the Bulletproofs | zether.md §4 |
| `verifyTransfer` with the auditor | 3,004,284 gas | [measured] zether.md §19 |
| Transfer BUNDLE, M = 1, auditor on | 3,976,535 gas (execution, 6,948 B calldata) | [measured] zether.md §19 (a) |
| `mtxUnshield` / `verifyBurn` | 1,568,179 / 1,457,771 gas | [measured] zether.md §19 |
| `mtxShield` first credit / warm | 214,130 / 34,021 gas | [measured] zether.md §19 |
| EIP-2537 G1MSM | ≈ 6,230 gas per point at k ≥ 128 | [cited] zether.md §19 (derived from the EIP-2537 prices) |
| Software BLS12-381 | ≈ 150–400 gas per Fp multiplication; a pairing-based verify with 2 Miller loops ≈ 3–12 M | [estimate] `superpowers/specs/2026-11-19-bls12381-multi.md` §8.5 |
| State gas (EIP-8037) | 97,920 per new slot; SSTORE2 ≈ 1,530 per byte | [measured] `pqz-pack.md` |
| Hybrid KEM | ML-KEM-1024 + X25519, ciphertext 1,600 B | accounts.md CTR-UA-0032 |

## 4. The Zether pool

### 4.1 Note and hash

Notes, leaves and nullifiers as the PQZ note's §4.1, with Poseidon over BLS12-381's `Fr` (published parameter sets exist
for this field [cited: Poseidon, Grassi et al., USENIX Security 2021]) for `cm = H(v, label, a, ρ)`, `nf = H(nk, ρ)`,
`a = H(nk)`, and the tree. On chain a Poseidon permutation over a 255-bit field is one `mulmod` per multiplication:
≈ 20–40 k gas per 2-to-1 hash, ≈ 0.65–1.3 M per depth-32 insert [estimate]. §11.2 measured 69,185 gas per
permutation inside a transaction (84,978 for one hash as its own transaction) and 2,689,693 regular gas per insert
[measured]: the estimate was low by about 2–4×.

### 4.2 Deposits

| Grade | Deposit | Proofs | Gas |
|---|---|---|---|
| Z-c, public denomination | public units (`mtxShield`-like) or the existing Zether burn (`mtxUnshield`, public amount) into the pool; the depositor supplies `p = hash2(PAIR, a, ρ)` and the contract computes the leaf `hash2(LEAF, hash2(PAIR, v, label), p)` with its own `v` and `label` (review F-7) | none new (burn: Zether's own) | burn 1,568,179 [measured] + insert ≈ 0.65–1.3 M [estimate]; §11: insert 2.69 M [measured] + the two leaf hashes ≈ 0.14 M [estimate from the measured 69,185 per permutation] |
| **Z-a, hidden amount** | a Zether transfer to the pool sink `H_pool` (a token-held account whose "key" is a NUMS point), then the leaf | the existing transfer proof (`C_out = [v]G + [s]H_pool`, `D_out = [s]G`); a LegoGroth16 proof that `cm = H(v, …)` with commitment `D_cp` to `v`; a Σ-proof that `C_out` and `D_cp` hide the same `v` | ≈ 3.98 M [measured, transfer] + ≈ 0.2–0.3 M (LegoGroth16) + ≈ 0.05–0.1 M (Σ, a few G1 operations) + insert ⇒ ≈ 5–6 M [estimate] |

Notes on Z-a [inference]: `C_out` is binding because nobody knows `log_G H_pool`, and hiding under DDH given `D_out`
(computational, classical, as Zether's own ciphertexts). The sink credit stays in the sink's `pending` in state (never
rolled, never spent), so never-lose-ciphertext holds and `totalShielded` is unchanged: value moves from the depositor's
`acc` into the sink. The sink cannot sign or register, so, as on PQZ, the property is a token property, not an add-on.

### 4.3 Withdraws

| Withdraw to | Proof | Reveals | Gas |
|---|---|---|---|
| public address (ERC-20 leg) or a Zether UA as a public credit (`mtxShield`'s path) | Groth16: membership, `nf`, change leaf, `w + fee + change = v` (64-bit range checks), context word | recipient, `w`, fee, time | Groth16 BLS12-381 ≈ 0.17 M pairing (37,700 + 32,600 · 4) + ≈ 0.05–0.1 M public-input MSM + insert ≈ 0.65–1.3 M + nullifier slot ⇒ ≈ 1–1.6 M [estimate] |
| a Zether UA, hidden amount | LegoGroth16 as above with `D′_cp` committing to `w`; a Σ-proof that a fresh ElGamal credit `([w]G + [t]Y_R, [t]G)` and its auditor copy `[w]G + [t]Y_a` (CTR-ZTH-0009) hide the same `w` | recipient UA, time, fee; `w` hidden | ≈ 1.5–2.5 M [estimate] |

The withdraw fee for the relayer is the public scalar of the PQZ note's §4.3. As the circuit takes it (§11.2), the
recipient receives `w` and the relayer `fee`, **both out of the note**: `change = v − w − fee` (not `w − fee` to the
recipient, which would leave `fee` units in the pool with no note to claim them). Ragequit as its §4.4, authorised by
the depositor UA (`requireAuthorized`, as Zether's owner operations) plus the note opening; the two values the owner
ruled on 2026-11-30 for a note's owner and the ragequit nullifier are in §11.5.

### 4.4 What deposit and withdraw reveal; fixed vs hidden amounts

The same structure as the PQZ note's §9.2: Z-c reveals the denomination at both ends (set: that denomination); public
variable amounts link by amount matching; Z-a with a hidden withdraw leaves only depositor UA, recipient UA, timing,
counts and the fee (set: every deposit). Zether's deposit of Z-a also shows that the depositor's balance dropped (a new
`acc`), as any Zether debit does.

Wallet rules for the spec (review E-5): a withdraw names its root, which bounds the spent leaf's index from above, so a
wallet proves against the newest root (an old root narrows the set and, used as a habit, fingerprints the wallet);
`fee` and `relayer` are public per withdraw, so relayers quote from a small public fee schedule (an unusual fee links
a user's withdraws); a payer learns the payee's static `a` (one per `nk`), so two payers can tell they paid one owner
(a per-payment address needs a diversified `a`); the prover's blinding comes from fresh randomness (a fixed seed gives
equal blinders and no zero knowledge: the spike's fixtures use one, marked).

## 5. Proof systems for the withdraw

| System | Setup | PQ | Proof / verify on chain | Fits |
|---|---|---|---|---|
| Groth16 over BLS12-381 (EIP-2537) | circuit-specific ceremony | no | 2 G1 + 1 G2 (≈ 192 B compressed, 512 B in EIP-2537 encoding); ≈ 0.2–0.3 M gas [estimate] | yes; consistent with Zether's curve |
| Groth16 over BN254 (EIP-196/197) | ceremony | no | ≈ 0.23 M gas (45,000 + 34,000 · 4 pairing, EIP-1108, + 8 inputs × 6,150) [estimate] | yes, on every EVM chain incl. those without EIP-2537; ≈ 100-bit curve, below the BLS12-381 line (CTR-ZTH-0032) |
| PLONK / KZG over BLS12-381 | universal ceremony; the Ethereum KZG ceremony's 4,096 G1 powers are too few for a ≈ 10–20 k-gate circuit [estimate]; §11: 8,185 gates need 8,195 G1 powers [measured]; **ruled 2026-11-30**: the EIP-4844 2^15 transcript extended by our contribution (§11.4) | no | ≈ 0.3–0.5 M gas [estimate]; §11: 1,984 B, 487,432 gas as its own transaction [measured] | yes; the owner's choice (ARCH-POS-0031), built in §11 |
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
| ARCH-POS-0013 | the sink `H_pool` has no known discrete log, so nobody decrypts deposits; withdraw credits are proven; delivery records are IND-CCA KEM ciphertexts, dropped silently when malformed; the auditor decrypts only proven `C_aud` in state, CTR-ZTH-0009's ordinary flow |
| Never lose ciphertext | the sink credit and every withdraw credit stay in state (Zether `pending` / BUNDLE); delivery records in SSTORE2 (≈ 2.66 M state gas each [estimate]) |
| Explicit parameters | the PQZ note's §4.5 entry shapes, with `bytes proof` the Groth16 proof and the Σ-proof as named fields (scalars and points), never a packed blob |
| Every `mtx*` relayable | yes; the withdraw fee comes from the note beside `w` (§4.3) and is bound by the context word |
| The subject signs every valuable write | deposit and ragequit: the depositor UA; withdraw: the proof of `nk` alone (deviation, owner question) |
| EIP-7825 / EIP-8037 | every form ≤ ≈ 6 M regular [estimate]; state gas: nullifier, leaves, optional delivery record |
| Maximal support | **ruled 2026-11-30**: every EVM target has EIP-2537 (NET-EVM-0006 Change), so no software Zether verify on EVM; the text below is the earlier sizing. With EIP-2537 as today; without it a software Zether verify is ≈ 330 MSM points × ≈ 1,000 Fp multiplications (windowed MSM) × 150–400 gas ≈ 50–130 M [estimate], over 2^24: a matter for the owner under ARCH-POS-0018 for Zether as a whole, not for the pool alone; a software BLS12-381 Groth16 verify ≈ 4 Miller loops + 1 final exponentiation ≈ 31,500 Fp multiplications ≈ 4.7–12.6 M [estimate] would fit at the low end |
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
| Z-c | public units or Zether burn, fixed denominations | depositor, amount / recipient, amount, fee | Groth16 BLS12-381 withdraw; §11: PLONK / KZG | ≈ 192 B proof; §11: 1,984 B [measured] | deposit ≈ 0.7–2.9 M (insert, + burn 1.57 M [measured]); withdraw ≈ 1–1.6 M [estimate]; §11: insert 2.69 M [measured] + the on-chain leaf ≈ 0.14 M [estimate], withdraw (pool part) 3.18 M [measured] | trusted setup |
| Z-a, public withdraw | Zether balance, hidden | depositor UA / recipient, `w`, fee | Zether transfer + LegoGroth16 + Σ; Groth16 withdraw | 6,948 B transfer calldata [measured] + ≈ 0.3–0.5 KB | deposit ≈ 5–6 M; withdraw ≈ 1–1.6 M [estimate]; §11.3: deposit ≈ 7.1–7.3 M with the transfer [estimate], withdraw (pool part) 3.18 M [measured] | setup; new Σ link; LegoGroth16 needs its own phase 2 (§11.3) |
| Z-a, hidden withdraw | Zether balance, hidden | depositor UA / recipient UA, fee | as above + Σ to an ElGamal credit | ≈ 0.5 KB + credit points | withdraw ≈ 1.5–2.5 M [estimate]; §11.3: ≈ 3.4 M [estimate] | full set |
| Z-pqzh | public only | as Z-c | `pqzh` withdraw | ≈ 190 KB | ≈ 12.2 M [estimate] | transparent; needs the PQZ precompile; little gain (§5) |
| Z-1ofN | ElGamal notes | depositor / recipient; set = a window of N | one-out-of-many | log N | N = 256: ≈ 1.6 M+ [estimate] | transparent; small set |

## 8. Recommended minimal first step

1. Owner ruling on the trusted setup (question 1 below); without one, the only transparent options are Z-1ofN (small
   sets) or Z-pqzh (public amounts, precompile chains).
2. If a setup is acceptable: a research spike of Z-c with Groth16 over BLS12-381 (circuit: depth-32 Poseidon tree,
   nullifier, change leaf, context word) measured in forge (verify gas, insert gas, state gas), then Z-a's LegoGroth16 +
   Σ link as a second spike. No product code before a spec. (Done 2026-11-30 under ARCH-POS-0031 with PLONK / KZG: §11.)

## 9. Open questions for the owner (Zether)

**Answered 2026-11-29:** the owner's answers to every question below are recorded in
[ARCH-POS-0031](../decisions/ARCH-POS-0031.md); the questions stay as asked.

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
   wherever Zether is enabled and nowhere else. (Answered again 2026-11-30: every EVM target has EIP-2537, NET-EVM-0006
   Change; no software Zether verify on EVM.)

## 10. Sources

- Bünz, Agrawal, Zamani, Boneh, *Zether: Towards Privacy in a Smart Contract World*, FC 2020.
- Campanelli, Fiore, Querol, *LegoSNARK: Modular Design and Composition of Succinct Zero-Knowledge Proofs*, CCS 2019
  (ePrint 2019/142).
- Groth, *On the Size of Pairing-based Non-interactive Arguments*, Eurocrypt 2016.
- Groth, Kohlweiss, *One-out-of-Many Proofs*, Eurocrypt 2015.
- Grassi, Khovratovich, Rechberger, Roy, Schofnegger, *Poseidon*, USENIX Security 2021.
- EIP-1108, EIP-196 / EIP-197, EIP-2537 (gas prices).
- Privacy Pools paper, 0xbow repository and the legal sources: see the PQZ note's §16.
- Repository: `docs/contracts/zether.md` (§1, §2, §4, §19, CTR-ZTH-0009, -0018, -0026, -0032, -0037, -0052),
  `docs/superpowers/specs/2026-11-19-bls12381-multi.md` §8.5, `docs/decisions.md` (ARCH-POS-0013, ARCH-POS-0018).

## 11. Spike, 2026-11-30

The research spike of §8 under ARCH-POS-0031 (plan `docs/superpowers/plans/2026-11-30-zether-anonymity-spike.md`): the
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
repository), arkworks 0.5 (an ARCH-POS-0030 exception, held by Jellyfish; zether-prover is on 0.6), the Rust library itself
unaudited, and the BLS12-381 Solidity verifier is new code here. `dusk-plonk` is the runner-up and fails on its licence and
its Merlin transcript. LegoGroth16 is §11.3's subject (Z-a), not built this round.

Sources: crates.io API (`dusk-plonk`, `legogroth16`, `halo2_proofs`, `halo2-axiom`); `github.com/EspressoSystems/jellyfish`
(README, `plonk/src/transcript/solidity.rs`, `plonk/src/proof_system/verifier.rs` at `jf-plonk-v0.8.0`);
`www.commonprefix.com/clients/espresso`; `github.com/dusk-network/plonk` README and `github.com/dusk-network/audits`;
`github.com/Consensys/gnark` README; `github.com/docknetwork/crypto` (`legogroth16/README.md`).

### 11.2 The withdraw of grade Z-c, measured

The relation of §4.3 and the PQZ note's §4.1 / §4.3 with Poseidon over `Fr` (t = 3, `x^5`, `R_F = 8`, `R_P = 57`, the
reference instance `poseidonperm_x5_255_3.sage`, IAIK `hadeshash` [cited]): `hash2(tag, x, y) = perm([tag, x, y])[1]`;
`a = hash2(OWNER, nk, 0)`, `cm = hash2(LEAF, hash2(PAIR, v, label), hash2(PAIR, a, ρ))`, node `hash2(NODE, l, r)`,
depth 32; **`nf = hash2(NF, nk, index)`** with `index` the leaf's position packed from the 32 path bits (review F-2: with
`hash2(NF, nk, ρ)` two leaves with one opening, which a payer can make, share a nullifier and one of them can never be
spent; `ρ` stays in the leaf for hiding); the change leaf `hash2(LEAF, hash2(PAIR, change, label), hash2(PAIR, a, ρ′))`
keeps `label` and **the spender's `a`** (the default ruled for E-2, §11.5). Public inputs `root, nf, changeLeaf, w,
fee, ctx` with `ctx = keccak256(abi.encode(recipient, w, relayer, fee)) mod r`; `w`, `fee`, `change` in `[0, 2^64)`.
Jellyfish TurboPlonk, one custom gate per Poseidon round output; the path select is Jellyfish's `CondSelectGate`
written with a witness for any bit, so the bit's booleanity rests on its own gate, never on the library's witness-side
check; one gate on zero wires with `q_hash[3] = q_ecc = 1` makes the two selectors the relation does not use live in
the key, so every verifier term meets a live point in every proof (review A-12).

The Poseidon constants are copied from the hash-pinned reference file (`gen_poseidon_consts.py` checks its sha256) and
checked against its KAT in Rust and in Solidity; they were not regenerated from the Grain LFSR
(`generate_parameters_grain.sage 1 0 255 3 8 57 <r>`). A spec regenerates them once from the LFSR and records the
equality, and keeps the published full-round margin (no reduced-round or `*_optimized` change without a KAT)
(review F-8).

| Figure | Value | Source |
|---|---|---|
| Gates | 8,185 (195 per `hash2`, 40 compressions: 32 path, 3 + 3 leaves, owner, nullifier; 11 for the index, 1 selector gate); 8,173 at the reviewed tree | [measured] `bin/gen` |
| Domain, SRS | 2^13 = 8,192, 7 gates to spare; **8,195 G1 powers** (degree 8,194: Jellyfish adds 2 for the zero-knowledge masking) and 2 G2 powers | [measured] `bin/gen` |
| Proof | 1,984 B as the contract takes it (13 G1 × 128 B EIP-2537 + 10 scalars × 32 B); 977 B arkworks-compressed | [measured] `bin/gen` |
| Verify, its own transaction | 487,432 gas (intrinsic, calldata of the proof and 6 inputs, one G1MSM of 32 points, one PAIRING_CHECK of 2 pairs, one modexp); the reviewed tree's 442,952 was the call frame only (a `view` call is not isolated) | [measured] `ZetherPoolSpike.t.sol` `test_gas_verify` |
| One Poseidon `hash2` | 84,978 gas as its own transaction; 69,185 per permutation inside one (32 chained: 2,213,903) | [measured] `test_gas_hash2` |
| Insert (32 hashes, frontier, leaf in state, root ring) | 2,689,693 regular + 97,920 state gas (ring full; the first 30 inserts write a new ring slot: 195,840 state): 2,213,903 the 32 permutations, 475,790 the rest (storage, intrinsic, calldata) | [measured] `test_gas_steady`, `test_gas_insert`, `test_gas_hash2` |
| First insert into a fresh pool | 2,738,273 regular + 3,427,200 state gas (35 new slots: every frontier slot at once) | [measured] `test_gas_firstInsert` |
| **Withdraw, the pool part** (root window, nullifier, ctx, verify, change insert) | **3,176,735 regular + 195,840 state gas** (nullifier + leaf; 3,215,260 + 293,760 while the ring fills); the root sits in ring slot 5 of 30 | [measured] `test_gas_steady`, `test_gas_withdraw` |
| A malformed proof (an off-curve point), 30 M gas given | 911,929 gas used | [measured] `test_malformedProofGasBounded` |
| Runtime size | harness 45,313 B; `PoseidonHarness` 33,006 B (one Poseidon copy and the chain loop), `VerifierHarness` 11,232 B | [measured] forge artifacts (`deployedBytecode`) |

Forge 1.9.0 (`6056c584`), `isolate = true`, `vm.lastCallGas` (regular and EIP-8037 state gas apart), Amsterdam; every
row at commit `be015aada` (`runs/2026-11-30-zether-anonymity-summary.txt`). The insert, not the proof, dominates.

**What the withdraw row leaves out** (review A-6): no value moves and no delivery record is stored. A whole withdraw adds
the token leg (Zether's public credit or the ERC-20 transfer), the change note's delivery record (≈ 2.66 M state gas
[estimate, §6]) and the relay envelope; under EIP-8037 a transaction fits if regular + state gas fits the block limit:
3.18 + 0.20 ≈ 3.37 M for the pool part, ≈ 6.0 M with the delivery record [estimate].

**Worst case and levers** [estimate unless tagged]: the measured withdraw finds its root at ring slot 5; a root in the
last slot scanned costs ≈ 54 k more (25 more cold reads) (review A-5). Levers, none applied: the frontier written only
where the low `i` bits of the index are all ones (27 of the 28 writes of a steady insert are dead: ≈ −0.33 M per
insert, and one new slot at a time instead of 32 on the first insert) (review A-4); Poseidon's optimized partial rounds
(sparse matrices, the reference's `*_optimized.sage` form) cut the partial rounds' mixing from 9 to ≈ 5
multiplications; the 32 zero subtrees as code constants instead of storage (≈ 67 k of cold reads); a root set as a
mapping beside the ring instead of the 30 cold reads of `knownRoot` (≈ 63 k); a Poseidon precompile (on no chain
here) would make the insert small.

**Size ceilings** (review F-6): Jellyfish needs `n + 3` G1 powers, so under the ruled 2^15 transcript (32,768 powers)
the largest domain is 2^14: 16,384 gates. Today's 8,185 are 7 under 2^13; any gate beyond moves the domain to 2^14
(the same proof bytes, one more squaring in the verifier, twice the prover work). The association set of §4.6 (+32
hashes and its index, ≈ 6.3 k gates) takes the withdraw to ≈ 14.5 k, leaving ≈ 1.9 k under 2^14 for everything else
(a hidden-withdraw commitment, an auditor `label` ciphertext, the ragequit option's pool constant of §11.5, a second
input note). A spec states this budget, or picks a PLONK variant whose masking fits the domain.

**Where the 45 KB lives** (review A-11, an owner question): Poseidon is ≈ 33 KB of the 45,313 B; the Zether kinds are
17.8–31.2 KB today, so a pool inherited into a kind under 64 KiB needs a split. Options: the pool as its own contract
beside the token; Poseidon as a linked library (32 `DELEGATECALL`s per insert: ≈ 2.6 k for the cold first one, ≈ 0.1 k
and the argument copy for each further one [estimate]); the
optimized-round lever above (smaller code too). No split is made here (owner rule: ask before a module split).

**Interfaces for the spec**: `ctx` is the typed-data (EIP-712) digest of the whole entry reduced mod `r`, with chain,
token, pool, `validUntilBlock` and the recipient as a UA `bytes32`, as the PQZ note's §4.5 states; the spike's
`keccak(recipient, w, relayer, fee)` binds no chain, pool or expiry and is not a form to copy (review F-5). The
transcript's header is 4 + 8 + 8 + 12 bytes (`u32` field bits, `u64` domain size and input count): Jellyfish writes
the two counts as `usize`, 4 bytes on wasm32, so a product prover uses the spike's `PoolTranscript` (or the same pin)
and is tested against the verifier's bytes on every target (review A-1; the crate does not build for wasm32 today,
getrandom 0.2's `js` feature, so the pin is tested against Jellyfish's transcript on 64 bits). Each precompile call
forwards a bounded gas (twice the EIP-2537 price without its MSM discount, twice the pairing price, 10,000 for modexp),
so a malformed proof costs ≈ 0.9 M, not the caller's whole gas; a chain pricing above the bounds would refuse every
proof, so the spec fixes them per chain from its prices (review A-2). A refused proof is one error (`BadProof`), a
missing precompile another (`PrecompileMissing`: "success, empty" read as zeros would make G1MSM's two results the
identity and pass the pairing check; the mutant run shows the withdraw accepted) (review A-10); the tree refuses index
2^32 (`TreeFull`) (review A-13).

**The `< r` checks** (review F-1). The Z2c record called the verifier's `< r` checks on the evaluations and the public
inputs an equivalent mutant. That holds only for an honest proof replayed with a shifted value: the challenges hash the
raw 32 bytes of each scalar while `PI(ζ)` and the linearisation reduce them, so a cheating prover whose transcript
absorbs `nf + r` makes a proof that verifies without the check, and `spent[nf + r]` is a fresh slot: the note is spent
twice. The public-input bound is a **soundness guard** (nullifier aliasing); the evaluation bound is canonical
encoding (a second encoding of a valid proof, no forgery). The spike builds both forged proofs (`src/forged.rs`,
fixtures `aliasNullifier`, `aliasPermNext`); with either check removed the forged withdraw is accepted (mutant record).

Tests: Rust 23 (the KAT, the gadget against the native hash, positive control, the transcript pin against Jellyfish's
both ways, fresh prover randomness, wrong path, overspend, each public input changed against the constraints and at
verification, the nullifier bound to the position, a change note for another owner, and one per binding a cheating
prover would free: the nullifier's `nk` and index, the owner, a non-boolean path bit reaching a real node with a fake
leaf, the change label, `fee = r − 1`, `w = r − 1`; every selector commitment live); forge 31 (the KAT, the contract's
root equals the prover's, positive control, amount, fee, recipient, relayer, change leaf and nullifier changed, a proof
under another known root, reused nullifier and a second proof of a spent note, unknown and stale root and the window's
edge, the two forged `+ r` proofs, swapped openings, a point off the curve and one outside the subgroup, a missing
precompile, a bounded malformed-proof cost, a short proof, a full tree, a full withdraw inserting its zero change; the
gas rows). Mutants 33 / 33 killed, each by its named test (15 Rust, 18 Solidity:
`runs/2026-11-30-zether-anonymity-fix-{rs,sol}-{1,2,3}-mutants.txt`; one transcript row was equivalent and is replaced,
recorded in `-fix-rs-2`; the Z2c records `-z2c-*` are the reviewed tree's). The subgroup refusal is EIP-2537's own
check: no mutant in the harness. The withdraw needs no subject signature: its authority is the proof of `nk`
(ARCH-POS-0031); a relayer can refuse or delay but not change recipient, amount, relayer or fee (ctx).

### 11.3 The hidden-amount deposit Z-a, sized (not built this round)

Not built: a commit-carrying proof plus the Σ link is a second circuit, a second proof system or a commit-and-prove
extension of Jellyfish, and a new Σ-protocol with its own transcript; that is more than this round (the plan's fallback),
so Z-a is a sized design. Every figure below is [estimate] unless tagged.

**Flow.** (1) The depositor UA sends an ordinary Zether transfer (CTR-ZTH-0018, the existing verifier) to the pool sink, a
token-held account whose key is a NUMS point `H_pool`: `C_out = [v]G + [s]H_pool`, `D_out = [s]G`, `C_aud` as usual;
3,976,535 gas for M = 1 with the auditor, 6,948 B calldata [measured, zether.md §19 (a)]; the credit stays in the sink's
state. (2) The deposit entry carries the leaf `cm`, a proof that `cm = leaf(v, label, a, ρ)` for the `v` inside a
commitment `C_cp` the proof outputs, and a Σ-proof that `C_out` and `C_cp` open to the same `v`; the contract inserts
`cm`. The range of `v` is already Zether's (the transfer's Bulletproof), so the deposit circuit is three `hash2` (≈ 585
gates in TurboPlonk; ≈ 729 R1CS constraints: 81 S-boxes × 3 per permutation [estimate]) and no range check.

**One sink credit mints exactly one leaf** (review F-4; spec text). The Σ link proves only that `C_out` and the proof's
commitment hide one `v`. If step (2) could name any past `C_out` of the sink, or a homomorphic sum of them, one transfer
would replay into two leaves and `2v` would leave a pool that holds `v`. So: the deposit consumes **one specific
transfer credit**, in the same transaction or through a per-transfer record marked used, consumed once; `label` is
assigned by the contract and is a public input of the deposit proof; the Σ transcript absorbs `C_out`, `D_out`, the
proof's commitment, `cm`, `label`, the transfer's identity, the depositor UA, the token and the chain, and the
commit-carrying proof takes the same statement, so neither proof can be re-paired with another deposit's.

**The Σ link**: one equal-representation Σ-protocol for both options below, Fiat-Shamir over keccak256 with the
statement absorbed first (as zether.md §5), proving that `C_out = [v]G + [s]H_pool` and the proof's commitment open to
one `v`. Binding needs no known relation among `G`, `H_pool` and the commitment's bases: `H_pool` is NUMS; the bases come
from the proof system's setup, so the link is as sound as that setup. Its size depends on the commitment (review F-3):

- **LegoGroth16**: `D = [v]B_1 + [r]B_2`, never opened. Knowledge of `(v, s, r)`: 2 G1 + 3 scalars = 352 B in EIP-2537
  form; verify two 3-point G1MSMs ≈ 2 × 3 × 12,000 × 0.9 ≈ 65 k gas, plus hashing ≈ 0.07 M.
- **Commit-and-prove PLONK / KZG**: the commitment `C_cp = [π(τ)]_1` is a polynomial the proof **opens at ζ**. With one
  blinder (`π = v·L_j + r·b`, `b` vanishing at `ω^j`) the opening `e = π(ζ)` gives `C_cp − (e / b(ζ))·B_2 =
  v·(B_1 − (L_j(ζ) / b(ζ))·B_2)`, both points public, so `v` (≤ 54 bits) falls to baby-step giant-step in ≈ 2^27 group
  operations: every deposit amount is read. So two blinders, one more than the openings: `π = v·L_j + (r_0 + r_1 X)·Z_H`,
  degree `n + 1`, within the SRS (`n + 2`). The bases are `B_1 = [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ Z_H(τ)]_1`;
  `B_2` and `B_3` vanish at `ω^j`, which the spec states (else the linked value is not the wire value). Knowledge of
  `(v, s, r_0, r_1)`: 2 G1 + 4 scalars = 384 B; verify a 3-point and a 4-point G1MSM ≈ 7 × 12,000 × 0.9 ≈ 76 k gas, plus
  hashing ≈ 0.08 M [estimate]. The Σ-proof itself shows that `C_cp` lies in the span of the three bases; whether the CP
  construction's own proof of knowledge is then still needed depends on the construction chosen (UNSURE, review F-3).

**Option 1: LegoGroth16** (the note's baseline of §4.2). LegoGroth16 is Groth16 with a commitment to part of the witness
(LegoSNARK, Campanelli, Fiore, Querol, CCS 2019). **It is Groth16-based, so the deposit circuit needs its own
circuit-specific phase-2 ceremony** on top of a phase 1 (powers of tau); ARCH-POS-0031's universal PLONK / KZG ceremony is
named for the withdraw and does not cover it.

| | LegoGroth16 + its phase 2 | Commit-and-prove PLONK / KZG on the one universal SRS |
|---|---|---|
| Construction | Groth16 proof `A, B, C` + the witness commitment `D` + the CP-link (docknetwork's `legogroth16`: two commitments, one link proof) | the withdraw's PLONK with one extra commitment to the wires holding `v` and a proof that it opens consistently: LegoSNARK's CP-PLONK, or gnark's BSB22 commitment (one more G1 commitment, its proof of knowledge, one more evaluation) |
| Proof bytes | 5 G1 + 1 G2 = 896 B (EIP-2537) / 336 B compressed | ≈ 1,984 + 2 × 128 + 32 ≈ 2,270 B (EIP-2537) |
| Verify gas | one PAIRING_CHECK of ≈ 7 pairs (Groth16 4 + link ≈ 3): 37,700 + 7 × 32,600 ≈ 0.27 M, + a small input MSM ≈ 0.02 M ⇒ ≈ 0.29 M | the withdraw's 0.49 M [measured, its own transaction] + ≈ 2 MSM points and a pairing pair for the proof of knowledge ≈ 0.05–0.08 M ⇒ ≈ 0.55 M |
| Σ link | 352 B, ≈ 0.07 M | 384 B (two blinders, F-3), ≈ 0.08 M |
| Deposit entry, total (proof + Σ + insert) | ≈ 0.29 + 0.07 + 2.69 [measured insert] ≈ 3.1 M regular, + 97,920 state (leaf) | ≈ 0.55 + 0.08 + 2.69 ≈ 3.3 M regular, + 97,920 state |
| With the transfer in one transaction | ≈ 7.1 M (fits 2^24) | ≈ 7.3 M (fits 2^24) |
| Setup | a phase 1 with Groth16's terms (`τ^i` in G1 and G2, `ατ^i`, `βτ^i`) of ≥ 2^10 and a **phase 2 for this circuit**, rerun when the circuit changes; the EIP-4844 transcript does not serve (65 G2 powers, no `α`, `β` terms) [inference]; Zcash's Powers of Tau does (2^21 G2 powers) | **none beyond the withdraw's universal SRS** (§11.4): the deposit circuit is far smaller than the withdraw's |
| Implementation maturity | `legogroth16` 0.18.0 (docknetwork, MIT / Apache-2.0, arkworks 0.4, no audit found, no Solidity verifier) [cited §11.1] | no Rust implementation found: Jellyfish has no commit-and-prove; gnark (Go, audited PLONK and its Solidity verifier on BN254) has BSB22 commitments; building it on Jellyfish is new code here [inference] |

**Ruled 2026-11-30** (ARCH-POS-0031 Change): both, chosen at token creation; commit-and-prove PLONK / KZG on the
withdraw's reference string is the **default**, LegoGroth16 with its own phase-2 ceremony (over a phase 1 large enough
for it) the alternative; the Σ link is the same protocol for both (one more base on the commit-and-prove side, above).
Option 1 keeps the smallest deposit proof and an existing Rust crate, at the cost of a second, circuit-specific
ceremony; option 2 keeps one ceremony for the whole pool at ≈ 0.25 M more verify gas and new commit-and-prove code. A
hidden withdraw (§4.3, second row) needs the same choice for its commitment to `w`, plus a Σ-proof to a fresh ElGamal
credit and its auditor copy: ≈ 3.2 M [measured withdraw] + 0.1–0.2 M ≈ 3.4 M [estimate].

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
ARCH-POS-0031 asks for, started from an existing chain instead of from `τ = 1`.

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
gates smaller, changes them [inference]. Under the 2^15 transcript the largest domain is therefore 2^14 (16,384 gates;
the budget in §11.2).

**Ruled 2026-11-30** (ARCH-POS-0031 Change): option 1 below with the EIP-4844 2^15 transcript, extended by our own
contribution and open to further contributors, replacing the fresh universal ceremony; a circuit over 2^15 needs a new
ceremony. For the spec (review F, setup): the published security proofs of updatable setups without a final random
beacon are in the algebraic group model with a random oracle, and the last contributor can bias the string but not
break it; the verification covers the whole 141,416-step chain and refuses `s = 0` and identity points in our own
step. The options as they were put to the owner:

1. **Reuse an existing BLS12-381 phase 1, extended by our own contribution** (and anyone else's): sound if one of the
   prior contributors or ours was honest. For the withdraw the EIP-4844 2^15 transcript (141,416 contributions) covers
   every grade here; the work is to verify the transcript (existing verifiers), to run and publish the update with its
   proofs, and to fix the transcript's hash in the token release data. Zcash's (87) also covers a LegoGroth16 phase 2.
2. **A fresh ceremony of our own** from `τ = 1`, at the size we choose (2^15 G1 powers, 2 G2 powers for PLONK; more G2
   powers and the Groth16 terms if LegoGroth16 is kept for Z-a): sound if one of its participants was honest, with no
   dependency on any earlier chain, at the cost of running the ceremony and attracting contributors.

Either way a LegoGroth16 Z-a adds a circuit-specific phase 2 (§11.3); a commit-and-prove PLONK Z-a does not.

### 11.5 After the review: ragequit, the root window, the value path (2026-11-30)

**Ragequit: two values at token creation** (owner ruling 2026-11-30 on review E-2; not written into decisions.md on
this branch). The reviewed circuit let a withdraw's change note name any owner (`owner2` free), so a note could change
owner inside the pool; then a depositor's ragequit either needed only the opening (and the payee could still withdraw
the same note: a double spend, the ragequit having no nullifier) or needed `nk` (and a transferred note had no ragequit
at all). The owner's two values:

1. **Default (built): the change note stays the spender's.** The withdraw constrains the change leaf's owner to the
   spender's `a` (`change_note_for_another_owner_refused` and its mutant); a payment to another owner leaves the pool
   (a withdraw to the payee). A note never changes owner, so the depositor of a note it owns ragequits with its UA
   signature and the opening, and the ragequit proof publishes the withdraw's own nullifier `hash2(NF, nk, index)`:
   whichever of withdraw and ragequit lands first wins. A depositor who made its deposit for another owner's `a` holds
   no `nk` and cannot ragequit that note. The ragequit proof is the withdraw relation without the change leaf and the
   range checks, the label and value public: ≈ 36 `hash2` + 12 ≈ 7.0 k gates (domain 2^13), a second key, verify
   ≈ 0.49 M [estimate from the measured withdraw verify]; not built this round.
2. **Option (sized, not built): in-pool transfers, the nullifier from the note secret.** `owner2` free as reviewed,
   and `nf = hash2(NF, ρ, index + 2^32 · poolId)`: `ρ` is the per-note secret the note's creator chose and delivers to
   the owner (already in the leaf, so the nullifier stays fixed by the leaf), `index` the position (F-2), `poolId` a
   per-pool constant below `r / 2^32` (one `add_constant` gate as a circuit constant, or a public input). Withdraw
   authority stays the proof of `nk` (`a` in the leaf); the depositor's ragequit (UA signature + the opening, no `nk`)
   publishes the **same** nullifier, so a note is paid out once. Cost: the withdraw +1 gate (8,186, still 2^13); the
   ragequit circuit as above. Privacy cost: the note's creator can compute its nullifier, so it sees when the payee
   spends (under the default only the owner can). **Open question for the owner:** the original depositor knows only
   the notes it created; a note re-transferred by its payee (a second hop, `ρ` chosen by the payee) cannot be
   ragequitted by the original depositor, and the payee is not the depositor UA, so nobody can ragequit it (under
   `CHAIN_DERIVED` an excluded label then freezes it). Accept that limit, let the note's creator ragequit instead of
   the depositor UA, or allow only one hop?

**The 30-root window's liveness** (review E-3; ARCH-POS-0031 not reopened). A withdraw lands only if at most 29 inserts
happen between the root it proved and its inclusion (`test_acceptsRootAtWindowEdge`, `test_rejectsStaleRoot`). One
note suffices to expire every proof in flight: 30 zero-value withdraws to oneself (≈ 30 × 3.18 M ≈ 95 M regular and
≈ 5.9 M state gas) or, where enabled, 30 public deposits (≈ 81 M + 2.9 M) [estimate from the measured rows]; whether
that is affordable depends on the chain's block limit and gas price, which the design may not assume. A pool busier
than 29 inserts per proving-plus-inclusion interval fails honest withdraws the same way. Spec rules: wallets prove
against the newest root; relayers simulate and ask for a new proof on `UnknownRoot` (the root scan reverts before the
verify, so a failure costs little); whether a zero-value withdraw is an allowed operation is a spec question.

**The value path** (review E-4). The recipient receives `w` and the relayer `fee`, both out of the note (§4.3). The
sink is never debited, so a withdraw credit is new balance on the Zether side: on the public-credit leg it must not
pull units or raise `totalShielded` as `mtxShield` does; on the ERC-20 leg `totalShielded` falls while the sink's
balance does not, so CTR-ZTH-0026's "every balance ≤ `totalShielded`" must except the sink (it never proves; a view
summing balances is off by the pool's volume). The circuit's amounts are 64-bit while Zether's are ≤ 2^54: safe
through the deposit's bound (a leaf's `v` comes from a deposit; `change < v`). The first value-moving harness tests
deposits = withdraws + fees + live notes.

### 11.6 LegoGroth16 for the deposit (circuit 19): what its phase 2 takes (2026-12-06, for the owner)

Written for ZAP-0043 (the L0 plan's Task 16; controller call 9: circuit 19 is not built until the owner has seen this).
Facts are tagged with their source, fetched 2026-12-06; [inference] marks a conclusion drawn from them; [not confirmed]
marks what no reachable primary source settled. The LegoSNARK paper (Campanelli, Fiore, Querol, CCS 2019, ePrint
2019/142) could not be fetched on 2026-12-06 (the ePrint site answered with a bot challenge), so the key structure below
is the candidate crate's, not the paper's figure.

**Trapdoors.** `legogroth16` 0.18.0's key generator draws five secrets from one generator: `α`, `β`, `γ`, `δ` and `η`
[cited, `docknetwork/crypto` `legogroth16/src/generator.rs`]. Beside Groth16's elements its keys hold `η·γ⁻¹·G` (the
verifying key's `eta_gamma_inv_g1`, with `commit_witness_count`) and `η·δ⁻¹·G` (the proving key's `eta_delta_inv_g1`);
the commitment key of the committed witnesses is their slice of `gamma_abc_g1` (divided by `γ`, where Groth16's other
witnesses are divided by `δ`) plus `eta_gamma_inv_g1` [cited, `legogroth16/src/data_structures.rs`]. The optional
`CP_link` adds its own keys from a separate key generation with its own secrets [cited, the same files]. So a phase 2
for circuit 19 must cover `δ` and `η` (and `CP_link`'s secrets if that link were used; this design's Σ link of ZAP-0039
replaces it) [inference]. Groth16 multi-party setups fix `γ = 1` (`ebfull/phase2` keeps `gamma_g2` the generator and
its verifier checks it never changes) [cited, `ebfull/phase2` `src/lib.rs`]; whether `γ = 1` keeps LegoGroth16's
commitment binding and hiding needs the paper [not confirmed]. The crate has no multi-party setup: every secret comes
from one process [cited, `generator.rs`].

**Stock phase-2 tools do not produce the key.** snarkjs `zkey contribute` updates `δ` only (it scales `vk_delta_1`,
`vk_delta_2` by the new secret and the L and H sections by its inverse, the other sections copied) [cited,
`iden3/snarkjs` `src/zkey_contribute.js`]; `ebfull/phase2` (Zcash Sapling's) takes contributions to `δ` only [cited].
Neither has an `η` term, so neither yields a LegoGroth16 key [inference]; no public LegoGroth16 ceremony was found
[searched 2026-12-06, none found].

**What each step would verify** [inference, from the tools above]: phase 1, the transcript's own verifier (for Zcash's,
`verify.rs` of `ebfull/powersoftau`; §11.4); phase 2, per contribution, the pairing check that the new `δ` in G1 and G2
agree, a proof of knowledge of the contribution, and that every L and H element moved by `δ⁻¹`, as `ebfull/phase2`'s
`verify` does; for `η`, a new step that no tool defines: a contribution `t` must scale `η·γ⁻¹·G` and, with the same
`δ` update, `η·δ⁻¹·G`, and a verifier can check the two consistent only if the transcript also carries `η` in G2 (or
another pairing-checkable form). That step, its verifier and its review are new work.

**Phase 1.** A Groth16 phase 1 needs `τ^i` in G1 and G2 and the `α·τ^i`, `β·τ^i` terms, and `β` in G2 (the field list
of `ebfull/powersoftau`'s accumulator) [cited, `src/lib.rs`]. Zcash's Powers of Tau has them, on BLS12-381, for circuits
up to 2^21 gates (2^22 − 1 G1 powers, 2^21 G2 powers, `ατ^i`, `βτ^i` 2^21 each; 87 contributions, 2017-11 to 2018-04)
[cited, §11.4's sources]; Dusk Network extended it from response 87, also at 2^21 [cited, `dusk-network/trusted-setup`].
Filecoin's BLS12-381 phase 1 is larger ("up to 130 million constraints"; 100 million in an earlier post) [cited,
filecoin.io]; its exact power (2^27) and transcript location [not confirmed]. The EIP-4844 transcript (2^12 … 2^15 G1
powers, 65 G2 powers, no `α`, `β` terms; 141,416 contributions) [cited, §11.4] cannot be a Groth16 phase 1 [inference].
The deposit circuit (≈ 400 gates; 400 measured for CP-PLONK, Task 7) is far under 2^21, so Zcash's suffices
[inference].

**Can another project's phase 2 be reused (the owner's question; Tornado Cash's, for example)?** No. A Groth16 phase 2
is circuit-specific: its keys are computed from one circuit's constraint system ("Groth16 requires a trusted ceremony
for each circuit"; "any zk-snark project can pick a round from the common phase 1") [cited, `iden3/snarkjs` README].
Tornado Cash's ceremony was for its own withdraw circuit (`withdraw.json`, tornado-core 2.0) on BN254 with the
`phase2-bn254` tooling [cited, `tornadocash/trusted-setup-server`], from the 30th contribution of the Perpetual Powers of
Tau (BN254), 1,114 contributions, finished May 2020 [cited, The Block, 2020-05-13 (secondary)]. Its phase 2 binds
another circuit, is on another curve and has no `η`; even its phase 1 is BN254 [inference]. Only a phase 1 is
reusable, and only on the same curve: for BLS12-381 Zcash's, Dusk's extension of it, or Filecoin's (above). Other
transcripts seen and excluded: Perpetual Powers of Tau (BN254) [cited]; Aztec Ignition, Semaphore (BN254), Aleo,
Penumbra (BLS12-377) [not confirmed].

**The second arkworks major.** `legogroth16` 0.18.0 (2025-08-03) is its newest release and requires arkworks ^0.4
(`ark-ec`, `ark-ff` ^0.4.1, `ark-relations` ^0.4.0, `ark-groth16` ^0.4.0); the `docknetwork/crypto` workspace on `main`
pins every `ark-*` at ^0.4 [cited, crates.io API and the workspace `Cargo.toml`]; no release or fork on arkworks 0.5 or
0.6 was found [searched 2026-12-06]. The pool crate is on 0.5 (Jellyfish, ARCH-POS-0030's first exception) and
`zether-prover` on 0.6, so circuit 19 means either a third arkworks major in the build (a second ARCH-POS-0030 exception,
its own audit surface and wasm32 size) or a port of the crate to 0.5 on our side (`ark-groth16` 0.5.0 exists upstream)
[inference; neither sized].

**Cost, against CP-PLONK alone** [inference]: a phase 1 from Zcash's transcript (verification as §11.4); a phase 2
tool of our own covering `δ` and `η` with its verifier (none exists); a ceremony for circuit 19 with its operators; the
arkworks question above; and circuit 19's key library and verifier at L2. CP-PLONK (circuit 18) needs only the
universal string already ruled (§11.4, ARCH-POS-0031) and no per-circuit ceremony.

**Question for the owner:** build circuit 19 (LegoGroth16) at that cost, or keep CP-PLONK (circuit 18) as the only
deposit proof system?

Ruled 2026-12-06: CP-PLONK only ([ARCH-POS-0031](../decisions/ARCH-POS-0031.md) Change). Replaced in part later the same
day ([the next Change](../decisions/ARCH-POS-0031.md#zether-deposit-lego-planned)): circuit 19 stays specified, status PLANNED, not
built in the L0 round; a creation naming it fails closed until its build round, which settles the items above. One
fact above has moved: a port of `legogroth16` to arkworks 0.6 exists on the fork `dinhduongha/docknetwork-crypto`,
branch `ark-0.6`, with outputs byte-identical to the 0.4 crate's [stated by the owner 2026-12-06; not re-run here], so
the option need not add a third arkworks major.
