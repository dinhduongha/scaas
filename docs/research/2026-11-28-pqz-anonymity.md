> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PQZ anonymity: post-quantum stealth notes and a pool modelled on Privacy Pools (research, 2026-11-28)

Written 2026-11-28 at the owner's request (TODO 2e0n): post-quantum unlinkability for PQZ tokens, framed as a **separate
token property** chosen at creation (working name "PQZ anonymity"), not a change to the existing PQZ kinds. Two
directions only: (1) PQ stealth addresses, (3) a pool modelled on Privacy Pools. Direction 2, ring signatures, is
excluded by the owner: a ring hides only the signer among a small listed set, the verifier is linear in the ring
(ChipmunkRing 20.5–279.7 KB for rings of 2–64, `pqz-proof-alternatives.md` §5), and it leaves the amount flow between
listed accounts visible. **This is research, not a spec and not a rule; nothing is decided here.** Classical Zether is
a separate subject with its own note, [2026-11-28-zether-anonymity.md](2026-11-28-zether-anonymity.md); it reuses the
pool mechanics of §4 by reference.

Tags: **[measured]** a figure this repository measured (file named), **[cited]** a figure published by others (source
named), **[estimate]** a figure computed in this note from stated assumptions. Repository figures are read at `origin/dev`
`c301e18fb`. No probe was run for this note when it was written.

**Measured 2026-11-30 (research spike, branch `pqz-anonymity`):** the hash is proposed and costed in
[2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md); the relations of §6 and §9 were proved and verified in a
generic copy of `pqzh`'s Ligero over `F_q` at every set with PQZH, each at its own preset (`pqz-core/research/pool-spike/`,
`runs/2026-11-30-r1-measure.txt` for `n2048-kmax1024`, `runs/2026-11-30-r3-measure.txt` for `n2304-kmax4096`, the default,
and `n2560-kmax16384`; `n2816-kmax65536` has no PQZH). Where a figure below says [measured] or [computed] with that source, it replaces the
estimate it had; gas is computed by §6's formula from measured proof bytes and the measured insert. Prove and verify
times were not measured (owner: no timing).

Earlier work: [pqz-anonymity.md](pqz-anonymity.md) (2026-10-14) sized sender rings, the receiver-only ring that became
the multi-recipient transfer `R_TXM` (op 7, decoy legs) and mode 2B, one-time stealth accounts by MLWE key
re-randomisation (§9 there, described, not built). This note does not repeat it; it adds the note / commitment model,
the pool, and the question where the amount comes from.

## 1. Result

1. **The decisive design choice is the hash inside the proof, not the proof system.** A pool needs a Merkle tree whose
   hash is proven in zero knowledge on every withdraw. Keccak inside a Ligero circuit is megabytes [estimate, §5]; an
   SIS (Ajtai) hash is native to `q = 2^42 − 215` but costs ≈ 14 M gas per tree node in Solidity [estimate], so it would
   need a precompile op with no software path, and in Ligero a depth-32 path of it is ≈ 594 KB of proof, over the 2^24
   calldata ceiling [estimate, 2026-11-30-pqz-pool-hash.md §7]; an algebraic hash over `F_q` (Poseidon2-type, `x^3` is
   a permutation because `3 ∤ q − 1`) costs 576 circuit slots per permutation and **134,240 gas per permutation, 5.29–5.35
   M per depth-32 insert** in Solidity [measured, 2026-11-30; the estimate was 35–60 k], with parameters proposed in
   2026-11-30-pqz-pool-hash.md (`R_F = 10`, `R_P = 32`, an MDS external layer), its review still pending.
2. **The withdraw proof is `pqzh` (Ligero over `F_q`); `pqzl` does not fit.** A public-amount withdraw with a depth-32
   tree is, at the default set `n2304-kmax4096`, **186,968 B (38 rows) of proven-regime Ligero, 12.02 M regular gas**,
   bound by the change-leaf insert's execution rather than the calldata floor; with an association-set proof 201,800 B
   (59 rows), 12.97 M [measured bytes, computed gas, 2026-11-30; `n2048-kmax1024`: 170,998 B / 11.53 M and 190,728 B /
   12.26 M; `n2560-kmax16384`: 197,732 B / 12.70 M and 220,310 B / 14.15 M (§6); the estimates were ≈ 190 KB / 12.2 M
   and ≈ 228 KB / 14.7 M]. Both fit the 2^24 cap at every PQZH set. The same
   membership in LNP22 (`pqzl`) needs ≈ 0.7 MB or more of proof [estimate, §6], over `MAX_PROOF` 98,304 B.
3. **Direction 1 and direction 3 are one note format.** A stealth payment is a note owned by the recipient's hash
   address `a_R = H(nk_R)`, delivered by the hybrid KEM (ML-KEM-1024 + X25519, CTR-UA-32 scheme 1) and inserted in the
   pool's tree. Spending it **without** a membership proof names the leaf and links payer to spend; with Ligero's fixed
   overhead the membership proof adds only ≈ 40 KB / ≈ 2.5 M gas [estimate], so a stealth mode without the pool saves
   little. The cheap stealth path that needs no new relation is mode 2B of the earlier note (PQZL, ≈ +0.55 M gas [cited
   from `pqz-anonymity.md` §9.3, estimate there]).
4. **Key question: yes, the amount can come from the confidential PQZ balance, in three grades.**
   - (c′) **Public denomination from the PQZ balance through the existing burn**: no new crypto at deposit; the deposit
     reveals the amount (a fixed denomination), the rest of the balance stays hidden.
   - (a) **Hidden amount, two steps, one proof system per step**: an ordinary PQZL op 1 transfer to the token's
     **pool sink** (a public MLWE key with no known secret), then a new `pqzh` relation proving that the sink credit's
     opening equals the value inside the new leaf. No cross-scheme gadget is needed: Ligero works modulo the same `q`,
     so the PQZ ciphertext itself is the bridge object. Step 2 (`R_NOTE_IN`) is 202,920 B (61 rows), 13.23 M regular gas
     at the default set `n2304-kmax4096` (`n2048-kmax1024` 189,714 B / 12.39 M, `n2560-kmax16384` 231,646 B / 15.07 M)
     [measured bytes, computed gas, 2026-11-30], so each step fits 2^24; the two steps in one transaction are 21.43 M
     (20.86 / 22.17 M) [computed], over 2^24; one combined proof does not fit either (every PQZH debit form is over 2^24
     at `n2304-kmax4096` [measured]).
   - (b) **Notes that carry a PQZ ciphertext, proved by `pqzl` alone**, work only without membership (that is mode 2B);
     a pool over ciphertext notes in `pqzl` is infeasible (point 2).
5. **Hidden variable amounts keep the whole anonymity set**; public variable amounts partition it, fixed denominations
   restore it per denomination. What stays visible in every grade: the depositor UA, the withdraw recipient, timing,
   counts, and the public fee.
6. **Rules.** ARCH-POS-13 holds if the pool sink has no secret and every decrypted ciphertext is a proven one in state;
   never-lose-ciphertext holds (sink credits and withdraw credits stay in state; the KEM-wrapped note openings should
   too, ≈ 2.66 M state gas each [estimate]); the deviations are spend authority by proof alone (no UA signature on a
   withdraw) and a sink account without `R_REG`, both reasons for a separate token property. Open questions: §15.

## 2. What PQZ hides today and what this adds

| | PQZ today (op 1 / op 7) | + stealth notes (direction 1) | + pool (direction 3) |
|---|---|---|---|
| Amounts, balances | hidden | hidden or public by grade (§9) | hidden or public by grade (§9) |
| Sender | public UA, ML-DSA `authSig` | public (the payer) | depositor public; the withdrawer is anonymous among the set |
| Receiver | public UA (op 7: one of M listed) | hidden until spend | hidden; the withdraw recipient is public |
| Link sender → receiver | public | hidden at payment, public at a spend that names the leaf | hidden among the association set (§4.6) |

## 3. What the repository gives

| Item | Value | Source |
|---|---|---|
| Field of `pqz` | `q = 2^42 − 215`, `q − 1 = 2^3 · 19 · 43 · 431 · 1,561,243`; so `3 ∤ q − 1`, `x ↦ x^3` is a permutation | [cited from repo] `pqzh-ligero.md` §2 (checked here by arithmetic) |
| Ligero (`pqzh`) | arithmetic circuits over `F_q`, linear and quadratic constraints, Keccak transcript and Merkle commitment, ZK, proven (unique-decoding) regime; rows of 695 slots | [measured] `pqzh-ligero.md` §1–§3 |
| Ligero proof per row | ≈ 726 B per added row of 695 slots | [measured] 190,458 B at 63 rows (`R_REG`), 235,470 B at 125 rows (`R_TX`), `n2048-kmax1024` maxima, pq-zero-knowledge.md §4.4; the same 726 B in `pqz-anonymity.md` §8.3 |
| Ligero verify in Solidity | 530 M gas for `R_TX` | [measured] `pqzh-ligero.md` §11 — the precompile is required |
| PQZ sizes at `n2304-kmax4096` | `pk` 18,432 B, ciphertext 18,560 B (stored packed 13,340 B), transfer outputs 18,816 B | [measured] pq-zero-knowledge.md §4.4 |
| PQZL op 1 `R_TX` with auditor, `n2304-kmax4096` | 9.17 M regular / 21.44 M state gas; burn 6.85 M / 20.89 M | [measured] pq-zero-knowledge.md §9.3 (`runs/2026-10-26-t8d2b-gas-<set>.txt`) |
| PQZH debits at `n2304-kmax4096` | every form over 2^24 (17.6–22.0 M regular) | [measured] pq-zero-knowledge.md §7.12 (`runs/2026-11-08-ua-mtx-merge-proofpath-matrix.txt`) |
| PQZH register / disclosure, `n2048-kmax1024` | 13.61 / 12.22 M regular | [measured] pq-zero-knowledge.md §9.3 |
| Precompile row `R_REG` PQZH | 3,322,000 gas (p99 9.25 ms) | [measured] pq-zero-knowledge.md §9.3, `nethermind/runs/2026-10-15-calib.txt` |
| Calldata | EIP-7976 floor 15,000 + 64 gas per byte; at most 261,909 B of calldata under 2^24 | [measured] pq-zero-knowledge.md §9.3 |
| State gas (EIP-8037) | 97,920 per new slot; SSTORE2 ≈ 1,530 per byte | [measured] `pqz-pack.md` |
| `mtxShield` | 51,774–88,219 gas (contract side) | [measured] pq-zero-knowledge.md §9.3 (5h table) |
| Proof storage | `proofStore` NONE or LOG; LOG − NONE +0.42–0.83 M regular (PQZL, `n2304-kmax4096`) | [measured] pq-zero-knowledge.md §7.12, `test/research/PqzProofStoreGas.t.sol` |
| Hybrid KEM | ML-KEM-1024 + X25519 (X-Wing-style combiner), `kemPk` 1,601 B, ciphertext 1,600 B, secret 32 B | accounts.md CTR-UA-32 |

## 4. <a id="pool-mechanics"></a>Pool mechanics (shared with the Zether note)

The mechanics below follow Privacy Pools (Buterin, Illum, Nadler, Schär, Soleimani, *Blockchain Privacy and Regulatory
Compliance: Towards a Practical Equilibrium*, 2023) and its deployment by 0xbow (Ethereum mainnet, announced
2025-03-31; `0xbow-io/privacy-pools-core`: circom circuits, Groth16 over BN254, Poseidon, a lean incremental Merkle tree,
a window of the 30 latest roots, an ASP root posted by a "postman" role, ragequit by the original depositor only)
[cited]. Only the proof system and the hash change per subject; the Zether note reuses this section.

### 4.1 Note, leaf, nullifier

- A note is `(value, label, owner, ρ)`: `label` names its original deposit (it survives partial withdraws, as 0xbow's
  `label`); `owner` is a hash address `a = H(nk)` of a spending secret `nk`; `ρ` is a fresh per-note secret.
- Leaf `cm = H("leaf" ‖ value ‖ label ‖ a ‖ ρ)`; nullifier `nf = H("nf" ‖ nk ‖ ρ)` (needs `nk`, so a payer who created a
  note for someone else cannot spend it or see it spent).
- Self-deposits need no note ciphertext: `nk` and `ρ` derive from the holder's seed and a counter, as the sender memo of
  CTR-PQZ-23 derives its key stream, so the wallet recovers them from the seed and the chain. Notes for others travel
  KEM-wrapped (§7).

### 4.2 Tree and roots

- One append-only tree per pool, depth 32 (2^32 leaves; 0xbow's tree grows its depth dynamically [cited]); the contract
  keeps the frontier and a window of recent roots so a proof made against a slightly old root still lands; a withdraw
  names its root.
- Leaves stay in contract state (two slots for an 8-element `F_q` digest, 195,840 state gas [estimate]), so a wallet can
  rebuild its path from state alone, not only from logs.

### 4.3 Deposit, withdraw, change

- **Deposit**: value enters the pool, one leaf is inserted. The source of value is §9's question.
- **Withdraw** (partial, as 0xbow): the proof shows a leaf `cm` in the tree under `root`, the nullifier `nf` of that
  note, `w + fee + change = value`, every value in `[0, 2^64)`, and a change leaf `cm′` with the same `label`, a new `ρ′`
  and the same or a new owner; the contract stores `nf` (one new slot, 97,920 state gas) and inserts `cm′` (a zero
  change is inserted too, so a full withdraw looks like a partial one).
- **Fee for the relayer**: a public scalar paid to the submitter out of the withdrawn value; the proof binds `(recipient,
  w, relayer, fee)` through a context word, so a relayer can refuse or delay a withdraw but cannot redirect it or change
  the fee. The fee may be 0. A withdraw sent by the user's own account links that account, so privacy needs a relayer
  (any open node).

### 4.4 Ragequit

Always available. The original depositor exits publicly: it names its deposit `label`, proves the opening of the note
that currently carries it (after partial withdraws: the latest change note), and receives the remaining value to its
own account. It reveals the link between the deposit and this exit, and, for a change note, the withdraws that left it
(as 0xbow [cited]). Ragequit needs no association set. On PQZ the depositor is a UA, so ragequit is authorised by that
UA's ML-DSA signature plus the opening proof.

### 4.5 Entry points (explicit parameters)

One entry per operation, named typed fields, typed EIP-712, the proof the one `bytes`; working names only:

- `mtxPoolDeposit…` — per value source (§9).
- `mtxPoolWithdraw(PoolWithdraw w, bytes proof)` with `PoolWithdraw {bytes32 chainUid; address token; bytes32 root;
  bytes32 aspRoot; bytes32 nullifier; bytes32 changeLeaf; bytes32 recipient; uint64 amount; address relayer; uint64 fee;
  uint64 validUntilBlock}`; the circuit's context word is the EIP-712 digest of `w`.
- `mtxPoolRagequit(PoolRagequit r, bytes proof, bytes authSig)`.
- Every state-changing entry is relayable with a fee of 0 too. The withdraw has no subject signature: its authority is
  knowledge of `nk` proven in zero knowledge (§10).

### 4.6 Association sets (owner constraint: no dependency on an outside group)

| Mode | Set a withdraw proves membership in | Who maintains it | Default |
|---|---|---|---|
| `ALL` | every deposit (no second proof; the pool tree itself) | nobody | **on, the default** |
| `CHAIN_DERIVED` | deposits whose `label` the contract itself admitted and has not excluded | the contract, from the token's own rules: a deposit from an account frozen (CTR-AS-05) or failing `hasFlags(required, denied)` in the token's `ComplianceRegistry` (CTR-AS-07, CTR-AS-16) is not admitted; a later freeze or denial lets the issuer exclude that account's labels (one governance call, a non-zero `ref` as freezes carry) | off |
| `NAMED_ASP` | a third-party root | an ASP UA the token's admin or governance names | off |

`CHAIN_DERIVED` is the issuer's own policy, not an outside party. The association tree is a second tree of labels
(admission inserts, exclusion zeroes a leaf: one path update, ≈ D hashes on chain). The withdraw proves `label` in it
under `aspRoot` (+32 hashes in the circuit). Ragequit (§4.4) stays open in every mode, so an excluded deposit can always
leave, publicly.

```mermaid
flowchart LR
  D[Depositor UA] -- "deposit: value + leaf cm" --> P[(Pool tree + nullifier set)]
  A[Association tree of labels] -. "optional, off by default" .-> W
  W[Withdraw proof: cm in tree, nf, change cm', w + fee + change = value] --> P
  R[Relayer: any open node] -- "submits; fee from w" --> W
  P -- "w to recipient" --> X[Recipient]
  P -- "ragequit: depositor only, public" --> D
```

## 5. The hash inside the proof

| Option | In Ligero over `F_q` | In `pqzl` (LNP22) | On chain, Solidity (insert, depth 32) | Assurance |
|---|---|---|---|---|
| Keccak-256 / SHA-3 | ≈ 150 k quadratic constraints per permutation (bit decomposition, XOR as a product) [estimate]; ≈ 3–5 M constraints per withdraw ⇒ megabytes (`pqz-general-purpose.md` §2: 10^6 constraints ≈ 0.6–1 MB) | not practical | cheap: ≈ 32 × (36 + ~100) gas + frontier writes | standard |
| SIS (Ajtai) hash mod `q` | linear in bits: each bit a boolean triple; ≈ 430 k bits per depth-20 path ⇒ ≈ 600 rows ⇒ ≈ 0.6 MB [estimate] | native (binary witness, linear relation) but see §6 | ≈ 14 M gas per node (≈ 1,344 products of a binary and a dense degree-64 polynomial on 64-bit lanes) [estimate] ⇒ over 2^24 per insert; a precompile op only, **no software path** | MSIS, PQZ's own assumption family |
| Algebraic hash over `F_q` (Poseidon2-type, width 16, rate 8, capacity 8 = 336 bits, S-box `x^3`) | 192 S-boxes ⇒ 576 slots per permutation (input, square, cube; linear layers free) [computed, used in the measured relations of §6] | quadratic relations, which LaZer's tbox front end lacks (`pqz-anonymity.md` §5) | 134,240 gas per permutation ⇒ 5.29–5.35 M per insert [measured, 2026-11-30; estimate was 35–60 k / 1.1–1.9 M] | **no published parameters for this field**: proposed in [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) (`R_F = 10`, `R_P = 32`, MDS external layer); review pending |

Digests of 8 elements of 42 bits (336 bits) give ≥ 128-bit collision resistance classically and ≈ 2^112 under the
generic quantum bound (BHT, `2^(n/3)`), the margin hash-based PQ schemes accept [estimate]. The algebraic hash is the
only row that meets the maximal-support rule (a software path that fits) and keeps the proof small; its risk is new
cryptanalysis, which a research round must close before any spec.

## 6. Proof systems for the withdraw

Ligero proofs were measured on 2026-11-30 at every set with PQZH, each at its own `pqzh` preset
(`pqz-core/research/pool-spike/runs/2026-11-30-r3-measure.txt`; `n2048-kmax1024`, measured first, in
`runs/2026-11-30-r1-measure.txt`), the hash of §5 at that set's field (rounds (10, 35) / (10, 38) / (10, 32): 585 / 594
/ 576 slots per permutation). Gas = max(15,000 + 16·calldata + precompile + execution, 15,000 + 64·calldata), precompile
3,322,000 (the `R_REG` PQZH calibrated row, assumed for the new op at every set), execution = the set's measured worst
depth-32 insert + 0.1 M where a leaf is inserted (0.2 M for step B, ≈ 0.23 M for a proven insert) [measured +
estimate]; calldata = proof + the typed fields (15 words on a withdraw; an ML-DSA-65 `authSig` on `R_NOTE_IN`; the
output ciphertext on step B and the merged withdraw) [estimate]. Rows and proof bytes [measured, proved and verified];
gas [computed]; "fits" = within 2^24 with ≈ 1 M headroom (ARCH-POS-31). Prove and verify times not measured.
`n2816-kmax65536` has no PQZH, so no pool proof runs there.

**`n2304-kmax4096`, the default set** (preset B: n 45,752, k 952, t 120, 127.40 bits; insert 5,529,300):

| Relation | Permutations | Rows | Proof | Regular gas | Fits |
|---|---|---|---|---|---|
| (a) **Withdraw, depth 32, `ALL`, public amount** | 43 | 38 | **186,968 B** | **12.02 M** | yes |
| (a) with the change leaf's insert proven in the circuit | 75 | 59 | 201,054 B | 12.92 M | yes |
| (b) Withdraw + association tree | 75 | 59 | 201,800 B | 12.97 M | yes |
| (a′) Hidden withdraw step A (`c_w`) | 45 | 38 | 186,456 B | 11.98 M | yes |
| (c) `R_NOTE_IN` (hidden deposit step 2) | 4 | 61 | 202,920 B | 13.23 M | yes |
| (d) `R_NOTE_OUT` (hidden withdraw step B) | 2 | 61 | 203,368 B | 14.24 M | yes |
| (e) Merged hidden withdraw (A + B, one circuit) | 43 | 95 | 227,176 B | 15.79 M | **edge**: 0.99 M under 2^24 |
| (e) Merged deposit (op 1 + `R_NOTE_IN`, one transaction) | — | — | 70,020 B + 202,920 B | 21.43 M [computed] | no |

**`n2560-kmax16384`** (n 32,756, k 817, t 122, 127.55 bits; insert 5,637,276):

| Relation | Permutations | Rows | Proof | Regular gas | Fits |
|---|---|---|---|---|---|
| (a) Withdraw, depth 32, `ALL`, public amount | 43 | 44 | 197,732 B | 12.70 M | yes |
| (a) with the insert proven | 75 | 71 | 220,113 B | 14.14 M | yes |
| (b) Withdraw + association tree | 75 | 71 | 220,310 B | 14.15 M | yes |
| (a′) Hidden withdraw step A | 45 | 44 | 197,508 B | 12.69 M | yes |
| (c) `R_NOTE_IN` | 4 | 83 | 231,646 B | 15.07 M | yes |
| (d) `R_NOTE_OUT` | 2 | 80 | 227,160 B | 15.89 M | **edge**: 0.88 M under 2^24 |
| (e) Merged hidden withdraw | 43 | 119 | 260,257 B | 18.03 M | **no** |
| (e) Merged deposit | — | — | 75,780 B + 231,646 B | 22.17 M [computed] | no |

**`n2048-kmax1024`** (n 32,756, k 817, t 121, 127.23 bits; insert 5,350,617; R1, kept as measured):

| Relation | Permutations | Rows | Proof | Regular gas | Fits |
|---|---|---|---|---|---|
| (a) Withdraw, depth 32, `ALL`, public amount | 43 | 41 | 170,998 B | 11.53 M | yes |
| (a) with the insert proven | 75 | 68 | 190,280 B | 12.23 M | yes |
| (b) Withdraw + association tree | 75 | 68 | 190,728 B | 12.26 M | yes |
| (a′) Hidden withdraw step A | 45 | 44 | 173,352 B | 11.57 M | yes |
| (c) `R_NOTE_IN` | 4 | 67 | 189,714 B | 12.39 M | yes |
| (d) `R_NOTE_OUT` | 2 | 64 | 187,984 B | 13.12 M | yes |
| (e) Merged hidden withdraw | 43 | 100 | 213,864 B | 14.80 M | yes |
| (e) Merged deposit | — | — | 64,036 B + 189,714 B | 20.86 M [computed] | no |

At every set the insert, not the calldata floor, binds the public withdraw (a); the floor binds the larger proofs.
Proving the insert in the circuit saves ≈ 5.2 M of execution but its 21–27 more rows cost more floor than that, so the
plain insert stays cheaper (0.7–1.4 M). A spend naming the leaf (no membership, §7) stays ≈ 151 KB / ≈ 9.7 M
[estimate]. Add per withdraw: the nullifier slot (97,920 state gas) and the change leaf's slots (195,840 state gas).

**`pqzl` does not fit.** LNP22 commits the witness in the Ajtai part and sends its masked opening: ≈ 13 bits per witness
coefficient. A depth-20 path in an SIS hash is ≈ 430 k binary coefficients [estimate: node of 4 ring elements of
64 coefficients at 42 bits = 10,752 bits, two inputs per level], so the opening alone is ≈ 0.7 MB, and the
left / right selection by path bits is a quadratic relation [estimate]. LaBRADOR-style recursion (`pqz-proof-alternatives.md`
§3) might compress it, but it is not zero-knowledge in its original form and not in this repository. `pqzl` stays the
system for relations without membership (mode 2B, §7.4).

**Without the precompile** a token can run in `OFFCHAIN` mode (CTR-PQZ-27), where the verifier UA's signed verdict
replaces soundness by trust in that UA (threat T27); for a pool that UA could approve a forged withdraw and drain it.
A Solidity Ligero verifier is ≈ 400–530 M gas [estimate, from the measured 530 M for `R_TX`], over 2^24 on every chain,
so under ARCH-POS-18 that case goes to the owner with these numbers.

## 7. Direction 1: post-quantum stealth notes

### 7.1 Why notes and not stealth keys

ECDH-style stealth addresses (ERC-5564) derive the recipient's one-time **signing** key from the sender's ephemeral key.
ML-DSA and SLH-DSA keys have no such homomorphism, so a one-time PQ signing key cannot be derived by the sender. Two
ways out:

- **Note model (this section)**: the recipient's spend authority is a hash preimage `nk_R` behind a static hash address
  `a_R = H(nk_R)`; the sender puts `a_R` inside a hiding leaf, never in the clear; spending proves knowledge of `nk_R`
  in zero knowledge. No key homomorphism is needed.
- **MLWE re-randomisation (mode 2B, `pqz-anonymity.md` §9)**: PQZ's own MLWE keys are additively re-randomisable
  (`pk′ = pk_R + A·δ_s + δ_e`), so a one-time PQZ account can be derived; spends are authorised by the debit proof alone.

### 7.2 Payment and delivery

1. The recipient's meta-address is `(UA_R's KEM key, a_R)` handed out off chain (payment request); `a_R` is not
   published on chain.
2. The sender creates the note `(v, label, a_R, ρ)` and inserts its leaf in the pool tree (the deposit of §9 with the
   recipient as owner).
3. Delivery record, stored in contract state: `kemCt` (1,600 B, to the recipient's KEM key, CTR-UA-32 scheme 1) ‖ view
   tag (1 B) ‖ AES-256-GCM-SIV under a key from the KEM secret of `(v, label, ρ)` (≈ 48 B + 16 B tag) ≈ 1,665–1,740 B;
   SSTORE2 ≈ 2.55–2.66 M state gas plus ≈ 0.11 M calldata floor [estimate].
4. The recipient decapsulates each delivery record, checks the view tag, decrypts, and accepts the note only if the
   recomputed leaf is in the tree. A malformed record is dropped silently.

### 7.3 Scanning

- One hybrid decapsulation per delivery record: ML-KEM decapsulation re-encrypts (FO transform), tens of microseconds;
  Mikić, Srbakoski, Praška (ePrint 2025/112) report ≈ 141 ms for 5,000 announcements with Kyber-768 and a one-byte view
  tag [cited, via `pqz-anonymity.md` §9.1]. 10^6 records ≈ 30–60 s of one core [estimate], incremental after the first
  sync.
- The view tag must come from the **combined** KEM secret. A tag from the X25519 half alone could be recomputed by a
  quantum adversary from the classical part, which would link records to recipients (harvest now, link later). After a
  full decapsulation the tag saves only the AEAD and the leaf check, so it is cheap privacy-wise at 1 B and nearly
  useless for speed.
- Key privacy: ML-KEM is analysed as anonymous (ANO-CCA) under MLWE (Grubbs, Maram, Paterson, Eurocrypt 2022), the
  X25519 half uses a fresh ephemeral key; the hybrid with the combiner is not checked here (`pqchat-unlinkability.md` §5,
  question 4) [cited].

### 7.4 Spend with or without the pool

| Spend | Proof | Link payer → spend | Size and gas |
|---|---|---|---|
| Name the leaf (direction 1 alone) | PoK of `(nk, v, label, ρ)`, `nf` | **public**: the spend shows which leaf | ≈ 151 KB, ≈ 9.7 M [estimate] |
| Pool withdraw (direction 1 inside direction 3) | §4.3 | hidden among the set | ≈ 190 KB, ≈ 12.2 M [estimate] |
| Mode 2B one-time PQZ account | ordinary `R_TX` from `pk′` | public (the account spends) | ≈ +0.55 M on the payment, +0.52 M per spend [cited from `pqz-anonymity.md` §9.3] |

Ligero's ≈ 145 KB fixed part makes "direction 1 without the pool" cost ≈ 80 % of a pool withdraw for much less
privacy [estimate]. The useful forms are therefore mode 2B (no new relation, PQZL) or stealth delivery into the pool.

## 8. Direction 3: the pool for PQZ

The mechanics are §4. PQZ-specific choices:

- **Proof**: new `pqzh` relations over `F_q` (§6, §9): one precompile op each, its own `opTag`, vectors, gate rows,
  calibrated rows; a new `proofSystemId` only if a transcript changes.
- **Pool sink**: a token-held PQZ "account" whose key `pk_pool` is expanded from a public seed (uniform; a uniform MLWE
  vector has a short secret with negligible probability). It receives sink credits (§9 (a)), never rolls them and never
  spends them; the credits stay in state as every PQZ ciphertext does. It is not a UA (no `R_REG` is possible), which
  is one reason the anonymity setting is a token property and not an add-on contract.
- **Conservation**: the pool owns `Σ deposits − Σ withdraws`; the withdraw relation proves `w + fee + change = value`,
  nullifiers stop double spends, so the pool can never pay out more than was deposited unless a proof is forged.
- **Withdraw outputs**: public amount to an address (ERC-20 leg), public amount to a PQZ UA as a TRIVIAL credit
  (`mtxShield`'s path, 51–88 k gas [measured]), or a hidden amount to a PQZ UA (§9 (a)).

## 9. Key question: can the amount come from the confidential PQZ balance?

### 9.1 The grades

| Grade | Deposit | Proof at deposit | Withdraw |
|---|---|---|---|
| (c) baseline | public units (ERC-20 or `mtxShield`-like), **fixed denominations** | none | public amount (the denomination) |
| (c′) PQZ balance, public denomination | the existing burn (`R_BURN`, public amount) into the pool sink instead of an address | PQZL burn: 6.85 M regular / 20.89 M state at `n2304-kmax4096` [measured] + insert ≈ 1.1–1.9 M [estimate] | as (c) |
| **(a) PQZ balance, hidden amount** | step 1: ordinary PQZL op 1 to `pk_pool` (9.17 M / 21.44 M with the auditor at `n2304-kmax4096`, 8.99 M / 17.58 M at `n2048-kmax1024` [measured]); step 2: `pqzh` `R_NOTE_IN` | step 2 proves: `u = Aᵀr + e1`, `v_t = pk_poolᵀ r + e2 + Δ·d` for the step-1 credit, digits `d < 16`, leaf `cm` commits to `x = Σ d_i 16^i` (in two 32-bit limbs, since `x < 2^64` is wider than `q`); **61 rows, 202,920 B, 13.23 M regular at the default set `n2304-kmax4096`** with an ML-DSA-65 `authSig` in the calldata (`n2048-kmax1024`: 67 rows, 189,714 B, 12.39 M) [measured bytes, computed gas; the estimate was ≈ 85–90 rows, 210–230 KB, 13.5–14.8 M] | public, or hidden: at the default set `n2304-kmax4096` step A withdraw with a hash commitment `c_w` to `w` (38 rows, 186,456 B, 11.98 M), step B `R_NOTE_OUT` encrypting `w` to the recipient with its auditor copy (61 rows, 203,368 B + 18,688 B of output ciphertext, **14.24 M: fits 2^24 with ≈ 2.5 M headroom**), or both in one merged circuit (95 rows, 227,176 B, **15.79 M: 0.99 M under 2^24, the edge**) [measured bytes, computed gas; `n2048-kmax1024` 11.57 / 13.12 / 14.80 M, `n2560-kmax16384` 12.69 / 15.89 / 18.03 M (§6); the estimates were ≈ 12.2 M and ≈ 15–16 M "at the edge"] |
| (b) note carries a PQZ ciphertext, `pqzl` only | op 1 to a one-time key | ordinary `R_TX` | spend names the account (mode 2B); a pool needs membership ⇒ §6, infeasible |

**Why (a) needs no cross-scheme equality proof.** The question "the hidden debit equals the hidden note value" is hard
when the two values live in different proof systems. Here the step-1 credit `(u, v_t)` under `pk_pool` is itself a
binding commitment to the digits of `x` (its `r, e1, e2` are proven short by step 1, and nobody knows a short secret
for `pk_pool`), and Ligero proves the opening of `(u, v_t)` modulo the same `q` in which it proves the leaf hash. The
depositor knows `(r, e1, e2)` from its seed (the CTR-PQZ-23 memo path). Step 2 marks the step-1 credit consumed
(`entryRef`, leg), so each credit opens one note. The alternative bridge, an Ajtai commitment mod `q` proven in both
`pqzl` and `pqzh`, works too but adds an object and a proof [estimate]; the ciphertext is already there.

**Why not one combined proof.** A Ligero circuit with the full debit (`R_BURN` rows) and the leaf is ≈ R_BURN's PQZH
size + a few rows; every PQZH debit is over 2^24 at `n2304-kmax4096` [measured]. Splitting at the existing op 1 keeps
the debit in PQZL, already built, measured and in the precompile.

**Range proofs.** Digits `d_i ∈ [0, 16)` as in `R_TX` (the debit side's `b′ ≥ 0` is step 1's existing digit argument);
in the pool circuit every value is two 32-bit limbs with bit decompositions (64 slots per value), and `w + fee + change
= value` is checked limb-wise with carries below `q / 2`, as `R_TX`'s row 7 [estimate of the layout].

### 9.2 What each transaction reveals

| Grade | Deposit reveals | Withdraw reveals | Anonymity set |
|---|---|---|---|
| (c) | depositor account, denomination, time | recipient, denomination, fee, relayer, time | deposits of that denomination not yet ragequit |
| (c′) | depositor UA, denomination, time; its remaining PQZ balance stays hidden | as (c) | as (c) |
| (c) with variable public amounts (0xbow style) | depositor, exact amount, time | recipient, exact `w`, fee, time | nominally all; in practice the deposits whose amount and later change sums fit `w` (amount and subset-sum matching) |
| (a), public withdraw | depositor UA, time; amount hidden (auditor sees it on FULL) | recipient, `w`, fee, time | every deposit (no amount filter at the deposit side) |
| (a), hidden withdraw | depositor UA, time | recipient UA, time, fee; `w` hidden | **every deposit**: only timing and counts remain |

### 9.3 Anonymity-set effects

- Fixed denominations: the set is per denomination; a payment of an odd amount needs several withdraws, which adds
  timing patterns.
- Public variable amounts: unique amounts link at once; partial withdraws blur it but sums over a label's withdraws
  stay matchable.
- Hidden variable amounts (a): the set is the whole pool; a deposit followed by a quick withdraw is still linkable by
  timing in a small pool. The fee is public: a non-standard fee is a fingerprint, so wallets should use one fee
  schedule.
- Every grade: a small pool gives a small set. Ragequit exits and association-set exclusions remove members.

### 9.4 A transaction cap of 32 M instead of 2^24

Asked 2026-11-29: would raising the per-transaction cap on the SCaaS testnet from 2^24 (EIP-7825) to 2^25 ≈ 33.5 M let
each operation run in one transaction? The precompile is unchanged; only the cap moves. All figures [estimate].

| Operation | Under 2^24 | Under 2^25, one transaction |
|---|---|---|
| Hidden deposit, (a): op 1 (PQZL) + `R_NOTE_IN` (PQZH) | two transactions: 9.17 M [measured] + 13.23 M [computed, measured proof] at the default set `n2304-kmax4096` (`n2048-kmax1024`: 8.99 + 12.39 M) | two proofs in one transaction 21.43 M (20.86 M) [computed]: fits 2^25, over 2^24 |
| Public withdraw, depth 32, `ALL` | 12.02 M (11.53 M), one transaction [computed, measured proof] | unchanged |
| Public withdraw with the association tree | 12.97 M (12.26 M), one transaction [computed, measured proof] | unchanged |
| Hidden withdraw, steps A + B | two transactions: 11.98 M + 14.24 M (11.57 + 13.12 M) [computed, measured proofs] | **one merged Ligero circuit: 15.79 M at `n2304-kmax4096` (95 rows, 227,176 B + 18,688 B of output ciphertext), 0.99 M under 2^24; 14.80 M at `n2048-kmax1024`, ≈ 2 M under; 18.03 M at `n2560-kmax16384`, over 2^24** [computed, measured proofs] |

State gas is a separate dimension (EIP-8037); the testnet's block limit is 200 M gas, so inclusion is not the limit.

What it would cost and buy:

- **Gas is not saved.** The calldata floor is per byte, so two proofs cost about the same in one transaction as in two
  (one base cost of 21,000 less). The gain is atomicity, which the SDK's single operation and the seed recovery of a
  pending step-1 credit already give ([ARCH-POS-31](../decisions.md#ARCH-POS-31)).
- **The two-transaction path stays everywhere.** Ethereum and most chains keep 2^24; the rules "no assumption about a
  chain" and "one rule on every chain" keep the split path on every chain. A one-transaction path would be an extra
  entry chosen by the SDK from the chain's measured cap (as the PQ registration split chooses by the block limit), with
  its own code and audit surface.
- **The testnet stands for customer chains.** At 32 M the split path would get less real use there.
- **The node change is small and ours.** The Nethermind plugin is this repository's (`pqz-core/nethermind/`): it already
  sets the release spec from its own chainspec engine parameters (`PqzChainSpecEngineParameters.ApplyToReleaseSpec`,
  `PqzReleaseSpec`), so a cap would be one more scheduled parameter there (where Nethermind reads EIP-7825's cap from a
  constant rather than the spec, the plugin overrides the check), plus a chain reset and a txpool size limit that admits
  ≈ 330–500 KB of calldata. The node is not the reason to keep 2^24; the points above are.

Owner ruling 2026-11-29: the SCaaS testnet keeps 2^24. The research spike measures both merged forms (one-transaction
deposit, one-circuit hidden withdraw); a switchable 32 M cap on the testnet is reconsidered on those measurements.

Measured 2026-11-30, per set (§6): the merged hidden withdraw is 15.79 M at the default set `n2304-kmax4096`, under 2^24
by 0.99 M, right at the ≈ 1 M headroom ARCH-POS-31 asks for; 14.80 M at `n2048-kmax1024` (fits); 18.03 M at
`n2560-kmax16384` (over 2^24, under 2^25: two transactions there, step B itself at the edge, 15.89 M). The
one-transaction hidden deposit is 21.43 / 20.86 / 22.17 M: under 2^25 only, at every set. Smaller Ligero presets for `R_NOTE_IN` and
`R_NOTE_OUT` (other smooth `n`, `k`, the same 127.23 bits) give no gain: the best bound is 193,344 B against the preset's
193,362 B for `R_NOTE_IN`, and the preset itself for `R_NOTE_OUT` (the polynomials' ≈ 100 KB at `k = 817` and the
columns trade against each other) [computed bounds, the best proved: runs/2026-11-30-r1-measure.txt; the search was run
at `n2048-kmax1024` only].

## 10. Fit with the repository's rules

| Rule | How the design meets it | Residual |
|---|---|---|
| ARCH-POS-13, never a decryption oracle | nobody holds a `pk_pool` secret; every PQZ ciphertext a wallet or the auditor decrypts is a proven one in state (step-1 credit, step-B credit); KEM delivery records are IND-CCA and the KEM is outside ARCH-POS-13 (its Change of 2026-11-13); a wallet drops a bad record silently and its later spend depends only on its own notes | a wallet that auto-acts on found notes reveals nothing beyond what an IND-CCA KEM allows; the hybrid's anonymity needs the check of §7.3 |
| Never lose ciphertext | sink credits and withdraw credits stay in state like every PQZ credit; delivery records in SSTORE2 (§7.2) | whether the rule covers the KEM-wrapped note opening is an owner question (§15); losing it loses the funds, so this note stores it |
| Explicit parameters | §4.5: named typed entries, typed EIP-712, the proof the one `bytes` | none |
| Every `mtx*` relayable | every entry, fee 0 allowed; the withdraw's relayer fee comes from `w` and is bound by the proof | — |
| The subject signs every valuable write | deposits and ragequit: the UA signs; withdraw: authority is the proof of `nk` | **deviation**, as mode 2B's stealth spends; an owner question |
| EIP-7825 / EIP-8037 | every new proof ≤ ≈ 230 KB ⇒ ≤ ≈ 14.8 M regular; state gas per op: nullifier + leaves + optional delivery record ≈ 0.3–3 M | step B of the hidden withdraw is at the edge; a delivery record adds ≈ 2.66 M state gas to a block's regular + state budget |
| Maximal support (ARCH-POS-18) | the tree hash has a software path (§5); the Ligero verify has none (§6) | precompile chains run it; elsewhere `OFFCHAIN` trust or the owner's ruling |
| One rule on every chain | nothing chain-specific | — |
| Authorisation in contracts | the contract checks proofs, nullifiers, roots, the association tree | — |
| No EIP-7702 | nothing uses it | — |

## 11. Auditor, regulated kinds and association sets

- **Auditor (CTR-PQZ-24).** Step 1 of (a) is an op 1 with `v_a`: on FULL the auditor reads depositor and amount. Step B
  of a hidden withdraw carries `v_a`: the auditor reads recipient and `w`. The link deposit ↔ withdraw stays hidden from
  the auditor unless the withdraw relation also encrypts `label` (8 digits) to the auditor key, proven; the auditor
  then decrypts a proven ciphertext in state, which is CTR-PQZ-24's ordinary flow, not an oracle. The choice "public
  anonymity, auditor transparency" vs "anonymity from the auditor too" belongs in the token property, fixed at creation.
- **Regulated kinds 12 / 13** (`NORMAL_PQZ_REGULATED`, `WRAPPED_PQZ_REGULATED`, flags 5, 6, 7, 9, 10, 21, 22). A frozen
  account cannot send (CTR-AS-05), so it cannot deposit; credits are never refused, so a frozen recipient may still
  receive a withdraw; receiver checks (CTR-AS-07) apply to the withdraw recipient like any credit. `CHAIN_DERIVED`
  (§4.6) is the natural association mode for these kinds: the issuer's own freeze and compliance flags decide admission
  and exclusion. A forced transfer (flag `FORCE`) cannot reach value inside the pool except through ragequit by the
  depositor; whether that is acceptable for kinds 12 / 13 is an owner question.
- **Three-key model (CTR-PQZ-37).** Unaffected for `PRECOMPILE` tokens; an `OFFCHAIN` token's verifier sees statements
  and proofs, which are zero-knowledge, and gains soundness power over the pool (§6).

## 12. Legal context (facts only, no legal advice)

- 2022-08-08: the US Treasury's OFAC added Tornado Cash, including its immutable smart-contract addresses, to the SDN
  list.
- 2024-11-26: in *Van Loon v. Department of the Treasury*, the US Court of Appeals for the Fifth Circuit held that the
  immutable smart contracts are not "property" that can be blocked under IEEPA.
- 2025-03-21: Treasury removed the Tornado Cash sanctions, stating it used its discretion; commentators note the holding
  is narrow and that a new designation was not ruled out by Treasury.
- 2025-08-06: a jury in the Southern District of New York convicted Tornado Cash co-founder Roman Storm on one count of
  conspiracy to operate an unlicensed money transmitting business and did not reach verdicts on the money-laundering and
  sanctions counts.
- Privacy Pools is the published design that answers this context with association sets and ragequit; this note keeps
  that structure and, per the owner, depends on no outside group by default.

Rules differ by jurisdiction and change; an operator or issuer needs its own counsel.

## 13. Comparison

| Direction | Amount source | Reveals (deposit / withdraw) | Proof system | Proof size | Regular gas | Fit with rules |
|---|---|---|---|---|---|---|
| 1, mode 2B | PQZ balance, hidden | sender, time / the stealth account spends publicly | PQZL `R_TX` | 46,670 B [measured, `n2304-kmax4096`] | op 1 + ≈ 0.55 M [cited estimate] | spend by proof alone; no new relation |
| 1, stealth note naming the leaf | any (as the deposit) | payer / the spent leaf | `pqzh` new relation | ≈ 151 KB [estimate] | ≈ 9.7 M [estimate] | delivery record in state; weak privacy (§7.4) |
| 1 inside 3 | as the deposit grade | payer / recipient of the withdraw | `pqzh` | as the withdraw | as the withdraw + ≈ 2.66 M state gas per delivery | as 3 |
| 3 (c) | public, fixed denominations | depositor, amount / recipient, amount, fee | `pqzh` withdraw | 186,968 B (`ALL`), 201,800 B (+ASP) at `n2304-kmax4096` [measured] (§6 per set) | deposit ≈ 5.5 M (the insert [measured]); withdraw 12.02 / 12.97 M [computed] | needs the hash study (§5, proposed 2026-11-30, review pending), the precompile op |
| 3 (c′) | PQZ balance via burn, public denomination | depositor UA, amount / as (c) | PQZL burn + `pqzh` withdraw | 45,857 B burn [measured] + ≈ 190 KB | deposit ≈ 6.85 M + insert [measured + estimate]; withdraw as (c) | burn into the sink is a new entry, no new crypto |
| 3 (a) | PQZ balance, hidden | depositor UA / recipient (UA), `w` public or hidden | PQZL op 1 + `pqzh` `R_NOTE_IN`; withdraw `pqzh` (+ `R_NOTE_OUT`, or merged) | PQZL op 1 + 202,920 B; hidden withdraw merged 227,176 B, at `n2304-kmax4096` [measured] (§6 per set) | deposit 9.17 M + 13.23 M; hidden withdraw 15.79 M merged (edge), or 11.98 M + 14.24 M [measured + computed] | full set; every step fits 2^24 at the three PQZH sets as two transactions; the merged withdraw fits at `n2048`, is at the edge at `n2304`, does not fit at `n2560` |
| 3 (b) | PQZ ciphertext notes | — | `pqzl` membership | ≈ 0.7 MB+ [estimate] | over 2^24 | does not fit |

## 14. Recommended minimal first step

A research spike, no product code:

1. **The hash**: pick an algebraic hash over `F_q` (width, rate, S-box `x^3`, round numbers) with a written
   cryptanalysis margin, and an external-review request for it; measure its Solidity cost per permutation.
2. **One measured relation**: the public-amount withdraw of §6 (depth 32, `ALL`, change note, context word) in the
   `pqzh` crate under `scripts/capped`: proof bytes, prove native and wasm32, verify p99 including adversarial inputs.
   That replaces every Ligero estimate of this note with a measured anchor. **Done for bytes and gas on 2026-11-30**
   (all the relations of §6 and §9, at the three PQZH sets, in the spike crate); times not measured (owner: no timing).
3. Then, if the owner wants to continue: a spec for the token property with grade (c) and (c′) first (fixed
   denominations, `ALL` by default, ragequit, stealth delivery into the pool, no hidden amounts), and grade (a) as a
   second phase once `R_NOTE_IN` is measured.

## 15. Open questions for the owner

**Answered 2026-11-29:** the owner's answers to every question below are recorded in
[ARCH-POS-31](../decisions.md#ARCH-POS-31); the questions stay as asked.

1. **Hash**: accept a new algebraic hash over `F_q` (with a cryptanalysis study and review), or an SIS hash with a
   precompile op and no software path (§5)?
2. **Order**: public denominations (c / c′) first and hidden amounts (a) later, or hidden amounts from the start?
3. **Denominations**: which fixed values per token (a token-creation parameter), and are variable public amounts
   (0xbow style) wanted at all given §9.3?
4. **Spend authority**: is authority by a zero-knowledge proof of `nk` alone (no UA signature on a withdraw) acceptable
   for this token property, as for mode 2B's stealth accounts?
5. **Pool sink**: a token-held PQZ account with a seeded key and no `R_REG` (§8) — acceptable as a new state element of
   tokens with the property?
6. **Delivery records**: does never-lose-ciphertext cover the KEM-wrapped note opening (≈ 2.66 M state gas per
   payment, §7.2)? And do payments reuse the CTR-UA-32 KEM key, or does a UA get a separate payment KEM key version?
7. **Auditor**: on FULL / OPTIONAL tokens, may the auditor learn the deposit ↔ withdraw link (`label` encrypted to it),
   or only amounts and endpoints (§11)?
8. **Regulated kinds 12 / 13**: allowed to enable the property? If so, `CHAIN_DERIVED` by default for them, and how
   does `FORCE` interact with value inside the pool?
9. **Association exclusion**: who may exclude a label after the fact (the issuer under which governance bit), and may a
   frozen depositor ragequit to itself?
10. **Tree**: depth 32 or less, and the root window (0xbow keeps 30 roots).
11. **Chains without the PQZ precompile**: pool tokens only in `PRECOMPILE` mode, or `OFFCHAIN` with the verifier's
    soundness trust (§6)? (ARCH-POS-18 asks for the owner's word if a kind cannot run.)
12. **Step B at the edge of 2^24** (§9.1): accept a measurement-first stance, or plan the hidden withdraw as two
    transactions from the start?

## 16. Sources

- Buterin, Illum, Nadler, Schär, Soleimani, *Blockchain Privacy and Regulatory Compliance: Towards a Practical
  Equilibrium*, 2023 (SSRN 4563364; Blockchain: Research and Applications, 2024).
- 0xbow, `github.com/0xbow-io/privacy-pools-core` (contracts and circuits READMEs, `withdraw.circom`, `commitment.circom`,
  read 2026-11-28); launch reported by The Block, 2025-03-31.
- US Treasury press release sb0057 (2025-03-21), `home.treasury.gov/news/press-releases/sb0057`; *Van Loon v.
  Department of the Treasury* (5th Cir., 2024-11-26); reports of the Storm verdict (2025-08-06).
- Mikić, Srbakoski, Praška, *Post-Quantum Stealth Address Protocols*, ePrint 2025/112.
- Grubbs, Maram, Paterson, *Anonymous, Robust Post-Quantum Public Key Encryption*, Eurocrypt 2022.
- Ames, Hazay, Ishai, Venkitasubramaniam, *Ligero*, ePrint 2022/1608.
- Repository: `docs/contracts/pq-zero-knowledge.md` (§4.4, §7.12, §9.3), `docs/contracts/accounts.md` (CTR-UA-32),
  `docs/contracts/asset-suite.md` (CTR-AS-05, -07, -16), `docs/decisions.md` (ARCH-POS-13, ARCH-POS-18), research notes
  `pqz-anonymity.md`, `pqzh-ligero.md`, `pqz-pack.md`, `pqz-proof-alternatives.md`, `pqz-general-purpose.md`,
  `pqchat-unlinkability.md`.
