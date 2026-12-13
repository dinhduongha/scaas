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
times were not measured (owner: no timing). **Review fix round (2026-11-30)**: after the Fable review of the spike
(areas F, A, E), the relations were fixed and measured again (`runs/2026-11-30-fix-measure.txt`); the figures below are
that round's, the design changes it made are in §4 (marked "review"), and what a contract must supply from its state
is §4.7. All the code is research code, UNAUDITED.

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
   a permutation because `3 ∤ q − 1`) costs 585 circuit slots per permutation and **138,147 gas per permutation, 5.48–5.55
   M per depth-32 insert** in Solidity at the default set [measured, review fix round; the estimate was 35–60 k], with
   parameters proposed in 2026-11-30-pqz-pool-hash.md (`R_F = 10`, an MDS external layer, the default; Poseidon2's
   matrix with `R_F = 14` the option: 89,490 gas, 3.93–3.99 M), its external review still pending.
2. **The withdraw proof is `pqzh` (Ligero over `F_q`); `pqzl` does not fit.** A public-amount withdraw with a depth-32
   tree is, at the default set `n2304-kmax4096`, **186,264 B (38 rows) of proven-regime Ligero, 11.97 M regular gas**,
   its two sides balanced (the insert's execution above the calldata floor by 516 gas); with an association-set proof
   201,960 B (59 rows), 12.98 M [measured bytes, computed gas, review fix round; `n2048-kmax1024`: 171,702 B / 11.63 M
   (the insert binds) and 191,208 B / 12.29 M; `n2560-kmax16384`: 196,860 B / 12.65 M (the floor binds) and 220,086 B /
   14.14 M (§6); the estimates were ≈ 190 KB / 12.2 M and ≈ 228 KB / 14.7 M]. Both fit the 2^24 cap at every PQZH set,
   at the precompile price assumed ([estimate] until the calibration, §6). The same
   membership in LNP22 (`pqzl`) needs ≈ 0.7 MB or more of proof [estimate, §6], over `MAX_PROOF` 98,304 B.
3. **Direction 1 and direction 3 are one note format.** A stealth payment is a note owned by the recipient's hash
   address `a_R = H(nk_R)`, delivered by the hybrid KEM (ML-KEM-1024 + X25519, CTR-UA-0032 scheme 1) and inserted in the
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
     so the PQZ ciphertext itself is the bridge object. Step 2 (`R_NOTE_IN`) is 207,848 B (67 rows), 13.55 M regular gas
     at the default set `n2304-kmax4096` (`n2048-kmax1024` 192,148 B / 12.54 M, `n2560-kmax16384` 236,984 B / 15.41 M)
     [measured bytes, computed gas, review fix round], so each step fits 2^24; the two steps in one transaction are
     21.52 M (20.98 / 22.27 M) [computed], over 2^24; one combined proof does not fit either (every PQZH debit form is
     over 2^24 at `n2304-kmax4096` [measured]).
   - (b) **Notes that carry a PQZ ciphertext, proved by `pqzl` alone**, work only without membership (that is mode 2B);
     a pool over ciphertext notes in `pqzl` is infeasible (point 2).
5. **Hidden variable amounts keep the whole anonymity set**; public variable amounts partition it, fixed denominations
   restore it per denomination. What stays visible in every grade: the depositor UA, the withdraw recipient, timing,
   counts, and the public fee.
6. **Rules.** ARCH-POS-0013 holds if the pool sink has no secret and every decrypted ciphertext is a proven one in state;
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
| Hybrid KEM | ML-KEM-1024 + X25519 (X-Wing-style combiner), `kemPk` 1,601 B, ciphertext 1,600 B, secret 32 B | accounts.md CTR-UA-0032 |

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
  note for someone else cannot spend it or see it spent), in the domain of the pool's constant with the leaf index
  added (review F-1, E-4: two notes with one `ρ` at two indices, or one note's `(nk, ρ)` in two pools, never share a
  nullifier; a wallet still refuses a delivered note whose `ρ` equals one it holds). In the ragequit option `Creator`
  (§4.4) the nullifier is `H("nf" ‖ ρ)` in the same domain, so its creator, who chose `ρ`, can compute it and sees
  when the note is spent.
- Self-deposits need no note ciphertext: `nk` and `ρ` derive from the holder's seed and a counter, as the sender memo of
  CTR-PQZ-0023 derives its key stream, so the wallet recovers them from the seed and the chain. Notes for others travel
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
  and the same owner (the default ragequit mode `Lineage`, §4.4; a new owner only in the option `Creator`); the contract stores `nf` (one new slot, 97,920 state gas) and inserts `cm′` (a zero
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
UA's ML-DSA signature plus the opening proof; the UA must be a PQ signing UA (CTR-PQZ-0012, owner 2026-11-30).

**Two values, a token-creation option** (owner 2026-11-30, ARCH-POS-0031 Change; review E-3), built and measured in the
spike (`rel::Mode`, `rel::Ragequit`; §6):

- **`Lineage`, the default.** A withdraw's change note keeps the spender as its owner (no transfer of a note to another
  owner inside the pool; the relation uses the spender's address for the change note: no row), so every note stays in
  its owner's line. The depositor ragequits its own note with its UA signature and the note's opening with `nk`, and
  publishes the note's nullifier `H(nk ‖ ρ)` (with the pool and the index); a later withdraw of it is refused by the
  nullifier set, and a ragequit after a withdraw likewise. Public: the pool's constant, the depositor UA, the leaf index
  and the stored leaf (leaves are in state, §4.2, so no membership path), the depositor's deposit label, the nullifier,
  the payout (a public amount, or its PQZ encryption to the depositor UA's key and the auditor key), the context word.
  7 permutations: 7 rows / 165,064 B / 10.81 M with a public payout, 70 rows / 14.86 M hidden, at the default set.
- **`Creator`, the option.** The depositor may also ragequit a note it created for another owner (a stealth payment,
  §7), with its signature and the note's opening, without the owner's `nk`. The mandatory condition: a ragequit and a
  withdraw of one note publish the same nullifier, so only the first is paid; so the nullifier is `H(ρ)` (with the pool
  and the index), from the per-note secret its creator chose and delivered to the owner. Spend authority on a withdraw
  stays the proof of `nk`. The change note's owner is free. 5 permutations: 10.75 M public, 14.91 M hidden.

Both are tested both ways (ragequit then withdraw, withdraw then ragequit, one nullifier set: the second refused).

**Limits, open for the owner:** (1) under `Creator`, a note its owner passed on again (a second hop: the payee's own
payment or change note to a new owner) is not ragequittable by the original depositor, who did not create it and knows
no `ρ` of it; (2) under `Lineage`, a stealth deposit (a note created at deposit for another owner, §7.2) has no
ragequit at all: its depositor does not know the owner's `nk`, and its owner is not the depositor UA; (3) under
`Creator`, the creator can compute the nullifier and so sees when its payee spends (the spend's recipient and time).

### 4.5 Entry points (explicit parameters)

One entry per operation, named typed fields, typed EIP-712, the proof the one `bytes`; working names only:

- `mtxPoolDeposit…` — per value source (§9).
- `mtxPoolWithdraw(PoolWithdraw w, bytes proof)` with `PoolWithdraw {bytes32 chainUid; address token; bytes32 root;
  bytes32 aspRoot; bytes32 nullifier; bytes32 changeLeaf; bytes32 recipient; uint64 amount; address relayer; uint64 fee;
  uint64 validUntilBlock}`; the circuit's context word is the EIP-712 digest of `w`.
- `mtxPoolRagequit(PoolRagequit r, bytes proof, bytes authSig)`, `authSig` by the depositor UA, a PQ signing UA
  (CTR-PQZ-0012); the deposits likewise. The withdraw carries no UA signature and pays any UA or address.
- Digests are not `bytes32` (review E-7): a digest is 8 elements of 42–50 bits (336–400 bits), so the spec gives it a
  two-word type with one canonical packing (each element `< q`, unused bits zero, refused otherwise) and keys the
  nullifier set by that packing; the hidden withdraw has its own typed entry (its amount is not a `uint64`).
- Every state-changing entry is relayable with a fee of 0 too. The withdraw has no subject signature: its authority is
  knowledge of `nk` proven in zero knowledge (§10).

### 4.6 Association sets (owner constraint: no dependency on an outside group)

| Mode | Set a withdraw proves membership in | Who maintains it | Default |
|---|---|---|---|
| `ALL` | every deposit (no second proof; the pool tree itself) | nobody | **on, the default** |
| `CHAIN_DERIVED` | deposits whose `label` the contract itself admitted and has not excluded | the contract, from the token's own rules: a deposit from an account frozen (CTR-AS-0005) or failing `hasFlags(required, denied)` in the token's `ComplianceRegistry` (CTR-AS-0007, CTR-AS-0016) is not admitted; a later freeze or denial lets the issuer exclude that account's labels (one governance call, a non-zero `ref` as freezes carry) | off |
| `NAMED_ASP` | a third-party root | an ASP UA the token's admin or governance names | off |

`CHAIN_DERIVED` is the issuer's own policy, not an outside party. The association tree is a second tree of labels
(admission inserts, exclusion zeroes a leaf: one path update, ≈ D hashes on chain). The withdraw proves `label` in it
under `aspRoot` (+33 hashes in the circuit). Ragequit (§4.4) stays open in every mode, so an excluded deposit can always
leave, publicly.

Review E-1, E-2 (built in the spike):

- **The label is the contract's.** It derives the label from its deposit counter (`H("label" ‖ n)` in the pool's
  domain: unique, never `0^8` but with negligible probability) and supplies it to `R_NOTE_IN` and to a public deposit's
  leaf; the association leaf is `H("asp" ‖ label)`, not the raw label, so the empty and the excluded value `0^8` is no
  label's leaf (a note with label `0^8` proved membership at any empty or excluded slot before; tested now).
- **The association root window has an exclusion epoch.** The contract accepts the last 30 association roots, and an
  exclusion restarts the window from its own root, voiding every root before it: a proof against an earlier root
  still verifies (no relation can stop it; tested), and the window refuses it. In-flight withdraws are retried; only
  governance causes it. A window of one root would let one cheap deposit per block void every pending withdraw.
- An exclusion is visible before it lands and a withdraw needs no UA, so an excluded holder can exit first: the issuer
  needs a private submission path for exclusions (a spec item).

### 4.7 What the contract supplies from its state (spec inputs)

The relations are sound only for the statement they are given (review E-6); a future entry point takes none of the
following from calldata. One row per public input, its source, and the test the spec must carry:

| Relation | Public input | Source (state) | Spec test |
|---|---|---|---|
| every pool relation | the pool's constant `π` | derived once at the pool's creation from `chainUid` and the token | a proof for another pool refused |
| every pool relation | the context word | the contract's EIP-712 digest of the typed fields (recipient, amount, relayer, fee, chain, token, pool), bound by the transcript (no circuit row) | any field changed after proving refused |
| withdraw | `root`, `aspRoot` | the pool's root window (30), the association window with its exclusion epoch | a root outside the window refused |
| withdraw | `nf` | checked against and added to the nullifier set (shared with ragequit) | the same note twice refused |
| `R_NOTE_IN` | `(pk_pool, u, v_t)` | the sink's seeded key and the step-1 credit by `entryRef` (consumed once) | a ciphertext to another key refused |
| `R_NOTE_IN` | `label` | the contract's counter (§4.6) | |
| `R_NOTE_OUT`, merged withdraw | `pk_R`, `pk_a` | the recipient UA's registered PQZ key and version, the token's auditor key | another key refused |
| `R_NOTE_OUT` | `c_w` | step A's record with its recipient and a consumed flag | step B twice, or to another recipient, refused |
| ragequit | the leaf, its index, the label, the depositor UA | the stored leaf; label → depositor UA (the signer, a PQ signing UA) | another depositor's label refused |

Further spec items from the review: words `≥ q` refused at every entry (F-x, A-3; the Solidity hash refuses them now);
one op per circuit with a fixed statement layout, the pool's own transcript label and `proofSystemId` (F-4); the
tree's harness gaps (A-9: a full tree at index 2^32 must be refused, `root()` before the first insert must return the
empty root and the empty root be in the window, a public deposit whose leaf the contract hashes costs ≈ 4 more
permutations, ≈ 0.55 M, not measured); the withdraw's `(r, e1, e2)`, `ρ_w`, `ρ′` derived from the seed, so that a
wallet recovers a hidden withdraw's `w` from the stored ciphertext and its change from `w` (E-5; tested for the merged
form), and in the two-step form step A stores a seed-keyed memo of `w` (8 bytes, checked by the wallet against `c_w`)
so that a wallet stopped between the steps recovers it; step A refuses a recipient without a PQZ key and records the
key version step B must use (E-5); the 30-root window counts pool operations, not time, so the SDK proves against the
newest root and retries, and the supported throughput is 30 / (prove + relay time) once timing is measured (E-8).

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
| Algebraic hash over `F_q` (Poseidon2-type, width 16, rate 8, capacity 8 = 336 bits, S-box `x^3`) | 192 S-boxes ⇒ 576 slots per permutation (input, square, cube; linear layers free) [computed, used in the measured relations of §6] | quadratic relations, which LaZer's tbox front end lacks (`pqz-anonymity.md` §5) | 138,147 gas per permutation ⇒ 5.48–5.55 M per insert at the default set [measured, review fix round; estimate was 35–60 k / 1.1–1.9 M]; the Poseidon2-matrix variant 89,490 ⇒ 3.93–3.99 M | **no published parameters for this field**: proposed in [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) (`R_F = 10`, an MDS external layer, the default; the variant `R_F = 14`); external review pending |

Digests of 8 elements of 42 bits (336 bits) give ≥ 128-bit collision resistance classically and ≈ 2^112 under the
generic quantum bound (BHT, `2^(n/3)`), the margin hash-based PQ schemes accept [estimate]. The algebraic hash is the
only row that meets the maximal-support rule (a software path that fits) and keeps the proof small; its risk is new
cryptanalysis, which a research round must close before any spec.

## 6. Proof systems for the withdraw

Ligero proofs were measured on 2026-11-30 at every set with PQZH, each at its own `pqzh` preset, and measured again in
the review fix round on the final relations (`pqz-core/research/pool-spike/runs/2026-11-30-fix-measure.txt`; the
earlier R1 / R3 runs stay as the record), the hash of §5 at that set's field (rounds (10, 35) / (10, 38) / (10, 32):
585 / 594 / 576 slots per permutation). Gas = max(15,000 + 16·calldata + precompile + execution, 15,000 + 64·calldata);
**precompile 3,322,000, the `R_REG` PQZH calibrated row, assumed for every pool op at every set: an [estimate] for these
circuits until the calibration** (review A-1, below); execution = the set's measured first depth-32 insert + 0.1 M where a
leaf is inserted (0.2 M for step B and a hidden ragequit payout, 0.1 M for a public one) [measured + estimate];
calldata = proof + the typed fields (15 words on a withdraw; an ML-DSA-65 `authSig` on `R_NOTE_IN` and ragequit; the
output ciphertext on step B, the merged withdraw and a hidden ragequit) [estimate]. Rows and proof bytes [measured,
proved and verified, fixed prover seed]; gas [computed]; "fits" = within 2^24 with ≈ 1 M headroom (ARCH-POS-0031). Prove
and verify times not measured. `n2816-kmax65536` has no PQZH, so no pool proof runs there. The relations as built:
the nullifier binds the leaf index and the pool's constant (no row: §5's capacity), the association leaf is
`H(label)` (+1 permutation), the context word is bound by the transcript (no row), the encryption's `r` and `e1` are
big groups in the crate's `beta` / `ones` forms (A-1; layout L1, every layout below under "Layouts"), and the default ragequit mode `Lineage` (§4.4) constrains the
change note's owner (no row).

**`n2304-kmax4096`, the default set** (preset B: n 45,752, k 952, t 120, 127.40 bits; insert 5,545,492):

| Relation | Permutations | Rows | Proof | Regular gas | Fits | Tolerance (floor − standard) |
|---|---|---|---|---|---|---|
| (a) **Withdraw, depth 32, `ALL`, public amount** | 43 | 38 | **186,264 B** | **11.97 M** | yes | −516 (the standard side binds, by 516 gas) |
| (b) Withdraw + association tree | 76 | 59 | 201,960 B | 12.98 M | yes | 752,892 |
| (a′) Hidden withdraw step A (`c_w`) | 45 | 38 | 186,808 B | 12.01 M | yes | 25,596 |
| (c) `R_NOTE_IN` (hidden deposit step 2) | 4 | 67 | 207,848 B | 13.55 M | yes | 1,180,524 |
| (d) `R_NOTE_OUT` (hidden withdraw step B) | 2 | 67 | 207,464 B | 14.50 M | yes | 7,342,704 |
| (e) Merged hidden withdraw (A + B, one circuit) | 43 | 100 | 230,584 B | **16.00 M** | **edge**: 0.77 M under 2^24 | 3,023,868 |
| (g) Ragequit, public payout (`Lineage`) | 7 | 7 | 165,064 B | 10.81 M | yes | 4,675,456 |
| (g) Ragequit, hidden payout (`Lineage`) | 7 | 70 | 209,688 B | 14.86 M | yes | 7,614,432 |
| (a) in the option `Creator` | 42 | 35 | 184,008 B | 11.94 M | yes | −108,804 |
| (e) in the option `Creator` | 42 | 97 | 228,744 B | 15.89 M | edge: 0.89 M under | 2,935,548 |
| (g) Ragequit, public / hidden (`Creator`) | 5 | 7 / 70 | 164,136 / 210,360 B | 10.75 / 14.91 M | yes | |
| (e) Merged deposit (op 1 + `R_NOTE_IN`, one transaction) | — | — | 70,020 B + 207,848 B | 21.52 M [computed] | no | |

**`n2560-kmax16384`** (n 32,756, k 817, t 122, 127.55 bits; insert 5,653,468):

| Relation | Permutations | Rows | Proof | Regular gas | Fits | Tolerance |
|---|---|---|---|---|---|---|
| (a) Withdraw, depth 32, `ALL`, public amount | 43 | 44 | 196,860 B | 12.65 M | yes | 400,116 (the floor binds) |
| (b) Withdraw + association tree | 76 | 71 | 220,086 B | 14.14 M | yes | 1,514,964 |
| (a′) Hidden withdraw step A | 45 | 44 | 197,604 B | 12.70 M | yes | 435,828 |
| (c) `R_NOTE_IN` | 4 | 90 | 236,984 B | 15.41 M | yes | 2,471,076 |
| (d) `R_NOTE_OUT` | 2 | 87 | 233,782 B | 16.32 M | **edge**: 0.46 M under 2^24 | 8,704,272 |
| (e) Merged hidden withdraw | 43 | 126 | 267,344 B | 18.49 M | **no** | |
| (g) Ragequit, public / hidden (`Lineage`) | 7 | 7 / 90 | 165,649 / 235,300 B | 10.85 / 16.63 M | yes / edge (0.14 M under) | |
| (e) Merged deposit | — | — | 75,780 B + 236,984 B | 22.27 M [computed] | no | |

**`n2048-kmax1024`** (n 32,756, k 817, t 121, 127.23 bits; insert 5,437,540; re-measured on the shared harness, A-5):

| Relation | Permutations | Rows | Proof | Regular gas | Fits | Tolerance |
|---|---|---|---|---|---|---|
| (a) Withdraw, depth 32, `ALL`, public amount | 43 | 41 | 171,702 B | 11.63 M | yes | −591,540 (the insert binds) |
| (b) Withdraw + association tree | 76 | 68 | 191,208 B | 12.29 M | yes | 344,748 |
| (a′) Hidden withdraw step A | 45 | 44 | 173,368 B | 11.66 M | yes | −511,572 |
| (c) `R_NOTE_IN` | 4 | 70 | 192,148 B | 12.54 M | yes | 534,876 |
| (d) `R_NOTE_OUT` | 2 | 67 | 190,002 B | 13.25 M | yes | 6,406,224 |
| (e) Merged hidden withdraw | 43 | 103 | 215,480 B | 14.91 M | yes | 2,308,524 |
| (g) Ragequit, public / hidden (`Lineage`) | 7 | 7 / 70 | 147,146 / 192,116 B | 9.66 / 13.61 M | yes | |
| (e) Merged deposit | — | — | 64,036 B + 192,148 B | 20.98 M [computed] | no | |

**The Poseidon2-matrix variant at the default set** (hash note §4.5; insert 3,988,468): (a) 47 rows, 192,520 B,
12.37 M; (b) 77 rows, 213,490 B, 13.71 M; (c) 70 rows, 13.68 M; (d) 67 rows, 14.52 M; (e) 109 rows, 237,768 B,
16.46 M (edge: 0.31 M under 2^24); ragequit public 10.89 M [measured bytes, computed gas]. The variant's cheaper insert
helps only the standard side, and its 64 more S-boxes per permutation add rows where the floor binds: it is dearer for
every withdraw here.

**Which side binds** (review A-2): the public withdraw (a) is bound by the insert's execution at `n2048-kmax1024`
(by 0.59 M), balanced at the default set (the standard side above the floor by 516 gas), and floor-bound at
`n2560-kmax16384`; every larger proof is floor-bound at every set. So a free insert (a hash precompile, hash note §6)
lowers (a) by ≈ 0.59 M at `n2048-kmax1024` and by ≈ nothing at the other two sets.

**The verifier's dense work and the calibration** (review A-1, owner 2026-11-30: optimise first, then calibrate).
The linear test of Ligero costs the verifier, per opened column, one inner product of `ℓ` values per row that has its
own combination vector ("own rows"), `t · own · ℓ` products in all; rows in the crate's shared `beta` (a range in every
column) and `ones` (a norm over a row) forms cost one product each. The builder now keeps the encryption's short vectors
`r`, `e1` as big groups in those forms, as the crate's `R_REG` / `R_TX` builders do. At the default set (own rows;
`t · own · ℓ`; ratio to the crate's `R_REG`, whose row is the price assumed) [computed from the built circuits,
`fix-measure.txt`]:

| Circuit | Own rows | `t · own · ℓ` | / `R_REG` |
|---|---|---|---|
| crate `R_REG` / `R_TX` | 8 / 16 | 797,760 / 1,595,520 | 1 / 2 |
| (a) public withdraw | 27 | 2,692,440 | 3.38 |
| (b) + association tree | 41 | 4,088,520 | 5.12 |
| (c) `R_NOTE_IN`, (d) `R_NOTE_OUT` | 12 | 1,196,640 | 1.50 |
| (e) merged hidden withdraw | 35 | 3,490,200 | 4.38 (10.5 at the reviewed tree [cited, the review]) |
| (g) ragequit public / hidden | 5 / 14 | 498,600 / 1,396,080 | 0.62 / 1.75 |

The hash rows stay as they are: a cube's input and output rows carry the round's linear layer, a cross-column form
(the crate has no hash). The big groups cost padding: 2,304 values fill 3 × 831 columns per row type, so (c), (d) and
(e) gained 5–6 rows (≈ +3.8 KB, ≈ +0.24 M where the floor binds: (e) 15.79 M at the reviewed tree, 16.00 M now, 0.77 M
under 2^24, below the ≈ 1 M headroom; 0.99 M was the historical estimate, and the margin is an open owner question,
owner 2026-12-07). The trade pays only if the calibrated price of these
circuits rises above their tolerance; which way it goes is the calibration's question. The price stays [estimate] until
then; the column "tolerance" says how far it may rise before the standard side binds, and `fix-measure.txt` prints the
price up to which each row still fits with the headroom ((a) 7.13 M, (b) 6.88 M, (c) 6.73 M, (d) 11.94 M at the
default set; (e) has none: its floor is already within 1 M of 2^24). **The calibration runner** is
`pool-spike/src/bin/pool_calib.rs`: `lig::verify` per relation and the crate's `R_REG` verify in one process, p50 / p99,
price = 3,322,000 × the p99 ratio; written and checked untimed (`--dry`), **not run**: one run on a quiet host, when the
controller schedules it.

**Layouts, measured side by side** (ARCH-POS-0031 Change 2026-11-30: every layout measured, the calibration picks one).
The layout of the encryption's `r` and `e1` (N values each, the only big groups of the pool's circuits) is a build
option of the one builder (`pool-spike/src/cs.rs` `Layout`; no copy of the relations): **L0** every value, square and
range bit in the shared sparse row groups (the spike's first layout); **L1** big groups in the crate's `beta` / `ones`
forms at the preset's `ℓ` (the table above; the last rows padded, N being no multiple of `ℓ`); **L2** L1 at the largest
`ℓ` up to the preset's that divides N: 512 / 768 / 640 at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384`. The
preset fixes `n`, `k`, `t`; `ℓ = k − t − 1` is the crate's choice, the most columns zero knowledge allows, and any
smaller `ℓ` keeps the query term (soundness 127.23 / 127.40 / 127.55 bits in every layout, L2 included [computed]); a
larger `ℓ` dividing N would need another preset and is not measured. **L3** (the one extra the numbers suggest) big groups
of `⌊N / ℓ⌋` full rows at the preset's `ℓ`, the `N mod ℓ` remaining values sparse, one norm over both: no padding at the
preset. Every layout passes the same test set at every set (35 tests, 23 mutant records killed, 12 runs; new: the norm
over a group's last values and its mutant `DropRest`). Figures [measured rows and bytes, one proof per row (bytes vary by
≈ 1 KB with the opened columns; equal rows have an equal bound); gas computed at the `R_REG` price, an estimate;
`pool-spike/runs/2026-11-30-layouts.txt`]. Layouts that build the same circuit are merged into one row; the last
column is the precompile price up to which the row keeps 1 M headroom, or, where the floor alone is within 1 M of 2^24,
the price up to which the floor binds (the headroom stays 2^24 − floor up to it).

`n2304-kmax4096`, the default set (`R_REG` / `R_TX` 797,760 / 1,595,520 products):

| Relation | Layout | Rows | Own rows | `t·own·ℓ` | / `R_REG` | / `R_TX` | Proof | Floor | Standard [estimate] | Binds | Headroom | Precompile price for 1 M headroom |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| (a) public withdraw | L0 = L1 = L3 | 38 | 27 | 2,692,440 | 3.38 | 1.69 | 186,264 B | 11.97 M | 11.97 M | standard | 4.81 M | 7.13 M |
| (a) public withdraw | L2 | 38 | 27 | 2,488,320 | 3.12 | 1.56 | 188,576 B | 12.12 M | 12.01 M | floor | 4.66 M | 7.09 M |
| (b) + association tree | L0 = L1 = L3 | 59 | 41 | 4,088,520 | 5.12 | 2.56 | 201,960 B | 12.98 M | 12.22 M | floor | 3.80 M | 6.88 M |
| (b) + association tree | L2 | 65 | 45 | 4,147,200 | 5.20 | 2.60 | 208,368 B | 13.39 M | 12.33 M | floor | 3.39 M | 6.77 M |
| (a′) step A | L0 = L1 = L3 | 38 | 27 | 2,692,440 | 3.38 | 1.69 | 186,808 B | 12.01 M | 11.98 M | floor | 4.77 M | 7.12 M |
| (a′) step A | L2 | 41 | 29 | 2,672,640 | 3.35 | 1.68 | 190,736 B | 12.26 M | 12.04 M | floor | 4.52 M | 7.06 M |
| (c) `R_NOTE_IN` | L0 | 61 | 60 | 5,983,200 | 7.50 | 3.75 | 203,176 B | 13.25 M | 12.29 M | floor | 3.53 M | 6.81 M |
| (c) `R_NOTE_IN` | L1 | 67 | 12 | 1,196,640 | 1.50 | 0.75 | 207,848 B | 13.55 M | 12.37 M | floor | 3.23 M | 6.73 M |
| (c) `R_NOTE_IN` | L2 | 70 | 14 | 1,290,240 | 1.62 | 0.81 | 211,744 B | 13.80 M | 12.43 M | floor | 2.98 M | 6.67 M |
| (c) `R_NOTE_IN` | L3 | 61 | 24 | 2,393,280 | 3.00 | 1.50 | 203,080 B | 13.24 M | 12.29 M | floor | 3.54 M | 6.81 M |
| (d) `R_NOTE_OUT` | L0 | 61 | 60 | 5,983,200 | 7.50 | 3.75 | 202,504 B | 14.18 M | 7.08 M | floor | 2.59 M | 12.02 M |
| (d) `R_NOTE_OUT` | L1 | 67 | 12 | 1,196,640 | 1.50 | 0.75 | 207,464 B | 14.50 M | 7.16 M | floor | 2.28 M | 11.94 M |
| (d) `R_NOTE_OUT` | L2 | 67 | 12 | 1,105,920 | 1.39 | 0.69 | 209,200 B | 14.61 M | 7.19 M | floor | 2.16 M | 11.91 M |
| (d) `R_NOTE_OUT` | L3 | 61 | 24 | 2,393,280 | 3.00 | 1.50 | 202,856 B | 14.21 M | 7.08 M | floor | 2.57 M | 12.01 M |
| (e) merged hidden withdraw | L0 | 95 | 84 | 8,376,480 | 10.50 | 5.25 | 227,944 B | 15.83 M | 12.94 M | floor | 0.94 M | none (floor binds to 6.22 M) |
| (e) merged hidden withdraw | L1 | 100 | 35 | 3,490,200 | 4.38 | 2.19 | 230,584 B | 16.00 M | 12.98 M | floor | 0.77 M | none (floor binds to 6.35 M) |
| (e) merged hidden withdraw | L2 | 100 | 35 | 3,225,600 | 4.04 | 2.02 | 232,800 B | 16.15 M | 13.02 M | floor | 0.63 M | none (floor binds to 6.45 M) |
| (e) merged hidden withdraw | L3 | 95 | 48 | 4,786,560 | 6.00 | 3.00 | 227,112 B | 15.78 M | 12.92 M | floor | 1.00 M | none (floor binds to 6.18 M) |
| (g) ragequit, public | L0 = L1 = L3 | 7 | 5 | 498,600 | 0.62 | 0.31 | 165,064 B | 10.81 M | 6.14 M | floor | 5.97 M | 12.96 M |
| (g) ragequit, public | L2 | 7 | 5 | 460,800 | 0.58 | 0.29 | 165,424 B | 10.83 M | 6.14 M | floor | 5.94 M | 12.96 M |
| (g) ragequit, hidden | L0 | 64 | 62 | 6,182,640 | 7.75 | 3.88 | 205,080 B | 14.57 M | 7.18 M | floor | 2.21 M | 11.92 M |
| (g) ragequit, hidden | L1 | 70 | 14 | 1,396,080 | 1.75 | 0.88 | 209,688 B | 14.86 M | 7.25 M | floor | 1.91 M | 11.85 M |
| (g) ragequit, hidden | L2 | 70 | 14 | 1,290,240 | 1.62 | 0.81 | 211,040 B | 14.95 M | 7.27 M | floor | 1.83 M | 11.83 M |
| (g) ragequit, hidden | L3 | 64 | 26 | 2,592,720 | 3.25 | 1.62 | 205,264 B | 14.58 M | 7.18 M | floor | 2.20 M | 11.92 M |
| (e) in `Creator` | L0 | 92 | 82 | 8,177,040 | 10.25 | 5.12 | 225,752 B | 15.69 M | 12.90 M | floor | 1.08 M | 6.20 M |
| (e) in `Creator` | L1 | 97 | 33 | 3,290,760 | 4.12 | 2.06 | 228,744 B | 15.89 M | 12.95 M | floor | 0.89 M | none (floor binds to 6.26 M) |
| (e) in `Creator` | L2 | 100 | 35 | 3,225,600 | 4.04 | 2.02 | 232,096 B | 16.10 M | 13.00 M | floor | 0.68 M | none (floor binds to 6.42 M) |
| (e) in `Creator` | L3 | 92 | 46 | 4,587,120 | 5.75 | 2.88 | 225,656 B | 15.69 M | 12.90 M | floor | 1.09 M | 6.20 M |

`n2048-kmax1024` (`R_REG` / `R_TX` 672,760 / 1,429,615):

| Relation | Layout | Rows | Own rows | `t·own·ℓ` | / `R_REG` | / `R_TX` | Proof | Floor | Standard [estimate] | Binds | Headroom | Precompile price for 1 M headroom |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| (a) public withdraw | L0 = L1 = L3 | 41 | 29 | 2,438,755 | 3.62 | 1.71 | 171,702 B | 11.04 M | 11.63 M | standard | 5.15 M | 7.47 M |
| (a) public withdraw | L2 | 56 | 39 | 2,416,128 | 3.59 | 1.69 | 187,112 B | 12.03 M | 11.88 M | floor | 4.75 M | 7.22 M |
| (b) + association tree | L0 = L1 = L3 | 68 | 47 | 3,952,465 | 5.88 | 2.76 | 191,208 B | 12.29 M | 11.94 M | floor | 4.49 M | 7.16 M |
| (b) + association tree | L2 | 93 | 64 | 3,964,928 | 5.89 | 2.77 | 212,726 B | 13.66 M | 12.29 M | floor | 3.11 M | 6.81 M |
| (a′) step A | L0 = L1 = L3 | 44 | 31 | 2,606,945 | 3.88 | 1.82 | 173,368 B | 11.15 M | 11.66 M | standard | 5.12 M | 7.44 M |
| (a′) step A | L2 | 56 | 39 | 2,416,128 | 3.59 | 1.69 | 186,856 B | 12.01 M | 11.87 M | floor | 4.77 M | 7.23 M |
| (c) `R_NOTE_IN` | L0 | 67 | 65 | 5,466,175 | 8.12 | 3.82 | 190,578 B | 12.44 M | 11.98 M | floor | 4.34 M | 7.12 M |
| (c) `R_NOTE_IN` | L1 | 70 | 14 | 1,177,330 | 1.75 | 0.82 | 192,148 B | 12.54 M | 12.01 M | floor | 4.24 M | 7.09 M |
| (c) `R_NOTE_IN` | L2 | 90 | 16 | 991,232 | 1.47 | 0.69 | 211,252 B | 13.76 M | 12.31 M | floor | 3.01 M | 6.79 M |
| (c) `R_NOTE_IN` | L3 | 67 | 29 | 2,438,755 | 3.62 | 1.71 | 189,970 B | 12.40 M | 11.97 M | floor | 4.38 M | 7.13 M |
| (d) `R_NOTE_OUT` | L0 | 64 | 63 | 5,297,985 | 7.88 | 3.71 | 187,984 B | 13.12 M | 6.81 M | floor | 3.65 M | 12.29 M |
| (d) `R_NOTE_OUT` | L1 | 67 | 12 | 1,009,140 | 1.50 | 0.71 | 190,002 B | 13.25 M | 6.85 M | floor | 3.52 M | 12.25 M |
| (d) `R_NOTE_OUT` | L2 | 87 | 14 | 867,328 | 1.29 | 0.61 | 209,362 B | 14.49 M | 7.16 M | floor | 2.29 M | 11.94 M |
| (d) `R_NOTE_OUT` | L3 | 64 | 27 | 2,270,565 | 3.38 | 1.59 | 187,600 B | 13.10 M | 6.81 M | floor | 3.68 M | 12.29 M |
| (e) merged hidden withdraw | L0 | 100 | 88 | 7,400,360 | 11.00 | 5.18 | 214,024 B | 14.81 M | 12.57 M | floor | 1.96 M | 6.53 M |
| (e) merged hidden withdraw | L1 | 103 | 37 | 3,111,515 | 4.62 | 2.18 | 215,480 B | 14.91 M | 12.60 M | floor | 1.87 M | 6.50 M |
| (e) merged hidden withdraw | L2 | 139 | 50 | 3,097,600 | 4.60 | 2.17 | 246,922 B | 16.92 M | 13.10 M | floor | -0.14 M | none (floor binds to 7.14 M) |
| (e) merged hidden withdraw | L3 | 100 | 52 | 4,372,940 | 6.50 | 3.06 | 214,408 B | 14.84 M | 12.58 M | floor | 1.94 M | 6.52 M |
| (g) ragequit, public | L0 = L1 = L3 | 7 | 5 | 420,475 | 0.62 | 0.29 | 147,146 B | 9.66 M | 5.85 M | floor | 7.11 M | 13.25 M |
| (g) ragequit, public | L2 | 10 | 7 | 433,664 | 0.64 | 0.30 | 153,236 B | 10.05 M | 5.95 M | floor | 6.72 M | 13.15 M |
| (g) ragequit, hidden | L0 | 67 | 65 | 5,466,175 | 8.12 | 3.82 | 190,034 B | 13.47 M | 6.90 M | floor | 3.30 M | 12.20 M |
| (g) ragequit, hidden | L1 | 70 | 14 | 1,177,330 | 1.75 | 0.82 | 192,116 B | 13.61 M | 6.94 M | floor | 3.17 M | 12.16 M |
| (g) ragequit, hidden | L2 | 93 | 18 | 1,115,136 | 1.66 | 0.78 | 213,302 B | 14.96 M | 7.27 M | floor | 1.81 M | 11.83 M |
| (g) ragequit, hidden | L3 | 67 | 29 | 2,438,755 | 3.62 | 1.71 | 190,066 B | 13.48 M | 6.90 M | floor | 3.30 M | 12.20 M |
| (e) in `Creator` | L0 | 100 | 88 | 7,400,360 | 11.00 | 5.18 | 212,520 B | 14.72 M | 12.55 M | floor | 2.06 M | 6.55 M |
| (e) in `Creator` | L1 | 103 | 37 | 3,111,515 | 4.62 | 2.18 | 216,024 B | 14.94 M | 12.61 M | floor | 1.84 M | 6.49 M |
| (e) in `Creator` | L2 | 136 | 48 | 2,973,696 | 4.42 | 2.08 | 244,744 B | 16.78 M | 13.07 M | floor | -0.00 M | none (floor binds to 7.04 M) |
| (e) in `Creator` | L3 | 100 | 52 | 4,372,940 | 6.50 | 3.06 | 213,928 B | 14.81 M | 12.57 M | floor | 1.97 M | 6.53 M |

`n2560-kmax16384` (`R_REG` / `R_TX` 846,680 / 1,778,028):

| Relation | Layout | Rows | Own rows | `t·own·ℓ` | / `R_REG` | / `R_TX` | Proof | Floor | Standard [estimate] | Binds | Headroom | Precompile price for 1 M headroom |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| (a) public withdraw | L0 = L1 = L3 | 44 | 31 | 2,624,708 | 3.10 | 1.48 | 196,860 B | 12.65 M | 12.25 M | floor | 4.13 M | 6.85 M |
| (a) public withdraw | L2 | 47 | 33 | 2,576,640 | 3.04 | 1.45 | 201,518 B | 12.95 M | 12.32 M | floor | 3.83 M | 6.78 M |
| (b) + association tree | L0 = L1 = L3 | 71 | 49 | 4,148,732 | 4.90 | 2.33 | 220,086 B | 14.14 M | 12.62 M | floor | 2.64 M | 6.48 M |
| (b) + association tree | L2 | 77 | 53 | 4,138,240 | 4.89 | 2.33 | 226,530 B | 14.55 M | 12.72 M | floor | 2.23 M | 6.38 M |
| (a′) step A | L0 = L1 = L3 | 44 | 31 | 2,624,708 | 3.10 | 1.48 | 197,604 B | 12.70 M | 12.26 M | floor | 4.08 M | 6.84 M |
| (a′) step A | L2 | 47 | 33 | 2,576,640 | 3.04 | 1.45 | 200,913 B | 12.91 M | 12.31 M | floor | 3.87 M | 6.79 M |
| (c) `R_NOTE_IN` | L0 | 83 | 81 | 6,858,108 | 8.10 | 3.86 | 231,454 B | 15.06 M | 12.85 M | floor | 1.72 M | 6.25 M |
| (c) `R_NOTE_IN` | L1 | 90 | 16 | 1,354,688 | 1.60 | 0.76 | 236,984 B | 15.41 M | 12.94 M | floor | 1.37 M | 6.16 M |
| (c) `R_NOTE_IN` | L2 | 90 | 16 | 1,249,280 | 1.48 | 0.70 | 237,206 B | 15.42 M | 12.94 M | floor | 1.35 M | 6.16 M |
| (c) `R_NOTE_IN` | L3 | 83 | 27 | 2,286,036 | 2.70 | 1.29 | 230,686 B | 15.01 M | 12.84 M | floor | 1.77 M | 6.26 M |
| (d) `R_NOTE_OUT` | L0 | 80 | 79 | 6,688,772 | 7.90 | 3.76 | 227,420 B | 15.91 M | 7.51 M | floor | 0.87 M | none (floor binds to 11.72 M) |
| (d) `R_NOTE_OUT` | L1 | 87 | 14 | 1,185,352 | 1.40 | 0.67 | 233,782 B | 16.32 M | 7.61 M | floor | 0.46 M | none (floor binds to 12.03 M) |
| (d) `R_NOTE_OUT` | L2 | 87 | 14 | 1,093,120 | 1.29 | 0.61 | 235,902 B | 16.45 M | 7.65 M | floor | 0.32 M | none (floor binds to 12.13 M) |
| (d) `R_NOTE_OUT` | L3 | 80 | 25 | 2,116,700 | 2.50 | 1.19 | 228,604 B | 15.99 M | 7.53 M | floor | 0.79 M | none (floor binds to 11.78 M) |
| (e) merged hidden withdraw | L0 | 119 | 106 | 8,974,808 | 10.60 | 5.05 | 261,057 B | 18.08 M | 13.61 M | floor | -1.31 M | none (floor binds to 7.80 M) |
| (e) merged hidden withdraw | L1 | 126 | 41 | 3,471,388 | 4.10 | 1.95 | 267,344 B | 18.49 M | 13.71 M | floor | -1.71 M | none (floor binds to 8.10 M) |
| (e) merged hidden withdraw | L2 | 129 | 43 | 3,357,440 | 3.97 | 1.89 | 270,335 B | 18.68 M | 13.76 M | floor | -1.90 M | none (floor binds to 8.24 M) |
| (e) merged hidden withdraw | L3 | 119 | 52 | 4,402,736 | 5.20 | 2.48 | 260,129 B | 18.03 M | 13.59 M | floor | -1.25 M | none (floor binds to 7.75 M) |
| (g) ragequit, public | L0 = L1 = L3 | 7 | 5 | 423,340 | 0.50 | 0.24 | 165,649 B | 10.85 M | 6.15 M | floor | 5.93 M | 12.95 M |
| (g) ragequit, public | L2 | 10 | 7 | 546,560 | 0.65 | 0.31 | 170,144 B | 11.14 M | 6.22 M | floor | 5.64 M | 12.88 M |
| (g) ragequit, hidden | L0 | 83 | 81 | 6,858,108 | 8.10 | 3.86 | 229,893 B | 16.29 M | 7.61 M | floor | 0.49 M | none (floor binds to 12.00 M) |
| (g) ragequit, hidden | L1 | 90 | 16 | 1,354,688 | 1.60 | 0.76 | 235,300 B | 16.63 M | 7.69 M | floor | 0.14 M | none (floor binds to 12.26 M) |
| (g) ragequit, hidden | L2 | 93 | 18 | 1,405,440 | 1.66 | 0.79 | 240,546 B | 16.97 M | 7.78 M | floor | -0.19 M | none (floor binds to 12.52 M) |
| (g) ragequit, hidden | L3 | 83 | 27 | 2,286,036 | 2.70 | 1.29 | 230,622 B | 16.33 M | 7.62 M | floor | 0.44 M | none (floor binds to 12.04 M) |
| (e) in `Creator` | L0 | 116 | 104 | 8,805,472 | 10.40 | 4.95 | 259,572 B | 17.99 M | 13.58 M | floor | -1.21 M | none (floor binds to 7.73 M) |
| (e) in `Creator` | L1 | 123 | 39 | 3,302,052 | 3.90 | 1.86 | 263,805 B | 18.26 M | 13.65 M | floor | -1.48 M | none (floor binds to 7.93 M) |
| (e) in `Creator` | L2 | 126 | 41 | 3,201,280 | 3.78 | 1.80 | 269,144 B | 18.60 M | 13.74 M | floor | -1.83 M | none (floor binds to 8.19 M) |
| (e) in `Creator` | L3 | 116 | 50 | 4,233,400 | 5.00 | 2.38 | 258,772 B | 17.94 M | 13.57 M | floor | -1.16 M | none (floor binds to 7.69 M) |

What the tables show: the layout moves only the encryption relations (L2 moves every one, by its narrower rows). **L3
dominates L0**: the same rows and bound, far fewer own rows (the merged withdraw 48 against 84 at the default set).
**L1** has the fewest own rows at the preset (35) and pays 3–7 rows for its padding (the merged withdraw at the default set: +3.5 KB, +0.22 M where
the floor binds). **L2** saves 0–14 % of L1's dense products and costs bytes everywhere: at `n2048-kmax1024` (`ℓ` 512) the merged
withdraw is 16.92 M, over 2^24; at the other two sets it is L1 plus 0.1–0.2 M. At the default set only **L3 keeps the
merged hidden withdraw at ≈ 1 M headroom: 15.78 M, 995,944 gas under 2^24** (L0 0.94 M, L1 0.77 M, L2 0.63 M), as long as
its price stays below 6.18 M (the floor binds up to there). At `n2560-kmax16384` L3 / L0 bring step B back to 0.79 /
0.87 M under 2^24 (L1: 0.46 M) and a hidden-payout ragequit to 0.44 / 0.49 M (L1: 0.14 M); the merged withdraw stays
over 2^24 in every layout (18.03 M at best: two transactions, as ruled).

**Proposed pick per price band** (the calibration decides; `P_L` = layout L's calibrated price for the circuit, and a
relation's gas is max(floor_L, base_L + P_L) with base = standard side − 3,322,000):

| Calibrated price of the circuit | Pick | Why |
|---|---|---|
| up to the price where the floor stops binding (merged withdraw at the default set: 6.18 M in L3; (c) 4.27 M, (d) 10.44 M, hidden ragequit 10.72 M) | **L3** for every encryption relation, at every set | the lowest floor (fewest rows, L0's equal); the merged withdraw at 15.78 M keeps ≈ 1 M headroom: the one-transaction ruling stands |
| above it, while one transaction still fits (merged withdraw at the default set up to ≈ 7.1 M: L3 7.18 M, L1 7.12 M) | the layout with the least base_L + P_L: **L1** if its fewer own rows make its verify cheaper than L3's by more than the base gap (55,552 gas for the merged withdraw), else L3; L2 only if its 8 % fewer products are worth its +35 k base and +0.14 M floor | the standard side binds; the headroom falls below 1 M (the merged withdraw: an owner question) |
| above ≈ 7.1 M | the merged hidden withdraw does not fit 2^24 in any layout: two transactions ((a′) + (d)), each in the layout of the first two bands | at the default set step B keeps 2.2–2.6 M headroom while the floor binds (up to ≈ 10.4 M) |

L0 is kept as a reference only: it is never cheaper than L3 unless the calibration shows own rows cost nothing, and then
the two are equal. `pool_calib` times every layout's verify in its one run (`--dry` checked: 32 verifies, 8 relations ×
4 layouts; **not run**).

**Gas-model notes** (review A-8; the 0.99 M is the historical estimate, and the margin is an open owner question,
owner 2026-12-07): the measured insert is a whole
isolated call (its intrinsic gas and calldata included) and the formula adds 15,000 and the calldata again: ≈ 21 k
counted twice, on the safe side; calldata is charged 16 per byte for every byte, also on the safe side; a withdraw
relayed through `uaExecute` with an ML-DSA-65 fee UA adds ≈ 3,360 B, ≈ 215 k gas at the floor; packing the output
ciphertext's 2,336 coefficients at 46 bits instead of 8 bytes saves ≈ 5,256 B, ≈ 336 k. The SIS sizing ran at
`n2048-kmax1024` only; its path is measured at the default set since (hash note §7.1).

Add per withdraw: the nullifier slot (97,920 state gas) and the change leaf's slots (195,840 state gas). A spend naming
the leaf (no membership, §7) stays ≈ 151 KB / ≈ 9.7 M [estimate]. The proof-checked insert of the first runs is
dropped (unsound as written: the new frontier node was unbound; and dearer, hash note §6).

**`pqzl` does not fit.** LNP22 commits the witness in the Ajtai part and sends its masked opening: ≈ 13 bits per witness
coefficient. A depth-20 path in an SIS hash is ≈ 430 k binary coefficients [estimate: node of 4 ring elements of
64 coefficients at 42 bits = 10,752 bits, two inputs per level], so the opening alone is ≈ 0.7 MB, and the
left / right selection by path bits is a quadratic relation [estimate]. LaBRADOR-style recursion (`pqz-proof-alternatives.md`
§3) might compress it, but it is not zero-knowledge in its original form and not in this repository. `pqzl` stays the
system for relations without membership (mode 2B, §7.4).

**Without the precompile** a token can run in `OFFCHAIN` mode (CTR-PQZ-0027), where the verifier UA's signed verdict
replaces soundness by trust in that UA (threat T27); for a pool that UA could approve a forged withdraw and drain it.
A Solidity Ligero verifier is ≈ 400–530 M gas [estimate, from the measured 530 M for `R_TX`], over 2^24 on every chain,
so under ARCH-POS-0018 that case goes to the owner with these numbers.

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
3. Delivery record, stored in contract state: `kemCt` (1,600 B, to the recipient's KEM key, CTR-UA-0032 scheme 1) ‖ view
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
| **(a) PQZ balance, hidden amount** | step 1: ordinary PQZL op 1 to `pk_pool` (9.17 M / 21.44 M with the auditor at `n2304-kmax4096`, 8.99 M / 17.58 M at `n2048-kmax1024` [measured]); step 2: `pqzh` `R_NOTE_IN` | step 2 proves: `u = Aᵀr + e1`, `v_t = pk_poolᵀ r + e2 + Δ·d` for the step-1 credit, digits `d < 16`, leaf `cm` commits to `x = Σ d_i 16^i` (in two 32-bit limbs, since `x < 2^64` is wider than `q`); **67 rows, 207,848 B, 13.55 M regular at the default set `n2304-kmax4096`** with an ML-DSA-65 `authSig` in the calldata (`n2048-kmax1024`: 70 rows, 192,148 B, 12.54 M) [measured bytes, computed gas, review fix round; the estimate was ≈ 85–90 rows, 210–230 KB, 13.5–14.8 M] | public, or hidden: at the default set `n2304-kmax4096` step A withdraw with a hash commitment `c_w` to `w` (38 rows, 186,808 B, 12.01 M), step B `R_NOTE_OUT` encrypting `w` to the recipient with its auditor copy (67 rows, 207,464 B + 18,688 B of output ciphertext, **14.50 M: fits 2^24 with ≈ 2.3 M headroom**), or both in one merged circuit (100 rows, 230,584 B, **16.00 M: 0.77 M under 2^24, below the ≈ 1 M headroom**; 15.79 M with 0.99 M at the reviewed tree) [measured bytes, computed gas; `n2048-kmax1024` 11.66 / 13.25 / 14.91 M, `n2560-kmax16384` 12.70 / 16.32 / 18.49 M (§6); the estimates were ≈ 12.2 M and ≈ 15–16 M "at the edge"] |
| (b) note carries a PQZ ciphertext, `pqzl` only | op 1 to a one-time key | ordinary `R_TX` | spend names the account (mode 2B); a pool needs membership ⇒ §6, infeasible |

**Why (a) needs no cross-scheme equality proof.** The question "the hidden debit equals the hidden note value" is hard
when the two values live in different proof systems. Here the step-1 credit `(u, v_t)` under `pk_pool` is itself a
binding commitment to the digits of `x` (its `r, e1, e2` are proven short by step 1; that nobody knows a short secret for `pk_pool` keeps it hiding,
and the binding argument is below), and Ligero proves the opening of `(u, v_t)` modulo the same `q` in which it proves the leaf hash. The
depositor knows `(r, e1, e2)` from its seed (the CTR-PQZ-0023 memo path). Step 2 marks the step-1 credit consumed
(`entryRef`, leg), so each credit opens one note. The alternative bridge, an Ajtai commitment mod `q` proven in both
`pqzl` and `pqzh`, works too but adds an object and a proof [estimate]; the ciphertext is already there. **The binding argument** (review F-10: the reason above is about
hiding, not binding): `(u, v_t)` binds the digits because `(r, e1) ↦ Aᵀr + e1` is injective on the norm ball of step
1's bounds, which is Module-SIS for `[Aᵀ | I]` at twice the bounds, and then `Δ / 2 > ‖e2‖∞` fixes the digits. The
counting side holds with a wide margin at every set: the ball has at most `N · (log2(2β_s + 1) + log2(2β_e + 1))` bits
of points (the ℓ∞ box bound) against `N · log2 q` bits of range: 29,802 / 86,016 bits at `n2048-kmax1024`, 33,882 /
105,524 at `n2304-kmax4096`, 38,020 / 128,000 at `n2560-kmax16384` [computed], and `Δ / 2` is 33.6 M / 116.9 M / 536.9 M
against `‖e2‖∞ ≤ 64`; the hardness of that Module-SIS instance is the assumption the spec must carry with each set's
numbers.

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
- Not to overstate (review E-9): (1) without the auditor-link option the auditor still reads every deposit amount and
  every withdraw amount with its endpoint, so unique amounts and sums link deposit to withdraw for the auditor as public
  variable amounts do for everyone: "the link stays hidden from the auditor" holds only in a pool of similar amounts;
  (2) in the option `Creator` a withdraw with `w = 0` and the change to a new owner is a transfer inside the pool with
  no public recipient: receiver checks of kinds 12 / 13 run only at the final exit, and the value keeps the first
  depositor's label (the default `Lineage` refuses such a change note); (3) the public fee and the chosen root are
  fingerprints: one fee schedule and "the newest root" are SDK rules.

### 9.4 A transaction cap of 32 M instead of 2^24

Asked 2026-11-29: would raising the per-transaction cap on the SCaaS testnet from 2^24 (EIP-7825) to 2^25 ≈ 33.5 M let
each operation run in one transaction? The precompile is unchanged; only the cap moves. All figures [estimate].

| Operation | Under 2^24 | Under 2^25, one transaction |
|---|---|---|
| Hidden deposit, (a): op 1 (PQZL) + `R_NOTE_IN` (PQZH) | two transactions: 9.17 M [measured] + 13.55 M [computed, measured proof] at the default set `n2304-kmax4096` (`n2048-kmax1024`: 8.99 + 12.54 M) | two proofs in one transaction 21.52 M (20.98 M) [computed]: fits 2^25, over 2^24 |
| Public withdraw, depth 32, `ALL` | 11.97 M (11.63 M), one transaction [computed, measured proof] | unchanged |
| Public withdraw with the association tree | 12.98 M (12.29 M), one transaction [computed, measured proof] | unchanged |
| Hidden withdraw, steps A + B | two transactions: 12.01 M + 14.50 M (11.66 + 13.25 M) [computed, measured proofs] | **one merged Ligero circuit: 16.00 M at `n2304-kmax4096` (100 rows, 230,584 B + 18,688 B of output ciphertext), 0.77 M under 2^24; 14.91 M at `n2048-kmax1024`, ≈ 1.9 M under; 18.49 M at `n2560-kmax16384`, over 2^24** [computed, measured proofs; review fix round] |

State gas is a separate dimension (EIP-8037); the testnet's block limit is 200 M gas, so inclusion is not the limit.

What it would cost and buy:

- **Gas is not saved.** The calldata floor is per byte, so two proofs cost about the same in one transaction as in two
  (one base cost of 15,000 less, the formula's base; review A-8). The gain is atomicity, which the SDK's single operation and the seed recovery of a
  pending step-1 credit already give ([ARCH-POS-0031](../decisions/ARCH-POS-0031.md)).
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

Measured 2026-11-30, per set (§6): the merged hidden withdraw was 15.79 M at the default set `n2304-kmax4096`, under 2^24
by 0.99 M, right at the ≈ 1 M headroom ARCH-POS-0031 asks for (a historical estimate; the owner kept the one-transaction
form there, and its margin is an open owner question, owner 2026-12-07); after the
review fix round it is 16.00 M, 0.77 M under (the encryption's short vectors in the crate's `beta` / `ones` forms cut the
verifier's dense work 2.4× and cost 5 rows, §6; an owner question with the calibration); in the padding-free layout L3
of the layouts round 15.78 M, 0.996 M under (§6, "Layouts"). 14.91 M at `n2048-kmax1024`
(fits); 18.49 M at `n2560-kmax16384` (over 2^24, under 2^25: two transactions there, step B itself at the edge, 16.32 M,
0.46 M under, where the owner accepted 0.88 M at 15.89 M). The one-transaction hidden deposit is 21.52 / 20.98 / 22.27 M:
under 2^25 only, at every set. Smaller Ligero presets for `R_NOTE_IN` and
`R_NOTE_OUT` (other smooth `n`, `k`, the same 127.23 bits) give no gain: the best bound is 193,344 B against the preset's
193,362 B for `R_NOTE_IN`, and the preset itself for `R_NOTE_OUT` (the polynomials' ≈ 100 KB at `k = 817` and the
columns trade against each other) [computed bounds, the best proved: runs/2026-11-30-r1-measure.txt, on the R1 relations,
not rerun in the fix round; the search was run
at `n2048-kmax1024` only].

## 10. Fit with the repository's rules

| Rule | How the design meets it | Residual |
|---|---|---|
| ARCH-POS-0013, never a decryption oracle | nobody holds a `pk_pool` secret; every PQZ ciphertext a wallet or the auditor decrypts is a proven one in state (step-1 credit, step-B credit); KEM delivery records are IND-CCA and the KEM is outside ARCH-POS-0013 (its Change of 2026-11-13); a wallet drops a bad record silently and its later spend depends only on its own notes | a wallet that auto-acts on found notes reveals nothing beyond what an IND-CCA KEM allows; the hybrid's anonymity needs the check of §7.3 |
| Never lose ciphertext | sink credits and withdraw credits stay in state like every PQZ credit; delivery records in SSTORE2 (§7.2) | whether the rule covers the KEM-wrapped note opening is an owner question (§15); losing it loses the funds, so this note stores it |
| Explicit parameters | §4.5: named typed entries, typed EIP-712, the proof the one `bytes` | none |
| Every `mtx*` relayable | every entry, fee 0 allowed; the withdraw's relayer fee comes from `w` and is bound by the proof | — |
| The subject signs every valuable write | deposits and ragequit: the UA signs, a PQ signing UA (CTR-PQZ-0012, owner 2026-11-30); withdraw: authority is the proof of `nk`, any UA or address receives | **deviation**, as mode 2B's stealth spends; an owner question |
| EIP-7825 / EIP-8037 | every new proof ≤ ≈ 230 KB ⇒ ≤ ≈ 14.8 M regular; state gas per op: nullifier + leaves + optional delivery record ≈ 0.3–3 M | step B of the hidden withdraw is at the edge; a delivery record adds ≈ 2.66 M state gas to a block's regular + state budget |
| Maximal support (ARCH-POS-0018) | the tree hash has a software path (§5); the Ligero verify has none (§6) | precompile chains run it; elsewhere `OFFCHAIN` trust or the owner's ruling |
| One rule on every chain | nothing chain-specific | — |
| Authorisation in contracts | the contract checks proofs, nullifiers, roots, the association tree | — |
| No EIP-7702 | nothing uses it | — |

## 11. Auditor, regulated kinds and association sets

- **Auditor (CTR-PQZ-0024).** Step 1 of (a) is an op 1 with `v_a`: on FULL the auditor reads depositor and amount. Step B
  of a hidden withdraw carries `v_a`: the auditor reads recipient and `w`. The link deposit ↔ withdraw stays hidden from
  the auditor only among similar amounts (§9.3, review E-9) and unless the withdraw relation also encrypts `label` (8 digits) to the auditor key, proven; the auditor
  then decrypts a proven ciphertext in state, which is CTR-PQZ-0024's ordinary flow, not an oracle. The choice "public
  anonymity, auditor transparency" vs "anonymity from the auditor too" belongs in the token property, fixed at creation.
- **Regulated kinds 12 / 13** (`NORMAL_PQZ_REGULATED`, `WRAPPED_PQZ_REGULATED`, flags 5, 6, 7, 9, 10, 21, 22). A frozen
  account cannot send (CTR-AS-0005), so it cannot deposit; credits are never refused, so a frozen recipient may still
  receive a withdraw; receiver checks (CTR-AS-0007) apply to the withdraw recipient like any credit. `CHAIN_DERIVED`
  (§4.6) is the natural association mode for these kinds: the issuer's own freeze and compliance flags decide admission
  and exclusion. A forced transfer (flag `FORCE`) cannot reach value inside the pool except through ragequit by the
  depositor; whether that is acceptable for kinds 12 / 13 is an owner question.
- **Three-key model (CTR-PQZ-0037).** Unaffected for `PRECOMPILE` tokens; an `OFFCHAIN` token's verifier sees statements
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
| 3 (c) | public, fixed denominations | depositor, amount / recipient, amount, fee | `pqzh` withdraw | 186,264 B (`ALL`), 201,960 B (+ASP) at `n2304-kmax4096` [measured] (§6 per set) | deposit ≈ 5.6 M (the insert [measured]); withdraw 11.97 / 12.98 M [computed] | needs the hash study (§5, proposed 2026-11-30, review pending), the precompile op |
| 3 (c′) | PQZ balance via burn, public denomination | depositor UA, amount / as (c) | PQZL burn + `pqzh` withdraw | 45,857 B burn [measured] + ≈ 190 KB | deposit ≈ 6.85 M + insert [measured + estimate]; withdraw as (c) | burn into the sink is a new entry, no new crypto |
| 3 (a) | PQZ balance, hidden | depositor UA / recipient (UA), `w` public or hidden | PQZL op 1 + `pqzh` `R_NOTE_IN`; withdraw `pqzh` (+ `R_NOTE_OUT`, or merged) | PQZL op 1 + 207,848 B; hidden withdraw merged 230,584 B, at `n2304-kmax4096` [measured] (§6 per set) | deposit 9.17 M + 13.55 M; hidden withdraw 16.00 M merged (edge, 0.77 M under), or 12.01 M + 14.50 M [measured + computed] | full set; every step fits 2^24 at the three PQZH sets as two transactions (step B at the edge at `n2560`); the merged withdraw fits at `n2048`, is at the edge at `n2304`, does not fit at `n2560` |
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
[ARCH-POS-0031](../decisions/ARCH-POS-0031.md); the questions stay as asked.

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
   payment, §7.2)? And do payments reuse the CTR-UA-0032 KEM key, or does a UA get a separate payment KEM key version?
7. **Auditor**: on FULL / OPTIONAL tokens, may the auditor learn the deposit ↔ withdraw link (`label` encrypted to it),
   or only amounts and endpoints (§11)?
8. **Regulated kinds 12 / 13**: allowed to enable the property? If so, `CHAIN_DERIVED` by default for them, and how
   does `FORCE` interact with value inside the pool?
9. **Association exclusion**: who may exclude a label after the fact (the issuer under which governance bit), and may a
   frozen depositor ragequit to itself?
10. **Tree**: depth 32 or less, and the root window (0xbow keeps 30 roots).
11. **Chains without the PQZ precompile**: pool tokens only in `PRECOMPILE` mode, or `OFFCHAIN` with the verifier's
    soundness trust (§6)? (ARCH-POS-0018 asks for the owner's word if a kind cannot run.)
12. **Step B at the edge of 2^24** (§9.1): accept a measurement-first stance, or plan the hidden withdraw as two
    transactions from the start?

**Open after the review fix round (2026-11-30), for the owner:**

1. **The merged hidden withdraw at the default set** is 16.00 M (0.77 M under 2^24) in L1, the crate's forms, and
   15.78 M (0.996 M under) in L3, the layouts round's padding-free split (§6, "Layouts"): L3 keeps the ≈ 1 M headroom
   while its calibrated price stays below 6.18 M; above that the standard side binds and the headroom falls below 1 M
   in every layout. The calibration picks the layout (the proposed pick per price band: §6).
2. **At `n2560-kmax16384`, step B is 16.32 M (0.46 M under; 0.88 M was accepted at 15.89 M)** and a hidden-payout
   ragequit 16.63 M (0.14 M under).
3. **Ragequit limits (§4.4):** under `Lineage` a stealth deposit for another owner has no ragequit; under `Creator` a
   note passed on again is not ragequittable by the original depositor, and the creator sees when its payee spends.
4. **The calibration run** of `pool_calib` (one, on a quiet host): until then every pool op's precompile price is the
   `R_REG` row [estimate].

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
- Repository: `docs/contracts/pq-zero-knowledge.md` (§4.4, §7.12, §9.3), `docs/contracts/accounts.md` (CTR-UA-0032),
  `docs/contracts/asset-suite.md` (CTR-AS-0005, -0007, -0016), `docs/decisions.md` (ARCH-POS-0013, ARCH-POS-0018), research notes
  `pqz-anonymity.md`, `pqzh-ligero.md`, `pqz-pack.md`, `pqz-proof-alternatives.md`, `pqz-general-purpose.md`,
  `pqchat-unlinkability.md`.
