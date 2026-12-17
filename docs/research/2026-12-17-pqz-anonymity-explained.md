> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PQZ anonymity explained: how LaZer (PQZL), Ligero (PQZH) and the pool hash fit together (2026-12-17)

The owner's request (2026-12-17): how PQZ anonymity works, and how LaZer, Ligero and the pool hash (Cauchy MDS or the
Poseidon2 matrix) combine; then (same day) how it compares with Tornado Cash and other systems (§6). A Vietnamese copy is
[2026-12-17-pqz-anonymity-explained.vi.md](2026-12-17-pqz-anonymity-explained.vi.md); this English text is the
reference. Status: **research**. This note decides nothing. It explains the design as the specs state it. Every
relation, hash and statement it names is **UNAUDITED**.

- Normative sources: [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md) (§1 the token, §8
  [the proof engine](../contracts/pq-zero-knowledge.md#proof-engine)); the anonymity spec, overview
  [2026-11-30-pqz-anonymity.md](../superpowers/specs/2026-11-30-pqz-anonymity.md) (its rulings in §1), and its core
  layer [2026-11-30-pqz-anonymity-core.md](../superpowers/specs/2026-11-30-pqz-anonymity-core.md) (§5 the hash and the
  note, §7 the relations).
- Background: [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) (the relations),
  [2026-11-30-pqz-pool-hash.md](2026-11-30-pqz-pool-hash.md) (the hash),
  [2026-12-09-pqzh-p2-verify-profile.md](2026-12-09-pqzh-p2-verify-profile.md) (the two matrices' verify cost).
- PQZ ≠ Zether: Zether anonymity is a separate design, and nothing here applies to it.

## 1. In brief

- PQZ anonymity is a **pool** modelled on Privacy Pools, fixed as a property of a PQZ token at its creation. A deposit
  becomes a **note**, a leaf of a Merkle tree. A withdraw proves "I own some note in the tree" without saying which,
  and publishes a **nullifier** so the note cannot be spent twice.
- Three pieces share the work:
  - **PQZL**, our fork of LaZer (LNP22): the proof of an ordinary PQZ transfer. It is used for the deposit's
    step 1 when the token's proof system is PQZL.
  - **PQZH**, Ligero: the proof of every pool operation.
  - **The pool hash**, a Poseidon2-type permutation over the PQZ field `F_q`, with a Cauchy MDS or the Poseidon2
    matrix: it builds the tree, the notes and the nullifiers, and is proved inside Ligero's circuits.
- **The join:** the hash runs over the same field `F_q` as the PQZ ciphertext modulus. So one Ligero circuit checks
  both "this ciphertext encrypts the amount `v`" and "the leaf `cm = H(v, …)` is in the tree", with no change of field.

## 2. Who does what

| Piece | What it is | Where it is used |
|---|---|---|
| **PQZL**: a fork of LaZer (LNP22); C core rewritten integer-only, a byte-equal Rust crate `pqzl` | A lattice proof made for MLWE-BFV relations: key, encryption, decryption and integer carry, with exact norms. Proof 42,762 B (transfer, `n2048-kmax1024`), fast verify | The ordinary PQZ ops (op 1 transfer, burn, rollover, …). The deposit's **step 1** is an ordinary op 1 to the pool sink |
| **PQZH**: Ligero, hash-based (Keccak-256 commitments) | A general circuit proof over `F_q`: linear lattice equations, range checks **and** a hash permutation in one circuit. Larger proofs: about 231 KB for a transfer; cap `MAX_PROOF_PQZH` 327,680 B | **Every pool op**: 8 `NOTE-IN`, 9 `WITHDRAW`, 10 `WITHDRAW-HIDDEN`, 11 `NOTE-OUT`, 12 `RAGEQUIT`, 14 `LINK`; its own proof system id, the token's `poolPsid` |
| **The pool hash**: width 16, S-box `x³`, the Poseidon2 layout | A hash over the **same `F_q`** as the PQZ ciphertexts (46 bits at the design set `n2304-kmax4096`) | Leaf, tree node, nullifier, commitments, the key chain |

**Why two proof systems.** LNP22 is strong on lattice relations but cannot prove a hash efficiently. A pool needs
Merkle paths and nullifiers, which are hashes. Ligero proves both in one circuit; choosing a hash native to `F_q` is
what lets the ciphertext equations and the tree sit in the same circuit.

## 3. The two matrices (`hashMatrix`, fixed at creation)

| `hashMatrix` | Linear layer | `(R_F, R_P)` at `n2304-kmax4096` | S-boxes |
|---|---|---|---|
| **0**: Cauchy MDS | a Cauchy MDS matrix, checked for no invariant subspace | (10, 35) | 195 |
| **1**: Poseidon2 matrix | Poseidon2's own matrix | (14, 35) | 259 |

- Both use the Poseidon2 layout: initial external layer, internal layer `J + diag(μ)`. The constants come from
  SHAKE256 over the set's label, by rejection sampling; the generator accepts a matrix and `μ` only when the
  characteristic polynomial of every power `M^i`, `i ≤ max(2t, R_P)`, is irreducible of degree 16 (core spec
  PQP-0010).
- The Poseidon2 matrix needs `R_F` 14 against 10, so its circuit is larger: every verify stage about 20–22% slower on
  the same shape ([2026-12-09-pqzh-p2-verify-profile.md](2026-12-09-pqzh-p2-verify-profile.md)).
- The merged one-transaction hidden withdraw requires `hashMatrix = 0` and the `PRECOMPILE` path. A token with the
  Poseidon2 matrix stays possible, and takes the two-step form.
- `n2816-kmax65536` has no pool hash: there `gcd(3, q − 1) = 3`, so `x³` is not a permutation of `F_q`.

## 4. The hash's modes and uses

From the core spec's PQP-0011 (`π` the per-pool constant; every word `< q`):

| Use | Form | Inputs |
|---|---|---|
| Tree node | `C(l, r) = first 8 of P(l ‖ r) + l` | two 8-word children |
| Spend image | `ak = H_13(ask)` | the spend secret `ask` |
| Incoming view value | `o = C_14(ak, nk)` | `ak` and the nullifier key `nk` |
| Address | `a_k = C_3(o, d_k)` | `o` and the address's diversifier `d_k` |
| Precommitment | `p = C_7(a, ρ)` | address and note secret `ρ` |
| Leaf | `cm = H_1(v_lo, v_hi, β, label, p)` | the amount in two 32-bit limbs, the pass flag `β`, the deposit's label, `p` |
| Nullifier (`LINEAGE`) | `nf = C_10(ρ, nk)` | with the leaf index added to `π` |
| Nullifier (`CREATOR`) | `nf = H_2(ρ)` | with the leaf index added to `π` |
| Step-1 commitment | `c = C_11(p, (β, 0^7))` | binds the new leaf's `(β, p)` while hiding them |

`H_tag` is a sponge (capacity word 8 the tag, word 9 the length); `C_tag` is a **tagged compression**, one permutation
over a 16-word input. One permutation keeps the one-block preimage level, about 183 bits quantum at the design set,
where a two-block sponge would give about 122 (the hash review, CF-1).

## 5. One deposit and one withdraw

```mermaid
flowchart TD
  D1["Step 1: op 1 (PQZL or PQZH, the token's psid)<br/>signed by the depositor UA<br/>encrypted amount to the pool sink<br/>pqzAuth binds c = C_11(p, β)"]
  D2["Step 2: op 8 NOTE-IN (Ligero), no signature<br/>the credit encrypts the digits of v<br/>c opens to (β, p); cm = H_1(v, β, label, p)"]
  T["Merkle tree, depth 32<br/>insert by Solidity hash or OP_POOL_MERKLE_HASH"]
  W9["op 9 WITHDRAW (Ligero), public amount<br/>key chain ask → ak → o → a; Merkle path to a recent root<br/>nullifier nf; change note v′; ctx binds recipient, amount, relayer, fee"]
  W10["op 10 WITHDRAW-HIDDEN (Ligero), hidden amount<br/>output: a PQZ ciphertext to the recipient's key, proved in the circuit"]
  D1 --> D2 --> T
  T --> W9
  T --> W10
```

**Deposit: two transactions, one SDK operation.**

1. **Step 1:** an ordinary op 1 to the **pool sink**, a key expanded from a public seed that nobody holds a secret
   for. The depositor's UA signs; `pqzAuth` binds the hiding commitment `c` of the new leaf. The credit `(u, v_t)` is
   stored in state.
2. **Step 2:** op 8 `NOTE-IN`, with no signature (anyone may send it). It proves the stored credit encrypts digits
   `d_i ∈ [0, 16)` of `v` under the sink key (`u = Aᵀr + e1`, `v_t = pk_poolᵀr + e2 + Δ·d`, with step 1's exact norm
   bounds), that `c` opens to `(β, p)`, and that `cm = H_1(v_lo, v_hi, β, label, p)`. The token inserts `cm` into the
   tree. Every public input comes from the token's state, never from calldata.

**Withdraw.**

- **op 9 `WITHDRAW`, public amount:** knowledge of the key chain `ask → ak → o → a`; `cm` in the tree (a Merkle path to
  one of the last 30 roots); the nullifier `nf`; a change note `v′` for the rest; `ctx` binds the recipient, the
  amount, the relayer and the fee. The authority is the proof of the spend secret, not a UA signature.
- **op 10 `WITHDRAW-HIDDEN`, hidden amount:** the output is a PQZ ciphertext to the recipient's key, proved inside the
  circuit. One transaction at `n2304-kmax4096` (the merged circuit); two (step A, op 11 `NOTE-OUT` as step B) at
  `n2560-kmax16384`, with the Poseidon2 matrix, or with the auditor link.

**The options around it.**

- **Association set** (flag `A`, as in Privacy Pools): a proof that the note's `label` is in a set an association-set
  provider publishes. Optional, off by default.
- **Ragequit** (op 12): the depositor takes the note back in the open. Mode `LINEAGE` (default): the change note keeps
  its owner. Mode `CREATOR`: the depositor can also ragequit a note made for another owner; a note may be passed on
  once only.
- **Auditor link** (op 14): links deposit and withdraw, encrypted to the auditor key and proven. Optional; with it on,
  the payout waits for the link transaction.
- **Delivery:** when the note is for someone else, its opening is sealed to that recipient's payment KEM key (ML-KEM-1024
  plus X25519, clients only), and the record stays in contract state.

## 6. Compared with Tornado Cash and other systems

Figures for the other systems come from their public documentation and papers, marked **[cited]**. They were not
re-measured here; check the source before quoting one as a figure. "PQ" splits in two: **validity** (can a quantum
adversary forge a proof and mint, or spend a note that is not theirs) and **confidentiality** (can an adversary that
records the chain today read amounts or links later: harvest now, decrypt later).

### 6.1 Side by side

| System | Where | Proof system, setup | Hash in the circuit | Amounts | Anonymity set | Compliance tools | PQ validity | PQ confidentiality |
|---|---|---|---|---|---|---|---|---|
| **Tornado Cash** (classic) | Ethereum L1, a pool per denomination | Groth16 over BN254, per-circuit trusted setup | MiMC (tree), Pedersen over Baby Jubjub (commitment) | fixed denominations (e.g. 0.1, 1, 10, 100 ETH), public | the deposits of one denomination pool; tree depth 20, last 30 roots | none in the protocol (an optional off-chain compliance report) | no (pairings, discrete log) | no |
| **Tornado Nova** | Gnosis Chain, bridged from L1 | Groth16 over BN254 | Poseidon | arbitrary amounts, hidden inside the pool (2-in, 2-out UTXO); deposit and withdraw amounts public | the pool's notes | none | no | no |
| **Privacy Pools** (0xbow) | Ethereum L1 since 2025-03 | Groth16 over BN254 | Poseidon, lean incremental Merkle tree | variable public deposit; partial withdraws | the pool's notes, narrowed by the association set | association set provider (ASP), ragequit | no | no |
| **Zcash Sapling** | Zcash L1 | Groth16 over BLS12-381 | Pedersen hash (tree, commitments), BLAKE2s | hidden, homomorphic value commitments | every shielded note of the pool; tree depth 32 | viewing keys (incoming, full) | no | no |
| **Zcash Orchard** | Zcash L1 | Halo 2, no trusted setup | Sinsemilla (tree), Poseidon (nullifier) | hidden | every Orchard note; depth 32 | viewing keys | no (Pallas/Vesta discrete log) | no |
| **Railgun** | Ethereum, Polygon, BNB Chain, Arbitrum | Groth16 over BN254 | Poseidon | hidden balances; private transfers and DeFi calls through adapters | the chain's shielded notes | Private Proofs of Innocence (list-based screening) | no | no |
| **Aztec** | its own zk-rollup L2 on Ethereum | PLONK family (UltraHonk) over BN254 | Poseidon2 | hidden; private contract execution | the rollup's notes | per-app | no | no |
| **Monero** | Monero L1 | CLSAG ring signatures, RingCT with Bulletproofs+; no trusted setup | Keccak, ed25519 | hidden | ring of 16 (one real input and 15 decoys) | view keys | no (ed25519 discrete log) | no |
| **PQZ pool** (this design) | any EVM chain, a property of a PQZ token | Ligero (PQZH, hash-based, Keccak-256 commitments), no trusted setup; the deposit's step 1 in PQZL or PQZH | Poseidon2-type over the PQZ field `F_q`, `x³`, width 16, Cauchy MDS or Poseidon2 matrix | public fixed denominations (option, off by default) or hidden (MLWE ciphertexts); hidden or public withdraw | every note of the pool; depth 32, last 30 roots | association set (option), ragequit (two modes), auditor link (option), three key tiers | **yes** by design: Ligero over Keccak, the pool hash, MLWE/MSIS (UNAUDITED) | **yes** by design: amounts under MLWE (core-SVP 126 bits quantum); the pool hash's preimage level about 183 bits quantum |

[cited] for every row but the last: Tornado Cash (`tornadocash/tornado-core`: `MerkleTreeWithHistory` with
`ROOT_HISTORY_SIZE = 30`, levels 20), Tornado Nova (`tornadocash/tornado-nova`), 0xbow (`0xbow-io/privacy-pools-core`,
as read for [2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §4), the Zcash protocol specification (Sapling,
Orchard), Railgun's documentation, Aztec's documentation, Monero's documentation (CLSAG, ring size 16 since 2022).

### 6.2 What PQZ takes from each

- **From Tornado Cash:** the core pattern. A deposit appends a leaf, a withdraw proves membership against a recent
  root, and a nullifier stops the double spend. Also the relayer and fee bound into the proof (here through `ctx`), and
  the window of the last 30 roots.
- **From Privacy Pools:** the compliance layer. The deposit `label` survives partial withdraws, an optional association
  set narrows which deposits a withdraw can come from, and ragequit lets the depositor exit in the open. The PQZ design
  is modelled on it ([2026-11-28-pqz-anonymity.md](2026-11-28-pqz-anonymity.md) §4).
- **From Zcash (Sapling, Orchard):** hidden amounts inside the pool, a key chain with tiers (spend; full view; incoming
  view, close to Sapling's `ask → ak → ivk`), diversified addresses `a_k = C_3(o, d_k)`, and tree depth 32. Like
  Orchard, there is no trusted setup.
- **Not taken:** Monero's ring signatures. A ring of 16 is a small anonymity set next to a whole pool, and the lattice
  ring signatures studied for PQZ are large ([pqz-anonymity.md](pqz-anonymity.md)).

### 6.3 What PQZ changes

- **Post-quantum on both sides.** Every row above, Tornado Cash included, rests on pairings or discrete log. A quantum
  adversary could forge their proofs (and mint or spend), and could break the hiding of their commitments and
  ciphertexts, so links and amounts recorded today could be read later. PQZ replaces the curve parts with a hash-based
  proof (Ligero) and lattice encryption (MLWE).
- **One field for the ciphertext and the tree.** The Groth16 systems use a hash native to the curve's scalar field
  (MiMC, Poseidon over BN254). PQZ uses a Poseidon2-type permutation over the PQZ ciphertext field `F_q`, so one Ligero
  circuit checks both the encryption and the tree (§2).
- **No trusted setup**, unlike Tornado Cash, Tornado Nova, Privacy Pools, Sapling and Railgun.
- **Ciphertexts and deliveries in contract state** (a hard rule here), where Tornado Cash keeps only commitments and
  the others put encrypted notes in calldata or events.
- **The auditor link** (option): an encrypted, proven deposit ↔ withdraw link for a named auditor. None of the systems
  above has it in the protocol.
- **The cost.** A Groth16 proof is a few hundred bytes and its verification costs a few hundred thousand gas [cited].
  A PQZH proof is hundreds of kilobytes (cap 327,680 B), and the worst pool rows measured so far reach 14.7–16.2 M
  regular gas (L2's Task 26 on branch `pqz-pool-l2`, 2026-12-17, not yet merged: the merged hidden withdraw at
  `n2048-kmax1024` and `n2304-kmax4096`, step A at `n2560-kmax16384`), so a pool transaction needs most of a 2^24
  transaction budget. Post-quantum security is paid for in calldata and gas.

## 7. Security and status

- Encryption: primal-uSVP block size β ≈ 476, core-SVP 139 bits classical and 126 quantum (pq-zero-knowledge.md §1).
- Hash: the tagged compression's one-permutation preimage level, about 183 bits quantum at the design set. An external
  cryptanalysis review of both matrices is a gate before `scaas-mainnet`.
- Status:
  - L0 (the core) and L1 (verification) are **BUILT**; the full gate passed at the four sets on 2026-12-13.
  - L2 (the contract) is PQZ L2, being built.
  - L3 (`ua-rs`) is PQZ L3, next.
  - Every relation, hash and statement is **UNAUDITED**.
