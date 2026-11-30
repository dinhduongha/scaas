# PQZ anonymity pool: a pool modelled on Privacy Pools for PQZ tokens — design

**Status:** SPECIFIED. Nothing here is built. The spike it rests on is research code, **UNAUDITED**, and so is every
relation, hash and statement below. Written 2026-11-30 on branch `pqz-anonymity` from the owner's rulings in
[ARCH-POS-31](../../decisions.md#ARCH-POS-31) and its Change of 2026-11-30 (layout L3, `n2304-kmax4096` the design set,
the payment KEM record space, the verification paths), ARCH-POS-33 on branch `gas-8037` (gas under EIP-8037,
`PqzAuth.proofHash`), CTR-PQZ-81 and the verifier-service spec on branch `verifier-service` (its C14, C15, VS-3, VS-71,
VS-72), the research notes [2026-11-28-pqz-anonymity.md](../../research/2026-11-28-pqz-anonymity.md) (the relations,
§4.7 the inputs from state) and [2026-11-30-pqz-pool-hash.md](../../research/2026-11-30-pqz-pool-hash.md) (the hash), the
spike `pqz-core/research/pool-spike/` with its runs, and its review (areas F, A, E; every row resolved). Revised the same
day in the fix round of this spec's own review (areas F, A, E) and of the hash's Codex review, on the owner's answers
in ARCH-POS-31's Change ("PQZ pool spec review answers", "the pool hash's review"); review ids below without a prefix
are that round's (`F-n`, `A-n`, `E-n`; the hash review's `CF-n`). Revised again after Fable's re-review (`R-n`: the
`LINEAGE` nullifier `C_10(ρ, nk)`, the delivery anchor, step A's credit checks, the scan of pending deposits) and the
owner's answers to Q5–Q7 (ARCH-POS-31 Change, "PQZ pool spec, after its fix round and Fable's re-review"). Docs only: no
build plan. **PQZ ≠ Zether:** this is the PQZ pool; the Zether pool is a separate design with its own spec on branch
`zether-anonymity`, and nothing here applies to it.

Rule ids `PQP-<n>` are this spec's. Figures: **[measured]** the spike's runs (`pqz-core/research/pool-spike/runs/`,
file named), forge 1.9.0 `isolate = true`; **[computed]** a formula over measured inputs; **[estimate]** a figure from
stated assumptions. Every precompile price is the `R_REG` PQZH row (3,322,000 gas) until the one calibration: an
estimate for these circuits. A point the rulings do not settle is a **controller call** (§17); questions for the owner
are §18.

**Contents**

1. [Rulings this spec follows](#1-rulings-this-spec-follows-owner-not-reopened)
2. [Scope](#2-scope-specified)
3. [The token property and its creation options](#3-the-token-property-and-its-creation-options-specified)
4. [State](#4-state-specified)
5. [The hash and the note](#5-the-hash-and-the-note-specified)
6. [Entry points](#6-entry-points-specified)
7. [Relations and their statements](#7-relations-and-their-statements-specified)
8. [The precompile path](#8-the-precompile-path-specified)
9. [The `OFFCHAIN` path](#9-the-offchain-path-specified)
10. [Gas](#10-gas-specified-calibration-open)
11. [Regulated kinds and `CHAIN_DERIVED`](#11-regulated-kinds-and-chain_derived-specified)
12. [Security](#12-security-specified)
13. [Privacy: what each step reveals](#13-privacy-what-each-step-reveals-specified)
14. [SDK, node and wallet](#14-sdk-node-and-wallet-specified)
15. [Vectors planned](#15-vectors-planned-specified)
16. [Flows](#16-flows)
17. [Controller calls](#17-controller-calls)
18. [Open questions for the owner](#18-open-questions-for-the-owner)

## 1. Rulings this spec follows (owner; not reopened)

From ARCH-POS-31 (2026-11-29), its Change (2026-11-30) and the coordinator's relays of 2026-11-30:

1. The pool is a **token property fixed at creation** on the PQZ kinds; PQZ and Zether pools stay separate designs.
2. **Hidden amounts from the start.** The hidden deposit is **two transactions, one SDK operation**: step 1 an ordinary
   op 1 to the pool sink whose `pqzAuth` binds a **hiding commitment `c = H(β ‖ p)`** of the new leaf, step 2
   `R_NOTE_IN` with **no signature** (anyone may send it), its label from state; step 2 refers to the step-1 credit and
   consumes it once; the credit never expires and is recovered from the seed and the chain. The **hidden withdraw ships
   in the same release**: one transaction at `n2304-kmax4096` (the merged circuit), two at `n2560-kmax16384` (step A +
   step B) and with the auditor link.
3. **Public deposits are an option, off by default:** fixed denominations, a list set at creation; no variable public
   amount.
4. **Withdraw authority is the zero-knowledge proof of `nk` alone** (no UA signature); the context word binds
   recipient, amount, relayer and fee; the recipient is any UA or address. Deposits (the public deposit, the hidden
   deposit's step 1) and ragequit are signed by the depositor UA, which must be a [CTR-PQZ-12](../../contracts/pq-zero-knowledge.md#CTR-PQZ-12) holder
   (`UAPqzHolder`); the signature is checked on the UA's path ([CTR-UA-23](../../contracts/accounts.md#CTR-UA-23)).
5. **Ragequit, a creation option with two values.** Default `LINEAGE`: a withdraw's change note keeps the spender as
   owner (`owner2 = a`); a deposit made for another owner has no ragequit (a stated limit). Option `CREATOR`: the
   depositor may also ragequit a note it created for another owner, with its signature and the opening, without the
   owner's `nk`; the nullifier comes from the creator's per-note secret with the leaf index and the per-pool constant,
   so a ragequit and a withdraw of one note publish one nullifier; a note may be passed on once only, so every note
   stays ragequittable by its depositor.
6. **Pool sink:** a key expanded from a public seed, no known secret, never rolled or spent, its credits in state; not
   a UA.
7. **Auditor link** (deposit ↔ withdraw, encrypted to the auditor key and proven): an option, off by default; with it
   on, a withdraw is two transactions and its payout is released only by the link transaction (2026-11-30, §18 Q6).
8. **Delivery records in contract state**, wrapped to the recipient's **payment KEM key** in its own registry record
   space (a registry release), one key per family (`pqz-pool` here), each with its own version and rotation, derived
   on its own seed path; the delivery KDF carries the family label; ML-KEM-1024 + X25519 runs in clients only; a record
   the recipient cannot open is the payer's to resend (the note stays in the pool), and the SDK shows it.
9. **Regulated kinds 12 / 13** may take the property, with `CHAIN_DERIVED` mandatory. `FORCE` does not reach value in
   the pool (an accepted risk). The issuer excludes a label by a governance call with a non-zero `ref`; ragequit stays
   open; a frozen depositor ragequits to its own account, where the value stays frozen. **Neither `PAUSE` nor `FREEZE`
   is required** on a pool token: without `FREEZE` the token has no exclusion; without `PAUSE` an exclusion can be
   delayed (stated limits, PQP-71).
10. **Tree depth 32, the last 30 roots accepted.** The association-set provider is optional, off by default.
11. **Hash:** an algebraic hash over `F_q` (S-box `x^3`), both external-matrix variants a creation option, the Cauchy
    MDS variant the default; the inputs that would absorb two sponge blocks (the precommitment, the `LINEAGE`
    nullifier) use the one-permutation compression with its own domain tag. Its pre-spec review is the AI review
    (Fable's and Codex's); an external cryptanalysis review is a gate before `scaas-mainnet` only. The SIS hash is a
    precompile op a chain switches on or off; off wherever the 2^24 cap applies (the SCaaS testnet included).
12. **Layout L3** for every relation with encryption groups, at every set. `n2304-kmax4096` is the design set; the
    other PQZH sets serve customers who ask; `n2816-kmax65536` has no pool.
13. **Verification paths:** every pool proof is PQZH, on the PQZ precompile (`PRECOMPILE`) or by the verifier UA's
    verdict (`OFFCHAIN`, threat T27 accepted); the precompile gains the relations through `pqz-ffi` / `stmt`,
    `scaas-pqz-verifier` gains them for `OFFCHAIN` pool tokens. The public deposit, the tree, the root window, the
    nullifier set, the association roots and the delivery records need no proof.
14. **The 2^24 cap stays** on the SCaaS testnet (EIP-7825); regular gas against the cap, regular + state against the
    block (ARCH-POS-33).
15. **Never lose ciphertext; never a decryption oracle** (ARCH-POS-13).

## 2. Scope (SPECIFIED)

In: the property and its options (§3), state (§4), the hash and the note (§5), every entry with named parameters,
checks in order and errors (§6), each relation's statement (§7), the precompile and `OFFCHAIN` paths (§8, §9), gas
(§10), regulated kinds (§11), security and privacy (§12, §13), SDK / node / wallet duties (§14), vectors (§15). Out: a
build plan; the SIS-hash relations (PLANNED, PQP-12); the Zether pool; non-EVM families (only EVM has PQZ tokens with
this property today; a family that gets it takes these rules in its own round).

Existing rules this spec changes when built (each needs its component-doc text then): `ConfidentialConfig`
(PQP-1); [CTR-PQZ-07](../../contracts/pq-zero-knowledge.md#CTR-PQZ-07) and the credit path (a credit to the sink is a
sink record, not a pending slot, PQP-5); [CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29) (a pool entry's
verdict carries the pool's PQZH id, PQP-61); [CTR-PQZ-30](../../contracts/pq-zero-knowledge.md#CTR-PQZ-30) (the
verifier's sink-key check, PQP-62); [CTR-PQZ-21](../../contracts/pq-zero-knowledge.md#CTR-PQZ-21) /
[CTR-PQZ-22](../../contracts/pq-zero-knowledge.md#CTR-PQZ-22) (new entries, relay allow-lists); the precompile table of
§9.1 there (ops 8–14, PQP-50); `accounts.md` (the payment KEM record space, PQP-80); the verifier-service spec's op map
(VS-3, PQP-63) and its `poolNoteIn` authentication (a `requestSig`, no `poolAuth`); `TokenConfig`'s encoding for every
kind (a factory catalogue release); `typed_ops.json`, `selector_audit.json`, `mtxSelectors` / `_uaAllowed` and the
node's allow-lists (PQP-94); the `LinkClosure` release pins of the linked libraries (PQP-4). Size (A-21): about 13 entries
and 15 views on a token already above 64 KiB (`WrappedPqzToken` in `_above64KiB`), and two hash libraries per set; the
libraries' and the token face's bytecode are measured before a plan is written, against the 131,072 B ceiling.

## 3. The token property and its creation options (SPECIFIED)

<a id="PQP-1"></a>**PQP-1 — The property.** `ConfidentialConfig` gains one field `PqzPoolConfig pqzPool`, valid on kinds
4 `NORMAL_PQZ`, 5 `WRAPPED_PQZ`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`; a non-empty value on any other
kind reverts `ConfigFieldForOtherKind`. Read at `initialize`, stored, immutable: a different pool is a different token.

```solidity
struct PqzPoolConfig {
    bool enabled;             // false: no pool; every other field zero / empty
    uint8 hashMatrix;         // 0 CAUCHY_MDS (default, R_F = 10), 1 POSEIDON2 (R_F = 14) (PQP-10)
    uint8 hashKind;           // 0 ALGEBRAIC (the only value accepted today); 1 SIS reserved (PQP-12)
    uint8 ragequitMode;       // 0 LINEAGE (default), 1 CREATOR (PQP-32)
    uint8 associationMode;    // 0 ALL (default), 1 CHAIN_DERIVED, 2 NAMED_ASP (PQP-71)
    bytes32 aspUA;            // NAMED_ASP only, else 0
    bool auditorLink;         // false by default (PQP-36)
    uint64[] denominations;   // public deposits (PQP-24); empty = off, the default
    uint64 maxFee;            // the largest relayer fee of a pool entry (PQP-26); 0 = no bound; non-zero on 12 / 13
}
```

<a id="PQP-2"></a>**PQP-2 — Creation checks**, in order; each failure `PoolConfigInvalid(uint8 field)` with the field's
1-based position: disabled with any non-zero field; `hashMatrix > 1`; `hashKind ≠ 0`; `ragequitMode > 1`;
`associationMode > 2`; `CHAIN_DERIVED` on kinds 4 / 5 (no freeze to admit or exclude by) or anything but
`CHAIN_DERIVED` on kinds 12 / 13; `aspUA` set without `NAMED_ASP`, or `NAMED_ASP` with `aspUA` zero or not a registered
CTR-PQZ-12 holder; `auditorLink` on a token whose `auditorMode` is `NONE`; `denominations` longer than 8, not strictly
increasing, a zero entry, or an entry above `maxShielded`; `maxFee` zero on kinds 12 / 13 (review A-8). Then the set: a token at `n2816-kmax65536` (no PQZH, `x^3` no
permutation of its field) reverts `PoolUnsupportedSet()`. Then the chain (PQP-51, PQP-60): a `PRECOMPILE` token whose
precompile's pool self-test (op 13, PQP-51) fails or is absent reverts `PoolUnsupportedOnThisChain()`; a
`CHAIN_DERIVED` token with `hashMatrix = 0` where `poolAssocStep()` is 2 (PQP-3) reverts `PoolConfigInvalid(2)` (owner
2026-11-30: such a token takes the Poseidon2-matrix variant).

<a id="PQP-3"></a>**PQP-3 — Fixed at `initialize`:** the pool constant `π` (PQP-6), the sink key `pk_pool` (PQP-5), the
pool's proof-system id `poolPsid` (the set's id for `hashMatrix`, PQP-51), the empty-tree root pushed into the root
window, under `CHAIN_DERIVED` the empty association root pushed into its window, and the **hidden withdraw's form**
`poolWithdrawForm()` (1 merged, 2 two-step; review A-1, F-5, E-3): merged only when `associationMode = ALL`,
`auditorLink` is off and the set is `n2304-kmax4096` or `n2048-kmax1024`; two-step otherwise (every association mode,
every kind 12 / 13 token, the link, `n2560-kmax16384`). The merged circuit with an association path is ≈ 16.9 M at the
design set, over 2^24, and ≈ 16.2 M at `n2048-kmax1024`, under the ≈ 1 M headroom rule [estimate, §10]. The SDK reads the
view; the entry of the other form reverts `PoolWithdrawForm(uint8 form)`. Under `CHAIN_DERIVED`, **where the association
leaf is inserted**, `poolAssocStep()` (owner 2026-11-30, §18 Q5): 1, at step 1, where step 1 fits 2^24, i.e. where the
chain has the ML-DSA precompile (read at `initialize` from the registry's verification path for ML-DSA, CTR-UA-23: the
precompile, or the Solidity verifier); 2, at step 2, otherwise, with `hashMatrix = 1` required (PQP-2). Either way the
hidden deposit stays two transactions and the association index is `depositNo`. If the calibration (PQP-53) prices L3 above
the floor-binding price (≈ 6.2 M at the design set), the same constant moves to two-step by a new release (ARCH-POS-31,
layout L3).

## 4. State (SPECIFIED)

<a id="PQP-4"></a>**PQP-4 — Namespace and code.** Pool state lives in the token, in its own ERC-7201 namespace
`scaas.pqz.pool` (pinned in `test/v2/layout/`), beside `scaas.pqz`. Nothing of it is a UA record. The pool bodies and the
hash live in linked external libraries, the state in the token (owner, §18 Q4); each library is a `LinkClosure` release
pin.

<a id="PQP-5"></a>**PQP-5 — The sink.** `POOL_SINK = keccak256("scaas.pqz.pool.sink.v1")`, a reserved `bytes32` that no
UA id equals (no known preimage), used as `toUA` of a step-1 transfer. Its key `pk_pool` (`N` coefficients, `PqzCt.PK`
bytes) is expanded at `initialize` from the public seed `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid,
token))`: 8-byte big-endian words of `keccak256(seed ‖ be64(ctr))`, `ctr` from 0, each masked to the set's `LOG2Q`
bits and accepted below `q` (the spike's `expand`, PQP-6's method), and stored once by SSTORE2 as PQZ keys are; every
reader can recompute it. A uniform MLWE key has a short secret with negligible probability, so nobody knows one. The
token's key read for `POOL_SINK` returns this pointer **only inside `mtxPoolDepositHidden`**; the registry is never
asked. **Reserved ids** (review A-13, E-9): every other entry that names a receiver or a fee recipient refuses
`POOL_SINK` (`PoolSinkReserved()`): op 1 and op 7 legs, `mtxShield`, every pool payout and every fee recipient; pool
payouts and fee recipients also refuse `SHIELD_POOL` and `UA_POOL` (the ledger's `ShieldPoolNotPayable` /
`UAPoolNotPayable`, which `prepareBurn` checks for `mtxUnshield` and the pool checks itself). A test per entry. Credits to
the sink are **sink records**, never pending slots:

| `sinkCredit[depositNo]` | Type | Role |
|---|---|---|
| `blob`, `uOff`, `vOff` | as a pending slot ([§7.1](../../contracts/pq-zero-knowledge.md#71-state-per-ua-token)) | where step 1's `u`, `v_t` sit in its op blob; the ciphertext stays in state ([CTR-PQZ-07](../../contracts/pq-zero-knowledge.md#CTR-PQZ-07)) |
| `consumed` | bool | set by step 2, once |

No entry rolls, debits, decrypts or proves from the sink; `totalShielded` does not move at step 1 (the value stays
shielded, PQP-9).

<a id="PQP-6"></a>**PQP-6 — The pool constant.** `π` = six field words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖
token(20) ‖ be64(ctr))` read as the spike's `hash::pool_dom` (8-byte words masked to `LOG2Q` bits, accepted below `q`),
derived once and stored (two slots). It is in the domain of every hash of the pool except the address (PQP-11), so a
proof, a note or a nullifier of one pool is void in another.

<a id="PQP-7"></a>**PQP-7 — The note tree.** One append-only tree of depth 32 (PQP-11's compression): `nextIndex` (an
insert at `2^32` reverts `TreeFull()`, in the reference code too: hash review CF-9), `frontier[32]`, every leaf in state
(`leaves[i]`, two slots: a wallet rebuilds a path from state alone), and a ring of the last 30 roots (`roots[30]`,
`rootCount`). The empty subtrees `z_0 = 0^8`, `z_(h+1) = C(z_h, z_h)` are code constants; `root()` before the first insert
is `z_32`, written into the ring at creation (CF-2). A root is known when it is one of the last `min(rootCount, 30)`
pushed; every insert pushes one.

<a id="PQP-8"></a>**PQP-8 — Digests.** A digest is 8 field words. On chain it is `struct PqzPoolDigest { uint256 w0;
uint256 w1; }`, `w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`, `w1` the same for `e4 … e7`: one canonical packing; a lane
`≥ q` reverts `PoolNotCanonical()` at every entry. In a statement a digest is 8 `be8` words. The nullifier set is keyed by
`keccak256(abi.encode(nf))`. A per-build **salt** (`bytes16`, fresh OS randomness per proof build, review F-1) enters a
statement as two field words `be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q`.

<a id="PQP-9"></a>**PQP-9 — Records.**

| Record | Key | Fields | Written by |
|---|---|---|---|
| deposit | `depositNo` (`depositCount`, from 0; `depositCount < 2^32`, else `PoolDepositsFull()`, so `n < q` at every set: hash review CF-8, review F-7) | `depositor bytes32`, `entryRef bytes32` (hidden), `salt bytes16`, `sendCounter uint64` and `keyVersion uint64` (hidden: the depositor's at step 1, for recovery, review A-18), `commitment PqzPoolDigest` (hidden: `c`, PQP-20; public: the precommitment `p`, PQP-24: a delivery's anchor, PQP-81), `leafIndex uint32`, `source uint8` (1 hidden, 2 public), `status uint8` (1 in the sink, 2 in the tree), `denomination uint64` (public), `excluded bool` | step 1 / public deposit; step 2 sets `leafIndex`, `status` |
| deposits of a UA | `(depositor, i)` | `depositNo` | the same: `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, for recovery from state |
| nullifier | `keccak256(nf)` | `kind uint8` (1 withdraw, 2 ragequit, 3 step A), `changeIndex uint32`, `w uint64` (public, else 0), `fee uint64`, `salt bytes16`, `outBlob address` (a hidden payout's op blob, else 0), `vMemo` (two field words, `CREATOR` only, PQP-33) | withdraw, ragequit; two to three slots |
| step A | `keccak256(nf)` (two-step form only) | `cw`, `recipient`, `wMemo bytes8`, `feeB uint64`, `consumed` (the salt is the nullifier record's) | step A; step B consumes |
| delivery | `deliveryCount` | `leafIndex uint32` (`2^32 − 1` while a hidden deposit is in the sink: then the deposit record's), `depositNo uint64` (the token's for a deposit; `2^64 − 1` for a withdraw's change and a resend, PQP-39), `pointer address` (SSTORE2 of the record, PQP-81) | step 1, the public deposit, withdraws, `mtxPoolDeliver` |
| association (`CHAIN_DERIVED`) | — | a second depth-32 tree of `H_5(label)` at index `depositNo`, `assocRoots[30]`, `assocEpoch`; where `poolAssocStep() = 1` a frontier (deposits land in `depositNo` order), where 2 every node on an inserted leaf's path (two slots each, keyed by level and index; an unwritten node is the empty subtree `z_h`), since step 2s land in any order; leaves derivable from the deposit records (inserted iff admitted, not excluded and, where 2, `status = 2`), not stored again | step 1 (1) or step 2 (2), public deposit, exclusion |
| association (`NAMED_ASP`) | — | `aspRoots[30]`, `aspSeq` | `mtxPoolPostAspRoot` |
| auditor link | `keccak256(nf)` | `linkCommit`, `feeL uint64`, `linked bool`, the link ciphertext's op blob pointer (PQP-36) | a withdraw / step A with the link writes the commitment; `mtxPoolLink` the rest |

**Accounting.** Step 1 moves value from the depositor's `acc` into a sink record: `totalShielded` unchanged. A public
deposit moves `d · shieldScale` public units into `SHIELD_POOL` and adds `d` to `totalShielded` (the `maxShielded` cap
as `mtxShield`). A public payout and every relayer fee (`fee`, `feeB`) move public units out of `SHIELD_POOL` and
subtract from `totalShielded`; a hidden payout is a PQZ credit (no units move). The sink is never debited. Invariant
tested: Σ deposits = Σ (w + fee + feeB + feeL) + Σ ragequits + Σ live note values, with `balanceOf(SHIELD_POOL) ==
totalShielded · shieldScale`.

## 5. The hash and the note (SPECIFIED)

<a id="PQP-10"></a>**PQP-10 — The permutation per set**, as built and measured in the spike (hash note §3–§5; generator
`gen_params.py`, constants and checks unchanged by this spec): width 16 over the set's `F_q`, S-box `x^3`, Poseidon2's
layout with internal layer `J + diag(μ)`, initial external layer included.

| Set | `q` | `hashMatrix = 0`: Cauchy MDS `(R_F, R_P)` | `hashMatrix = 1`: Poseidon2 matrix `(R_F, R_P)` | Constants label |
|---|---|---|---|---|
| `n2304-kmax4096` (design set) | 61,275,424,977,257 (46 bits) | (10, 35), 195 S-boxes | (14, 35), 259 | `SCAAS-POOL-HASH-Q46-T16-X3-V0` / `…-X3-P2-V0` |
| `n2560-kmax16384` | 2^50 − 42,310,535 | (10, 38), 198 | (14, 38), 262 | `…-Q50-…` |
| `n2048-kmax1024` | 2^42 − 215 | (10, 32), 192 | (14, 32), 256 | `…-Q42-…` |
| `n2816-kmax65536` | 2^54 − 327 | none (`gcd(3, q − 1) = 3`) | none | — |

Constants by the generator from `SHAKE256(L ‖ "/rc" | "/me" ‖ be32(k) | "/mu" ‖ be32(k) | "/iv")` with rejection
sampling, the Cauchy matrix and `μ` accepted only when the characteristic polynomial of every power `M^i`,
`i ≤ max(2t, R_P)`, is irreducible of degree 16 (no invariant subspace); `M_4` of the variant checked MDS mod `q`. The
generator moves into `pqz-core/params/sets/` beside `gen_set.py`, writes the Rust and Solidity outputs per set and variant
(PQZH has no C core), and its `--check` (byte-identical regeneration and the Python cross-check of
every vector row, tagged compressions included) joins CI. Hand edits of the outputs are refused as for `PqzSet.sol`.
**Review** (owner 2026-11-30, ARCH-POS-31 Change, review F-9): the review before this spec is the AI review (Fable's of
the study, Codex's of the study, its parameters, generator and implementations; hash note §8.1); an external
cryptanalysis review of both variants is a gate before `scaas-mainnet` only, with the other production gates.

<a id="PQP-11"></a>**PQP-11 — Modes and uses.** Tree node `C(l, r) = first 8 of P(l ‖ r) + l`. Sponge `H_tag(dom; m)`
for fixed-length inputs of at most 19 words: capacity word 8 = tag, word 9 = `len(m)`, words 10–15 = `IV + dom`; rate
8, absorb by addition, output the first 8 words (hash note §3.2). **Tagged compression** `C_tag(x, y; dom) = C(x, y + κ)`,
`κ = (tag, 16, IV + dom)`, for a 16-word input in one permutation (owner 2026-11-30, hash review CF-1: a two-block
sponge's generic preimage level is half the capacity's, ≈ 122 bits quantum at the design set; one permutation keeps the
one-block level, ≈ 183 bits). Tags and uses (`π` = PQP-6; every field word `< q`):

| Tag | Mode | Name | Input (words) | `dom` | Permutations |
|---|---|---|---|---|---|
| 3 | sponge | address `a = H_3(nk)` | `nk` (8) | 0: one static address serves every pool | 1 |
| 7 | tagged compression | precommitment `p = C_7(a, ρ)` | 8 + 8 | `π` | 1 |
| 1 | sponge | leaf `cm = H_1(v_lo, v_hi, β, label, p)` | 19 | `π` | 3 |
| 10 | tagged compression | nullifier, `LINEAGE`: `nf = C_10(ρ, nk)` (the shift on `nk`) | 8 + 8 | `π` with the leaf index added to word 0 | 1 |
| 2 | sponge | nullifier, `CREATOR`: `nf = H_2(ρ)` | 8 | `π` with the leaf index added to word 0 | 1 |
| 6 | sponge | label `H_6(depositNo)` | 1 (`< 2^32`) | `π` | 1 |
| 5 | sponge | association leaf `H_5(label)` | 8 | `π` | 1 |
| 4 | sponge | amount commitment `c_w = H_4(w_lo, w_hi, ρ_w)` (step A) | 10 | `π` | 2 |
| 8 | sponge | `CREATOR` secret chain `ρ_next = H_8(ρ)` | 8 | `π` | 1 |
| 9 | tagged compression | `CREATOR` value pad `C_9(ρ′, nf)`, first two words | 8 + 8 | `π` with the salt's two words added to words 0, 1 | 1 |
| 11 | tagged compression | step-1 commitment `c = C_11(p, (β, 0^7))` | 8 + 8 | `π` | 1 |
| 12 | tagged compression | the auditor link's commitment `cl = C_12(ρ_l, (n, 0^7))` (PQP-36) | 8 + 8 | `π` | 1 |

A note is `(v, β, label, a, ρ)`: `v < 2^64` as two 32-bit limbs, `β ∈ {0, 1}` the passed flag (always 0 in `LINEAGE`),
`label` its deposit's, `a = H_3(nk)` its owner, `ρ` a per-note secret. **The precommitment `p` is new against the
spike** (whose leaf hashed `a` and `ρ` directly): a public deposit's leaf is hashed by the contract (ruling 13), which
must not see `a` or `ρ` (a public `ρ` gives away the `CREATOR` nullifier; a public `a` publishes a stealth recipient's
address), so the depositor gives `p` and the contract hashes `H_1(v, β, label, p)`. With the tagged compression the
leaf with its precommitment costs the spike's 4 permutations, and the `LINEAGE` nullifier one fewer (§10). The tags of
the tagged compressions are never sponge tags; the three modes are one compression on different inputs (hash note §3.2,
CF-5: `H_tag(m) = C(m, κ_8) − m` for one block), kept apart by position (fixed depth; every value read only by the one
hash or set that consumes it) and by the **shift rule** (Fable re-review R-1): `C_tag(x, y; dom) = C(x, y + κ)` adds
the capacity, and so the domain, to `y`, so whoever chooses `y` chooses which domain and which other hash's input the
value lands in; `y` is chosen only by a party that knows every input of the hash, or fixed by the relation. Tag 7
shifts `ρ` (the payer knows `a`), tag 9 shifts `nf` with the withdrawer's salt (the withdrawer knows `ρ′`), tag 10
shifts the owner's `nk` (the payer chooses only `ρ`, the unshifted block), tags 11 and 12 shift `(β, 0^7)` and `(n,
0^7)`, chosen by the one party that knows every input. With the old
`C_10(nk, ρ)` a payer's `ρ = κ_3 − κ_10` made `nf = a + nk` and gave the payee's `nk` away at its first spend, and a
`ρ` shifted by the index difference gave two notes one nullifier (R-2). Tags alone do not keep uses apart. The property
each use needs and its level are in hash note §3.3. The SIS hash is not a mode here.

<a id="PQP-12"></a>**PQP-12 — The SIS hash** (PLANNED): a precompile op a chain switches on (no per-transaction cap,
blocks large enough for its ≈ 569 KB depth-32 path [measured, `runs/2026-11-30-fix-sis.txt`]) or off. Under the 2^24
cap it is off, so `hashKind = 1` is refused today (PQP-2); its relations, ids and precompile op are a later spec.

## 6. Entry points (SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing), `nonReentrant`, checks before effects, relayable by
anyone with a fee of 0 too: called directly, or through the token's generic self-call like every PQZ entry
([CTR-PQZ-21](../../contracts/pq-zero-knowledge.md#CTR-PQZ-21); an outer `UAEnvelope` fee from the signer's public
balance may be 0), except that a withdraw with `relayer ≠ 0` is a direct call (through the self-call `msg.sender` is the
token, so `PoolNotRelayer()`; review A-15). No pool selector is batchable (`mtxBatch` / `uaBatch` refuse them,
`MtxNotBatchable`). Signed structs are typed EIP-712 in the token's own domain (`"SCaaS PqzToken"`, `"1"`, chain id,
token, salt `chainUid`), the token building each struct from the arguments and hashing every `bytes` itself; every
pool signature goes through `registry.requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, auth)` with `PURPOSE_PQZ_POOL =
keccak256("scaas.ua.purpose.pqz-pool.v1")`, and the signer must be a CTR-PQZ-12 holder (`UAPqzHolder`). Typehashes are
pinned (`*TypehashIsPinned`). Every proof-carrying entry takes `PqzSignedVerdict pqzVerdict` last (empty on
`PRECOMPILE`, [CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29)).

**Common checks**, first, in order, on every pool entry whose struct carries the field (every entry below except
`mtxPoolDeliver`, which has only the first and the last; the exclusion carries `chainUid` only): the pool enabled
(`PoolDisabled()`); `token == this` (`PoolTokenMismatch()`); `chainUid` the token's (`ChainUidMismatch(expected, got)`);
`block.number ≤ validUntilBlock` (`PoolExpired()`); every digest argument canonical (`PoolNotCanonical()`). `PAUSE`
(bit 7) refuses the deposits (step 1, public) and the withdraws (public, merged, step A); step 2, step B, ragequit, the
exclusion, `mtxPoolDeliver` and `mtxPoolPostAspRoot` stay open (no value leaves a holder by them, or it leaves to the
depositor's own account). **The context word** `ctx` of a relation is the EIP-712 `hashStruct` of the entry's named
struct below (without proof or signature), computed by the token and put in the statement (§7): the transcript binds
it, no circuit row needs it. **Fee rules** (review A-8, E-2), on every entry that pays a fee (`fee`, `feeB`): `fee > 0`
⇒ `feeRecipient ≠ 0` (`PoolFeeRecipient()`); `fee ≤ maxFee` when `maxFee ≠ 0` (`PoolFeeTooHigh()`); the fee recipient is
not a reserved id (PQP-5); on kinds 12 / 13 the fee recipient passes the freeze check (CTR-AS-05) and the token's
receiver check (CTR-AS-07, its error), as a recipient does. **Mode fields**: a non-zero `vMemo` or a non-empty
`delivery` on a `LINEAGE` withdraw reverts `PoolFieldForMode()`; under `CREATOR` `vMemo`'s lanes 2–7 are zero (only
lanes 0, 1 carry the memo; `PoolNotCanonical()`, Fable re-review R-7).

### 6.1 Hidden deposit, step 1: op 1 to the sink

<a id="PQP-20"></a>**PQP-20 — `mtxPoolDepositHidden(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery
delivery, bytes proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)`** and its `UAEnvelope` twin: the
arguments of `mtxConfidentialTransferSingle` with `t.toUA` required to be `POOL_SINK` (else `PoolSinkRequired()`), plus
the hiding commitment `c = C_11(p, (β, 0^7); π)` of the new note (PQP-11; owner 2026-11-30, review F-2) and an optional
delivery to the payee (PQP-81; empty for a self-deposit). It runs the op-1 path — relation `R_TX` / `R_TX0` (PQZL),
`PqzAuth` with `proofHash` (gas-8037's release) over a statement whose `to` word is `POOL_SINK` and whose `pk_t` is
`pk_pool`; on an opening token `openingTo` is empty for the sink (it reads nothing) and `openingAuditor` as op 1 — with
one change to the statement: **its `memoHash` word** (header word 19, a hashed word: no circuit row reads it) is
`keccak256(abi.encode(m₁, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`, with `m₁` the word op 1
would carry (CTR-PQZ-23, -34, -40) and `POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1")`. So the depositor's
`pqzAuth` (whose typed `PqzAuth` digest carries the header words verbatim) and the proof's transcript both bind the
commitment and the delivery, with no new statement word: the `R_TX` layout, its `proofSystemId` and its vectors stay;
the token, `pqz_kat.py`, the clients and the verifier compute the folded word (the statement view
`poolDepositHiddenStatement(t, commitment, delivery)`, PQP-61). The op-1 checks the sink replaces (review A-13):
registration and `PqzhHolderKind` of the receiver, the receiver's key version, CTR-AS-07's receiver check on kinds
12 / 13 (the depositor's admission takes its place), the pending slot and its `Credited` event. Then, in order after
op 1's own checks:

1. `depositCount < 2^32` (`PoolDepositsFull()`); the delivery well formed (PQP-81, `DeliveryMalformed()`).
2. Under `CHAIN_DERIVED`: the depositor's admission (PQP-70); a refusal `PoolNotAdmitted(ua)`.
3. Effects: the leg's credit becomes `sinkCredit[n]` (no pending slot), `n = depositCount++` (so the label
   `H_6(π; n)` is fixed here, in state); the deposit record (`source = 1`, `status = 1`, `entryRef`, `salt = t.salt`,
   `sendCounter`, the depositor's key version, `commitment`), the per-UA list; the delivery record (`depositNo = n`,
   `leafIndex = 2^32 − 1`) if one is given; under `CHAIN_DERIVED` with `poolAssocStep() = 1` the association leaf
   `H_5(H_6(π; n))` inserted (its root pushed; §18 Q5). Event `PoolDepositPending(n, depositor, entryRef)`.

Everything op 1 stores (the op blob, the memo, the auditor copy) is stored as for any transfer, so the depositor's seed
recovers the credit's randomness (CTR-PQZ-23) and the auditor on `FULL` reads the amount.

### 6.2 Hidden deposit, step 2: `R_NOTE_IN`

<a id="PQP-21"></a>**PQP-21 — `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, PqzSignedVerdict pqzVerdict)`**, no
signature (owner 2026-11-30, §18 Q3), with

```solidity
struct PqzPoolNoteIn { bytes32 chainUid; address token; uint64 depositNo; PqzPoolDigest leaf; uint64 validUntilBlock; }
```

Checks, after the common ones: the deposit record exists with `source = 1` (`PoolCreditUnknown(depositNo)`),
`sinkCredit[depositNo]` not consumed (`PoolCreditConsumed(depositNo)`); the statement built from state (§7.2: `π`, the
label `H_6(π; depositNo)`, the record's `commitment`, `pk_pool`, the credit's `u`, `v_t`; only `cm = n.leaf` from
calldata) and the proof verified (PQP-60; `ProofRejected()`); `nextIndex < 2^32` (`TreeFull()`). Effects: the credit
consumed, the leaf inserted (root pushed), `status = 2`, `leafIndex`; under `CHAIN_DERIVED` with `poolAssocStep() = 2`
the association leaf `H_5(label)` written at index `depositNo` (its 32 siblings read from the stored nodes, the 32 nodes
on its path rewritten, the root pushed), unless the record is `excluded` (then no association leaf; the note can only
ragequit). No compliance read here: admission was decided at step 1 (PQP-70). Event `PoolDeposited(depositNo,
leafIndex, leaf)`.
Step 2 has no deadline and may be retried until it lands; **anyone may send it**, and whoever sends it, the same leaf
lands (a copy sent first only makes the honest sender's transaction revert, at the calldata floor, ≈ 13.3 M, and the
copier pays the same: informational, PQP-94's "only for a requester it serves" is the control; Fable re-review R-7):
the commitment fixes `(β, p)`, the credit fixes `v` (the digits, research note §9.1), the state fixes the label,
so `cm = H_1(v, β, label, p)` is a function of state, and only a holder of `(β, p)` can prove it. That is the depositor:
on an opening token the auditor holds the credit's randomness and digits (CTR-PQZ-40) but not `p`, so it cannot prove
step 2 (review E-11). No race is reopened (owner condition, 2026-11-30): the label is fixed at step 1's landing, before
step 2 is proved, and nothing step 2 proves depends on the order of other deposits; `ctx` binds `validUntilBlock`, and
the delivery is step 1's (signed), so a relayer of step 2 can refuse or delay it, never change it. Open under `PAUSE` and
`FREEZE` (no value leaves the depositor; admission was decided at step 1, PQP-70).

### 6.3 Public deposit (option)

<a id="PQP-24"></a>**PQP-24 — `mtxPoolDepositPublic(PqzPoolPublicDeposit d, UASig poolAuth)`**, no proof:

```solidity
struct PqzPoolPublicDeposit {
    bytes32 chainUid; address token; bytes32 depositor; uint64 denomination; uint8 passed;
    PqzPoolDigest precommitment; bytes16 salt; PqzPoolDelivery delivery; uint256 batch; uint256 nonce;
    uint64 validUntilBlock;
}
```

Checks, after the common ones: denominations enabled and `denomination` in the list (`PoolDenomination(d)`); `passed ≤
1`, and 0 under `LINEAGE` (`PoolFieldForMode()`; review F-6, E-10: a `CREATOR` deposit for another owner sets 1); the
delivery well formed; `poolAuth` by the depositor (`AuthRejected()`, `UAPqzHolder`), its `(batch, nonce)` consumed from
the UA ledger's nonce map (the UA ledger's nonce error, as every UA signature,
[CTR-UA-18](../../contracts/accounts.md#CTR-UA-18)); `FREEZE` on the depositor refuses (the token's freeze error,
CTR-AS-05); under `CHAIN_DERIVED` admission (PQP-70); `maxShielded` (as `mtxShield`); the depositor's public balance
(the ledger's balance error); `depositCount < 2^32` (`PoolDepositsFull()`); `nextIndex < 2^32`. Effects: `denomination ·
shieldScale` public units into `SHIELD_POOL`, `totalShielded += denomination`, `n = depositCount++`, label `H_6(π; n)`,
leaf `H_1(d_lo, d_hi, passed, label, precommitment)` computed and inserted, the deposit record (`source = 2`, `status =
2`, `commitment = precommitment`), the association leaf under `CHAIN_DERIVED`, the delivery record (`depositNo = n`, the
leaf's index). Event `PoolDeposited`.

### 6.4 Withdraw

<a id="PQP-26"></a>**PQP-26 — `mtxPoolWithdraw(PqzPoolWithdraw w, bytes proof, PqzSignedVerdict pqzVerdict)`**, a
public amount, no signature:

```solidity
struct PqzPoolWithdraw {
    bytes32 chainUid; address token; PqzPoolDigest root; PqzPoolDigest aspRoot; PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf; PqzPoolDigest vMemo; bytes16 salt; bytes32 recipient; uint64 amount;
    address relayer; uint64 fee; bytes32 feeRecipient; PqzPoolDelivery delivery; PqzPoolDigest linkCommit; uint64 feeL;
    uint64 validUntilBlock;
}
```

`aspRoot` is zero under `ALL`, `vMemo` zero and `delivery` empty under `LINEAGE` (a change keeps its owner),
`linkCommit` and `feeL` zero without the link (PQP-36), `salt` fresh per build (PQP-8; it seeds the pad and the link). `relayer` names one address, the lane key the relayer will send from; a job bound to a lane that cannot
send needs a new proof (review E-16). Checks, in order: `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer()`);
the fee rules (§6); `amount + fee + feeL < 2^64` (`PoolAmountRange()`); `linkCommit` and `feeL` zero iff the token has
no link (`PoolFieldForMode()`); `recipient` not a reserved id (PQP-5); `root` known
(`UnknownRoot()`); under `CHAIN_DERIVED` / `NAMED_ASP` `aspRoot` in the association window of the current epoch
(`UnknownAspRoot()`), else zero (`PoolNotCanonical()`); the nullifier unspent (`NullifierSpent()`); the recipient passes
the token's freeze and receiver checks (CTR-AS-05, CTR-AS-07, their errors) on kinds 12 / 13; the statement (§7.3) and
the proof; the delivery well formed; `nextIndex < 2^32`. Effects: the nullifier record, the change leaf inserted (a zero
change too, so a full withdraw looks like a partial one), `amount` public units to `recipient` and `fee` to
`feeRecipient` out of `SHIELD_POOL` (as `mtxUnshield` pays its `recipient`), `totalShielded −= amount + fee`, the
delivery. **With the link** (PQP-36) only `fee` is paid here: the link record keeps `linkCommit` and `feeL`, the
nullifier record `amount` and `recipient`, and `mtxPoolLink` pays `amount` (and `feeL`) when it lands. Event `PoolWithdrawn(nf, changeIndex,
recipient, amount, fee)`.

<a id="PQP-27"></a>**PQP-27 — `mtxPoolWithdrawHidden(PqzPoolWithdrawHidden w, PqzPoolOutput out, bytes proof,
PqzSignedVerdict pqzVerdict)`**, the merged circuit, one transaction where `poolWithdrawForm() = 1` (PQP-3; else
`PoolWithdrawForm(2)`):

```solidity
struct PqzPoolWithdrawHidden {
    bytes32 chainUid; address token; PqzPoolDigest root; PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf; PqzPoolDigest vMemo; bytes16 salt; bytes32 recipient; uint64 recipientKeyVersion;
    address relayer; uint64 fee; bytes32 feeRecipient; bytes32 openingsHash; PqzPoolDelivery delivery;
    uint64 validUntilBlock;
}
struct PqzPoolOutput { bytes u; bytes vRecipient; bytes vAuditor; PqzOpening openingTo; PqzOpening openingAuditor; }
```

The merged form has no association root and no link (PQP-3). `vAuditor` is present iff `auditorMode ≠ NONE` (PQP-35);
the openings are present iff the token is an opening token
([CTR-PQZ-40](../../contracts/pq-zero-knowledge.md#CTR-PQZ-40)), `openingsHash = keccak256(abi.encode(openingTo,
openingAuditor))` (0 otherwise). Checks: as PQP-26 (without the association and link checks), plus **op 1's credit
checks for the recipient** (review A-9): a registered PQZ holder whose current key version at the token's scope is
`recipientKeyVersion` (`AccountNotRegistered(ua)`, `StaleKeyVersion`), `PqzhHolderKind`, `recipient ≠ auditorUA` when
`vAuditor` is present (`AuditorAsParty`), `u` not all zero (`ZeroU`), CTR-AS-07 on kinds 12 / 13; `out`'s lengths the
set's (`BadPayload()`), `openingsHash` matching. Effects: as PQP-26, except the payout is a PQZ credit (review A-10): one
op blob in **op 1's layout** `R ‖ P(v_f)` (CTR-PQZ-23; on an opening token CTR-PQZ-40's tail) with `R = salt ‖ P(u ‖
vRecipient) ‖ [P(vAuditor)] ‖ recipient`, `P(v_f)` and every sender-only field zero (a pool payout has no sender leg), the
openings where op 1 puts them, by SSTORE2; `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token,
nf))`, `entryPtr[entryRef]` = the blob; one pending slot of the recipient's queue (never refused, CTR-PQZ-06) and
`Credited(recipient, index, entryRef)` as op 1 emits; the nullifier record pointing at the blob; only `fee` leaves
`SHIELD_POOL`. Op-1 readers (the wallet, the auditor's `FULL` listing) parse the blob unchanged; the disclosure path
(`verifyTransferAmount(entryRef, leg, …)`) supports leg 0, the recipient's, only.

<a id="PQP-28"></a>**PQP-28 — The two-step hidden withdraw** where `poolWithdrawForm() = 2` (PQP-3: every association
mode, every kind 12 / 13 token, the auditor link, `n2560-kmax16384`, where the merged circuit is 18.03 M [computed,
`runs/2026-11-30-layouts.txt`]). **Step A** `mtxPoolWithdrawStepA(PqzPoolWithdrawStepA w, bytes proof, PqzSignedVerdict
pqzVerdict)`:

```solidity
struct PqzPoolWithdrawStepA {
    bytes32 chainUid; address token; PqzPoolDigest root; PqzPoolDigest aspRoot; PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf; PqzPoolDigest vMemo; bytes16 salt; bytes32 recipient; PqzPoolDigest cw; bytes8 wMemo;
    address relayer; uint64 fee; bytes32 feeRecipient; uint64 feeB; PqzPoolDelivery delivery; PqzPoolDigest linkCommit;
    uint64 feeL; uint64 validUntilBlock;
}
```

Checks as PQP-26, with `cw` in place of `amount` (`fee + feeB + feeL < 2^64`, the fee rules on `fee`, `feeB` and `feeL`), and
**every credit check that does not depend on step B's ciphertext** (Fable re-review R-5): the recipient's
registration, `PqzhHolderKind`, `recipient ≠ auditorUA` when the token carries the auditor copy (`auditorMode ≠ NONE`,
`AuditorAsParty`), and on kinds 12 / 13 CTR-AS-07's receiver check, **decided here** (a recipient refused later lands
its credit at step B anyway, where `FREEZE` holds it in its account; re-reading it at step B could leave `w` spent from
the pool and in no account, out of `FORCE`'s reach); the key version is read at step B; effects: the nullifier spent, the
change inserted, `fee` paid, the step-A record (`cw`, `recipient`, `wMemo`, `feeB`; the salt in the nullifier record).
`feeB` (review A-6) is in step A's conservation (`w + fee + feeB + v′ = v`, §7.3) and leaves `SHIELD_POOL` at step B, so
whoever sends step B is paid from the note, not by a second payer. **Step B** `mtxPoolWithdrawStepB(PqzPoolWithdrawStepB
b, PqzPoolOutput out, bytes proof, PqzSignedVerdict pqzVerdict)`, no signature, anyone may send it:

```solidity
struct PqzPoolWithdrawStepB {
    bytes32 chainUid; address token; PqzPoolDigest nullifier; uint64 recipientKeyVersion; bytes32 openingsHash;
    address relayer; bytes32 feeRecipient; uint64 validUntilBlock;
}
```

Its `hashStruct` is op 11's `ctx` (review F-3, A-7, E-8: a copied step B with other openings no longer verifies, and a
proof is tied to its nullifier). Checks, after the common ones: the step-A record exists and is not consumed
(`PoolStepAUnknown()`, `PoolStepAConsumed()`); with the link, its link record has landed (`PoolLinkPending()`: the
payout is released only after the link transaction, PQP-36); `relayer ≠ 0` ⇒ `msg.sender == relayer`; the fee rules on `feeB` with
this struct's `feeRecipient`; `recipientKeyVersion` the recipient's **current** version at the token's scope
(`StaleKeyVersion`; the key is read at step B, so a rotation between the steps is met by re-proving step B at the new
version, review F-8); of op 1's credit checks only those over the ciphertext (`ZeroU`; the others were decided at step
A, so a step B that passes them cannot fail for ever: R-5); `out`'s lengths, `openingsHash`; the statement from the record and
the struct (§7.5), the proof; then the credit as PQP-27, `feeB` to `feeRecipient` out of `SHIELD_POOL`, and `consumed`.
Open under `PAUSE` (the note is already spent). `wMemo = w XOR first 8 bytes of HKDF(poolSeed, "SCAAS-PQZ-POOL-WMEMO-V1" ‖
chainUid ‖ token ‖ nf ‖ salt)` lets a wallet stopped between the steps recover `w` (checked against `cw`).

<a id="PQP-29"></a>**PQP-29 — `mtxPoolLink(PqzPoolLinkOpen l, PqzPoolLink link, bytes proof, PqzSignedVerdict
pqzVerdict)`**, the link transaction (PQP-36), no signature, anyone may send it (only the withdrawer can prove it):

```solidity
struct PqzPoolLinkOpen {
    bytes32 chainUid; address token; PqzPoolDigest nullifier; bytes32 linkHash; address relayer; bytes32 feeRecipient;
    uint64 validUntilBlock;
}
struct PqzPoolLink { bytes u; bytes v; }   // the auditor link ciphertext, 8N + 128 bytes
```

`linkHash = keccak256(abi.encode(link))`; its `hashStruct` is op 14's `ctx`. Checks, after the common ones: the link
record exists and has not landed (`PoolLinkUnknown()`, `PoolLinkDone()`); `relayer ≠ 0` ⇒ `msg.sender == relayer`; the
fee rules on `feeL` with this struct's `feeRecipient`; the link's lengths and `linkHash` (`BadPayload()`); the statement
(§7.8: `π`, `linkCommit` from the record, the auditor key from state, `link`) and the proof. Effects: the ciphertext by
SSTORE2, `linked = true`, `feeL` to `feeRecipient` out of `SHIELD_POOL`; for a public withdraw `amount` to the recorded
recipient (whose checks were decided at the withdraw, R-5's rule), `totalShielded −= amount + feeL`; for step A only
`feeL` (step B pays). Open under `PAUSE` (the note is already spent). Event `PoolLinked(nf)`.

### 6.5 Ragequit

<a id="PQP-30"></a>**PQP-30 — `mtxPoolRagequit(PqzPoolRagequit r, PqzPoolOutput out, bytes proof, UASig poolAuth,
PqzSignedVerdict pqzVerdict)`**:

```solidity
struct PqzPoolRagequit {
    bytes32 chainUid; address token; bytes32 depositor; uint64 depositNo; uint32 leafIndex;
    PqzPoolDigest nullifier; uint8 payout; uint64 amount; uint64 keyVersion; bytes16 salt; bytes32 openingsHash;
    uint64 validUntilBlock;
}
// signed: PqzPoolRagequitAuth(PqzPoolRagequit op, bytes32 proofHash)
```

`payout` 1 public (`amount` the note's whole value, `out` empty), 2 hidden (a PQZ credit to the depositor at
`keyVersion`, `amount` 0, `out` as PQP-27, `salt` fresh per build). Checks, after the common ones, in order (review
A-14, E-16): `payout ∈ {1, 2}` (`PoolPayoutKind()`); payout 1: `amount > 0` and `out` empty, payout 2: `amount = 0`,
`out`'s lengths (`BadPayload()`), `openingsHash` matching (else `PoolPayoutKind()` / their errors); the deposit record
exists with `status = 2` (`PoolCreditUnknown(depositNo)`) and `depositor == r.depositor` (`PoolNotDepositor()`);
`leafIndex < nextIndex` (`PoolLeafUnknown()`); the nullifier unspent; payout 2: `keyVersion` the depositor's current one
(`StaleKeyVersion`) and op 1's credit checks with the depositor as the recipient (PQP-27); `poolAuth` by the depositor
(`AuthRejected()`, `UAPqzHolder`); the statement (§7.6) with the **stored** leaf (no membership path) and the proof. No
association check, no `PAUSE` or `FREEZE` refusal: ragequit is always open on `PRECOMPILE`; on `OFFCHAIN` it needs a
verdict like every proof (PQP-60). Effects: the nullifier record (`kind = 2`), the payout to the depositor's own account
(public units out of `SHIELD_POOL` to its UA-ledger balance, or the credit, its blob as PQP-27); a frozen depositor's value
stays frozen there. Event `PoolRagequit(nf, depositNo, leafIndex)`.

<a id="PQP-32"></a>**PQP-32 — `LINEAGE`** (default). The withdraw relation fixes the change owner to the spender's `a`
and `β′ = 0`; the ragequit opens with the depositor's `nk` (so only notes owned by the depositor are ragequittable; a
deposit for another owner has none: the stated limit). Nullifier `C_10(ρ, nk)` (PQP-11).

<a id="PQP-33"></a>**PQP-33 — `CREATOR`** (option): one hop, every note ragequittable by its depositor.

- A deposit for another owner sets `β = 1` (hidden: in the commitment; public: `passed`; the wallet's duty; a depositor
  that sets 0 loses only its own ragequit).
- A withdraw of a note with `β = 0` makes its change either **kept** (`a′ = a`, `β′ = 0`, `ρ′` free) or **passed**
  (`a′` free, `β′ = 1`, `ρ′ = H_8(ρ)`), chosen by a witness bit; a note with `β = 1` keeps its owner, `β′ = 1` and
  `ρ′ = H_8(ρ)`. So no note is passed twice, and the creator of a line, who knows its first `ρ`, knows every later `ρ`.
- Every `CREATOR` withdraw publishes `vMemo = (v′_lo + pad_0, v′_hi + pad_1) mod q` with `(pad_0, pad_1)` the first two
  words of `C_9(ρ′, nf; π + salt)`, proven: the pad binds the consumed nullifier (unique per note and pool; hash review
  CF-6) and the build's salt (a retry of one note, review F-1), so no two published memos share a pad. The creator reads
  the change value of every note of its line from the nullifier records (`nf`, `salt` public, `ρ′` its own) and
  ragequits it with the opening `(v′, β′, label, a′, ρ′)`; `a′` of a passed change comes from the creator memo
  (PQP-81). Nullifier `H_2(ρ)`, the same for a withdraw and a ragequit, so the first to land is paid.
- Limits (stated; ruling 5, not reopened; review E-4): the creator can compute its payee's nullifiers and so sees when the
  payee spends (the recipient, time and, on a public payout, the amount); a passed line cannot be passed on again; **a
  note received under `CREATOR` is never final while it is in the pool**: its line's depositor can ragequit it, or the
  remainder after any partial withdraw, at any time, and can front-run the payee's withdraw with its ragequit (the
  payee's relayer then loses the gas of a reverted transaction). The wallet shows such a note as revocable (PQP-93).

### 6.6 Auditor, association, exclusion, delivery, views

<a id="PQP-35"></a>**PQP-35 — The auditor on hidden outputs.** A hidden payout (PQP-27, PQP-28, PQP-30) carries the
auditor copy `v_a` under the token's auditor key iff `auditorMode ≠ NONE`; on `OPTIONAL` the pool always carries it
(controller call C7). The auditor reads amounts and endpoints as for op 1 (deposits at step 1, payouts here).

<a id="PQP-36"></a>**PQP-36 — The auditor link** (option, off by default; owner 2026-11-30, ARCH-POS-31 Change "after
its fix round and Fable's re-review"): with the link on, **a withdraw is two transactions and its payout is released
only by the link transaction**, so the link cannot be skipped. The withdraw (public, or step A) proves `label = H_6(π;
n)` for the label it spends and publishes the commitment `linkCommit = cl = C_12(ρ_l, (n, 0^7); π)` (PQP-11; `ρ_l` from
`HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-V1" ‖ chainUid ‖ token ‖ nf ‖ salt)`, which also seeds the link group's `(r_l,
e1_l, e2_l)`: one leg, no randomness shared with the payout, so CTR-PQZ-04's hint bound is untouched). The link
transaction `mtxPoolLink` (PQP-29) proves that its ciphertext encrypts that `n` to the auditor key (`n`'s 16 digits with
**digits 8–15 zero**, so `n < 2^32 < q` and the plaintext is canonical: review F-7; the contract bounds `depositCount <
2^32`, PQP-9), stores it by SSTORE2 under the nullifier (never-lose-ciphertext), and only then pays: a public withdraw's
`amount` to its recipient; for a hidden withdraw step B refuses until the link has landed (`PoolLinkPending()`), so a
linked hidden withdraw is three transactions (step A, the link, step B; step B cannot carry the link under the cap). The
auditor decrypts a proven ciphertext in state: CTR-PQZ-24's ordinary flow, not an oracle. Cost [estimate, measured
first]: the withdraw with the commitment ≈ +0.1 M (two permutations); the link transaction is `R_NOTE_OUT`'s shape with
one leg (§10): ≈ 14.3 M regular and ≈ 28.5 M state (the 18,560 B ciphertext) at the design set, ≈ 16.0 M and ≈ 31.6 M
(20,608 B) at `n2560-kmax16384`. Fees: `fee` at the withdraw, `feeL` (in the withdraw's conservation, review A-6's
pattern) to the link transaction's fee recipient.

<a id="PQP-37"></a>**PQP-37 — Exclusion** (`CHAIN_DERIVED`): `mtxPoolExclude(uint64 depositNo, bytes32 ref,
PqzPoolDigest[] path, bytes32 chainUid)`, by a holder of bit 5 `FREEZE` (`NotHolder`), relayed through the
`GovernanceRouter` like every governance op (CTR-GOV-28's chain word). Neither `FREEZE` nor `PAUSE` is required on a pool
token (owner 2026-11-30): a token without `FREEZE` has no exclusion; the entry checks neither bit's state. Checks:
`CHAIN_DERIVED`; `ref ≠ 0` (`PoolRefRequired()`); the record not excluded (`PoolAlreadyExcluded()`); where
`poolAssocStep() = 1`, `path` has 32 siblings and reproduces the current association root from `H_5(label)` at index
`depositNo` (`PoolPathMismatch()`); where 2, `path` is empty (the token reads its stored nodes, so no step 2 landing in
between can void it, under `PAUSE` too; else `PoolPathMismatch()`), and a record still `status = 1` has no leaf yet:
only `excluded` is set (step 2 then inserts none). Effects: the leaf set to `0^8`, the new root and every frontier or
stored node on the leaf's path recomputed, `assocEpoch + 1`, the association window
restarted from the new root (every earlier root void), `excluded = true`. Event `PoolExcluded(depositNo, ref)`. Ragequit
stays open for the excluded deposit.

<a id="PQP-38"></a>**PQP-38 — `NAMED_ASP`:** `mtxPoolPostAspRoot(PqzPoolAspRoot a, UASig auth)` with `struct
PqzPoolAspRoot { bytes32 chainUid; address token; PqzPoolDigest root; uint256 batch; uint256 nonce; uint64
validUntilBlock; }`, signed by `aspUA` under `PURPOSE_PQZ_POOL`, pushes `root` into the 30-root ring. The ASP builds its
tree of `H_5(label)` off chain; the withdraw proves membership as under `CHAIN_DERIVED` (the two-step form, PQP-3).

<a id="PQP-39"></a>**PQP-39 — `mtxPoolDeliver(uint32 leafIndex, PqzPoolDelivery delivery)`**, no signature, no fee:
stores a delivery record for an existing leaf (`PoolLeafUnknown()`, `DeliveryMalformed()`; the record's `depositNo`
`2^64 − 1`, its anchor the leaf, PQP-81), so a payer resends a record its recipient cannot open (ruling 8); the payer
of an in-pool pass is anonymous, so the entry needs no identity. A resend for a hidden deposit waits until its step 2
has landed (before that the leaf does not exist; Fable re-review R-6); the payer then seals the deposit's number, which
it knows by then.
The sender pays the record's state gas (≈ 2.8 M [estimate]), the bound on spam where gas is priced; on a chain where gas
is free (the SCaaS testnet, CTR-PQZ-06 "Flood economics") the node's rate limit is the control (review A-22).

<a id="PQP-42"></a>**PQP-42 — Views and events** (review A-15). Views: `poolConfig()`, `poolConstant()` (`π`),
`poolSink()` (`POOL_SINK`, the `pk_pool` pointer and seed), `poolPsid()`, `poolWithdrawForm()`, `poolRoots()`,
`poolLeaves(from, count)` (`count ≤ 100`), `poolNextIndex()`, `poolNullifier(nf)`, `poolStepA(nf)`, `poolLink(nf)`, `poolDeposit(n)`,
`poolDepositCount()`, `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, `poolDeliveries(from, count)`, `poolAssocRoots()`,
`poolAspRoots()`, the statement views of PQP-61. Events: `PoolDepositPending`, `PoolDeposited`, `PoolWithdrawn`,
`PoolWithdrawHidden(nf, changeIndex, recipient, fee)`, `PoolStepA(nf, changeIndex, recipient, fee, feeB)`,
`PoolStepB(nf, recipient, feeB)`, `PoolLinked(nf)`, `PoolRagequit`, `PoolExcluded`, `PoolAspRoot(root, seq)`, `PoolDelivery(index,
leafIndex)`; a hidden payout also emits op 1's `Credited`. Events are for indexing only: every read that matters is a
view over state (PQP-94).

## 7. Relations and their statements (SPECIFIED)

### 7.1 Common rules

<a id="PQP-40"></a>**PQP-40 — Encoding.** A pool statement is the 192-byte header

| Offset | Word |
|---|---|
| 0 | `opTag` = `keccak256("SCAAS-PQZ-OP-POOL-<NAME>-<flags>-V1")` (PQP-41) |
| 32 | `proofSystemId` = the token's `poolPsid` (PQP-51) |
| 64 | `chainId` |
| 96 | `token` (12 zero bytes ‖ address) |
| 128 | `chainUid` |
| 160 | `ctx` (§6) |

followed by the relation's body: field words as `be8` (every one `< q`, else the precompile and the verifier refuse:
`NonCanonical`), integers `< 2^64` as `be8` (an amount, a fee, an index), polynomial vectors as in
[§5](../../contracts/pq-zero-knowledge.md#5-encodings-shared-by-contract-precompile-and-clients) (`N` coefficients for a
key or `u`, 16 for a `v`). **Every public input is supplied by the token from its state or computed from the entry's
named arguments, never taken as statement bytes from calldata**: the table of each relation names the source. One op per
circuit, a fixed layout per `(op, opTag)`, the pool's own transcript label (PQP-52). Every encryption group proves op 1's
exact norm bounds of the set (`BETA_S`, `BETA_E`, `BETA_2`; review F-11): the recipient's noise budget (`K_MAX`) assumes
them.

<a id="PQP-41"></a>**PQP-41 — Variants.** `<flags>` is `A<0|1>C<0|1>L<0|1>U<0|1>`: association proof, `CREATOR`, auditor
link, auditor copy on a hidden output. A token's options fix its variants; the precompile accepts each `(op, opTag)` with
the statement lengths of §8.

### 7.2 `R_NOTE_IN` (op 8, `NOTE-IN`, flags `C`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state (PQP-6) |
| `label` | 8 | `H_6(π; depositNo)`, computed by the token (`depositNo` fixed at step 1) |
| `c` | 8 | the deposit record's `commitment` (state, bound at step 1 by `pqzAuth` and `R_TX`'s transcript) |
| `cm` | 8 | `n.leaf` (calldata, bound by `ctx`) |
| `pk_pool` | `N` | the sink key (state) |
| `u`, `v_t` | `N`, 16 | `sinkCredit[depositNo]` (state, the step-1 blob) |

Statement: there are short `(r, e1, e2)` (step 1's bounds), digits `d_i ∈ [0, 16)` (`i < 16`) and `(β, p)` with `u = Aᵀr +
e1`, `v_t = pk_poolᵀ r + e2 + Δ·d`, `v = Σ d_i 16^i` in two 32-bit limbs, `β = 0` under `LINEAGE` (a constant), `β ∈ {0,
1}` under `CREATOR`, `c = C_11(p, (β, 0^7); π)` and `cm = H_1(v_lo, v_hi, β, label, p)` (4 permutations, the spike's
count). Binding: the credit binds the digits (Module-SIS for `[Aᵀ | I]` at twice step 1's bounds and `Δ / 2 > ‖e2‖∞`;
research note §9.1), the spec carrying each set's numbers (`n2304-kmax4096`: 33,882 / 105,524 bits, `Δ / 2` 116.9 M
against 64 [computed]); `c` binds `(β, p)` by the tagged compression's collision resistance and hides them by its
pseudorandomness with the secret `p` (hash note §3.3). Layout L3 for `r`, `e1`.

### 7.3 Withdraw, public amount (op 9, `WITHDRAW`, flags `A C L`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state |
| `root` | 8 | `w.root`, checked in the 30-root window |
| `aspRoot` | 8 (`A1`) | `w.aspRoot`, checked in the association window |
| `nf` | 8 | `w.nullifier`, checked unspent |
| `changeLeaf` | 8 | `w.changeLeaf` |
| `vMemo`, `salt` | 2, 2 (`C1`) | `w.vMemo`, `w.salt` (PQP-8) |
| `amount`, `fee` | `be8`, `be8` | `w` |
| `linkCommit`, `feeL` | 8, `be8` (`L1`) | `w` (PQP-36; the ciphertext is the link transaction's, §7.8) |

Statement: there are `nk`, `ρ`, `v`, `β`, `label`, a leaf index `idx < 2^32` (32 committed path bits) and a path such
that, with `a = H_3(nk)`, `p = C_7(a, ρ; π)`, `cm = H_1(v_lo, v_hi, β, label, p)`: `cm` is leaf `idx` under `root`;
`nf = C_10(ρ, nk)` (`C0`) or `H_2(ρ)` (`C1`) in the domain `π` with `idx` added to word 0 (the index from the path
bits); `A1`: `H_5(label)` is a leaf under `aspRoot` (its path bits boolean, as the note path's; review F-10);
`amount + fee + v′ = v` (`L1`: `amount + fee + feeL + v′ = v`) limb-wise with one carry `k ∈ [0, 4)`, every limb in `[0, 2^32)`; the change `changeLeaf =
H_1(v′_lo, v′_hi, β′, label, C_7(a′, ρ′; π))` with `owner2 = a′ = a` and `β′ = 0` under `C0` (PQP-32) and PQP-33's rule
under `C1`; `C1`: `vMemo` as PQP-33 with the pad's domain from `salt`; `L1`: `label = H_6(π; n)` with `n < 2^32` and
`linkCommit = C_12(ρ_l, (n, 0^7); π)` (PQP-36). `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
delivery, `linkCommit`, `feeL`, chain, token and pool.

**Step A** (op 9, `WITHDRAW-COMMIT`): the same, `amount` replaced by `cw` (8 words, from `w.cw`) with `cw = H_4(w_lo,
w_hi, ρ_w)`, plus `feeB` (`be8`) in the conservation `w + fee + feeB + v′ = v` (`L1`: `w + fee + feeB + feeL + v′ = v`).

### 7.4 Merged hidden withdraw (op 10, `WITHDRAW-HIDDEN`, flags `C U`)

The body of §7.3 without `amount`, `aspRoot` and the link (the merged form has neither, PQP-3), plus `pk_R` (`N`, the
recipient's key at `recipientKeyVersion`, current, and the token's scope, from the registry), `pk_a` (`N`, `U1`,
state), `u` (`N`), `v_R` (16), `v_a` (16, `U1`) from `out`. Statement: §7.3 with `w` hidden: digits `d_i < 16` forming
`w`'s limbs in the conservation, and `u = Aᵀr + e1`, `v_R = pk_Rᵀ r + e2_R + Δ·d`, `v_a = pk_aᵀ r + e2_a + Δ·d` with one
short `(r, e1)` at op 1's bounds (CTR-PQZ-04's shared randomness, two legs as op 1). Layout L3.

### 7.5 `R_NOTE_OUT` (op 11, `NOTE-OUT`, flags `U`): step B

Body: `π`, `cw` (step-A record), `pk_R` (the recipient's key at step B's `recipientKeyVersion`, current), `[pk_a]`, `u`,
`v_R`, `[v_a]` (`out`); `ctx` = `hashStruct(PqzPoolWithdrawStepB)`. Statement: there are `w`, `ρ_w`, digits, `(r, e1,
e2)` at op 1's bounds with `cw = H_4(w_lo, w_hi, ρ_w)` and the encryption of §7.4. Layout L3.

### 7.6 Ragequit (op 12, `RAGEQUIT`, flags `C U`, and `PUB` / `HID` in `<NAME>`)

| Body field | Words | Source |
|---|---|---|
| `depositor` | one 32-byte word | the deposit record (state) |
| `π` | 6 | state |
| `idx` | `be8` | `r.leafIndex` |
| `cm` | 8 | `leaves[idx]` (state; no path) |
| `label` | 8 | `H_6(π; depositNo)` |
| `nf` | 8 | `r.nullifier` |
| payout | `amount` (`be8`), or `pk_D`, `[pk_a]`, `u`, `v_D`, `[v_a]` | `r`; the depositor's key at `keyVersion` (registry), the auditor key (state), `out` |

Statement: there is an opening `(v, β, a, ρ)` and, under `C0`, `nk` with `a = H_3(nk)`, such that `cm = H_1(v_lo, v_hi,
β, label, C_7(a, ρ; π))` and `nf` is the note's nullifier at `idx` (`C0`: `C_10(ρ, nk)`, `C1`: `H_2(ρ)`); the payout is
`v` in public, or `v`'s digits encrypted as §7.4 at op 1's bounds. The depositor is bound by the statement and by
`poolAuth`.

### 7.7 Statement lengths

With `N` = 2,048 / 2,304 / 2,560 (the set's ring dimension) and `+64` for `A1`, `+32` for `C1` (the memo and the
salt), `+72` for `L1` (`linkCommit`, `feeL`; the link's own statement, §7.8, is `432 + 16N`): `R_NOTE_IN` `560 + 16N`; withdraw `448`;
step A `512`; merged hidden `568 + 16N` (`U0`) / `696 + 24N` (`U1`); `R_NOTE_OUT` `432 + 16N` / `560 + 24N`; ragequit
public `480`, hidden `600 + 16N` / `728 + 24N` (bytes, from the tables above). At `n2304-kmax4096` the largest input
(merged, `U1 C1`) is 56,024 B of statement and ≈ 227 KB of proof, under `MAX_INPUT` 524,288 and `MAX_PROOF_PQZH`
327,680. The generated lengths are pinned in the vectors (§15).

### 7.8 The link (op 14, `LINK`, no flags)

Body: `π` (state), `linkCommit` (8, the link record), `pk_a` (`N`, state), `u_l` (`N`), `v_l` (16) (`link`, bound by
`linkHash` in `ctx` = `hashStruct(PqzPoolLinkOpen)`). Statement: there are `n`, `ρ_l`, digits `d_i < 16` with `d_8 … d_15
= 0` and `n = Σ d_i 16^i`, and `(r_l, e1_l, e2_l)` at op 1's bounds with `linkCommit = C_12(ρ_l, (n, 0^7); π)`, `u_l =
Aᵀr_l + e1_l`, `v_l = pk_aᵀ r_l + e2_l + Δ·d` (one leg). Layout L3. The shape of `R_NOTE_OUT` `U0` with `C_12` in
place of `H_4`.

## 8. The precompile path (SPECIFIED)

<a id="PQP-50"></a>**PQP-50 — Ops.** The PQZ precompile gains ops 8 `OP_POOL_NOTE_IN`, 9 `OP_POOL_WITHDRAW` (public and
step A), 10 `OP_POOL_WITHDRAW_HIDDEN`, 11 `OP_POOL_NOTE_OUT`, 12 `OP_POOL_RAGEQUIT`, 13 `OP_POOL_SELFTEST` and 14
`OP_POOL_LINK` (PQP-29); input,
output and failure rules as §9.1 there (`…01` valid, `…00` otherwise, never a revert on cryptographic failure). Before
any cryptography it checks the `opTag` belongs to the op, the `proofSystemId` is a pool id it implements, the length is
one of that `(op, opTag)`'s fixed lengths at the set, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH`.

<a id="PQP-51"></a>**PQP-51 — Ids and the self-test.** Per PQZH set and `hashMatrix`, one pool id generated by
`gen_set.py` into `PqzSet` (`PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`): `keccak256("scaas/pqz/pqzh-pool/ligero-fq<log2q>-
n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1")` at the set's preset. A transcript, relation or layout change moves it,
with new vectors in every client and a full gate. **`OP_POOL_SELFTEST`** (review A-16) returns its own digest over one
valid and one invalid compiled-in public-ragequit pair per pool id (the smallest relation, ≈ 165 KB at the design set,
proves the pool circuits are present as well as the merged one would), compared with `PqzSet.POOL_SELFTEST`; the PQZ
self-test's digest (op 6, `pq-zero-knowledge.md` §9.1) and `PqzSet.SELFTEST` do not move, so a PQZ token without the property is unaffected. A pool token's
`initialize` (PQP-2) calls op 13 and refuses a chain whose precompile lacks the relations before any value can enter a
sink. The Nethermind plugin's start-up id check (`PqzSetIds`) learns the pool ids.

<a id="PQP-52"></a>**PQP-52 — `pqz-stmt` and `pqz-ffi` additions.** `pqz-stmt`: the op and opTag constants, the
per-set length table of §7.7, the canonical decoder (field words `< q`, digests, the `ctx` word opaque), bounded by
length (no recursion). `pqzh`: the pool circuit builder from the statement alone (the spike's `Rel` / `build`: the
verifier builds its circuit from the statement, depth fixed at 32), layout L3 only in release builds (L0–L2 stay
measurement options behind a feature), the transcript `keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖
stmt)` then PQZH Ligero v1's chain, prover randomness from fresh OS randomness hedged as PQZH's (a fixed seed only under
`test-hooks`), fallible buffers as `pqzh_ligero::try_verify`. `pqz-ffi`: dispatch of ops 8–14 to `pqzh`, `prove` for the
SDK, the self-test pairs; the precompile's fault rules apply unchanged. Every addition is in a full-gate path: the release
runs the full gate at every PQZH set, a fuzz target per op, and an AI audit round (ARCH-POS-14); on `scaas-mainnet` only
after the production gates.

<a id="PQP-53"></a>**PQP-53 — Prices.** One chainspec row per `(op, id, stmtLen)` from the one calibration of verify
per relation (`pool_calib`, on a quiet host, after the builder optimisation; owner rule: no other timing). Where two
variants share a length (the ragequit's `C0` / `C1`), the row is the dearer variant's (review A-16). Until then every
figure here uses the `R_REG` PQZH row, 3,322,000 [estimate].

## 9. The `OFFCHAIN` path (SPECIFIED)

<a id="PQP-60"></a>**PQP-60 — Who verifies.** A `PRECOMPILE` pool token calls the precompile with `(op, statement,
proof)`; an `OFFCHAIN` pool token never calls it and checks the inline `PqzVerdict` (CTR-PQZ-29's `_check`, in its
order) over the same statement and proof. Every pool proof goes one of these two ways; there is no Solidity Ligero
verifier (≈ 400–530 M gas [estimate]). On a chain without the PQZ precompile the pool runs only on an `OFFCHAIN` token,
whose verifier UA's verdict decides soundness: a dishonest verifier can drain the pool (T27, accepted, ruling 13): the
maximum loss is the token's, `min(totalShielded, maxShielded) · shieldScale`, now including every note in the pool. On
`OFFCHAIN` "ragequit is always open" holds against the issuer, not against the verifier: with no verdict nothing leaves
the pool, ragequit included (review E-14; T27's own consequence, stated).

<a id="PQP-61"></a>**PQP-61 — The verdict for a pool entry.** The token's `_check` for a pool proof compares field 2
(`proofSystemId`) with `poolPsid`, not the token's PQZL id (`PqzVerdictMismatch(2)` otherwise); the statement hash is
over the statement the token built (§7), the proof hash over the calldata proof. The deposit's step 1 is an op-1 debit
and keeps **the token's own id** (its PQZL id, or its PQZH value id on a PQZH value token; review A-17). **Verifier fee**
(review A-12, CTR-PQZ-36): step 1 pays op 1's `verifierFee` as op 1 does; every other pool entry carries none (its
statements have no fee word, and the service's wire sends `verifierFee = 0` for the pool classes); a verifier paid for
pool proofs is paid off chain by whoever requests the verdict (a relayer, PQP-94) — a controller call. Pool statement
views `poolDepositHiddenStatement(t, commitment, delivery)`, `poolNoteInStatement(PqzPoolNoteIn n)` (the token computes
`ctx` from the struct, as every view; Fable re-review R-7),
`poolWithdrawStatement(w)`, `poolWithdrawHiddenStatement(w, out)`, `poolStepAStatement(w)`,
`poolStepBStatement(b, out)`, `poolLinkStatement(l, link)`, `poolRagequitStatement(r, out)` return the exact bytes (and serve the SDK's proving and its
cross-check).

<a id="PQP-62"></a>**PQP-62 — The verifier's duties** (`scaas-pqz-verifier`, beside CTR-PQZ-30's): serve a pool token only
if its release is configured and `pqzPool.enabled`; rebuild the statement through the token's view at the pinned block
and require it equal; verify with `pqz-offchain` (pqz-ffi's pool ops); check every key the statement names on its
scoped record at the token's scope — the recipient's `pk_R`, the depositor's `pk_D`, the auditor's `pk_a` — by
CTR-PQZ-30; recompute `pk_pool` from the token's sink seed (PQP-5) and refuse a step-1 statement whose `pk_t` differs
(it has no `R_REG`: it is no UA); for `poolNoteOut` rebuild `ctx` from `op.args` and take `relayer` from it and
`recipient` from it, or for step B (whose struct has none) from the step-A record `poolStepA(nf)` at the pinned block
(VS-3, VS-72; Fable re-review R-7). It decrypts nothing and holds no secret of the pool (there is none).

<a id="PQP-63"></a>**PQP-63 — The request classes** (verifier-service VS-3, VS-72): `transfer` covers step 1 (its entry
`mtxPoolDepositHidden` maps to op byte 1 in VS-3's map; its statement through `poolDepositHiddenStatement`);
`poolNoteIn` has no `poolAuth` any more (step 2 is unsigned): its `requestSig` is by the deposit record's depositor (a
CTR-PQZ-12 holder) — a change the verifier-service spec takes up (review A-2 (c)); `poolRagequit` is authenticated by
`poolAuth` over `PqzPoolRagequitAuth`, binding `proofHash` (C14, C15); `poolNoteOut` covers PQP-26, PQP-27, both steps
of PQP-28 and the link transaction (PQP-29), its `requestSig` by the context word's `relayer` or the recipient, never the note's owner. The struct names
above are the ones VS-72 refers to.

<a id="PQP-64"></a>**PQP-64 — Key classes and the payout's randomness** ([CTR-PQZ-37](../../contracts/pq-zero-knowledge.md#CTR-PQZ-37)).
A hidden payout's leg seed is `seed_leg = HKDF(poolSeed, label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖
keccak256(pk_R))` (review F-1: the per-build salt makes a retry of one note a fresh `(r, e1, e2)`, so a recipient that
saw an attempt that did not land learns nothing from the one that does; recipient and key inside, as CTR-PQZ-19's Change,
so one recipient's opening never hands it another's leg), `label` `"SCAAS-PQZ-POOL-OUT-V1"` for withdraws and
`"SCAAS-PQZ-POOL-RQ-OUT-V1"` for a ragequit's hidden payout (a withdraw attempt and a ragequit of one note never share a
seed); `(r, e1, e2)` then CTR-PQZ-19's `Enc` order. On an opening token the payout carries `openingTo` /
`openingAuditor` from that seed (CTR-PQZ-40's coins and AEAD), bound by `openingsHash` in `ctx`; the recipient's holder
check (CLI-SGN-51) applies to it as to any credit. The sink reads nothing, so step 1 carries no `openingTo` (C6).

## 10. Gas (SPECIFIED; calibration open)

Regular gas = `max(15,000 + 64 · calldata, 15,000 + 16 · calldata + precompile + execution)` against
2^24; regular + state against the chain's block gas limit (ARCH-POS-33). Rows at the design set `n2304-kmax4096`, layout
L3, `PRECOMPILE` with the ML-DSA precompile (≈ 0.24 M per depositor signature), the `R_REG` price; "spike" = the
spike's measured proof bytes and computed gas ([measured] bytes, [computed] gas,
`pqz-core/research/pool-spike/runs/2026-11-30-layouts.txt`, whose calldata counts the proof, the ciphertexts and 548 B of
fields); "this spec" adds the parts of the byte table below [estimate] (review A-3, A-4). State gas: 97,920 per new
slot, SSTORE2 ≈ 1,530 per byte [measured, `pqz-pack.md`].

| Part this spec adds (beyond the spike's calldata) | Bytes | At the floor (64 / B) |
|---|---|---|
| the verdict parameter, empty on `PRECOMPILE` (CTR-PQZ-29) | 480 | +0.03 M |
| the named structs' ABI beyond 548 B (offsets, salt, every named field) | ≈ 1,500 | ≈ +0.10 M |
| a depositor's `poolAuth` (`mldsa65`, ragequit only; step 1's is in op 1's measured row) | ≈ 3,300 | ≈ +0.21 M |
| a delivery (`kemCt` 1,600, `sealed` 101, `creatorMemo` 81, ABI) | ≈ 1,900 | ≈ +0.12 M |
| openings `O_t ‖ O_a` (opening token, CTR-PQZ-40) | 3,296 | +0.21 M |
| a filled verdict with an `mldsa65` verifier signature (`OFFCHAIN`) | ≈ +3,300 | ≈ +0.21 M |
| an association path (`A1`) | 15,696 of proof [measured, (b) − (a)] | +1.00 M |
| the auditor link in the withdraw (PQP-36): `label = H_6(π; n)` and `linkCommit = C_12(…)`, two permutations, and 72 B of statement | ≈ 1,500 | ≈ +0.1 M |
| the hash against the spike: the `LINEAGE` nullifier one permutation fewer; `CREATOR` two more (`H_8`, the pad) | ∓ ≈ 0.7 rows each | ∓ ≈ 0.05 M each |

| Entry | Spike | This spec, regular | Headroom under 2^24 | State (EIP-8037) | Binds |
|---|---|---|---|---|---|
| Step 1, op 1 to the sink, `ALL` | op 1 with auditor 9.17 M / 21.44 M state [measured, pq-zero-knowledge.md §9.3] | ≈ 9.3 M (+ commitment, records; a delivery + 0.03 M) | ≈ 7.4 M | ≈ 22.0 M; + ≈ 2.9 M with a delivery | standard |
| Step 1, `CHAIN_DERIVED`, `poolAssocStep() = 1` (the ML-DSA precompile) | — | ≈ 14.9 M (+ the association insert, 5,545,511 [measured, `runs/2026-11-30-hashfix.txt`]) | ≈ 1.9 M | ≈ 22.0 M (+ delivery) | standard |
| Step 2, `R_NOTE_IN` | 203,080 B, 13.24 M | ≈ 13.3 M (same 4 permutations; no delivery, no signature) | ≈ 3.5 M | ≈ 0.3 M | floor |
| Step 2, `CHAIN_DERIVED`, `poolAssocStep() = 2` (Poseidon2 matrix) | — | ≈ 15.2 M: the standard side ≈ 12.35 M less the Cauchy insert 5.55 M, plus the note insert 3.99 M and the association write ≈ 4.4 M (32 compressions as the insert, 64 sibling reads, 64 node writes) [estimate; Fable's ≈ 14.8 M counts two frontier inserts]; the floor ≈ 13.4 M (the P2 proof ≈ 2 KB larger) | ≈ 1.6 M | ≈ 0.7 M; ≈ 6.6 M when the write creates every node of its path | standard |
| Public deposit | — | ≈ 6.4 M (insert + 4 permutations + signature); `CHAIN_DERIVED` ≈ 12.1 M | ≥ 4.7 M | ≈ 0.6 M (+ delivery) | standard |
| Withdraw, public, `ALL` | 186,264 B, 11.97 M | ≈ 12.05 M | ≈ 4.7 M | ≈ 0.4 M | standard |
| Withdraw, public, association | 201,960 B, 12.98 M | ≈ 13.06 M | ≈ 3.7 M | ≈ 0.4 M | floor |
| Withdraw, public, + link commitment (PQP-36) | — | `ALL` ≈ 12.15 M; association ≈ 13.16 M | ≈ 4.6 M; ≈ 3.6 M | ≈ 0.5 M | floor |
| The link transaction (PQP-29, op 14) | `R_NOTE_OUT`'s shape, 202,856 B, 14.21 M | ≈ 14.3 M (one leg, no openings) [estimate, measured first] | ≈ 2.5 M | ≈ 28.5 M (the 18,560 B ciphertext) | floor |
| **Merged hidden withdraw** (`U1`, `LINEAGE`) | 227,112 B, **15.78 M** | **≈ 15.86 M**; opening token ≈ 16.07 M; + `OFFCHAIN` `mldsa65` verdict ≈ 16.28 M | **≈ 0.92 M**; 0.71 M; 0.50 M (§18 Q7) | ≈ 21 M (the payout blob) | floor (up to a price ≈ 6.2 M) |
| Merged hidden, `CREATOR` | 225,656 B, 15.69 M | ≈ 15.92 M; a pass delivery ≈ 16.04 M; opening token and `OFFCHAIN` `mldsa65` ≈ 16.46 M | ≈ 0.86 M … **≈ 0.32 M** (§18 Q7) | ≈ 21 M (+ delivery) | floor |
| Merged hidden with an association path | not measured | ≈ 16.9 M (+1.00 M) | over: the two-step form (PQP-3) | | floor |
| Step A, association (kinds 12 / 13) | 186,808 B, 12.01 M (no `A1`) | ≈ 13.1 M; `CREATOR` pass ≈ 13.3 M; + link commitment ≈ 13.2 M (the link transaction apart) | ≈ 3.7 M; ≈ 3.6 M | ≈ 0.5 M | floor |
| Step B, `R_NOTE_OUT` | 202,856 B, 14.21 M | ≈ 14.27 M; opening token ≈ 14.48 M; + `OFFCHAIN` `mldsa65` ≈ 14.69 M | ≥ 2.1 M | ≈ 21 M | floor |
| Ragequit, public | 165,064 B, 10.81 M | ≈ 11.1 M (with `poolAuth`) | ≈ 5.7 M | ≈ 0.1 M | floor |
| Ragequit, hidden | 205,264 B, 14.58 M | ≈ 14.87 M; opening token ≈ 15.08 M; + `OFFCHAIN` `mldsa65` ≈ 15.29 M | ≥ 1.5 M | ≈ 21 M | floor |
| Exclusion | — | ≈ 9.2 M (64 compressions at 142,423 [measured]); where `poolAssocStep() = 2` ≈ 4.4 M (stored nodes, 32 compressions at the Poseidon2 matrix) [estimate] | ≈ 7.5 M | ≈ 0 | standard |

Other sets (spike, L3, plus the byte table): `n2048-kmax1024` merged 214,408 B / 14.84 M → ≈ 14.92 M (≈ 1.86 M
headroom; worst ≈ 15.4 M), step A with association ≈ 12.5 M, `R_NOTE_IN` ≈ 12.5 M, ragequit hidden ≈ 13.8 M;
`n2560-kmax16384` step A 197,604 B / 12.70 M → ≈ 12.8 M (association ≈ 14.3 M), step B 228,604 B / 15.99 M → ≈ 16.05 M
(0.73 M under; opening token ≈ 16.26 M, 0.52 M; with an `OFFCHAIN` `mldsa65` verdict ≈ 16.47 M, 0.31 M), `R_NOTE_IN`
≈ 15.1 M, ragequit hidden 16.33 M → ≈ 16.62 M (≈ 0.16 M under), **≈ 16.83 M on an opening token, over 2^24**, and with
an `OFFCHAIN` `mldsa65` verdict ≈ 16.83 M without an opening and ≈ 17.04 M with one, both over (§18 Q7; the owner
accepted 0.14 M in L1 before the byte table; key class and verification path are separate properties, Fable re-review
R-7); the link transaction ≈ 16.05 M (step B's shape, ≈ 0.73 M under) and ≈ 31.6 M of state (20,608 B) [estimate]. The merged circuit at `n2560-kmax16384` is 18.03 M: two
transactions (PQP-28).

- **The calibration** (PQP-53) sets every precompile price; at the design set the floor binds the merged withdraw up to a
  price of ≈ 6.2 M; above it the form constant moves to two-step (PQP-3).
- **`OFFCHAIN`:** the standard side loses the precompile row and gains the verdict (480 B empty, ≈ 3.8 KB with an
  `mldsa65` signature, and its check, 38–53 k for an EOA verifier [measured, §9.3 there]); the floor-bound rows move by
  the bytes above.
- **Without the ML-DSA precompile** a depositor signature is the Solidity verifier, ≈ 5.81 M on the cached key
  [measured, CTR-UA-23] (ML-DSA-44 4.11 M, FN-DSA-512 a 2.5 M budget): step 2 is unaffected (no signature); step 1 `ALL`
  ≈ 14.9 M fits; the floor-bound ragequit keeps its row (its standard side ≈ 12.8 M stays below the floor), so the
  hidden-payout ragequit fits (the measurement Q3 asked for, [computed]); step 1 under `CHAIN_DERIVED` with the
  association insert would be ≈ 20.4 M (ML-DSA-65), ≈ 18.7 M (ML-DSA-44), ≈ 17.1 M (FN-DSA-512), over 2^24, so on such
  a chain the insert moves to step 2 (`poolAssocStep() = 2`, owner, §18 Q5) and step 1 is the `ALL` row's ≈ 14.9 M;
  the `CHAIN_DERIVED` public deposit there (Poseidon2 matrix: the note insert 3.99 M, the stored-node association write
  ≈ 4.4 M) is ≈ 14.8 M with ML-DSA-65 [estimate], under 2^24.
- **PQZH value token** (`n2048-kmax1024`, review A-17): its step 1 is a PQZH op 1, 16.38–16.48 M, 23,656 under 2^24 at
  its tightest; the commitment adds ≈ 4 k, a delivery ≈ 0.12 M: a self-deposit fits by ≈ 19 k, a deposit for another
  owner with an inline delivery does not [estimate]; measured in the build (§18 Q7).
- **Blocks:** a hidden withdraw or hidden ragequit is ≈ 37 M of regular + state gas, ≈ 40–45 M on an opening token with
  a delivery, as an op 1 is ≈ 30.6 M today; a chain whose block is below that cannot take them (the SDK refuses by name,
  ARCH-POS-33's limits).
- **Initialisation:** the sink key's SSTORE2 is ≈ 28 M of state gas (18,433 B) at `initialize` [estimate]; the token's
  creation must fit the chain's block, measured in the build.

Gas pins (forge, `isolate = true`) per entry and set move only with old → new figures in the commit; `reference.json`,
`sdk_gas.json` gain a row per entry (regular, state, total) per profile and key class, the worst row per set named.

## 11. Regulated kinds and `CHAIN_DERIVED` (SPECIFIED)

<a id="PQP-70"></a>**PQP-70 — Admission.** On kinds 12 / 13 `associationMode` is `CHAIN_DERIVED` (PQP-2). A deposit
(step 1 or public) is admitted only if its depositor is not frozen (CTR-AS-05; for step 1 the debit already refuses a
frozen sender) and passes the token's compliance read `R(depositor)` (CTR-AS-07, the receiver rule applied to the
depositor); otherwise `PoolNotAdmitted(ua)` and nothing moves. Admission is decided at step 1, so a freeze between the
steps leaves no credit half-admitted: step 2 lands, and the issuer may exclude (PQP-37). Where `poolAssocStep() = 1`
step 1 inserts the association leaf; where 2 step 2 inserts it from the admitted record without a new read, and not for
a record excluded in between (§18 Q5).

<a id="PQP-71"></a>**PQP-71 — What the issuer keeps and loses.** Exclusion by bit 5 with a non-zero `ref` (PQP-37), its
association window restarted; ragequit stays open, so an excluded or frozen depositor exits publicly to its own account,
where `FREEZE` holds the value. Withdraw recipients and fee recipients pass the freeze and receiver checks (PQP-26, §6).
**`FORCE` does not reach value in the pool** (only `nk` or the depositor's ragequit moves it): an accepted risk (ruling
9). **Neither `PAUSE` nor `FREEZE` is required** (owner 2026-11-30); the limits of a token without them are stated
(reviews A-19, E-5):

- **Without `FREEZE`** the token has no exclusion: only a holder of bit 5 calls `mtxPoolExclude`.
- **Without `PAUSE`** an exclusion can be delayed: its path must reproduce the current association root, and every
  deposit moves that root, so the excluded depositor (or anyone) can land one deposit ahead of each attempt
  (`PoolPathMismatch()`), one deposit per attempt, its value recoverable, while the excluded line's notes withdraw.
  **With `PAUSE`** the issuer's sequence is `PAUSE` → exclusions (open under `PAUSE`, no deposit moves the root) →
  `FREEZE` of the parties → resume; the exclusion checks neither bit's state, and there is no batch exclusion.
- **Freezing a UA does not reach its notes**: a withdraw carries no UA, so the issuer also excludes each
  `poolDepositAt(ua, i)`, one transaction each, each voiding every association proof in flight; notes the frozen
  party received from other depositors carry those depositors' labels and cannot be reached without excluding an
  uninvolved deposit.
- An exclusion is visible before it lands and a withdraw needs no UA, so a watched holder can withdraw first unless
  the issuer submits privately (PQP-94, PLANNED, covering the whole sequence).

## 12. Security (SPECIFIED)

- **Soundness** rests on Ligero (PQZH, proven regime, 127.40 bits at the design set [computed]), the hash (8-word
  digests: collisions 2^183 classical, ≈ 2^122 quantum generic at the design set, 2^168 / 2^112 at `n2048-kmax1024`;
  preimages of one-block inputs ≈ 2^183 quantum; hash note §3.3 per use; algebraic margin argued in the hash note and
  reviewed by AI, an external review before `scaas-mainnet`), the MLWE / Module-SIS assumptions of PQZ for the encryption
  groups and the sink binding (§7.2), Keccak (statement and auth digests, `memoHash`, Fiat–Shamir), the pseudorandomness
  of the permutation with a secret 8-word input (`p`, the nullifiers, `c`, `c_w`, the `H_8` chain, the value pad), and,
  on `OFFCHAIN`, the verifier UA (T27).
- **Conservation:** `amount + fee + v′ = v` (step A: `w + fee + feeB + v′ = v`; with the link `feeL` beside them) per spend, nullifiers once (a withdraw
  and a ragequit share one set), so the pool cannot pay out more than was deposited unless a proof is forged;
  `_poolMove` reverts on an insufficient `SHIELD_POOL` balance as a backstop.
- **Nullifiers** bind the leaf index and `π` in a block the payer does not choose (`LINEAGE`: the shift on `nk`;
  `CREATOR`: the sponge's capacity), so one note in two pools or at two indices never shares one, two notes share one
  only by a collision of the hash (the payer's choice of `ρ` cannot cancel the index; Fable re-review R-2, where it
  could and the payee was the one harmed), and `nf` tells a payer nothing about `nk` (R-1; hash note §3.3). The wallet
  compares nullifiers as well (PQP-93).
- **Inputs from state:** every row of §7 marked "state" is the token's; a test per row refuses a proof whose input was
  taken from elsewhere (another pool's `π`, a root outside the window, a ciphertext to another key, another
  depositor's label or commitment, a step B to another recipient).
- **Never lose ciphertext:** step-1 credits (op blobs), hidden payouts, link ciphertexts (stored by the link transaction
  that releases the payout) and delivery records all stay in
  state; leaves too.
- **No decryption oracle (ARCH-POS-13):** nobody holds `pk_pool`'s secret; every PQZ ciphertext a wallet or the auditor
  decrypts is a proven one in state; the KEM delivery records and creator memos are IND-CCA hybrid KEM / AEAD
  ciphertexts, outside ARCH-POS-13 (its Change of 2026-11-13); a wallet drops a bad record silently and its later
  actions depend only on its own notes. On an `OFFCHAIN` opening token the holder check applies to pool payouts (PQP-64).
- **Replay:** step 2 consumes its credit; withdraws, step B and ragequits consume a nullifier or a step-A record; the
  public deposit, step 1 and `mtxPoolPostAspRoot` consume a UA nonce or `sendCounter`; `chainUid`, `token` and
  `validUntilBlock` are in every struct and `ctx`.
- **Relayers** can refuse or delay, never redirect: `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
  delivery and `linkCommit`; a bound `relayer` is the only sender (PQP-26); step 2's leaf is a function of state
  (PQP-21); the link transaction's ciphertext is bound by `linkHash` in its own `ctx` and proven against the
  withdraw's `linkCommit` (PQP-29).
- **Liveness:** the 30-root window counts pool operations; 30 inserts expire every proof in flight; the SDK proves at the
  newest root and re-proves. A zero-amount, zero-fee withdraw is not refused and reinserts a change, so one note serves
  for ever: 30 of them, ≈ 30 × 12.05 M ≈ 360 M regular gas [computed from §10], expire every proof in flight, and each
  exclusion does the same for association proofs at ≈ 9.2 M; honest load alone has the same effect above 30 inserts per
  (prove + queue + inclusion) time (review E-15, informational; a relayer orders its queued withdraws before its own newer
  inserts, PQP-94).

Accepted risks (owner): T27 for `OFFCHAIN` pools; `FORCE` outside the pool; the `LINEAGE` stealth-deposit limit; the
`CREATOR` creator sees its payee's spends and can take back a note of its line while it is in the pool (PQP-33); a lost
seed loses a pending step-1 credit for good; a token without `FREEZE` has no exclusion, one without `PAUSE` a delayable
one (PQP-71).

## 13. Privacy: what each step reveals (SPECIFIED)

| Step | Public | Hidden |
|---|---|---|
| Step 1 | depositor UA, time, that it is a pool deposit (`to = POOL_SINK`), whether it carries a delivery (a deposit for another owner); the auditor (`FULL`) reads the amount | the amount, the note's owner |
| Step 2 | the leaf, time, the gap since step 1 (the depositor UA is in step 1's record, not the sender) | the note's owner, value, `ρ` |
| Public deposit | depositor UA, denomination, `passed`, time, the leaf, the precommitment `p` (calldata, and in state as the delivery anchor, PQP-81), whether it carries a delivery | owner, `ρ` |
| Withdraw, public | recipient, amount, fee, relayer, time, the root chosen; under `CREATOR` whether the change is passed (a delivery present) | which deposit (among the association set) |
| Merged hidden withdraw | recipient UA, fee, relayer, time; under `CREATOR` kept / passed; the auditor reads `w` | `w` and which deposit |
| Ragequit | depositor, the deposit, the leaf, its nullifier (so the spends of its line before it), the payout | — |
| Auditor link (option) | to the auditor only: which deposit each withdraw spends | — |
| `OFFCHAIN` verifier | to the verifier only: every verdict request (statement, proof, the requester's signature), including requests that never land, and who asked; a recipient that signs a `poolNoteOut` request links itself to the withdraw before it lands | nothing the chain hides from it beyond what the statement shows |

The anonymity set of a hidden withdraw is every admitted deposit; timing, counts, the fee and the root remain
fingerprints (the SDK uses one fee schedule and the newest root). A non-empty delivery marks a payment to another owner,
and under `CREATOR` it publishes the kept / passed witness bit of each withdraw (review E-13; a wallet may send a dummy
record to itself at ≈ 2.9 M state gas to hide it, an option, not a rule). Without the link the auditor still reads every
deposit and payout amount with its endpoint, so unique amounts link for it.

## 14. SDK, node and wallet (SPECIFIED)

<a id="PQP-90"></a>**PQP-90 — Seed derivations** (`ua-rs`, the one signer; `clientkeys` for the vectors). `poolSeed =
HKDF-SHA256(BIP-39 seed, salt "scaas.ua.pq.v1", info "scaas.pqz-pool.v1" ‖ u32(account) ‖ u32(i))`, derived in the key
worker only, its own branch (never a signing, PQZ, KEM or Zether key). Field elements from it by `HKDF-Expand` to
8-byte words masked to the set's `LOG2Q` bits, accepted below `q`: `nk_k` (`"SCAAS-PQZ-POOL-NK-V1" ‖ u32(k)`; `k = 0`
self-deposits, `k ≥ 1` receiving addresses, gap limit 20); a deposit's `ρ` (`"…-RHO-V1" ‖ chainUid ‖ token ‖ salt`, the
16-byte salt fresh per deposit and stored in the record); an own change's `ρ′` (`"…-CHANGE-V1" ‖ chainUid ‖ token ‖
nf ‖ salt`); a withdraw's `ρ_w` (`"…-RHOW-V1" ‖ chainUid ‖ token ‖ nf ‖ salt`), its leg seed `seed_leg` (PQP-64), the
link group's seed (PQP-36) and `wMemo`'s pad (PQP-28), each over `nf ‖ salt` with the withdraw's fresh salt (review
F-1); the creator memo key `HKDF(poolSeed, "SCAAS-PQZ-POOL-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ id)` with `id` the
deposit's salt (a deposit) or the spent note's `nf ‖ salt` with the withdraw's fresh salt (a passed change: a rebuilt
withdraw with another `a′` never reuses the single-use key; review F-4, Fable re-review R-7).

<a id="PQP-91"></a>**PQP-91 — The hidden deposit as one operation.** The SDK sends step 1, waits for its receipt, reads
`depositNo` from `poolDepositAt(ua, i)`, proves step 2 and sends it (itself or through any relayer; step 2 is unsigned);
a failure of step 2 is retried with no deadline. **Recovery from the seed and state alone** (ruling 2; review A-18):
for each own deposit record `poolDepositAt(ua, i)` still `status = 1`, take its `sendCounter`, key version and salt,
re-derive `(r, e1, e2)` from `seed_enc` (CTR-PQZ-19, CTR-PQZ-23; on an opening token from its `seed_leg`), recover the
digits from `v_t − pk_poolᵀ r − e2 = Δ·d` (no decryption: the sink has no secret), **re-encrypt and compare with the
stored `(u, v_t)` byte for byte** (so a lying node cannot feed it another credit; review F-11), re-derive `ρ` from the
record's salt, `a` from `nk_0` or, for a deposit for another owner, from the creator memo of the deposit's delivery
record, check `C_11(C_7(a, ρ), β)` against the record's `commitment`, and send step 2. A test stops between the steps
and completes from a fresh install with the seed alone, **for a self-deposit and for a deposit to another owner** (review
F-4). **Note recovery:** for each own deposit record rebuild `ρ` and `v` (hidden: from the credit; public: the
denomination), check the stored leaf, follow each note's nullifier record to its change leaf (`v′` from the record's `w`,
`fee`, `feeB`, or a hidden payout's `w` from its blob by its re-derived randomness, or from `wMemo` in the two-step form;
`ρ′` from `nf` and the record's salt) until a ragequit or a zero change; under `CREATOR` the change owner `a′` of a pass
from its creator memo.

<a id="PQP-92"></a>**PQP-92 — Delivery and scanning.** A payment request (off chain) carries ZAP-54's `(recipient UA,
family 2, payment KEM version, kemPkHash)` and `(k, a_k)`; the payer reads the key under ARCH-POS-15 and refuses one whose
`keccak256` is not `kemPkHash`, encapsulates (PQP-81). **Reads** (review E-6, A-22): delivery records, leaves, roots,
deposit and nullifier records feed a decapsulation, an acceptance or a recovery, so they follow
[ARCH-POS-15](../../decisions.md#ARCH-POS-15)'s rule for reads that feed a decryption (named or default nodes, or
discovered nodes only under the majority option with at least three); leaves are downloaded in whole pages in order from
the wallet's last position (never the pages around its own index), the root recomputed and accepted only against a root
of `poolRoots()` read that way; one node per path build, failover between builds, never mixing pages of two nodes. **Per
record** from the last position: decapsulate with each own `pqz-pool` payment KEM version (every version of
`paymentKemVersions(ua, 2, …)`, PQP-80) and open under the record's anchor (PQP-81); take `(v, β, ρ, k, depositNo)` (the
record's `depositNo` for a deposit, the sealed one for a pass or a resend), rebuild the leaf with `a_k` and accept only
if it equals `leaves[leafIndex]` and its nullifier is unspent. **A record of a hidden deposit still `status = 1`**
(Fable re-review R-6) precedes its leaf: the wallet checks `C_11(C_7(a_k, ρ), β)` against the deposit record's
`commitment` at once, keeps the opened record with the deposit number, and re-reads that deposit record on every scan
until `status = 2`, then checks the leaf as above (an incremental scan never drops a pending deposit's record); **before showing** the note, read its deposit record: not `excluded` and, under an association mode, its label in
the current association root, and show that the note's exit depends on that label (review E-12 (a)); drop silently
otherwise (≈ one hybrid decapsulation per record and version; 10^6 records ≈ 30–60 s of one core, then incremental
[estimate, research note §7.3]). The payer's SDK checks after landing that the record opens to the request's key (it
encapsulated itself) and **shows** a record the recipient reports unopenable, with `mtxPoolDeliver` to resend (ruling 8).

<a id="PQP-93"></a>**PQP-93 — Wallet.** Shows what each step reveals (§13) before signing; never sends a withdraw from the
user's own account (a relayer, any open node); on an `OFFCHAIN` token binds a relayer in every withdraw (its
`poolNoteOut` request is signed by the relayer, so the recipient need not link itself early; review E-14); uses the
newest root and one fee schedule; sets `β = 1` on a `CREATOR` deposit for another owner and writes the creator memo of
every delivery; **shows a received `CREATOR` note as revocable** by its label's depositor (named, from the deposit record)
until it has left the pool, never as settled money (review E-4); holds unrequested notes (a delivery to an address it
gave no request for) apart and never sweeps them with others, so a duster cannot link its payee's spends (review E-12
(b)); **computes the nullifier of every received note and does not show as money a note whose nullifier equals that of
any own note, spent or not** (only one of them can ever be spent; it keeps such a note apart and says why; review E-12
(c), restored in this form after Fable's re-review R-2, which showed the index alone did not make nullifiers unique);
keeps pool notes in the device vault.

<a id="PQP-94"></a>**PQP-94 — Node** (its own round): `typed.rs` rows and `guard.rs` per-kind rules for every pool entry,
equal to the contract's `mtxSelectors` both ways; the withdraw jobs, step 2, step B, the link and `mtxPoolDeliver` carry no signer:
the node builds their bytes from named fields, refuses hex forms (`HEX_ARGS_REFUSED`), bounds every decode by length and
depth; it simulates every pool job and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` /
`UnknownAspRoot`); never reports `dead` while the transaction may land; lane caps and quotes apply the regular and
total limits (ARCH-POS-33). **Unsigned jobs** (review E-7, as ZAP-57): the node sends a withdraw, step A, the link or step B only
when the job pays this node at or above its quote (`relayer` its lane key and `fee` / `feeL` / `feeB` to its fee
recipient); step 2
and `mtxPoolDeliver` pay no fee, so a node sends them only for a requester it serves (its own quote and rate limit, or the
depositor's own submission); it drops a queued job whose nullifier is already spent or pending in its lanes (and so a
`CREATOR` withdraw raced by its creator's ragequit, review E-4); it keeps a per-source budget for simulations of unsigned
jobs (a junk proof costs a full verify to simulate); it orders a queued withdraw before newer inserts of its own lane.
Its `OFFCHAIN` verdict fetch builds the pool request classes (VS-71: as a `relayer` it runs `pqz-offchain` before signing a
`poolNoteOut` request); the indexer serves the pool's views from state (PQP-42; leaves in pages of at most 100), never
from logs alone; a relayer publishes its fee schedule. A submit option that does not gossip a governance exclusion
before inclusion (covering PQP-71's whole sequence) is PLANNED; until it exists the issuer accepts that a watched holder
can withdraw first.

<a id="PQP-80"></a>**PQP-80 — The payment KEM record** is ZAP-54's, the one definition both pools use (Zether pool spec
on branch `zether-anonymity`; owner 2026-11-30: the PQZ pool takes its family 2): `UAPaymentKemRecord{bytes32 ua; uint8
family; uint64 version; uint8 scheme; bytes32 kemPkHash}` with `family = 2` (`PQZ_POOL`), its signing under
`PURPOSE_PAYMENT_KEM`, scheme 1 (ML-KEM-1024 + X25519), the per-family seed path `HKDF-SHA256(ikm = BIP-39 seed, salt =
"scaas.ua.payment-kem.v1", info = "scaas.payment-kem.1" ‖ u8(2) ‖ ua ‖ be64(version), L = 96)`, the views and the
family-labelled delivery KDF are ZAP-54's; nothing of it is restated here, and its rule moves to `accounts.md` when
built. (This replaces the earlier `bytes32 family`, seed path and KDF label of this spec.) That includes ZAP-54's
version list (Zether spec, Codex ALL-9): per `(ua, family 2)` versions are write-once in any order and kept in
publication order, read through `paymentKemAt(ua, 2, version)`, `paymentKemCount(ua, 2)`, `paymentKemVersions(ua, 2,
from, n)` (`n ≤ 100`) and `paymentKemLatest(ua, 2)` (the last published, not the highest number); a payment request
names its version explicitly, and a restored wallet finds every own family-2 version, sparse or out of order, by count
and pages (PQP-92).

<a id="PQP-81"></a>**PQP-81 — The delivery record** (the PQZ pool's own plaintext and layout, ZAP-54's KDF).
`struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealed; bytes creatorMemo; }`: all empty, or `kemScheme ==
1`, `|kemCt| = 1,600`, `|sealed| = 101`, `|creatorMemo| = 81` (`DeliveryMalformed()`). The payer encapsulates to the
recipient's family-2 key (`kemSecret`), takes `deliveryKey(2, kemSecret, chainUid, token, leaf)` with **the pqz-pool
leaf encoding = the record's anchor** (8 × `be8`, 64 B), and ZAP-54's AAD (`u8(2) ‖ chainUid ‖ token ‖ anchor`), and
seals
`be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo) ‖ be32(k)` (85 B) with AES-256-GCM-SIV (zero nonce, single-use key):
101 B. In a deposit's record the payer seals `depositNo = 2^64 − 1` (it cannot know the number) and the token writes the
deposit's number into the delivery record (PQP-9); in a withdraw's pass the payer seals the label's deposit number and
the record's is `2^64 − 1`. **The anchor** (Fable re-review R-3; review A-11) is a digest in state that the payer
knows before inclusion and the recipient reads without opening anything: for a record written by a deposit (its
`depositNo ≠ 2^64 − 1`) the deposit record's `commitment` (`c` of a hidden deposit, the payer's own; the precommitment
`p` of a public deposit, stored there by PQP-24); otherwise `leaves[leafIndex]` (a withdraw's pass: its `changeLeaf`,
which the payer computes; `mtxPoolDeliver`: the named leaf). `p` itself is never the anchor of a hidden deposit or a
pass: it is not public there and must not be (a clear `p` lets anyone test amounts against `cm`, review F-2), so the
recipient could not form the key (the defect R-3 found in the earlier `p` binding). The wallet's leaf rebuild (PQP-92)
ties the opened content to the note. A controller call (§17 item 16). **No view tag** (aligned to ZAP-55: a tag from the combined
secret saves no decapsulation, only one AEAD that already rejects). **`creatorMemo`** (review F-4): `a ‖ u8(β)` (65 B)
sealed with AES-256-GCM-SIV under the creator memo key (PQP-90; zero nonce, single-use key, AAD `chainUid ‖ token ‖
id`, `id` as in PQP-90): 81 B, on every non-empty delivery, so the depositor of a deposit for another owner completes step 2 and, under
`CREATOR`, ragequits after a reinstall. The record never names the recipient (the KEM's key-indistinguishability is an
assumption, as ZAP-55); the contract checks lengths only and stores it (SSTORE2, ≈ 1,900 B). Self-deposits and kept
change notes need none.

## 15. Vectors planned (SPECIFIED)

`smartcontracts/vectors/pqz-pool/`, generated once and read by `pqzh` / `pqz-ffi`, `ua-rs`, `clientkeys`,
`scaas-pqz-verifier`, the node and the forge tests (one reproducer alone is a defect): the hash per set and variant
(the spike's KAT rows: permutations, compressions, a sponge per sponge tag and a tagged compression per compression tag
with their domains, the depth-32 roots after 0–5 inserts, the empty root through `root()`, the last valid and first
invalid index); `π`, `pk_pool` and label derivations; address, precommitment, leaf, nullifier (both modes, two
indices, two pools, and as negatives the re-review's pairs: R-1's crafted `ρ = κ_3 − κ_10`, whose `nf − a` is not `nk`,
and R-2's `ρ` shifted by the index difference, whose nullifier differs; the spike's `lineage` vector section), commitment `c`, `H_8`, the pad and `vMemo` (a repeated `ρ` with two nullifiers, two salts);
the folded `memoHash` of step 1; every typed struct's typehash and digest and every `ctx` (with a non-zero relayer,
fee recipient, recipient and salt); `PqzPoolDigest` packing and a lane `≥ q` refused; each relation's statement bytes per
set and variant with a proof (fixed prover seed under `test-hooks`, marked not zero knowledge) and a negative per binding
(the spike's mutants: root, association leaf, nullifier, index, limbs, carry, high limb, bits, selection, owner, leaf,
encryption ranges, the L3 remainder); **one negative and one mutant each for the new constraints** (review F-10): `β`
boolean; the `β′` rule (red line: a note passed twice accepted); `ρ′ = H_8(ρ)`; `vMemo` and its pad's domain; `p =
C_7(a, ρ)` on the spent note and on the change; `c` against `(β, p)` in `R_NOTE_IN`; the link (`n` ↔ `label` and `linkCommit` in the withdraw, the
ciphertext ↔ `linkCommit` and digits 8–15 zero in op 14; a public payout before the link, and a step B before it,
refused); the association path's own bits boolean; the self-test pairs; the delivery record and creator memo (fixed KEM
test keys, AEAD) and their malformed forms; the seed derivations of PQP-90; the step-1 recovery rows (a credit, the
seed, the digits; a self-deposit and a deposit to another owner). **Contract tests** (review A-20): the association tree
with an exclusion followed by inserts against a full recompute, and the epoch restart; a pool verdict with the token's
PQZL id and an op-1 verdict with the pool id (`PqzVerdictMismatch(2)` both ways); a stop between step A and step B
recovered from `wMemo`; a key rotation between A and B (step B re-proved at the new version lands); a copied step B with
other openings refused; each statement view against the Rust builder byte for byte; the layout pin and the size-gate
rows; a gas pin per variant that changes the form (association, opening token, link, `CREATOR`); the reserved-id
refusals of PQP-5 per entry; the fee rules with the whole note value in `fee` on kinds 12 / 13 (review E-2); the
`OP_POOL_SELFTEST` digest. Each positive row has its negative; mutants per ARCH-POS-23.

## 16. Flows

Hidden deposit, the two steps and the recovery (PQP-20, PQP-21, PQP-91):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (PQ holder UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: rho from seed + salt, p = C7(a, rho), c = C11(p, beta); op 1 to POOL_SINK: R_TX proof, PqzAuth (memoHash folds c and the delivery)
    W->>R: step 1 (mtxPoolDepositHidden)
    R->>T: op 1 checks, CHAIN_DERIVED admission
    T->>T: op blob in state, sinkCredit[n], deposit record (status 1, c), delivery record, association leaf
    Note over W,T: the app may stop here: the credit waits in the sink, no deadline
    W->>T: read poolDepositAt(ua, i): n, salt, c
    W->>W: leaf = H1(v, beta, label(n), p), R_NOTE_IN proof (no signature)
    W->>R: step 2 (mtxPoolDepositComplete), any sender
    R->>T: credit unconsumed, statement from state (label, c, credit), verify
    T->>T: credit consumed, leaf inserted, root pushed, status 2
    Note over W: recovery on a fresh install: own deposit records with status 1,<br/>(r, e1, e2) from seed_enc, digits from v_t - pk_pool^T r - e2 = Delta d,<br/>a from nk_0 or the creator memo, check c, then step 2
```

Withdraw (PQP-26, PQP-27, PQP-28):

```mermaid
sequenceDiagram
    participant O as Note owner (nk)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: newest root, path from the leaves in state, association root, poolWithdrawForm()
    O->>O: fresh salt, ctx = hashStruct(struct), proof (root, nf, change, amount or output ciphertext)
    O->>R: named fields + proof, no signature
    R->>T: mtxPoolWithdraw / mtxPoolWithdrawHidden / step A then step B (with the link: the withdraw or step A, then mtxPoolLink, which pays or lets step B pay)
    T->>T: root and association windows, nullifier unspent, fee rules, statement from state, verify
    T->>T: nf recorded, change inserted, amount to recipient (or a PQZ credit), fee to feeRecipient
```

Ragequit (PQP-30):

```mermaid
sequenceDiagram
    participant D as Depositor UA
    participant T as Token (pool)
    D->>T: deposit record, the note's stored leaf (LINEAGE: own note; CREATOR: any note of its line, value from vMemo)
    D->>D: proof of the opening and the nullifier, poolAuth over PqzPoolRagequitAuth
    D->>T: mtxPoolRagequit(r, out, proof, poolAuth)
    T->>T: depositor of the record signed, nf unspent, verify (no association check, open under PAUSE and FREEZE)
    T->>D: the note's value to its own account (public units or a PQZ credit; frozen stays frozen)
```

## 17. Controller calls

1. `PqzPoolConfig` as one field of `ConfidentialConfig`, its checks and the 8-denomination bound (PQP-1, PQP-2).
2. Step 1 as a named entry `mtxPoolDepositHidden` running the op-1 path with `to = POOL_SINK`, so `R_TX`,
   `PqzAuth` and the verifier's `transfer` class stay as they are (PQP-20, PQP-63).
3. The label from a token-wide deposit counter assigned at step 1 (fixed before step 2 is proved: no race) (PQP-20).
   For the owner's Q5 answer (insert at step 2 where step 1 does not fit, index `depositNo`): `poolAssocStep()` derived
   at `initialize` from the registry's ML-DSA path; where it is 2 the association tree stores its path nodes so step 2s
   land in any order at index `depositNo` (a frontier needs in-order inserts; a path in calldata costs 64 compressions
   and races other step 2s), and the exclusion reads them instead of taking a path (PQP-3, PQP-9, PQP-21, PQP-37,
   PQP-70).
4. The precommitment `p = C_7(a ‖ ρ)` in the leaf, so the contract can hash a public deposit's leaf (PQP-11).
5. `CREATOR`'s passed flag `β`, the secret chain `H_8` and the proven value memo with the pad `C_9(ρ′, nf)` as the
   construction of "one hop, every note ragequittable" (PQP-33).
6. On an opening token the sink gets no opening; hidden payouts carry openings from the payout's leg seed (PQP-64).
7. `OPTIONAL` auditor mode treated as `FULL` on hidden pool outputs (a per-op opt-out is a fingerprint) (PQP-35).
8. The auditor link as a separate encryption group of the deposit number in a transaction of its own (owner, §18 Q6),
   bound to the withdraw by the commitment `C_12(ρ_l, (n, 0^7))` (tag 12), paid by `feeL`, the payout released by it;
   a linked hidden withdraw is three transactions (PQP-29, PQP-36).
9. A bound `relayer` is the only sender, and a `feeRecipient` beside it (the lane key holds gas only) (PQP-26).
10. Step B is paid by `feeB`, fixed and conserved at step A, to step B's own named fee recipient; anyone may send step B
    (PQP-28; review A-6).
11. Exclusion by the bit-5 `FREEZE` holder; `NAMED_ASP` roots by a CTR-PQZ-12 holder `aspUA` (PQP-37, PQP-38).
12. Step 2, step B, ragequit, the exclusion, `mtxPoolDeliver` and `mtxPoolPostAspRoot` open under `PAUSE`; step 2 open
    under `FREEZE` (§6).
13. `mtxPoolDeliver` open to anyone without a signature (the pass payer is anonymous) (PQP-39).
14. The sink key stored once by SSTORE2 at `initialize` (one key-read path) rather than expanded per use (PQP-5).
15. The hash constants keep the spike's labels (`…-V0`): the reviews cover the generated constants (PQP-10).
16. The pqz-pool delivery plaintext and layout (PQP-81) on ZAP-54's record, version list and KDF; the pqz-pool leaf
    encoding in the KDF is the record's anchor, a digest in state the payer knows before inclusion: the deposit record's
    `commitment` (`c`, or a public deposit's `p` now stored there) for a deposit's record, else the leaf (a pass's
    `changeLeaf`, a resend's leaf) (Fable re-review R-3; the leaf itself is not known to the payer of a step 1 or a
    public deposit, and `p` is not public for a hidden deposit or a pass).
17. No `decisions.md` entry from this spec: `PQP-` ids are this spec's; the controller records the register entry for
    the pool's new rules (review A-22), and a build round gives them `CTR-PQZ-*` ids.
18. The tagged compression `C_tag(x, y; dom) = C(x, y + κ)` as the owner's "one-permutation compression with its own
    domain tag", tags 7, 9, 10, 11, 12 (PQP-11), with the shift rule (the shifted block chosen only by a party that knows
    every input, or fixed): the `LINEAGE` nullifier `C_10(ρ, nk)` (Fable re-review R-1, R-2).
19. The step-1 commitment `c = C_11(p, (β, 0^7))` bound by folding it into step 1's `memoHash` word (no new statement
    word, so no new `proofSystemId`), with the delivery folded beside it, the delivery moved from step 2 to step 1
    (PQP-20).
20. A per-build salt as `bytes16`, entering statements as two field words (PQP-8); in every withdraw and ragequit struct.
21. The withdraw form a constant derived at `initialize` (merged only with `ALL`, no link, at `n2304` / `n2048`), so
    `NAMED_ASP` takes the two-step form as `CHAIN_DERIVED` does (PQP-3).
22. `maxFee` as a creation field, required non-zero on kinds 12 / 13 (PQP-1, PQP-2).
23. `OP_POOL_SELFTEST` as op 13 with its own digest, so the PQZL self-test of tokens without the property does not move
    (PQP-51).
24. `verifierFee` 0 on every pool entry but step 1 (PQP-61).
25. A creator memo on every non-empty delivery, in both modes (PQP-81).
26. The pool payout blob in op 1's layout with a zero `P(v_f)` and its own `entryRef` (PQP-27).

## 18. Open questions for the owner

Only what the rulings do not answer:

- **Q1 — The precommitment on the merged hidden withdraw.** A public deposit's leaf must be hashed by the contract without
  seeing `a` or `ρ` (C4), which adds one permutation per leaf a relation derives: the merged withdraw at the design set
  goes from 15.78 M (0.996 M under 2^24) to ≈ 15.87 M (≈ 0.90 M under) [estimate]. **Answered (owner 2026-11-30):
  accepted.** With the tagged compression (owner 2026-11-30) the precommitment costs one permutation and the `LINEAGE`
  nullifier one fewer, so the merged withdraw is ≈ 15.86 M with the byte table (§10).
- **Q2 — The auditor link's cost.** **Answered (owner 2026-11-30): the separate group; with the link the hidden
  withdraw is two transactions.** The figures it was answered on left out the link ciphertext (review A-3); Q6 has the
  corrected ones.
- **Q3 — A `PRECOMPILE` chain without the ML-DSA precompile.** **Answered (owner 2026-11-30):** step 2 carries no
  signature; the depositor commits at step 1. Applied in the fix round as a hiding commitment `c = H(β ‖ p)` (owner
  2026-11-30) bound through `memoHash` (PQP-20, PQP-21); the hidden-payout ragequit without the ML-DSA precompile fits
  (§10, [computed]).
- **Q4 — Where the code lives.** **Answered (owner 2026-11-30): state in the token, the pool bodies and the hash in
  linked external libraries.**
- **Q5 — Where the association leaf of a hidden deposit is inserted.** **Answered (owner 2026-11-30, after Fable's
  re-review R-4):** at step 1 where step 1 fits 2^24 (chains with the ML-DSA precompile); otherwise at step 2, and a
  `CHAIN_DERIVED` token on such a chain takes the Poseidon2-matrix hash variant (step 2 ≈ 14.8 M [estimate]); still two
  transactions; the association index stays `depositNo`; no `mtxPoolAdmit`. Applied: `poolAssocStep()` (PQP-3), the
  creation check (PQP-2), step 2's write (PQP-21), the exclusion (PQP-37), admission (PQP-70). Fable's R-4 points as
  they bear on this answer: out-of-order step 2s at index `depositNo` need a tree that is not a frontier, so the
  association tree there stores its path nodes (≈ 15.2 M for step 2 [estimate], ≈ 0.4 M above the ≈ 14.8 M that counted
  a frontier insert; §17 item 3, a controller call); step 2 inserts nothing for a record excluded after step 1 and
  repeats no compliance read; the exclusion reads the stored nodes, so a step 2 landing under `PAUSE` cannot void it.
  Measured in the build first.
- **Q6 — The auditor link together with an association proof.** **Answered (owner 2026-11-30, after R-4):** with the
  link on, a withdraw is two transactions and its payout is released only by the link transaction, so the link cannot
  be skipped; measured first. Applied (PQP-29, PQP-36, §7.8, §10): the withdraw or step A commits to `n` by
  `C_12(ρ_l, (n, 0^7))` (≈ +0.1 M); the link transaction is `R_NOTE_OUT`'s shape with one leg, ≈ 14.3 M regular and
  ≈ 28.5 M state at the design set (Fable's ≈ 14 M + ≈ 28 M, recomputed from §10's rows) [estimate]; it pays a public
  withdraw's `amount`, and step B refuses until it lands. For the owner: a linked hidden withdraw is therefore **three**
  transactions (step A, the link, step B; step B with the link would be ≈ 18 M), the ruling's "two" holding for the
  public withdraw.
- **Q7 — The headroom on the real calldata** (review A-4). **Answered (owner 2026-11-30):** the merged withdraw's
  headroom (≈ 0.92 M plain, ≈ 0.71 M on an opening token, ≈ 0.50 M with an `OFFCHAIN` `mldsa65` verifier, ≈ 0.32 M in
  the worst `CREATOR` case [estimate]) is accepted at `n2304-kmax4096`; the cases that do not fit at the other sets are
  restricted there, measured first. Those cases [estimate, §10]: at `n2560-kmax16384` the hidden-payout ragequit at
  ≈ 16.83 M on an opening token **or with an `OFFCHAIN` `mldsa65` verdict** (the case Fable's re-review R-7 added) and
  ≈ 17.04 M with both (a public payout only there), and the link transaction at ≈ 16.05 M (≈ 0.73 M under, inside the
  cap but below the ≈ 1 M headroom: restricted if the measurement does not fit); on a PQZH value token at
  `n2048-kmax1024` a step 1 for another owner with its delivery (≈ 0.1 M over: the delivery by `mtxPoolDeliver` after
  step 2).
