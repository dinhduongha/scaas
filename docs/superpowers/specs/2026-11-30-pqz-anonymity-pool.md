# PQZ anonymity pool: a pool modelled on Privacy Pools for PQZ tokens — design

**Status:** SPECIFIED. Nothing here is built. The spike it rests on is research code, **UNAUDITED**, and so is every
relation, hash and statement below. Written 2026-11-30 on branch `pqz-anonymity` from the owner's rulings in
[ARCH-POS-31](../../decisions.md#ARCH-POS-31) and its Change of 2026-11-30 (layout L3, `n2304-kmax4096` the design set,
the payment KEM record space, the verification paths), ARCH-POS-33 on branch `gas-8037` (gas under EIP-8037,
`PqzAuth.proofHash`), CTR-PQZ-81 and the verifier-service spec on branch `verifier-service` (its C14, C15, VS-3, VS-71,
VS-72), the research notes [2026-11-28-pqz-anonymity.md](../../research/2026-11-28-pqz-anonymity.md) (the relations,
§4.7 the inputs from state) and [2026-11-30-pqz-pool-hash.md](../../research/2026-11-30-pqz-pool-hash.md) (the hash), the
spike `pqz-core/research/pool-spike/` with its runs, and its review (areas F, A, E; every row resolved). Docs only: no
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
   op 1 to the pool sink, step 2 `R_NOTE_IN`; step 2 refers to the step-1 credit (`entryRef`) and consumes it once;
   the credit never expires and is recovered from the seed and the chain. The **hidden withdraw ships in the same
   release**: one transaction at `n2304-kmax4096` (the merged circuit), two at `n2560-kmax16384` (step A + step B).
3. **Public deposits are an option, off by default:** fixed denominations, a list set at creation; no variable public
   amount.
4. **Withdraw authority is the zero-knowledge proof of `nk` alone** (no UA signature); the context word binds
   recipient, amount, relayer and fee; the recipient is any UA or address. Deposits and ragequit are signed by the
   depositor UA, which must be a [CTR-PQZ-12](../../contracts/pq-zero-knowledge.md#CTR-PQZ-12) holder
   (`UAPqzHolder`); the signature is checked on the UA's path ([CTR-UA-23](../../contracts/accounts.md#CTR-UA-23)).
5. **Ragequit, a creation option with two values.** Default `LINEAGE`: a withdraw's change note keeps the spender as
   owner (`owner2 = a`); a deposit made for another owner has no ragequit (a stated limit). Option `CREATOR`: the
   depositor may also ragequit a note it created for another owner, with its signature and the opening, without the
   owner's `nk`; the nullifier comes from the creator's per-note secret with the leaf index and the per-pool constant,
   so a ragequit and a withdraw of one note publish one nullifier; a note may be passed on once only, so every note
   stays ragequittable by its depositor.
6. **Pool sink:** a key expanded from a public seed, no known secret, never rolled or spent, its credits in state; not
   a UA.
7. **Auditor link** (deposit ↔ withdraw, encrypted to the auditor key and proven): an option, off by default.
8. **Delivery records in contract state**, wrapped to the recipient's **payment KEM key** in its own registry record
   space (a registry release), one key per family (`pqz-pool` here), each with its own version and rotation, derived
   on its own seed path; the delivery KDF carries the family label; ML-KEM-1024 + X25519 runs in clients only; a record
   the recipient cannot open is the payer's to resend (the note stays in the pool), and the SDK shows it.
9. **Regulated kinds 12 / 13** may take the property, with `CHAIN_DERIVED` mandatory. `FORCE` does not reach value in
   the pool (an accepted risk). The issuer excludes a label by a governance call with a non-zero `ref`; ragequit stays
   open; a frozen depositor ragequits to its own account, where the value stays frozen.
10. **Tree depth 32, the last 30 roots accepted.** The association-set provider is optional, off by default.
11. **Hash:** an algebraic hash over `F_q` (S-box `x^3`), both external-matrix variants a creation option, the Cauchy
    MDS variant the default. The SIS hash is a precompile op a chain switches on or off; off wherever the 2^24 cap
    applies (the SCaaS testnet included).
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
§9.1 there (ops 8–12, PQP-50); `accounts.md` (the payment KEM record space, PQP-80); the verifier-service spec's op map
(VS-3, PQP-63).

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
}
```

<a id="PQP-2"></a>**PQP-2 — Creation checks**, in order; each failure `PoolConfigInvalid(uint8 field)` with the field's
1-based position: disabled with any non-zero field; `hashMatrix > 1`; `hashKind ≠ 0`; `ragequitMode > 1`;
`associationMode > 2`; `CHAIN_DERIVED` on kinds 4 / 5 (no freeze to admit or exclude by) or anything but
`CHAIN_DERIVED` on kinds 12 / 13; `aspUA` set without `NAMED_ASP`, or `NAMED_ASP` with `aspUA` zero or not a registered
CTR-PQZ-12 holder; `auditorLink` on a token whose `auditorMode` is `NONE`; `denominations` longer than 8, not strictly
increasing, a zero entry, or an entry above `maxShielded`. Then the set: a token at `n2816-kmax65536` (no PQZH, `x^3` no
permutation of its field) reverts `PoolUnsupportedSet()`. Then the chain (PQP-51, PQP-60): a `PRECOMPILE` token whose
precompile self-test does not cover the pool ids reverts `PoolUnsupportedOnThisChain()`.

<a id="PQP-3"></a>**PQP-3 — Fixed at `initialize`:** the pool constant `π` (PQP-6), the sink key `pk_pool` (PQP-5), the
pool's proof-system id `poolPsid` (the set's id for `hashMatrix`, PQP-51), the empty-tree root pushed into the root
window, and under `CHAIN_DERIVED` the empty association root pushed into its window.

## 4. State (SPECIFIED)

<a id="PQP-4"></a>**PQP-4 — Namespace.** Pool state lives in the token, in its own ERC-7201 namespace `scaas.pqz.pool`
(pinned in `test/v2/layout/`), beside `scaas.pqz`. Nothing of it is a UA record. Where the code lives (the token, linked
external libraries) is the owner's call (§18 Q4).

<a id="PQP-5"></a>**PQP-5 — The sink.** `POOL_SINK = keccak256("scaas.pqz.pool.sink.v1")`, a reserved `bytes32` that no
UA id equals (no known preimage), used as `toUA` of a step-1 transfer. Its key `pk_pool` (`N` coefficients, `PqzCt.PK`
bytes) is expanded at `initialize` from the public seed `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid,
token))`: 8-byte big-endian words of `keccak256(seed ‖ be64(ctr))`, `ctr` from 0, each masked to the set's `LOG2Q`
bits and accepted below `q` (the spike's `expand`, PQP-6's method), and stored once by SSTORE2 as PQZ keys are; every
reader can recompute it. A uniform MLWE key has a short secret with negligible probability, so nobody knows one. The
token's key read for `POOL_SINK` returns this pointer; the registry is never asked. Credits to the sink are **sink
records**, never pending slots:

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
insert at `2^32` reverts `TreeFull()`), `frontier[32]`, every leaf in state (`leaves[i]`, two slots: a wallet rebuilds
a path from state alone), and a ring of the last 30 roots (`roots[30]`, `rootCount`). The empty subtrees `z_0 = 0^8`,
`z_(h+1) = C(z_h, z_h)` are code constants; `root()` before the first insert is `z_32`, pushed into the ring at
creation. A root is known when it is one of the last `min(rootCount, 30)` pushed; every insert pushes one.

<a id="PQP-8"></a>**PQP-8 — Digests.** A digest is 8 field words. On chain it is `struct PqzPoolDigest { uint256 w0;
uint256 w1; }`, `w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`, `w1` the same for `e4 … e7`: one canonical packing; a lane
`≥ q` reverts `PoolNotCanonical()` at every entry (review F-x, A-3, E-7). In a statement a digest is 8 `be8` words. The
nullifier set is keyed by `keccak256(abi.encode(nf))`.

<a id="PQP-9"></a>**PQP-9 — Records.**

| Record | Key | Fields | Written by |
|---|---|---|---|
| deposit | `depositNo` (`depositCount`, from 0) | `depositor bytes32`, `entryRef bytes32` (hidden), `salt bytes16`, `leafIndex uint32`, `source uint8` (1 hidden, 2 public), `status uint8` (1 in the sink, 2 in the tree), `denomination uint64` (public), `excluded bool` | step 1 / public deposit; step 2 sets `leafIndex`, `status` |
| deposits of a UA | `(depositor, i)` | `depositNo` | the same: `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, for recovery from state |
| nullifier | `keccak256(nf)` | `kind uint8` (1 withdraw, 2 ragequit, 3 step A), `changeIndex uint32`, `w uint64` (public, else 0), `fee uint64`, `outBlob address` (a hidden payout's op blob, else 0), `vMemo` (two field words, `CREATOR` only, PQP-33) | withdraw, ragequit; one to two slots |
| step A | `keccak256(nf)` (two-transaction form only) | `cw`, `recipient`, `keyVersion`, `wMemo bytes8`, `consumed` | step A; step B consumes |
| delivery | `deliveryCount` | `leafIndex uint32`, `pointer address` (SSTORE2 of the record, PQP-81) | any entry that carries one, and `mtxPoolDeliver` |
| association (`CHAIN_DERIVED`) | — | a second depth-32 tree of `H_asp(label)` in `depositNo` order: frontier, `assocRoots[30]`, `assocEpoch`; leaves derivable from the deposit records, not stored again | step 1, public deposit, exclusion |
| association (`NAMED_ASP`) | — | `aspRoots[30]`, `aspSeq` | `mtxPoolPostAspRoot` |
| auditor link | `keccak256(nf)` | the link ciphertext's op blob pointer (PQP-36) | withdraws, option on |

**Accounting.** Step 1 moves value from the depositor's `acc` into a sink record: `totalShielded` unchanged. A public
deposit moves `d · shieldScale` public units into `SHIELD_POOL` and adds `d` to `totalShielded` (the `maxShielded` cap
as `mtxShield`). A public payout and every relayer fee move public units out of `SHIELD_POOL` and subtract from
`totalShielded`; a hidden payout is a PQZ credit (no units move). The sink is never debited. Invariant tested: Σ deposits
= Σ (w + fee) + Σ ragequits + Σ live note values, with `balanceOf(SHIELD_POOL) == totalShielded · shieldScale`.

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
every vector row) joins CI. Hand edits of the outputs are refused as for `PqzSet.sol`. The external cryptanalysis
review of both variants (hash note §8) is a precondition of the release, not of this spec.

<a id="PQP-11"></a>**PQP-11 — Modes and uses.** Tree node `C(l, r) = first 8 of P(l ‖ r) + l`. Sponge `H_tag(dom; m)`
for fixed-length inputs: capacity word 8 = tag, word 9 = `len(m)`, words 10–15 = `IV + dom`; rate 8, absorb by
addition, output the first 8 words (hash note §3.2). Tags and uses (`π` = PQP-6; every field word `< q`):

| Tag | Name | Input (words) | `dom` | Permutations |
|---|---|---|---|---|
| 3 | address `a = H_3(nk)` | `nk` (8) | 0: one static address serves every pool | 1 |
| 7 | precommitment `p = H_7(a ‖ ρ)` | 16 | `π` | 2 |
| 1 | leaf `cm = H_1(v_lo, v_hi, β, label, p)` | 19 | `π` | 3 |
| 2 | nullifier, `LINEAGE`: `nf = H_2(nk ‖ ρ)`; `CREATOR`: `nf = H_2(ρ)` | 16 / 8 | `π` with the leaf index added to word 0 | 2 / 1 |
| 6 | label `H_6(depositNo)` | 1 | `π` | 1 |
| 5 | association leaf `H_5(label)` | 8 | `π` | 1 |
| 4 | amount commitment `c_w = H_4(w_lo, w_hi, ρ_w)` (step A) | 10 | `π` | 2 |
| 8 | `CREATOR` secret chain `ρ_next = H_8(ρ)` | 8 | `π` | 1 |
| 9 | `CREATOR` value pad `H_9(ρ′)`, first two words | 8 | `π` | 1 |

A note is `(v, β, label, a, ρ)`: `v < 2^64` as two 32-bit limbs, `β ∈ {0, 1}` the passed flag (always 0 in `LINEAGE`),
`label` its deposit's, `a = H_3(nk)` its owner, `ρ` a per-note secret. **The precommitment is new against the spike**
(whose leaf hashed `a` and `ρ` directly, 4 permutations): a public deposit's leaf is hashed by the contract (ruling 13),
which must not see `a` or `ρ` (a public `ρ` gives away the `CREATOR` nullifier; a public `a` publishes a stealth
recipient's address), so the depositor gives `p` and the contract hashes `H_1(v, β = 0, label, p)`. Cost: `R_NOTE_IN`
opens `p` directly (3 permutations, one fewer); every relation that derives `p` from `a` and `ρ` pays one more (§10).
Domain separation between the compression and the sponge is the IV's (review F-6). The SIS hash is not a mode here.

<a id="PQP-12"></a>**PQP-12 — The SIS hash** (PLANNED): a precompile op a chain switches on (no per-transaction cap,
blocks large enough for its ≈ 569 KB depth-32 path [measured, `runs/2026-11-30-fix-sis.txt`]) or off. Under the 2^24
cap it is off, so `hashKind = 1` is refused today (PQP-2); its relations, ids and precompile op are a later spec.

## 6. Entry points (SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing), `nonReentrant`, checks before effects, relayable by
anyone with a fee of 0 too: called directly, or through the token's generic self-call like every PQZ entry
([CTR-PQZ-21](../../contracts/pq-zero-knowledge.md#CTR-PQZ-21); an outer `UAEnvelope` fee from the signer's public
balance may be 0). Signed structs are typed EIP-712 in the token's own domain (`"SCaaS PqzToken"`, `"1"`, chain id,
token, salt `chainUid`), the token building each struct from the arguments and hashing every `bytes` itself; every
pool signature goes through `registry.requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, auth)` with `PURPOSE_PQZ_POOL =
keccak256("scaas.ua.purpose.pqz-pool.v1")`, and the signer must be a CTR-PQZ-12 holder (`UAPqzHolder`). Typehashes are
pinned (`*TypehashIsPinned`). Every proof-carrying entry takes `PqzSignedVerdict pqzVerdict` last (empty on
`PRECOMPILE`, [CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29)).

**Common checks**, first on every pool entry, in order: the pool enabled (`PoolDisabled()`); `chainUid` the token's
(`ChainUidMismatch(expected, got)`); `block.number ≤ validUntilBlock` (`PoolExpired()`); every digest argument
canonical (`PoolNotCanonical()`). `PAUSE` (bit 7) refuses deposits and withdraws (the token's pause error); ragequit, step 2, the
exclusion and `mtxPoolDeliver` stay open (§11). **The context word** `ctx` of a relation is the EIP-712 `hashStruct` of
the entry's named struct below (without proof or signature), computed by the token and put in the statement (§7): the
transcript binds it, no circuit row needs it.

### 6.1 Hidden deposit, step 1: op 1 to the sink

<a id="PQP-20"></a>**PQP-20 — `mtxPoolDepositHidden(PqzTransferArgs t, bytes proof, UASig pqzAuth, bytes accHint,
PqzSignedVerdict pqzVerdict)`**: the arguments of `mtxConfidentialTransferSingle` with `t.toUA` required to be
`POOL_SINK` (else `PoolSinkRequired()`), and its `UAEnvelope` twin. It runs the op-1 path unchanged — relation `R_TX` /
`R_TX0` (PQZL), `PqzAuth` with `proofHash` (gas-8037's release) over a statement whose `to` word is `POOL_SINK` and
whose `pk_t` is `pk_pool`; on an opening token `openingTo` is empty for the sink (it reads nothing) and `openingAuditor`
as op 1 — with these differences, in order after op 1's own checks:

1. Under `CHAIN_DERIVED`: the depositor's admission (PQP-70); a refusal `PoolNotAdmitted(ua)`.
2. Effects: the leg's credit becomes `sinkCredit[n]` (no pending slot), `n = depositCount++`; the deposit record
   (`source = 1`, `status = 1`, `entryRef`, `salt = t.salt`), the per-UA list; under `CHAIN_DERIVED` the association
   leaf `H_5(H_6(π; n))` inserted (its root pushed). Event `PoolDepositPending(n, depositor, entryRef)`.

Everything op 1 stores (the op blob, the memo, the auditor copy) is stored as for any transfer, so the depositor's seed
recovers the credit's randomness (CTR-PQZ-23) and the auditor on `FULL` reads the amount.

### 6.2 Hidden deposit, step 2: `R_NOTE_IN`

<a id="PQP-21"></a>**PQP-21 — `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, UASig poolAuth, PqzSignedVerdict
pqzVerdict)`** with

```solidity
struct PqzPoolNoteIn {
    bytes32 chainUid; address token; bytes32 depositor; uint64 depositNo;
    PqzPoolDigest leaf; PqzPoolDelivery delivery; uint64 validUntilBlock;
}
// signed: PqzPoolNoteInAuth(PqzPoolNoteIn op, bytes32 proofHash), proofHash = keccak256(proof) (verifier-service C15)
```

Checks, after the common ones: `token == this` (`PoolTokenMismatch()`); the deposit record exists with `source = 1`
(`PoolCreditUnknown(depositNo)`), its `depositor == n.depositor` (`PoolNotDepositor()`), `sinkCredit[depositNo]` not
consumed (`PoolCreditConsumed(depositNo)`); the delivery well formed (PQP-81, `DeliveryMalformed()`); `poolAuth` by the
depositor over `PqzPoolNoteInAuth` (`AuthRejected()`; a non-holder `UAPqzHolder`); the statement built from state
(§7.2) and the proof verified (PQP-60; `ProofRejected()`); `nextIndex < 2^32` (`TreeFull()`). Effects: the credit
consumed, the leaf inserted (root pushed), `status = 2`, `leafIndex`, the delivery stored if present. Event
`PoolDeposited(depositNo, leafIndex, leaf)`. Step 2 has no deadline and may be retried until it lands; nobody but the
depositor can consume a credit (its signature, and the proof binds the leaf). Open under `FREEZE` (no value leaves the
depositor; admission was decided at step 1, PQP-70).

### 6.3 Public deposit (option)

<a id="PQP-24"></a>**PQP-24 — `mtxPoolDepositPublic(PqzPoolPublicDeposit d, UASig poolAuth)`**, no proof:

```solidity
struct PqzPoolPublicDeposit {
    bytes32 chainUid; address token; bytes32 depositor; uint64 denomination; PqzPoolDigest precommitment;
    bytes16 salt; PqzPoolDelivery delivery; uint256 batch; uint256 nonce; uint64 validUntilBlock;
}
```

Checks: denominations enabled and `denomination` in the list (`PoolDenomination(d)`); the delivery well formed;
`poolAuth` by the depositor (`AuthRejected()`, `UAPqzHolder`), its `(batch, nonce)` consumed from the UA ledger's nonce
map (the UA ledger's nonce error, as every UA signature, [CTR-UA-18](../../contracts/accounts.md#CTR-UA-18)); `FREEZE` on
the depositor refuses (the token's freeze error, CTR-AS-05); under `CHAIN_DERIVED` admission (PQP-70); `maxShielded`
(as `mtxShield`); the depositor's public balance (the ledger's balance error); `nextIndex < 2^32`. Effects: `denomination · shieldScale` public units into
`SHIELD_POOL`, `totalShielded += denomination`, `n = depositCount++`, label `H_6(π; n)`, leaf `H_1(d_lo, d_hi, 0, label,
precommitment)` computed and inserted, the deposit record (`source = 2`, `status = 2`), the association leaf under
`CHAIN_DERIVED`, the delivery. Event `PoolDeposited`.

### 6.4 Withdraw

<a id="PQP-26"></a>**PQP-26 — `mtxPoolWithdraw(PqzPoolWithdraw w, bytes proof, PqzSignedVerdict pqzVerdict)`**, a public
amount, no signature:

```solidity
struct PqzPoolWithdraw {
    bytes32 chainUid; address token; PqzPoolDigest root; PqzPoolDigest aspRoot; PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf; PqzPoolDigest vMemo; bytes32 recipient; uint64 amount;
    address relayer; uint64 fee; bytes32 feeRecipient; PqzPoolDelivery delivery; uint64 validUntilBlock;
}
```

`aspRoot` is zero under `ALL`, `vMemo` zero under `LINEAGE` (only its first two words are used, PQP-33), `delivery`
empty under `LINEAGE` (a change keeps its owner). Checks, in order: `relayer ≠ 0` ⇒ `msg.sender == relayer`
(`PoolNotRelayer()`); `fee > 0` ⇒ `feeRecipient ≠ 0` (`PoolFeeRecipient()`); `amount + fee < 2^64` (`PoolAmountRange()`); `root` known
(`UnknownRoot()`); under `CHAIN_DERIVED` / `NAMED_ASP` `aspRoot` in the association window of the current epoch
(`UnknownAspRoot()`), else zero (`PoolNotCanonical()`); the nullifier unspent (`NullifierSpent()`); the recipient passes
the token's receiver check (CTR-AS-07, its error) on kinds 12 / 13; the statement (§7.3) and the proof; the delivery
well formed; `nextIndex < 2^32`. Effects: the nullifier record, the change leaf inserted (a zero change too, so a full
withdraw looks like a partial one), `amount` public units to `recipient` and `fee` to `feeRecipient` out of
`SHIELD_POOL` (as `mtxUnshield` pays its `recipient`), `totalShielded −= amount + fee`, the delivery, the auditor link
(PQP-36). Event `PoolWithdrawn(nf, changeIndex, recipient, amount, fee)`.

<a id="PQP-27"></a>**PQP-27 — `mtxPoolWithdrawHidden(PqzPoolWithdrawHidden w, PqzPoolOutput out, bytes proof,
PqzSignedVerdict pqzVerdict)`**, the merged circuit, one transaction (at `n2304-kmax4096` and `n2048-kmax1024`; refused
`PoolTwoStepSet()` at `n2560-kmax16384`):

```solidity
struct PqzPoolWithdrawHidden {
    bytes32 chainUid; address token; PqzPoolDigest root; PqzPoolDigest aspRoot; PqzPoolDigest nullifier;
    PqzPoolDigest changeLeaf; PqzPoolDigest vMemo; bytes32 recipient; uint64 recipientKeyVersion;
    address relayer; uint64 fee; bytes32 feeRecipient; bytes32 openingsHash; PqzPoolDelivery delivery;
    uint64 validUntilBlock;
}
struct PqzPoolOutput { bytes u; bytes vRecipient; bytes vAuditor; PqzOpening openingTo; PqzOpening openingAuditor; }
```

`vAuditor` is present iff `auditorMode ≠ NONE` (PQP-35); the openings are present iff the token is an opening token
([CTR-PQZ-40](../../contracts/pq-zero-knowledge.md#CTR-PQZ-40)), `openingsHash = keccak256(abi.encode(openingTo,
openingAuditor))` (0 otherwise). Checks: as PQP-26, plus the recipient a registered PQZ holder whose current key
version at the token's scope is `recipientKeyVersion` (`AccountNotRegistered(ua)`, `StaleKeyVersion`), `out`'s lengths
the set's (`BadPayload()`), `openingsHash` matching. Effects: as PQP-26, except the payout is a PQZ credit: one op blob
`P(u) ‖ P(vRecipient) ‖ [P(vAuditor)] ‖ [O_t ‖ O_a]` by SSTORE2 and one pending slot of the recipient's queue (never
refused, CTR-PQZ-06), the nullifier record pointing at the blob; only `fee` leaves `SHIELD_POOL`.

<a id="PQP-28"></a>**PQP-28 — The two-transaction hidden withdraw** (`n2560-kmax16384` only, where the merged circuit
is 18.03 M, over 2^24 [computed, `runs/2026-11-30-layouts.txt`]; and on every set with the auditor link, §18 Q2):
`mtxPoolWithdrawStepA(PqzPoolWithdrawStepA w, bytes proof, PqzSignedVerdict pqzVerdict)`, the struct of PQP-27 with
`PqzPoolDigest cw` and `bytes8 wMemo` instead of `openingsHash` and without `out`; checks as PQP-27 except `out`, then
the step-A record (`cw`, `recipient`, `recipientKeyVersion`, `wMemo`); the nullifier spent and the change inserted
here; `fee` paid here. `mtxPoolWithdrawStepB(PqzPoolDigest nullifier, PqzPoolOutput out, bytes proof,
PqzSignedVerdict pqzVerdict)`, no signature and no fee, anyone may send it: the step-A record exists and is not consumed
(`PoolStepAUnknown()`, `PoolStepAConsumed()`), the recipient's current key version still the recorded one
(`StaleKeyVersion`; the client re-proves step B only — `w` is fixed by `cw`), the statement from the record (§7.5), the
proof; then the credit as PQP-27 and `consumed`. `wMemo = w XOR first 8 bytes of HKDF(poolSeed, "SCAAS-PQZ-POOL-WMEMO-V1"
‖ nf)` lets a wallet stopped between the steps recover `w` (checked against `cw`; review E-5).

### 6.5 Ragequit

<a id="PQP-30"></a>**PQP-30 — `mtxPoolRagequit(PqzPoolRagequit r, PqzPoolOutput out, bytes proof, UASig poolAuth,
PqzSignedVerdict pqzVerdict)`**:

```solidity
struct PqzPoolRagequit {
    bytes32 chainUid; address token; bytes32 depositor; uint64 depositNo; uint32 leafIndex;
    PqzPoolDigest nullifier; uint8 payout; uint64 amount; uint64 keyVersion; bytes32 openingsHash; uint64 validUntilBlock;
}
// signed: PqzPoolRagequitAuth(PqzPoolRagequit op, bytes32 proofHash)
```

`payout` 1 public (`amount` the note's whole value, `out` empty), 2 hidden (a PQZ credit to the depositor at
`keyVersion`, `amount` 0, `out` as PQP-27). Checks: the deposit record's `depositor == r.depositor`
(`PoolNotDepositor()`); `leafIndex < nextIndex` (`PoolLeafUnknown()`); the nullifier unspent; `poolAuth` by the depositor
(`AuthRejected()`, `UAPqzHolder`); the statement (§7.6) with the **stored** leaf (no membership path) and the proof. No
association check, no `PAUSE` or `FREEZE` refusal: ragequit is always open. Effects: the nullifier record (`kind = 2`),
the payout to the depositor's own account (public units out of `SHIELD_POOL` to its UA-ledger balance, or the credit);
a frozen depositor's value stays frozen there. Event `PoolRagequit(nf, depositNo, leafIndex)`.

<a id="PQP-32"></a>**PQP-32 — `LINEAGE`** (default). The withdraw relation fixes the change owner to the spender's `a`
and `β′ = 0`; the ragequit opens with the depositor's `nk` (so only notes owned by the depositor are ragequittable; a
deposit for another owner has none: the stated limit). Nullifier `H_2(nk ‖ ρ)`.

<a id="PQP-33"></a>**PQP-33 — `CREATOR`** (option): one hop, every note ragequittable by its depositor.

- A deposit for another owner sets `β = 1` (the wallet's duty; a depositor that sets 0 loses only its own ragequit).
- A withdraw of a note with `β = 0` makes its change either **kept** (`a′ = a`, `β′ = 0`, `ρ′` free) or **passed**
  (`a′` free, `β′ = 1`, `ρ′ = H_8(ρ)`), chosen by a witness bit; a note with `β = 1` keeps its owner, `β′ = 1` and
  `ρ′ = H_8(ρ)`. So no note is passed twice, and the creator of a line, who knows its first `ρ`, knows every later `ρ`.
- Every `CREATOR` withdraw publishes `vMemo = (v′_lo + pad_0, v′_hi + pad_1) mod q` with `(pad_0, pad_1)` the first two
  words of `H_9(ρ′)`, proven; the creator reads the change value of every note of its line from the nullifier records
  and ragequits it with the opening `(v′, β′, label, a′, ρ′)`. Nullifier `H_2(ρ)`, the same for a withdraw and a
  ragequit, so the first to land is paid.
- Limits (stated): the creator can compute its payee's nullifiers and so sees when the payee spends (the recipient,
  time and, on a public payout, the amount); a passed line cannot be passed on again.

### 6.6 Auditor, association, exclusion, delivery

<a id="PQP-35"></a>**PQP-35 — The auditor on hidden outputs.** A hidden payout (PQP-27, PQP-28, PQP-30) carries the
auditor copy `v_a` under the token's auditor key iff `auditorMode ≠ NONE`; on `OPTIONAL` the pool always carries it
(controller call C7). The auditor reads amounts and endpoints as for op 1 (deposits at step 1, payouts here).

<a id="PQP-36"></a>**PQP-36 — The auditor link** (option, off by default): every withdraw (public, merged, step A)
also encrypts its deposit number `n` (the label is `H_6(π; n)`) to the auditor key in an encryption group of its own
(its own `(r_l, e1_l, e2_l)`, one leg: no randomness shared with the payout, so CTR-PQZ-04's hint bound is untouched),
proven in the same relation (`label = H_6(π; n)`, `n`'s 16 digits in the leg); the link ciphertext `(u_l, v_l)` is
stored by SSTORE2 under the nullifier (never-lose-ciphertext). The auditor decrypts a proven ciphertext in state:
CTR-PQZ-24's ordinary flow, not an oracle. With the link on, the hidden withdraw is the two-transaction form at every set
(the merged circuit with a second group is ≈ 18.4 M [estimate, §10]); §18 Q2.

<a id="PQP-37"></a>**PQP-37 — Exclusion** (`CHAIN_DERIVED`): `mtxPoolExclude(uint64 depositNo, bytes32 ref,
PqzPoolDigest[32] path, bytes32 chainUid)`, by a holder of bit 5 `FREEZE` (`NotHolder`), relayed through the
`GovernanceRouter` like every governance op (CTR-GOV-28's chain word). Checks: `CHAIN_DERIVED`; `ref ≠ 0`
(`PoolRefRequired()`); the record not excluded (`PoolAlreadyExcluded()`); `path` reproduces the current association
root from `H_5(label)` at index `depositNo` (`PoolPathMismatch()`). Effects: the leaf set to `0^8`, the new root and
every frontier node on the leaf's path recomputed, `assocEpoch + 1`, the association window restarted from the new root
(every earlier root void, review E-2), `excluded = true`. Event `PoolExcluded(depositNo, ref)`. Ragequit stays open for
the excluded deposit.

<a id="PQP-38"></a>**PQP-38 — `NAMED_ASP`:** `mtxPoolPostAspRoot(PqzPoolDigest root, bytes32 chainUid, uint256 batch,
uint256 nonce, uint64 validUntilBlock, UASig auth)`, signed by `aspUA` under `PURPOSE_PQZ_POOL`, pushes `root` into the
30-root ring. The ASP builds its tree of `H_5(label)` off chain; the withdraw proves membership as under
`CHAIN_DERIVED`.

<a id="PQP-39"></a>**PQP-39 — `mtxPoolDeliver(uint32 leafIndex, PqzPoolDelivery delivery)`**, no signature, no fee:
stores a delivery record for an existing leaf (`PoolLeafUnknown()`, `DeliveryMalformed()`), so a payer resends a
record its recipient cannot open (ruling 8); the payer of an in-pool pass is anonymous, so the entry needs no identity.
The sender pays the record's state gas (≈ 2.6 M [estimate]), the bound on spam.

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
named arguments, never taken as statement bytes from calldata** (review E-6): the table of each relation names the
source. One op per circuit, a fixed layout per `(op, opTag)`, the pool's own transcript label (PQP-52).

<a id="PQP-41"></a>**PQP-41 — Variants.** `<flags>` is `A<0|1>C<0|1>L<0|1>U<0|1>`: association proof, `CREATOR`, auditor
link, auditor copy on a hidden output. A token's options fix its variants; the precompile accepts each `(op, opTag)` with
the statement lengths of §8.

### 7.2 `R_NOTE_IN` (op 8, `NOTE-IN`, flags `C`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state (PQP-6) |
| `label` | 8 | `H_6(π; depositNo)`, computed by the token |
| `cm` | 8 | `n.leaf` (calldata, bound by `ctx` and `poolAuth`) |
| `pk_pool` | `N` | the sink key (state) |
| `u`, `v_t` | `N`, 16 | `sinkCredit[depositNo]` (state, the step-1 blob) |

Statement: there are short `(r, e1, e2)` (step 1's bounds `BETA_S`, `BETA_E`, `BETA_2`), digits `d_i ∈ [0, 16)`
(`i < 16`) and `(β, p)` with `u = Aᵀr + e1`, `v_t = pk_poolᵀ r + e2 + Δ·d`, `v = Σ d_i 16^i` in two 32-bit limbs,
`β = 0` under `LINEAGE` (a constant), `β ∈ {0, 1}` under `CREATOR`, and `cm = H_1(v_lo, v_hi, β, label, p)`. Binding: the
credit binds the digits (Module-SIS for `[Aᵀ | I]` at twice step 1's bounds and `Δ / 2 > ‖e2‖∞`; research note §9.1),
the spec carrying each set's numbers (`n2304-kmax4096`: 33,882 / 105,524 bits, `Δ / 2` 116.9 M against 64
[computed]). Layout L3 for `r`, `e1`.

### 7.3 Withdraw, public amount (op 9, `WITHDRAW`, flags `A C L`)

| Body field | Words | Source |
|---|---|---|
| `π` | 6 | state |
| `root` | 8 | `w.root`, checked in the 30-root window |
| `aspRoot` | 8 (`A1`) | `w.aspRoot`, checked in the association window |
| `nf` | 8 | `w.nullifier`, checked unspent |
| `changeLeaf` | 8 | `w.changeLeaf` |
| `vMemo` | 2 (`C1`) | `w.vMemo` |
| `amount`, `fee` | `be8`, `be8` | `w` |
| link: `pk_a`, `u_l`, `v_l` | `N`, `N`, 16 (`L1`) | the auditor key (state); the link ciphertext (calldata, stored) |

Statement: there are `nk`, `ρ`, `v`, `β`, `label`, a leaf index `idx < 2^32` (32 committed path bits) and a path such
that, with `a = H_3(nk)`, `p = H_7(a ‖ ρ)`, `cm = H_1(v_lo, v_hi, β, label, p)`: `cm` is leaf `idx` under `root`;
`nf = H_2(nk ‖ ρ)` (`C0`) or `H_2(ρ)` (`C1`) in the domain `π` with `idx` added to word 0 (the index from the path bits,
review F-1); `A1`: `H_5(label)` is a leaf under `aspRoot` (review E-1); `amount + fee + v′ = v` limb-wise with one carry
`k ∈ [0, 4)`, every limb in `[0, 2^32)`; the change `changeLeaf = H_1(v′_lo, v′_hi, β′, label, H_7(a′ ‖ ρ′))` with
`owner2 = a′ = a` and `β′ = 0` under `C0` (PQP-32) and PQP-33's rule under `C1`; `C1`: `vMemo` as PQP-33; `L1`: the link
group of PQP-36. `ctx` binds recipient, amount, relayer, fee, fee recipient, delivery, chain, token and pool.

**Step A** (op 9, `WITHDRAW-COMMIT`): the same, `amount` replaced by `cw` (8 words, from `w.cw`) with `cw = H_4(w_lo,
w_hi, ρ_w)`.

### 7.4 Merged hidden withdraw (op 10, `WITHDRAW-HIDDEN`, flags `A C L U`)

The body of §7.3 without `amount`, plus `pk_R` (`N`, the recipient's key at `recipientKeyVersion` and the token's scope,
from the registry), `pk_a` (`N`, `U1`, state), `u` (`N`), `v_R` (16), `v_a` (16, `U1`) from `out`. Statement: §7.3 with
`w` hidden: digits `d_i < 16` forming `w`'s limbs in the conservation, and `u = Aᵀr + e1`, `v_R = pk_Rᵀ r + e2_R + Δ·d`,
`v_a = pk_aᵀ r + e2_a + Δ·d` with one short `(r, e1)` (CTR-PQZ-04's shared randomness, two legs as op 1). Layout L3.

### 7.5 `R_NOTE_OUT` (op 11, `NOTE-OUT`, flags `U`): step B

Body: `π`, `cw` (step-A record), `pk_R` (the recorded version's key), `[pk_a]`, `u`, `v_R`, `[v_a]` (`out`). Statement:
there are `w`, `ρ_w`, digits, `(r, e1, e2)` with `cw = H_4(w_lo, w_hi, ρ_w)` and the encryption of §7.4. Layout L3.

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
β, label, H_7(a ‖ ρ))` and `nf` is the note's nullifier at `idx` (`C0`: `H_2(nk ‖ ρ)`, `C1`: `H_2(ρ)`); the payout is
`v` in public, or `v`'s digits encrypted as §7.4. The depositor is bound by the statement and by `poolAuth`.

### 7.7 Statement lengths

With `N` = 2,048 / 2,304 / 2,560 (the set's ring dimension) and `+64` for `A1`, `+16` for `C1`, `+16N + 128` for `L1`
(`+8N + 128` where `pk_a` is already in the body): `R_NOTE_IN` `496 + 16N`; withdraw `448`; step A `504`; merged hidden
`568 + 16N` (`U0`) / `696 + 24N` (`U1`); `R_NOTE_OUT` `432 + 16N` / `560 + 24N`; ragequit public `480`, hidden
`600 + 16N` / `728 + 24N` (bytes, from the tables above). At `n2304-kmax4096` the largest input (merged, `U1`,
`A1 C1`) is ≈ 56 KB of statement and ≈ 228 KB of proof, under `MAX_INPUT` 524,288 and `MAX_PROOF_PQZH` 327,680. The
generated lengths are pinned in the vectors (§15).

## 8. The precompile path (SPECIFIED)

<a id="PQP-50"></a>**PQP-50 — Ops.** The PQZ precompile gains ops 8 `OP_POOL_NOTE_IN`, 9 `OP_POOL_WITHDRAW` (public and
step A), 10 `OP_POOL_WITHDRAW_HIDDEN`, 11 `OP_POOL_NOTE_OUT`, 12 `OP_POOL_RAGEQUIT`; input, output and failure rules as
§9.1 there (`…01` valid, `…00` otherwise, never a revert on cryptographic failure). Before any cryptography it checks the
`opTag` belongs to the op, the `proofSystemId` is a pool id it implements, the length is one of that `(op, opTag)`'s
fixed lengths at the set, every field word `< q`, `1 ≤ len(proof) ≤ MAX_PROOF_PQZH`.

<a id="PQP-51"></a>**PQP-51 — Ids.** Per PQZH set and `hashMatrix`, one pool id generated by `gen_set.py` into
`PqzSet` (`PQZH_POOL_ID_MDS`, `PQZH_POOL_ID_P2`): `keccak256("scaas/pqz/pqzh-pool/ligero-fq<log2q>-n<n>k<k>t<t>-
<mds|p2>-keccak256-zk-proven/v1")` at the set's preset. A transcript, relation or layout change moves it, with new
vectors in every client and a full gate. `OP_SELFTEST`'s digest gains one valid and one invalid compiled-in merged
withdraw pair per pool id, so a token's `initialize` (PQP-2) refuses a chain whose precompile lacks the relations
before any value can enter a sink.

<a id="PQP-52"></a>**PQP-52 — `pqz-stmt` and `pqz-ffi` additions.** `pqz-stmt`: the op and opTag constants, the
per-set length table of §7.7, the canonical decoder (field words `< q`, digests, the `ctx` word opaque), bounded by
length (no recursion). `pqzh`: the pool circuit builder from the statement alone (the spike's `Rel` / `build`: the
verifier builds its circuit from the statement, depth fixed at 32), layout L3 only in release builds (L0–L2 stay
measurement options behind a feature), the transcript `keccak256("SCAAS-PQZH-POOL-LIGERO-V1" ‖ u8(op) ‖ be32(len) ‖
stmt)` then PQZH Ligero v1's chain, prover randomness from fresh OS randomness hedged as PQZH's (a fixed seed only under
`test-hooks`, review F-5), fallible buffers as `pqzh_ligero::try_verify`. `pqz-ffi`: dispatch of ops 8–12 to `pqzh`,
`prove` for the SDK, the self-test pairs; the precompile's fault rules apply unchanged. Every addition is in a
full-gate path: the release runs the full gate at every PQZH set, a fuzz target per op, and an AI audit round
(ARCH-POS-14); on 22776 only after the production gates.

<a id="PQP-53"></a>**PQP-53 — Prices.** One chainspec row per `(op, id, stmtLen)` from the one calibration of verify
per relation (`pool_calib`, on a quiet host, after the builder optimisation; owner rule: no other timing). Until then
every figure here uses the `R_REG` PQZH row, 3,322,000 [estimate].

## 9. The `OFFCHAIN` path (SPECIFIED)

<a id="PQP-60"></a>**PQP-60 — Who verifies.** A `PRECOMPILE` pool token calls the precompile with `(op, statement,
proof)`; an `OFFCHAIN` pool token never calls it and checks the inline `PqzVerdict` (CTR-PQZ-29's `_check`, in its
order) over the same statement and proof. Every pool proof goes one of these two ways; there is no Solidity Ligero
verifier (≈ 400–530 M gas [estimate]). On a chain without the PQZ precompile the pool runs only on an `OFFCHAIN` token,
whose verifier UA's verdict decides soundness: a dishonest verifier can drain the pool (T27, accepted, ruling 13): the
maximum loss is the token's, `min(totalShielded, maxShielded) · shieldScale`, now including every note in the pool.

<a id="PQP-61"></a>**PQP-61 — The verdict for a pool entry.** The token's `_check` for a pool proof compares field 2
(`proofSystemId`) with `poolPsid`, not the token's PQZL id (`PqzVerdictMismatch(2)` otherwise); the statement hash is
over the statement the token built (§7), the proof hash over the calldata proof. The deposit's step 1 is an op-1 debit
and keeps the token's PQZL id. Pool statement views `poolNoteInStatement(depositNo, leaf, ctx)`,
`poolWithdrawStatement(w)`, `poolWithdrawHiddenStatement(w, out)`, `poolStepBStatement(nullifier, out)`,
`poolRagequitStatement(r, out)` return the exact bytes (and serve the SDK's proving and its cross-check).

<a id="PQP-62"></a>**PQP-62 — The verifier's duties** (`scaas-pqz-verifier`, beside CTR-PQZ-30's): serve a pool token only
if its release is configured and `pqzPool.enabled`; rebuild the statement through the token's view at the pinned block
and require it equal; verify with `pqz-offchain` (pqz-ffi's pool ops); check every key the statement names on its
scoped record at the token's scope — the recipient's `pk_R`, the depositor's `pk_D`, the auditor's `pk_a` — by
CTR-PQZ-30; recompute `pk_pool` from the token's sink seed (PQP-5) and refuse a step-1 statement whose `pk_t` differs
(it has no `R_REG`: it is no UA); for `poolNoteOut` rebuild `ctx` from `op.args` and take `relayer` and `recipient`
from it (VS-3, VS-72). It decrypts nothing and holds no secret of the pool (there is none).

<a id="PQP-63"></a>**PQP-63 — The request classes** (verifier-service VS-3, VS-72): `transfer` covers step 1 (its entry
`mtxPoolDepositHidden` maps to op byte 1 in VS-3's map); `poolNoteIn` is authenticated by `poolAuth` over
`PqzPoolNoteInAuth`, `poolRagequit` by `poolAuth` over `PqzPoolRagequitAuth`, both binding `proofHash` (C14, C15);
`poolNoteOut` covers PQP-26, PQP-27 and both steps of PQP-28, its `requestSig` by the context word's `relayer` or the
recipient, never the note's owner. The struct names above are the ones VS-72 refers to.

<a id="PQP-64"></a>**PQP-64 — Key classes** ([CTR-PQZ-37](../../contracts/pq-zero-knowledge.md#CTR-PQZ-37)). On an
opening token a hidden payout carries `openingTo` / `openingAuditor` derived from the payout's leg seed
(`seed_leg = HKDF(poolSeed, "SCAAS-PQZ-POOL-OUT-V1" ‖ chainUid ‖ token ‖ nf)`, CTR-PQZ-40's coins and AEAD), bound by
`openingsHash` in `ctx`; the recipient's holder check (CLI-SGN-51) applies to it as to any credit. The sink reads
nothing, so step 1 carries no `openingTo` (C6).

## 10. Gas (SPECIFIED; calibration open)

Regular gas = `max(15,000 + 64 · calldata, 15,000 + 16 · calldata + precompile + execution)` against
2^24; regular + state against the chain's block gas limit (ARCH-POS-33). Rows at the design set `n2304-kmax4096`, layout
L3, `PRECOMPILE` with the ML-DSA precompile (≈ 0.24 M per depositor signature), the `R_REG` price; "spike" = the
spike's measured proof bytes and computed gas ([measured] bytes, [computed] gas,
`pqz-core/research/pool-spike/runs/2026-11-30-layouts.txt`); "this spec" adds the precommitment (PQP-11: ≈ 1 row,
≈ 0.05 M per permutation where the floor binds) and the pool's own records [estimate]. State gas: 97,920 per new slot,
SSTORE2 ≈ 1,530 per byte [measured, `pqz-pack.md`].

| Entry | Spike | This spec, regular | Headroom under 2^24 | State (EIP-8037) | Binds |
|---|---|---|---|---|---|
| Step 1, op 1 to the sink, `ALL` | op 1 with auditor 9.17 M / 21.44 M state [measured, pq-zero-knowledge.md §9.3] | ≈ 9.3 M (+ label, records) | ≈ 7.4 M | ≈ 21.6 M | standard |
| Step 1, `CHAIN_DERIVED` | — | ≈ 15.0 M (+ the association insert, 5,545,492 [measured, `runs/2026-11-30-fix-forge.txt`]) | ≈ 1.8 M | ≈ 21.6 M | standard |
| Step 2, `R_NOTE_IN` | 203,080 B, 13.24 M | ≈ 13.2 M (one permutation fewer); a delivery +1,699 B, +0.11 M | ≈ 3.5 M | ≈ 0.3 M; + ≈ 2.6 M with a delivery | floor |
| Public deposit | — | ≈ 6.4 M (insert + 4 permutations + signature); `CHAIN_DERIVED` ≈ 12.1 M | ≥ 4.7 M | ≈ 0.4 M (+ delivery) | standard |
| Withdraw, public, `ALL` | 186,264 B, 11.97 M | ≈ 12.06 M | ≈ 4.7 M | ≈ 0.3 M | floor |
| Withdraw, public, association | 201,960 B, 12.98 M | ≈ 13.07 M | ≈ 3.7 M | ≈ 0.3 M | floor |
| **Merged hidden withdraw** (`U1`) | 227,112 B, **15.78 M**, 0.996 M under | **≈ 15.87 M** | **≈ 0.90 M** (§18 Q1) | ≈ 21 M (the payout blob) | floor (up to a price ≈ 6.2 M) |
| Merged hidden, `CREATOR` | 225,656 B, 15.69 M | ≈ 15.83 M (+ precommitment, `H_8`, `H_9`) | ≈ 0.94 M | ≈ 21 M | floor |
| Ragequit, public | 165,064 B, 10.81 M | ≈ 10.86 M | ≈ 5.9 M | ≈ 0.1 M | floor |
| Ragequit, hidden | 205,264 B, 14.58 M | ≈ 14.63 M | ≈ 2.1 M | ≈ 21 M | floor |
| Exclusion | — | ≈ 9.2 M (64 compressions at 142,423 [measured]) | ≈ 7.5 M | ≈ 0 | standard |
| Auditor link on a withdraw | — | + ≈ 2.5 M (one encryption group ≈ 55 rows) | public ≈ 14.6 M fits; merged ≈ 18.4 M does not | + ≈ 20 M (the link blob) | floor |

Other sets (spike, L3; this spec adds ≈ 0.05–0.1 M): `n2048-kmax1024` merged 214,408 B / 14.84 M (≈ 1.9 M headroom),
`R_NOTE_IN` 12.40 M, ragequit hidden 13.48 M; `n2560-kmax16384` step A 197,604 B / 12.70 M, step B 228,604 B / 15.99 M
(0.79 M under, the owner accepted 0.88 M at 15.89 M and step B's 0.46 M in L1), `R_NOTE_IN` 15.01 M, ragequit hidden
16.33 M (0.44 M under; the owner accepted 0.14 M in L1). The merged circuit at `n2560-kmax16384` is 18.03 M: two
transactions (PQP-28).

- **The calibration** (PQP-53) sets every precompile price; at the design set the floor binds the merged withdraw up to a
  price of ≈ 6.2 M; above it the headroom falls and the owner's ≈ 1 M rule is reconsidered (ARCH-POS-31, layout L3).
- **`OFFCHAIN`:** the standard side loses the precompile row and gains the verdict (480 B, +30,720 at the floor, and its
  check, 38–53 k for an EOA verifier [measured, §9.3 there]); the floor-bound rows barely move.
- **Without the ML-DSA precompile** the depositor's signature is the Solidity verifier, ≈ 5.8 M on the cached key
  [measured, CTR-UA-23]: step 2's standard side becomes ≈ 18 M, over 2^24, on a `PRECOMPILE` chain that lacks only the
  ML-DSA precompile [estimate]; on an `OFFCHAIN` token it is ≈ 14.8 M and fits (§18 Q3).
- **Blocks:** a hidden withdraw or hidden ragequit is ≈ 36–37 M of regular + state gas, as an op 1 is ≈ 30.6 M today;
  a chain whose block is below that cannot take them (the SDK refuses by name, ARCH-POS-33's limits).
- **Initialisation:** the sink key's SSTORE2 is ≈ 28 M of state gas (18,433 B) at `initialize` [estimate]; the token's
  creation must fit the chain's block, measured in the build.

Gas pins (forge, `isolate = true`) per entry and set move only with old → new figures in the commit; `reference.json`,
`sdk_gas.json` gain a row per entry (regular, state, total) per profile.

## 11. Regulated kinds and `CHAIN_DERIVED` (SPECIFIED)

<a id="PQP-70"></a>**PQP-70 — Admission.** On kinds 12 / 13 `associationMode` is `CHAIN_DERIVED` (PQP-2). A deposit
(step 1 or public) is admitted only if its depositor is not frozen (CTR-AS-05; for step 1 the debit already refuses a
frozen sender) and passes the token's compliance read `R(depositor)` (CTR-AS-07, the receiver rule applied to the
depositor); otherwise `PoolNotAdmitted(ua)` and nothing moves. Admission is decided at step 1 and recorded by the
association leaf inserted there, so a freeze between the steps leaves no credit half-admitted: step 2 lands, and the
issuer may exclude (PQP-37).

<a id="PQP-71"></a>**PQP-71 — What the issuer keeps and loses.** Exclusion by bit 5 with a non-zero `ref` (PQP-37), its
association window restarted; ragequit stays open, so an excluded or frozen depositor exits publicly to its own account,
where `FREEZE` holds the value. Withdraw recipients pass the receiver check (PQP-26). **`FORCE` does not reach value in
the pool** (only `nk` or the depositor's ragequit moves it): an accepted risk (ruling 9). An exclusion is visible before it
lands and a withdraw needs no UA, so a watched holder can withdraw first unless the issuer submits privately (PQP-94).

## 12. Security (SPECIFIED)

- **Soundness** rests on Ligero (PQZH, proven regime, 127.40 bits at the design set [computed]), the hash's collision
  resistance (8-word digests: 2^168 classical, ≈ 2^112 quantum generic bounds [computed]; algebraic margin pending the
  external review), the MLWE / Module-SIS assumptions of PQZ for the encryption groups and the sink binding (§7.2), and,
  on `OFFCHAIN`, the verifier UA (T27).
- **Conservation:** `amount + fee + v′ = v` per spend, nullifiers once (a withdraw and a ragequit share one set), so the
  pool cannot pay out more than was deposited unless a proof is forged; `_poolMove` reverts on an insufficient
  `SHIELD_POOL` balance as a backstop.
- **Nullifiers** bind the leaf index and `π` (two notes with one `ρ` at two indices, or one note in two pools, never
  share one); a wallet refuses a delivered note whose `ρ` equals one it holds.
- **Inputs from state:** every row of §7 marked "state" is the token's; a test per row refuses a proof whose input was
  taken from elsewhere (another pool's `π`, a root outside the window, a ciphertext to another key, another
  depositor's label, a step B to another recipient) (review E-6).
- **Never lose ciphertext:** step-1 credits (op blobs), hidden payouts, link ciphertexts and delivery records all stay in
  state; leaves too.
- **No decryption oracle (ARCH-POS-13):** nobody holds `pk_pool`'s secret; every PQZ ciphertext a wallet or the auditor
  decrypts is a proven one in state; the KEM delivery records are IND-CCA hybrid KEM ciphertexts, outside ARCH-POS-13
  (its Change of 2026-11-13); a wallet drops a bad record silently and its later actions depend only on its own notes.
  On an `OFFCHAIN` opening token the holder check applies to pool payouts (PQP-64).
- **Replay:** step 2 consumes its credit; withdraws and ragequits consume a nullifier; the public deposit consumes a UA
  nonce; `chainUid`, `token` and `validUntilBlock` are in every struct and `ctx`.
- **Relayers** can refuse or delay, never redirect: `ctx` binds recipient, amount, relayer, fee and fee recipient; a bound
  `relayer` is the only sender (PQP-26).
- **Liveness:** the 30-root window counts pool operations; 30 inserts expire every proof in flight; the SDK proves at the
  newest root and re-proves (review E-8).

Accepted risks (owner): T27 for `OFFCHAIN` pools; `FORCE` outside the pool; the `LINEAGE` stealth-deposit limit; the
`CREATOR` creator sees its payee's spends; a lost seed loses a pending step-1 credit for good.

## 13. Privacy: what each step reveals (SPECIFIED)

| Step | Public | Hidden |
|---|---|---|
| Step 1 | depositor UA, time, that it is a pool deposit (`to = POOL_SINK`); the auditor (`FULL`) reads the amount | the amount |
| Step 2 | depositor UA, time, the gap since step 1, the leaf | the note's owner, value, `ρ` |
| Public deposit | depositor UA, denomination, time, the leaf | owner, `ρ` |
| Withdraw, public | recipient, amount, fee, relayer, time, the root chosen | which deposit (among the association set) |
| Merged hidden withdraw | recipient UA, fee, relayer, time; the auditor reads `w` | `w` and which deposit |
| Ragequit | depositor, the deposit, the leaf, its nullifier (so the spends of its line before it), the payout | — |
| Auditor link (option) | to the auditor only: which deposit each withdraw spends | — |

The anonymity set of a hidden withdraw is every admitted deposit; timing, counts, the fee and the root remain
fingerprints (the SDK uses one fee schedule and the newest root). Without the link the auditor still reads every
deposit and payout amount with its endpoint, so unique amounts link for it (review E-9).

## 14. SDK, node and wallet (SPECIFIED)

<a id="PQP-90"></a>**PQP-90 — Seed derivations** (`ua-rs`, the one signer; `clientkeys` for the vectors). `poolSeed =
HKDF-SHA256(BIP-39 seed, salt "scaas.ua.pq.v1", info "scaas.pqz-pool.v1" ‖ u32(account) ‖ u32(i))`, derived in the key
worker only, its own branch (never a signing, PQZ, KEM or Zether key). Field elements from it by `HKDF-Expand` to
8-byte words masked to the set's `LOG2Q` bits, accepted below `q`: `nk_k` (`"SCAAS-PQZ-POOL-NK-V1" ‖ u32(k)`; `k = 0`
self-deposits, `k ≥ 1` receiving addresses, gap limit 20); a deposit's `ρ` (`"…-RHO-V1" ‖ chainUid ‖ token ‖ salt`, the
16-byte salt fresh per deposit and stored in the record); an own change's `ρ′` (`"…-CHANGE-V1" ‖ chainUid ‖ token ‖
nf`); a withdraw's `ρ_w`, `(r, e1, e2)` and leg seed (`"SCAAS-PQZ-POOL-OUT-V1" ‖ chainUid ‖ token ‖ nf`, then
CTR-PQZ-19's `Enc` order); the auditor link's group the same with `"…-LINK-V1"`.

<a id="PQP-91"></a>**PQP-91 — The hidden deposit as one operation.** The SDK sends step 1, waits for its receipt, reads
`depositNo` from `poolDepositAt(ua, i)`, proves step 2 and sends it; a failure of step 2 is retried with no deadline.
**Recovery from the seed and state alone** (ruling 2): for each own `sendCounter` entry whose memo names `POOL_SINK`
and whose deposit record is still `status = 1`, re-derive `(r, e1, e2)` from `seed_enc` (CTR-PQZ-19, CTR-PQZ-23),
recover the digits from `v_t − pk_poolᵀ r − e2 = Δ·d` (no decryption: the sink has no secret), re-derive `ρ` from the
record's salt and send step 2. A test stops between the steps and completes from a fresh install with the seed alone.
**Note recovery:** for each own deposit record rebuild `ρ` and `v` (hidden: from the credit; public: the denomination),
check the stored leaf, follow each note's nullifier record to its change leaf (`v′` from the record's `w` and `fee`, or a
hidden payout's blob by its re-derived randomness, review E-5; `ρ′` from `nf`) until a ragequit or a zero change.

<a id="PQP-92"></a>**PQP-92 — Delivery and scanning.** A payment request (off chain) carries `(recipient UA, pqz-pool
payment KEM version, a_k)`; the payer encapsulates (PQP-81), the wallet scans every delivery record from its last
position: decapsulate with each own `pqz-pool` version, compare the view tag, open, recompute the leaf, accept only if
`leaves[leafIndex]` equals it and its nullifier is unspent; drop silently otherwise (≈ one hybrid decapsulation per
record; 10^6 records ≈ 30–60 s of one core, then incremental [estimate, research note §7.3]). The payer's SDK checks
after landing that the record opens to the request's key (it encapsulated itself) and **shows** a record the
recipient reports unopenable, with `mtxPoolDeliver` to resend (ruling 8).

<a id="PQP-93"></a>**PQP-93 — Wallet.** Shows what each step reveals (§13) before signing; never sends a withdraw from the
user's own account (a relayer, any open node); uses the newest root and one fee schedule; sets `β = 1` on a `CREATOR`
deposit for another owner; refuses a delivered `ρ` it already holds; keeps pool notes in the device vault.

<a id="PQP-94"></a>**PQP-94 — Node** (its own round): `typed.rs` rows and `guard.rs` per-kind rules for every pool entry,
equal to the contract's `mtxSelectors` both ways; the withdraw jobs carry no signer: the node builds their bytes from
named fields, refuses hex forms (`HEX_ARGS_REFUSED`), bounds every decode by length and depth; it simulates every pool
job and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` / `UnknownAspRoot`); never reports `dead`
while the transaction may land; lane caps and quotes apply the regular and total limits (ARCH-POS-33); its `OFFCHAIN`
verdict fetch builds the pool request classes (VS-71: as a `relayer` it runs `pqz-offchain` before signing a
`poolNoteOut` request); the indexer serves the pool's views from state (leaves in pages of at most 100, roots, nullifier,
deposit and step-A records, deliveries, association roots), never from logs alone; a relayer publishes its fee schedule.
A submit option that does not gossip a governance exclusion before inclusion is PLANNED; until it exists the issuer
accepts that a watched holder can withdraw first.

<a id="PQP-80"></a>**PQP-80 — The payment KEM record** (a registry release; its rule moves to `accounts.md` when built,
shared with the Zether pool under its own family): `UAPaymentKemRecord{bytes32 ua, bytes32 family, uint64 version, uint8
scheme, bytes32 kemPkHash}`, `family = keccak256("pqz-pool")` here, signed as `uaMessage(kind, PURPOSE_PAYMENT_KEM,
digest)`, `PURPOSE_PAYMENT_KEM = keccak256("scaas.ua.purpose.payment-kem.v1")`; scheme 1 (ML-KEM-1024 + X25519, 1,601 B,
CTR-UA-32's form); per `(ua, family)` versioned, write-once in any order, never revoked; views `paymentKemAt(ua,
family, version)`, `paymentKemLatest(ua, family)`. The key derives from the seed on its own path (`info
"scaas.ua.payment-kem.pqz-pool.v1" ‖ u32(account) ‖ u32(i)`, `be64(version)` appended for `version ≥ 1` as
CLI-SGN-49). The registry stores and hashes; it runs no KEM.

<a id="PQP-81"></a>**PQP-81 — The delivery record.** `struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes1
viewTag; bytes sealed; }`: all empty, or `kemScheme == 1`, `|kemCt| = 1,600`, `|sealed| = 97` (`DeliveryMalformed()`).
The payer encapsulates to the recipient's `pqz-pool` key (`kemSecret`), `key = HKDF-SHA256(kemSecret, salt ∅, info
"SCAAS-PQZ-POOL-DELIVERY-V1" ‖ "pqz-pool" ‖ chainUid ‖ token ‖ cm)`, `viewTag` = the first byte of
`HKDF(kemSecret, "SCAAS-PQZ-POOL-VIEWTAG-V1" ‖ "pqz-pool")` (from the combined secret, never the X25519 half), and seals
`be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo)` (81 B) with AES-256-GCM-SIV (zero nonce, single-use key, AAD `chainUid
‖ token ‖ cm`): 97 B. The record never names the recipient; the contract checks lengths only and stores it (SSTORE2,
≈ 1,699 B). Self-deposits and kept change notes need none.

## 15. Vectors planned (SPECIFIED)

`smartcontracts/vectors/pqz-pool/`, generated once and read by `pqzh` / `pqz-ffi`, `ua-rs`, `clientkeys`,
`scaas-pqz-verifier`, the node and the forge tests (one reproducer alone is a defect): the hash per set and variant
(the spike's KAT rows: permutations, compressions, a sponge per tag with its domain, the depth-32 roots after 0–5
inserts, the empty root); `π`, `pk_pool` and label derivations; address, precommitment, leaf, nullifier (both modes, two
indices, two pools), `H_8` / `H_9` and `vMemo`; every typed struct's typehash and digest and every `ctx` (with a
non-zero relayer, fee recipient and recipient); `PqzPoolDigest` packing and a lane `≥ q` refused; each relation's
statement bytes per set and variant with a proof (fixed prover seed under `test-hooks`, marked not zero knowledge) and a
negative per binding (the spike's mutants: root, association leaf, nullifier, index, limbs, carry, high limb, bits,
selection, owner, leaf, encryption ranges, the L3 remainder); the self-test pairs; the delivery record (fixed KEM test
keys, AEAD, view tag) and its malformed forms; the seed derivations of PQP-90; the step-1 recovery row (a credit, the
seed, the digits). Each positive row has its negative; mutants per ARCH-POS-23.

## 16. Flows

Hidden deposit, the two steps and the recovery (PQP-20, PQP-21, PQP-91):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (PQ holder UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: op 1 to POOL_SINK: R_TX proof, PqzAuth with proofHash, salt
    W->>R: step 1 (mtxPoolDepositHidden)
    R->>T: op 1 checks, CHAIN_DERIVED admission
    T->>T: op blob in state, sinkCredit[n], deposit record (status 1), association leaf
    Note over W,T: the app may stop here: the credit waits in the sink, no deadline
    W->>T: read poolDepositAt(ua, i): n, entryRef, salt
    W->>W: rho from seed + salt, leaf = H_1(v, beta, label(n), H_7(a, rho)), R_NOTE_IN proof, poolAuth
    W->>R: step 2 (mtxPoolDepositComplete)
    R->>T: credit unconsumed, depositor signed, statement from state, verify
    T->>T: credit consumed, leaf inserted, root pushed, status 2
    Note over W: recovery on a fresh install: own sendCounter entries to POOL_SINK with status 1,<br/>(r, e1, e2) from seed_enc, digits from v_t - pk_pool^T r - e2 = Delta d, then step 2
```

Withdraw (PQP-26, PQP-27):

```mermaid
sequenceDiagram
    participant O as Note owner (nk)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: newest root, path from the leaves in state, association root
    O->>O: ctx = hashStruct(PqzPoolWithdraw[Hidden]), proof (root, nf, change, amount or output ciphertext)
    O->>R: named fields + proof, no signature
    R->>T: mtxPoolWithdraw / mtxPoolWithdrawHidden
    T->>T: root and association windows, nullifier unspent, statement from state, verify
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
2. Step 1 as a named entry `mtxPoolDepositHidden` running the unchanged op-1 path with `to = POOL_SINK`, so `R_TX`,
   `PqzAuth` and the verifier's `transfer` class stay as they are (PQP-20, PQP-63).
3. The label from a token-wide deposit counter assigned at step 1 (known before step 2 is proved: no race), the
   association leaf inserted at step 1 (it also keeps step 2 under 2^24 under `CHAIN_DERIVED`) (PQP-20, PQP-70).
4. The precommitment `p = H_7(a ‖ ρ)` in the leaf, so the contract can hash a public deposit's leaf (PQP-11); its cost on
   the merged withdraw is §18 Q1.
5. `CREATOR`'s passed flag `β`, the secret chain `H_8` and the proven value memo `H_9` as the construction of "one hop,
   every note ragequittable" (PQP-33).
6. On an opening token the sink gets no opening; hidden payouts carry openings from the payout's leg seed (PQP-64).
7. `OPTIONAL` auditor mode treated as `FULL` on hidden pool outputs (a per-op opt-out is a fingerprint) (PQP-35).
8. The auditor link as a separate encryption group of the deposit number, the hidden withdraw then in two steps
   (PQP-36; §18 Q2).
9. A bound `relayer` is the only sender, and a `feeRecipient` beside it (the lane key holds gas only) (PQP-26).
10. Step B carries no fee (step A's fee covers both) and anyone may send it (PQP-28).
11. Exclusion by the bit-5 `FREEZE` holder; `NAMED_ASP` roots by a CTR-PQZ-12 holder `aspUA` (PQP-37, PQP-38).
12. Ragequit, step 2, the exclusion and `mtxPoolDeliver` open under `PAUSE`; step 2 open under `FREEZE` (§6).
13. `mtxPoolDeliver` open to anyone without a signature (the pass payer is anonymous) (PQP-39).
14. The sink key stored once by SSTORE2 at `initialize` (one key-read path) rather than expanded per use (PQP-5).
15. The hash constants keep the spike's labels (`…-V0`): the external review covers the generated constants (PQP-10).
16. The payment KEM record's form `UAPaymentKemRecord{ua, family, version, scheme, kemPkHash}` and its seed path
    (PQP-80); the delivery record's layout (PQP-81).
17. No `decisions.md` entry: `PQP-` ids are this spec's, not register ids; a build round gives them `CTR-PQZ-*` ids.

## 18. Open questions for the owner

Only what the rulings do not answer:

- **Q1 — The precommitment on the merged hidden withdraw.** A public deposit's leaf must be hashed by the contract without
  seeing `a` or `ρ` (C4), which adds one permutation per leaf a relation derives: the merged withdraw at the design set
  goes from 15.78 M (0.996 M under 2^24) to ≈ 15.87 M (≈ 0.90 M under) [estimate]. Accept ≈ 0.90 M; or derive `p` by the
  one-permutation compression `C(a, ρ)` with a domain word in `ρ` (≈ 0.99 M kept), which the external hash review would
  have to cover; or drop the precommitment and hash the leaf in a small proof at the public deposit (against ruling 13)?
  Proposed: accept ≈ 0.90 M, the calibration deciding the layout as already ruled. **Answered (owner 2026-11-30):
  accepted.**
- **Q2 — The auditor link's cost.** As a separate encryption group (C8) it adds ≈ 2.5 M [estimate]: the public withdraw
  still fits (≈ 14.6 M); the merged hidden withdraw (≈ 18.4 M) does not, so with the link the hidden withdraw is two
  transactions at every set. The other form is one more leg to the auditor key under the payout's shared randomness (≈ +1
  row), which raises CTR-PQZ-04's bound from 32 to 48 hints on the auditor's key with the recipient colluding and needs
  that assumption reviewed. Proposed: the separate group (two transactions with the link). **Answered (owner 2026-11-30):
  the separate group; with the link the hidden withdraw is two transactions.**
- **Q3 — A `PRECOMPILE` chain without the ML-DSA precompile.** The depositor's signature in Solidity (≈ 5.8 M cached
  [measured]) takes step 2's standard side to ≈ 18 M, over 2^24, and a hidden ragequit near it [estimate]; the SCaaS
  testnet has both precompiles and an `OFFCHAIN` token fits (≈ 14.8 M). Under ARCH-POS-18 a kind is not disabled without
  your word: accept that the pool's step 2 needs the ML-DSA precompile on `PRECOMPILE` chains (or an `FN-DSA` /
  `ML-DSA-44` depositor), or ask for a split of step 2's signature check (another transaction)? **Answered (owner
  2026-11-30), replacing ARCH-POS-31's "step 2 needs the depositor UA's signature": the depositor commits the new leaf at
  step 1 (the op-1 entry's `pqzAuth` binds the leaf commitment), so step 2 carries no signature: its proof binds the
  sink credit to exactly that committed leaf, nobody else can consume the credit, anyone (a relayer) may send step 2, and
  step 2 fits 2^24 on every chain; seed recovery is unchanged (the commitment is derived from the seed). The spec's step-2
  rules are rewritten in its review fix round; a hidden-payout ragequit near 2^24 without the ML-DSA precompile is
  measured there.**
- **Q4 — Where the code lives.** The Solidity hash of the spike is ≈ 129 KB of source per set and variant (its bytecode
  not measured), and the PQZ tokens are near their size line. Proposed: state in the token (PQP-4), the pool bodies and
  the hash in linked external libraries, as the Zether pool's Q1 was answered; a split is yours to approve. **Answered
  (owner 2026-11-30): approved.**
</content>
</invoke>
