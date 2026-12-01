# PQZ anonymity pool: a pool modelled on Privacy Pools for PQZ tokens — design

**Status:** SPECIFIED. Nothing here is built. The spike it rests on is research code, **UNAUDITED**, and so is every
relation, hash and statement below. Written 2026-11-30 on branch `pqz-anonymity` from the owner's rulings in
[ARCH-POS-31](../../decisions.md#ARCH-POS-31) and its Change of 2026-11-30 (layout L3, `n2304-kmax4096` the design set,
the payment KEM record space, the verification paths), ARCH-POS-33 on branch `gas-8037` (gas under EIP-8037,
`PqzAuth.proofHash`), CTR-PQZ-81 and the verifier-service spec on branch `verifier-service` (its C14, C15, VS-3; its former VS-71 and VS-72 are
this spec's PQP-102 and PQP-103), the research notes
[2026-11-28-pqz-anonymity.md](../../research/2026-11-28-pqz-anonymity.md) (the relations,
§4.7 the inputs from state) and [2026-11-30-pqz-pool-hash.md](../../research/2026-11-30-pqz-pool-hash.md) (the hash), the
spike `pqz-core/research/pool-spike/` with its runs, and its review (areas F, A, E; every row resolved). Revised the same
day in the fix round of this spec's own review (areas F, A, E) and of the hash's Codex review, on the owner's answers
in ARCH-POS-31's Change ("PQZ pool spec review answers", "the pool hash's review"); review ids below without a prefix
are that round's (`F-n`, `A-n`, `E-n`; the hash review's `CF-n`). Revised again after Fable's re-review (`R-n`: the
`LINEAGE` nullifier `C_10(ρ, nk)`, the delivery anchor, step A's credit checks, the scan of pending deposits) and the
owner's answers to Q5–Q7 (ARCH-POS-31 Change, "PQZ pool spec, after its fix round and Fable's re-review"). Revised
again after Codex's review of the whole spec (`ALL-n`: the payment request bound to its pool, the auditor's reads of
the link and of the sink, nothing paid before the link, the full tree, ordered pages, the gas rows) and the owner's
Q6 ruling (a linked hidden withdraw is three transactions). Revised again after Codex's re-review (`RR-n`: every
committed fee bounded at the first spend, the sink check by the auditor leg actually present, a passed line's sink
evidence, the terminal `CREATOR` memo, dependent node jobs, full spend-log keys, position-ordered blob reads, the
association scan, the payout seed over the actual keys, the creator's traversal, group custody, the verifier fee per
entry, continuations priced before the first spend, the ledger, the sparse tree's state budget, unavailable history,
the generator check) and two owner rulings of 2026-11-30 (§18 Q8 = (a): a deferred payout rechecks its receiver at
payout; no on-chain repair of a delivery record, `mtxPoolDeliver` dropped). Revised again after Codex's second
re-review (`R2-n`: step 2 priced before step 1, the payout's parent seed through the guarded sealer, the link proof
checked before its fee-deferred parent is sent, a resend to the request's custody version, key reads per scanned page,
the exported link proof with its context, the assembled verifier authorization, op 1's current ABI rows, the completion
log, the study's generator claim) and the owner's §18 Q9 answer (a), stated throughout. Revised again after Codex's
third re-review (`R3-n`: continuations priced at the verifier's maximum proof length, the link checked against the
projected parent record, the payout-key bundle, cache binding, op-14 restore from current state, the encoded verdict
shape, verdict renewal) and fourth (`R4-n`: the verifier's key checks before a fee-deferred parent, the registry's key
hashes in the bundle, the bundle from the issuer's own record and for every destination, the active auditor's key on
the common schedule, admissible signing lists, the WebAuthn bound in the signer's descriptor, request authorization for
renewal, the ABI padding per set) and fifth (`R5-n`: the signing lists of the ordinary `requireAuthorized` check, the
node's cached key checks bound to the registration evidence and the checkpoint, renewal authority by request class, a
job-API route that attaches a fresh request authorization to a waiting job, the result transport's fit before a
signer is counted, the payout-key bundle only on a request offering a hidden PQZ-account payout). Docs only: no build
plan.
**PQZ ≠ Zether:**
this is the
PQZ pool; the Zether pool is a separate design with its own spec on branch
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
19. [Dependencies on the node and verifier-service specs](#19-dependencies-on-the-node-and-verifier-service-specs-specified-dependency)
20. [Client behaviour toward the verifier service](#20-client-behaviour-toward-the-verifier-service-open-not-reviewed)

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
   on, the payout is released only by the link transaction, so the link cannot be skipped: a public withdraw is two
   transactions, a hidden withdraw three (step A, the link, step B; the link inside step B would be ≈ 18 M, over 2^24)
   (2026-11-30, §18 Q6).
8. **Delivery records in contract state**, wrapped to the recipient's **payment KEM key** in its own registry record
   space (a registry release), one key per family (`pqz-pool` here), each with its own version and rotation, derived
   on its own seed path; the delivery KDF carries the family label; ML-KEM-1024 + X25519 runs in clients only; a record
   the recipient cannot open is the payer's to resend (the note stays in the pool), and the SDK shows it. **No on-chain
   repair** (owner 2026-11-30, the Zether pool's rule for the shared record): the resend reaches the payee off chain,
   is validated against its scanned pages and kept in its vault, outside seed-only recovery; there is no
   `mtxPoolDeliver` (PQP-39, PQP-92).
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
16. **A deferred payout rechecks its receiver at payout** (owner 2026-11-30, §18 Q8 = (a)): a payout the link or step B
    pays runs CTR-AS-07 (no exception) when it lands; a refused receiver makes it revert with nothing consumed until the
    receiver is allowed again or frozen; an issuer that never acts holds the payout (accepted).

## 2. Scope (SPECIFIED)

In: the property and its options (§3), state (§4), the hash and the note (§5), every entry with named parameters,
checks in order and errors (§6), each relation's statement (§7), the precompile and `OFFCHAIN` paths (§8, §9), gas
(§10), regulated kinds (§11), security and privacy (§12, §13), SDK / node / wallet duties (§14), vectors (§15). Out: a
build plan; the SIS-hash relations (PLANNED, PQP-12); the Zether pool; non-EVM families (only EVM has PQZ tokens with
this property today; a family that gets it takes these rules in its own round).

Existing rules this spec changes when built (each needs its component-doc text then): `ConfidentialConfig`
(PQP-1); [CTR-PQZ-07](../../contracts/pq-zero-knowledge.md#CTR-PQZ-07) and the credit path (a credit to the sink is a
sink record, not a pending slot, PQP-5; op 1's opening writer, whose `openingTo` the sink leaves empty, PQP-20);
[CTR-PQZ-29](../../contracts/pq-zero-knowledge.md#CTR-PQZ-29) (a pool entry's
verdict carries the pool's PQZH id, PQP-61); [CTR-PQZ-30](../../contracts/pq-zero-knowledge.md#CTR-PQZ-30) (the
verifier's sink-key check, PQP-62); [CTR-PQZ-21](../../contracts/pq-zero-knowledge.md#CTR-PQZ-21) /
[CTR-PQZ-22](../../contracts/pq-zero-knowledge.md#CTR-PQZ-22) (new entries, relay allow-lists); the precompile table of
§9.1 there (ops 8–14, PQP-50); `accounts.md` (the payment KEM record space, PQP-80); the verifier-service spec's op map
(VS-3, PQP-63) and its `poolNoteIn` authentication (a `requestSig`, no `poolAuth`); `TokenConfig`'s encoding for every
kind (a factory catalogue release); `typed_ops.json`, `selector_audit.json`, `mtxSelectors` / `_uaAllowed` and the
node's allow-lists (PQP-94); the `LinkClosure` release pins of the linked libraries (PQP-4). Size (A-21): about 12
entries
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
`poolWithdrawForm()` (1 merged, 2 two-step; review A-1, F-5, E-3; Codex ALL-22): merged only when `associationMode =
ALL`, `auditorLink` is off, `hashMatrix = 0` (Cauchy), the token is `PRECOMPILE` and the set is `n2304-kmax4096` or
`n2048-kmax1024`; two-step otherwise (every association mode, every kind 12 / 13 token, the link, the Poseidon2 matrix,
every `OFFCHAIN` token, `n2560-kmax16384`). The merged circuit with an association path is ≈ 16.9 M at the design set,
over 2^24, and ≈ 16.2 M at `n2048-kmax1024`, under the ≈ 1 M headroom rule; with the Poseidon2 matrix its proof is
7,184–9,376 B larger (+0.46 to +0.60 M at the floor [computed from L1, `runs/2026-11-30-fix-measure.txt`]), so its
worst `CREATOR` row is ≈ 16.65 M (≈ 0.13 M under); an `OFFCHAIN` verdict adds ≈ 0.21 M per `mldsa65` signature and a
`msig` verifier's quorum signs with several, changeable after creation by `pqzSetVerifier`, so the worst `OFFCHAIN` row
(≈ 16.9 M) is over [estimate, §10] (controller call 27). The SDK reads the view; the entry of the other form reverts
`PoolWithdrawForm(uint8 form)`. Under `CHAIN_DERIVED`, **where the association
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

No entry rolls, debits, decrypts or proves from the sink; the transfer into the sink does not move `totalShielded` (the
value stays shielded); step 1's own op-1 effects do (`shieldIn`, its fee; PQP-9's ledger, Codex ALL-18).

<a id="PQP-6"></a>**PQP-6 — The pool constant.** `π` = six field words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖
token(20) ‖ be64(ctr))` read as the spike's `hash::pool_dom` (8-byte words masked to `LOG2Q` bits, accepted below `q`),
derived once and stored (two slots). It is in the domain of every hash of the pool except the address (PQP-11), so a
proof, a note or a nullifier of one pool is void in another.

<a id="PQP-7"></a>**PQP-7 — The note tree.** One append-only tree of depth 32 (PQP-11's compression): `nextIndex` (an
insert at `2^32` reverts `TreeFull()`, in the reference code too: hash review CF-9), `frontier[32]`, every leaf in state
(`leaves[i]`, two slots: a wallet rebuilds a path from state alone), and a ring of the last 30 roots (`roots[30]`,
`rootCount`). **Capacity** (Codex ALL-9, the rule of the Zether pool's ZAP-69 taken over): `reservedLeaves` counts the
sink credits not yet consumed; step 1 reserves a slot (`nextIndex + reservedLeaves < 2^32`, else `TreeFull()`, before
the debit) and step 2 consumes it, so a funded step 1 always has its leaf; a public deposit and every withdraw with a
change need a free slot (`nextIndex + reservedLeaves < 2^32`). **The tree is full** when `nextIndex + reservedLeaves =
2^32`; then a withdraw (public, merged, step A) is **terminal**: `changeLeaf = 0^8`, which the relation accepts only with
a zero change and, under `CREATOR`, a zero `vMemo` (§7.3's is-zero gadget), the contract inserts nothing and sets bit 7
of the nullifier record's `kind` (`changeIndex` 0), and its `delivery` is empty (`PoolFieldForMode()`). Before the tree
is full `changeLeaf = 0^8` reverts `PoolChangeLeafZero()` (a terminal spend marks a full withdraw, which the always
inserted change hides); at a full tree a non-zero `changeLeaf` reverts `TreeFull()`. So every note, a delivered
`LINEAGE` note included, still exits in full by its owner's proof; ragequit inserts nothing and is unchanged. The empty subtrees `z_0 = 0^8`, `z_(h+1) = C(z_h, z_h)` are code constants; `root()` before the first insert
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
| nullifier | `keccak256(nf)` | `kind uint8` (1 withdraw, 2 ragequit, 3 step A; bit 7 a terminal spend, PQP-7), `changeIndex uint32`, `w uint64` (public, else 0), `fee uint64`, `salt bytes16`, `outBlob address` (a hidden payout's op blob, else 0), `vMemo` (two field words, `CREATOR` only, PQP-33); with the link, `recipient` and `feeRecipient` (paid by the link, PQP-29) | withdraw, ragequit; two to four slots |
| step A | `keccak256(nf)` (two-step form only) | `cw`, `recipient`, `wMemo bytes8`, `feeB uint64`, `auditorEpoch uint32` (the auditor of the obligation, Codex ALL-14), `consumed` (the salt is the nullifier record's) | step A; step B consumes |
| completion log | position `completionCount` (from 0) | `completedDeposit[i]`, the `depositNo` of the `i`-th step 2 to land (`uint32`, packed 8 to a slot), so every reader learns in one append-only order which deposits completed, the association insert behind its cursor included (Codex R2-9; PQP-92) | step 2 |
| spend log | position `spendCount` (from 0) | `spendKey[i]`, the full nullifier key `keccak256(abi.encode(nf))` (one slot), and `spendEvent[i]`, one byte per entry packed 32 to a slot (1 withdraw, 2 ragequit, 3 step A, 4 link landed, 5 step B landed; bit 7 terminal), so a wallet follows its own spends in ordered pages and `poolSpends` reads each entry's records by its key (Codex ALL-7; RR-6: a 31-byte prefix does not name the mapping slot; PQP-92) | every withdraw, ragequit, step A, link and step B |
| delivery | `deliveryCount` | `leafIndex uint32` (`2^32 − 1` while a hidden deposit is in the sink: then the deposit record's), `depositNo uint64` (the token's for a deposit; `2^64 − 1` for a withdraw's change), `pointer address` (SSTORE2 of the record, PQP-81) | step 1, the public deposit, withdraws (no on-chain resend, PQP-39) |
| association (`CHAIN_DERIVED`) | — | a second depth-32 tree of `H_5(label)` at index `depositNo`, `assocRoots[30]`, `assocEpoch`; where `poolAssocStep() = 1` a frontier (deposits land in `depositNo` order), where 2 every node on an inserted leaf's path **level 0 (the leaf) included** (two slots each, keyed by level and index): one rule `nodeAt(h, i)` = the stored node, or the empty subtree `z_h` when unwritten, for inserts and exclusions alike (Codex ALL-11: two adjacent deposits completing out of order need the first one's leaf as the second's level-0 sibling), since step 2s land in any order; where 1 the leaves are derivable from the deposit records (inserted iff admitted and not excluded) | step 1 (1) or step 2 (2), public deposit, exclusion |
| association (`NAMED_ASP`) | — | `aspRoots[30]`, `aspSeq` | `mtxPoolPostAspRoot` |
| auditor link | `keccak256(nf)` | `linkCommit`, `feeL uint64`, `auditorEpoch uint32` (fixed at the withdraw / step A), `linked bool`, the link ciphertext's op blob pointer and the auditor's key version it is encrypted to (PQP-36; Codex ALL-3, ALL-14: a state-only reader selects its key from the record) | a withdraw / step A with the link writes the commitment and the epoch; `mtxPoolLink` the rest |

**Accounting** (Codex ALL-18). Amounts are in shielded units; a public move is that amount `· shieldScale` public units
(`d`, `amount`, `fee`, `feeB`, `feeL`, a ragequit's `v`). `totalShielded` per transition: step 1 as op 1
(`+ shieldIn − fee`, op 1's beneficiary and verifier fees, CTR-PQZ-07, CTR-PQZ-36; the transfer into the sink itself
moves nothing); step 2 0; a public deposit `+ d` (the `maxShielded` cap as `mtxShield`); a withdraw `− amount − fee`
without the link, 0 with it; the link `− amount − fee − feeL` (public) or `− fee − feeL` (step A's); step A `− fee`
without the link; step B `− feeB` (its credit moves no units); a merged hidden withdraw `− fee`; a ragequit `− v`
(public) or 0 (hidden). The pool ledger, also tested, in **mutually exclusive balances**, each receipt moving one
component between exactly two of them (Codex RR-15): **deposited** (the net step-1 sink credits' values and public
deposits; op 1's own fees and `shieldIn` stay in the token-wide `totalShielded` reconciliation above, outside this
ledger) = **pending sink credits** + **live notes** + **waiting for the link** (a linked public withdraw's `amount`; a
linked withdraw's or step A's `fee` and `feeL`) + **waiting for step B** (step A's `w`, from step A until step B,
linked or not, and `feeB`) + **paid out** (public payouts, hidden payout credits, every fee paid, ragequits). Pin: a
note of 10 spent by a linked step A with change 1, `w = 6` and `fee = feeB = feeL = 1`: live 1, waiting for the link
2, waiting for step B 7 (total 10); after the link, paid out 2 and waiting for the link 0; after step B, paid out 9.
Both are checked after every receipt of a test with `shieldScale ≠ 1`, a top-up (`shieldIn > 0`) and non-zero fees of
every kind, with `balanceOf(SHIELD_POOL) == totalShielded · shieldScale`.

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

**Common checks**, first, in order, on every pool entry whose struct carries the field (every entry below; the
exclusion carries `chainUid` only): the pool enabled
(`PoolDisabled()`); `token == this` (`PoolTokenMismatch()`); `chainUid` the token's (`ChainUidMismatch(expected, got)`);
`block.number ≤ validUntilBlock` (`PoolExpired()`); every digest argument canonical (`PoolNotCanonical()`). `PAUSE`
(bit 7) refuses the deposits (step 1, public) and the withdraws (public, merged, step A); step 2, step B, the link,
ragequit, the exclusion and `mtxPoolPostAspRoot` stay open (no value leaves a holder by them, or it leaves to the
depositor's own account). **The context word** `ctx` of a relation is the EIP-712 `hashStruct` of the entry's named
struct below (without proof or signature), computed by the token and put in the statement (§7): the transcript binds
it, no circuit row needs it. **Fee rules** (review A-8, E-2; Codex RR-1), in two parts. *Amounts, at the first
spend*: the entry that spends the nullifier (public withdraw, merged, step A) checks **every fee amount it commits**,
`fee`, `feeB` and `feeL` alike, `≤ maxFee` when `maxFee ≠ 0` (`PoolFeeTooHigh()`), before the nullifier is spent, so
no committed fee can make a later payment impossible; the link and step B check their own fee against the same bound
again (a backstop that never newly fails). *Beneficiaries, where each is named, and at payment*: a positive fee needs
a recipient `≠ 0` (`PoolFeeRecipient()`), not a reserved id (PQP-5), passing **the public payout's destination checks**
below; `fee`'s recipient is checked at the first spend, `feeL`'s at the link and `feeB`'s at step B (their structs
name them); on kinds 12 / 13 a fee recipient passes the freeze check (CTR-AS-05: a frozen account receives no relayer
fee) and the token's receiver check (CTR-AS-07, its error) **at the payment**, the withdraw's `fee` that the link pays
to its recorded recipient included (ruling 16 applied to fees: a refusal reverts the paying entry with nothing
consumed until the recipient is allowed again or unfrozen; controller call 42). Pins: a linked public withdraw with
each of its two fee fields `fee`, `feeL`, and a linked step A with each of `fee`, `feeB`, `feeL`, at `maxFee` (lands)
and at `maxFee + 1` (`PoolFeeTooHigh()`, the nullifier unspent).
**Mode fields**: a non-zero `vMemo` or a non-empty
`delivery` on a `LINEAGE` withdraw reverts `PoolFieldForMode()`; under `CREATOR` `vMemo`'s lanes 2–7 are zero (only
lanes 0, 1 carry the memo; `PoolNotCanonical()`, Fable re-review R-7). **Public payout destination** (Codex ALL-6), on
every public payout and every fee recipient, at the entry that spends the nullifier (before the spend, so a payout
the link pays later cannot be committed to a destination it can never pay): a positive amount to zero reverts
`ZeroRecipient()` (as `prepareBurn`), `SHIELD_POOL` / `UA_POOL` / `POOL_SINK` revert as PQP-5, and an address-form
recipient equal to the token reverts `TransferToSelf()` (as `_poolMove`, CTR-MTX-18).

### 6.1 Hidden deposit, step 1: op 1 to the sink

<a id="PQP-20"></a>**PQP-20 — `mtxPoolDepositHidden(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery
delivery, bytes proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)`** and its `UAEnvelope` twin: the
arguments of `mtxConfidentialTransferSingle` with `t.toUA` required to be `POOL_SINK` (else `PoolSinkRequired()`), plus
the hiding commitment `c = C_11(p, (β, 0^7); π)` of the new note (PQP-11; owner 2026-11-30, review F-2) and an optional
delivery to the payee (PQP-81; empty for a self-deposit). It runs **the token's own op-1 path and relation** (Codex
ALL-20), dispatched on the token's class before `memoHash` is folded: `R_TX` / `R_TX0` under `PQZL_ID`; on an opening
token `R_TXS` under `PQZL_SPLIT_ID` with its split randomness and `uFrom` (CTR-PQZ-38, whose decoder refuses `R_TX`);
on a PQZH value token its PQZH op 1 — with `PqzAuth` carrying `proofHash` (gas-8037's release) over a statement whose `to` word is `POOL_SINK` and whose `pk_t` is
`pk_pool`; on an opening token `openingTo` is empty for the sink (it reads nothing) and `openingAuditor` as op 1,
present iff the leg carries `v_a` (**the absent opening's storage**, Codex RR-2: the blob keeps op 1's fixed layout
with its `O_t` slot `OPEN` zero bytes, and the openings' hash is `keccak256(0^OPEN ‖ [O_a])`, so op-1 readers' offsets
stay; op 1's writer, which requires a populated `openingTo`, takes this one exception for `toUA = POOL_SINK` inside
`mtxPoolDepositHidden` only; controller call 36) — with
one change to the statement: **its `memoHash` word** (header word 19, a hashed word: no circuit row reads it) is
`keccak256(abi.encode(m₁, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`, with `m₁` the word op 1
would carry (CTR-PQZ-23, -34, -40) and `POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1")`. So the depositor's
`pqzAuth` (whose typed `PqzAuth` digest carries the header words verbatim) and the proof's transcript both bind the
commitment and the delivery, with no new statement word: each class's layout, `proofSystemId` and vectors stay;
the token, `pqz_kat.py`, the clients and the verifier compute the folded word (the statement view
`poolDepositHiddenStatement(t, commitment, delivery, binding)`, PQP-61, `binding` the raw input op 1's
`transferSingleStatement(t, binding)` takes: zero for a direct call, the envelope's binding otherwise, which the view
folds itself, `PqzCore._bindMode`; verifier-service review R2-12). The op-1 checks the sink replaces (review A-13):
registration and `PqzhHolderKind` of the receiver, the receiver's key version, CTR-AS-07's receiver check on kinds
12 / 13 (the depositor's admission takes its place), the pending slot and its `Credited` event. Then, in order after
op 1's own checks:

1. `depositCount < 2^32` (`PoolDepositsFull()`); a free leaf slot, `nextIndex + reservedLeaves < 2^32` (`TreeFull()`,
   PQP-7: the slot is reserved for step 2, Codex ALL-9); the delivery well formed (PQP-81, `DeliveryMalformed()`).
2. Under `CHAIN_DERIVED`: the depositor's admission (PQP-70); a refusal `PoolNotAdmitted(ua)`.
3. Effects: the leg's credit becomes `sinkCredit[n]` (no pending slot), `reservedLeaves++`, `n = depositCount++` (so the label
   `H_6(π; n)` is fixed here, in state); the deposit record (`source = 1`, `status = 1`, `entryRef`, `salt = t.salt`,
   `sendCounter`, the depositor's key version, `commitment`), the per-UA list; the delivery record (`depositNo = n`,
   `leafIndex = 2^32 − 1`) if one is given; under `CHAIN_DERIVED` with `poolAssocStep() = 1` the association leaf
   `H_5(H_6(π; n))` inserted (its root pushed; §18 Q5). Event `PoolDepositPending(n, depositor, entryRef)`.

Everything op 1 stores (the op blob, the memo, the auditor copy) is stored as for any transfer, so the depositor's seed
recovers the credit's randomness (CTR-PQZ-23) and the auditor on `FULL` reads the amount. **On an opening token**
(Codex ALL-5, RR-2) the sink has no reader of its own, so no honest receiver checks `openingAuditor` for the auditor.
Step 1 carries the auditor leg exactly when op 1 does: always on `FULL`, never on `NONE`, at the depositor's choice on
`OPTIONAL` (op 1's rule; the pool's own outputs always carry it, PQP-35). The **auditor's sink read**, for a credit
that carries `v_a`, is CTR-PQZ-40's check with the recipient opening absent by rule (`toUA = POOL_SINK`): it opens
`O_a`, re-derives the leg from `seed_leg`, re-encrypts `v_t` under `pk_pool` and `v_a` under its key at the recorded
version, and reads the digits only when both give the same digits byte for byte and `O_a` is the deterministic
opening; otherwise the credit is `Unreadable`, and nothing applies the auditor's PQZ key to it. **The condition that
keeps `FULL`** is the payee's: a delivery for a hidden deposit on an opening token seals that leg's `seed_leg` (PQP-81),
and the payee's wallet checks before it shows the note (PQP-92): **always the sink leg** (`u`, `v_t` re-encrypted
under `pk_pool` to the sealed `v`'s digits, byte for byte) and **the auditor leg and `O_a` exactly when the
authenticated step-1 record carries them** (the blob's auditor flag; a credit without them, on `NONE` or an
auditor-off `OPTIONAL` step 1, is accepted on the sink leg alone: the auditor has nothing to read there). So an honest
payee never accepts a note whose step-1 auditor opening is wrong (the sender's loss, as CTR-PQZ-40 states for any
credit). **A line that first passes to another owner** (Codex RR-3; `CREATOR` only, the one mode with an in-pool
pass, and a line passes once): the passer of a `β = 0` note of a hidden-deposit line on an opening token holds the
line's step-1 `seed_leg` (the depositor from its seed; a direct payee of a `β = 0` deposit from its delivery), and the
pass delivery seals it (`seedLeg`, PQP-81); the pass payee runs the same check on the label's step-1 credit before it
shows the passed change, recovering the digits from `v_t − pk_poolᵀr − e2 = Δ·d` as the depositor's recovery does
(PQP-91), and drops a pass whose line fails it. So a self-deposit whose auditor opening is unreadable reaches no
honest third party through a pass; the pass payee learns the line's deposit amount (§13; controller call 37). A line
never passed to an honest party has none: a depositor's wallet that skips the check is the case CTR-PQZ-37 already
states for every opening-token credit between colluding wallets (a colluding pass payee included); under
`CHAIN_DERIVED` the auditor's tool lists every `Unreadable` sink credit, and the issuer may exclude its deposit
(PQP-37), which leaves only its depositor's ragequit; under `ALL` such a self-deposit's value circulates unaudited
inside its own line until it leaves the pool, where every payout is audited (a hidden payout's opening is checked by
its recipient, a public one is public).

### 6.2 Hidden deposit, step 2: `R_NOTE_IN`

<a id="PQP-21"></a>**PQP-21 — `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, PqzSignedVerdict pqzVerdict)`**, no
signature (owner 2026-11-30, §18 Q3), with

```solidity
struct PqzPoolNoteIn { bytes32 chainUid; address token; uint64 depositNo; PqzPoolDigest leaf; uint64 validUntilBlock; }
```

Checks, after the common ones: the deposit record exists with `source = 1` (`PoolCreditUnknown(depositNo)`),
`sinkCredit[depositNo]` not consumed (`PoolCreditConsumed(depositNo)`); the statement built from state (§7.2: `π`, the
label `H_6(π; depositNo)`, the record's `commitment`, `pk_pool`, the credit's `u`, `v_t`; only `cm = n.leaf` from
calldata) and the proof verified (PQP-60; `ProofRejected()`); no `TreeFull` here: step 1 reserved the slot (PQP-7).
Effects: the credit consumed, `reservedLeaves−−`, the leaf inserted (root pushed), `status = 2`, `leafIndex`, the
completion log entry `depositNo` (PQP-9; its `depositNo` is already public in this call and its event); under
`CHAIN_DERIVED` with `poolAssocStep() = 2` the association leaf `H_5(label)` written at index `depositNo` by `nodeAt`
(PQP-9: its 32 siblings read, the level-0 sibling included, the leaf and the 32 nodes above it written, the root pushed), unless the record is `excluded` (then no association leaf; the note can only
ragequit). No compliance read here: admission was decided at step 1 (PQP-70). Event `PoolDeposited(depositNo,
leafIndex, leaf)`.
The pending credit has no deadline: each step-2 attempt expires at its proof-bound `validUntilBlock` (the common
checks), and a fresh proof's attempt replaces it while the credit is unconsumed (node review ALL-25); **anyone may send it**, and whoever sends it, the same leaf
lands (a copy sent first only makes the honest sender's transaction revert, at the calldata floor, ≈ 13.3 M, and the
copier pays the same: informational, PQP-94's "only for a requester it serves" is the control; Fable re-review R-7):
the commitment fixes `(β, p)`, the credit fixes `v` (the digits, research note §9.1), the state fixes the label,
so `cm = H_1(v, β, label, p)` is a function of state, and only a holder of `(β, p)` and of the credit's randomness can
prove it: the depositor, and on an opening token also the direct payee of a deposit for another owner (its delivery
seals `β`, `ρ` and `seedLeg`, and it knows its own `a`, hence `p`; Codex's re-review), who can only land the same
leaf; the auditor of an opening token holds the credit's randomness and digits (CTR-PQZ-40) but not `p`, so it
cannot prove step 2 (review E-11). No race is reopened (owner condition, 2026-11-30): the label is fixed at step 1's
landing, before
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
(the ledger's balance error); `depositCount < 2^32` (`PoolDepositsFull()`); a free slot, `nextIndex + reservedLeaves <
2^32` (`TreeFull()`, PQP-7). Effects: `denomination ·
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
the fee rules (§6: `fee` and, with the link, `feeL` at most `maxFee` here, Codex RR-1); `amount + fee + feeL < 2^64`
(`PoolAmountRange()`); `linkCommit` and `feeL` zero iff the token has
no link (`PoolFieldForMode()`); `recipient` not a reserved id (PQP-5) and the public payout's destination checks (§6;
Codex ALL-6); the change against capacity (PQP-7: a non-zero `changeLeaf` needs a free slot, a zero one a full tree);
`root` known
(`UnknownRoot()`); under `CHAIN_DERIVED` / `NAMED_ASP` `aspRoot` in the association window of the current epoch
(`UnknownAspRoot()`), else zero (`PoolNotCanonical()`); the nullifier unspent (`NullifierSpent()`); the recipient passes
the token's freeze and receiver checks (CTR-AS-05, CTR-AS-07, their errors) on kinds 12 / 13; the statement (§7.3) and
the proof; the delivery well formed. Effects: the nullifier record, the spend log entry (PQP-9), the change leaf
inserted (a zero change too, so a full withdraw looks like a partial one; at a full tree nothing, PQP-7), `amount`
public units to `recipient` and `fee` to `feeRecipient` out of `SHIELD_POOL` (as `mtxUnshield` pays its `recipient`),
`totalShielded −= amount + fee`, the delivery. **With the link** (PQP-36) **nothing is paid here** (Codex ALL-4: a
positive `fee`, unbounded where `maxFee = 0`, could otherwise carry the whole note out before the link): the link record
keeps `linkCommit` and `feeL`, the nullifier record `amount`, `recipient`, `fee` and `feeRecipient`, and `mtxPoolLink`
pays all three when it lands. The change is inserted here and is spendable at once: every value exit from it is a
withdraw that is itself held for its own link, or a ragequit to its label's depositor, which names its deposit; a
`CREATOR` pass moves value only inside the pool. Event `PoolWithdrawn(nf, changeIndex, recipient, amount, fee)`.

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
openingAuditor))` (0 otherwise). Checks: as PQP-26 (without the association and link checks; at a full tree terminal,
PQP-7), plus **op 1's credit checks for the recipient** (review A-9): a registered PQZ holder whose current key version at the token's scope is
`recipientKeyVersion` (`AccountNotRegistered(ua)`, `StaleKeyVersion`), `PqzhHolderKind`, `recipient ≠ auditorUA` when
`vAuditor` is present (`AuditorAsParty`), `u` not all zero (`ZeroU`), CTR-AS-07 on kinds 12 / 13; `out`'s lengths the
set's (`BadPayload()`), `openingsHash` matching. Effects: as PQP-26, except the payout is a PQZ credit (review A-10): one
op blob in **op 1's layout** `R ‖ P(v_f)` (CTR-PQZ-23; on an opening token CTR-PQZ-40's tail) with `R = salt ‖ P(u ‖
vRecipient) ‖ [P(vAuditor)] ‖ recipient`, `P(v_f)` and every sender-only field zero (a pool payout has no sender leg), the
openings where op 1 puts them, by SSTORE2; `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token,
nf))`, `entryPtr[entryRef]` = the blob; one pending slot of the recipient's queue (never refused, CTR-PQZ-06) and
`Credited(recipient, index, entryRef)` as op 1 emits; the nullifier record pointing at the blob and its spend log
entry; only `fee` leaves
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
`AuditorAsParty`), and on kinds 12 / 13 CTR-AS-07's receiver check, made here before the spend and **again at step
B** (ruling 16, §18 Q8 = (a): no exception to CTR-AS-07; a recipient denied in between makes step B revert
`PoolRecipientRefused(ua)` with nothing consumed, the step-A record kept with no deadline, until the recipient is
allowed again or frozen, a frozen one receiving with `FREEZE` holding the credit; an issuer that never acts holds the
payout, accepted); **the
auditor of the obligation is fixed here** (Codex ALL-14): the step-A record keeps `auditorEpoch`, and `AuditorAsParty`
is decided against that epoch's auditor UA (`auditorUAs[epoch]`, CTR-PQZ-43), so a replacement between the steps
neither strands step B nor turns the recipient into its own auditor; the key version is read at step B; effects: the
nullifier spent, the spend log entry, the change inserted (at a full tree nothing, PQP-7), `fee` paid (with the link:
nothing, the link pays it, as PQP-26), the step-A record (`cw`, `recipient`, `wMemo`, `feeB`, `auditorEpoch`; the salt
in the nullifier record).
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
this struct's `feeRecipient` (§6); on kinds 12 / 13 the recipient's CTR-AS-07 receiver check at payout (ruling 16: a
denied, unfrozen recipient reverts `PoolRecipientRefused(ua)` with nothing consumed; a frozen one receives, CTR-AS-05);
`recipientKeyVersion` the recipient's **current** version at the token's scope
(`StaleKeyVersion`; the key is read at step B, so a rotation between the steps is met by re-proving step B at the new
version, review F-8); `pk_a` the current key of the record's epoch auditor (`auditorUAs[auditorEpoch]` at the token's
scope; the blob's `kv` tail records its version and `entryAuditorEpoch[entryRef]` the epoch, as op 1 writes them); of
op 1's credit checks only those over the ciphertext and the keys actually used (`ZeroU`; `KeyReused` when `pk_R` and
`pk_a` are the same bytes, op 1's guard, which the recipient clears by rotating its own key; registration and
`AuditorAsParty` were decided at step A, so a step B waits only on what can change back: a key rotation, met by
re-proving, and the receiver check, met by the issuer's allow or freeze: R-5, ruling 16; and on `OFFCHAIN` a verifier
quorum raised after step A whose assembled verdict no longer fits 2^24, met by the issuer's setting a fitting quorum
again, §18 Q9 = (a), a stated limit: the step-A record stays, no deadline, and re-proving does not help); `out`'s lengths,
`openingsHash`; the statement from
the record and the struct (§7.5), the proof; then the credit as PQP-27, `feeB` to `feeRecipient` out of `SHIELD_POOL`,
`consumed`, and the spend log entry (event 5).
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
fee rules on `feeL` with this struct's `feeRecipient` and, at payment, on the withdraw's recorded `fee` recipient (§6);
for a public withdraw on kinds 12 / 13 the recorded recipient's CTR-AS-07 receiver check at payout (ruling 16: a
denied, unfrozen recipient, like a refused fee recipient, reverts `PoolRecipientRefused(ua)` with nothing consumed,
until allowed or, for the recipient, frozen; a frozen recipient receives, CTR-AS-05); the link's lengths and `linkHash`
(`BadPayload()`); the statement
(§7.8: `π`, `linkCommit` from the record, the current key of the record's epoch auditor (`auditorUAs[auditorEpoch]`,
Codex ALL-14; a rotation before the link lands is met by re-proving the link at the new version, as step B; on
`OFFCHAIN` a quorum raised over the cap is waited out as step B's, §18 Q9 = (a)), `link`)
and the proof. Effects: the ciphertext by SSTORE2 and the key version it is encrypted to in the link record, `linked =
true`, the spend log entry (event 4), `feeL` to `feeRecipient` and the withdraw's `fee` to its recorded fee recipient
out of `SHIELD_POOL` (Codex ALL-4); for a public withdraw also `amount` to the recorded recipient (its destination
checks decided at the withdraw, its receiver check rechecked above), `totalShielded −= amount + fee + feeL`; for step A
`fee + feeL` (step B
pays `w` and `feeB`). Open under `PAUSE` (the note is already spent). Event `PoolLinked(nf)`.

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
its fix round and Fable's re-review", and its Q6 ruling of the same day): with the link on, **the payout is released
only by the link transaction**, so the link cannot be skipped: **a public withdraw is two transactions, a hidden
withdraw three** (step A, the link, step B). Nothing leaves the pool before the link (Codex ALL-4: the withdraw's `fee`
too, PQP-26). The withdraw (public, or step A) proves `label = H_6(π;
n)` for the label it spends and publishes the commitment `linkCommit = cl = C_12(ρ_l, (n, 0^7); π)` (PQP-11; `ρ_l` from
`HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-V1" ‖ chainUid ‖ token ‖ nf ‖ salt)`; the link group's `(r_l, e1_l, e2_l)` from
its own `HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-ENC-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ keccak256(pk_a))`, the key it
encrypts to inside as in `seed_out` (PQP-64), so a link re-proved after the auditor's rotation (PQP-29, Codex ALL-14)
never reuses its randomness under another key: one leg, no randomness shared with the payout, so CTR-PQZ-04's hint
bound is untouched). The link
transaction `mtxPoolLink` (PQP-29) proves that its ciphertext encrypts that `n` to the auditor key (`n`'s 16 digits with
**digits 8–15 zero**, so `n < 2^32 < q` and the plaintext is canonical: review F-7; the contract bounds `depositCount <
2^32`, PQP-9), stores it by SSTORE2 under the nullifier (never-lose-ciphertext), and only then pays: a public withdraw's
`amount` to its recipient; for a hidden withdraw step B refuses until the link has landed (`PoolLinkPending()`), so a
linked hidden withdraw is three transactions (step A, the link, step B; step B cannot carry the link under the cap). The
auditor decrypts a proven ciphertext in state: CTR-PQZ-24's ordinary flow, not an oracle, **on a `PRECOMPILE` token**,
where the precompile verified the proof. **On an `OFFCHAIN` token** (Codex ALL-3, ARCH-POS-13) a verifier's signature,
not a proof, admitted the ciphertext, and the auditor's key stays under ARCH-POS-13 on every such token but an own-key
token without the opening (its Change); so, one rule for every `OFFCHAIN` token, the auditor's tool applies its PQZ key to a link
ciphertext **only after it has verified an op-14 proof itself** (`pqz-offchain`, the verifier's own code): the statement
rebuilt from **current canonical state** (Codex R3-6), whose inputs are immutable once the link lands: `π`, the settled
link record's `linkCommit`, `auditorEpoch` and recorded key version, the epoch auditor's key at that version (registry
key records are never deleted, CTR-UA-42 / CTR-UA-43) and the ciphertext at the record's pointer; read under
ARCH-POS-15's rule for reads that feed a decryption; the proof and the `ctx` struct taken from the link transaction's
calldata. For reading, the source of the proof needs no trust:
any proof that verifies against those state inputs shows the stored ciphertext well formed, with any `ctx`. A link
whose proof the tool has not verified stays **unread**: nothing is decrypted and the key is never touched; the tool
tells three cases apart and reports each as what it is (Codex RR-17): **history unavailable** (no node it reads serves
the link transaction, e.g. pruned history: not misconduct; it retries elsewhere), **unauthenticated or mismatched
evidence** (a proof whose transaction is not the one that landed the link in the canonical block, or whose `ctx`
struct does not hash to the landed one: discarded, not misconduct; another source is tried), and **a verified invalid
landed proof** (the link transaction itself, read by its hash from the canonical block under ARCH-POS-15's
decryption-read rule, with its own calldata `ctx`, fails verification against the state inputs: evidence that the
verifier admitted a bad proof, T27's consequence, reported to the issuer with that transaction). The tool verifies
each link as it lands (its incremental scan, PQP-92) and **keeps the verified evidence**, not a hash (Codex R2-6):
the proof bytes (≈ 200 KB), the exact `ctx` struct `PqzPoolLinkOpen` it verified with (op 14's statement absorbs
`ctx`, whose `relayer`, `feeRecipient` and `validUntilBlock` no record keeps) and a canonical locator (chain, block
number and hash, transaction hash, the call's position in that transaction, the link record's nullifier key), all
exported with the tool's state; a restored tool rebuilds the statement from current canonical state as above with the
exported proof and `ctx` and re-verifies with no history read, neither a transaction body nor historical state (Codex
R3-6); the locator serves misconduct attribution only. A later or replacement reader needs that export or a node that
serves the link transactions' history; with neither, the links stay unread (controller call 44). **Misconduct** is
reported only when the verified-invalid proof's statement hash and proof hash equal the ones the landed verdict
carries (PQP-61) for the call at the located position; a **local verifier fault** (a resource limit, a verifier build
failing its self-test, an I/O error) is the tool's own fault, reported as such and never as a cryptographic
rejection: the link stays unread, the key untouched, no misconduct report. No contract change: the proof stays calldata (≈ 200 KB, which state
would price at ≈ 300 M of state gas). Cost [estimate, measured first]: the withdraw with the commitment ≈ +0.1 M (two permutations); the link transaction is `R_NOTE_OUT`'s shape with
one leg (§10): ≈ 14.3 M regular and ≈ 28.5 M state (the 18,560 B ciphertext) at the design set, ≈ 16.0 M and ≈ 31.6 M
(20,608 B) at `n2560-kmax16384`. Fees: both paid by the link transaction, `fee` to the withdraw's recorded fee
recipient and `feeL` (in the withdraw's conservation, review A-6's pattern) to the link transaction's.

<a id="PQP-37"></a>**PQP-37 — Exclusion** (`CHAIN_DERIVED`): `mtxPoolExclude(uint64 depositNo, bytes32 ref,
PqzPoolDigest[] path, bytes32 chainUid)`, by a holder of bit 5 `FREEZE` (`NotHolder`), relayed through the
`GovernanceRouter` like every governance op (CTR-GOV-28's chain word). Neither `FREEZE` nor `PAUSE` is required on a pool
token (owner 2026-11-30): a token without `FREEZE` has no exclusion; the entry checks neither bit's state. Checks:
`CHAIN_DERIVED`; `ref ≠ 0` (`PoolRefRequired()`); the record not excluded (`PoolAlreadyExcluded()`); where
`poolAssocStep() = 1`, `path` has 32 siblings and reproduces the current association root from `H_5(label)` at index
`depositNo` (`PoolPathMismatch()`); where 2, `path` is empty (the token reads its stored nodes, so no step 2 landing in
between can void it, under `PAUSE` too; else `PoolPathMismatch()`), and a record still `status = 1` has no leaf yet:
only `excluded` is set (step 2 then inserts none). Effects: the leaf set to `0^8` (where 2, the stored level-0 node,
by `nodeAt`, PQP-9), the new root and every frontier or stored node on the leaf's path recomputed, `assocEpoch + 1`, the association window
restarted from the new root (every earlier root void), `excluded = true`. Event `PoolExcluded(depositNo, ref)`. Ragequit
stays open for the excluded deposit.

<a id="PQP-38"></a>**PQP-38 — `NAMED_ASP`:** `mtxPoolPostAspRoot(PqzPoolAspRoot a, UASig auth)` with `struct
PqzPoolAspRoot { bytes32 chainUid; address token; PqzPoolDigest root; uint256 batch; uint256 nonce; uint64
validUntilBlock; }`, signed by `aspUA` under `PURPOSE_PQZ_POOL`, pushes `root` into the 30-root ring. The ASP builds its
tree of `H_5(label)` off chain; the withdraw proves membership as under `CHAIN_DERIVED` (the two-step form, PQP-3).
**Witness data** (Codex ALL-13; the Zether pool's ZAP-26 rule taken over): for every root it posts, the ASP publishes
that root's whole leaf list (positions and labels) off chain, at a location it publishes with its identity; the
contract stores none and the list needs no signature. A wallet downloads whole lists (never a path for its own label),
parses them bounded (at most `2^32` entries and the wallet's size limit, each position `< 2^32`, a duplicate position
refuses the list), rebuilds the tree and accepts a list only when it gives a root of `poolAspRoots()` read under
ARCH-POS-15; it fetches the list of every posted root on its own schedule, whatever its labels. Spendability is the
contract's: a note is spendable while some root of the ASP window includes its label and the wallet holds that root's
verified list; the wallet proves against the newest such root. Its four states (absence proven only by a verified
list): *spendable* (the newest window root's verified list includes the label); *spendable using an older root* (a
verified older list includes it while a newer one omits it or is unavailable: spend before newer posts push that root
out); *excluded* (every root of the window has a verified list and none includes the label); *no verified witness*
(no verified list includes the label and some window root's list is unavailable or does not rebuild: the ASP's data,
not proven absence). Each not-spendable state names the exit, the depositor's ragequit where one exists (PQP-32:
none for a `LINEAGE` note deposited for another owner, which the wallet then shows as having no exit until the label
is spendable again; Codex R2 on ALL-13).

<a id="PQP-39"></a>**PQP-39 — No on-chain resend** (owner 2026-11-30, ARCH-POS-31 Change: no on-chain repair of an
unreadable delivery record, one rule with the Zether pool's ZAP-54 / its Q5 for the shared payment KEM record). The
earlier `mtxPoolDeliver` is dropped: no entry, selector, node row or gas row. A record the recipient cannot open stays
in state as it is; the payer resends the opening off chain (the sealed content of PQP-81, by any channel) **to the
note's custodian** (Codex R2-4): encapsulated to the `pqz-pool` payment KEM version the original payment request named
(whose key PQP-90 tied to the seed that holds `nk_k`) and to no other key, **never to the UA's latest version as
such** (Codex R3-3: no signed payload binds a replacement transport key to the original request, so none is
accepted):
on a group UA another member may have published a later version, and that member could read the opening (a sink
`seedLeg` included) without being able to rebuild or spend the leaf. The payee's wallet validates the resend against
the original leaf and its scanned pages and keeps it in its vault, outside seed-only recovery (a stated limit;
PQP-92); under `CREATOR` the payer may instead ragequit and deposit again.

<a id="PQP-42"></a>**PQP-42 — Views and events** (review A-15). Views: `poolConfig()`, `poolConstant()` (`π`),
`poolSink()` (`POOL_SINK`, the `pk_pool` pointer and seed), `poolPsid()`, `poolWithdrawForm()`, `poolRoots()`,
`poolLeaves(from, count)` (`count ≤ 100`), `poolNextIndex()`, `poolReservedLeaves()`, `poolNullifier(nf)`, `poolStepA(nf)`,
`poolLink(nf)`, `poolDeposit(n)`, `poolDepositCount()`, `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, `poolDeliveries(from,
count)`, `poolAssocRoots()` (with `assocEpoch`), `poolAspRoots()` (with `aspSeq`), the statement views of PQP-61, and
**the ordered pages a wallet or the auditor reads instead of the keyed views** (Codex ALL-7, the Zether pool's ZAP-66
taken over): `poolDeposits(from, count)` (`count ≤ 100`: per position the deposit record, `excluded` and `status`
included), `poolCompletions(from, count)` (`count ≤ 100`: per completion log position the completed `depositNo`;
`completionCount`; Codex R2-9) and `poolSpends(from, count)` (`count ≤ 100`: per spend log position its full key and event (PQP-9) and, as of
the
block read, the nullifier record, the step-A record and the link record under that key; `spendCount`). The views keyed
by a
nullifier, deposit number or leaf serve values already public in a job (a relayer's checks, PQP-94), never a wallet's
or the auditor's reads of its own notes (PQP-92). Events: `PoolDepositPending`, `PoolDeposited`, `PoolWithdrawn`,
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
`amount + fee + v′ = v` (`L1`: `amount + fee + feeL + v′ = v`) limb-wise, every limb in `[0, 2^32)`, with one carry
`k ∈ [0, m)` for `m` addends on the left (Codex ALL-19: the low sum of `m` limbs is below `m · 2^32`; `m` = 3 merged,
4 public and step A, 5 step A with the link, so `k` takes three bits there), and the high limbs `Σ hi + k = v_hi` exact
in `F_q` (at most `5 · 2^32 + 4 < q` at every set); the change `changeLeaf = H_1(v′_lo, v′_hi, β′, label, C_7(a′, ρ′;
π))`, or **`changeLeaf = 0^8` only with `v′ = 0`** and, under `C1`, `vMemo = 0` (the terminal spend at a full tree,
PQP-7; an is-zero gadget on the public `changeLeaf`, `z` boolean, `z = 1` exactly when `changeLeaf = 0^8`, each limb
`z · v′_lo = z · v′_hi = 0`, under `C1` each memo word `z · vMemo_0 = z · vMemo_1 = 0`, `(1 − z) · (changeLeaf −
H_1(…)) = 0`, ≈ 5–7 gates [estimate]; the Zether pool's ZAP-69), with `owner2 = a′ = a` and `β′ = 0` under `C0`
(PQP-32) and PQP-33's rule under `C1`; `C1`: the ordinary memo **gated by `1 − z`**, `(1 − z) · (vMemo_j − v′_j −
pad_j) = 0` for `j = 0, 1`, PQP-33's memo with the pad's domain from `salt` (Codex RR-4: ungated, a terminal spend
needed both a zero memo and the pad of a zero change, which differ, so no `CREATOR` terminal exit was provable); `L1`:
`label = H_6(π; n)` with `n < 2^32` and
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
views `poolDepositHiddenStatement(t, commitment, delivery, binding)` (the binding word as op 1's view, verifier-service
review R1-24), `poolNoteInStatement(PqzPoolNoteIn n)` (the token computes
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
(VS-3, PQP-103; Fable re-review R-7). **Its common checks dispatch by entry** (Codex ALL-16: VS-18's step 7 reads a
registry word at byte 128 and the chain word at 512, step 11 an expiry at 416, offsets of op 1's 640-byte header that a
pool statement does not have, so a correct pool proof would be refused before verification): step 1 is op 1 and keeps
VS-18 as it is; for ops 8–14 the header is PQP-40's (the chain word `chainUid` at 128, no registry word: the service
takes the registry from the token's pinned configuration), the expiry is the reconstructed struct's
`validUntilBlock` (bound through `ctx`, never a header offset), the key sources are this rule's (`pk_pool` recomputed
from the sink seed, never a registry record or a proof of possession, for op 1's sink leg and for op 8; every other
key on its scoped record), and the subject is the class's (PQP-63); **the verifier fee per entry** (Codex RR-12):
VS-18's step 12 compares the wire `verifierFee` with the token's configured debit fee for step 1 only, and for ops
8–14 requires wire `verifierFee = 0` whatever the token's configuration (PQP-61), VS-25's `FEE_WORD_MISMATCH`
following the same split. These are changes the verifier-service spec takes up ([§19](#PQP-95) D-V1 … D-V4); a service request through its verdict is pinned per pool class, on a token
with a positive configured op-1 verifier fee (§15). A `webauthn-p256` signer of the verifier (the verifier itself or
an `msig` member) **commits in its authenticated descriptor** (VS-15) to the longest canonical encoded assertion it
signs a verdict or a part with, and refuses to sign a longer one (the bound §10 prices; Codex R3-7, R4-6); a signer
whose descriptor carries no such bound is not counted by §10, nor is a signer none of whose configured result paths
carries its largest framed result (a single-key verifier's `verdict`, a member's `part`) in an encoding the client
can select (§10; Codex R5-5, R6-3). The descriptor field, PQP-99's assembly and predicate, the transport-fit sizing per
outcome and VS-10's JSON serialization are also changes the verifier-service spec takes up ([§19](#PQP-95) D-V5 … D-V8).
It decrypts nothing and holds no
secret of the pool (there is none).

<a id="PQP-63"></a>**PQP-63 — The request classes** (verifier-service VS-3, PQP-103): `transfer` covers step 1 (its entry
`mtxPoolDepositHidden` maps to op byte 1 in VS-3's map; its statement through `poolDepositHiddenStatement`);
`poolNoteIn` has no `poolAuth` any more (step 2 is unsigned): its `requestSig` is by the deposit record's depositor (a
CTR-PQZ-12 holder) — a change the verifier-service spec takes up (review A-2 (c); [§19](#PQP-95) D-V4); `poolRagequit` is authenticated by
`poolAuth` over `PqzPoolRagequitAuth`, binding `proofHash` (C14, C15); `poolNoteOut` covers PQP-26, PQP-27, both steps
of PQP-28 and the link transaction (PQP-29), its `requestSig` by the context word's `relayer` or the recipient, never the
note's owner; for step B and the link, whose structs name no recipient, the recipient is read from the step-A or
nullifier record at the pinned block (Codex ALL-16). The struct names above are the ones PQP-103 refers to. Who signs a renewed request, by
class, is PQP-104 (moved from the verifier-service spec, OPEN; Codex R4-7, R5-3); the pool's consequence: a step 2's
renewal comes only from the depositor's signer on the wallet side, never from a node key
([NODE-GEN-01](../../node/README.md#NODE-GEN-01)), and reaches the waiting job through the submitter handoff and the
node's job API (PQP-94).

<a id="PQP-64"></a>**PQP-64 — Key classes and the payout's randomness** ([CTR-PQZ-37](../../contracts/pq-zero-knowledge.md#CTR-PQZ-37)).
A hidden payout's **parent seed** is `seed_out = HKDF(poolSeed, label ‖ chainUid ‖ token ‖ nf ‖ salt ‖ recipient ‖
keccak256(pk_R) ‖ be64(kv_R) ‖ keccak256(pk_a) ‖ be64(kv_a))`, and its leg seed is derived from it exactly as op 1
derives a leg seed from `seed_enc`: `seed_leg = leg_seed(seed_out, recipient, pk_R)` (CTR-PQZ-19's Change, K3-4), for
the encryption, the openings and the recovery alike (Codex R2-2: the guarded `pqz-ffi` `opening::Sealer::seal_leg`
takes the parent seed and derives the leg seed itself, checking it gives the credit's `u`; given a final leg seed it
would derive a second one and refuse, and the unguarded `seal` skips the repeat guard; so a pool payout's openings are
sealed through `seal_leg` with `seed_out` in `seed_enc`'s place and the pool payout's zero `u_f`, `v_f` as the sender's
own leg, PQP-27). `seed_out` is over the keys and versions the payout actually
encrypts to (`pk_a` empty and `kv_a` 0 without the auditor copy) (review F-1: the per-build salt makes a retry of one
note a fresh `(r, e1, e2)`, so a recipient that saw an attempt that did not land learns nothing from the one that does;
recipient and key inside, as CTR-PQZ-19's Change, so one recipient's opening never hands it another's leg; Codex
RR-9: step B's salt is fixed at step A, so a step B re-proved after an auditor-only rotation or replacement gets fresh
randomness through the auditor key and version in the seed, never the same `(r, e1, e2)` under another key set, and
CTR-PQZ-40's seal guard sees another credit; controller call 40), `label` `"SCAAS-PQZ-POOL-OUT-V1"` for withdraws and
`"SCAAS-PQZ-POOL-RQ-OUT-V1"` for a ragequit's hidden payout (a withdraw attempt and a ragequit of one note never share a
seed); `(r, e1, e2)` from `seed_leg` in CTR-PQZ-19's `Enc` order. Pins (§15): a first build sealed through
`seal_leg`, an identical retry of that credit (the same openings, no `SeedReused`), and an auditor-only rotation
between step A and step B (a new `seed_out`, a new guard entry, another `(r, e1, e2)`). On an opening token the payout carries `openingTo` /
`openingAuditor` from that seed (CTR-PQZ-40's coins and AEAD), bound by `openingsHash` in `ctx`; the recipient's holder
check (CLI-SGN-51) applies to it as to any credit. The sink reads nothing, so step 1 carries no `openingTo` (C6).

## 10. Gas (SPECIFIED; calibration open)

Regular gas = `max(15,000 + 64 · calldata, 15,000 + 16 · calldata + precompile + execution)` against
2^24; regular + state against the chain's block gas limit (ARCH-POS-33). Rows at the design set `n2304-kmax4096`, layout
L3, `PRECOMPILE` with the ML-DSA precompile (≈ 0.24 M per depositor signature), the `R_REG` price; "spike" = the
spike's measured proof bytes and computed gas ([measured] bytes, [computed] gas,
`pqz-core/research/pool-spike/runs/2026-11-30-layouts.txt`, whose calldata counts the proof, the ciphertexts and its
fields: 548 B for the withdraws, `RQ_FIELDS` = 3,633 B for the ragequits and `NOTE_IN_FIELDS` = 3,569 B for step 2, both
with a 3,309 B depositor signature, `src/bin/pool_measure.rs`); "this spec" replaces each row's spike fields once by its
final ABI and adds the parts of the byte table below [estimate] (review A-3, A-4; Codex ALL-21: the ragequit rows
counted their signature twice and step 2 kept one it no longer has). State gas: 97,920 per new
slot, SSTORE2 ≈ 1,530 per byte [measured, `pqz-pack.md`].

| Part this spec adds (beyond the spike's calldata) | Bytes | At the floor (64 / B) |
|---|---|---|
| the verdict parameter, empty on `PRECOMPILE` (CTR-PQZ-29) | 480 | +0.03 M |
| a withdraw's named struct beyond its 548 B (offsets, salt, every named field) | ≈ 1,500 | ≈ +0.10 M |
| a ragequit's struct, `out` and `poolAuth` against `RQ_FIELDS` (its signature already counted) | ≈ +1,330 | ≈ +0.09 M |
| step 2's struct (`PqzPoolNoteIn`, ≈ 260 B with selector and proof offsets) against `NOTE_IN_FIELDS` (no signature) | ≈ −3,310 | ≈ −0.21 M |
| a delivery (`kemCt` 1,600, `sealed` 133, `creatorMemo` 81, ABI) | ≈ 1,930 | ≈ +0.12 M |
| openings `O_t ‖ O_a` (opening token, CTR-PQZ-40) | 3,296 | +0.21 M |
| a filled verdict with an `mldsa65` verifier signature (`OFFCHAIN`) | ≈ +3,300 | ≈ +0.21 M |
| an association path (`A1`) | 15,696 of proof [measured, (b) − (a)] | +1.00 M |
| the auditor link in the withdraw (PQP-36): `label = H_6(π; n)` and `linkCommit = C_12(…)`, two permutations, and 72 B of statement | ≈ 1,500 | ≈ +0.1 M |
| the hash against the spike: the `LINEAGE` nullifier one permutation fewer; `CREATOR` two more (`H_8`, the pad) | ∓ ≈ 0.7 rows each | ∓ ≈ 0.05 M each |

| Entry | Spike | This spec, regular | Headroom under 2^24 | State (EIP-8037) | Binds |
|---|---|---|---|---|---|
| Step 1, op 1 to the sink, `ALL` | op 1 with auditor 9.17 M / 21.44 M state [measured, pq-zero-knowledge.md §9.3] | ≈ 9.3 M (+ commitment, records; a delivery + 0.03 M) | ≈ 7.4 M | ≈ 22.0 M; + ≈ 2.9 M with a delivery | standard |
| Step 1, `CHAIN_DERIVED`, `poolAssocStep() = 1` (the ML-DSA precompile) | — | ≈ 14.9 M (+ the association insert, 5,545,511 [measured, `runs/2026-11-30-hashfix.txt`]) | ≈ 1.9 M | ≈ 22.0 M (+ delivery) | standard |
| Step 2, `R_NOTE_IN` | 203,080 B, 13.24 M | ≈ 13.06 M (same 4 permutations; the spike's signature out, the verdict and struct in) | ≈ 3.7 M | ≈ 0.4 M (+ 97,920 for the completion log's new slot every eighth completion, PQP-9); the first note-tree insert ≈ 6.7 M | floor |
| Step 2, `CHAIN_DERIVED`, `poolAssocStep() = 2` (Poseidon2 matrix) | — | ≈ 15.2 M: the standard side ≈ 12.35 M less the Cauchy insert 5.55 M, plus the note insert 3.99 M and the association write ≈ 4.4 M (32 compressions as the insert, 64 sibling reads, 66 node writes with the level-0 node, Codex ALL-11) [estimate; Fable's ≈ 14.8 M counts two frontier inserts]; the floor ≈ 13.2 M (the P2 proof ≈ 2 KB larger) | ≈ 1.6 M | ≈ 0.9 M; ≈ 6.8 M when the write creates every node of its path (budgeted for every such step 2, Codex RR-16), ≈ 13.6 M at the first deposit (both trees' first writes, Codex ALL-23) | standard |
| Public deposit | — | ≈ 6.4 M (insert + 4 permutations + signature); `CHAIN_DERIVED` ≈ 12.1 M | ≥ 4.7 M | ≈ 0.6 M (+ delivery) | standard |
| Withdraw, public, `ALL` | 186,264 B, 11.97 M | ≈ 12.05 M | ≈ 4.7 M | ≈ 0.4 M | standard |
| Withdraw, public, association | 201,960 B, 12.98 M | ≈ 13.06 M | ≈ 3.7 M | ≈ 0.4 M | floor |
| Withdraw, public, + link commitment (PQP-36) | — | `ALL` ≈ 12.15 M; association ≈ 13.16 M | ≈ 4.6 M; ≈ 3.6 M | ≈ 0.5 M | floor |
| The link transaction (PQP-29, op 14) | `R_NOTE_OUT`'s shape, 202,856 B, 14.21 M | ≈ 14.3 M (one leg, no openings) [estimate, measured first] | ≈ 2.5 M | ≈ 28.5 M (the 18,560 B ciphertext) | floor |
| **Merged hidden withdraw** (`U1`, `LINEAGE`; `PRECOMPILE`, Cauchy only, PQP-3) | 227,112 B, **15.78 M** | **≈ 15.86 M** | **≈ 0.92 M** (§18 Q7) | ≈ 21 M (the payout blob) | floor (up to a price ≈ 6.2 M) |
| Merged hidden, `CREATOR` | 225,656 B, 15.69 M | ≈ 15.92 M; a pass delivery ≈ 16.05 M | ≈ 0.86 M; **≈ 0.73 M** (§18 Q7) | ≈ 21 M (+ delivery) | floor |
| Merged hidden, forms PQP-3 sends to two steps (Codex ALL-22) | — | Poseidon2 matrix ≈ 16.32 M (`LINEAGE`) to ≈ 16.65 M (`CREATOR` pass) [L1's +7,184 / +9,376 B]; `OFFCHAIN` with openings and an `mldsa65` verdict ≈ 16.46 M (one signature) to ≈ 16.88 M (three) | ≈ 0.45 M … over | | floor |
| Merged hidden with an association path | not measured | ≈ 16.9 M (+1.00 M) | over: the two-step form (PQP-3) | | floor |
| Step A, association (kinds 12 / 13) | 186,808 B, 12.01 M (no `A1`) | ≈ 13.1 M; `CREATOR` pass ≈ 13.3 M; + link commitment ≈ 13.2 M (the link transaction apart) | ≈ 3.7 M; ≈ 3.6 M | ≈ 0.5 M | floor |
| Step B, `R_NOTE_OUT` | 202,856 B, 14.21 M | ≈ 14.27 M; opening token ≈ 14.48 M; + `OFFCHAIN` `mldsa65` ≈ 14.69 M | ≥ 2.1 M | ≈ 21 M | floor |
| Ragequit, public | 165,064 B, 10.81 M (`poolAuth` included) | ≈ 10.90 M | ≈ 5.9 M | ≈ 0.2 M | floor |
| Ragequit, hidden | 205,264 B, 14.58 M (`poolAuth` included) | ≈ 14.67 M; opening token ≈ 14.88 M; + `OFFCHAIN` `mldsa65` ≈ 15.09 M | ≥ 1.7 M | ≈ 21 M | floor |
| Exclusion | — | ≈ 9.2 M (64 compressions at 142,423 [measured]); where `poolAssocStep() = 2` ≈ 4.4 M (stored nodes, 32 compressions at the Poseidon2 matrix) [estimate] | ≈ 7.5 M | ≈ 0 | standard |

Other sets (spike, L3, plus the byte table): `n2048-kmax1024` merged 214,408 B / 14.84 M → ≈ 14.92 M (≈ 1.86 M
headroom; worst `PRECOMPILE` Cauchy row, a `CREATOR` pass, ≈ 15.1 M), step A with association ≈ 12.5 M, `R_NOTE_IN`
≈ 12.3 M, ragequit hidden ≈ 13.6 M;
`n2560-kmax16384` step A 197,604 B / 12.70 M → ≈ 12.8 M (association ≈ 14.3 M), step B 228,604 B / 15.99 M → ≈ 16.05 M
(0.73 M under; opening token ≈ 16.26 M, 0.52 M; with an `OFFCHAIN` `mldsa65` verdict ≈ 16.47 M, 0.31 M), `R_NOTE_IN`
≈ 14.9 M, ragequit hidden 16.33 M → ≈ 16.42 M (≈ 0.36 M under; Codex ALL-21: ≈ 0.21 M below the earlier rows, which
counted its signature twice), ≈ 16.63 M on an opening token with a 65-byte EOA verdict or on any token with an
`OFFCHAIN` `mldsa65` verdict (≈ 0.15 M under), **≈ 16.84 M on an opening token with an `mldsa65` verdict, over 2^24**
(§18 Q7; key class and verification path are separate properties, Fable re-review R-7); the link transaction ≈ 16.05 M (step B's shape, ≈ 0.73 M under) and ≈ 31.6 M of state (20,608 B) [estimate]. The merged circuit at `n2560-kmax16384` is 18.03 M: two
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
- **PQZH value token** (`n2048-kmax1024`, review A-17; Codex RR-14, R2-8): its step 1 is a PQZH op 1 (16.38–16.48 M),
  floor-bound, so its fit is a calldata count of the **current** op-1 ABI (the named `UAEnvelope` call with the
  verdict parameter and both opening structs even when empty; the historical rows of
  `plans/2026-10-31-typed-signing-appendix-x.md` predate them and are not used). Rows of the `ua*` call with an
  `mldsa65` fee UA, from the current fixture (`PqzStateGas.t.sol`, op 1 named call), the pinned op-1 proofs
  (`TRANSFER0` 234,744 B without the auditor, `TRANSFER` 235,470 B with it, `test/vectors/pqz-gas/n2048-kmax1024.json`),
  the holder's `pqzAuth` and the fee UA's signature 3,309 B each, an empty verdict and accumulator hint, the current
  transfer struct and the pool's fields (commitment 64 B, a populated delivery ≈ 1.9 KB with its ABI framing)
  [computed, Codex R2-8, calldata floor `15,000 + 64 · calldata` only; execution and block checks apart]:

  | `ua*`, `mldsa65` fee UA, single-key depositor | Proof | Calldata | Margin to 2^24 at the floor |
  |---|---:|---:|---:|
  | auditor off, empty delivery (self-deposit) | 234,744 B | 260,772 B | 72,808 under |
  | auditor off, populated delivery (another owner) | 234,744 B | 262,628 B | **45,976 over** |
  | auditor on, empty delivery (self-deposit) | 235,470 B | 261,636 B | 17,512 under |
  | auditor on, populated delivery (another owner) | 235,470 B | 263,492 B | **101,272 over** |

  On `mtx*` the fee UA's signature and its framing are absent (≈ 3,392 B, ≈ 0.217 M at the floor, the difference of
  the historical rows), so a deposit for another owner there is ≈ 0.12 M under with the auditor [estimate]; an `msig`
  depositor adds its assembled `UASig` (below): a 2-of-2 `mldsa65` holder ≈ 0.24 M above one signature [measured, the
  burn rows of that plan], over on every populated row; a one-signature quorum adds only its member framing and
  version word (≈ 0.02 M [estimate]); every other holder by its actual assembled transaction (Codex R3-9). Proof
  lengths vary per build, so these rows are examples, not the rule: **the SDK prices the actual assembled step-1
  transaction** (its proof bytes, relay path, auditor leg,
  the depositor's assembled authorization, the empty or populated delivery) against 2^24 and the block before sending,
  and the owner's Q7 restriction applies **only where that transaction does not fit**: there the SDK refuses a hidden
  deposit for another owner by name, with zero sends, and the payer deposits to itself and pays by a withdraw. Every
  admitted deposit for another owner carries its delivery, creator memo included, at step 1: it is never deferred after
  step 2, which would leave the depositor's only seed-recoverable copy of the payee's address out of state between the
  steps (Codex ALL-2).
- **Blocks:** a hidden withdraw or hidden ragequit is ≈ 37 M of regular + state gas, ≈ 40–45 M on an opening token with
  a delivery, as an op 1 is ≈ 30.6 M today; a chain whose block is below that cannot take them (the SDK refuses by name,
  ARCH-POS-33's limits).
- **Continuations priced before the first spend** (Codex RR-13, R2-1, R2-7, R3-1, R3-7; controller calls 41, 49):
  the SDK evaluates every mandatory continuation (step 2 after step 1; step B after step A; the link after a linked
  withdraw or step A) with its **proof budget** and the **authorization shape** below against 2^24 and the block, and
  refuses **before the first irreversible step** when one does not fit, with zero sends. **Step 2 before step 1**
  (R2-1): a funded step 1 is debited at once, and its `R_NOTE_IN` must reach `status = 2` before the note can be
  withdrawn or ragequit, so the SDK prices step 2 for the token's actual set, `hashMatrix`, verification path and
  verifier, and the tree writes step 2 will make (the note insert, the first-insert frontier when the view shows an
  empty tree, and where `poolAssocStep() = 2` the full 66-slot association path), before it sends step 1. **The proof
  budget** (R3-1): a Ligero proof's length varies per build with the transcript's query indices, and the SDK learns
  `depositNo` and proves step 2 only after the debit, so no measured proof decides admission: every continuation is
  priced at the **verifier's maximum proof length** for its final relation at the token's set and `hashMatrix`, the
  bound the verifier itself enforces (`1 ≤ len(proof) ≤ max_proof_len(rel)`, the `pqzh_ligero` verifier's first
  check, `= max_len_exact`, from the relation's row count and the set's preset; the spike's `lig::max_len`), generated
  per `(relation, set, matrix)` into the vectors (§15); no proof the verifier accepts is longer, and the prover's
  output never is (its first attempt meets that limit by construction), so no retry policy is needed. Spike figures for
  `R_NOTE_IN`, L3, Cauchy matrix: 193,362 B at `n2048-kmax1024`, 206,248 B at `n2304-kmax4096`, 234,238 B at
  `n2560-kmax16384` (measured proofs 189,970 / 203,080 / 230,686 B) [computed, `lig::max_len` at the rows of
  `runs/2026-11-30-layouts.txt`]; the Poseidon2 matrix and the final relations take their own generated bounds. At
  those bounds, with the full step-2 ABI and a versioned flat `msig` verifier of `mldsa65` members, step-2 calldata is
  `772 + pad32(proof) + 3,520 × members` bytes (772 B of selector, struct, verdict, framing and version word; the proof
  padded to 32 B, so the bytes beside the raw proof differ per set; Codex R3-1, R4-8), and the calldata floor gives
  [computed]:

  | Set, Cauchy L3 | Maximum proof | Calldata-only ceiling (floor at it; one more) | Attainable quorum |
  |---|---:|---|---|
  | `n2048-kmax1024` | 193,362 B (+14 B padding) | 19 (16,720,792; 20: 16,946,072, over) | **16** (16,044,952): CTR-UA-44's 16 enabled slots bind first |
  | `n2304-kmax4096` | 206,248 B (+24 B) | 15 (16,645,016; 16: 16,870,296, over) | **15** |
  | `n2560-kmax16384` | 234,238 B (+2 B) | 7 (16,632,728; 8: 16,858,008, 80,792 over) | **7** (a measured 230,686 B proof with 8 would give 16,630,680, under) |

  The calldata-only ceiling is arithmetic; only the attainable column is a registrable verifier. The
  signature-verification execution is checked apart (below) and binds first without the ML-DSA precompile. These
  counts are this fixture's and this ABI's, not a universal cutoff; the build regenerates them. **The configuration consequence** (stated; Q9 (a) covers a verifier change after
  commitment, this is before it): where the token's current verifier puts step 2 over at the budget, the SDK refuses
  **every** hidden deposit, a self-deposit included (it has a step 2 too), with zero sends; with public denominations
  off (the default) the token then has no SDK deposit route into its pool until the issuer sets a fitting verifier, and
  with a fixed verifier (`pqzVerifierFixed`) never. **Deposit availability** is shown before any funding is approved:
  the SDK computes it from the token's set, matrix, verification path and current verifier, and the wallet shows it in
  the token's pool view and on the deposit screen (available; or unavailable, with the continuation that does not fit
  and the largest fitting quorum of that verifier kind), so an issuer sees it before it chooses or changes a verifier.
  Pins: at `n2560-kmax16384` with the full step-2 ABI, 7 `mldsa65` verdict signatures admitted and 8 refused before
  step 1 with zero sends even when the measured proof would fit, the displayed availability equal to the SDK's
  decision; a fitting step 1 whose step 2 does not fit refused with zero sends.
  **The authorization shape** (R2-7, R3-7, R4-5) is priced as the encoded `UASig` it can be, never as a registry budget.
  `UARegistryRegLib._authBytes` (CTR-UA-44) is the registry's aggregate **budget**: it pairs sorted weights with sorted
  sizes and prices every classical and native signature at a 1,024 B allowance, so used as the encoding it refuses
  fitting verdicts (a versioned flat 16-of-16 EOA verdict on the measured 230,686 B `n2560-kmax16384` step-2 proof is
  16,073,624 at the floor by the budget and 15,123,352 by its actual ABI [computed, Codex R4-8]; the 26-of-26 example
  of the previous text exceeded CTR-UA-44's 16 enabled slots and was never a registrable verifier). Before the first
  irreversible step the SDK prices the **worst admissible signing list** of the token's current verifier
  (CTR-PQZ-28's kinds, one level: a nested `msig` is not an accepted verifier, so none is priced). **Admissible** is
  what the verdict's own check accepts (Codex R5-1): `PqzCore` calls `requireAuthorized(verifier,
  PURPOSE_PQZ_VERDICT, digest, sig)`, which for a registered `msig` runs `UARegistry._msig`, the ordinary transaction
  rule of [CTR-UA-07](../../contracts/accounts.md#CTR-UA-07): members at **enabled and accepted** slots in **strictly
  increasing** slot order, the accumulated weight **below the threshold before each member** (so before the last),
  the total **at least the threshold**, a member after the threshold refused; **no minimality** on this path (Codex
  R6-4: the registry's calls that do require the "every slot necessary" form, the stored portable signatures and
  `updateMsig`'s check over the stored structure, run `UARegistryCoreLib._msig` and follow the registry's own rules,
  [CTR-UA-07](../../contracts/accounts.md#CTR-UA-07), [CTR-UA-44](../../contracts/accounts.md#CTR-UA-44) and accounts.md's
  "Minimal form of a stored `msig` signature"; none of them authorizes a verdict). The R4 text applied that
  minimality and so under-priced. A verifier has at most 16 enabled slots (CTR-UA-44), so the SDK enumerates the
  subsets of its enabled and accepted slots at the pinned block (at most 2^16, each in slot order) and keeps those that
  predicate accepts. **For each admissible list** it builds the continuation's full transaction with that list's
  verdict (each member's 192 B head plus its signature rounded up to 32 B at the kind's length: `mldsa65` 3,309 B →
  3,520 B, 225,280 at the floor; `mldsa44` 2,420 B → 2,624 B; a native or `secp256k1` signature 65 B → 288 B; `p256`
  64 B → 256 B; `webauthn-p256` at its **committed bound**, below; plus the signing `msig`'s version tag word,
  CTR-UA-74) and computes both sides of that transaction: its **full calldata floor** and its **standard side**, the
  intrinsic gas plus that list's own standard calldata charge plus the execution, signature verification included (the
  ML-DSA precompile or, without it, the Solidity verifier, ≈ 5.81 M per `mldsa65` signature on the cached key
  [measured, CTR-UA-23]); only then does it take the maximum of each over the admissible lists (the two maxima may come
  from different lists) and checks each against 2^24 and the block. **The fixture** (threshold 8; eight EOAs of weight
  1 at slots 0–7, eight `mldsa65` of weight 8 at slots 8–15; the `n2560-kmax16384` maximum step-2 proof): 2,041 lists
  are admissible (any 0–7 EOAs followed by one `mldsa65`: 255 × 8 = 2,040; all eight EOAs: 1), of which 9 would be
  minimal; the worst floor is **seven EOAs followed by one `mldsa65`**, 15,410,072 (one `mldsa65` alone 15,281,048;
  eight EOAs 15,203,224), so it admits, where the earlier rule (the count of the lightest weights reaching the
  threshold, filled with the largest entries) gave 16,858,008 and refused every deposit [computed, Codex R5-1,
  reproduced]. Slot order matters: with the eight `mldsa65` at slots 0–7 an EOA can no longer precede one, and the
  worst list is one `mldsa65` (15,281,048). **The cap-crossing case** (Codex R5-1): one EOA (slot 0) and seven
  `mldsa65` (slots 1–7) of weight 1, then one `mldsa65` of weight 8 (slot 8), threshold 8, the same proof: the
  admissible list of the seven light `mldsa65` followed by the heavy one is 16,858,008, over 2^24, so the SDK refuses
  the hidden deposit before step 1 with zero sends; a minimality-filtered enumeration would have priced at most
  16,651,160 (the EOA and seven light `mldsa65`) and admitted a deposit whose step 2 the registry can be handed over
  the cap. With the heavy member at slot 0 instead, no light member precedes it and the worst is 16,651,160: admitted.
  A list with a signature **after** the threshold is reached is refused by the check (`acc ≥ threshold` before the
  next member) and is never assembled. So a threshold of 3 over two enabled members of weight 3 prices one signature,
  never three. **A `webauthn-p256` member** (R4-6): its assertion is variable (`authenticatorData`,
  `clientDataJSON`; `WebAuthnP256Verifier` accepts any canonical encoding), so it counts only at the maximum canonical
  encoded assertion length its **authenticated service descriptor** commits to (PQP-62, VS-15); a member whose
  descriptor commits to none is left out of every admissible list, so the SDK admits only when a supported quorum
  exists without it (never at the registry's 1,024 B allowance, which a 1,056 B canonical assertion exceeds).
  **Transport fit** (Codex R5-5, R6-3): before counting a signer (an `msig` member, or a single-key verifier), the SDK
  checks that at least one result path configured for it (its descriptor's endpoints, mailbox or stores, VS-34) carries
  its **largest framed response** in an encoding the client can select (VS-7: JSON or ABI). The response sized is the
  **outcome that signer returns** (VS-10, VS-7's `PqzVerifyResultWire`): for a single-key verifier `outcome =
  "verdict"`, the `pqzVerdict` and its full `UASig` (`pqzVerdictSig`: `keyData`, `signature`, `members`); for an
  `msig` member `outcome = "part"`, the `pqzVerdict` and its `MemberSig` (`index`, `members`, `sig`); each at the
  signer's maximum signature (the kind's length, or a WebAuthn signer's committed bound) and at the request's own field
  values (chain id, epoch, `verdictValidUntil`, the member's index), in that encoding, plus VS-34's `be32` length
  prefix, within the path's limit (VS-34's 64 KiB result bucket for a mailbox or store row). The SDK then sends its
  requests to that signer in an encoding that fits; a signer with no fitting path and encoding is left out of every
  admissible list, as above (a single-key verifier so fitting none leaves the token without a fitting verdict, the
  deposit refused before step 1 with zero sends). The single-key `verdict` carries the **full kind-specific `UASig`**
  (Codex R7-1, R8-4): a single-key verifier signs under `PURPOSE_PQZ_VERDICT`, checked by the verifier's kind
  (`UARegistry`'s kind dispatch): for a single-key `webauthn-p256` verifier the registry derives the UA from the
  supplied `keyData`, so empty `keyData` fails there and a `webauthn-p256` verdict carries the 96-byte
  `x ‖ y ‖ rpIdHash` ([accounts.md](../../contracts/accounts.md), derived kinds); a native EOA and registered `mldsa44`
  / `mldsa65` keys require `keyData` empty (an EOA is checked by address recovery, `UAStore.byCode`; registered ML-DSA
  keys are read from storage); a member's `part` signs under
  `PURPOSE_MEMBER` against its registered key, with no `keyData`. Every single-key size fixture first passes
  `requireAuthorized` (an `eth_call`). The two outcomes then differ at the boundary: with chain id 11155111, epoch
  1,000, ten-digit times, member index 0 and the JSON separators `", "` and `": "`, the framed sizes are [computed,
  Codex R7-1; the 32,448 B row at 2 B per signature byte in JSON, 1 B in ABI, the member figure as Codex R6-3]:

  | Assertion | Member JSON `part` | Single-key JSON `verdict` | Single-key ABI `verdict` |
  |---:|---:|---:|---:|
  | 32,288 B | 65,258 B | 65,473 B | 33,476 B |
  | 32,320 B | 65,322 B | **65,537 B** (over) | 33,508 B |
  | 32,416 B | 65,514 B | 65,729 B (over) | 33,604 B |
  | 32,448 B | **65,578 B** (over) | 65,793 B (over) | 33,636 B |

  (a 65,536 B signature: the single-key `verdict` 66,724 B framed in ABI, over in both encodings); the JSON byte counts
  depend on the serialization,
  which the build fixes from the verifier service's JSON form ([§19](#PQP-95) D-V8) and regenerates. Every endpoint
  and store adapter takes both encodings (VS-7), so "a path in JSON" below is the same mailbox asked in JSON, not a
  mailbox that refuses ABI. JSON doubles a signature into hex: a
  32,768 B canonical assertion is 65,536 hex characters before the result's other fields and the prefix, so it does not
  fit a JSON mailbox result, while the same part in ABI does (at the `n2048-kmax1024` maximum step-2 proof, a versioned
  flat `msig` with that one member is 14,549,912 at the floor [computed, Codex R5-5], so the calldata alone would have
  counted it); a 65,536 B assertion fits neither encoding once framed. The node
  and the SDK check each verdict part against its own member's bound **before assembly** (a longer part is unusable:
  dropped, another member asked), then the assembled verdict, then the **final encoded transaction** with that verdict
  against 2^24 and the block before every broadcast (PQP-94): a whole-verdict check alone would let an oversized
  WebAuthn part pass inside room priced for a heavier alternative member. Pins: a weighted quorum; a versioned `msig`;
  the fixture above admitted at `n2560-kmax16384` where the earlier rule refused it: the **pre-funding budget test**
  asserts its worst list, seven EOAs followed by one `mldsa65`, at **15,410,072** at the 234,238 B maximum proof (the
  admission figure, never a landed one; a proof padded to the budget is not a valid proof); the **landing test**
  assembles that list over a **valid** step-2 proof, asserts the floor from that transaction's actual encoded length
  (15,182,744 at the measured 230,686 B proof [computed, Codex R6-5]; another valid proof's length moves it), checks
  `requireAuthorized` accepts it and lands it on the SCaaS testnet's profile (EIP-7825's 2^24 cap, its block gas limit)
  on a local Nethermind node, which enforces the cap where forge and anvil skip it by default, with the ML-DSA
  precompile (the 16-slot verifier registers there: its eight-signer registration worst is at most 8 × 400,000 +
  8 × 45,000 + 3,500 = 3,563,500 against the 12,000,000 budget [computed]); on the **software profile** (the Solidity
  `mldsa65` verifier, ≈ 5.81 M, CTR-UA-23) that verifier is **refused at registration**, pinned: its eight weight-1
  EOAs make the registry's largest signer count eight, so registration charges the eight largest member caps,
  8 × 5,950,000 + 8 × 45,000 + 3,500 = 47,963,500 before the forwarding hold, over the 12,000,000 budget
  (`UAKeyData`, `UARegistryRegLib._membersWorst`; caps `DeployBase.sol`) [computed, Codex R7-2]; the software landing
  instead uses a registrable versioned verifier of seven EOAs and one cached `mldsa65`, all required (weight 1 each,
  threshold 8; registration worst at most 9,201,595 with the forwarding hold [computed]), whose verdict carries the same
  encoded signing list (seven EOA signatures, then one `mldsa65`) over a valid proof; in both landings the floor stays
  asserted exactly from the transaction's encoded length, the **standard side** (intrinsic gas, its own standard
  calldata charge and the execution) is measured from the landed transaction on that profile and recorded together
  with **which side binds**, with no ordering of the two required (on the software profile the cited model already
  puts the standard side above the floor: 3,806,936 + 5,653,468 + 100,000 + 5,811,372 = 15,371,776 against
  15,182,744, before the seven EOA checks [estimate, Codex R8-3]), and the transaction is required to land with
  `max(floor, standard) ≤ 2^24` and `regular + state ≤` that profile's block gas limit (EIP-8037, ARCH-POS-33)
  (Codex R6-5, R7-2, R8-3); and an additional
  signature after the threshold (eight EOAs then one `mldsa65`; one `mldsa65` then an EOA) refused by it; the
  cap-crossing verifier refused before step 1 with zero sends, and the same members with the heavy one at slot 0
  admitted as its positive control; a flat 16-of-16 EOA verdict on the measured 230,686 B proof priced by its ABI (not
  `_authBytes`), its floor asserted at 15,123,352 (16,073,624 by the budget, both below 2^24) and landing; a
  `webauthn-p256` member's part at its committed bound used, and one at the next canonical
  encoded length above it (32 B longer) dropped before assembly with no broadcast; a member with no committed bound
  admitted only through a quorum without it; transport, each on one mailbox asked first in JSON, then in ABI (VS-7):
  an `msig` member at a 32,416 B committed bound counted with its requests in JSON (framed `part` 65,514 B), at the
  next canonical length (32,448 B, 32 B longer) not counted in JSON (65,578 B) and counted in ABI (its requests sent in
  ABI); a **single-key** `webauthn-p256` verifier sized as its `verdict` with its full `UASig` (the 96-byte `keyData`;
  each fixture verdict accepted by `requireAuthorized`), at a 32,320 B bound not counted in JSON (65,537 B, one byte
  over, though its `part`-shaped size would fit) and selected in ABI (33,508 B), the deposit admitted with its requests
  in ABI, and at 32,288 B counted in JSON (65,473 B) (Codex R7-1); and a 65,536 B bound counted in neither encoding as a
  member (admitted only through a quorum without it, else refused before step 1 with zero sends) nor as a single-key
  verifier (66,724 B framed in ABI; refused before step 1 with zero sends). The ragequits, which are exits rather
  than continuations, are priced with the depositor's key class and the quorum when chosen. Routes known unfit
  [estimate, ≈ 0.21 M per `mldsa65` verdict signature at the floor; the build prices the budget and the shape as
  above]: at `n2560-kmax16384` step B on an opening `OFFCHAIN` token is ≈ 16.47 M with one `mldsa65` verdict
  signature, ≈ 16.68 M with two and ≈ 16.89 M with three (over), so such a token's hidden withdraw is refused there
  from three signatures (a public withdraw instead: the owner's Q7 restriction); the link there is ≈ 16.05 M plus
  ≈ 0.21 M per signature (≈ 16.68 M at three, over from four); at the design set step B on an opening token is
  ≈ 14.48 M plus 0.21 M per signature (over from eleven) and the link ≈ 14.3 M (over from twelve); these rows use
  measured proofs and move to the generated bounds in the build. A verifier change after the first spend
  (`pqzSetVerifier` raising the quorum) can push a committed step 2, step B or link over: **§18 Q9 = (a), a stated
  limit**: the obligation stays in state and waits until the issuer sets a quorum that fits (PQP-28, PQP-94).
- **First inserts** (Codex ALL-23): a tree's first insert creates its frontier, 32 levels of two slots, ≈ 6.27 M of state
  gas [computed, 64 × 97,920] beyond the steady rows (which create only the leaf and, for the first 30 inserts, a
  root-ring entry); so the first note-tree insert (the first step 2, public deposit or withdraw change) is ≈ 6.7 M of
  state, the first association insert where `poolAssocStep() = 1` adds ≈ 6.3 M to the first step 1 (≈ 28 M of state),
  and where 2 a write creates every node of its path not yet written, up to 33 (66 slots, ≈ 6.46 M [computed,
  66 × 97,920]) **at any insert, not only the first** (Codex RR-16: completions land in any order, so a step 2 into an
  untouched subtree of a non-empty tree allocates its path below the existing root). The SDK's inclusion check
  (regular + state against the block, ARCH-POS-33) budgets that full path for every stored-node insert, and the
  frontier figures when the view shows an empty tree (controller call 43); nothing is pre-initialised at creation,
  whose own ≈ 28 M (the sink key) must fit first.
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
  on `OFFCHAIN`, the verifier UA (T27). The one-block preimage figures assume a secret drawn from the whole 8-word
  domain; a wallet's `nk`, `ρ` and pads come from `poolSeed` through HKDF-SHA256 (PQP-90), so recovering them end to end
  is a search over the seed, at most ≈ 2^256 classical and ≈ 2^128 quantum (Grover), each candidate checkable against
  a public address or nullifier, and lower for a seed of less entropy (Codex ALL-24; hash note §3.3).
- **Conservation:** `amount + fee + v′ = v` (step A: `w + fee + feeB + v′ = v`; with the link `feeL` beside them) per
  spend, its carry ranging over the number of addends (§7.3, Codex ALL-19), nullifiers once (a withdraw and a ragequit
  share one set), so the pool cannot pay out more than was deposited unless a proof is forged; `_poolMove` reverts on an
  insufficient `SHIELD_POOL` balance as a backstop; the ledger of PQP-9 (pending credits and committed, unpaid payouts
  counted) is checked after every receipt in the tests.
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
  decrypts is a proven one in state, and on an `OFFCHAIN` token one the reader has itself shown well formed before its
  key touches it: an opening checked by re-encryption (hidden payouts; the sink credit by the auditor and the payee,
  PQP-20) or, for the link ciphertext, which has no opening, an op-14 proof the auditor's tool verified itself (PQP-36,
  Codex ALL-3); the KEM delivery records and creator memos are IND-CCA hybrid KEM / AEAD
  ciphertexts, outside ARCH-POS-13 (its Change of 2026-11-13); a wallet drops a bad record silently and its later
  actions depend only on its own notes. On an `OFFCHAIN` opening token the holder check applies to pool payouts (PQP-64).
- **Replay:** step 2 consumes its credit; withdraws, step B and ragequits consume a nullifier or a step-A record; the
  public deposit, step 1 and `mtxPoolPostAspRoot` consume a UA nonce or `sendCounter`; `chainUid`, `token` and
  `validUntilBlock` are in every struct and `ctx`.
- **Relayers** can refuse or delay, never redirect: `ctx` binds recipient, amount, relayer, fee, fee recipient, salt,
  delivery and `linkCommit`; a bound `relayer` is the only sender (PQP-26); step 2's leaf is a function of state
  (PQP-21); the link transaction's ciphertext is bound by `linkHash` in its own `ctx` and proven against the
  withdraw's `linkCommit` (PQP-29).
- **A full tree** (Codex ALL-9): step 1 reserves its leaf, so a funded credit always completes; once the tree is full
  every note still exits in full by a terminal withdraw (PQP-7), and the SDK never changes an approved payment on
  `TreeFull` (PQP-93).
- **Liveness:** the 30-root window counts pool operations; 30 inserts expire every proof in flight; the SDK proves at the
  newest root and re-proves. A zero-amount, zero-fee withdraw is not refused and reinserts a change, so one note serves
  for ever: 30 of them, ≈ 30 × 12.05 M ≈ 360 M regular gas [computed from §10], expire every proof in flight, and each
  exclusion does the same for association proofs at ≈ 9.2 M; honest load alone has the same effect above 30 inserts per
  (prove + queue + inclusion) time (review E-15, informational; a relayer orders its queued withdraws before its own newer
  inserts, PQP-94).

Accepted risks (owner): T27 for `OFFCHAIN` pools; `FORCE` outside the pool; the `LINEAGE` stealth-deposit limit; the
`CREATOR` creator sees its payee's spends and can take back a note of its line while it is in the pool (PQP-33); a lost
seed loses a pending step-1 credit for good; a token without `FREEZE` has no exclusion, one without `PAUSE` a delayable
one (PQP-71); an issuer that neither allows nor freezes a denied receiver holds its deferred payout (ruling 16); an
unreadable delivery record is repaired off chain only, the replacement outside seed-only recovery (PQP-39); on
`OFFCHAIN` an issuer that raises the verifier quorum while a step 2, step B or link is pending makes a continuation
that no longer fits 2^24 wait, in state, until it sets a quorum that fits (§18 Q9 = (a); PQP-28, PQP-94).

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
record to itself at ≈ 2.9 M state gas to hide it, an option, not a rule). A `CREATOR` pass of a hidden-deposit line on
an opening token tells its payee the line's deposit number and, through the sealed `seedLeg`, its step-1 amount (PQP-20,
Codex RR-3). Without the link the auditor still reads every
deposit and payout amount with its endpoint, so unique amounts link for it.

## 14. SDK, node and wallet (SPECIFIED)

<a id="PQP-90"></a>**PQP-90 — Seed derivations** (`ua-rs`, the one signer; `clientkeys` for the vectors). `poolSeed =
HKDF-SHA256(BIP-39 seed, salt "scaas.ua.pq.v1", info "scaas.pqz-pool.v1" ‖ u32(account) ‖ u32(i))`, derived in the key
worker only, its own branch (never a signing, PQZ, KEM or Zether key). Field elements from it by `HKDF-Expand` to
8-byte words masked to the set's `LOG2Q` bits, accepted below `q`: `nk_k` (`"SCAAS-PQZ-POOL-NK-V1" ‖ u32(k)`; `k = 0`
self-deposits, `k ≥ 1` receiving addresses, gap limit 20); a deposit's `ρ` (`"…-RHO-V1" ‖ chainUid ‖ token ‖ salt`, the
16-byte salt fresh per deposit and stored in the record); an own change's `ρ′` (`"…-CHANGE-V1" ‖ chainUid ‖ token ‖
nf ‖ salt`); a withdraw's `ρ_w` (`"…-RHOW-V1" ‖ chainUid ‖ token ‖ nf ‖ salt`), its payout parent seed `seed_out` (PQP-64; the leg seed derived from it), the
link's `ρ_l` and its group's seed (PQP-36; the latter with the auditor key's hash) and `wMemo`'s pad (PQP-28), each over `nf ‖ salt` with the withdraw's fresh salt (review
F-1); the creator memo key `HKDF(poolSeed, "SCAAS-PQZ-POOL-CREATOR-MEMO-V1" ‖ chainUid ‖ token ‖ id)` with `id` the
deposit's salt (a deposit) or the spent note's `nf ‖ salt` with the withdraw's fresh salt (a passed change: a rebuilt
withdraw with another `a′` never reuses the single-use key; review F-4, Fable re-review R-7). **One custody seed
for the address and the KEM key** (Codex RR-11; the Zether pool's ZAP-53 rule taken over, no PQZ cryptography
changed): a payment request names its recipient UA, the payment KEM version and `a_k`; its builder derives the
`pqz-pool` payment KEM seed for that UA and version (PQP-80's path) from **the same BIP-39 seed** whose `poolSeed`
derives `a_k`, rebuilds the KEM public key and issues the request only when its `keccak256` equals the registered
`kemPkHash` for `(ua, 2, version)`. So for a group UA only the member whose seed made that KEM version issues its
requests, and the member that opens a delivery also rebuilds its leaf and holds `nk_k`. **The same-seed check covers
`a_k` and the family-2 KEM key only** (Codex R4-3), and it is all a **note-only request** needs (Codex R5-6): a request
that offers only a pool note (a deposit or a pass for that owner, delivered through the family-2 KEM and `a_k`) carries
no payout-key bundle, so any registered UA that may publish a family-2 payment KEM key issues it (the shared
eligibility of ZAP-54's record, the Zether pool spec: a `secp256k1` UA included, which can hold no PQZ account key,
CTR-PQZ-12, accounts.md's PQZ-holder rule); the payer refuses to use a note-only request for a hidden PQZ-account
payout (a merged hidden withdraw or a step A naming it) before the first spend, with zero sends.
**A request offering a hidden PQZ-account payout** carries the bundle, and the checks below apply to it alone:
the request's **payout-key bundle** (PQP-92) is public and never
rebuilt from the issuer's seed, since an `msig` operator draws each PQZ key version fresh and keeps it in its vault
(CLI-SGN-49, CLI-SGN-50), so the issuing member's mnemonic need not reproduce the group's registered payout key. The
issuing wallet takes the bundle from **its own UA's current canonical record** at the token's scope (a read keyed by
its own UA, PQP-92) or from a copy it verified against that record, and issues such a request only when the bundle
matches the record: its version is the current one, `pqzKeyHash` equal, and on an opening scope `openKemHash` equal, so an opening
key other than the registered one (which the contract would accept by length, CTR-PQZ-40) is never issued. A group's cosigners approve a
group deposit or a group KEM version only with the building member's custody attestation (ZAP-53's, under
`PURPOSE_PQZ_POOL` with this pool's record digests), shown with who can spend (that member, by `nk`; for a group
deposit **for another owner**, the payee, by its own `nk`, Codex R2-4) and who can recover or ragequit (the group by its
threshold; that member's wallet alone holds the openings; under `LINEAGE` a deposit for another owner shows **no
ragequit**, PQP-32's limit, and under `CREATOR` the depositor's ragequit of the line).

<a id="PQP-91"></a>**PQP-91 — The hidden deposit as one operation.** The SDK prices step 2 first (§10's continuations at
the verifier's maximum proof length, Codex R2-1, R3-1: a step 2 that would not fit refuses the operation with zero
sends, and the wallet has shown the token's deposit availability before funding), then sends step 1, waits for its
receipt, reads `depositNo` from `poolDepositAt(ua, i)`, proves step 2, records its `proofHash` with the statement
(PQP-94's handoff check) and sends it (itself or through any relayer; step 2 is unsigned); a failure of step 2 is retried with no deadline (on `OFFCHAIN` a quorum raised over the cap after
step 1 is waited out without broadcasts, §18 Q9 = (a), PQP-94; an expired verdict is renewed over the same proof,
which is re-proved only when the step-2 struct expired or a proof-bound input changed, Codex R3-8; the renewal's
request is the depositor's signer's, on the wallet side, PQP-63, so a step 2 waits for it as `POOL_REQUEST_AUTH` and
the depositor's wallet, on its next session, takes the retained request inputs from the job's submitter, checks them,
signs a fresh request over the same proof and returns it to that submitter, which attaches it to the waiting job,
PQP-94's submitter handoff, a proof it has no record of verified locally first; a fresh install recovers the credit from the seed and state but cannot rebuild the old
proof's hash, and without a submitter holding the job proves step 2 afresh; Codex R4-7, R5-3, R5-4, R6-1, R7-3). **Recovery from
the seed and state alone** (ruling 2; review A-18), by
PQP-92's reads only (ordered whole pages and reads keyed by the wallet's own UA, Codex ALL-7): for each own deposit
(`poolDepositAt(ua, i)`, keyed by its own UA; its record from the `poolDeposits` pages) still `status = 1`, take its `sendCounter`, key version and salt,
re-derive `(r, e1, e2)` from `seed_enc` (CTR-PQZ-19, CTR-PQZ-23; on an opening token from its `seed_leg`), recover the
digits from `v_t − pk_poolᵀ r − e2 = Δ·d` (no decryption: the sink has no secret), **re-encrypt and compare with the
stored `(u, v_t)` byte for byte** (so a lying node cannot feed it another credit; review F-11), re-derive `ρ` from the
record's salt, `a` from `nk_0` or, for a deposit for another owner, from the creator memo of the deposit's delivery
record, check `C_11(C_7(a, ρ), β)` against the record's `commitment`, and send step 2. A test stops between the steps
and completes from a fresh install with the seed alone, **for a self-deposit and for a deposit to another owner** (review
F-4). **Note recovery** (Codex ALL-8): the starting points are every own deposit (`ρ` and `v` rebuilt: hidden from the
credit, public the denomination; the leaf checked in the leaf pages) **and every received note**, the authenticated
deliveries of PQP-92's scan, **spent or not**. Each note's line is followed locally: its `nf` (the mode's nullifier at
its leaf index) is matched in the `poolSpends` pages; a terminal spend (`kind` bit 7) or a ragequit ends the line;
otherwise the change leaf is `leaves[changeIndex]` with `v′ = v − w − fee − feeB − feeL` (`w` from the record, a hidden
payout's `w` from its blob by its re-derived randomness, or from `wMemo` in the two-step form; every fee the spend
carried) and the mode's change rule: `LINEAGE`, and a `CREATOR` change kept, owner `a`, `ρ′` from the spender's own
`poolSeed` over `nf ‖ salt` (PQP-90; the payee of a received note is that spender); a `CREATOR` note with `β = 1`, or a
change passed, `ρ′ = H_8(ρ)`, the passed change's owner `a′` from its creator memo (the creator's view). **Two
traversals** (Codex RR-10): the **spender's** wallet (it holds `nk` and its own `poolSeed`) takes `w` as above, a
hidden payout's from its blob by PQP-64's seed over the keys at the blob's recorded versions; the **creator's**
wallet, for a `CREATOR` line whose later spends are another owner's (a passed note and its successors, `β = 1`), uses
only what it holds: for each note of the line with secret `ρ_i` (`ρ_(i+1) = H_8(ρ_i)`), its nullifier `H_2(ρ_i)`
at its index, the spend's record gives `vMemo` and `salt`, the change value is `vMemo − (pad_0, pad_1)` with the pad
from `C_9(ρ_(i+1), nf; π + salt)` (PQP-33), and the change leaf `leaves[changeIndex]` is checked by rebuilding it with
the line's owner `a′` (its creator memo) and
`β = 1`; it never needs the spender's `w`, fees or seed. A line also ends at a zero change, but the spending wallet
keeps every unfinished obligation of a spend, zero change or not: a step A whose step B has not landed (`w` from
`wMemo`), a withdraw or step A whose link has not landed (its link proof rebuilt from `ρ_l`'s derivation, PQP-36),
each **re-proved and re-sent by the spending wallet only** (it alone holds their derivations) until it lands; the
creator's wallet shows them as the payee's pending spends. The recovery test (§15) restores an ordinary payee as well as
the depositor: a received note of 10, a withdraw of 3, the change of 7 found after a reinstall; and under `CREATOR`
fresh restores of both the creator's and the payee's wallets after the payee's hidden partial spend of a passed note,
the creator finding the change from `vMemo`, the payee re-proving its pending step B (RR-10).

<a id="PQP-92"></a>**PQP-92 — Delivery and scanning.** A payment request (off chain) carries ZAP-54's `(recipient UA,
family 2, payment KEM version, kemPkHash)` and the pool's own fields `(chainUid, token, k, a_k)` (and, only on a
request offering a hidden PQZ-account payout, the payout-key bundle below; PQP-90, Codex R5-6), `a_k` derived for that
token's hash instance (its set and `hashMatrix`, read from `poolConfig()`; Codex ALL-1: the two matrices give one `nk`
two different addresses, both canonical, so a note paid under the other instance fails the payee's leaf rebuild and,
a `LINEAGE` deposit for another owner having no ragequit, is lost); the payer's wallet shows both and refuses, before
step 1 or a public debit, a request whose `chainUid` or token is not the one it pays (the Zether pool's ZAP-55 rule); it
reads the key under ARCH-POS-15, refuses one whose `keccak256` is not `kemPkHash`, and encapsulates (PQP-81). **Reads** (review E-6, A-22): delivery records, leaves, roots,
deposit and nullifier records feed a decapsulation, an acceptance or a recovery, so they follow
[ARCH-POS-15](../../decisions.md#ARCH-POS-15)'s rule for reads that feed a decryption (named or default nodes, or
discovered nodes only under the majority option with at least three); leaves are downloaded in whole pages in order from
the wallet's last position (never the pages around its own index), the root recomputed and accepted only against a root
of `poolRoots()` read that way; one node per path build, failover between builds, never mixing pages of two nodes.
**Privacy** (Codex ALL-7; the Zether pool's ZAP-56 rule taken over): a node sees every read, and majority agreement
gives integrity, not query privacy; so a wallet's and the auditor's pool reads are whole ordered pages from position 0
or the reader's last position (`poolLeaves`, `poolDeliveries`, `poolDeposits`, `poolSpends`, the root rings) plus reads
keyed by the reader's own UA (`poolDepositCount(ua)`, `poolDepositAt(ua, i)`, its PQZ account and its own PQZ key
records at the scopes of the tokens it uses, its payment KEM versions), which name only what the node already sees the
reader to be; never a read keyed by a nullifier, deposit
number, label, leaf or change index of its own notes (`poolNullifier`, `poolDeposit`, `poolStepA`, `poolLink`), never a
page chosen around its own position; matching is local. **The bytes behind the pages too** (Codex RR-7): a reader
fetches the bytes of **every** pointer of every page it scans (a step-1 credit's op blob, a hidden payout's blob, a
link ciphertext, a delivery record), in position order, whether or not it matches, never only the blobs of its own
matches, and caches each pointer's bytes (Codex R2-9; the cache rule below). **Which keys** (Codex R2-5, R3-4, R4-4):
not only the version but the UA is chosen by the pages, never by a match: for every page it scans, the reader fetches
the whole PQZ key-version list of **every UA the page names publicly as a hidden-payout recipient** (a ragequit's
depositor included), and of every auditor epoch's UA, and the key bytes of every `(ua, version)` those blobs record,
in position order on the same schedule as the page, matched or not; and, for every **pending** obligation the pages
show (a step-A record not consumed, a link record not landed), the **current** key record of the recipient it names
and of its epoch auditor at the token's scope (the version list, then the current version's key bytes and, on an
opening scope, its opening KEM key), at every incremental read while the obligation pends, matched or not, so a
restored spender re-proves a step B or a link after a rotation with no read keyed by its own match; and, at every
incremental read, the **current** key record of the token's **active auditor** at the token's scope (its version
list, the current version's key bytes and, on an opening scope, its opening KEM key), whether or not a blob or an
obligation names that version yet, so a build after an auditor rotation needs no build-time read (Codex R4-4); so the
key reads are a function of the pages and the token's configuration alone, and two wallets with different matches
over the same pages make the same reads. **A destination** (every proposed recipient of a hidden payout, **whether or
not** the scanned history names it: a recipient paid at version 1 may have rotated to version 2 with nothing pending,
Codex R4-4) is never looked up during a build: its payment request carries a **payout-key bundle** (Codex R3-4): the
key class and scope the token reads (`registry`, [CTR-UA-42](../../contracts/accounts.md#CTR-UA-42), on a `PRECOMPILE`
token; the `offchain-shared` or `offchain-token` scope of [CTR-UA-43](../../contracts/accounts.md#CTR-UA-43) on an
`OFFCHAIN` one), the record's `version`, the key bytes `pqzKey` and, on an opening scope, the opening KEM key `openKem`,
with the hashes exactly as the registry and `clientkeys` compute them (Codex R4-2): `pqzKeyHash =
keyHashOf(0x0142, pqzKey)` (`pqzKeyHashOf`: the `pqz-mlwe` group tag before the key, the registered hash of
CTR-UA-16, CTR-UA-42 and CTR-UA-43; never `keccak256(pqzKey)`), and `openKemHash = keccak256(openKem)` over the
canonical 1,601-byte key (`0x01 ‖ ek ‖ x25519`, CTR-UA-43) when the scoped record carries one, **zero** when it does
not (an `offchain-token` scope with the opening off; never the hash of empty bytes); a `registry` bundle (CTR-UA-42)
has no opening field, since that record signs none. The recipient's wallet issues its current version only, taken
from its own UA's current record and matched to it (PQP-90; never rebuilt from its seed, Codex R4-3); the payer checks
the chain word, the token and the scope against the token it pays, the key length against the set and both hashes
against the bytes, requires a bundle for a `(ua, version)` whose key it already holds from the pages to equal that
key, and builds with them: no read keyed by the destination until the job's submission, when the recipient becomes
public in `ctx` anyway; a cancelled build reads nothing keyed by it. The bundle's integrity is the request's (whoever
can change it can change the recipient UA it names); the chain binds it at landing: the statement takes the
recipient's current key at the scope from state (a stale or wrong `pqzKey` fails it, `StaleKeyVersion` on step B), the
`OFFCHAIN` verifier checks the key on its scoped record (PQP-62), and a wrong `openKem` under the right key would make
only the recipient's own opening unreadable (CTR-PQZ-40's contract checks lengths only), which the issuance match of
PQP-90 excludes for an honest issuer.
**A stale bundle** (the recipient rotated after issuing) costs nothing on the merged form (the node's simulation
refuses; nothing is spent), but on the **two-step** form step A spends the nullifier and commits the recipient before
step B reads its key, so it leaves a **recoverable pending payout**: the step-A record stays with no deadline, and the
spending wallet re-proves step B at the recipient's current version, which the pending-obligation reads above supply
(PQP-28's rotation path), never lost. **The cache** (Codex R3-5): every cached pointer's bytes and every cached key
record is an observation at a block, keyed by the chain and, for a key, by `(registry, scope, ua, version)` (one
`(ua, version)` names different keys at different scopes and registry generations), and carries the canonical
checkpoint it was learned under; when a checkpoint is discarded as no longer canonical (below), every entry learned
after the checkpoint the reader resumes from is dropped and fetched again on the replay (SSTORE2 writes by `CREATE`,
so a replacement branch can put other bytes at the same pointer, and a key version first published on an orphaned
branch can be another key on the canonical one); entries learned at or below a canonical checkpoint are kept, so a
reread of a canonical page fetches none of them again. A wallet never
calls a statement view (PQP-61) with its own note values (the SDK builds statements locally with the Rust builder;
the views serve relayers, verifiers and tests). Cost [estimate]: ≈ 14–19 KB per hidden deposit or hidden payout blob
without openings (§10's state figures at ≈ 1,530 gas per byte) and **≈ 30 KB on an opening token** (the design set's
op-1 blob with the auditor is 30,165 B [cited, `pq-zero-knowledge.md` CTR-PQZ-40's stored sizes]), so a first scan of
10^5 such entries reads ≈ 1.4–1.9 GB, or ≈ 3.0 GB on an opening token, plus ≈ 18 KB per distinct `(ua, version)` key
(the design set's `PK` bytes), then incremental. Building an entry reads nothing keyed either (a ragequit takes its
record and leaf from the pages it holds). **Checkpoints** (Codex ALL-12): a reader's checkpoint (its last position
per list) is bound to the block it was read at (number and hash) and to `assocEpoch` (under `NAMED_ASP`, `aspSeq`);
every incremental read runs at one block. The lists are append-only except fields that change in place behind a
cursor: a step 2 shows as its leaf in the leaf pages (the wallet computes the leaf of a pending deposit it opened), a
link or a step B as a new spend log entry (events 4, 5), an exclusion as a new `assocEpoch`, on which the reader rereads
the `poolDeposits` pages from 0 at one block, accepts them only when the association tree they give equals that
block's association root, and reclassifies every note it holds; and where `poolAssocStep() = 2` a step 2 inserts its
association leaf at its old `depositNo`, behind any cursor, with neither `assocEpoch` nor `depositCount` moving (Codex
RR-8), so the reader also follows the **completion log** (PQP-9, `poolCompletions` from its last position; Codex
R2-9): each entry names the `depositNo` whose step 2 landed, and the reader inserts `H_5(H_6(π; depositNo))` there
unless the record is `excluded`, so every reader advances by the same append-only list and never rereads from an old
pending position; at every incremental read it then compares the association tree it holds with that block's
association root, and a difference (a node that served inconsistent pages) discards the read and fails over to
another node, one full reread from 0 at one block as the last resort (controller call 39); a checkpoint whose
block is no longer canonical is
discarded and the reader resumes from its last canonical one, so a delivery reorganised to a reused position is read
again. An excluded note stays in the wallet with its exit, its depositor's ragequit where one exists, never silently
dropped. **Per record** from the last position: decapsulate with each own `pqz-pool` payment KEM version (every version of
`paymentKemVersions(ua, 2, …)`, PQP-80) and open under the record's anchor (PQP-81); take `(v, β, ρ, k, depositNo)` (the
record's `depositNo` for a deposit, the sealed one for a pass), rebuild the leaf with `a_k` and accept only
if it equals `leaves[leafIndex]`; a note whose nullifier is in the spend pages is followed to its change (PQP-91), never
shown at its old value. On an opening token a hidden deposit's record also passes **the payee's sink check** (Codex
ALL-5, RR-2, PQP-20): with the sealed `seedLeg` the wallet re-encrypts the step-1 credit's sink leg (`u`, `v_t` under
`pk_pool`) to the sealed `v`'s digits and compares byte for byte, and, exactly when the step-1 blob carries the auditor
leg, `v_a` under the auditor key at the recorded version and `O_a` (CTR-PQZ-40's deterministic opening); a `CREATOR`
pass of a hidden-deposit line runs the same check on the label's step-1 credit with the digits recovered from `v_t`
(Codex RR-3); a record that fails is dropped as any bad record. **A record of a
hidden deposit still `status = 1`** (Fable re-review R-6) precedes its leaf: the wallet checks `C_11(C_7(a_k, ρ), β)`
against the deposit record's `commitment` (from the deposit pages) at once, keeps the opened record with the deposit
number, and watches the leaf pages for the leaf it computes, then checks it as above (an incremental scan never drops a
pending deposit's record); **before showing** the note, check its deposit record in the pages it holds: not
`excluded` and, under `CHAIN_DERIVED` its label in the current association root, under `NAMED_ASP` PQP-38's
spendability, and show that the note's exit depends on that label (review E-12 (a)); a note that fails only this
label check is kept apart, not shown as money, with its exit (Codex ALL-12); a record that does not open or match
is dropped silently (≈ one hybrid decapsulation per record and version; 10^6 records ≈ 30–60 s of one core, then incremental
[estimate, research note §7.3]). The payer's SDK checks after landing that the record opens to the request's key (it
encapsulated itself) and **shows** a record the recipient reports unopenable; the resend is off chain, to the
request's custody version only, never the UA's latest version as such (ruling 8, PQP-39: no on-chain repair; Codex
R2-4, R3-3). **Importing a replacement opening** (the Zether pool's ZAP-54 rule taken over): the opening is
off-chain input, so the payee's wallet accepts it only against its locally scanned canonical pages: it rebuilds the
leaf with `a_k` of the sealed `k` and the UA and KEM version the request was issued under, requires it to equal
`leaves[leafIndex]` of this pool at the position named (for a hidden deposit still in the sink, first `C_11(C_7(a_k,
ρ), β)` against the deposit record's `commitment`, then the leaf once step 2 lands), runs the payee's sink check above
on an opening token, follows the note's spend status in the `poolSpends` pages (a spent note is followed to its change,
never shown at its old value), and merges by `(pool, leafIndex)` with what the scan and the vault already hold, before
any balance is shown; it keeps the opening in the device vault, outside seed-only recovery (a stated limit). Failures
stay local: dropped, no read keyed by the note, nothing sent back.

<a id="PQP-93"></a>**PQP-93 — Wallet.** Shows what each step reveals (§13) before signing; never sends a withdraw from the
user's own account (a relayer, any open node); on an `OFFCHAIN` token binds a relayer in every withdraw (its
`poolNoteOut` request is signed by the relayer, so the recipient need not link itself early; review E-14); uses the
newest root and one fee schedule; sets `β = 1` on a `CREATOR` deposit for another owner and writes the creator memo of
every delivery; **never changes an approved payment on `TreeFull`** (Codex ALL-9, the Zether pool's ZAP-69 rule): it confirms a full
tree from canonical state (`nextIndex + reservedLeaves = 2^32`, read under ARCH-POS-15), re-proves as terminal without
asking only an already-approved zero-change exit with identical terms whose approval showed that it lands as terminal
and marks the note exhausted, and returns `TreeFull` to the caller for every other spend (a full exit then needs a new
approval showing the payout `v − fee` and the output that vanishes); **shows a received `CREATOR` note as revocable** by
its label's depositor (named, from the deposit record)
until it has left the pool, never as settled money (review E-4); holds unrequested notes (a delivery to an address it
gave no request for) apart and never sweeps them with others, so a duster cannot link its payee's spends (review E-12
(b)); **computes the nullifier of every received note and does not show as money a note whose nullifier equals that of
any own note, spent or not** (only one of them can ever be spent; it keeps such a note apart and says why; review E-12
(c), restored in this form after Fable's re-review R-2, which showed the index alone did not make nullifiers unique);
keeps pool notes in the device vault.

<a id="PQP-94"></a>**PQP-94 — Node** (its own round): `typed.rs` rows and `guard.rs` per-kind rules for every pool entry,
equal to the contract's `mtxSelectors` both ways (no `mtxPoolDeliver` row: PQP-39); the withdraw jobs, step 2, step B
and the link carry no signer:
the node builds their bytes from named fields, refuses hex forms (`HEX_ARGS_REFUSED`), bounds every decode by length and
depth; it simulates every pool job and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` /
`UnknownAspRoot`); never reports `dead` while the transaction may land; lane caps and quotes apply the regular and
total limits (ARCH-POS-33). **Unsigned jobs** (review E-7, as ZAP-57): the node sends a withdraw, step A, the link or step B only
when the job pays this node at or above its quote (`relayer` its lane key and `fee` / `feeL` / `feeB` to its fee
recipient; on a link token the withdraw and step A pay nothing until the link lands, PQP-26, so the node takes them only
together with their link job, which the withdrawer proves at once); step 2 pays no fee, so a node sends it only for a
requester it serves (its own quote and rate limit, or the depositor's own submission). **Dependent jobs** (Codex RR-5;
controller call 38): a link depends on its withdraw or step A, a step B on its step A and, with the link, on the link.
The node **accepts** a dependent job together with its parent and persists the pair (it survives a restart), but runs
the child's simulation, its `OFFCHAIN` verdict fetch (at a pinned block that contains the parent's record) and its
broadcast only **once its prerequisite records are canonical** (NODE-JOB-32: its exact records read at release, whatever the parent's job row or receipt says); until then the child is `waiting`, never `dead`; a parent that
fails releases nothing and the pair is reported failed. If the state at release no longer matches the
child's proof (an auditor key rotated or replaced, the recipient's key rotated), the child ends `dead` with
`POOL_REPROVE` on final evidence (NODE-JOB-31); the spending wallet re-proves it (PQP-91) and resubmits. **Before broadcasting a fee-deferred parent**
(a linked withdraw or linked step A, which pays this node only through its link; Codex R2-3, controller call 45) the
node verifies the supplied link proof locally (`pqz-offchain`'s op 14) against the statement the parent would create:
`π`, the parent's `linkCommit` from its named fields, the current key of the auditor of the epoch the parent will
record, the link's ciphertext and the link's `ctx`; on an `OFFCHAIN` token it then applies, at the same pinned block,
**the key checks the verifier will make** (PQP-62, CTR-PQZ-30; Codex R4-1) to every key the projected link names (the
auditor's at the token's scope): the record stores proof bytes that hash to its `pqzPopHash`, its `R_REG` proof
verifies under `PQZL_ID` over the scoped message (`pqz-offchain`; a record stored `CHECKED_NONE` is never taken as
checked), and no other UA or version holds its `pqzKeyHash`, every check of CTR-PQZ-30's list. **Its cache** (Codex
R5-2; the node spec's side, [§19](#PQP-95) D-N7): a cached result of the proof check is keyed by the chain and the **canonical registration evidence**, `(chain,
registry, scope, ua, version, pqzKeyHash, pqzPopHash)`, and carries the canonical checkpoint (block number and hash)
it was learned under; an entry learned on a checkpoint that is no longer canonical is dropped, PQP-92's cache rule
applied to the node (a replacement branch can register the same UA, scope, version and key with another signed
registration proof, stored `CHECKED_NONE`, and become current, `UARegistryAuxLib`). At the parent's pinned block the
node always reads afresh the auditor's **current version** at the scope, the record's `pqzKeyHash` and `pqzPopHash`, and
the key's **ownership** (no other UA or version holding it), and takes a cached proof result only when that evidence
equals its key; otherwise it checks the stored proof again. A valid op-14 proof under a key the verifier must
refuse would get no verdict, while the parent's op-9 statement names no auditor key and would pass, so the node would
pay for a parent whose fee-releasing child is already dead; it refuses the pair instead. Then it checks the child
**against the parent record the parent
would write** (Codex R3-2: a proof binds `validUntilBlock` through `ctx`, but verifying it does not evaluate the
deadline, so a valid proof can already be unusable): the link struct's `nullifier`, `chainUid` and `token` equal the
parent's; `linkHash` recomputed as `keccak256(abi.encode(link))` from the supplied ciphertext, whose lengths are
checked (`BadPayload()`'s rule); a **usable deadline**, the link's `validUntilBlock` at least the parent's
`validUntilBlock` plus the node's published release margin (the blocks it needs for the child's simulation, verdict
and inclusion), so the child is live wherever the parent lands; and the child's encoded transaction, with the
verdict shape of the token's current verifier priced as §10's, within [NODE-JOB-34](../../node/job-api.md#NODE-JOB-34)'s
gas fit (the chain profile's cap, 2^24 on the SCaaS testnet, the lane's and the block's limits);
then the link's binding to this node: its `relayer` this node's lane key and its `feeRecipient` this node's, `feeL`
and the parent's `fee` at or above its quote, the parent's `fee` recipient its own. Any failure refuses the pair with
zero parent sends. The canonical simulation, the `OFFCHAIN` verdict and the broadcast of the link stay after its
release as above (its pending `poolLink(nf)` read at a canonical block, NODE-JOB-32). Pins: an initially mismatched link with zero parent sends; a live parent with an otherwise
valid link already expired, and one expiring inside the margin, each with zero parent sends; on an `OFFCHAIN` token a
valid op-14 proof under an auditor registration the verifier must refuse (an `offchain-token` record stored
`CHECKED_NONE` whose `R_REG` proof fails), zero parent sends, with the same pair under a valid registration sent as the
positive control; a warm cache across a branch replacement in which the same auditor UA, scope, version and public key
carry a different registration proof (another `pqzPopHash`, stored `CHECKED_NONE`, failing `R_REG`): zero parent
sends, with the cache entry learned on the orphaned branch not used; a valid pair followed by an auditor rotation that ends the child `dead` with `POOL_REPROVE`. **A continuation
over the cap under the current quorum** (§18 Q9 = (a); Codex R2-10): the durable obligation is the record in state
(the step-1 credit, the step-A record, the link record), which has no deadline; a job is one attempt, bounded by its
struct's `validUntilBlock`, and may expire. Its verdict is not part of the proof: the verdict's `validUntil` and
`pqzVerifierEpoch` are the verifier's own, so an expired or old-epoch verdict over a still-valid statement and proof
is renewed, as a PQZ debit's verdict is ([NODE-JOB-22](../../node/job-api.md#NODE-JOB-22)'s deadline rule; Codex
R3-8). While the token's current verifier would put a step 2, a step B or a link over NODE-JOB-34's gas fit (2^24 on
the SCaaS testnet; §10's worst shape before a
verdict is fetched; the actual encoded bytes once one is held), the node neither requests a verdict nor broadcasts: it
keeps the job `waiting` with the reason named (`POOL_QUORUM_UNFIT`), rechecks the verifier configuration at each new
block it reads, and resumes when a fitting quorum is set. On resumption, and whenever a held verdict expired or its
epoch passed, it needs a fresh verdict from the current verifier over the same statement and proof, and so a fresh
**request authorization** of its class (PQP-63; Codex R4-7, R5-3): a step 1 or a ragequit renews with the job's own
`pqzAuth` / `poolAuth` while that is unexpired, as a debit does (PQP-102 (a)); a `poolNoteOut` job it takes renews with a
request its bound lane key signs (the context word's `relayer`, above; PQP-102's one request signature), with nobody
online; a **step 2** never renews on the node's own key: the node holds no subject key
([NODE-GEN-01](../../node/README.md#NODE-GEN-01)), so it keeps the job and its proof, persisted across restarts,
`waiting` with the reason `POOL_REQUEST_AUTH` (waiting for a fresh request authorization), neither `POOL_REPROVE`
nor `dead`, requests no verdict, and resumes when a fresh request signed by the depositor's signer, on the wallet side
(the depositor's wallet or SDK on its next session, PQP-91, or the wallet process of an operator that runs both), is
attached to the job by the job's submitter. The node and verifier-service behaviour below is what the pool requires of
those specs; they carry it normatively ([§19](#PQP-95), D-N1 … D-N8, D-V9 … D-V12). **Attaching a request
authorization** (Codex R5-4, R6-1, R6-2; a job-API addition the node spec carries, controller call 51; D-N1 … D-N3): `POST /v1/jobs/{uid}/request-auth` (scope `submit`, the job's
own namespace only, else `404` as `GET /v1/jobs/{uid}`), with named fields `verifier`, `pqzVerifierEpoch`,
`verdictValidUntil`, `expiresAt` and `requestSig` (a `UASig`). **Who calls it** (Codex R6-1): the job's submitter,
its namespace, as [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35) states (any server that holds one of that
namespace's `submit` credentials: a relayer, or the depositor's own backend);
an API key never reaches a wallet ([NODE-ADM-06](../../node/admin-auth.md#NODE-ADM-06)), so a wallet never calls the
job API and needs no `uid`. A submitter that lost the `uid` finds it by resending its retained original submission
(origin tuple and payload), which `NODE-JOB-04` answers with the job's snapshot. **The submitter handoff** (an SDK
interface between a step-2 submitter and the depositor's wallet, off the node, named fields): (1) on its next session
the wallet finds each own deposit still `status = 1` from state (PQP-91) and asks the submitters it uses (its
configured list) by the deposit's public identity `(chainUid, token, depositor, depositNo)`; (2) a submitter holding a
step-2 job of that deposit in `POOL_REQUEST_AUTH` answers with the **retained request inputs**: the step-2 struct and
proof from its original submission, the statement the node rebuilds from them with `statementHash` and `proofHash`, the
request's other fields (family, chain id, `chainUid`, registry, token, release, set, `setDigest`, `proofSystemId`,
the class and its entry), the token's current `verifier` and `pqzVerifierEpoch`, the signers to be asked with their
VS-4 limits from their descriptors, the `verdictValidUntil` of the last attachment it posted for the job, if any
(Codex R9-1 of the verifier-service spec), and the job's origin as an opaque handle; none of it is secret (struct, statement
and proof land on chain with step 2; the deposit record is public); (3) the wallet signs only when the struct names its
own deposit and the leaf it re-derives from its seed (PQP-91's recovery), the statement equals the one its own
statement builder rebuilds from that struct, both hashes recompute from the bytes (VS-2), the verifier and epoch
equal its own reads (ARCH-POS-15), and the **proof is known valid** for that statement (Codex R7-3): its `proofHash`
is one the wallet recorded when it proved (or verified) that statement, or, without such a record (a fresh install,
a proof it did not make), the wallet verifies the handed-over proof locally against its own rebuilt statement before
signing; a proof that fails gets zero request signatures and the wallet proves afresh (a verifier's refusal is never
the trigger: it is unsigned and advisory, PQP-100, D-V10, and a signed request would already have spent the depositor's
verifier quota, VS-18); it picks `expiresAt` and `verdictValidUntil`
by VS-4's rule within every listed signer's limits, reusing a handed `verdictValidUntil` still within them (parts the
node holds for that digest then count, PQP-105), leaves the transport and gas fit to the node's checks
(PQP-104), signs the `PqzVerifyRequest` (subject the depositor) under
`PURPOSE_PQZ_VERIFY_REQUEST`, and returns the five fields with the handle; (4) the submitter posts them. A wallet
whose state was kept and a **fresh install** proceed alike, but a fresh install, which recovers the pending credit from
the seed and state, cannot rebuild the old proof (fresh prover randomness, PQP-52), so the old `proofHash` and
`requestId` come only from the submitter's retained bytes; when no submitter answers, it proves step 2 afresh and
submits that as a new job (to any relayer or itself). The old job can no longer land once that completion consumes
the credit (a step 2 needs its credit unconsumed, below): its consumption read (the credit's `consumed`) classifies it
`consumed`, never `dead` (D-N6; [G6](../../node/README.md#NODE-GEN-06),
[NODE-LANE-09](../../node/submit-lanes.md#NODE-LANE-09); Codex R7-6), its submitter reconciles the deposit from the
matching `PoolDeposited` event, which the feed delivers only when final (NODE-GEN-08), so a completion reorged out
books nothing and leaves the credit pending for PQP-91's recovery, and `dead` comes only by G6's existing supersession
and expiry rule. The node accepts only when the job is `waiting` with `POOL_REQUEST_AUTH` and the request passes the verifier service's
carrier checks over the job's **retained** statement, proof and class, the deposit record's depositor as subject
(PQP-104, OPEN); its answers are [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35)'s
(a refusal `422` with the reason named, a check that cannot conclude `503`, the same attachment posted again), each
leaving the job as it was. The call is idempotent on `(uid,
payload_hash)` (`NODE-JOB-04`'s hash over the parsed fields): the same fields again return `200` with the current
snapshot and cause no second verdict dispatch; other fields while the accepted authorization is still **usable** are
`409 IDEMPOTENCY_MISMATCH`. Its usability and what ends it (the request's
expiry with no verdict held, a held verdict's expiry, a change of the token's verifier or epoch), with delivery, the
fetch of delayed results and what is kept, are the client's request lifetime (PQP-105, OPEN; D-V9, D-V11, D-V12); the
node's own rules are ([NODE-JOB-36](../../node/job-api.md#NODE-JOB-36), [NODE-STO-11](../../node/store.md#NODE-STO-11)):
when it stops being usable the job returns to `POOL_REQUEST_AUTH` with its proof retained and accepts new fields at
once (or waits as `POOL_QUORUM_UNFIT` first when the new quorum does not fit), except a step 2 still journaled
(`signed` / `broadcast`), which returns only at its nonce's settlement and answers an attachment meanwhile by the node's
table of answers by state ([NODE-JOB-30](../../node/job-api.md#pool-answers)). The node never
signs, edits or relaxes the request: the authorization is the depositor's, the node only checks and carries it.
It ends the job `dead` with `POOL_REPROVE` (a fresh `ctx` is needed) only when the pool struct's `validUntilBlock` has
passed or a proof-bound input changed (a key version the statement reads, a root that left its window, the parent
record): the job ends `dead` with `POOL_REPROVE`; the obligation stays in state and a new job completes it (owner
2026-11-30; [NODE-JOB-31](../../node/job-api.md#NODE-JOB-31)). Before every broadcast of a pool job the node checks each verdict part against its
member's committed bound before assembly, then the final encoded transaction, verdict included, against 2^24 and the
block (§10): a part over its bound is dropped and another member asked, and a transaction over the limits is not
broadcast (it requests another verdict or keeps waiting). The SDK does the same for its own submissions. Pins: a
quorum raised after step A, zero broadcasts and verdict requests while over the cap, completion after a fitting quorum
returns; the same with the verdict expired during the wait and the struct still live: a renewed verdict over the same
proof, no `POOL_REPROVE`; with the struct expired: `dead` with `POOL_REPROVE`; a relayed step 2 whose verdict expires with the
depositor offline, across a node restart: `waiting` with `POOL_REQUEST_AUTH`, the proof kept, no verdict request and
no `POOL_REPROVE`, then the restarted wallet, holding no `uid`, asking a **separate server-side submitter** (the
process holding the `submit` credential, itself restarted and recovering the `uid` by resending its original
submission), checking the handed inputs and signing a fresh depositor request over the same proof, and the submitter
posting it **through `POST /v1/jobs/{uid}/request-auth`** twice (one verdict request, the second call `200` with the
same snapshot), and completion; a fresh install completing the same job over the submitter's retained proof, which it
verifies locally first (no recorded `proofHash`); the same handoff with the proof changed in one place and its
`proofHash` correctly recomputed: zero request signatures, the wallet proving afresh (Codex R7-3); a fresh install with
no submitter answering proving afresh, a replacement completion first observed and then reorged out, then one that
becomes final: the old job `consumed` (never `dead`), the deposit reconciled from the final `PoolDeposited` only
(Codex R7-6); the wallet refusing a handoff whose struct names another deposit or leaf or whose statement its
builder does not rebuild; **request expiry before any verdict** (Codex R6-2): a request expiring at 12:02 with
`verdictValidUntil` 12:10, the verifier unavailable until 12:03: at 12:02 the job is `POOL_REQUEST_AUTH` again with
the proof kept, a replacement attached at 12:03 accepted, delivered twice with one verdict dispatch, and completed; a
verdict obtained at 12:01 used after 12:02, until 12:10, with no return to `POOL_REQUEST_AUTH`; **a delayed second
part** (Codex R7-5): a two-member quorum both signing the same verdict by 12:01 (`validUntil` 12:10), one part received
before the request expires at 12:02, the second available on the direct result endpoint at 12:03, the depositor
offline: no dispatch of the expired request after 12:02, the first part kept, the second fetched at 12:03, the verdict
assembled and the job completed with no new request signature; **a rotation before the first result** (Codex R7-4):
an attachment for verifier A at epoch 7 expiring at 12:10, the token switched to a fitting verifier B at epoch 8 at
12:01 with no result yet: `POOL_REQUEST_AUTH` at once, a replacement for B at epoch 8 accepted at 12:02 (no `409`),
a late A result discarded, completion; the same switch to a B whose quorum puts the step 2 over the cap:
`POOL_QUORUM_UNFIT`, no request, an attachment refused with `422`; `422` for a time not a
multiple of 60, `expiresAt` after `verdictValidUntil` or not in the future, and either beyond a signer's VS-4 limit;
negatives: a request signed by another UA, for another verifier or epoch, or over another
statement or proof refused with `422` and the job still waiting; the call from another namespace `404`; a `poolNoteOut`
renewal signed by the node's own lane key with nobody online; a step 1 renewed with its unexpired `pqzAuth`, no new
request signature.
**Admission and deduplication are per
operation** (Codex ALL-10: a link and a step B
continue a nullifier that is already spent): a first spend (withdraw, merged, step A, ragequit) needs its nullifier
unspent and not pending in the node's lanes (so a `CREATOR` withdraw raced by its creator's ragequit is dropped, review
E-4); a link, when released, needs its link record present and not landed, and no other link of that nullifier
pending; a step B, when released, needs its step-A record unconsumed, no other step B of it pending, and, with the
link, the link landed; a step 2 needs its credit unconsumed; a retry after each receipt is re-admitted by the same rule;
it keeps a per-source budget for simulations of unsigned
jobs (a junk proof costs a full verify to simulate); it orders a queued withdraw before newer inserts of its own lane.
Its `OFFCHAIN` verdict fetch builds the pool request classes (PQP-102: as a `relayer` it runs `pqz-offchain` before signing a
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
1`, `|kemCt| = 1,600`, `|sealed| = 133`, `|creatorMemo| = 81` (`DeliveryMalformed()`). The payer encapsulates to the
recipient's family-2 key (`kemSecret`), takes `deliveryKey(2, kemSecret, chainUid, token, leaf)` with **the pqz-pool
leaf encoding = the record's anchor** (8 × `be8`, 64 B), and ZAP-54's AAD (`u8(2) ‖ chainUid ‖ token ‖ anchor`), and
seals
`be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo) ‖ be32(k) ‖ seedLeg (32)` (117 B) with AES-256-GCM-SIV (zero nonce,
single-use key): 133 B. `seedLeg` is the step-1 sink leg's `seed_leg` (CTR-PQZ-19's Change) in a hidden deposit's
record on an opening token, so the payee can check the auditor's opening (PQP-20, PQP-92; Codex ALL-5; it tells the
payee nothing it does not know: the leg encrypts the `v` sealed beside it, and the sender's own `v_f` uses split
randomness, CTR-PQZ-38), in a `CREATOR` pass of a hidden-deposit line on an opening token the line's step-1
`seed_leg`, so the pass payee checks the line's sink credit (PQP-20, Codex RR-3; it tells that payee the line's
deposit amount, §13), and 32 zero bytes otherwise. In a deposit's record the payer seals `depositNo = 2^64 − 1` (it
cannot know the number) and the token writes the
deposit's number into the delivery record (PQP-9); in a withdraw's pass the payer seals the label's deposit number and
the record's is `2^64 − 1`. **The anchor** (Fable re-review R-3; review A-11) is a digest in state that the payer
knows before inclusion and the recipient reads without opening anything: for a record written by a deposit (its
`depositNo ≠ 2^64 − 1`) the deposit record's `commitment` (`c` of a hidden deposit, the payer's own; the precommitment
`p` of a public deposit, stored there by PQP-24); otherwise `leaves[leafIndex]` (a withdraw's pass: its `changeLeaf`,
which the payer computes). `p` itself is never the anchor of a hidden deposit or a
pass: it is not public there and must not be (a clear `p` lets anyone test amounts against `cm`, review F-2), so the
recipient could not form the key (the defect R-3 found in the earlier `p` binding). The wallet's leaf rebuild (PQP-92)
ties the opened content to the note. A controller call (§17 item 16). **No view tag** (aligned to ZAP-55: a tag from the combined
secret saves no decapsulation, only one AEAD that already rejects). **`creatorMemo`** (review F-4): `a ‖ u8(β)` (65 B)
sealed with AES-256-GCM-SIV under the creator memo key (PQP-90; zero nonce, single-use key, AAD `chainUid ‖ token ‖
id`, `id` as in PQP-90): 81 B, on every non-empty delivery, so the depositor of a deposit for another owner completes step 2 and, under
`CREATOR`, ragequits after a reinstall. The record never names the recipient (the KEM's key-indistinguishability is an
assumption, as ZAP-55); the contract checks lengths only and stores it (SSTORE2, ≈ 1,930 B). Self-deposits and kept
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
`OP_POOL_SELFTEST` digest. **From Codex's ALL review:** a payment request for token A refused for token B and for
another chain word, and one `nk`'s two addresses across the matrices (ALL-1); on an `OFFCHAIN` token an invalid op-14
proof with a valid verdict lands, and the auditor's tool leaves it unread with its key never touched (a key wrapper
counting uses: 0), a valid proof read with a `ctx` other than the landed one (positive control) (ALL-3); with the link,
the balance of `SHIELD_POOL`, `totalShielded` and every output's spendability while the link is pending, the whole note
in `fee` at `maxFee = 0` paid only by the link (ALL-4); a valid step 1 and delivery with only `O_a` changed: the
auditor's sink read `Unreadable`, the payee drops the record, positive control unchanged (ALL-5); a positive payout to
zero and to the token's own address refused before the nullifier is spent, also for a payout the link would pay
(ALL-6); a fresh wallet and a fresh auditor recover against a node that serves no logs and records every request, the
test failing if a request names a nullifier, deposit number, label, leaf or change index of the recovered notes outside a
whole page, the trace continuing through a prepared and cancelled spend (ALL-7); a restored ordinary payee finds the 7
left of a received 10 after a withdraw of 3 (ALL-8); the final slots with pending credits and third-party notes: step 1
refused once the reserved slots fill the tree, a reserved step 2 landing at a full tree, a delivered `LINEAGE` note's
terminal withdraw, a terminal proof with `v′ > 0` unprovable, the SDK's `TreeFull` with no replacement submission and an
approved full exit re-proved as terminal (ALL-9); node retries after each receipt of every continuation (ALL-10); two
adjacent deposits completing out of order, a pending exclusion and a full recomputation of the stored-node association
tree (ALL-11); checkpoint vectors: an exclusion behind the cursor shown on the next scan, a checkpoint on a reorganised
block discarded (ALL-12); the ASP list cases of PQP-38's four states, a list that does not rebuild its root and one with a
duplicate position refused (ALL-13); an auditor replacement between step A and step B (the recipient named auditor)
and a key rotation before the link, both completing (ALL-14); a service request through its verdict per pool class
(ALL-16); PQP-9's two ledgers after every receipt with `shieldScale ≠ 1`, a top-up and every fee (ALL-18); a linked
step A with every low limb `2^32 − 1` (carry 4) proved, and carry 5 refused (ALL-19); step-1 statements per class, PQZL,
split PQZL and PQZH value token (ALL-20); the state of the first insert of each tree (ALL-23). **From Codex's
re-review and the two owner rulings:** a linked public withdraw with each of its two fee fields `fee`, `feeL`, and a
linked step A with each of `fee`, `feeB`, `feeL`, at `maxFee` landing and at `maxFee + 1` refused before the nullifier
is spent (RR-1); the payee's sink check on an opening token
with the auditor `NONE`, `OPTIONAL` with the leg present and absent, and `FULL`, each with a positive control, and the
sink blob's zero `O_t` slot read by an op-1 reader at its fixed offsets (RR-2); a valid `CREATOR` pass from a
self-deposit with an unreadable auditor opening dropped by the pass payee, the same pass from a readable line accepted
(RR-3); terminal exits under `CREATOR`, public, merged and step A, a received note with a nonzero ordinary pad
included (RR-4); a first submission of a linked public withdraw and of a linked step A, and a node restart between
parent and child, on `PRECOMPILE` and `OFFCHAIN` (RR-5); a state-only `poolSpends` page holding a first spend, its link
and its step B, each read by its full key (RR-6); ALL-7's recording-node test extended to blob, key-version and
statement-view reads, through a recovery and a cancelled spend (RR-7); a scan where only another depositor's old
credit completes, the reader's association tree equal to the root after its reread (RR-8); two step-B builds
differing only in the epoch auditor's key give different seeds and `(r, e1, e2)`, on the opening-token seal path too
(RR-9); RR-10's fresh restores (PQP-91); RR-11's group vector (a two-member group with two seeds: A's KEM version
published, B's request for it refused, A's accepted and its note recovered by A after a restore); a service request
through its verdict per pool class on a token with a positive configured op-1 verifier fee (RR-12); the maximum
supported verdict and depositor shapes priced for step B, the link and both ragequits, and a hidden withdraw refused
before step A where its step B would not fit (RR-13); op 1 per relay path, auditor and authorization with an empty
and a populated delivery on a PQZH value token (RR-14); PQP-9's ledger pin (RR-15); an out-of-order completion into a
distant subtree of a non-empty stored-node tree against the block (RR-16); an honest link on pruned history read with
zero key uses and no misconduct report, and a mismatched proof source not reported as misconduct (RR-17). Ruling 16: a
deferred public payout, a step B and a refused fee recipient each revert with nothing consumed while the receiver is
denied, and land once it is allowed or (a payout recipient) frozen. PQP-39: a valid replacement opening accepted once,
a wrong one (amount or position) refused, a resend of a spent note not shown as a balance, the same opening twice and
one the scan already found merged to one note. **From Codex's second re-review** (`R2-n`): a fitting step 1 whose
`R_NOTE_IN` does not fit (a large verifier quorum, the stored-node association write) refused with zero sends (R2-1);
a payout sealed through `seal_leg` from `seed_out`: the first build, an identical retry (the same openings, no
`SeedReused`) and an auditor-only rotation between step A and step B (a new guard entry, another `(r, e1, e2)`),
recovery rebuilding the same leg seed (R2-2); a fee-deferred parent with a mismatched link proof refused with zero
parent sends, and a valid pair followed by an auditor rotation ending the child `dead` with `POOL_REPROVE` (R2-3); a group request by
member A, A's delivery unreadable, member B publishing a later KEM version, then the resend to A's version: A opens,
rebuilds and spends, B's key is not used, and the approval display names the payee as spender with no `LINEAGE`
ragequit (R2-4); two wallets with different matches over the same pages, from the same checkpoint and the same initial
cache, through a restore and a cancelled build: their common page-driven traces (every read not keyed by the reader's
own UA, key-version and key reads included) equal, and each wallet's own-UA reads asserted apart against PQP-92's
permitted list (R2-5, R3-10); an auditor restore from its export with every history read refused, the link
re-verified and read; a local verifier fault reported as such, key untouched, no
misconduct report (R2-6); a weighted quorum (threshold 3, two members of weight 3: one signature priced) and a
versioned `msig` priced for step B and the link (R2-7); the step-1 rows of §10 recomputed from the build's fixture
with the actual proof, the populated `ua*` rows refused by name for another owner, the creator memo at step 1 on every
admitted one (R2-8); several successive completions while an early credit stays pending, the reader advancing by the
completion log with no reread from 0, and the requests counted (R2-9); a quorum raised after step A: zero broadcasts and
verdict requests while over the cap, the job `waiting` with `POOL_QUORUM_UNFIT`, completion after a fitting quorum
returns (R2-10). **From Codex's third re-review** (`R3-n`): the generated maximum proof length per relation, set and
matrix pinned beside the verifier's own bound; at `n2560-kmax16384` with the full step-2 ABI, 7 `mldsa65` verdict
signatures admitted and 8 refused before step 1 with zero sends although the measured proof would fit, and the shown
deposit availability equal to the SDK's decision (R3-1); a live fee-deferred parent with an otherwise valid link
already expired, and one expiring inside the node's margin, each with zero parent sends (R3-2); a resend only to the
request's custody version, a resend to any other key of the UA refused by the payer's SDK (R3-3); a cancelled
first-time hidden payout to a destination known only from its payout-key bundle with no read keyed by it, a bundle
whose hash, scope or chain word does not match refused, a stale bundle on the merged form refused with nothing spent
and on the two-step form left as a pending step B that the spender, restored from seed after the rotation, completes
at the current version obtained by the common pending-obligation reads, the trace equal (R3-4); a replacement branch
that reuses a delivery pointer with different bytes and republishes a key version with another key: after the
rollback the reader reads the canonical bytes and finds the canonical payment (R3-5); an auditor restore against a
node serving current state only, with every transaction body and every historical state read refused, the link
re-verified and read (R3-6); a flat 16-of-16 EOA verdict priced by its ABI rather than `_authBytes` (R3-7 as
corrected by R4-8); a verdict expiring during a `POOL_QUORUM_UNFIT` wait renewed over the same proof, `dead` with
`POOL_REPROVE` only with the struct expired (R3-8). **From Codex's fourth re-review** (`R4-n`): on an `OFFCHAIN` token a fee-deferred
parent whose link proof verifies under op 14 while its auditor registration fails the verifier's key checks, zero
parent sends, the valid registration as positive control (R4-1); the payout-key bundle's hashes against the existing
registry vectors: `kinds.json`'s 16,384-byte `pqzKey` gives its `pqzKeyHash` `0x472c8d1c…` and a bundle carrying the
raw `keccak256` `0x2c73d91a…` is refused; an opening scope's `openKemHash` is the `keccak256` of the 1,601-byte key
derived for `pqz3k_kat.json` `handles[0]` (`0x37a5b977…`); an opening-off `offchain-token` record's `openKemHash` is zero
(`pqz3k_kat.json` `scopedKeyRecords[2]`) and a bundle carrying `keccak256("")` `0xc5d24601…` is refused (R4-2); a group
whose PQZ key version its operator drew fresh: the issuing member's request carries the bundle from the group's record
and passes the payer's checks, and an issuing wallet given an opening key other than the record's refuses to issue
(R4-3); a recipient paid at version 1 rotates to version 2 and the active auditor rotates to a key no blob records yet,
with no pending record: a hidden payout to that recipient built and cancelled, no destination-specific read, the
auditor's new key from the common schedule, the common trace equal to a wallet's that built nothing (R4-4); the
mixed-weight, mixed-kind verifier of §10 (threshold 8; eight EOAs of weight 1 at slots 0–7, eight `mldsa65` of weight 8
at slots 8–15) admitted at `n2560-kmax16384`'s maximum step-2 proof where the earlier rule refused it (16,858,008), its
2,041 admissible lists enumerated by the ordinary `requireAuthorized` predicate, the pre-funding budget test asserting
the worst floor seven EOAs followed by one `mldsa65` at 15,410,072 at the 234,238 B budget, the landing test that list
over a valid proof with the floor asserted from its actual encoded length (15,182,744 at the measured 230,686 B),
accepted by `requireAuthorized` and landing on the SCaaS testnet's profile on a local Nethermind node with the ML-DSA
precompile; on the software profile that verifier refused at registration (47,963,500 over 12,000,000), and a
registrable versioned verifier of seven EOAs and one cached `mldsa65`, all required, landing the same encoded signing
list; in both landings the floor asserted exactly, the standard side measured and the binding side recorded (no
ordering of the two required), landing with `max(floor, standard) ≤ 2^24` and `regular + state ≤` the block gas
limit (R6-5, R7-2, R8-3); and an additional
signature after the threshold (eight EOAs then one `mldsa65`) refused by it; the cap-crossing verifier of §10 (one EOA
and seven `mldsa65` of weight 1, then one `mldsa65` of weight 8) refused before step 1 with zero sends (16,858,008),
the heavy member at slot 0 admitted as its positive control (16,651,160) (R4-5, R5-1); a `webauthn-p256` member's part at its
committed descriptor bound used, a part at the next canonical encoded length above it dropped before assembly with no
broadcast, and a member with no committed bound admitted only through a quorum without it (R4-6); §10's transport
pins, each on one mailbox asked in JSON then in ABI: the member boundary (a 32,416 B committed WebAuthn bound counted in
JSON, framed `part` 65,514 B; 32,448 B not in JSON, counted in ABI), the single-key boundary sized as the `verdict`
outcome with its full `UASig` (96-byte `keyData`, each fixture accepted by `requireAuthorized`; 32,320 B: 65,537 B in
JSON, ABI selected, the deposit admitted with its requests in ABI; 32,288 B in JSON, 65,473 B), and a 65,536 B bound
counted in neither encoding as a member or a single-key verifier (66,724 B in ABI) (R5-5, R6-3, R7-1); a relayed step 2 whose verdict expires with the depositor offline,
across a node restart: `waiting` with `POOL_REQUEST_AUTH`, the proof kept, no `POOL_REPROVE`, then the restarted
wallet, holding no `uid`, completing it through a separate server-side submitter (restarted, `uid` recovered by
resending its original submission) by PQP-94's handoff: inputs handed, checked, a fresh depositor request over the
same proof signed and returned, attached through `POST /v1/jobs/{uid}/request-auth`, delivered twice with one verdict
request, and completion; a fresh install completing the same job over the retained proof after verifying it locally,
and with no submitter answering proving afresh; a handoff naming another deposit or leaf refused by the wallet
(R6-1); a handed-over proof with one change and its `proofHash` correctly recomputed: zero request signatures (R7-3);
a replacement completion observed, then reorged out, then one that becomes final: the old job `consumed`, never
`dead`, the deposit reconciled from the final `PoolDeposited` (R7-6); the request expiring at 12:02 before any verdict
(`verdictValidUntil` 12:10, verifier back at 12:03): `POOL_REQUEST_AUTH` again at 12:02, a replacement at 12:03
accepted, delivered twice with one dispatch, completed; a verdict obtained at 12:01 used until 12:10; the expiry
checks' `422`s (R6-2); a two-member quorum's second part fetched at 12:03 after the request expired at 12:02, the
depositor offline: the verdict assembled and used, no new request signature (R7-5); a rotation to a fitting verifier
before the first result: the replacement accepted at once, old-epoch results discarded, completed; the same rotation
to a quorum over the cap: `POOL_QUORUM_UNFIT` (R7-4); with PQP-94's
negatives (another signer, verifier, epoch, statement or proof; another namespace); a `poolNoteOut` renewal signed by
the node's own lane key with nobody online; a step 1 renewed with its unexpired `pqzAuth` (R4-7, R5-3, R5-4); the node's warm scoped-key cache across a branch replacement
with the same key and another registration proof, zero parent sends (R5-2); a note-only payment request issued by a
`secp256k1` UA with a family-2 payment KEM key and no PQZ account key, a deposit for that owner delivered, opened and
its leaf rebuilt, and the same request offered for a hidden payout (a merged hidden withdraw, a step A) refused by the
payer before the first spend with zero sends (R5-6); §10's floor table regenerated per set with the
padded proof (Codex R5's recomputed figures), and a reachable 16-of-16 EOA verifier's verdict landing as the positive
path with its floor asserted at 15,123,352 (R4-8, R5). Each positive row
has its negative; mutants per ARCH-POS-23.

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
   bound to the withdraw by the commitment `C_12(ρ_l, (n, 0^7))` (tag 12), paid by `feeL`, the payout released by it
   (PQP-29, PQP-36); that a linked hidden withdraw is three transactions is the owner's (Q6).
9. A bound `relayer` is the only sender, and a `feeRecipient` beside it (the lane key holds gas only) (PQP-26).
10. Step B is paid by `feeB`, fixed and conserved at step A, to step B's own named fee recipient; anyone may send step B
    (PQP-28; review A-6).
11. Exclusion by the bit-5 `FREEZE` holder; `NAMED_ASP` roots by a CTR-PQZ-12 holder `aspUA` (PQP-37, PQP-38).
12. Step 2, step B, the link, ragequit, the exclusion and `mtxPoolPostAspRoot` open under `PAUSE`; step 2 open under
    `FREEZE` (§6).
13. Withdrawn: `mtxPoolDeliver` is dropped (owner 2026-11-30, no on-chain repair of a delivery record; PQP-39).
14. The sink key stored once by SSTORE2 at `initialize` (one key-read path) rather than expanded per use (PQP-5).
15. The hash constants keep the spike's labels (`…-V0`): the reviews cover the generated constants (PQP-10).
16. The pqz-pool delivery plaintext and layout (PQP-81) on ZAP-54's record, version list and KDF; the pqz-pool leaf
    encoding in the KDF is the record's anchor, a digest in state the payer knows before inclusion: the deposit record's
    `commitment` (`c`, or a public deposit's `p` now stored there) for a deposit's record, else the leaf (a pass's
    `changeLeaf`) (Fable re-review R-3; the leaf itself is not known to the payer of a step 1 or a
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
    `NAMED_ASP` takes the two-step form as `CHAIN_DERIVED` does (PQP-3); narrowed by item 27.
22. `maxFee` as a creation field, required non-zero on kinds 12 / 13 (PQP-1, PQP-2).
23. `OP_POOL_SELFTEST` as op 13 with its own digest, so the PQZL self-test of tokens without the property does not move
    (PQP-51).
24. `verifierFee` 0 on every pool entry but step 1 (PQP-61).
25. A creator memo on every non-empty delivery, in both modes (PQP-81).
26. The pool payout blob in op 1's layout with a zero `P(v_f)` and its own `entryRef` (PQP-27).
27. The merged form also requires `hashMatrix = 0` and `PRECOMPILE` (Codex ALL-22): the Poseidon2 matrix's larger proof
    and an `OFFCHAIN` verdict whose signer count can change after creation leave the worst merged rows at ≈ 0.13 M under
    and over 2^24; such tokens take the two-step form, the final L3 measurement may widen it (PQP-3).
28. The auditor reads a link ciphertext on an `OFFCHAIN` token only after verifying its op-14 proof itself, the proof
    from the link transaction's calldata, no contract change (Codex ALL-3; PQP-36), rather than an opening on the link
    (which nobody but the auditor could check, so a withdrawer could make the link unreadable).
29. The sink's `FULL` kept by the payee's check, with the step-1 leg seed sealed in the delivery (`seedLeg`, PQP-81),
    and under `CHAIN_DERIVED` by the exclusion of an `Unreadable` sink credit (Codex ALL-5; PQP-20).
30. With the link nothing is paid before it, the withdraw's `fee` included; the change is spendable at once (Codex
    ALL-4; PQP-26).
31. `reservedLeaves` reserved at step 1, the terminal spend at a full tree and the SDK's `TreeFull` rule, taken from the
    Zether pool's ZAP-69 (Codex ALL-9; PQP-7, PQP-93).
32. The spend log and the ordered pages `poolDeposits` / `poolSpends`, reads keyed by the reader's own UA only, and
    checkpoints bound to the block hash and `assocEpoch`, taken from the Zether pool's ZAP-56 / ZAP-66 (Codex ALL-7,
    ALL-12; PQP-9, PQP-42, PQP-92).
33. The auditor of a two-step or linked obligation is the epoch's at the withdraw / step A (`auditorEpoch` in the
    record), as CTR-PQZ-43 keeps each entry's epoch (Codex ALL-14; PQP-28, PQP-29).
34. The stored-node association tree stores its level-0 node too, one `nodeAt` rule (Codex ALL-11; PQP-9).
35. The payment request names `(chainUid, token)` and the payer refuses another, as the Zether pool's ZAP-55 (Codex
    ALL-1; PQP-92).
36. The sink's absent `O_t` kept in op 1's fixed layout as `OPEN` zero bytes, hashed as `keccak256(0^OPEN ‖ [O_a])`,
    the op-1 writer's one exception for `toUA = POOL_SINK` (Codex RR-2; PQP-20).
37. A `CREATOR` pass of a hidden-deposit line on an opening token seals the line's step-1 `seed_leg`, and the pass
    payee checks the line's sink credit before showing the change, learning the line's deposit amount (Codex RR-3;
    PQP-20, PQP-81, §13): no contract change, no new key; an owner row was not needed.
38. Dependent node jobs accepted with their parent, persisted, released once their prerequisite records are canonical (NODE-JOB-32), and
    ended `dead` with `POOL_REPROVE` when the state moved, on final evidence (NODE-JOB-31) (Codex RR-5; PQP-94; owner 2026-11-30 for the state).
39. A completion log in state (`completedDeposit[i]`, written by every step 2), which every reader follows from its
    cursor, with the association root compared at every incremental read and a difference treated as an inconsistent
    node (Codex RR-8, R2-9: the earlier reread from the lowest pending position could repeat a scan from 0 for every
    completion behind one old pending credit; PQP-9, PQP-92).
40. The payout's parent seed `seed_out` over both keys and both versions, rather than a fresh step-B salt kept for
    recovery, its leg seed derived by op 1's `leg_seed` through the guarded `seal_leg` (Codex RR-9, R2-2; PQP-64).
41. Every mandatory continuation priced with the actual authorization shape before the first irreversible step, the
    SDK refusing there with zero sends: step 2 before step 1 too, the authorization the worst encoded `UASig` over the
    signing lists the verdict's own check accepts (`requireAuthorized` → `UARegistry._msig`: enabled and accepted
    slots in increasing order, below the threshold before the last member, at least it at the end, no minimality;
    at most 16 slots, enumerated; each member kind at its length; the registry's `_authBytes` a budget only, never the
    encoding), each list's full calldata floor and standard side (its own calldata charge included) computed before
    the maxima are taken; a WebAuthn member only at the maximum assertion length its authenticated descriptor commits
    to, else not counted; a member counted only when a configured result path carries its largest framed part in a
    selectable encoding, sized as the outcome that signer returns (a single-key verifier's `verdict` with its full
    kind-specific `UASig`, a WebAuthn signer's 96-byte `keyData` included, each fixture accepted by
    `requireAuthorized`; a member's `part`); each part checked against its member's bound before assembly and the final encoded bytes
    before every broadcast; calldata-only ceilings labelled apart from attainable quorums; the budget pins asserted at
    the maximum proof and the landing pins at a valid proof's actual length (the floor exact, the standard side
    measured and the binding side recorded, inclusion by `max(floor, standard) ≤ 2^24` and regular + state within the
    block, no ordering of the two sides required), each fixture verifier registrable on its
    profile (the 16-slot one on the precompile profile, its registration refusal pinned on the software profile, a
    seven-EOA and one-`mldsa65` verifier landing there); and §18 Q9 (a)'s wait
    applied to a pending step 2 as to step B and the link (Codex RR-13, R2-1, R2-7, R2-10, R3-7, R4-5, R4-6, R4-8,
    R5-1, R5-5, R6-3, R6-5, R7-1, R7-2, R8-3, R8-4; §10, PQP-62, PQP-91, PQP-94).
42. Ruling 16 applied to fee recipients at payment: a refused or frozen fee recipient makes the paying entry wait
    (Codex RR-1; §6).
43. The full stored-node path (66 slots) budgeted for every association insert where `poolAssocStep() = 2`, with no
    path read (Codex RR-16; §10).
44. The auditor's tool keeps and exports the verified link proofs' bytes with their exact `ctx` and a canonical
    locator, so a restored tool re-verifies without history, the statement from current canonical state (the settled
    link's immutable inputs), the locator for misconduct attribution only; misconduct only on a match with the landed
    verdict's hashes, a local verifier fault never reported as a rejection (Codex RR-17, R2-6, R3-6; PQP-36).
45. The node verifies a fee-deferred parent's link proof locally, checks the link against the projected parent record
    (nullifier, chain, token, recomputed `linkHash`, a deadline at least the parent's plus the node's release margin,
    the child's encoded fit), on an `OFFCHAIN` token the verifier's key checks on the link's auditor key at the same
    pinned block, its cached proof results keyed by the chain and the canonical registration evidence (`pqzPopHash`
    included) and dropped with a discarded checkpoint, the current version and ownership read afresh at the parent's
    pinned block, and its lane and fee binding, before broadcasting the parent (Codex R2-3, R3-2, R4-1, R5-2;
    PQP-94).
46. An off-chain resend addressed to the original request's custody version only (Codex R3-3: the replacement
    transport key is withdrawn, no signed payload bound it), not the UA's latest version; the group approval names
    the payee as spender of a deposit for another owner and its `LINEAGE` ragequit limit (Codex R2-4; PQP-39, PQP-90).
47. Key reads chosen by the scanned pages and the token's configuration (every hidden-payout recipient's and
    auditor's version list and recorded keys, the current keys of every pending obligation's recipient and auditor,
    and the active auditor's current key and opening key), every destination's key, seen in history or not, from the
    payout-key bundle of its payment request (key class, scope, version, `pqzKey`, `openKem`, with `pqzKeyHash =
    keyHashOf(0x0142, pqzKey)` and `openKemHash` over the 1,601-byte key or zero, as the registry signs them), which
    the issuer takes from its own UA's current record (not its seed) and matches to it, whose integrity is the
    request's and which the chain binds at landing, carried only by a request offering a hidden PQZ-account payout (a
    note-only request needs the same-seed `a_k` and family-2 KEM check alone, so a UA with no PQZ account key can
    receive notes; the payer refuses it for a hidden payout); a stale bundle on the two-step form a recoverable pending
    step B (Codex R2-5, R3-4, R4-2, R4-3, R4-4, R5-6; PQP-90, PQP-92).
48. A continuation over the cap under the current quorum held `waiting` (`POOL_QUORUM_UNFIT`) with no verdict request or
    broadcast, the expiring job apart from the durable obligation; on resumption an expired or old-epoch verdict is
    renewed over the same proof, `dead` with `POOL_REPROVE` only for an expired struct or a changed proof-bound input; renewal
    authority by request class: step 1 and a ragequit by their unexpired `pqzAuth` / `poolAuth`, a `poolNoteOut` by
    either authorized subject (the node's bound lane key included), a step 2 only by the depositor's signer on the
    wallet side (never a subject key on the node, NODE-GEN-01), held `waiting` (`POOL_REQUEST_AUTH`) with its proof
    until that request is attached (item 51), and returned there with the proof kept, a replacement accepted at once
    (a step 2 still journaled: only at its nonce's settlement, answered meanwhile by NODE-JOB-30's table of answers,
    its submitter attaching only while it waits under `POOL_REQUEST_AUTH`, read from that job event or the job's
    snapshot; Codex node review R6-10, R7-10), when the attached
    request stops being usable: at its `expiresAt` with no verdict held (dispatch stopped, its verified
    parts kept and delayed results for the same digest still collected while that digest is current), when a held
    verdict expires or its epoch passes, or when the token's verifier or epoch changes (old-epoch results discarded;
    `POOL_QUORUM_UNFIT` first when the new quorum does not fit) (Codex R2-10, R3-8, R4-7, R5-3, R6-2, R7-4, R7-5;
    PQP-63, PQP-91, PQP-94).
49. Every continuation priced at the verifier's maximum proof length of its relation, set and matrix (`max_len`,
    generated into the vectors) rather than a measured proof or a prover limit with retries; the consequence stated
    (a verifier whose quorum puts step 2 over leaves the token without SDK hidden deposits, self-deposits included,
    and with public denominations off without any SDK deposit route) and the deposit availability shown before
    funding (Codex R3-1; §10, PQP-91).
50. Wallet caches of pointer bytes and key records, and the node's cached scoped-key proof results, bound to the chain
    and the canonical checkpoint they were learned under, keys identified by `(registry, scope, ua, version)` (the
    node's by the registration evidence too, `pqzKeyHash` and `pqzPopHash`), entries after a discarded checkpoint
    dropped (Codex R3-5, R5-2; PQP-92, PQP-94).
51. A fresh request authorization attached to a waiting job by a job-API addition, `POST /v1/jobs/{uid}/request-auth`
    (namespace-scoped, named fields, idempotent on the payload hash, checked against the job's retained statement,
    proof, depositor, the token's current verifier and epoch, and both minute-aligned, ordered times within every
    asked signer's VS-4 limits), rather than a new submission, which `NODE-JOB-04` would answer with
    `IDEMPOTENCY_MISMATCH` or `PREVIOUS_GENERATION_LIVE`; called by the job's submitter, its namespace (a `submit`
    credential stays server-side, NODE-ADM-06), which hands the depositor's wallet the retained request inputs by
    deposit identity and receives its signature (an SDK handoff off the node), the wallet signing only over a proof it
    recorded for that statement or verified locally; a fresh install without such a submitter proves step 2 afresh,
    the old job then `consumed` (G6), never `dead` for it, the deposit reconciled from the final event; the node spec
    carries the route (Codex R5-4, R6-1, R6-2, R7-3, R7-6; PQP-91, PQP-94).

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
  withdraw's `amount` (and, Codex ALL-4, the withdraw's `fee`), and step B refuses until it lands. **Answered again
  (owner 2026-11-30, ARCH-POS-31 Change, after Codex's ALL-17):** a public withdraw is two transactions, a hidden withdraw
  **three** (step A, the link, step B; the link inside step B would be ≈ 18 M, over 2^24). Applied in §1 ruling 7 and
  PQP-36.
- **Q7 — The headroom on the real calldata** (review A-4). **Answered (owner 2026-11-30):** the merged withdraw's
  headroom (≈ 0.92 M plain, ≈ 0.71 M on an opening token, ≈ 0.50 M with an `OFFCHAIN` `mldsa65` verifier, ≈ 0.32 M in
  the worst `CREATOR` case [estimate]) is accepted at `n2304-kmax4096`; the cases that do not fit at the other sets are
  restricted there, measured first. Those cases [estimate, §10, corrected by Codex ALL-21 and ALL-22]: at the design set
  the merged form's worst row is now ≈ 16.05 M (≈ 0.73 M under), since the Poseidon2 matrix and `OFFCHAIN` tokens, whose
  rows reach ≈ 16.65 M and over 2^24, take the two-step form (controller call 27); at `n2560-kmax16384` the hidden-payout
  ragequit at ≈ 16.63 M on an opening token with an EOA verdict or with an `OFFCHAIN` `mldsa65` verdict (≈ 0.15 M under;
  the earlier ≈ 16.83 M counted the depositor signature twice) and ≈ 16.84 M on an opening token with an `mldsa65`
  verdict (over: a public payout only there), and the link transaction at ≈ 16.05 M (≈ 0.73 M under, inside the cap but
  below the ≈ 1 M headroom: restricted if the measurement does not fit); on a PQZH value token at `n2048-kmax1024` a step
  1 for another owner with its delivery where the actual transaction does not fit (Codex RR-14, R2-8, from the current
  op-1 ABI: on the `ua*` call with an `mldsa65` fee UA, ≈ 46 k over without the auditor and ≈ 101 k over with it, at the
  pinned proof sizes; ≈ 0.12 M under on `mtx*` with a single-key depositor, over with a 2-of-2 `mldsa65` holder,
  any other holder by its actual assembled transaction, Codex R3-9 [computed / estimate,
  §10's rows]): restricted there, the SDK pricing the assembled transaction and refusing that deposit by name; the earlier reading "the delivery after step 2" is withdrawn, since it left the creator memo, the
  depositor's only seed-recoverable copy of the payee's address, out of state between the steps (Codex ALL-2).
- **Q8 — A deferred payout to a recipient denied after its withdraw** (Codex ALL-15; kinds 12 / 13). **Answered
  (owner 2026-11-30, ARCH-POS-31 Change): (a).** A payout that lands after the withdraw (the link's public `amount`,
  step B's credit) rechecks its receiver at payout (CTR-AS-07, no exception); a refused receiver makes it revert
  `PoolRecipientRefused(ua)` with nothing consumed, and it lands once the receiver is allowed again or frozen; an
  issuer that never acts holds the payout (accepted). Applied: ruling 16, PQP-28 (steps A and B), PQP-29, §6's fee
  rules (fee recipients at payment, controller call 42), §12, §15. The question as asked: the receiver check of a
  deferred payout was decided at the withdraw or step A (Fable re-review R-5). Options: **(a)** recheck at the credit
  and wait: the link or step B re-runs the freeze and
  receiver checks on the credit; a denied, unfrozen recipient makes it revert `PoolRecipientRefused(ua)` with nothing
  consumed (the obligation stays in state, no deadline) until the recipient is allowed again or frozen (a frozen one
  receives, and `FREEZE` holds the credit); nothing is lost and no exception to CTR-AS-07 is made; cost one compliance
  read per payout (a few thousand gas [estimate]); risk: an issuer that neither allows nor freezes holds the payout
  indefinitely, inside `totalShielded`. **(b)** keep the decision at the withdraw, an explicit exception to CTR-AS-07
  for deferred pool payouts: the denied, unfrozen recipient receives; the issuer's control is to freeze it before the
  payout lands (the pending obligation is public in the spend pages); cost none. **(c)** recheck and send a refused
  payout elsewhere: no party to send it to (the withdrawer is anonymous; a ragequit pays the label's depositor, who may
  not be the owner), so not offered.
- **Q9 — A verifier change after the first spend** (Codex RR-13; `OFFCHAIN` two-step and linked withdraws).
  **Answered (owner 2026-11-30, ARCH-POS-31 Change): (a)**, a stated limit: the obligation waits until the issuer sets
  a quorum that fits; no counter, no refusal of the verifier change. Applied (Codex R2-10): PQP-28 and PQP-29 (the
  wait among a step B's and a link's reasons), PQP-91 and PQP-94 (the durable obligation apart from an expiring job; no
  verdict request or broadcast while over the cap, `POOL_QUORUM_UNFIT`), §10, §12's accepted risks, §15. The question
  as asked: the SDK
  refuses a spend whose step B or link would not fit under the quorum configured before the first spend (§10,
  controller call 41). `pqzSetVerifier` can still raise the quorum while a step A or a linked withdraw waits; if the new
  verdict shape pushes the continuation over 2^24, it cannot land until a fitting quorum is configured again (nothing
  is lost: the obligation stays in state, inside `totalShielded`). Numbers [estimate, §10]: at `n2560-kmax16384` on an
  opening token step B ≈ 16.47 / 16.68 / 16.89 M with one / two / three `mldsa65` verdict signatures (over from three),
  the link ≈ 16.05 M + ≈ 0.21 M per signature (over from four); at the design set over from eleven (step B, opening
  token) and from twelve (the link). Options: **(a)** a stated limit: the issuer, which already controls
  `pqzSetVerifier` and holds T27's trust, configures a fitting quorum again; cost none. **(b)** the token refuses a
  `pqzSetVerifier` while a committed obligation is pending whose continuation would no longer fit: a per-token count of
  pending step-A and linked obligations (a slot written by each first spend and cleared by its continuation, ≈ 5–20 k
  gas each [estimate]) and the new quorum's verdict size checked against a per-set bound in the contract. **(c)** step
  B and the link accept a smaller fixed verdict shape (one signer): not offered, it changes the trust of every
  `OFFCHAIN` token.

## 19. Dependencies on the node and verifier-service specs (SPECIFIED, dependency)

<a id="PQP-95"></a>**PQP-95 — What the pool needs from the node and verifier-service specs.** **Status: SPECIFIED
(dependency)**: each row is a requirement on its target spec, to be SPECIFIED there. The node rows are written in the
node spec (2026-11-30, branch `node-pool-deps`; the Status column names the rule); the verifier-service rows are written
in the verifier-service spec (2026-12-01, branch `verifier-service`; its Status column names the rule). Owner 2026-12-01
([ARCH-POS-35](../../decisions.md#ARCH-POS-35)): the node and the verifier service are specified separately, neither
spec defining the other's behaviour; the verifier-service spec holds the service only, and the client behaviour rows
D-V6, D-V9, D-V10, D-V12 and D-V14 rely on is this spec's PQP-96 … PQP-105 (OPEN, not reviewed there); a target
written `PQP-n` names that section. The
node spec is `docs/node/` (here `job-api.md`, `store.md`, `submit-lanes.md`, `README.md`); the verifier-service spec is
[2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md) (rule ids `VS-n`). Owner 2026-11-30: after the
Codex eighth re-review, a P2 finding
that belongs to the node or verifier-service scope is accepted as a dependency of that spec, recorded here and fixed
there; a P2 in the pool's own scope is fixed in this spec. The pool rules named in each row state what the pool
requires and point here; the target spec states the behaviour normatively, and a pool pin that exercises a row runs
once that row is written. The review column names the review rows (Codex unless marked) that raised or last changed
the item.

**Verifier-service spec** (14 rows):

| Id | Target | What the target spec states | Pool rule | Review row | Status |
|---|---|---|---|---|---|
| D-V1 | VS-3 | The op map: step 1 (`mtxPoolDepositHidden`, class `transfer`) is op byte 1; ops 8–14 are the pool entries by class (PQP-63). | PQP-62, PQP-63 | ALL-16, RR-12 | SPECIFIED in VS-3 (the pool entry map) |
| D-V2 | VS-18 steps 7, 11, 12, 14 | The common checks dispatch by entry: op 1 keeps VS-18 except step 14 for the sink key (no scoped registry record: the sink key is recomputed from its public seed, PQP-62, for ops 1 and 8); ops 8–14 read PQP-40's header (`chainUid` at 128, no registry word: the registry from the token's pinned configuration), the expiry from the reconstructed struct's `validUntilBlock` through `ctx`, PQP-62's key sources (step 14: the sink key recomputed for ops 1 and 8); step 12 compares the configured fee for step 1 only and requires wire `verifierFee = 0` for ops 8–14. | PQP-61, PQP-62 | ALL-16, RR-12, R9-2 | SPECIFIED in VS-18 steps 7, 8, 10, 11, 12, 14 |
| D-V3 | VS-25 | `FEE_WORD_MISMATCH` follows D-V2's fee split. | PQP-62 | RR-12 | SPECIFIED in VS-25 |
| D-V4 | VS-1, VS-3, PQP-103, VS-18 step 10 | `poolNoteIn` is authenticated by a `requestSig` of the deposit record's depositor; it carries no `poolAuth` (VS-1 and VS-3's authentication table as well as PQP-103, so a conforming `requestSig` is not refused `BAD_REQUEST`). The recipient subject of a recipient-signed step B or link comes from PQP-63's pinned record, read at the pinned block **before** the subject check of VS-18 step 10 (the step-A record for step B, the nullifier record for the link; `PqzPoolLinkOpen` carries no `recipient`), so a request signed by the recorded recipient is not refused `SUBJECT_MISMATCH`. | PQP-63 | review A-2 (c), RR-12, R9-2, R10-1 | SPECIFIED in VS-1, VS-3, VS-18 steps 8 and 10, PQP-103 |
| D-V5 | VS-15 | A `webauthn-p256` signer's authenticated descriptor commits to the longest canonical encoded assertion it signs a verdict or part with, and the signer refuses to sign a longer one. | PQP-62, §10 | R3-7, R4-6 | SPECIFIED in VS-15 (`maxAssertionLen`) |
| D-V6 | PQP-99 | Assembly drops a part over its member's committed bound; its predicate is the ordinary `requireAuthorized` check (`UARegistry._msig`: enabled and accepted members in increasing slot order, the weight before the last member below the threshold, the total at least the threshold, no minimality), which its shortest index prefix reaching the threshold meets. The R4 minimality instruction is withdrawn. | §10, PQP-94 | R4-6, R5-1, R6-4 | SPECIFIED in PQP-99 |
| D-V7 | VS-7, VS-10, VS-34 (the result row), PQP-98 (the fit) | The transport fit before a signer is counted, sized per outcome: a single-key `verdict` with its full kind-specific `UASig` (a `webauthn-p256` key's 96-byte `keyData` included), a member's `part`; both encodings; VS-34's `be32` prefix and 64 KiB result bucket. | §10, PQP-62 | R5-5, R6-3, R7-1 | SPECIFIED in VS-10, VS-34 (transport fit) |
| D-V8 | VS-10 | The result's JSON serialization is fixed (separators, number forms), so a client computes a framed result's size exactly. | §10 | R6-3 | SPECIFIED in VS-10 (the JSON form) |
| D-V9 | VS-21, VS-23, PQP-100 | After a request's `expiresAt` a client may keep collecting delayed parts by id for a verdict digest whose `validUntil` and epoch are current, while it sends a replacement request; results are retained to `max(verdictValidUntil, expiresAt) + result_keep_secs`. | PQP-94 (a) | R7-5 | SPECIFIED in VS-21, VS-23, PQP-100, PQP-105 |
| D-V10 | PQP-100 | A refusal is not a trigger for a client to re-prove: a wallet checks a handed-over proof locally before signing a request. | PQP-94 (handoff step 3) | R7-3 | SPECIFIED in PQP-100, PQP-104 |
| D-V11 | VS-11, VS-22 | A cached signed result answers a request only when its `verifier` and `pqzVerifierEpoch` equal the requested ones; on a mismatch the service runs the current chain checks, signs the current verdict and makes it retrievable; only the proof-verification result (`pqz-offchain`, a pure function of the bytes) is reused. The same holds for VS-22's in-flight repeat: a request joins pending work only at the same `verifier` and `pqzVerifierEpoch`, and pending work at another epoch is never published as the answer to it. Pins there: the same proof, service and `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9) before the old verdict's `validUntil`, answered with an epoch-9 verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last, an epoch-9 verdict fetchable. | PQP-63, PQP-94 (c) | R8-1, node review ALL-23 | SPECIFIED in VS-11, VS-22 (the kept-result key), PQP-105 pins |
| D-V12 | VS-55 (VS-12), PQP-101 | Lifetime: the client keeps a request, its `replyMaster` (the input of every `resultId(w)` and `resultKey(w)`) and its verified parts while a verdict over that request can still be used (its `validUntil` and epoch current), not only until `expiresAt`, including after a replacement request is attached. | PQP-94 (a) | R8-2 | SPECIFIED in VS-55, PQP-101, PQP-105 |
| D-V13 | VS-10 | The client's expected-verdict reconstruction takes the proof-system id by entry: the token's value `proofSystemId()` for step 1 (op 1), `poolPsid` for ops 8–14 (PQP-61); the §15 swapped-id pair pins both. | PQP-61 | R9-3 | SPECIFIED in VS-10 (the expected verdict) |
| D-V14 | PQP-102 (a) | Mirror of [NODE-JOB-34](../../node/job-api.md#NODE-JOB-34) / [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35): a step 2's (`poolNoteIn`) request is never the node's; the node dispatches the depositor's request attached through `POST /v1/jobs/{uid}/request-auth` with the depositor's `verdictValidUntil` and `expiresAt`; "the node chooses `verdictValidUntil` and `expiresAt` itself" holds for the requests it authorizes with the job's own `pqzAuth` / `poolAuth` (debits, step 1, a ragequit) and for its own `poolNoteOut` requests only. | PQP-63, PQP-94 | R5-4, R6-1 | SPECIFIED in PQP-102 (a), PQP-104 |

**Node spec** (9 rows):

| Id | Target | What the target spec states | Pool rule | Review row | Status |
|---|---|---|---|---|---|
| D-N1 | `job-api.md` | The route `POST /v1/jobs/{uid}/request-auth` (scope `submit`, own namespace, named fields `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`, `expiresAt`, `requestSig`) and the pool waiting reasons `POOL_REQUEST_AUTH` and `POOL_QUORUM_UNFIT`, with the return as `POOL_REPROVE` only when the struct expired or a proof-bound input changed. | PQP-63, PQP-94, §17 item 51 | R3-8, R4-7, R5-4 | SPECIFIED in [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35) (the route) and [NODE-JOB-31](../../node/job-api.md#NODE-JOB-31) (the reasons; the pool's `waiting` is the node's `queued` under a `POOL_*` reason; the end `dead` with `POOL_REPROVE`, owner 2026-11-30) |
| D-N2 | `job-api.md` | The route's caller is the job's submitter, its namespace (any of its server-side `submit` credentials, NODE-ADM-06; node review ALL-15); no wallet calls it; a submitter that lost the `uid` recovers it by resending its original submission (NODE-JOB-04). | PQP-94 | R6-1 | SPECIFIED in [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35) |
| D-N3 | `job-api.md` | The route's checks: the request rebuilt from the job's retained statement, proof and class with the depositor as subject; the job `waiting` with `POOL_REQUEST_AUTH`; `verifier` and epoch current; both times multiples of 60 and `now < expiresAt ≤ verdictValidUntil`, within every asked signer's VS-4 limits; `requestSig` checked by the registry; `422` with the reason named; idempotent on `(uid, payload_hash)`; `409 IDEMPOTENCY_MISMATCH` only while the accepted authorization is usable. | PQP-94 | R5-4, R6-2 | SPECIFIED in [NODE-JOB-35](../../node/job-api.md#NODE-JOB-35) |
| D-N4 | `job-api.md` | Usability of an attached authorization: only while its `verifier` and `pqzVerifierEpoch` are the token's current ones, and before `expiresAt` or through a held verdict whose `validUntil` and epoch are current; on a verifier or epoch change old-epoch results are discarded and a fresh attachment is accepted at once, `POOL_QUORUM_UNFIT` first when the new quorum does not fit; a journaled step 2 only from its nonce's settlement (NODE-JOB-30, the `POOL_REQUEST_AUTH` wait, read from its job event or the job's snapshot). | PQP-94 (b), (c) | R6-2, R7-4 | SPECIFIED in [NODE-JOB-36](../../node/job-api.md#NODE-JOB-36) |
| D-N5 | `job-api.md` | The expiry transition: at `expiresAt` dispatch stops and, if no usable verdict is held, a replacement is accepted at once (a journaled step 2: from its nonce's settlement, NODE-JOB-30; while a held verdict is usable a different attachment still gets `409`, D-N3 / D-N4); verified parts are kept and delayed results for the same still-current digest are fetched and assembled; the first usable verdict is used. | PQP-94 (a) | R6-2, R7-5, R9-1 | SPECIFIED in [NODE-JOB-36](../../node/job-api.md#NODE-JOB-36) |
| D-N6 | `job-api.md`, `submit-lanes.md` NODE-LANE-09, `README.md` G6 | A waiting step-2 job whose credit another completion consumed is classified `consumed` by its consumption read (the credit's `consumed` flag); its submitter reconciles from the final `PoolDeposited` (NODE-GEN-08); `dead` comes only by G6's supersession and expiry rule. Replaces the R6 item ("`dead` only once that consumption is final"). | PQP-91, PQP-94, §17 item 51 | R6-1, R7-6 | SPECIFIED in [NODE-JOB-31](../../node/job-api.md#NODE-JOB-31) (linked from NODE-LANE-09 and G6) |
| D-N7 | `job-api.md` (NODE-JOB-22's verdict fetch) | The node's scoped-key cache keyed `(chain, registry, scope, ua, version, pqzKeyHash, pqzPopHash)` with its canonical checkpoint, dropped on a discarded checkpoint; the current version, both hashes and ownership read afresh at the parent's pinned block. | PQP-94, §17 item 50 | R4-1, R5-2 | SPECIFIED in [NODE-JOB-33](../../node/job-api.md#NODE-JOB-33) |
| D-N8 | `job-api.md`, `store.md` | For each attached request the node persists its sealed-result retrieval material (`replyMaster`, or the `resultId(w)` / `resultKey(w)` derivation inputs per asked signer) and its verified parts while its verdict can still be used, across a restart and across a replacement attachment (D-V12's lifetime). Pin there: a mailbox-only path, a node restart between request expiry at 12:02 and the second part's arrival at 12:03, the depositor offline, the verdict assembled and the job completed. | PQP-94 (a) | R8-2 | SPECIFIED in [NODE-STO-11](../../node/store.md#NODE-STO-11) |
| D-N9 | `job-api.md` (NODE-JOB-22) | The node's verdict construction for a pool job uses `poolPsid` for ops 8–14 and the token's value `proofSystemId()` for step 1 (PQP-61); the §15 swapped-id pair pins it. | PQP-61 | R9-3 | SPECIFIED in [NODE-JOB-34](../../node/job-api.md#NODE-JOB-34) |

PQP-94's other node duties are written once in the node spec too: the rows, named fields, payment of unsigned jobs, admission per operation, simulation and the indexer's rows in [NODE-JOB-30](../../node/job-api.md#NODE-JOB-30); the dependent jobs and the fee-deferred parent's pre-broadcast check in [NODE-JOB-32](../../node/job-api.md#NODE-JOB-32); verdict renewal by class, the over-cap wait and the fit before broadcast in [NODE-JOB-34](../../node/job-api.md#NODE-JOB-34). The submit option that holds an exclusion back from gossip stays PLANNED (PQP-94).

## 20. Client behaviour toward the verifier service (OPEN, not reviewed)

<a id="PQP-96"></a>**PQP-96 — What a client does toward the verifier service.** **Status: OPEN, not reviewed in this
place.** Owner 2026-12-01 ([ARCH-POS-35](../../decisions.md#ARCH-POS-35)): the node and the verifier service are
specified separately; the verifier-service spec
([2026-11-30-pqz-verifier-service.md](2026-11-30-pqz-verifier-service.md))
holds the service only, its API the wire protocol every client calls; the client, wallet, carrier and pool behaviour the
pool needs moved here as it stood at commit `3715f6081` ([PQP-97](#PQP-97) … [PQP-105](#PQP-105), each naming its former
`VS-n`, and the
sentences below). In this section `VS-n` names a rule of the verifier-service spec and `R<n>-<k>` a row of that spec's
Codex review. The node's own rules ([NODE-JOB-34](../../node/job-api.md#NODE-JOB-34) …
[NODE-JOB-36](../../node/job-api.md#NODE-JOB-36), [NODE-STO-11](../../node/store.md#NODE-STO-11)) do not carry these
rows' later changes (`NO_FITTING_PATH`, the fit before an attachment per digest); aligning the node's side is open.

**Client sentences moved out of service rules** (2026-12-01):

- from VS-4, the choice of `verdictValidUntil`: A client picks one `verdictValidUntil` inside every asked signer's
`validMaxSecs`, drawn at random among the multiples of 60 in `[expiresAt + 60, expiresAt + 600]` where those caps allow,
never a fixed offset of `expiresAt` (PQP-98's linkage); where those caps leave that range empty (a signer's
`validMaxSecs` of 60 s), it takes the largest multiple of 60 the caps allow at or above `expiresAt`, `verdictValidUntil
=
expiresAt` included (R1-20).
- from VS-10, the expected verdict: **the expected verdict**
(one rule for the SDK, the node and any relayer): the client rebuilds `PqzVerdict` from its own request (token, chain
id,
the `proofSystemId` by entry, the two hashes, the verifier and epoch it read, `verdictValidUntil`) and accepts a result
only if equal, if the signature verifies (`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)` by
`eth_call`, a part as §8) and, for a `webauthn-p256` signer, if its signature is within the `maxAssertionLen` of the
descriptor the client counted that signer with (VS-15, PQP-98; a longer one is dropped, as PQP-99 drops a part; R1-16).
The `proofSystemId` by entry (D-V13, pool PQP-61): the token's value `proofSystemId()` for every op outside the pool
(step 1 included), its `poolPsid()` for ops 8–14 (VS-3's map); a verdict built with the other id is refused by the
token (`PqzVerdictMismatch(2)`). A result whose epoch or verifier is not the one the client now reads is never an
answer (VS-11, PQP-105). Nothing in a result is trusted for having come from a store or an endpoint; an unsigned refusal
is a hint only (PQP-100).
- from VS-11, the client's action per answer (R1-10; `retryable` as the service answers it):

| Answer | `retryable` | The client's action |
|---|---|---|
| a valid verdict or part | — | used (VS-10, PQP-99); it wins over every refusal of the same key, whenever received |
| `202 pending` | — | fetch later by VS-11's key or `resultId(w)` (PQP-105) |
| `RATE_LIMITED`, `SUBJECT_THROTTLED`, `BUSY`, `RPC_UNAVAILABLE`, `RPC_NO_MAJORITY`, `VERIFIER_FAULT`, `404 UNKNOWN_REQUEST` after the signer took the request | `true` | send the same request again, unchanged, after a back-off, while usable and before `expiresAt` (PQP-105) |
| `RESULT_TOO_LARGE` | `true` | send the same request again in the other encoding (PQP-98); sealed, its results come under that encoding's own `resultId(w, enc)` from the same `replyMaster` (VS-12; R2-8, R3-5) |
| `KEY_RECORD_FULL` (`503`, the verifier's own key-record capacity), `BODY_TIMEOUT` (`408`) | `true` | send the same request again, unchanged, after a back-off or to the signer's next endpoint (R2-6) |
| a chain-state refusal of steps 11 to 14, answered at once or fetched after a `202` (R3-2) | `true` | read the chain again; send the same request again once the client's own reads at a newer block no longer show the refused state; `EPOCH_MISMATCH` or `NOT_THIS_VERIFIER` with a changed configuration: a new request for the current verifier and epoch (PQP-105) |
| a refusal of steps 1 to 10 (`BAD_REQUEST`, `SUBJECT_MISMATCH`, `SUBJECT_SIG_INVALID`, `REQUEST_EXPIRED`, …) | `false` | never sent again unchanged: the request is wrong; a new request only after the client fixed what it built |
| `VERDICT_ZERO` | `false` | no new request over that proof to that signer; the client keeps fetching results of the key until `verdictValidUntil` (a valid part still wins, PQP-100) and never re-proves for this answer alone (PQP-104) |

- from VS-16, descriptors on the client: A client reads descriptors from at least two channels where it
has them and stores, per (chain, verifier, signer), every version it has seen whose signature verifies. Once a version
is in use the client never goes back to a lower one, even if the higher one is later not served
again. Two validly signed descriptors of one signer with the same `keyVersion` and different **typed digests** (a
re-signed,
byte-different signature over the same record is no conflict): that signer is refused `DESCRIPTOR_CONFLICT` until a
higher
version is in use. A client served only the old version keeps sealing to it until its
`validUntil` at most, and those envelopes are not opened after the grace.
- from VS-31, stores on the client: Per recipient a client puts the envelope into the stores both its own list and the
  recipient's
descriptor name (matched by `kind` and `url`), the first `store_fanout` reachable of them (default 2); none in common:
the
direct transport, else `NO_COMMON_STORE`. It fails over at `store_timeout_ms`. A client whose request is refused before
authentication (no store row, VS-31) sees no result, as for an envelope that does not open (VS-35),
and fails over to the direct transport, where it is answered. The client reads a writer's results from the stores it
wrote
that writer's envelope to and, except for a `disclose` request, from that writer's `arweave` stores.
- from VS-55: A client that dies may restart from its
request and `replyMaster`, kept as long as PQP-105 says (D-V12).
- from VS-5, VS-38, VS-39, VS-50 and VS-54 (Codex R11-18): The client seals JSON when it fits the largest bucket, else
  the binary form, else (a debit or a pool class) it sends the request unsealed on the direct transport only; a `disclose`
  request that fits in neither is refused by the client by name, `REQUEST_TOO_LARGE_FOR_SEAL`, with no unsealed fallback
  (owner Q10). A client polls `get(result, resultId(w))` every `poll_ms` until a valid verdict or part, or
  `verdictValidUntil`. A client puts only into stores its own list names (VS-31), so a store known only from a descriptor
  is never written by it. the SDK refuses such a put before sealing (`DISCLOSE_PERMANENT_STORE`), and and the client reads
  none there (VS-31) It may skip members until the expected weight reaches the threshold, and add more after a timeout.
  clients show the stored shape's members.

**Open items** (the verifier-service spec's Codex review rows in this section's text; none re-reviewed here):

| Row | Sev | Here | Item | State |
|---|---|---|---|---|
| R6-1 | P2 | PQP-98 | a signing list with a member the wallet cannot bound is not counted; none countable: zero step-1 sends | text as moved, not re-reviewed |
| R6-2 | P2 | PQP-98, PQP-104 | the node never sizes a request it does not hold; the carrier check sizes the actual bytes | text as moved, not re-reviewed |
| R7-1 | P2 | PQP-104 | the wallet signs only with a list PQP-98 counted | text as moved, not re-reviewed |
| R7-2 | P2 | PQP-98, PQP-104 | before an attachment unfit only when no request size could fit; after it the gas rule over the reached members | text as moved, not re-reviewed |
| R7-3 | P2 edge (build test) | PQP-104 | the carrier counts parts held for the same digest by distinct slot | text as moved, not re-reviewed |
| R8-1 | P2 | PQP-98 | before funding, the carrier rule at every path-limit level a counted request can fall in | text as moved, not re-reviewed |
| R8-2 | P2 edge (build test) | PQP-98 | the pre-attachment fit counts held parts of a still-usable digest | text as moved, not re-reviewed |
| R8-3 | P2 | PQP-104 | the counted-list rule only where the admission decision is held; a standalone or restored signer assembles from actual bytes | text as moved, not re-reviewed |
| R8-4 | P3 | pins | budget figures for worst-shape checks, the actual floor for a completion | text as moved, not re-reviewed |
| R9-1 | P2 | PQP-104, PQP-94 | a restored signer leaves transport and gas fit to the carrier and reuses the handed `verdictValidUntil` | text as moved, not re-reviewed |
| R9-2 | P2 edge (build test) | PQP-98 | the pre-attachment fit per digest: each still-usable one with its held slots and a fresh one with none | text as moved, not re-reviewed |
| R9-3 | P3 | pins | pre-funding pin 17,146,776 at the 206,248 B proof budget; 16,944,024 only for an actual-size check | text as moved, not re-reviewed |
| R10-1 | P2 substantive | PQP-104, PQP-94 | mandatory reuse of a handed `verdictValidUntil` repeats a digest the carrier refused; after a conclusive fit refusal another permitted deadline is needed | open, not fixed |
| R10-2 | P2 substantive | PQP-104, PQP-94 | a restored wallet gets no signing-list fallback after the carrier's fit refusal although another held admissible list would fit | open, not fixed |
| R10-3 | P2 edge (build test) | PQP-98 | the fresh-digest candidate counts only where a deadline VS-4 permits gives a digest other than the held ones | open, not fixed |

**Pins** (moved from VS-80; required build tests of the SDK and of a carrier, open):

- the pool spec's §15 swapped-id pair refused by the client's expected verdict (formerly VS-10);
- descriptor selection: a higher version whose `validFrom` is ahead stored and not used, then used from its `validFrom`;
- an `msig` assembly row (three parts out of order, threshold two, the expected `members` list) at version 0 and at
  version 1
  (the tag `0x0000000000000001`); a part after the threshold dropped; a part at a slot not accepted dropped; parts for
  two
  `verdictValidUntil` that never combine;
- a WebAuthn part one canonical length over its member's bound dropped before assembly (PQP-99);
- a depositor whose only signing list holds an unboundable ERC-1271 member: zero step-1
sends; the 1,024 B-bounded depositor's attachment accepted and dispatched by the node over the 256 KiB path, and an
attachment over every path refused with zero dispatches (R6-1, R6-2); a threshold-2 depositor with a foreign ERC-1271
member of weight 1 at slot 0 and an `mldsa65` of weight 2 at slot 1, both contributions in hand, only `[1]` counted:
the request carries `[1]` and is dispatched with no second signing round (R7-1); the pool's §10 cap-crossing verifier
(one EOA and seven light `mldsa65` of weight 1, a heavy `mldsa65` of weight 8, threshold 8) with only the heavy member's
path too small for the step-2 request: the SDK funds, the node takes the attachment (no `POOL_QUORUM_UNFIT` before it),
asks the eight reachable members and completes, and the same with that member reachable refused with zero dispatches
(R7-2): the worst-shape budget checks assert 16,651,160 and 16,858,008 at the 234,238 B proof budget, and the completion
asserts the floor of its actual encoded transaction over a valid proof (16,423,832 at the measured 230,686 B proof),
never the budget figure (pool §10; R8-4); nine weight-1 `mldsa65` verifier members on 512 KiB paths and a weight-9
`webauthn-p256` verifier member (`maxAssertionLen` 32,288 B) on a 256 KiB path, threshold 9, a depositor whose own
assertion puts its requests at 256 KiB (1,024 B) or 512 KiB (its 32,288 B bound): the SDK refuses before step 1 (the
256 KiB level reaches the WebAuthn verifier member: 17,146,776 at the 206,248 B proof budget, 369,560 over the
16,777,216 cap), zero sends (R8-1, R9-3); 16,944,024, that list at the measured 203,080 B proof, only in an actual-size
check; an `msig` disclosure with a supplied ERC-1271 contribution that fits a seal, signing a list it assembled from
actual bytes (R8-3); a fresh wallet with no store in common with the verifier and no endpoint, completing through the
handoff over a mailbox only the carrier shares with the verifier, and the two-of-two restart below completed this way
with the handed `verdictValidUntil`, the carrier holding A's part and dispatching to B only (R8-3, R9-1); a two-of-two
verifier, A's part persisted, a restart, a replacement
over the same digest whose path reaches only B: sent to B and assembled, and with only `verdictValidUntil` changed
refused `NO_FITTING_PATH` (R7-3, build test); the same with A having no request path at any size: no
`POOL_QUORUM_UNFIT`, the replacement accepted and sent to B only (R8-2, build test); a two-of-three verifier (A a
`webauthn-p256` member at slot 0, B and C EOAs), A's part held, after a restart only B and C with paths and a lane cap
admitting B+C but not A+B: no `POOL_QUORUM_UNFIT` (a fresh digest fits), the same-digest replacement refused
`NO_FITTING_PATH`, a fresh-digest one accepted for B+C (R9-2, build test);
- a two-member `mldsa65` + `webauthn-p256` depositor at
`n2304-kmax4096` whose bounded step-2 request crosses from the 256 KiB to the 512 KiB bucket only with a 32,288 B
assertion: with no fixed bound a 256 KiB-only path not counted (zero step-1 sends), with the wallet's own authenticator
bounded at 1,024 B counted, and a request signature over that bound never made (R5-1);
- request fit (R4-8): the same oversized debit counted on a fitting clear endpoint and refused on a store-only path; a
  depositor `msig` with an `slhdsa128s` member whose bounded step-2 request crosses a path's limit while its response
  fits: that path not counted, and with no other path zero step-1 sends;

<a id="PQP-97"></a>**PQP-97 (was VS-26) — Clients take a list; the reads that choose a recipient.** A client reaches a
verifier through the
descriptor's `endpoints`, asked in order (failover); the verdict needs no majority, being self-authenticating. **The
reads
that decide whom a request is sealed or sent to** (the token's `pqzVerifyConfig().verifier`, an `msig` verifier's
structure,
version and accepted slots, the token's stored verifier shape, and the `requireAuthorized` check of each descriptor) are
made at one block on one RPC policy
([ARCH-POS-15](../../decisions.md#ARCH-POS-15)): under failover only on nodes the client's operator trusts; with any
discovered node only under the strict-majority option with at least three nodes; and **for a `disclose` request always
under
the strict-majority option with at least three nodes**. A read that cannot meet its policy refuses on the client
(`RECIPIENT_UNVERIFIED`; nothing is sealed or sent). **The shape check** (R1-1): at that block the client recomputes the
verifier's shape as the token does (`PqzCore.verifierShape`, CTR-PQZ-28's frozen shape: a native id's code hash, a
derived
key's kind, an `msig`'s structure with each slot's accepted flag and each native member's code hash, from `kindOf`,
`msigOf`, `memberAccepted` and code hashes) and compares it with the token's stored `pqzVerifierShape` (read by
`eth_getStorageAt` at its pinned layout slot, `test/v2/layout/`); a difference means the token refuses every verdict
(`PqzVerifierChanged()`, VS-54), so it is `RECIPIENT_UNVERIFIED` and nothing is sealed or sent, to no member. So a
member
accepted after the verifier's assignment never receives a request, a disclosure's included. The other chain reads (the
verdict's check, a debit's statement view) follow ARCH-POS-15 with the client's RPC list. **A pool wallet never calls a
pool statement view** with its own note values: it builds the statement locally (pool PQP-92) and only the verifier, a
relayer or a test calls the views (R1-2).

<a id="PQP-98"></a>**PQP-98 (was the second half of VS-34) — Transport fit before a signer is counted** (D-V7, pool §10;
the SDK's and any relayer's rule). For each signer a
client would count (a single-key verifier, or an `msig` member), it sizes the **outcome that signer returns** at the
request's own field values (chain id, epoch, `verdictValidUntil`, the member's index): a single-key verifier's
`verdict` with its full kind-specific `UASig` (VS-10: a `webauthn-p256` key's 96-byte `keyData` included), a member's
`part` (`MemberSig`, no `keyData`); each at the signer's longest signature (its kind's length, or a WebAuthn signer's
`maxAssertionLen`, VS-15); in JSON by VS-10's fixed form and in ABI by VS-7's types; plus the `be32` prefix. A signer
counts only where at least one path the client can use carries both ways in one encoding the client then sends its
request in (every path takes both, VS-7): the request in the form it travels there (a clear direct `POST` within VS-5's
body limit; a sealed one, on a store or a sealed direct `POST`, padded and sealed by VS-32 and VS-33, within VS-36 and
the backend's own limits, e.g. a chain backend's transaction, VS-40; R3-7) and that framed result within 64 KiB.
**Before the request exists** (the SDK before a deposit's step 1) its size is taken from above: the relation's
`MAX_PROOF` (the pool's generated `max_proof_len(relation, set, matrix)` where the pool gives one), the statement length
of its `(op, opTag)` at the set, `op.args` at the entry's largest form, the authorization at the largest of the
subject's admissible signing lists (`UARegistry._msig`'s predicate, PQP-99) with each member at its kind's longest
encoded signature (VS-5: an `slhdsa128s` member 7,856 B), in the chosen encoding with its framing (R4-1). A member whose
kind has no fixed length (a `webauthn-p256` member, a native ERC-1271 member, at any level) counts at the longest
signature the wallet's own signer for it can produce, a bound the wallet then never exceeds when it signs (PQP-104;
R5-1); a signing list with a member the wallet cannot bound (a foreign ERC-1271 contract) is not counted, as pool §10
leaves out a signer with no committed bound, and with no countable list the SDK refuses the deposit before step 1 with
zero sends (R6-1). A shorter request can reach more signers, so the SDK applies PQP-104's carrier rule (threshold and
worst
admissible list within the gas fit, over the signers reached) at every path-limit level any request of its counted lists
can fall in, from the shortest to the longest, and funds step 1 only when every such level fits (R8-1). The node never
sizes a request it does not hold: before an attachment it holds the job back as unfit
(NODE-JOB-34) only when no request size could fit at any digest a replacement could take, i.e. for every path limit
`L` among the verifier's members and for each digest (each still-usable one with the slots of parts it holds for it,
PQP-105, each slot once, R8-2; a fresh one with none, R9-2), the members whose results fit and whose request paths carry
at least `L`, with those slots, either cannot reach the threshold or put the worst admissible list over the gas fit; it
then sizes the request on the attachment's actual bytes and applies the full gas
rule to the members that request reaches (PQP-104's carrier checks; R6-2, R7-2). The actual bytes replace the bound once
they exist (R3-8). The path is one of the signer's endpoints, or a store both the signer's descriptor and the client's
own list
name (VS-31; R1-15, R2-9); a signer with no such path is not counted. Pins: the pool's §10 boundary rows (a member at a
32,416 B bound counted in JSON and at 32,448 B
only in ABI; a single-key `webauthn-p256` verifier at 32,288 B counted in JSON, at 32,320 B only in ABI; a 65,536 B
bound counted in neither), each figure regenerated from this JSON form and each fixture verdict accepted by
`requireAuthorized`.

<a id="PQP-99"></a>**PQP-99 (was VS-52) — Assembly by anyone.** A pure function (in `ua-rs`, used by the SDK; any
relayer or the node may
run the same): given the `msig`'s structure and version at a block and the parts for one `PqzVerdict`, keep the parts
whose
index is an accepted, enabled slot, whose signature is within its member's committed bound (a `webauthn-p256` member's
`maxAssertionLen`, VS-15; a part over it is dropped before assembly and another member asked, D-V6) and verifies, keep
one part per slot (a copy delivered on two paths counts once; R1-14), sort by index, take the shortest prefix whose
weight reaches the threshold, and build `UASig{keyData: "", signature: tag, members:
[parts]}` with `tag` the structure's version tag ([CTR-UA-74](../../contracts/accounts.md#CTR-UA-74): empty at version
0,
else the version as 8 bytes big-endian). **The predicate** is the ordinary verdict check, `requireAuthorized` through
`UARegistry._msig` ([CTR-UA-07](../../contracts/accounts.md#CTR-UA-07)): members at enabled and accepted slots in
strictly
increasing slot order, the weight accumulated before the last member below the threshold, the total at least the
threshold, a member after the threshold refused, **no minimality** (the "every slot necessary" form belongs to stored
portable signatures and `updateMsig`, not to a verdict); the shortest index prefix reaching the threshold always meets
it. The earlier minimality instruction (pool review R4) is withdrawn. The assembler checks the result by `eth_call` of
`requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, verdictDigest, sig)` before use. Parts made for different
`verdictValidUntil` never combine (different
digests).

<a id="PQP-100"></a>**PQP-100 (was VS-53) — Fewer than k; refusals.** No verdict exists; the op waits. Until
`verdictValidUntil` the client
may ask more members, or the same members on another endpoint or store, and keeps collecting parts as PQP-105 says,
after
`expiresAt` too (D-V9). After `verdictValidUntil` the parts are useless; the client sends a new request with a later
`verdictValidUntil` (a new key under VS-11, its authorization by class, PQP-104), and members re-check and re-sign. A
refusal carries no signature, so it is a hint: the client reads every row of a member's `resultId` (at most 4), keeps
reading until a valid part or `verdictValidUntil`, and a valid part always wins over a refusal; parts are never mixed
with
a refusal. A member that only refuses is reported by its code. **A refusal never makes a client re-prove** (D-V10): a
signer of a request checks the proof before it signs (PQP-104), and a client that receives `VERDICT_ZERO` from a
verifier
or a member does not discard its proof for that answer alone.

<a id="PQP-101"></a>**PQP-101 (was VS-70) — Clients.** The SDK builds the request from the op it is preparing (the
statement, the proof, the op's
`pqzAuth`, the token's config read through `scaas-rpc`), sends it to the verifiers before it hands the op to anyone,
keeps `replyMaster`, the request and its verified parts as PQP-105 says, picks endpoints and stores from descriptors and
its
configuration (VS-16, PQP-97, VS-31, VS-39), checks results (VS-10, PQP-98's transport fit) and assembles parts.
`ua-rs`, the
one signer, signs nothing new for a debit (its `pqzAuth` is the op's, after the proof under gas-8037's release); it
signs
`PqzVerifyRequest` for a pool deposit's step 2, a withdraw and a disclosure (one new purpose in its signing table),
after
PQP-104's check, seals envelopes (`seal`, BUILT), derives `replySecret`, `resultId` and `resultKey`, opens results,
encodes
and decodes both encodings, and runs the assembly of PQP-99. clientkeys gets the same functions for the vectors.

<a id="PQP-102"></a>**PQP-102 (was VS-71) — The node and relayers.** The node is specified separately in `docs/node/`
([ARCH-POS-35](../../decisions.md#ARCH-POS-35)); this is the client-side view of a relayer or the node as a caller of
the
service's API, as moved (OPEN): (a) its verdict fetch (NODE-JOB-22) moves to `POST /v1/pqz-verify`; for the requests it
authorizes with the job's own `pqzAuth` / `poolAuth` (a debit, step 1, a ragequit) and for its own `poolNoteOut`
requests
it builds the request from the job and chooses `verdictValidUntil` and `expiresAt` itself (VS-4); no new job field is
needed for a debit; **a step 2's (`poolNoteIn`) request is never the node's**: it dispatches the depositor's request,
handed to it by the job's submitter, with the depositor's `verdictValidUntil` and `expiresAt` (PQP-104; D-V14); (b) a
node may host the `http` mailbox of VS-42, or forward
direct requests, as a service of its own, holding no key; it then applies its own per-client limit, and a verifier may
list it
in `forwarders` to rate it apart from one client address (its subject quotas still apply); (c) a node or relayer dials
only
endpoints in its own configuration, or a descriptor's URLs through its SSRF guard
([admin-auth.md](../../node/admin-auth.md#mesh-peer-url)),
checked at every dial, with no redirects followed; the SDK too refuses a non-HTTPS URL and a redirect. A relayer may do
the
same. Neither signs a verdict. **One request signature is allowed:** for a pool withdraw whose context word names its
address as `relayer`, the key of that address (for the node: the lane key it named there) signs that request's
`PqzVerifyRequest` under `PURPOSE_PQZ_VERIFY_REQUEST` (owner Q1): typed, off chain, it authorizes nothing and gives the
key no
contract role. Before it signs, it makes PQP-104's check, running `pqz-offchain` on a withdraw's proof (its own check,
so it
never signs a junk proof a client handed it; the verifier still charges that subject's quota only after the proof check,
VS-24).

<a id="PQP-103"></a>**PQP-103 (was VS-72) — The pool's PQZH relations.** On an `OFFCHAIN` pool token (ARCH-POS-31) the
verifier serves the pool's
PQZH relations under the op classes `poolNoteIn` (the hidden deposit's step 2, which carries no signature: its request
is
the depositor's `requestSig`, VS-3; D-V4), `poolNoteOut` (the withdraws, step A, step B and the link, `requestSig` by
the
struct's relayer or the recipient), `poolRagequit` (by its depositor signature, `poolAuth`); `transfer` covers the
deposit's step 1 (op 1 to the sink, `pqzAuth`). VS-3's map names each entry's op, class and statement view, VS-18 its
checks by entry. Their lengths and ids and the ragequit's typed struct come from the pool's spec, whose
`PqzPoolRagequitAuth`
binds `proofHash` (C15, VS-6); this spec applies every rule above. A request is never signed by the note's owner, whose
identity the pool hides.

<a id="PQP-104"></a>**PQP-104 (was VS-73) — Request authorization by class, and who renews it** (pool PQP-63, PQP-94;
D-V4, D-V10, D-V14).
A request's authorization is VS-3's. A **renewal** (a new request over the same statement and proof, PQP-105: a verdict
expired, its epoch or the verifier changed, or the request expired with none held) needs a fresh signature only where
the authorization binds the times:

| Class | A renewal's authorization | Its `verdictValidUntil`, `expiresAt` | Sent by |
|---|---|---|---|
| the debits (`transfer`, `burn`, `refresh`, `unwrap`; the pool's step 1), `poolRagequit` | the operation's own `pqzAuth` / `poolAuth`, unchanged, while the operation is unexpired (it binds the proof, not the times) | the requester's (VS-4) | whoever holds the operation: the SDK, a relayer, the node |
| `disclose` | a fresh `PqzVerifyRequest` by one of VS-3's subjects for its kind | the signer's | the signer (always sealed, VS-20) |
| `poolNoteOut` | a fresh `PqzVerifyRequest` by either authorized subject: the struct's `relayer` (for the node its lane key, PQP-102) or the recipient | the signer's | the signer, or whoever it hands the signed request to |
| `poolNoteIn` (step 2) | a fresh `PqzVerifyRequest` by the depositor's signer, on the wallet side only (its wallet or SDK, or a wallet process of an operator), never a relayer's or the node's key ([NODE-GEN-01](../../node/README.md#NODE-GEN-01)) | the depositor's | the depositor's signer, or the step-2 job's submitter it hands the request to |

**Before a `requestSig`** (C24) the signer checks what it signs: the statement equals the one its own builder rebuilds
from
the entry's struct (for step 2 a struct naming its own deposit and the leaf it re-derives, pool PQP-91), both hashes
recompute (VS-2), the verifier and epoch equal its own reads (ARCH-POS-15), the times follow VS-4's rule within every
signer it lists, the signature it makes stays within any bound it fixed for its own variable-length members when the
request's path was chosen, and, where it holds that admission decision (the SDK that funded a deposit), the signing
list it assembles is one PQP-98 counted: a contribution of a member outside every counted list is not used, so with
`[1]`
counted and `[0, 1]` not, the request carries `[1]` (PQP-98; R5-1, R7-1); a signer with no admission record instead
assembles an admissible list from the contributions it holds, preferring lists without a member whose length it cannot
bound (R8-3): a standalone disclosure, which it sends itself, one whose actual request fits a path to signers reaching
the threshold; a wallet restored through the pool's handoff (PQP-94) leaves the transport and gas fit to the carrier,
whose checks below run over the actual bytes with the parts it holds, and reuses a handed `verdictValidUntil` still
within VS-4's limits so that those parts count (R9-1); and the proof is known valid: its `proofHash` one it recorded
when it proved or verified that statement,
else it runs `pqz-offchain` on the proof against its rebuilt statement first. A proof that fails gets no signature and
the signer proves afresh where it can (a signed request spends the subject's quota at step 11; a refusal is never the
trigger, PQP-100).

**A carrier's checks** (a relayer or submitter dispatching a request whose times it did not choose, e.g. the node with
a depositor's request): before the first dispatch, at a block it reads, `verifier` and `pqzVerifierEpoch` equal the
token's current ones; both times are multiples of 60 and `now < expiresAt ≤ verdictValidUntil`; both are within VS-4's
limits of every signer it will ask (`expiresAt ≤ now + requestMaxSecs`, `verdictValidUntil ≤ now + validMaxSecs`, from
their descriptors); then the authentication VS-3 names for the class, with VS-3's subject (step 2's depositor read from
the deposit record): a `requestSig` over the `PqzVerifyRequest` rebuilt from the statement, proof and class it holds,
under `PURPOSE_PQZ_VERIFY_REQUEST`; a `pqzAuth` or `poolAuth` over the statement and proof as VS-3 checks it (an
`eth_call` either way); and the request, at its actual bytes, fits a path to each signer it will ask (PQP-98's request
side), else that signer is not asked; the signers it reaches, with the parts already held for the same verdict digest
(PQP-105, distinct slots counted once), must reach the threshold with their worst admissible list within the gas fit,
else the request is refused (R6-2, R7-2, R7-3). These are
steps 4, 10 and 12 run early, so a request every signer would refuse is not
dispatched; the carrier never signs, edits or relaxes the request (R1-7).

<a id="PQP-105"></a>**PQP-105 (was VS-74) — A request's lifetime: delivery, usability, expiry, held results.** One rule
for every client
(the SDK, a relayer, the node); a client that holds a verdict may use it whichever request produced it.

- **Delivery.** The client sends the request to each signer it asks (an endpoint, or a sealed row into a store) until
  that signer has taken it: `200`, `202`, or the store accepted the row. Each answer then takes VS-11's action: a
  retryable one (a `404 UNKNOWN_REQUEST` from a signer that had taken it, its restart having lost pending work, VS-23,
  included) sends the same request again while it is usable and before `expiresAt` (a repeat is idempotent, VS-22); a
  transport error fails over (PQP-97) under the same conditions. **On a store** a client cannot tell pending work from
  lost
  work (a missing result row is `ROW_UNKNOWN` either way), and an identical row put again is answered `200` and skipped
  by the poller (VS-38); so every send again through a store (after a retryable refusal row, or where no result row of
  that signer has appeared within `store_resend_secs`, default 60, of its last put) is a fresh seal of the same request
  (new encapsulation, so a new `envelopeId`; the same
  `replySecret(w)`, so the same `resultId(w, enc)` for the same encoding), at most once per `store_resend_secs` and
  before `expiresAt` (R1-11, R2-7). A
  verifier answers it from VS-11's kept key without a second proof check.
- **Usable** while its `verifier` and `pqzVerifierEpoch` are the token's current ones (read at each new block the
  client reads) and either `now < expiresAt` or a verdict over it is held (a single verifier's verdict, or verified
  parts reaching the threshold, PQP-99) whose `validUntil` and epoch are current.
- **At `expiresAt` with no verdict held** dispatch stops (VS-4 refuses new work), but the client keeps its verified
  parts
  and keeps fetching delayed results by id (VS-21, within VS-23's retention) for the same verdict digest while that
  digest's `validUntil` and epoch are current, and assembles them with any later part over that digest (parts combine by
  digest, never by request: a replacement with the same `verdictValidUntil` asks for the same digest). Meanwhile it may
  send a replacement request (PQP-104 for its authorization). The first usable verdict, over the old digest or a
  replacement's, is used: no signature binds when a result was received (D-V9).
- **A held verdict that expires or whose epoch passes** ends the request's use; a new request follows (PQP-104).
- **A change of the token's verifier or epoch**, before the first result or after: the old `(verifier,
  pqzVerifierEpoch)`'s results and parts are
  discarded, never an answer to a request for the new one (VS-11, VS-22), and a request for the new one is sent.
- **What a client keeps** (D-V12): the request, its `replyMaster` (the input of every `resultId(w)` and `resultKey(w)`)
  and
  its verified parts, while a verdict over that request can still be used (its `validUntil` and epoch current), not only
  until `expiresAt`, also after a replacement request is sent and across the client's restart; then it drops them. The
  SDK keeps them in its wallet store, the node in its own ([NODE-STO-11](../../node/store.md#NODE-STO-11)).
- **Pins** (each a required build test of the SDK and of the node): a request expiring at 12:02 with `verdictValidUntil`
  12:10, the verifier unavailable until 12:03: no dispatch after 12:02, a replacement sent at 12:03 and answered; a
  verdict obtained at 12:01 used until 12:10; a two-member quorum both signing by 12:01, one part received before 12:02,
  the second fetched at 12:03 from the direct result endpoint, the verdict assembled with no new request signature; the
  same on a mailbox-only path with the client restarted between 12:02 and 12:03, the second part opened from the kept
  `replyMaster`; a signer answering `202`, restarting and answering `404 UNKNOWN_REQUEST` before `expiresAt`: the
  request
  sent again, one verdict; a verifier switch A (epoch 7) → B (epoch 8) at 12:01 before the first result: the late A
  result discarded, B's verdict used; D-V11's two service pins (VS-11, VS-22): the same proof, service and
  `verdictValidUntil` across a reassignment A (epoch 7) → B → A (epoch 9) before the epoch-7 verdict's `validUntil`,
  answered with a fresh epoch-9 verdict; overlapping epoch-7 and epoch-9 requests with the epoch-7 work finishing last,
  the epoch-9 verdict fetchable under its own key and the epoch-7 one never returned for it.

<a id="PQP-106"></a>**PQP-106 — Node side toward the verifier service and the pool (OPEN, not reviewed).** The node
text this branch carried at commit `3715f6081` and dropped when `docs/node/` returned to `dev`'s (PR #39) text under
[ARCH-POS-35](../../decisions.md#ARCH-POS-35); kept here as proposals for the node's own round, none in force. Each
item names the node rule it would change, its content as it stood, and the review rows (of the verifier-service spec's
Codex review unless marked) it came from.

- **[NODE-JOB-34](../../node/job-api.md#NODE-JOB-34), over the gas fit.** Before a step 2's attachment the node holds
  the job back as `POOL_QUORUM_UNFIT` only when no request size could fit at any digest a replacement could take: for
  every path limit among the verifier's members and for each digest (each still-usable one with the slots of the parts
  the node holds for it, each slot once; a fresh one with none), the members whose results fit and whose request paths
  carry at least that limit, with those slots, either cannot reach the threshold or put the worst admissible list over
  the gas fit. After an attachment the gas rule runs over the members the actual request reaches, with the parts held
  for its digest; once a verdict is held, over the actual encoded bytes (R6-2, R7-2, R8-2, R9-2; R10-3 open: count the
  fresh digest only where a deadline the signers permit gives a digest other than the held ones).
- **[NODE-JOB-34](../../node/job-api.md#NODE-JOB-34), fit before every broadcast.** The parts are assembled by the
  client assembly (PQP-99): a part over its member's committed bound dropped and another member asked; then the final
  encoded transaction, verdict included, against the gas fit (wording only; same content as `dev`).
- **[NODE-JOB-35](../../node/job-api.md#NODE-JOB-35), the attachment's checks.** After the waiting state, the carrier's
  checks (PQP-104) over the job's retained statement, proof and class, the deposit record's depositor as `subject`,
  against every signer the node will ask: verifier and epoch current; both times multiples of 60 with
  `now < expiresAt ≤ verdictValidUntil` and within every asked signer's limits; the `requestSig` over the rebuilt
  `PqzVerifyRequest`; the actual request fits a path to each signer it asks (else that signer is not asked); the
  signers reached, with the parts already held for the same digest counted once per slot, reach the threshold with
  their worst admissible list within the gas fit. A new refusal reason `NO_FITTING_PATH` (the actual request, with the
  parts held for the same digest, reaches too few signers for the threshold, or their worst list is over the gas fit;
  zero dispatches; R6-2, R7-2, R7-3). `SIGNATURE_INVALID` only for a conclusive refusal; a check that cannot conclude
  (an RPC failure, a registry answer `UAVerifyGas`) is `503 RPC_UNAVAILABLE`, the job unchanged and the same attachment
  accepted when posted again (R2-13), with `RPC_UNAVAILABLE` added to the error table's `503` row (R3-12). R10-1 and
  R10-2 open: a `NO_FITTING_PATH` refusal handed back to the restored wallet so it can retry another deadline or list.
- **[NODE-JOB-32](../../node/job-api.md#NODE-JOB-32), check (2).** The key checks on every key the projected link names
  stated as the verifier's VS-18 step 14 (CTR-PQZ-30's checks) through NODE-JOB-33's ownership index and cache (wording;
  under the old ARCH-POS-35 form).
- **[NODE-JOB-36](../../node/job-api.md#NODE-JOB-36), usability and lifetime.** Usability, delivery and resend, the
  expiry transition, held-verdict expiry and the discard on a verifier or epoch change taken from the client's request
  lifetime (PQP-105) instead of stated in the rule; the node keeping its `409`, persistence, returns to
  `POOL_REQUEST_AUTH` / `POOL_QUORUM_UNFIT` and settlement timing; its pins framed as PQP-105's run against the node
  (wording; same content as `dev`).
- **[NODE-STO-11](../../node/store.md#NODE-STO-11), retrieval material.** `signers` records each dispatch's encoding
  (and each later dispatch to another signer, destination or encoding) before it is sent; a restarted node fetches,
  for every sealed signer, both encodings' `resultId(w, enc)` from the one `reply_master` (R3-6, R4-5); direct results
  are fetched by the four-field key (`requestId`, `verifier`, `pqzVerifierEpoch`, `verdictValidUntil`; C18, D-V11, node
  review ALL-23); the material kept while a verdict over the request can still be used (PQP-105). Build test: a mailbox
  accepting a later ABI dispatch of a sealed request, the node stopped before anything else, restarted after
  `expiresAt` with the depositor offline: the ABI part fetched by its `resultId(w, 2)` and used (R4-5).
