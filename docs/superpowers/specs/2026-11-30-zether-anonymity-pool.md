# Zether anonymity pool: a pool modelled on Privacy Pools for classical Zether tokens — design

**Status:** SPECIFIED. Nothing here is built; the spike it rests on is research code, **UNAUDITED**, with an insecure test
SRS. Written 2026-11-30 on branch `zether-anonymity` from the owner's rulings in
[ARCH-POS-31](../../decisions.md#ARCH-POS-31) and its Change of 2026-11-30 (on branch `pqz-anonymity`), ARCH-POS-33 (gas
under EIP-8037, on branch `gas-8037`), the NET-EVM-06 Change of 2026-11-30 (EIP-2537 on every EVM target), the research
note [2026-11-28-zether-anonymity.md](../../research/2026-11-28-zether-anonymity.md) with its §11 spike, the spike's code
(`clients/zether-prover/research/anonymity/`, `smartcontracts/evm/test/research/zether-anonymity/`), its runs
(`runs/2026-11-30-zether-anonymity-*`) and its review (areas F, A, E; every row resolved, owner answers on E-2).
Zether ≠ PQZ: this is the classical Zether pool only; the PQZ pool is a separate design with its own spec.

Rule ids `ZAP-<n>` are this spec's; each normative point carries one. Figures: **[measured]** forge 1.9.0
`isolate = true` at `be015aada` (`runs/2026-11-30-zether-anonymity-summary.txt`) or the file named; **[cited]** from the
source named; **[estimate]** arithmetic over those. A point the rulings do not settle is a **controller call** (§16).

## 1. Rulings this spec follows (owner; not reopened)

From ARCH-POS-31 (2026-11-29) and its Change (2026-11-30), as they bind the Zether pool:

1. A pool is a **token property fixed at creation**, on the classical Zether kinds; Zether and PQZ pools are separate.
2. **Hidden amounts from the start:** the first spec carries the hidden-amount deposit Z-a (a Zether transfer to a NUMS
   sink, a commit-carrying proof, a Σ link). **Public deposits are an option, off by default**, fixed denominations only.
3. Z-a's proof system is chosen at creation: **commit-and-prove PLONK / KZG on the withdraw's reference string, the
   default**, or **LegoGroth16** with its own phase-2 ceremony over a large enough phase 1; the Σ link is the same.
4. The withdraw proof is **PLONK / KZG over BLS12-381**; its reference string is the **EIP-4844 KZG transcript of 2^15 G1
   powers extended by our own contribution**, open to further contributors; a circuit over 2^15 needs a new ceremony.
5. **Withdraw authority is the zero-knowledge proof of `nk` alone**, no UA signature; deposit and ragequit are signed by
   the depositor UA; the context word binds recipient, amount, relayer and fee.
6. **Pool sink:** a NUMS point, no known secret, never rolled or spent, its credits kept in state; it is not a UA.
7. **Auditor link** (deposit ↔ withdraw, `label` encrypted to the auditor key and proven): a creation option, off by
   default.
8. **Delivery records stay in contract state**, wrapped to a **separate payment KEM key version** of the recipient UA.
9. **Regulated kinds may enable the property with `CHAIN_DERIVED` mandatory.** `FORCE` does not reach value in the pool
   (accepted). The issuer excludes a label by a governance call with a non-zero `ref`; ragequit stays open; a frozen
   depositor ragequits to its own account, where the value stays frozen.
10. **Tree depth 32, the last 30 roots accepted.** Association-set provider optional, off by default. Ragequit always
    available.
11. **Ragequit, two values at creation:** default, a withdraw's change note keeps the spender as owner (`owner2 = a`) and
    a deposit made for another owner has no ragequit (a stated limit); option, the depositor may also ragequit a note it
    created for another owner with its signature and the opening, without the owner's `nk`, the nullifier from the
    creator's per-note secret, the leaf index and a per-pool constant, so a ragequit and a withdraw of one note publish
    the same nullifier; **a note may be passed on once only** (a note made by an in-pool transfer keeps its owner), so
    every note stays ragequittable by its depositor.
12. **EIP-2537 is required on every EVM target**; there is no software Zether verify on EVM. Z-1ofN and a software
    BLS12-381 verify are out of scope.

## 2. Scope (SPECIFIED)

In: the token property and its options (§3), state (§4), every entry with named parameters, checks and errors (§5), the
circuits (§6), the Σ links and the commit-and-prove commitment (§7), the setup (§8), regulated kinds (§9), gas (§10),
security and privacy (§11–§12), SDK / node / wallet duties (§13), vectors (§14). Out: a build plan, the PQZ pool, the
hidden-amount **withdraw** (a Σ link to a fresh ElGamal credit, §17 Q2), Z-1ofN, any software BLS12-381 path, non-EVM
families (classical Zether is EVM-only, [CTR-ZTH-52](../../contracts/zether.md#CTR-ZTH-52)).

Changes this spec makes to existing rules when built (each needs its component-doc text then):
[CTR-ZTH-26](../../contracts/zether.md#CTR-ZTH-26) (the sink is not a balance under `totalShielded`, ZAP-14),
CTR-TOK-25 (`ConfidentialConfig` gains `zetherPool`, ZAP-1), [CTR-ZTH-45](../../contracts/zether.md#CTR-ZTH-45) and
CTR-ZTH-34 (new entries on the relay allow-lists), [CTR-ZTH-20](../../contracts/zether.md#CTR-ZTH-20) (the release's
verifier set gains the pool verifiers), [CTR-ZTH-47](../../contracts/zether.md#CTR-ZTH-47) / CTR-GOV-17 (the property on
kinds 10 / 11), [CTR-UA-32](../../contracts/accounts.md#CTR-UA-32)'s neighbour, the payment KEM record (ZAP-54).

## 3. The token property and its creation options (SPECIFIED)

**ZAP-1 — The property.** `ConfidentialConfig` gains one field, `ZetherPoolConfig zetherPool`, valid on kinds 2
`NORMAL_ZETHER`, 3 `WRAPPED_ZETHER`, 10 `NORMAL_ZETHER_REGULATED` and 11 `WRAPPED_ZETHER_REGULATED`; a non-empty value on
any other kind reverts `ConfigFieldForOtherKind`. It is read at `initialize`, stored, and immutable (nothing deployed is
upgraded; a different pool is a different token).

```solidity
struct ZetherPoolConfig {
    bool enabled;                 // false: no pool, every other field must be zero / empty
    uint64[] denominations;       // public deposits (ZAP-17); empty = off, the default
    uint8 ragequitMode;           // 0 LINEAGE (default), 1 CREATOR (ZAP-32)
    bool auditorLink;             // false by default (ZAP-40)
    uint8 associationMode;        // 0 ALL (default), 1 CHAIN_DERIVED, 2 NAMED_ASP (ZAP-44)
    bytes32 aspUA;                // NAMED_ASP only, else 0
    uint8 depositProofSystem;     // 0 CP_PLONK_KZG (default), 1 LEGOGROTH16 (ZAP-29, ZAP-38)
}
```

**ZAP-2 — Creation checks**, in order, each failure `PoolConfigInvalid(uint8 field)` with the field's 1-based position:
disabled with any non-zero field; `denominations` longer than 8, not strictly increasing, a zero entry, or an entry above
the token's `maxDecryptableShielded`; `ragequitMode > 1`; `auditorLink` on a token whose `auditorMode` is `NONE`;
`associationMode > 2`; `CHAIN_DERIVED` on kinds 2 / 3 or anything but `CHAIN_DERIVED` on kinds 10 / 11 (ruling 9;
kinds 2 / 3 have no freeze to exclude by); `aspUA` set without `NAMED_ASP`, or `NAMED_ASP` with `aspUA` zero or not a
registered UA; `depositProofSystem > 1`. The pool needs the release's pool verifiers for every chosen option (ZAP-9);
the token's verifier-support check covers them (`VerifierUnsupportedOnThisChain`).

**ZAP-3 — Fixed at `initialize`:** the sink key `H_pool` (ZAP-5), the pool constant `poolId` (ZAP-6), the empty-tree
root pushed into the root window (ZAP-7), and under `CHAIN_DERIVED` the empty association root.

## 4. State (SPECIFIED)

**ZAP-4 — Namespace.** Pool state lives in the token, in its own ERC-7201 namespace `scaas.zether.pool` (pinned in
`test/v2/layout/`), beside `scaas.zether`. Nothing of it is a UA record.

**ZAP-5 — The sink.** `H_pool = hash_to_curve(msg, DST)`, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`, `msg = chainUid ‖
token(20)`, `DST = "SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"` (zether.md §4's method, `HashToCurve`).
Nobody knows `log_G H_pool`. The sink account is `(sinkC, sinkD)`, both `O` at creation, plus `sinkCount`; every hidden
deposit adds its `(C_out, D_out)`; no entry rolls, debits or proves from it, and no UA id names it. Each deposit's
transfer record `R` stays in state under the token's disclosure mode (CTR-ZTH-38, CTR-ZTH-48) like any transfer's, so
never-lose-ciphertext holds per deposit, not only for the aggregate.

**ZAP-6 — The pool constant.** `poolId = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-ID-V1"), chainUid,
token))) >> 34` (222 bits, so `index + 2^32·poolId < r`). Every nullifier carries it (ZAP-28, ZAP-33).

**ZAP-7 — The note tree.** One append-only Poseidon tree (ZAP-27) of depth 32: `nextIndex` (an index `≥ 2^32` reverts
`TreeFull`), `frontier[32]`, every leaf in state (`leaves[i]`, one slot: a wallet rebuilds a path from state alone), and
a ring of the last 30 roots (`roots[30]`, `rootCount`). Empty subtrees: `z_0 = 0`, `z_{i+1} = hash2(NODE, z_i, z_i)`, held
as code constants; the empty root is in the window from creation. A root is known when it is one of the last
`min(rootCount, 30)` pushed; every insert pushes one. A leaf is `< r` (`NotAField`).

**ZAP-8 — The nullifier set.** `nullifiers[nf]`, one slot, shared by withdraw and ragequit; non-zero means spent. The
slot holds the spend's record for seed recovery (no log needed): `kind (8: 1 withdraw, 2 ragequit) ‖ changeIndex (32)
‖ w (64) ‖ fee (64)`. `nf` is `< r` (`NotAField`).

**ZAP-9 — Verifying keys.** The pool verifiers are the release's, one canonical set fixed at deployment
([CTR-ZTH-20](../../contracts/zether.md#CTR-ZTH-20)); the creator never names one. One key per circuit variant: the
withdraw for each `ragequitMode × (association on / off) × auditorLink` (8 keys), the ragequit for each `ragequitMode`
(2), the deposit for each `depositProofSystem` (2). Each key states its transcript hash (§8).

**ZAP-10 — Deposit records**, keyed by `label` (ZAP-24): `depositor (bytes32) ‖ leafIndex (u32) ‖ source (u8: 1 hidden,
2 public) ‖ denomination (u64, public only) ‖ salt (bytes16) ‖ entryRef (bytes32, hidden only) ‖ excluded (bool)`, three
slots. A label already present reverts `LabelTaken`.

**ZAP-11 — Delivery records**, in state by SSTORE2: `deliveryCount`, `deliveries[i] = (leafIndex, pointer)`; the data is
`kemScheme ‖ kemCt ‖ viewTag ‖ sealed` (ZAP-55). No field names the recipient.

**ZAP-12 — Association state** (`CHAIN_DERIVED`): a second depth-32 tree of association leaves `hash2(ASSOC, label, 0)`
in deposit order (frontier, the last 30 roots `assocRoots[30]`, `assocEpoch`); the leaves are derivable from the deposit
records and are not stored again. `NAMED_ASP`: a ring of the last 30 roots the ASP posted (`aspRoots[30]`, `aspSeq`).

**ZAP-13 — Auditor link records** (option on): per withdraw, `auditorLinks[nf] = (pointer, keyEpoch)`, the data
`C_a ‖ D_a ‖ C_cp` (384 B, SSTORE2), `keyEpoch` the auditor key's epoch of [CTR-ZTH-95](../../contracts/zether.md#CTR-ZTH-95).

**ZAP-14 — Accounting.** A hidden deposit moves value from the depositor's `acc` into the sink: `totalShielded` does not
move. A public deposit moves `d·shieldScale` public units from the depositor to `SHIELD_POOL` and adds `d` to
`totalShielded` (the `maxShielded` cap as `mtxShield`). A payout on the `PUBLIC` leg and every relayer fee move public
units out of `SHIELD_POOL` (`_poolMove`) and subtract from `totalShielded`; a payout on the `ZETHER` leg adds `[w]G` to the
recipient's `pending` (no units move, `totalShielded` unchanged). The sink is never debited, so CTR-ZTH-26's "every
balance ≤ `totalShielded`" excepts it (the sink never proves). `_poolMove` reverts on an insufficient `SHIELD_POOL`
balance, a backstop under the proofs. Invariant tested: Σ deposits = Σ (w + fee) + Σ ragequits + Σ live note values, and
`balanceOf(SHIELD_POOL) == totalShielded·shieldScale` (CTR-ZTH-51).

## 5. Entry points (SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing, ARCH-POS-29), `nonReentrant`, checks before effects,
and relayable by anyone with a fee of 0 too: called directly by any account, or through the base's self-call like every
Zether entry (CTR-ZTH-34; outer fee `NONE` or `FIXED`, [CTR-ZTH-07](../../contracts/zether.md#CTR-ZTH-07)). Signed entries
are typed EIP-712 under the token's own domain (name, version, `chainid`, `verifyingContract`) with `chainUid` in the
struct ([CTR-ZTH-36](../../contracts/zether.md#CTR-ZTH-36)); the token builds each struct from the entry's arguments,
hashing every `bytes` and nested object itself (as `PqzAuth`'s `proofHash`), so no caller-supplied hash is trusted. Every
pool signature goes through `registry.requireAuthorized(ua, PURPOSE_ZETHER_POOL, digest, auth)` with
`PURPOSE_ZETHER_POOL = keccak256("scaas.ua.purpose.zether-pool.v1")`. Points are `IZetherToken.G1` (EIP-2537, 128 B).
Typehashes are pinned (`*TypehashIsPinned`). Common checks, first on every entry: the pool enabled (`PoolDisabled`),
`chainUid` equal (`ChainUidMismatch`), `block.number ≤ validUntilBlock` (`Expired`).

### 5.1 Hidden deposit Z-a

```solidity
function mtxPoolDepositHidden(
    ZetherMulti calldata t,             // the transfer: one leg, to the sink
    bytes calldata transferProof,       // Zether's transfer proof (CTR-ZTH-18)
    bytes32 leaf,                       // cm (ZAP-28)
    bytes16 salt,                       // rho's seed salt (ZAP-53)
    ZetherPoolSigma calldata sigma,     // the Σ link (ZAP-39)
    bytes calldata depositProof,        // CP-PLONK or LegoGroth16, by the token's option
    ZetherPoolDelivery calldata delivery, // empty for a self-deposit
    uint64 validUntilBlock,
    IUARegistry.UASig calldata auth     // the depositor Zether UA's Schnorr
) external returns (bytes32 label);

struct ZetherPoolSigma { G1 cCp; G1 a1; G1 a2; uint256 zV; uint256 zS; uint256 zR0; uint256 zR1; }
// signed: ZetherPoolDepositHidden(bytes32 chainUid,bytes32 depositor,bytes32 transfer,bytes32 transferProofHash,
//   bytes32 leaf,bytes16 salt,bytes32 sigmaHash,bytes32 depositProofHash,bytes32 deliveryHash,uint64 validUntilBlock)
```

**ZAP-15 — Checks, in order.** (1) common checks; `PAUSE` on a regulated kind (the kind's error). (2) `t.legs.length == 1`
(`PoolDepositLegs`), `t.legs[0].yTo == H_pool` (`PoolSinkKey`), `t.decoyFee == 0` (`PoolDecoyFee`). (3) `depositor =
toUA(t.yFrom)` is a registered Zether UA, `kindOf == 0x0141` (`AccountNotRegistered`). (4) `leaf < r` (`NotAField`);
the delivery well formed (ZAP-55). (5) `label` computed (ZAP-24), absent (`LabelTaken`). (6) The signature: `transfer =
hashStruct(t)` (the typed `ZetherMulti` of typed-signing C3), `transferProofHash = keccak256(transferProof)`,
`sigmaHash = keccak256(abi.encode(sigma))`, `depositProofHash = keccak256(depositProof)`, `deliveryHash` (ZAP-55, zero
when empty); `requireAuthorized(depositor, …)`; failure is the registry's `UAUnauthorized`. (7) The transfer's own
checks and verify exactly as `mtxConfidentialTransfer` in the token's disclosure mode (accSeq, sendCounter, the regulated
sender hooks `F`, auditor rules of CTR-ZTH-42 / 49, `StaleAccSeq` and the rest unchanged), with the sink key as the
receiver key. (8) `ctx = digest mod r`; the deposit proof under the token's key with public inputs `(leaf, label, ctx)`
and the commitment `sigma.cCp` (ZAP-29; `BadProof`, `PrecompileMissing`). (9) The Σ link (ZAP-39; `BadSigma`).

**ZAP-16 — Effects.** The transfer's effects with the sink in place of `pending_t`: `acc_f` debited, `sinkC += C_out`,
`sinkD += D_out`, `sinkCount++`, `sendCounter_f++`, the record `R` (and memo) stored under `entryRef`, the inner fee to
`t.beneficiaryUA` (the relayer's pay, CTR-ZTH-05); the deposit record (ZAP-10, source hidden); `leaf` inserted; under
`CHAIN_DERIVED` the association leaf inserted (admission, ZAP-45); the delivery record if any; event
`PoolDeposited(label, depositor, leafIndex, source, entryRef)`. One transfer credit makes exactly one leaf, in the same
transaction (review F-4): no entry names a past sink credit.

### 5.2 Public deposit Z-c (option)

```solidity
function mtxPoolDepositPublic(
    bytes32 depositor, uint64 denomination, bytes32 rightPair, bytes16 salt, uint64 nonce,
    ZetherPoolDelivery calldata delivery, uint64 validUntilBlock, IUARegistry.UASig calldata auth
) external returns (bytes32 label);
// signed: ZetherPoolDepositPublic(bytes32 chainUid,bytes32 depositor,uint64 denomination,bytes32 rightPair,
//   bytes16 salt,uint64 nonce,bytes32 deliveryHash,uint64 validUntilBlock)
```

**ZAP-17 — Checks, in order.** Common checks; `denominations` non-empty (`PublicDepositsOff`); `PAUSE`; `denomination` in
the list (`DenominationUnknown`); `rightPair < r` (`NotAField`); `nonce == poolNonce[depositor]` (`PoolNonce`); the
delivery well formed; `label` computed and absent; `requireAuthorized(depositor, …)` (any registered SIGNING UA or `msig`:
the public side of a Zether token may be any UA, CTR-ZTH-51); the regulated payer hooks `F` on the depositor.

**ZAP-18 — Effects.** `poolNonce[depositor]++`; `denomination·shieldScale` public units `depositor → SHIELD_POOL`
(`_uaMove`), `totalShielded += denomination`; the leaf `hash2(LEAF, hash2(PAIR, denomination, label), rightPair)`
computed on chain with the contract's own `denomination` and `label` (review F-7) and inserted; the deposit record
(source public); association insert under `CHAIN_DERIVED`; the delivery record; `PoolDeposited`.

### 5.3 Withdraw

```solidity
function mtxPoolWithdraw(
    ZetherPoolWithdraw calldata w,
    ZetherPoolDelivery calldata delivery,   // CREATOR only, an in-pool transfer's note; else empty
    ZetherPoolAuditorLink calldata link,    // auditorLink only; else zero
    bytes calldata proof
) external;

struct ZetherPoolWithdraw {
    bytes32 chainUid; bytes32 root; bytes32 aspRoot; bytes32 nullifier; bytes32 changeLeaf;
    uint8 leg;            // 1 PUBLIC (public units), 2 ZETHER (a public-amount credit to a Zether UA's pending)
    bytes32 recipient; uint64 amount; bytes32 relayer; uint64 fee; uint64 validUntilBlock;
}
struct ZetherPoolAuditorLink {
    G1 cA; G1 dA; G1 cCp; G1 a1; G1 a2; G1 a3; uint256 zL; uint256 zT; uint256 zR0; uint256 zR1;
}
// typed: ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)
```

**ZAP-19 — The context word** is `ctx = uint256(digest) mod r`, `digest` the EIP-712 digest of
`ZetherPoolWithdrawCtx` under the token's domain: chain (`chainid`, `chainUid`), token, pool (the token), root, `aspRoot`,
nullifier, change leaf, leg, recipient, amount, relayer, fee, expiry, and the hashes of the delivery record and the
auditor link (zero when empty). It is computed by the contract, never taken from calldata. The spike's
`keccak(recipient, w, relayer, fee)` binds no chain, pool or expiry and is not carried (review F-5).

**ZAP-20 — Checks, in order** (no signature: the proof of `nk` is the authority, ruling 5). (1) Common checks; `PAUSE`.
(2) `leg ∈ {1, 2}` (`PoolLeg`); `recipient` non-zero and neither `SHIELD_POOL` nor `UA_POOL` (`PoolPayee`); `PUBLIC`: a
native id or a registered SIGNING UA, as `mtxUnshield`'s recipient (CTR-ZTH-51); `ZETHER`: a registered Zether UA
(`AccountNotRegistered`); `relayer == 0` ⇒ `fee == 0` (`FeeWithoutRelayer`). (3) `nullifier < r`, `changeLeaf < r`
(`NotAField`). (4) `root` known (`UnknownRoot`); under `ALL` `aspRoot == 0` (`AspRootForbidden`), else `aspRoot` in the
association or ASP window (`UnknownAspRoot`). (5) `nullifiers[nullifier] == 0` (`NullifierSpent`). (6) `delivery`
non-empty only under `CREATOR` (`DeliveryForbidden`) and well formed (ZAP-55); `link` present exactly when
`auditorLink` is on (`AuditorLinkRequired`, `AuditorLinkForbidden`). (7) Regulated hooks: `R` on a `PUBLIC` recipient;
`F` and `R` on a non-zero relayer (a frozen or denied account takes no relayer fee, CTR-AS-05, CTR-GOV-17). (8) `ctx`;
the proof under the token's withdraw key with the public inputs of ZAP-30 (`BadProof`, `PrecompileMissing`); the auditor
link's Σ (ZAP-40; `BadAuditorLink`). The root scan and the nullifier read revert before the verify, so a stale proof
costs little.

**ZAP-21 — Effects.** `nullifiers[nullifier] = (1, changeIndex, amount, fee)`; `changeLeaf` inserted (a zero change is
inserted too, so a full withdraw looks like a partial one); the delivery record; the auditor link record; then the
payouts: `PUBLIC` `amount·shieldScale` `SHIELD_POOL → recipient`, `ZETHER` `pending[recipient] += [amount]G`,
`pendingSeq++`; `fee·shieldScale` `SHIELD_POOL → relayer`; accounting per ZAP-14; event
`PoolWithdrawn(nullifier, leg, recipient, amount, relayer, fee, changeIndex)`. A zero-value withdraw (`amount = fee = 0`)
is allowed: refusing it would stop no window griefing (ZAP-60) and it refreshes a note (controller call).

### 5.4 Ragequit

```solidity
function mtxPoolRagequit(
    bytes32 label, uint32 leafIndex, uint64 amount, bytes32 nullifier, uint64 validUntilBlock,
    bytes calldata proof, IUARegistry.UASig calldata auth
) external;
// signed: ZetherPoolRagequit(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,
//   bytes32 proofHash,uint64 validUntilBlock)
```

**ZAP-22 — Checks, in order.** Common checks (no `PAUSE` check: ragequit stays open, ruling 9 and 10; controller call);
the deposit record of `label` exists (`LabelUnknown`); `leafIndex < nextIndex` (`LeafUnknown`); `nullifier < r`
(`NotAField`); unspent (`NullifierSpent`); `requireAuthorized(record.depositor, …)` (only the recorded depositor; an
excluded label is accepted; the freeze hook does not apply: a frozen depositor ragequits, ruling 9); `ctx = digest mod r`; the proof under the ragequit key with public inputs
`(leaves[leafIndex], leafIndex, label, amount, nullifier, poolId, ctx)` (ZAP-31). The stored leaf is read from state, so
no membership path and no association set are needed.

**ZAP-23 — Effects.** `nullifiers[nullifier] = (2, 0, amount, 0)`; nothing is inserted; the payout to the depositor by
the label's source: hidden → `pending[depositor] += [amount]G` (a public-amount credit to its own Zether account);
public → `amount·shieldScale` `SHIELD_POOL → depositor`. A frozen depositor receives it; it stays frozen there
(CTR-GOV-17). Event `PoolRagequit(label, depositor, nullifier, amount)`. A ragequit reveals the deposit, the note it
spends and (for a change note) the withdraws that left it.

### 5.5 Labels

**ZAP-24 — The label is the contract's.** `label = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-LABEL-V1"),
chainUid, token, depositor, source, nonce))) mod r`, `nonce` the transfer's `sendCounter` on a hidden deposit (known when
proving, unique per Zether UA) and `poolNonce` on a public one. A depositor never chooses it; it is public at deposit and
a public input of the deposit proof, and the Σ transcript absorbs it. Deriving it from the depositor's own counter, not a
global counter, keeps concurrent hidden deposits from invalidating each other's proofs (controller call).

### 5.6 Governance and ASP

```solidity
function poolExclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings) external;      // CHAIN_DERIVED
function mtxPoolSetAspRoot(bytes32 root, uint64 seq, uint64 validUntilBlock, IUARegistry.UASig calldata auth)
    external;                                                                                     // NAMED_ASP
```

**ZAP-25 — Exclusion** (`CHAIN_DERIVED`, kinds 10 / 11): authorized as `freeze` is, the holder of governance bit 5
`FREEZE` (directly or through `GovernanceRouter`; controller call: exclusion is the pool side of a freeze). Checks: `ref ≠
0` (the kind's `RefZero`), label known (`LabelUnknown`), not excluded (`LabelExcluded`), `siblings` are the association
leaf's current path (the computed old root equals the current association root, else `AssociationPathStale`; retry
after a deposit). Effects: `excluded = true`; the leaf set to 0 and the root recomputed, each frontier node on the path
rewritten; the association window restarts with that root alone (`assocEpoch++`: every earlier association root is
void, review E-2 of the PQZ pool, the same class); event `PoolLabelExcluded(label, ref)`.

**ZAP-26 — ASP root** (`NAMED_ASP`): signed by `aspUA` (`ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,
uint64 validUntilBlock)`), `seq == aspSeq + 1` (`AspSeq`), `root < r`; pushed into the ASP ring. The ASP's tree uses the
association leaf form of ZAP-12 at positions of its choice.

## 6. Circuits and their statements (SPECIFIED)

**ZAP-27 — The hash.** Poseidon over BLS12-381 `Fr`: `t = 3`, S-box `x^5`, `R_F = 8`, `R_P = 57` (the reference instance
`poseidonperm_x5_255_3.sage`, IAIK `hadeshash` [cited]); `hash2(tag, x, y) = perm([tag, x, y])[1]`. Tags: `OWNER 1`,
`PAIR 2`, `LEAF 3`, `NF 4`, `NODE 5` (the spike's), `PASSED 6`, `RHO 7`, `ASSOC 8` (new). The constants are regenerated
once from the Grain LFSR (`generate_parameters_grain.sage 1 0 255 3 8 57 <r>`) and their equality with the hash-pinned
reference file is recorded with a KAT in Rust and Solidity; the published full-round margin stays, no reduced-round or
`*_optimized` form without a KAT (review F-8). Every input word is `< r`.

**ZAP-28 — Note, leaf, owner, nullifier.** A note is `(v, label, a, ρ)` with `a = hash2(OWNER, nk, 0)`; leaf `cm =
hash2(LEAF, hash2(PAIR, v, label), p)` with the right pair `p = hash2(PAIR, a, ρ)` (under `CREATOR`, `p` takes tag
`PASSED` for a passed-on note, ZAP-33). Nullifier under `LINEAGE`: `nf = hash2(NF, nk, index + 2^32·poolId)`, `index`
the spent leaf's position (review F-2: two leaves with one opening have two nullifiers; `poolId`: one `(nk, index)` in two
pools never shares one; one gate on the measured circuit, controller call consistent with the PQZ pool's E-4).

**ZAP-29 — Deposit statement** (both proof systems). Public: `leaf`, `label`, `ctx`; committed: `v` (in `cCp`, ZAP-38);
witness: `p`. Constraint: `leaf = hash2(LEAF, hash2(PAIR, v, label), p)`. No range check: `v` is the transfer's amount,
in `[0, 2^64)` by the transfer's range proof and `≤ 2^54` by CTR-ZTH-26, and the Σ link ties the two. About 2 `hash2`
(≈ 390 gates TurboPlonk; domain 2^9) [estimate].

**ZAP-30 — Withdraw statement, `LINEAGE`** (the spike's relation, review fixes included, plus `poolId`). Public, in this
order: `root, nf, changeLeaf, w, fee, ctx, poolId`, then `aspRoot` with association; with the auditor link one committed
value `label` (ZAP-40). Witness: `v, label, nk, ρ, ρ′`, the path and its 32 bits. Constraints: `a = hash2(OWNER, nk, 0)`;
`cm = leaf(v, label, a, ρ)` reaches `root` through the path, each bit boolean by its own gate (the select gadget is written
for any bit, never relying on the library's witness check); `index` packed from the bits; `nf = hash2(NF, nk, index +
2^32·poolId)`; `change = v − w − fee` with `w`, `fee`, `change ∈ [0, 2^64)`; `changeLeaf = leaf(change, label, a, ρ′)`:
**the change note keeps the spender's `a`** (ruling 11, review E-2); with association, `hash2(ASSOC, label, 0)` reaches
`aspRoot` through a second path (positions free: one label has one association leaf). One gate on zero wires keeps every
selector commitment live (review A-12). Size: 8,185 gates measured, 8,186 with `poolId` (domain 2^13); with association
≈ 14.6 k (domain 2^14) [estimate].

**ZAP-31 — Ragequit statement, `LINEAGE`.** Public: `leaf, index, label, v, nf, poolId, ctx`. Witness: `nk, ρ`.
Constraints: `a = hash2(OWNER, nk, 0)`, `leaf = leaf(v, label, a, ρ)`, `nf = hash2(NF, nk, index + 2^32·poolId)`. The same
nullifier as the note's withdraw, so whichever lands first wins. A deposit made for another owner has no ragequit under
`LINEAGE` (ruling 11). ≈ 5 `hash2`, domain 2^10 [estimate].

**ZAP-32 — `ragequitMode`.** `LINEAGE` (default): ZAP-30, ZAP-31. `CREATOR` (option): ZAP-33.

**ZAP-33 — `CREATOR` statements.** The leaf's right pair carries a flag `passed`: `p = hash2(T, a, ρ)` with `T = PAIR` for
`passed = 0`, `T = PASSED` for `passed = 1`. `nf = hash2(NF, ρ, index + 2^32·poolId)`: from the per-note secret its creator
chose. Withdraw (public inputs as ZAP-30): spend authority stays `a = hash2(OWNER, nk, 0)`; a boolean witness `x` (an
in-pool transfer) with `x·passed = 0`; `owner2 = x ? o2 : a`; `passed2 = passed + x`; `ρ′ = passed ? hash2(RHO, ρ, 0) :
ρ′_free`; `changeLeaf = hash2(LEAF, hash2(PAIR, change, label), hash2(T(passed2), owner2, ρ′))`. So a note made for
another owner (at deposit with `passed = 1`, or by an in-pool transfer) keeps its owner, passes on no further, and its
change secret derives from the secret its creator knows: the depositor can open, and ragequit, every note of its label's
line (ruling 11's "every note stays ragequittable by its depositor"; the `passed` flag and the derived `ρ′` are the
controller's construction of that ruling). Ragequit: public as ZAP-31; witness `a, ρ, passed`; `leaf = hash2(LEAF,
hash2(PAIR, v, label), hash2(T(passed), a, ρ))`, `nf` as above; no `nk`. Size: the withdraw ≈ 8.4 k (one more `hash2`,
domain 2^14), with association ≈ 14.9 k; the ragequit ≈ 4 `hash2` [estimate]. A depositor that marks a note for another
owner `passed = 0` only loses its own ragequit of the later hops (a wallet rule sets it).

**ZAP-34 — The size budget.** Jellyfish needs `n + 3` G1 powers for a domain of `n`, so under the 32,768-power transcript
the largest domain is 2^14 (16,384 gates). The largest variant (`CREATOR`, association, auditor link) is ≈ 14.9 k plus the
committed value [estimate], ≈ 1.4 k under it. A circuit change that crosses 2^14 needs a new ceremony (ruling 4) or a
PLONK variant whose masking fits the domain; the build measures every variant's gate count and pins it.

**ZAP-35 — Proof system and transcript.** Jellyfish TurboPlonk with KZG over BLS12-381 (`jf-plonk` 0.8.0, MIT, arkworks 0.5
under the ARCH-POS-30 exception the spike records); `SolidityTranscript` with the verifying-key header widths pinned as the
spike's `PoolTranscript` (`u32` field bits, `u64` domain size, `u64` input count, 12 zero bytes; review A-1), tested
against the verifier's bytes on every prover target, wasm32 included. The prover's blinding comes from fresh randomness
(a fixed seed only under a test feature; review E-5). A commitment `cCp` (ZAP-38) is absorbed after the public inputs and
before the first challenge.

**ZAP-36 — The `< r` checks.** The verifier refuses every public input `≥ r`: a soundness guard, because the
challenges hash the raw 32 bytes while the linearisation reduces them, so a proof whose transcript absorbs `nf + r`
verifies when the check is missing, and `nullifiers[nf + r]` is a fresh slot (review F-1, forged fixture `aliasNullifier`). It refuses
every proof evaluation `≥ r` (canonical encoding; fixture `aliasPermNext`), every Σ scalar `≥ r`, a zero challenge, and
every field word of an entry `≥ r` before the verify (`NotAField`). Every proof and Σ point goes through G1MSM (EIP-2537's
subgroup check; G1ADD alone would not check it). A short or long proof is `BadProof`.

**ZAP-37 — Precompile calls.** A precompile answer of the wrong length is `PrecompileMissing`, never read as zeros ("success,
empty" would make G1MSM's results the identity and pass the pairing; review A-10). The pool verifier forwards `gas()` as
the Zether verifiers do ([CTR-ZTH-15](../../contracts/zether.md#CTR-ZTH-15)): the spike's fixed bounds (review A-2) assume
the EIP-2537 prices of one chain, which this design may not (controller call); a proof's validity reads no state, so the
node's simulation (ZAP-57) is exact and a malformed proof is refused before sending.

## 7. The Σ links and the commit-and-prove commitment (SPECIFIED)

**ZAP-38 — The commitment.** CP-PLONK (the default): `cCp = [π(τ)]_1 = v·B_1 + r_0·B_2 + r_1·B_3` with `π = v·L_j +
(r_0 + r_1·X)·Z_H`, `B_1 = [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ·Z_H(τ)]_1`, `j` the row of the committed wire,
derived from the transcript (§8) and pinned with the key. **Two blinders, one more than the openings:** the proof opens
`π` at `ζ`; with one blinder (`π = v·L_j + r·b`, `b` vanishing at `ω^j`) `cCp − (π(ζ)/b(ζ))·[b(τ)]_1` is a known multiple of a public point and `v ≤ 2^54` falls to
baby-step giant-step (review F-3); with two, `cCp` keeps the uniform `r_1` on the independent base `B_3 − ζ·B_2`.
`B_2` and `B_3` vanish at `ω^j`, so the linked value is the wire's. The construction (LegoSNARK's CP-PLONK or a BSB22-style
commitment) and whether its own proof of knowledge is still needed beside the Σ-proof are a cryptography-review item
before build (review F-3, UNSURE). LegoGroth16 (the option): `D = v·B_1 + r·B_2` with the bases of its own setup,
never opened.

**ZAP-39 — The deposit Σ link.** Knowledge of `(v, s, r_0, r_1)` with `C_out = v·G + s·H_pool` and `cCp = v·B_1 + r_0·B_2 +
r_1·B_3` (LegoGroth16: `r_1 = 0`, no `B_3`; `zR1` must be 0). Prover: `a1 = k_v·G + k_s·H_pool`, `a2 = k_v·B_1 + k_0·B_2 +
k_1·B_3`; `e` from the transcript; `zV = k_v + e·v`, `zS = k_s + e·s`, `zR0 = k_0 + e·r_0`, `zR1 = k_1 + e·r_1`. Verifier:
`zV·G + zS·H_pool == a1 + e·C_out` and `zV·B_1 + zR0·B_2 + zR1·B_3 == a2 + e·cCp`, each as one G1MSM; `cCp ≠ O`. Transcript:
zether.md §5's, initialised with `"SCAAS-ZETHER-POOL-SIGMA-V1"`, absorbing first `chainUid`, `chainid`, the token, the
deposit digest, `G`, `H_pool`, the bases, `C_out`, `D_out`, `cCp`, `leaf`, `label`, the depositor UA and `entryRef`, then
`a1`, `a2`; so neither proof can be paired with another deposit (review F-4). Binding rests on nobody knowing a relation
among `G`, `H_pool` and the bases: `H_pool` is NUMS; the bases are the setup's, so the link is as sound as the setup.
`cCp`, `a1`, `a2` and 4 scalars, 512 B as named fields [estimate].

**ZAP-40 — The auditor link** (option). The withdraw commits `label` (`cCp` on the withdraw key's bases) and carries an
ElGamal ciphertext to the token's current auditor key `Y_a`: `dA = t·G`, `cA = label·G + t·Y_a`. Σ: knowledge of `(label,
t, r_0, r_1)`: `a1 = k_t·G`, `a2 = k_l·G + k_t·Y_a`, `a3 = k_l·B_1 + k_0·B_2 + k_1·B_3`; checks `zT·G == a1 + e·dA`,
`zL·G + zT·Y_a == a2 + e·cA`, `zL·B_1 + zR0·B_2 + zR1·B_3 == a3 + e·cCp`; transcript as ZAP-39 with the label
`"SCAAS-ZETHER-POOL-AUDIT-V1"` and the withdraw's `ctx`. `dA` fixes `t`, so the auditor's own knowledge of `x_a` does not
weaken binding. `(cA, dA, cCp)` stay in state (ZAP-13). The auditor computes `[label]G = cA − x_a·dA` and matches it
against `[label_i]G` of the public labels: a proven ciphertext in state, CTR-ZTH-09's ordinary flow, no decryption
oracle. Every withdraw of such a token carries the link, whatever `auditorMode`'s per-transfer choice (controller call).

## 8. Setup (SPECIFIED)

**ZAP-41 — The withdraw and CP-PLONK reference string** (ruling 4). Start: the 2^15 sub-transcript of the EIP-4844 KZG
ceremony (`ethereum/kzg-ceremony` `transcript.json`, 32,768 G1 and 65 G2 powers, 141,416 contributions, 2023-01-13 to
2023-08-08 [cited, research note §11.4]). Our contribution: a secret `s` from a CSPRNG on an offline machine; every G1
power `i` times `s^i`, every G2 power `j` times `s^j`; published with `[s]_2` and the ceremony's update checks
(`e([τ′]_1, [1]_2) = e([τ]_1, [s]_2)` for the first power and the random-linear-combination check of consecutive powers
in G1 and G2, as `kzg-ceremony-specs`); `s = 0` and identity points refused; `s` destroyed. Further contributors append
the same way. A release pins one final transcript by its sha256 and generates its keys from it; a later contribution
gives new keys and a new release version (the factory catalogue), never a change to a token.

**ZAP-42 — Verification**, by anyone, with open tools: (1) the existing verifier (`kzg-ceremony-verifier`) over the whole
EIP-4844 chain, (2) the update checks of our and every later step, (3) a deterministic generator recomputes the
verifying keys, the CP bases `B_1..B_3` and the release's constants from the pinned transcript and the circuits; the
generator's output is a vector (§14) and CI checks it as the spike's `gen_params --check`. Security: the published proofs
of updatable setups without a final random beacon are in the algebraic group model with a random oracle; the last
contributor can bias the string but not break it; sound if one participant, us included, was honest.

**ZAP-43 — LegoGroth16** (the deposit option): a phase 1 with Groth16's terms (`τ^i` in G1 and G2, `ατ^i`, `βτ^i`) of at
least the deposit circuit's size, extended by our contribution as ZAP-41: the Zcash Powers of Tau (BLS12-381, 2^21, 87
contributions [cited §11.4]; the EIP-4844 transcript has no `α`, `β` terms and 65 G2 powers, so it does not serve); then a
circuit-specific phase-2 MPC of our own, open to contributors, sound if one is honest, rerun whenever the deposit circuit
changes (controller call for the phase-1 choice: the one transcript with Groth16 terms obtained and verifiable; Filecoin's
was unreachable).

## 9. Regulated kinds and `CHAIN_DERIVED` (SPECIFIED)

**ZAP-44 — Association modes.** `ALL`: the set is every deposit, no second proof. `CHAIN_DERIVED`: deposits the contract
admitted and has not excluded. `NAMED_ASP`: a root the named ASP UA posts (an outside party only when the creator names
one; off by default). Kinds 2 / 3 take `ALL` or `NAMED_ASP`; kinds 10 / 11 take `CHAIN_DERIVED` only (ZAP-2). The ruling
names kinds 12 / 13 under "shared by both pools"; their Zether counterparts are 10 / 11 (controller reading).

**ZAP-45 — Admission.** On kinds 10 / 11 a deposit lands only past the kind's sender hooks (`FREEZE` and `DENYLIST` stop
the proof's sender of the transfer and the public payer; `PAUSE` stops deposits), so every landed deposit is admitted:
its association leaf is inserted in the same transaction and its record says so. Under `PAUSE` deposits and withdraws
stop (they move value like a transfer and an unshield); ragequit and exclusion stay open (controller call).

**ZAP-46 — Exclusion and exit.** ZAP-25. An excluded label's notes can no longer withdraw (membership fails under every
association root after the exclusion, the window restarted); its depositor ragequits (ZAP-22), publicly, to its own
account; a frozen depositor's payout stays frozen. An exclusion is visible before it lands and a withdraw needs no UA,
so the issuer needs a private submission path (ZAP-58).

**ZAP-47 — Recipients and relayers on 10 / 11.** A credit is never refused for a freeze: a frozen recipient may receive a
withdraw. The `PUBLIC` leg applies the receiver check `R` (`DENYLIST`, `KYC`); the `ZETHER` leg is a shielded credit and
is not checked (CTR-GOV-17). A frozen or denied relayer is refused (it would receive a fee). `FORCE` acts on public
balances only and does not reach value in the pool: an accepted risk (ruling 9).

## 10. Gas (SPECIFIED; ARCH-POS-33)

A transaction fits when its regular gas ≤ the chain's per-transaction cap (2^24 where EIP-7825 applies) and regular + state
≤ the block gas limit. The spike's forge rows give regular and EIP-8037 state gas apart.

| Figure | Regular | State | Tag |
|---|---|---|---|
| PLONK verify, its own transaction | 487,432 | — | [measured] `test_gas_verify` |
| One `hash2` as a transaction / per permutation inside one | 84,978 / 69,185 | — | [measured] `test_gas_hash2` |
| Insert, ring full / ring filling / first insert | 2,689,693 / 2,713,983 / 2,738,273 | 97,920 / 195,840 / 3,427,200 | [measured] `test_gas_steady`, `test_gas_insert`, `test_gas_firstInsert` |
| Withdraw, pool part, ring full / filling | 3,176,735 / 3,215,260 | 195,840 / 293,760 | [measured] `test_gas_withdraw` |
| Zether transfer `M = 1`, BUNDLE, auditor on | 3,976,535 (execution; regular and state not apart, before ARCH-POS-33's re-measure) | — | [measured] zether.md §19 (a) |
| `mtxRollOverSigned` (one Zether Schnorr via `requireAuthorized`) | 207,962 | — | [measured] zether.md §19 |
| Proof 1,984 B; withdraw 8,185 gates, domain 2^13, 8,195 G1 powers | | | [measured] `bin/gen` |

Per entry [estimate unless tagged], at the default options:

| Entry | Regular | State | Fits 2^24 |
|---|---|---|---|
| Hidden deposit, CP-PLONK, `ALL`, self | transfer 3.98 + Schnorr ≈ 0.15 + CP verify ≈ 0.55 + Σ ≈ 0.08 + insert 2.69 + record ≈ 0.05 ≈ **7.5 M** | leaf + record ≈ 0.39 M, + the transfer's record `R` | yes |
| … LegoGroth16 | ≈ 7.2 M | as above | yes |
| … `CHAIN_DERIVED` (association insert) | ≈ 10.2 M | + ≈ 0.1 M | yes |
| … with a delivery record | + ≈ 0.07 M (1,691 B calldata, SSTORE2 create) | + ≈ 2.59 M (1,691 B × 1,530) | yes |
| Public deposit | ≈ 2.9 M + the depositor kind's signature (ML-DSA without precompile can add several M, CTR-UA-23) | ≈ 0.39–0.49 M | yes |
| Withdraw, `PUBLIC` leg, `ALL` | 3.18 [measured pool part] + leg, `ctx`, `poolId` ≈ 0.07 ≈ **3.25 M** | 0.20 M (+ 97,920 per new balance slot) | yes |
| … with association | ≈ 3.3 M | as above | yes |
| … `CREATOR` in-pool transfer with delivery | ≈ 3.35 M | + ≈ 2.59 M | yes |
| … auditor link | + ≈ 0.16 M (Σ, CP opening) | + ≈ 0.6 M (384 B) | yes |
| Ragequit | verify ≈ 0.49 + payout ≈ 0.05 + the signature ≈ **0.7 M** | 97,920 | yes |
| Exclusion | ≈ 2.4 M (32 hashes, siblings, frontier rewrites) | — | yes |
| ASP root | ≈ 0.05 M + the signature | ≈ 0.1 M first ring slots | yes |

**ZAP-48 — Gas rules.** Every entry above is under 11 M regular [estimate]; a measured entry within ≈ 1 M of 2^24 stops
the build and goes to the owner with its numbers. The build measures every entry at every option (regular, state, total, and each chain profile's verdict),
regenerates `reference.json` / `sdk_gas.json` rows, and pins each with old → new in its commit. A worst-case root scan
(the last ring slot) adds ≈ 54 k (review A-5). Levers allowed when measured, none required: the frontier written only
where needed (≈ −0.33 M per insert, A-4), Poseidon's optimized partial rounds with a KAT, the zero subtrees as constants
(ZAP-7 already), a root mapping beside the ring (≈ −63 k).

## 11. Security (SPECIFIED)

**ZAP-49 — Threats and their guards.**

| # | Threat | Guard |
|---|---|---|
| T1 | Double spend by nullifier aliasing (`nf + r`) | ZAP-36: public inputs `< r` in the verifier, `nf < r` at entry; fixture `aliasNullifier` |
| T2 | One sink credit replayed into two leaves (`2v` out of `v`) | ZAP-16: the credit and its leaf in one transaction; the Σ transcript and the deposit proof bind the entry |
| T3 | Relayer redirects or re-prices a withdraw | ZAP-19: `ctx` binds every field; a front-runner can only submit the same effect |
| T4 | Replay across chains, tokens, pools | EIP-712 domain + `chainUid`; `poolId` in every nullifier |
| T5 | A forged proof from a known setup trapdoor | ZAP-41: one honest contributor, ours included; the LegoGroth16 option adds its phase 2 |
| T6 | Missing precompile read as zeros | ZAP-37 `PrecompileMissing` |
| T7 | Non-subgroup or off-curve points | every point through G1MSM (EIP-2537 checks) |
| T8 | Two leaves with one opening share a nullifier (one unspendable) | ZAP-28: the index in the nullifier |
| T9 | Non-boolean path bit reaching a node with a fake leaf | ZAP-30: booleanity on its own gate |
| T10 | Change note to another owner breaking ragequit (`LINEAGE`) | ZAP-30: `owner2 = a` |
| T11 | Mis-generated Poseidon constants | ZAP-27: Grain regeneration, equality and KAT |
| T12 | A 32-bit prover hashing another header | ZAP-35: pinned widths, tested on every target |
| T13 | Fixed prover randomness (no zero knowledge) | ZAP-35: fresh randomness |
| T14 | One-blinder CP commitment reveals `v` | ZAP-38: two blinders |
| T15 | Over-payment beyond the pool's value | the proofs; `_poolMove`'s balance check as a backstop (ZAP-14) |
| T16 | Exclusion front-run by the excluded holder | ZAP-58 private submission |
| T17 | Root-window griefing (30 inserts expire proofs in flight) | ZAP-60: wallets retry; accepted |

**ZAP-50 — No decryption oracle** ([ARCH-POS-13](../../decisions.md#ARCH-POS-13)). The sink has no known secret, so nobody
decrypts deposits. Delivery records are hybrid KEM ciphertexts (IND-CCA) that the payee decrypts off chain and drops
silently when malformed; no contract reacts to their content. The auditor decrypts only a proven ciphertext in state
(ZAP-40). Nothing decrypts a ciphertext an outsider chose and lets the outsider learn the result.

**ZAP-51 — Accepted risks.** `FORCE` does not reach pool value (ruling 9). Under `CREATOR` a note's creator computes its
nullifier and sees every spend of the notes it can open, the payee's later change notes included (ZAP-33's derived `ρ′`,
the consequence of ruling 11). Under `LINEAGE` a deposit for another owner has no ragequit. The window liveness (ZAP-60).
The setup's one-honest-participant assumption. Jellyfish's Rust library is unaudited [cited]; the BLS12-381 Solidity
verifier, the CP construction and the Σ links are new code: UNAUDITED until an audit round covers them (ARCH-POS-14).
Zether itself is classical: a quantum adversary forges its proofs and reads its amounts; the pool hop's unlinkability rests
on PLONK's zero knowledge and Poseidon's hiding, not on discrete log, and the delivery records use the hybrid KEM against
harvest-now-decrypt-later.

## 12. Privacy: what each step reveals (SPECIFIED)

| Step | Reveals | Hidden |
|---|---|---|
| Hidden deposit | depositor Zether UA, time, label, that its balance dropped; the auditor (FULL) reads the amount; a delivery record shows a deposit for someone else | amount, the leaf's owner |
| Public deposit | depositor UA, denomination, time, label | the leaf's owner |
| Withdraw | recipient, leg, amount, relayer, fee, time, the root (its age bounds the spent leaf's index), `CREATOR`'s delivery record shows an in-pool transfer | which deposit (among the association set) |
| Ragequit | the deposit, the note, its value, the line's earlier withdraws | — |
| Exclusion | the label excluded and its `ref` | — |
| Auditor link (on) | to the auditor: each withdraw's label, so deposit ↔ withdraw | to everyone else as without it |

The anonymity set is every admitted deposit not yet ragequit, for hidden deposits (no amount filter at the deposit side);
for public ones the deposits of that denomination. A small pool or a quick withdraw links by timing. **ZAP-52 — Wallet
privacy rules:** prove against the newest root (an old root narrows the set and, as a habit, fingerprints a wallet); use
the relayers' public fee schedule (an odd fee links); submit through a relayer, never the user's own account; a payer
learns the payee's `a` for that address index, so a payee gives each payer a fresh index (ZAP-53).

## 13. SDK, node and wallet (SPECIFIED; node parts PLANNED where marked)

**ZAP-53 — Seed derivations** (the SDK; one rule for every client). `poolSeed`: 32 bytes on its own branch of the
wallet's seed tree, never derived from or into a signing, Zether, BLS or KEM key. `nk_k = HKDF-SHA256(poolSeed, info =
"SCAAS-ZAP-NK-V1" ‖ chainUid ‖ token(20) ‖ be32(k)) mod r` (`k = 0` self-deposits, `k ≥ 1` receiving addresses, gap limit
20); a deposit's `ρ = HKDF(poolSeed, "SCAAS-ZAP-RHO-V1" ‖ chainUid ‖ token ‖ salt) mod r` with the 16-byte salt fresh per
build and stored in the deposit record; an own change note's `ρ′ = HKDF(poolSeed, "SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token ‖
nf) mod r` (`CREATOR`: `hash2(RHO, ρ, 0)` for a passed note, ZAP-33); a re-draw on 0. **Recovery from the seed and state
alone:** for each own counter (`sendCounter` history, `poolNonce`), compute the label and read `poolDeposit(label)`; rebuild
`ρ`, `v` (hidden: the transfer's record and memo by `entryRef`, CTR-ZTH-50; public: the denomination), check the stored
leaf; follow each note's nullifier record (ZAP-8) to its change leaf (`v′ = v − w − fee`, `ρ′` from `nf`) until a ragequit
or a zero change. A test recovers a hidden deposit, two partial withdraws and a ragequit on a fresh install.

**ZAP-54 — The payment KEM key** (ruling 8). A UA publishes payment KEM keys in their own record space of the registry,
never the CTR-UA-32 chat key, one key per pool family (owner 2026-11-30): `UAPaymentKemRecord{ua, family, version, scheme,
keccak256(kemPk)}` with `family` `zether-pool` here (`pqz-pool` for the PQZ pool), each family its own version and
rotation, signed as `uaMessage(kind,
PURPOSE_PAYMENT_KEM, digest)`, `PURPOSE_PAYMENT_KEM = keccak256("scaas.ua.purpose.payment-kem.v1")`, scheme 1 (ML-KEM-1024
+ X25519, 1,601 B) as CTR-UA-32, versioned, write-once in any order, never revoked; `paymentKemAt(ua, family, version)`,
`paymentKemLatest(ua, family)`. The rule belongs in `contracts/accounts.md` when built and serves any pool that delivers
notes; the wallet derives each family's key on its own seed path; the delivery record's KDF carries the family label; the
KEM runs only in clients (the contract stores the key and the ciphertexts; no precompile, no verifier); a delivery record
the recipient cannot open is the payer's to resend (the note stays in the pool), and the wallet says so (owner
2026-11-30; §17 Q3).

**ZAP-55 — Delivery records.** A payment request (off chain; a QR payload kind is PLANNED) carries `(recipient UA,
payment KEM version, a_k)`. The payer encapsulates to that key (`kemCt`, 1,600 B), derives `key = HKDF(kemSecret,
"SCAAS-ZAP-DELIVERY-V1" ‖ chainUid ‖ token ‖ leaf)` and `viewTag = first byte of HKDF(kemSecret, "SCAAS-ZAP-VIEWTAG-V1")`
(from the combined secret, never the X25519 half alone), and seals `be64(v) ‖ label ‖ ρ ‖ u8(passed)` (73 B) with
AES-256-GCM-SIV (zero nonce, single-use key, AAD `chainUid ‖ token ‖ leaf`): `sealed` 89 B. `ZetherPoolDelivery {uint8
kemScheme; bytes kemCt; bytes1 viewTag; bytes sealed}`; well formed means all empty, or `kemScheme == 1`, `|kemCt| =
1,600`, `|sealed| = 89` (`DeliveryMalformed`); `deliveryHash = keccak256(abi.encode(delivery))`. The contract checks
lengths only; the record never names the recipient. Self-deposits and own change notes need none (ZAP-53).

**ZAP-56 — Scanning** (wallet). For each record from its last position: decapsulate with each own payment KEM version,
compare the view tag, open, recompute the leaf, accept only if `leaves[leafIndex]` equals it and the note's nullifier is
unspent; drop silently otherwise. ≈ one hybrid decapsulation per record (tens of microseconds; 10^6 records ≈ 30–60 s of
one core after which the scan is incremental [estimate, PQZ note §7.3]).

**ZAP-57 — Node.** The new entries get their `typed.rs` rows and `guard.rs` per-kind rules equal to the contract's
`mtxSelectors` both ways (the withdraw is a job with no signer: the node builds its bytes from named fields, refuses hex
forms with `HEX_ARGS_REFUSED`, bounds every decode by length and depth); it simulates every pool job before sending and
refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` / `UnknownAspRoot`, the client re-proves); it never
reports `dead` while the transaction may land; lane caps and quotes apply regular and total limits (ARCH-POS-33); the
indexer serves the pool's views from state (leaves in pages of ≤ 100, roots, nullifier and deposit records, deliveries,
association roots), never from logs alone. A relayer publishes a fee schedule (gateway quote).

**ZAP-58 — Private submission for exclusions** (PLANNED): a node submit option that does not gossip a governance
exclusion before inclusion. Until it exists, an issuer accepts that a watched holder can withdraw first.

**ZAP-59 — Wallet.** Shows what each step reveals (§12) before signing; never submits a withdraw from the user's own account;
sets `passed = 1` on a `CREATOR` deposit for another owner; keeps pool notes in the device vault with the balance cache
rules of CTR-ZTH-19 / -24 (key `chainId:ua:token` plus the pool).

**ZAP-60 — The 30-root window's liveness.** A withdraw lands only if at most 29 inserts happen between its root and its
inclusion; 30 cheap pool operations (≈ 30 × 3.18 M regular [estimate from measured]) expire every proof in flight. The SDK
proves against the newest root and re-proves on `POOL_ROOT_STALE`; nothing on chain is added (ruling 10).

## 14. Vectors planned (SPECIFIED)

`smartcontracts/vectors/zether-pool/`, generated once and read by the Rust prover, `ua-rs`, `clientkeys` and the forge
tests (every language reads the same rows; one reproducer alone is a defect): Poseidon parameters from the Grain LFSR with
the reference-file equality and a KAT; `hash2` per tag; owner, leaf (both right-pair tags), nullifier (both modes, with
`poolId`), `ρ′` derivations; the empty-tree zeros and root, and the roots of an insert sequence (with a frontier
crossing); `poolId`, `H_pool` and `label` derivations; every typed struct's typehash and digest and `ctx` (with a
non-zero relayer and recipient); the transcript header at the 32- and 64-bit widths; the Σ transcripts and proofs (both
proof systems, the auditor link) with one negative per equation; the delivery record (fixed KEM test keys, AEAD, view
tag) and its malformed forms; the seed derivations; proofs per circuit variant under the product transcript and under a
test SRS marked insecure; the forged `+ r` proofs; the transcript update check of our contribution and the generator's
output (keys, CP bases). Each positive row has its negative; mutants per ARCH-POS-23.

## 15. Flows

Hidden deposit (ZAP-15, ZAP-16):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (Zether UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: ρ from seed + salt, p = hash2(PAIR, a, ρ), label from sendCounter, cm
    W->>W: Zether transfer proof to H_pool, CP proof of cm with cCp, Σ link, Schnorr over the digest
    W->>R: named fields
    R->>T: mtxPoolDepositHidden(t, transferProof, cm, salt, sigma, depositProof, delivery, validUntil, auth)
    T->>T: legs = [H_pool], label, signature, transfer verify, deposit proof, Σ
    T->>T: acc debited, sink += (C_out, D_out), record R, deposit record, insert cm (and the association leaf)
```

Withdraw (ZAP-20, ZAP-21):

```mermaid
sequenceDiagram
    participant O as Note owner (nk)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: read newest root, path from leaves in state
    O->>O: ctx = EIP-712 digest mod r, PLONK proof (root, nf, changeLeaf, w, fee, ctx, poolId)
    O->>R: named fields + proof (no signature)
    R->>T: mtxPoolWithdraw(w, delivery, link, proof)
    T->>T: root window, nullifier unspent, ctx, verify
    T->>T: nf spent, insert changeLeaf, pay w (PUBLIC or ZETHER leg) and fee to the relayer
```

Ragequit (ZAP-22, ZAP-23):

```mermaid
sequenceDiagram
    participant D as Depositor UA
    participant T as Token (pool)
    D->>T: read the deposit record and the note's stored leaf
    D->>D: proof of the opening (LINEAGE: with nk, CREATOR: with ρ), the note's nullifier, signature
    D->>T: mtxPoolRagequit(label, leafIndex, amount, nf, validUntil, proof, auth)
    T->>T: depositor of label signed, nf unspent, verify
    T->>D: amount to its own account (Zether credit or public units, frozen stays frozen)
```

## 16. Controller calls (owner: no)

1. `ZetherPoolConfig` as a field of `ConfidentialConfig`, the creation checks and the 8-denomination bound (ZAP-1, ZAP-2).
2. `CHAIN_DERIVED` only on kinds 10 / 11, and only it there; the ruling's "12 / 13" read as Zether's 10 / 11 (ZAP-2, ZAP-44). **Confirmed by the owner 2026-11-30.**
3. Pool signatures under a new purpose `zether-pool`; the public depositor any SIGNING UA or `msig` (§5, ZAP-17).
4. The label from the depositor's own counter, so concurrent hidden deposits do not race (ZAP-24).
5. `poolId` in the `LINEAGE` nullifier too (ZAP-28).
6. `CREATOR`'s `passed` flag and derived `ρ′` as the construction of "one hop, every note ragequittable" (ZAP-33).
7. Ragequit reads the stored leaf (no path); ragequit and exclusion open under `PAUSE` (ZAP-22, ZAP-45).
8. Exclusion by the bit-5 `FREEZE` holder; the association window restarted by an exclusion (ZAP-25).
9. The pool verifier forwards `gas()` (CTR-ZTH-15) instead of the spike's fixed bounds (ZAP-37).
10. The auditor link on every withdraw once on (ZAP-40); zero-value withdraws allowed (ZAP-21).
11. The payment KEM key as its own registry record space (ZAP-54); the delivery record's layout (ZAP-55).
12. LegoGroth16's phase 1 from the Zcash Powers of Tau (ZAP-43).
13. No `decisions.md` entry: `ZAP-` ids are not register ids and `docs_check` does not require one.

## 17. Open questions for the owner

- **Q1 — Where the code lives.** The spike's pool is 45,313 B, of which Poseidon ≈ 33 KB [measured]; the Zether kinds are
  17.8–31.2 KB today, under the 60 M form line of ≈ 35 KB. Proposed: state in the token (ZAP-4), the bodies in a linked
  external library and Poseidon in a second one with one call per tree update (ARCH-POS-29's preferred split); the other
  option is a separate pool contract beside the token. A split is the owner's to approve. **Answered (owner 2026-11-30):
  as proposed: state in the token, the bodies and Poseidon in linked external libraries.**
- **Q2 — The hidden-amount withdraw** (a Σ link from a commitment to `w` to a fresh ElGamal credit and its auditor copy,
  ≈ 3.4 M [estimate]): ruling 2 names hidden deposits; build the hidden withdraw in the same release, or after?
  **Answered (owner 2026-11-30): in the same release.**
- **Q3 — The payment KEM key's form.** "A separate payment KEM key version": its own registry record space (proposed,
  ZAP-54, a registry release), or a dedicated version in the CTR-UA-32 record space named in the payment request (no
  registry change, but the chat client must never pick that version)? **Answered (owner 2026-11-30): its own registry
  record space (ZAP-54, a registry release); shared by the PQZ pool.**
