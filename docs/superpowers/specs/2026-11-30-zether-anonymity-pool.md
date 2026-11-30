# Zether anonymity pool: a pool modelled on Privacy Pools for classical Zether tokens — design

**Status:** SPECIFIED. Nothing here is built; the spike it rests on is research code, **UNAUDITED**, with an insecure test
SRS. Written 2026-11-30 on branch `zether-anonymity` from the owner's rulings in
[ARCH-POS-31](../../decisions.md#ARCH-POS-31) and its Change of 2026-11-30 (on branch `pqz-anonymity`), ARCH-POS-33 (gas
under EIP-8037, on branch `gas-8037`), the NET-EVM-06 Change of 2026-11-30 (EIP-2537 on every EVM target), the research
note [2026-11-28-zether-anonymity.md](../../research/2026-11-28-zether-anonymity.md) with its §11 spike, the spike's code
(`clients/zether-prover/research/anonymity/`, `smartcontracts/evm/test/research/zether-anonymity/`), its runs
(`runs/2026-11-30-zether-anonymity-*`) and its review (areas F, A, E; every row resolved, owner answers on E-2).
Revised the same day by the fix round of this spec's own review (areas F, A, E; cited as "spec review X-n", the spike's
review as "review X-n"), and again by a second fix round after its focused re-review (cited as "spec review R-n") and the
owner's answers of 2026-11-30. Zether ≠ PQZ: this is the classical Zether pool only; the PQZ pool is a separate design with
its own spec, which takes the shared payment KEM record from ZAP-54 here.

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
13. **This spec's answers** (owner 2026-11-30, ARCH-POS-31's Change, "Zether pool spec answers"): state in the token,
    the pool bodies and Poseidon in linked external libraries (§17 Q1); the hidden-amount withdraw in the same release
    (Q2); the payment KEM record defined once, here (ZAP-54, Q3); a forged withdraw proof's blast radius `totalShielded`
    accepted, no on-chain bound or rate limit (Q4); under `PAUSE` the ragequit stays open and its payout skips the
    receiver check, a CTR-GOV-17 addition (ZAP-22); neither `PAUSE` nor bit 5 `FREEZE` is required on a pool token of
    kinds 10 / 11 (revised; without `FREEZE` no exclusion, without `PAUSE` an exclusion can be delayed), exclusion runs
    after a pause, no batch exclusion (ZAP-2, ZAP-25); the hidden-amount entries carry an explicit Σ proof of knowledge of the
    commitment's opening from the start (ZAP-67).

## 2. Scope (SPECIFIED)

In: the token property and its options (§3), state (§4), every entry with named parameters, checks and errors (§5), the
circuits (§6), the Σ links and the commit-and-prove commitment (§7), the setup (§8), regulated kinds (§9), gas (§10),
security and privacy (§11–§12), SDK / node / wallet duties (§13), vectors (§14), the hidden-amount **withdraw** (a Σ
link to a fresh ElGamal credit, §5.7, ZAP-64, ZAP-65; owner: in the same release, §17 Q2), the shared payment KEM record
(ZAP-54). Out: a build plan, the PQZ pool, Z-1ofN, any software BLS12-381 path, non-EVM families (classical Zether is
EVM-only, [CTR-ZTH-52](../../contracts/zether.md#CTR-ZTH-52)).

Changes this spec makes to existing rules when built (each needs its component-doc text then):
[CTR-ZTH-26](../../contracts/zether.md#CTR-ZTH-26) (the sink is not a balance under `totalShielded`, ZAP-14),
CTR-TOK-25 (`ConfidentialConfig` gains `zetherPool`, ZAP-1), [CTR-ZTH-45](../../contracts/zether.md#CTR-ZTH-45) and
CTR-ZTH-34 (new entries on the relay allow-lists), [CTR-ZTH-20](../../contracts/zether.md#CTR-ZTH-20) (the release's
verifier set gains the pool verifiers), [CTR-ZTH-47](../../contracts/zether.md#CTR-ZTH-47) / CTR-GOV-17 (the property on
kinds 10 / 11, which requires neither `PAUSE` nor `FREEZE`, ZAP-2, ZAP-25; a ragequit open under `PAUSE` and paid without the receiver check `R`,
ZAP-22: a CTR-GOV-17 addition, owner 2026-11-30), [CTR-UA-32](../../contracts/accounts.md#CTR-UA-32)'s neighbour in
`contracts/accounts.md`, the payment KEM record (ZAP-54, the one definition both pools use), and
[CLI-SGN-43](../../clients/signers-clientkeys.md#CLI-SGN-43) with [CLI-UAL-14](../../clients/ua-libraries.md#CLI-UAL-14):
today only the PQ signing kinds hold a KEM key, any other kind `KemHolder`; ZAP-54 lifts that restriction for the
payment KEM key (any kind that signs `uaMessage`, a Zether UA included) and adds its own seed path (spec review R-8).

**Shared Zether code this spec changes** (spec review R-2), each its own audit unit, **UNAUDITED** until an ARCH-POS-14
round covers it at its commit (the verifier's earlier review does not carry over to changed code):

- `ZetherVerifier` (the release's transfer verifier, [CTR-ZTH-20](../../contracts/zether.md#CTR-ZTH-20)): it accepts two
  more multi-transfer `opTag`s, `keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH")` and `…/BUNDLE`, beside
  `SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/{HASH,BUNDLE}`; relation and transcript are unchanged (the `opTag` word is in the
  statement the transcript absorbs), so `proofSystemIdMulti` does not move: CTR-ZTH-38's precedent, where the mode in
  `opTag` moved no `proofSystemId`. A new verifier release for every Zether token of that release (the factory catalogue).
- `ZetherLib`: the multi-transfer statement builder takes the pool `opTag`, the sink key `H_pool` as the one receiver key
  (no UA, no registry lookup) and `envelopeBinding = statementDigest` with `bindingTag = ZTX_V1_DIRECT`; the decoy-floor
  check takes the pool leg's exemption as a parameter of the library's check (`minDecoyFee` not applied when the caller is
  the pool deposit), never a token-side skip.
- The statement header table of `contracts/zether.md` §7 (word 0 `opTag`, word 6 `envelopeBinding`) and
  [CTR-ZTH-06](../../contracts/zether.md#CTR-ZTH-06) ("direct calls use `ZTX_V1_DIRECT` with binding 0") gain the pool
  deposit's row; `ZetherStatements` ([CTR-ZTH-46](../../contracts/zether.md#CTR-ZTH-46)) serves that statement.
- The Rust prover's statement builder (`clients/zether-prover`) and every client reproducer: the same rows of the vectors
  (§14), the pool `opTag` and binding included.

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
registered UA; `depositProofSystem > 1`. On kinds 10 / 11 the pool requires neither bit 7 `PAUSE` nor bit 5 `FREEZE`
in the administration word and changes neither bit's meaning (owner 2026-11-30, revised); what a pool token without
them lacks is stated in ZAP-25. The pool needs the release's pool verifiers for every chosen option (ZAP-9);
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
never-lose-ciphertext holds per deposit, not only for the aggregate. **Invariant (spec review E-11):** no entry but the
hidden deposit accepts `H_pool` as a receiver key. Two guards, each enough alone: the transfer entries refuse it (it is
no registered UA, and registration needs a proof of possession of `x`: `AccountNotRegistered`), and the deposit's
transfer statement carries the pool's own `opTag` and binding (ZAP-15 (7)), so a `(t, transferProof)` copied from a
pending deposit verifies in no other entry. One negative vector: the copied pair refused by both transfer entries.

**ZAP-6 — The pool constant.** `poolId = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-ID-V1"), chainUid,
token))) >> 34` (222 bits, so `index + 2^32·poolId < r`). Every nullifier carries it (ZAP-28, ZAP-33).

**ZAP-7 — The note tree.** One append-only Poseidon tree (ZAP-27) of depth 32: `nextIndex` (an index `≥ 2^32` reverts
`TreeFull`), `frontier[32]`, every leaf in state (`leaves[i]`, one slot: a wallet rebuilds a path from state alone), and
a ring of the last 30 roots (`roots[30]`, `rootCount`). Empty subtrees: `z_0 = 0`, `z_{i+1} = hash2(NODE, z_i, z_i)`, held
as code constants; the empty root is in the window from creation. A root is known when it is one of the last
`min(rootCount, 30)` pushed; every insert pushes one. A leaf is `< r` (`NotAField`).

**ZAP-8 — The nullifier set.** `nullifiers[nf]`, one slot, shared by withdraw and ragequit; non-zero means spent. The
slot holds the spend's record for seed recovery (no log needed): `kind (8: 1 withdraw, 2 ragequit, 3 hidden-amount
withdraw) ‖ changeIndex (32) ‖ w (64) ‖ fee (64)`, `w = 0` for kind 3, whose proven `wMemo` (ZAP-64) is kept in
`withdrawMemos[nf]` (one slot). `nf` is `< r` (`NotAField`).

**ZAP-9 — Verifying keys.** The pool verifiers are the release's, one canonical set fixed at deployment
([CTR-ZTH-20](../../contracts/zether.md#CTR-ZTH-20)); the creator never names one. One key per circuit variant: the
withdraw for each `amount (public / hidden) × ragequitMode × (association on / off) × auditorLink` (16 keys), the
ragequit for each `ragequitMode` (2), the deposit for each `depositProofSystem` (2): 20 keys. The keys live in linked
key libraries (§17 Q1), grouped so each library stays under the form line: 20 keys of ≈ 2.5–3 KB are ≈ 50–60 KB
[estimate], so at least two libraries; the build measures them and pins the split with `LinkClosure` pins.
**No test key in a release (spec review A-10):** each key library exposes the sha256 of the transcript its keys come
from; the deploy script and the token's `initialize` refuse a library whose hash is not the release's pinned constant
`POOL_TRANSCRIPT_SHA256` (the product transcript of ZAP-41; `PoolKeyTranscript`). Keys from the insecure test SRS exist
only in a forge-only harness under `test/`, never under `src/`; one negative test links a test-SRS library and expects
the refusal. The hash is the library's own report, so this is a guard against accident; the binding check that the keys
come from that transcript is the CI generator of ZAP-42 (3).

**ZAP-10 — Deposit records**, keyed by `label` (ZAP-24): `depositor (bytes32) ‖ ref (bytes32) ‖ leafIndex (u32) ‖
assocIndex (u32, `CHAIN_DERIVED` only) ‖ source (u8: 1 hidden, 2 public) ‖ excluded (bool)`, three slots; `ref` is the
`entryRef` of a hidden deposit (its salt is `t.salt`, kept in its record `R`) and `denomination (u64) ‖ salt (bytes16)`
of a public one. A label already present reverts `LabelTaken`.

**ZAP-11 — Delivery records**, in state by SSTORE2: `deliveryCount`, `deliveries[i] = (leafIndex, pointer)`; the data is
`kemScheme ‖ kemCt ‖ sealed ‖ creatorMemo` (ZAP-55; `creatorMemo` empty under `LINEAGE`). No field names the recipient.

**ZAP-12 — Association state** (`CHAIN_DERIVED`): a second depth-32 tree of association leaves `hash2(ASSOC, label, 0)`
in deposit order (frontier, the last 30 roots `assocRoots[30]`, `assocEpoch`) and its leaves' labels in state,
`assocLabels[i]` (one slot per deposit; the record's `assocIndex` points back), so a withdrawing wallet and the issuer
build any association path from state alone (spec review A-5). An excluded position is leaf 0 in the tree; its label
stays in `assocLabels[i]` (the record of what was admitted), and `poolAssocLabels(from, n)` returns `(label, excluded)`
per position from `assocLabels[i]` and the label's record, so a reader builds the contract's tree in one paged read:
`hash2(ASSOC, label, 0)`, or 0 where `excluded` (spec review R-5). `NAMED_ASP`: a ring
of the last 30 roots the ASP posted (`aspRoots[30]`, `aspSeq`).

**ZAP-13 — Auditor link and hidden-credit records.** Auditor link (option on): per withdraw, `auditorLinks[nf] =
(pointer, keyEpoch)`, the data `C_a ‖ D_a ‖ C_cp` (384 B, SSTORE2), `keyEpoch` the auditor key's epoch of
[CTR-ZTH-95](../../contracts/zether.md#CTR-ZTH-95). Hidden-amount withdraw: `poolCredits[nf] = (record, keyEpoch)`, the
credit record `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖ D_wa` (640 B; the auditor copy `O ‖ O` when left out) under the token's
disclosure mode as a transfer's `R` (BUNDLE inline, commit-reveal by SSTORE2 pointer, CTR-ZTH-38), so the credit's
ciphertext stays in state, not only its sum in `pending`; `keyEpoch` is the token's `auditorEpoch` when the credit was
made (as `entryAuditorEpoch`, CTR-ZTH-95; the credit Σ transcript absorbs it), so the auditor knows which key opens
`(C_wa, D_wa)` and its reader refuses a credit of another epoch (spec review R-4). `poolCredit(nf)` returns `R_w`,
`keyEpoch` and the auditor key of that epoch. **Disclosure:** `ZetherDisclosure`'s on-chain openings are keyed by
`entryRef` and do not cover a pool credit in this spec: the recipient opens `(C_w, D_w)` and the auditor `(C_wa, D_wa)`
off chain from state (controller call 25; an on-chain opening keyed by `nf` would be a later addition).

**ZAP-14 — Accounting.** A hidden deposit moves value from the depositor's `acc` into the sink: `totalShielded` moves only
by the transfer's `txFee` when a beneficiary is named, paid as for any transfer (CTR-ZTH-05, ZAP-16). A public deposit
moves `d·shieldScale` public units from the depositor to `SHIELD_POOL` and adds `d` to `totalShielded` (the `maxShielded`
cap as `mtxShield`). A payout on the `PUBLIC` leg and every relayer fee move public units out of `SHIELD_POOL`
(`_poolMove`) and subtract from `totalShielded`; a payout on the `ZETHER` leg adds `[w]G` to the recipient's `pending`,
and a hidden-amount withdraw adds `(C_w, D_w)` (no units move, `totalShielded` unchanged in both). The sink is never
debited, so CTR-ZTH-26's "every balance ≤ `totalShielded`" excepts it (the sink never proves). `_poolMove` reverts on an
insufficient `SHIELD_POOL` balance; that stops only a payout above the whole token's shielded backing, never one above
the pool's own value, which the contract cannot know once deposits hide amounts (spec review E-2; accepted by the
owner 2026-11-30, no bound or rate limit: §11 T15, §17 Q4).
Invariant tested (in the forge harness, where every amount is known): Σ deposits = Σ (w + fee) + Σ ragequits + Σ live
note values, and `balanceOf(SHIELD_POOL) == totalShielded·shieldScale` (CTR-ZTH-51).

## 5. Entry points (SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing, ARCH-POS-29), `nonReentrant`, checks before effects,
and relayable by anyone with a fee of 0 too: called directly by any account, or through the base's self-call like every
Zether entry (CTR-ZTH-34; outer fee `NONE` or `FIXED`, [CTR-ZTH-07](../../contracts/zether.md#CTR-ZTH-07)). Signed entries
are typed EIP-712 under the token's own domain (name, version, `chainid`, `verifyingContract`) with `chainUid` in the
struct ([CTR-ZTH-36](../../contracts/zether.md#CTR-ZTH-36)); the token builds each struct from the entry's arguments,
hashing every `bytes` and nested object itself (as `PqzAuth`'s `proofHash`), so no caller-supplied hash is trusted. Every
pool signature goes through `registry.requireAuthorized(ua, PURPOSE_ZETHER_POOL, digest, auth)` with
`PURPOSE_ZETHER_POOL = keccak256("scaas.ua.purpose.zether-pool.v1")`. Points are `IZetherToken.G1` (EIP-2537, 128 B).
Typehashes are pinned (`*TypehashIsPinned`). The token fills `chainUid` into every signed struct from its own value;
only the two withdraw structs carry it as an argument (they are unsigned). Common checks, first on every entry: the pool
enabled (`PoolDisabled`), a withdraw's `chainUid` equal (`ChainUidMismatch`), `block.number ≤ validUntilBlock`
(`Expired`).

**Statement and signed digests (spec review F-1).** A proof or Σ link that takes a context never takes a digest that
contains its own bytes. Each such entry has a **statement digest**, the EIP-712 digest of a typed struct of every field
except proof and Σ bytes (for the auditor link and the hidden credit: their points only, never the Σ commitments `a_i`
or responses); it gives `ctx = uint256(statementDigest) mod r`, it is what every Σ transcript of the entry absorbs, and
the deposit's transfer proof binds it (ZAP-15 (7)). A signed entry's UA signs a second struct that nests the statement
and adds the hashes of the proofs and Σ links, so the UA signs after proving (as `PqzAuth.proofHash`). Both typehashes
of each entry are pinned and have vectors.

### 5.1 Hidden deposit Z-a

```solidity
function mtxPoolDepositHidden(
    ZetherMulti calldata t,             // the transfer: one leg, to the sink; t.salt also seeds rho (ZAP-53)
    bytes calldata transferProof,       // Zether's transfer proof (CTR-ZTH-18), under the pool's opTag (ZAP-15 (7))
    bytes32 leaf,                       // cm (ZAP-28)
    ZetherPoolSigma calldata sigma,     // the Σ link (ZAP-39)
    bytes calldata depositProof,        // CP-PLONK or LegoGroth16, by the token's option
    ZetherPoolDelivery calldata delivery, // empty for a self-deposit
    uint64 validUntilBlock,
    IUARegistry.UASig calldata auth     // the depositor Zether UA's Schnorr
) external returns (bytes32 label);

struct ZetherPoolSigma {
    G1 cCp; G1 a1; G1 a2; uint256 zV; uint256 zS; uint256 zR0; uint256 zR1;
    ZetherPoolOpeningPok pok;           // the opening PoK of cCp (ZAP-67)
}
struct ZetherPoolOpeningPok { G1 a; uint256 zV; uint256 zR0; uint256 zR1; }
// statement: ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,bytes32 transfer,bytes32 leaf,
//   bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)
// signed:    ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,
//   bytes32 sigmaHash,bytes32 depositProofHash)
```

The entry's former `salt` argument is gone: `ρ` derives from `t.salt` under its own label (ZAP-53), so one salt serves
the transfer's `s` (CTR-ZTH-30) and the note, and the record stores it once, in `R` (spec review A-13). The two expiries
are both checked: `t.validUntilBlock` by the transfer's own check, the entry's by the common check.

**ZAP-15 — Checks, in order.** (1) common checks; `PAUSE` on a regulated kind (the kind's error). (2) `t.legs.length == 1`
(`PoolDepositLegs`), `t.legs[0].yTo == H_pool` (`PoolSinkKey`), `t.decoyFee == 0` (`PoolDecoyFee`). (3) `depositor =
toUA(t.yFrom)` is a registered Zether UA, `kindOf == 0x0141` (`AccountNotRegistered`). (4) `leaf < r` (`NotAField`);
the delivery well formed (ZAP-55). (5) `label` computed (ZAP-24), absent (`LabelTaken`). (6) The statement digest (§5,
`transfer = hashStruct(t)`, the typed `ZetherMulti` of typed-signing C3; `deliveryHash` per ZAP-55, zero when empty); the
signed digest with `transferProofHash = keccak256(transferProof)`, `sigmaHash = keccak256(abi.encode(sigma))`,
`depositProofHash = keccak256(depositProof)`; `requireAuthorized(depositor, …)` over the signed digest; failure is the
registry's `UAUnauthorized`. (7) The transfer's own checks and verify as `mtxConfidentialTransfer` in the token's
disclosure mode (accSeq, sendCounter, the regulated sender hooks `F`, auditor rules of CTR-ZTH-42 / 49, `StaleAccSeq` and
the rest unchanged), with four pool rules: the sink key is the receiver key (no UA, no registry lookup); the statement's
`opTag = keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/" ‖ mode)` (`mode` the token's, as the multi transfer's) and its
header carries `bindingTag = keccak256("ZTX_V1_DIRECT")` with `envelopeBinding = statementDigest` on every path, direct
or through the self-call (the depositor's signature is the authority, so the prover knows both at proving time; spec
review A-4, E-11); `minDecoyFee`'s floor does not apply (`d = 0` by (2): one leg, no decoy, and the sink has no public
balance to pay; spec review A-4), the exemption a parameter of `ZetherLib`'s floor check (§2); on commit-reveal the
sender memo's `toUA_1 = bytes32(0)` (no UA is 0); on both paths `R`'s receiver key `Y_t1 = H_pool` is the deposit's
marker, which recovery reads (ZAP-53; spec review R-10). The transfer verifier accepts the pool `opTag` only by the
shared-code change of §2 (spec review R-2). (8) `ctx = statementDigest mod r`; the deposit proof under the token's key
with public inputs `(leaf, label, ctx)` and the commitment `sigma.cCp` (ZAP-29; `BadProof`, `PrecompileMissing`). (9) The
Σ link (ZAP-39; `BadSigma`). (10) The opening PoK `sigma.pok` of `sigma.cCp` (ZAP-67; `BadOpeningPok`), in the same call
on the same `cCp`.

**ZAP-16 — Effects.** The transfer's effects with the sink in place of `pending_t`: `acc_f` debited, `sinkC += C_out`,
`sinkD += D_out`, `sinkCount++`, `sendCounter_f++`, the record `R` (and memo) stored under `entryRef`, the inner fee to
`t.beneficiaryUA` (the relayer's pay, CTR-ZTH-05); the deposit record (ZAP-10, source hidden); `leaf` inserted; under
`CHAIN_DERIVED` the association leaf inserted and `assocLabels` appended (admission, ZAP-45); the delivery record if any;
event `PoolDeposited(label, depositor, leafIndex, source, entryRef)`. One transfer credit makes exactly one leaf, in the
same transaction (review F-4): no entry names a past sink credit.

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
the public side of a Zether token may be any UA, CTR-ZTH-51; an ML-DSA kind fits a transaction only through the
registry's expanded-key cache or a precompile: an uncached ML-DSA-65 verify alone is ≈ 19.0 M [cited,
`docs/audit/prompts/prompt-evm-ua-verifiers.md`, 2026-11-15], and the SDK refuses such a build by its measured gas table);
the regulated payer hooks `F` on the depositor. The entry has no proof, so its signed digest is its statement digest.

**ZAP-18 — Effects.** `poolNonce[depositor]++`; the payer hook, then `denomination·shieldScale` public units
`depositor → SHIELD_POOL` by `_poolMove` as `_mtxShieldBody` does (`_uaMove` to `SHIELD_POOL` reverts
`ShieldPoolNotPayable` by design; spec review A-13), `totalShielded += denomination`; the leaf `hash2(LEAF, hash2(PAIR,
denomination, label), rightPair)` computed on chain with the contract's own `denomination` and `label` (review F-7) and
inserted; the deposit record (source public); association insert and `assocLabels` under `CHAIN_DERIVED`; the delivery
record; `PoolDeposited`.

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
    ZetherPoolOpeningPok pok;   // the opening PoK of cCp (ZAP-67)
}
// statement: ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)
//   auditorLinkHash = keccak256(abi.encode(link.cA, link.dA, link.cCp)), zero when off (spec review F-1)
```

**ZAP-19 — The context word** is `ctx = uint256(statementDigest) mod r`, the EIP-712 digest of
`ZetherPoolWithdrawCtx` under the token's domain: chain (`chainid`, `chainUid`), token, pool (the token), root, `aspRoot`,
nullifier, change leaf, leg, recipient, amount, relayer, fee, expiry, the hash of the delivery record and the hash of the
auditor link's statement points (zero when empty). The withdraw is unsigned, so this is its only digest; the PLONK
proof and the link's `a1..a3`, `z*` are outside it (they are bound to it through `ctx` and the link's transcript). It is
computed by the contract, never taken from calldata. The spike's `keccak(recipient, w, relayer, fee)` binds no chain,
pool or expiry and is not carried (review F-5).

**ZAP-20 — Checks, in order** (no signature: the proof of `nk` is the authority, ruling 5). (1) Common checks; `PAUSE`.
(2) `leg ∈ {1, 2}` (`PoolLeg`); `recipient` non-zero and neither `SHIELD_POOL` nor `UA_POOL` (`PoolPayee`); `PUBLIC`: a
native id or a registered SIGNING UA, as `mtxUnshield`'s recipient (CTR-ZTH-51); `ZETHER`: a registered Zether UA
(`AccountNotRegistered`); `relayer == 0` ⇒ `fee == 0` (`FeeWithoutRelayer`); a non-zero `relayer` passes the `PUBLIC`
recipient's check (`PoolPayee`: never `SHIELD_POOL` or `UA_POOL`, a native id or a registered SIGNING UA; spec review
A-3: `relayer = SHIELD_POOL` would move nothing and still lower `totalShielded`, breaking CTR-ZTH-51's invariant for good;
one negative vector). (3) `nullifier < r`, `changeLeaf < r`
(`NotAField`). (4) `root` known (`UnknownRoot`); under `ALL` `aspRoot == 0` (`AspRootForbidden`), else `aspRoot` in the
association or ASP window (`UnknownAspRoot`). (5) `nullifiers[nullifier] == 0` (`NullifierSpent`). (6) `delivery`
non-empty only under `CREATOR` (`DeliveryForbidden`) and well formed (ZAP-55); `link` present exactly when
`auditorLink` is on (`AuditorLinkRequired`, `AuditorLinkForbidden`). (7) Regulated hooks: `R` on a `PUBLIC` recipient;
`F` and `R` on a non-zero relayer (a frozen or denied account takes no relayer fee, CTR-AS-05, CTR-GOV-17). (8) `ctx`;
the proof under the token's withdraw key with the public inputs of ZAP-30 (`BadProof`, `PrecompileMissing`); the auditor
link's Σ (ZAP-40; `BadAuditorLink`) and the opening PoK of `link.cCp` (ZAP-67; `BadOpeningPok`). The root scan and the nullifier read revert before the verify, so a stale proof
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
// statement: ZetherPoolRagequitStatement(bytes32 chainUid,bytes32 label,uint32 leafIndex,uint64 amount,
//   bytes32 nullifier,uint64 validUntilBlock)
// signed:    ZetherPoolRagequit(ZetherPoolRagequitStatement statement,bytes32 proofHash)
```

**ZAP-22 — Checks, in order.** Common checks (no `PAUSE` check: ragequit stays open, ruling 9 and 10; owner
2026-11-30);
the deposit record of `label` exists (`LabelUnknown`); `leafIndex < nextIndex` (`LeafUnknown`); `nullifier < r`
(`NotAField`); unspent (`NullifierSpent`); `requireAuthorized(record.depositor, …)` over the signed digest (only the
recorded depositor; an excluded label is accepted; the freeze hook does not apply: a frozen depositor ragequits, ruling
9); `ctx = statementDigest mod r`; the proof under the ragequit key with public inputs `(leaves[leafIndex], leafIndex,
label, amount, nullifier, poolId, ctx)` (ZAP-31). The stored leaf is read from state, so no membership path and no
association set are needed. The payout is a return to the deposit's own source account, so neither the receiver check
`R` (`DENYLIST`, `KYC`) nor `PAUSE` applies to it: a CTR-GOV-17 addition (owner 2026-11-30, ARCH-POS-31's Change: as
unwrap, ragequit is never paused, "ragequit always available"), for a public-source label in place of CTR-GOV-17's
"`PAUSE` stops unshield" on this one path; a denied or frozen depositor's balance stays under the kind's rules where it
lands (spec review A-15, controller call 21 approved). Since the signer and the prover are separate inputs, a note's owner and the label's
depositor can also ragequit together: the owner proves over the statement digest, the depositor signs, the payout goes
to the depositor (the exit of ZAP-46's lock).

**ZAP-23 — Effects.** `nullifiers[nullifier] = (2, 0, amount, 0)`; nothing is inserted; the payout to the depositor by
the label's source: hidden → `pending[depositor] += [amount]G`, `pendingSeq++` (a public-amount credit to its own Zether
account); public → `amount·shieldScale` `SHIELD_POOL → depositor`. A frozen depositor receives it; it stays frozen there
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
`FREEZE` (directly or through `GovernanceRouter`; controller call: exclusion is the pool side of a freeze). **Without
`FREEZE`** (not chosen at creation, or cleared later) nobody holds bit 5, so the token has no exclusion: every admitted
label stays in the association set (owner 2026-11-30, revised). Checks: `ref ≠
0` (the kind's `RefZero`), label known (`LabelUnknown`), not excluded (`LabelExcluded`), `siblings` are the association
leaf's current path (the computed old root equals the current association root, else `AssociationPathStale`; retry
after a deposit). Effects: `excluded = true`; the leaf at the record's `assocIndex` `i` set to 0 and the root recomputed
from `siblings`; `assocLabels[i]` kept (a reader takes leaf 0 from the record's `excluded`, ZAP-12; spec review R-5);
the frontier entry at level `ℓ` is rewritten with the recomputed path node at `ℓ` exactly when it holds
that node, `(i >> ℓ) == (((assocNext − 1) >> ℓ) & ~1)` with `assocNext` the association tree's next index (a frontier lever of ZAP-48 that changes which entries hold what
changes this rule with it; the vector of a tree rebuilt from scratch with the leaf at 0 catches a mismatch); the
association window restarts with that root alone (`assocEpoch++`: every earlier association root is void, review E-2
of the PQZ pool, the same class); event `PoolLabelExcluded(label, ref)`. **An exclusion is permanent**: there is no
re-admission entry (a freeze expires, CTR-AS-05; an exclusion does not); after a mistaken case the holder ragequits and
deposits again. Every deposit moves the association root, so on a busy pool `AssociationPathStale` repeats and a watched
holder can provoke it; the issuer therefore excludes after a pause (owner 2026-11-30): `PAUSE`, on a token that carries
it, stops deposits and withdraws and leaves exclusion open (ZAP-45), in the order of ZAP-46. **Without `PAUSE`** an
exclusion can be delayed by deposits that keep its association path stale, a stated limit of such a token (owner
2026-11-30, revised). `poolExclude` checks neither bit's state: it runs paused or not (on a quiet pool the path is not
raced; call 28), and its one authority check is the caller holding bit 5. `poolExclude` is a governance action: it is relayed as every governance action is,
through `GovernanceRouter`'s signed path, not as an `mtx*` entry of its own. There is no batch form (owner 2026-11-30):
under `PAUSE` the issuer's exclusions cannot be raced, so a batch would save only transactions (spec review E-6).

**ZAP-26 — ASP root** (`NAMED_ASP`): signed by `aspUA` (`ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,
uint64 validUntilBlock)`), `seq == aspSeq + 1` (`AspSeq`), `root < r`; pushed into the ASP ring; event
`PoolAspRoot(root, seq)`. The ASP's tree uses the association leaf form of ZAP-12 at positions of its choice.

**ZAP-66 — Views** (spec review A-13; every one reads state, ZAP-57): `poolConfig()`, `poolSink()` (`H_pool`, `sinkC`,
`sinkD`, `sinkCount`), `poolId()`, `poolLeaves(from, n)` (n ≤ 100), `poolNextIndex()`, `poolRoots()` (the ring and
`rootCount`), `poolNullifier(nf)` (the record of ZAP-8 and `withdrawMemos[nf]`), `poolDeposit(label)`, `poolNonce(ua)`,
`poolDeliveries(from, n)` (n ≤ 100), `poolAuditorLink(nf)`, `poolCredit(nf)` (`R_w`, `keyEpoch`, that epoch's auditor
key; ZAP-13), and under `CHAIN_DERIVED` `poolAssocLabels(from, n)` (n ≤ 100, `(label, excluded)` per position, ZAP-12),
`poolAssocRoots()` with `assocEpoch`, under `NAMED_ASP` `poolAspRoots()`.

### 5.7 Hidden-amount withdraw (owner: in the same release, §17 Q2; spec review F-2, A-2)

A withdraw whose amount `w` stays hidden: it pays a fresh ElGamal credit to a registered Zether UA, proven equal to the
`w` the circuit takes from the note. One entry of its own (one entry per operation); `fee` stays public, so the relayer
is paid in public units as on the other withdraw.

```solidity
function mtxPoolWithdrawHidden(
    ZetherPoolWithdrawHidden calldata w,
    ZetherPoolCredit calldata credit,          // the fresh credit, its auditor copy, the commitment to w
    ZetherPoolCreditSigma calldata sigma,      // ZAP-65
    ZetherPoolDelivery calldata delivery,      // CREATOR only, an in-pool transfer's note; else empty
    ZetherPoolAuditorLink calldata link,       // auditorLink only; else zero (ZAP-40)
    bytes calldata proof
) external;

struct ZetherPoolWithdrawHidden {
    bytes32 chainUid; bytes32 root; bytes32 aspRoot; bytes32 nullifier; bytes32 changeLeaf;
    bytes32 recipient;    // a registered Zether UA
    bytes32 wMemo;        // w + hash2(WMEMO, nsec, changeLeaf) mod r, proven (ZAP-64)
    bytes32 relayer; uint64 fee; uint64 validUntilBlock;
}
struct ZetherPoolCredit { G1 cW; G1 dW; G1 cWa; G1 dWa; G1 cCpW; }
// cW = w·G + s·Y_rcpt, dW = s·G; cWa = w·G + t_w·Y_a, dWa = t_w·G (both O when the auditor is left out);
// cCpW = the proof's commitment to w (ZAP-38, its own row j_w); s and t_w fresh per proof (ZAP-65)
struct ZetherPoolCreditSigma {
    G1 a1; G1 a2; G1 a3; G1 a4; G1 a5; uint256 zW; uint256 zS; uint256 zT; uint256 zR0; uint256 zR1;
    ZetherPoolOpeningPok pok;   // the opening PoK of cCpW (ZAP-67)
}
// statement: ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,
//   bytes32 auditorLinkHash)   creditHash = keccak256(abi.encode(credit)); auditorLinkHash as ZAP-19
```

**ZAP-61 — The context word**: `ctx = uint256(statementDigest) mod r` of `ZetherPoolWithdrawHiddenCtx` under the token's
domain, as ZAP-19: every field of `w`, the credit's five points, the delivery hash and the auditor link's points; the
PLONK proof and both Σ links' `a_i`, `z*` are outside it.

**ZAP-62 — Checks, in order** (no signature, ruling 5). (1) Common checks; `PAUSE`. (2) `recipient` a registered Zether UA
(`AccountNotRegistered`), its key `Y_rcpt` read from the registry (`keyOf`), never from calldata; the relayer rules of
ZAP-20 (2) (`FeeWithoutRelayer`, `PoolPayee`). (3) `nullifier`, `changeLeaf`, `wMemo` `< r` (`NotAField`). (4) `root`
and `aspRoot` as ZAP-20 (4). (5) `nullifiers[nullifier] == 0` (`NullifierSpent`). (6) `delivery` and `link` as ZAP-20
(6). (7) The auditor copy by the token's `auditorMode` (CTR-ZTH-49, CTR-ZTH-42): `FULL` both `cWa, dWa ≠ O`, `NONE` both
`O`, `OPTIONAL` both `O` or both `≠ O` (`PoolAuditorCopy`); `dW ≠ O`, `cCpW ≠ O` (`BadCredit`). (8) Regulated hooks: `F`
and `R` on a non-zero relayer; the recipient takes a shielded credit and is not checked (CTR-GOV-17, ZAP-47). (9) `ctx`;
the proof under the token's hidden-withdraw key with the public inputs of ZAP-64 and the commitments `cCpW` (and
`link.cCp` when on, in that order; `BadProof`, `PrecompileMissing`); the auditor link's Σ (ZAP-40; `BadAuditorLink`);
the credit's Σ (ZAP-65; `BadCreditSigma`); the opening PoKs of `cCpW` and, when on, `link.cCp` (ZAP-67;
`BadOpeningPok`). The root scan and the nullifier read revert before the verify.

**ZAP-63 — Effects.** `nullifiers[nullifier] = (3, changeIndex, 0, fee)`, `withdrawMemos[nullifier] = wMemo`;
`changeLeaf` inserted (a zero change too); the delivery record; the auditor link record; the credit record `R_w`
(ZAP-13); `pending[recipient] += (cW, dW)`, `pendingSeq++`; `fee·shieldScale` `SHIELD_POOL → relayer`, `totalShielded
-= fee` (the credit moves no units, ZAP-14), `keyEpoch` with `R_w`; event `PoolWithdrawnHidden(nullifier, recipient, relayer, fee,
changeIndex)`. The recipient opens the credit as any incoming transfer (its `pending` and `R_w` from state); the auditor
under `FULL` reads `w` from `cWa − x_a·dWa`, a proven ciphertext in state (ZAP-50).

## 6. Circuits and their statements (SPECIFIED)

**ZAP-27 — The hash.** Poseidon over BLS12-381 `Fr`: `t = 3`, S-box `x^5`, `R_F = 8`, `R_P = 57` (the reference instance
`poseidonperm_x5_255_3.sage`, IAIK `hadeshash` [cited]); `hash2(tag, x, y) = perm([tag, x, y])[1]`. Tags: `OWNER 1`,
`PAIR 2`, `LEAF 3`, `NF 4`, `NODE 5` (the spike's), `PASSED 6`, `RHO 7`, `ASSOC 8`, `WMEMO 9` (new). The constants are regenerated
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
ρ′_free` (`ρ′_free` a witness the SDK derives from `nf` and `owner2`, ZAP-53); `changeLeaf = hash2(LEAF, hash2(PAIR, change, label), hash2(T(passed2), owner2, ρ′))`. So a note made for
another owner (at deposit with `passed = 1`, or by an in-pool transfer) keeps its owner, passes on no further, and its
change secret derives from the secret its creator knows: the depositor can open, and ragequit, every note of its label's
line (ruling 11's "every note stays ragequittable by its depositor"; the `passed` flag and the derived `ρ′` are the
controller's construction of that ruling). Ragequit: public as ZAP-31; witness `a, ρ, passed`; `leaf = hash2(LEAF,
hash2(PAIR, v, label), hash2(T(passed), a, ρ))`, `nf` as above; no `nk`. Size: the withdraw ≈ 8.4 k (one more `hash2`,
domain 2^14), with association ≈ 14.9 k; the ragequit ≈ 4 `hash2` [estimate]. A depositor that marks a note for another
owner `passed = 0` only loses its own ragequit of the later hops (a wallet rule sets it). **Booleans (spec review F-4):**
`passed`, `x` and `passed2` are each boolean by their own gate in the withdraw and the ragequit, and `T(·)` is a select
between the two tags, never `PAIR + 4·passed`; a leaf whose right pair carries neither tag (the deposit proof takes `p`
as a free witness) is unspendable, the depositor's own loss. **One output (spec review A-11):** an in-pool transfer
(`x = 1`) has one new leaf, the payee's; the rest of the spent note leaves the pool in the same transaction as the
public `w` (or the hidden credit, ZAP-64), so paying part of a note in the pool links the payer's exit to the payment;
the wallet says so before proving. A second output leaf is not taken (≈ 2.7 M more regular gas, a design change).
**Revocable payments (spec review E-1; an accepted property of the owner-ruled option, ruling 11):** a note made for
another owner, and every change note of its line, is revocable by the label's depositor until the value leaves the
pool: the depositor's ragequit (≈ 0.7 M) spends the shared nullifier, and it can front-run the payee's withdraw
(≈ 3.25 M) it sees in flight. Under `CREATOR` an in-pool payment is therefore never final against the payer; a wallet
shows such a note as revocable, never as money (ZAP-59). **Under `PAUSE`** (spec review R2-5; both parts owner-ruled)
the depositor's ragequit stays open (ZAP-22) while the payee's withdraw is stopped (ZAP-45): for as long as the token is
paused the depositor can take back every note of its line and the payee has no race to win.

**ZAP-64 — Hidden-amount withdraw statement** (both `ragequitMode`s; spec review F-2). As ZAP-30 (`LINEAGE`) or ZAP-33
(`CREATOR`), with `w` moved out of the public inputs into a commitment. Public, in this order: `root, nf, changeLeaf,
wMemo, fee, ctx, poolId`, then `aspRoot` with association. Committed, each in its own commitment and column (ZAP-38):
`w` (`cCpW`, row `j_w`), then with the auditor link `label` (`link.cCp`, row `j_l`); one commitment per committed value
keeps each Σ link the shape of ZAP-39. Witness as the public-amount variant. Added constraints: `w ∈ [0, 2^64)` stays
in the circuit (the range gates of ZAP-30, unchanged), so `change = v − w − fee` holds over the integers; `wMemo = w +
hash2(WMEMO, nsec, changeLeaf)`, `nsec` the nullifier's secret (`nk` under `LINEAGE`, `ρ` under `CREATOR`), so the note's
owner and, under `CREATOR`, the label's depositor recover `w` and the change value from state alone (ZAP-53;
`changeLeaf = leaves[changeIndex]`) and nobody else learns it; the proof binds `wMemo`, so a payee cannot cut its
creator's ragequit of the change. **The mask is keyed to the attempt, not the note** (spec review R-1; the leak
CTR-ZTH-30's salted `s` stops): a withdraw that does not land is public in the mempool or a reverted transaction, and a
retry of the same note with another `w` has another `change`, so another `changeLeaf` and another mask; when only `w`
and `fee` trade off (`change` equal) the two masks are equal and the difference `wMemo₁ − wMemo₂` is the public fee
difference. A mask from `nf` would give `w₁ − w₂` in clear. `w` appears in neither
the public inputs nor `ctx`; `fee` stays public. The recipient's key `Y_rcpt` and the auditor key `Y_a` enter through the
credit's Σ transcript (ZAP-65) and `ctx` (the credit's points, the recipient UA). Size: the public-amount variant + one
`hash2` (≈ 195 gates) + one addition + the commitment's row [estimate]; largest (`CREATOR`, association, auditor link,
hidden) ≈ 15.1 k.

**ZAP-34 — The size budget.** Jellyfish needs `n + 3` G1 powers for a domain of `n`, so under the 32,768-power transcript
the largest domain is 2^14 (16,384 gates). The largest variant (`CREATOR`, association, auditor link, hidden amount,
ZAP-64) is ≈ 15.1 k with both committed values [estimate], ≈ 1.2 k under it; the public-amount variant of the same
options ≈ 14.9 k. A circuit change that crosses 2^14 needs a new ceremony (ruling 4) or a PLONK variant whose masking
fits the domain; the build measures all 16 withdraw variants' gate counts (ZAP-9) and pins them, and stops for the owner
if one crosses.

**ZAP-35 — Proof system and transcript.** Jellyfish TurboPlonk with KZG over BLS12-381 (`jf-plonk` 0.8.0, MIT, arkworks 0.5
under the ARCH-POS-30 exception the spike records); `SolidityTranscript` with the verifying-key header widths pinned as the
spike's `PoolTranscript` (`u32` field bits, `u64` domain size, `u64` input count, 12 zero bytes; review A-1), tested
against the verifier's bytes on every prover target, wasm32 included. The spike's wasm32 build fails today (`getrandom`
without its `js` backend, spike STATUS A-1): making it build is a named task of the build plan, not an assumption
(spec review A-17). The prover's blinding comes from fresh randomness (a fixed seed only under a test feature; review
E-5). Zero knowledge with low-entropy committed values (`v`, `w`, `label`) needs the quotient pieces masked as well as
the wires; the build pins it with a test (two proofs of one statement differ in every commitment and evaluation; spec
review F, informational). The commitments `cCp` (ZAP-38) are absorbed after the public inputs and before `β`, in the
order of ZAP-64.

**ZAP-36 — The `< r` checks.** The verifier refuses every public input `≥ r`: a soundness guard, because the
challenges hash the raw 32 bytes while the linearisation reduces them, so a proof whose transcript absorbs `nf + r`
verifies when the check is missing, and `nullifiers[nf + r]` is a fresh slot (review F-1, forged fixture `aliasNullifier`). It refuses
every proof evaluation `≥ r` (canonical encoding; fixture `aliasPermNext`), every Σ scalar `≥ r`, a zero challenge, and
every field word of an entry `≥ r` before the verify (`NotAField`). Every proof and Σ point goes through G1MSM (EIP-2537's
subgroup check; G1ADD alone would not check it). A short or long proof is `BadProof`.

**ZAP-37 — Precompile calls.** A precompile answer of the wrong length is `PrecompileMissing`, never read as zeros ("success,
empty" would make G1MSM's results the identity and pass the pairing; review A-10). The pool verifier forwards `gas()` as
the Zether verifiers do ([CTR-ZTH-15](../../contracts/zether.md#CTR-ZTH-15)): the spike's fixed bounds (review A-2) assume
the EIP-2537 prices of one chain, which this design may not (controller call). EIP-2537 burns all forwarded gas on a
malformed input, so a proof with one bad point costs its submitter the whole limit (up to 2^24). Those encoding failures
depend on calldata alone, so the node's simulation (ZAP-57) catches every one before sending. The state-dependent
failures (the deposit proof's `label` from `sendCounter`, the auditor link and the credit under the current `Y_a`, a
stale root) revert by name (`BadProof`, `BadAuditorLink`, `BadCreditSigma`, `UnknownRoot`) at the cost of the work
before them (≈ 4 M of transfer verify on a deposit). A submitter that does not simulate risks its gas limit. One test: a
malformed point through the relay path leaves the outer call enough gas to revert by name (spec review E-8).

## 7. The Σ links and the commit-and-prove commitment (SPECIFIED)

**ZAP-68 — Randomness** (spec review R-1, R2-1; one rule for every Σ link and opening PoK of this section). Every Σ and
PoK nonce (`k_*`), the commitment blinders `r_0`, `r_1`, the credit's `s` and `t_w` (ZAP-65) and the auditor link's `t`
(ZAP-40) are fresh CSPRNG draws per proof: never derived from the note, its `nf` or the seed, never reused across
attempts, and never shared between a Σ link and the opening PoK of the same `cCp` (ZAP-67). Why: the PoK's `a` and the
link's commitment-side point (`a2` of ZAP-39, `a3` of ZAP-40, `a5` of ZAP-65) have the same form over the same bases, so
one nonce set under two challenges gives the hidden value as `(zV_link − zV_pok)/(e₁ − e₂)` and the blinders the same
way, visible to anyone and to no verifier; one `t` for two withdraws of a label gives the same `(cA, dA)` and links
them; one `s` for two `w` gives `cW₁ − cW₂ = [w₁ − w₂]G` (CTR-ZTH-30's leak). The prover draws them inside and takes no
nonce from its caller (a test-only seed only under the test feature, ZAP-35), so a reuse is impossible through its
API; a prover test (§14) checks two proofs of one statement, and each link against its PoK, for a shared nonce: `pok.a`
differs from the link's point and no response repeats.

**ZAP-38 — The commitment.** CP-PLONK (the default): `cCp = [π(τ)]_1 = v·B_1 + r_0·B_2 + r_1·B_3` with `π = v·L_j +
(r_0 + r_1·X)·Z_H`, `B_1 = [L_j(τ)]_1`, `B_2 = [Z_H(τ)]_1`, `B_3 = [τ·Z_H(τ)]_1`, `j` the row of the committing gate,
fixed by the circuit (not by the transcript) and pinned with the key; the bases come from the reference string (§8).
**Two blinders, one more than the openings:** the proof opens `π` at `ζ`; with one blinder (`π = v·L_j + r·b`, `b`
vanishing at `ω^j`) `cCp − (π(ζ)/b(ζ))·[b(τ)]_1` is a known multiple of a public point and `v ≤ 2^54` falls to baby-step
giant-step (review F-3); with two, `cCp` keeps the uniform `r_1` on the independent base `B_3 − ζ·B_2`.

**Required conditions** (spec review F-3), whichever construction is taken (LegoSNARK's CP-PLONK, a BSB22-style
commitment), each a rule with the test that can fail when it is broken (spec review R-9; §14): conditions 1 and 2 by
forged proofs (fixtures, as `aliasNullifier`); condition 3 by a transcript KAT and a verifier mutant that moves the
absorb after `β`; condition 4 by a mutant that drops the Σ call, killed per link by an honest-prover fixture with an
in-span `cCp`, a valid proof and a valid opening PoK that commit another value than the linked one (deposit `v′ ≠ v` of
`C_out`: `BadSigma`; credit `w′ ≠ w` of `cW`: `BadCreditSigma`; auditor link `label′ ≠` the ciphertext's:
`BadAuditorLink`; spec review R2-3: since the PoK refuses an out-of-span `cCp` too, that fixture no longer kills the
Σ-drop mutant alone, and stays against the PoK-skip and Σ-drop mutants together, acceptance being the failure);
condition 5 by a prover test that the `B_3` coefficient is non-zero and fresh (two commitments to one
value differ once the opened part is removed); condition 6 is an audit-unit statement, no test:

1. **`π` is an additive column of the gate identity**, as the public-input polynomial is: the verifier adds `cCp` to the
   linearisation commitment with scalar 1, or takes `π(ζ)` into `PI(ζ)` with the evaluation absorbed into the
   transcript and batched into the opening. A `cCp` opened only beside the proof binds nothing: any `v` would pass the
   Σ link (`2^54` out of a small deposit).
2. **Row `j` is a gate that equates one wire to that column**, the wire copy-constrained to the circuit's `v` (or `w`,
   `label`); `j` is no public-input row, and the public `PI(ζ)` leaves row `j` out, so a prover cannot move a public
   input (`leaf`, `label`, `nf`) onto the column.
3. **`cCp` is absorbed before `β`** (ZAP-35), one commitment per committed value, in the order of ZAP-64.
4. **The Σ link is verified in the same call, always, on the same `cCp`**, and it confines `cCp` to the span of
   `B_1..B_3`: in the algebraic group model `a2 + e·cCp` lies in that span for at most one `e` unless `cCp` does, so a
   column with non-zero values on other rows is refused (the span restriction). Soundness does not rest on this
   argument alone: the explicit opening PoK of ZAP-67 is carried as well (owner 2026-11-30; the item below).
5. **Blinders = openings of `π` + 1.** In the linearisation form `π` has no opening of its own; two blinders are kept
   anyway.
6. **Jellyfish has no such column** [from the spike review]: the change touches the prover and the verifier of an
   unaudited library and is its own audit unit (ARCH-POS-14).

**The proof-of-knowledge question** (spec review F-3, R-3; answered by the owner 2026-11-30). Whether condition 4
replaces a proof of knowledge of `π` is not left to a written argument before the build: every commit-and-prove
commitment carries an explicit Σ proof of knowledge of its opening from the start (ZAP-67), so the hidden-amount entries'
soundness does not wait on that argument. The CP column is used by the hidden-amount withdraw on every token, whatever
`depositProofSystem` says (it is a PLONK circuit on the withdraw key), so LegoGroth16 does not replace it there. A written
and reviewed argument (ARCH-POS-14) of knowledge soundness of PLONK with the column, the span restriction and the Σ link
without the PoK stays an optional later item; if it holds, a later release may drop the PoK (new transcript constants and
keys: a new release version, never a change to a token). LegoGroth16 (the option): `D = v·B_1 + r·B_2` with the bases of
its own setup, never opened.

<a id="ZAP-67"></a>**ZAP-67 — The opening proof of knowledge** (owner 2026-11-30, ARCH-POS-31's Change). Every
commit-and-prove commitment an entry carries has its own Σ proof of knowledge of `(u, r_0, r_1)` with `cCp = u·B_1 +
r_0·B_2 + r_1·B_3`, `B_1` its row's base (`u` the committed value: `v` of the deposit, `w` of the hidden withdraw
(`cCpW`), `label` of the auditor link (`link.cCp`), on both withdraws; controller call 24 for the auditor link, so no
CP commitment's soundness waits on the written argument). `ZetherPoolOpeningPok {G1 a; uint256 zV; uint256 zR0; uint256
zR1;}`, nested in the entry's Σ struct (ZAP-39, ZAP-40, ZAP-65), 224 B. Prover: fresh `k_u, k_0, k_1` (ZAP-68, never
the link's), `a = k_u·B_1 +
k_0·B_2 + k_1·B_3`, `zV = k_u + e·u`, `zR0 = k_0 + e·r_0`, `zR1 = k_1 + e·r_1`. Verifier: `zV·B_1 + zR0·B_2 + zR1·B_3 ==
a + e·cCp` as one G1MSM (EIP-2537's subgroup check), every scalar `< r`, `e ≠ 0`, `cCp ≠ O`; under LegoGroth16 the
deposit's `zR1` must be 0, `B_3` is absent and the transcript absorbs `O` (the identity's encoding) in its place, as
ZAP-39. Transcript: zether.md §5's, initialised with
`"SCAAS-ZETHER-POOL-OPENING-V1"`, absorbing first `chainUid`, `chainid`, the token, the entry's statement digest (§5),
a role byte (1 deposit `v`, 2 withdraw `w`, 3 withdraw `label`), `keccak256` of the entry's PLONK or LegoGroth16 proof
bytes, `B_1`, `B_2`, `B_3`, `cCp`, then `a`. **What it binds:** the entry (statement digest), the commitment's role, the
one proof that uses `cCp` (its bytes; no circularity: the PoK is made after the proof and is not in the proof's
transcript), the bases and `cCp`; a PoK copied to another entry, role, proof or commitment fails. **What it gives:** by
special soundness under Fiat-Shamir (random-oracle model, no algebraic group model) an extractor obtains `(u, r_0, r_1)`,
so the column `π = u·L_j + (r_0 + r_1·X)·Z_H` is a polynomial the prover knows, fixed before `β` (condition 3; by the
commitment's binding: no relation among `B_1..B_3` is known); PLONK's own knowledge soundness then applies with `π` as one
more known column, which is the reduction the cryptography note writes down and the ARCH-POS-14 round checks as part of
the CP audit unit (condition 6), not the optional item above. It repeats the Σ link's commitment equation under its own transcript on
purpose: its extractor needs nothing from the link's other equations. Verified in the same call as the proof and the Σ
link, after both (`BadOpeningPok`). Gas ≈ 0.06 M per commitment (one 5-point G1MSM over `B_1`, `B_2`, `B_3`, `cCp` and
`a`, ≈ 46 k at EIP-2537's prices; 224 B of calldata; the transcript) [estimate]. Vectors: the transcript and a PoK per role, both proof systems; negatives: a PoK for another `cCp`, another
role byte, another proof's bytes, another entry's digest, a scalar `≥ r`; a verifier mutant that skips the check is killed
by a fixture whose PoK is garbage.

**ZAP-39 — The deposit Σ link.** Knowledge of `(v, s, r_0, r_1)` with `C_out = v·G + s·H_pool` and `cCp = v·B_1 + r_0·B_2 +
r_1·B_3` (LegoGroth16: `r_1 = 0`, no `B_3`; `zR1` must be 0; the transcript absorbs `O` in `B_3`'s place). Prover: `a1 = k_v·G + k_s·H_pool`, `a2 = k_v·B_1 + k_0·B_2 +
k_1·B_3`; `e` from the transcript; `zV = k_v + e·v`, `zS = k_s + e·s`, `zR0 = k_0 + e·r_0`, `zR1 = k_1 + e·r_1`. Verifier:
`zV·G + zS·H_pool == a1 + e·C_out` and `zV·B_1 + zR0·B_2 + zR1·B_3 == a2 + e·cCp`, each as one G1MSM; `cCp ≠ O`. Transcript:
zether.md §5's, initialised with `"SCAAS-ZETHER-POOL-SIGMA-V1"`, absorbing first `chainUid`, `chainid`, the token, the
deposit's statement digest (§5: no proof or Σ bytes in it), `G`, `H_pool`, the bases, `C_out`, `D_out`, `cCp`, `leaf`,
`label`, the depositor UA and `entryRef`, then
`a1`, `a2`; so neither proof can be paired with another deposit (review F-4). Binding rests on nobody knowing a relation
among `G`, `H_pool` and the bases: `H_pool` is NUMS; the bases are the setup's, so the link is as sound as the setup.
`cCp`, `a1`, `a2` and 4 scalars, 512 B, plus the opening PoK of ZAP-67 (224 B): 736 B as named fields [estimate].

**ZAP-40 — The auditor link** (option). The withdraw commits `label` (`cCp` on the withdraw key's bases) and carries an
ElGamal ciphertext to the token's current auditor key `Y_a`: `dA = t·G`, `cA = label·G + t·Y_a`, `t` fresh per proof (ZAP-68). Σ: knowledge of `(label,
t, r_0, r_1)`: `a1 = k_t·G`, `a2 = k_l·G + k_t·Y_a`, `a3 = k_l·B_1 + k_0·B_2 + k_1·B_3`; checks `zT·G == a1 + e·dA`,
`zL·G + zT·Y_a == a2 + e·cA`, `zL·B_1 + zR0·B_2 + zR1·B_3 == a3 + e·cCp`; `dA ≠ O`, `cCp ≠ O`. Transcript: zether.md
§5's, initialised with `"SCAAS-ZETHER-POOL-AUDIT-V1"`, absorbing first `chainUid`, `chainid`, the token, the withdraw's
statement digest (ZAP-19 or ZAP-61), `G`, `Y_a`, `keyEpoch`, the bases `B_1` (row `j_l`), `B_2`, `B_3`, `cA`, `dA`,
`cCp`, then `a1`, `a2`, `a3` (spec review F-5: a link proven for one auditor key or ciphertext verifies for no other).
`dA` fixes `t`, so the auditor's own knowledge of `x_a` does not weaken binding. `(cA, dA, cCp)` stay in state
(ZAP-13). The auditor computes `[label]G = cA − x_a·dA` and matches it against `[label_i]G` of the public labels: a
proven ciphertext in state, CTR-ZTH-09's ordinary flow, no decryption oracle. The auditor reads `cA`, `dA` and the
labels under [ARCH-POS-15](../../decisions.md#ARCH-POS-15)'s rule for a read that feeds a decryption: named or default
nodes, or a discovered node only under the majority option with at least three nodes (spec review E-3). Every withdraw
of such a token carries the link, whatever `auditorMode`'s per-transfer choice (controller call).

**ZAP-65 — The hidden credit's Σ link** (spec review F-2). Knowledge of `(w, s, t_w, r_0, r_1)` with `cW = w·G +
s·Y_rcpt`, `dW = s·G`, `cWa = w·G + t_w·Y_a`, `dWa = t_w·G` and `cCpW = w·B_1^w + r_0·B_2 + r_1·B_3` (`B_1^w` the row
`j_w`'s base). Prover: `a1 = k_s·G`, `a2 = k_w·G + k_s·Y_rcpt`, `a3 = k_t·G`, `a4 = k_w·G + k_t·Y_a`, `a5 = k_w·B_1^w +
k_0·B_2 + k_1·B_3`; `zW = k_w + e·w`, `zS = k_s + e·s`, `zT = k_t + e·t_w`, `zR0`, `zR1` as ZAP-39. Verifier, each one
G1MSM: `zS·G == a1 + e·dW`; `zW·G + zS·Y_rcpt == a2 + e·cW`; with the auditor copy `zT·G == a3 + e·dWa` and `zW·G +
zT·Y_a == a4 + e·cWa` (without it `a3 = a4 = O`, `zT = 0`, both skipped, as CTR-ZTH-42's opt-out); `zW·B_1^w + zR0·B_2 +
zR1·B_3 == a5 + e·cCpW`. Transcript: zether.md §5's, initialised with `"SCAAS-ZETHER-POOL-CREDIT-V1"`, absorbing first
`chainUid`, `chainid`, the token, the statement digest of ZAP-61, `G`, `Y_rcpt`, the recipient UA, `Y_a` (or `O`),
`keyEpoch`, `B_1^w`, `B_2`, `B_3`, `cW`, `dW`, `cWa`, `dWa`, `cCpW`, then `a1..a5`. `dW` fixes `s` and `dWa` fixes `t_w`,
so neither the recipient's `x` nor the auditor's `x_a` weakens binding (as `dA` in ZAP-40); the shared `zW` ties the
credit's and the copy's value to the circuit's `w`, so the credit is worth exactly what left the note. `w ≤ v`, the
value of what was once a Zether amount, so the recipient decrypts it as any incoming transfer. **Randomness:** `s`,
`t_w` and every nonce are fresh per proof (ZAP-68). Nobody needs to rebuild them: the recipient opens the credit with its own key, the auditor with `x_a`. Size: 5 G1 + 5 scalars
and the opening PoK, 1,024 B; the credit 5 G1, 640 B [estimate].

## 8. Setup (SPECIFIED)

**ZAP-41 — The withdraw and CP-PLONK reference string** (ruling 4). Start: the 2^15 sub-transcript of the EIP-4844 KZG
ceremony (`ethereum/kzg-ceremony` `transcript.json`, 32,768 G1 and 65 G2 powers, 141,416 contributions, 2023-01-13 to
2023-08-08 [cited, research note §11.4]). Our contribution: a secret `s` from a CSPRNG on an offline machine; every G1
power `i` times `s^i`, every G2 power `j` times `s^j`; published with `[s]_2` and the ceremony's update checks
(`e([τ′]_1, [1]_2) = e([τ]_1, [s]_2)` for the first power and the random-linear-combination check of consecutive powers
in G1 and G2, as `kzg-ceremony-specs`); `s = 0` and identity points refused; `s` destroyed. Further contributors append
the same way. A release pins one final transcript by its sha256 (`POOL_TRANSCRIPT_SHA256`, ZAP-9) and generates its keys
from it; a later contribution gives new keys and a new release version (the factory catalogue), never a change to a
token. **Operation (spec review A-17):** the contribution is run by two named operators together, on a machine with no
network, booted from a pinned image; `s` is drawn and used there only, the updated transcript leaves on removable media,
the machine's storage is wiped, and both operators publish a signed statement of the procedure (no attestation proves
`s` destroyed: soundness rests on one honest participant, ZAP-42). The final transcript (32,768 G1 and 65 G2 points, ≈
1.6 MB compressed [estimate]) is published as a pinned download beside the release, never fetched by a contract; CI
checks the generator against that pinned file (ZAP-42 (3)) on every run, while the whole EIP-4844 chain (≈ 242 MB
[cited, research note §11.4]) is verified once by ZAP-42 (1) and (2) and the result published with the release.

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
was unreachable). **Phase 1, all terms (spec review F-6):** our contribution updates every term, `τ^i` in G1 and G2,
`ατ^i` and `βτ^i` in G1 and `[β]_2`, each with its proof of knowledge and the consecutive-power checks, as the Zcash
ceremony's own update; ZAP-41's `τ`-only update does not serve here. **Phase 2:** LegoGroth16's key has elements plain
Groth16 lacks (the commitment bases, and the blinding bases over `γ` and `δ`); the usual Groth16 phase 2 fixes `γ = 1` and
contributes to `δ` only, so stock phase-2 tools do not produce this key. The build states which trapdoors the phase 2
contributes to (`δ`, and `γ` or `η` where the key needs them secret) and each step's verification, from the LegoSNARK
paper's `ccGroth16` setup and the chosen crate's key structure (UNSURE until then: a cryptography-review item); if a
custom MPC is needed, it is this option's real cost and the owner sees it before the option is built. **Crate (spec
review A-17):** the candidate `legogroth16` 0.18.0 is on arkworks 0.4 while `jf-plonk` 0.8.0 is on 0.5: two arkworks
majors in one prover, a second ARCH-POS-30 exception, and no audit found [cited, research note §11.1]; the option is built only
with a crate on the prover's arkworks major or with that exception written, and its library is UNAUDITED as Jellyfish.

## 9. Regulated kinds and `CHAIN_DERIVED` (SPECIFIED)

**ZAP-44 — Association modes.** `ALL`: the set is every deposit, no second proof. `CHAIN_DERIVED`: deposits the contract
admitted and has not excluded. `NAMED_ASP`: a root the named ASP UA posts (an outside party only when the creator names
one; off by default). Kinds 2 / 3 take `ALL` or `NAMED_ASP`; kinds 10 / 11 take `CHAIN_DERIVED` only (ZAP-2). The ruling
names kinds 12 / 13 under "shared by both pools"; their Zether counterparts are 10 / 11 (controller reading).

**ZAP-45 — Admission.** On kinds 10 / 11 a deposit lands only past the kind's sender hooks (`FREEZE` and `DENYLIST` stop
the proof's sender of the transfer and the public payer; `PAUSE` stops deposits), so every landed deposit is admitted:
its association leaf is inserted in the same transaction and its record says so. Under `PAUSE` deposits and withdraws
stop (they move value like a transfer and an unshield); ragequit and exclusion stay open (ragequit: owner 2026-11-30; exclusion: controller call 7, consistent with the owner's
"exclusion after a pause").

**ZAP-46 — Exclusion and exit.** ZAP-25. An excluded label's notes can no longer withdraw (membership fails under every
association root after the exclusion, the window restarted); its depositor ragequits (ZAP-22), publicly, to its own
account; a frozen depositor's payout stays frozen. An exclusion is visible before it lands and a withdraw needs no UA,
so the issuer needs a private submission path (ZAP-58). **Order (spec review E-6):** a freeze alone does not hold pool
value (a note needs no UA); the issuer excludes, or pauses, before the freeze becomes visible: on a token with both
bits, `PAUSE` → exclusions → `FREEZE` → resume, submitted as one private sequence (ZAP-58).

**The lock of a deposit for another owner under `LINEAGE`** (spec review A-8, E-5; ruling 11's stated limit, not
reopened). On kinds 10 / 11 (`CHAIN_DERIVED`), and on kinds 2 / 3 under `NAMED_ASP` when the ASP leaves a label out, a
note D deposited for P under an excluded label can be withdrawn by nobody (P's association proof fails) and
ragequit by neither alone (D has no `nk`, P is not the depositor), and `FORCE` does not reach the pool. **Exit:** the
cooperative ragequit of ZAP-22: P proves over the ragequit's statement digest, D signs, the value returns to D's own
account (frozen there if D is frozen); P and D settle off chain. A payer who expects an exclusion can use this to strand
a payee's value or extort it (the exit pays the payer). The wallet warns before a deposit for another owner on kinds
10 / 11 or under `NAMED_ASP`, and the payee's wallet shows that a received note's exit depends on its label (ZAP-56).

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

Per entry [estimate unless tagged], at the default options; `R` is the deposit's transfer record and memo (656 B + 57 B:
≈ 2.1 M state inline under BUNDLE, ≈ 1.3 M by SSTORE2 under commit-reveal), the delivery record 1,694 B (1,743 B with
`CREATOR`'s creator memo) × 1,530 ≈ 2.59 M (2.67 M). The verdict is per chain profile: regular ≤ 2^24 where EIP-7825
applies, and regular + state ≤ the profile's block limit (spec review A-12).

| Entry | Regular | State | Regular + state | Verdict |
|---|---|---|---|---|
| Hidden deposit, CP-PLONK, `ALL`, self | transfer 3.98 + Schnorr ≈ 0.15 + CP verify ≈ 0.55 + Σ ≈ 0.08 + opening PoK ≈ 0.06 + insert 2.69 + record ≈ 0.05 ≈ **7.56 M** | leaf + record ≈ 0.39 + `R` ≈ 2.1 ≈ **2.5 M** | ≈ 10.06 M | fits 2^24; block ≥ 10 M |
| … LegoGroth16 | ≈ 7.26 M | as above | ≈ 9.76 M | as above |
| … `CHAIN_DERIVED` (association insert, `assocLabels`) | ≈ 10.26 M | ≈ 2.7 M | ≈ 12.96 M | fits 2^24; block ≥ 13 M |
| … with a delivery record | + ≈ 0.07 M (calldata, SSTORE2 create) | + ≈ 2.59 M (2.67 M `CREATOR`) | | |
| Largest deposit: `CHAIN_DERIVED`, delivery, BUNDLE | ≈ 10.36 M | ≈ 5.3 M | ≈ 15.66 M | fits 2^24; block ≥ 16 M |
| Public deposit, `ALL` | ≈ 2.9 M + the depositor kind's signature | ≈ 0.39–0.49 M | ≈ 3.4 M + signature | fits; an uncached ML-DSA-65 key (≈ 19.0 M alone) does not: the kind's cache or precompile (ZAP-17) |
| … `CHAIN_DERIVED` | ≈ 5.6 M + signature | ≈ 0.6 M | ≈ 6.2 M + signature | as above |
| Withdraw, `PUBLIC` leg, `ALL` | 3.18 [measured pool part] + leg, `ctx`, `poolId` ≈ 0.07 ≈ **3.25 M** | 0.20 M (+ 97,920 per new balance slot) | ≈ 3.45 M | fits |
| … with association | ≈ 3.3 M | as above | ≈ 3.5 M | fits |
| … `CREATOR` in-pool transfer with delivery | ≈ 3.35 M | ≈ 2.87 M | ≈ 6.2 M | fits |
| … auditor link | + ≈ 0.22 M (Σ, CP opening, opening PoK ≈ 0.06) | + ≈ 0.59 M (384 B × 1,530) | | |
| Hidden-amount withdraw, `ALL` (ZAP-61..65) | pool part 3.18 + `ctx` ≈ 0.07 + credit Σ ≈ 0.2 + second commitment ≈ 0.02 + opening PoK ≈ 0.06 + `pending` ≈ 0.05 + memo slot and record ≈ 0.03 ≈ **3.6 M** | ≈ 0.2 + `withdrawMemos` 0.1 + `R_w` 640 B ≈ 1.0 (SSTORE2) to ≈ 2.0 (inline) ≈ **1.3–2.3 M** | ≈ 4.9–5.9 M | fits |
| … `CREATOR`, association, auditor link, delivery (largest withdraw) | ≈ 3.97 M (two opening PoKs) | ≈ 5.6 M | ≈ 9.57 M | fits 2^24; block ≥ 10 M |
| Ragequit | verify ≈ 0.49 + payout ≈ 0.05 + the signature ≈ **0.7 M** | 97,920 | ≈ 0.8 M | fits |
| Exclusion | ≈ 4.7 M (64 permutations: the old root checked and the new one computed, 2 × 2,213,903, + siblings, frontier rewrites; spec review A-12) | ≈ 0 (rewrites) | ≈ 4.7 M | fits |
| ASP root | ≈ 0.05 M + the signature | ≈ 0.1 M first ring slots | ≈ 0.15 M + signature | fits |

**ZAP-48 — Gas rules.** Every entry above is under 11 M regular [estimate], the public deposit's signature excepted (its
kind's cache or precompile, ZAP-17); a measured entry within ≈ 1 M of 2^24 stops the build and goes to the owner with
its numbers. The build measures every entry at every option (regular, state, total, and each chain profile's verdict),
regenerates `reference.json` / `sdk_gas.json` rows, and pins each with old → new in its commit. A worst-case root scan
(the last ring slot) adds ≈ 54 k (review A-5). Levers allowed when measured, none required: the frontier written only
where needed (≈ −0.33 M per insert, A-4), Poseidon's optimized partial rounds with a KAT, the zero subtrees as constants
(ZAP-7 already), a root mapping beside the ring (≈ −63 k). **Prover figures the build measures** (none exists yet; no
wall-clock figure is taken beside other heavy work, and timing runs need the owner's go): proving time and peak memory
at domains 2^9 (deposit), 2^13 and 2^14 (withdraw variants) on desktop, wasm32 and a mobile target, and the wallet's
reference-string download (16,387 G1 powers, ≈ 0.79 MB compressed [estimate]); ZAP-60's ceiling takes them.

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
| T15 | Over-payment beyond the pool's value (a forged withdraw proof: setup, circuit, verifier or library failure) | the proofs alone; `_poolMove`'s balance check stops only a payout above `SHIELD_POOL`'s balance, so the blast radius is the token's whole `totalShielded`, not the pool (ZAP-14, ZAP-51): accepted by the owner 2026-11-30, no on-chain bound or rate limit (§17 Q4) |
| T16 | Exclusion front-run by the excluded holder | ZAP-58 private submission |
| T17 | Root-window griefing (30 inserts expire proofs in flight) | ZAP-60: wallets retry; accepted |
| T18 | A relayer `SHIELD_POOL` or an unregistered id lowering `totalShielded` for nothing | ZAP-20 (2): the relayer passes the payee check `PoolPayee` |
| T19 | A deposit's `(t, transferProof)` replayed as a plain transfer into the sink | ZAP-5's invariant: `H_pool` is no UA, and the pool's own `opTag` and binding (ZAP-15 (7)) |
| T20 | A release linked to keys from the insecure test SRS | ZAP-9: `POOL_TRANSCRIPT_SHA256` checked at deploy and `initialize` (`PoolKeyTranscript`) |
| T21 | A hidden credit worth more than what left the note | ZAP-64 / ZAP-65: `w` range-checked in the circuit, the shared `zW` across the commitment, the credit and its copy |
| T22 | A CP commitment whose opening the prover does not know (an unsound column) | ZAP-67: the explicit opening PoK on every CP commitment; ZAP-38's conditions |
| T23 | A failed hidden withdraw and its retry leaking `w₁ − w₂` | ZAP-64: `wMemo`'s mask from `changeLeaf`; ZAP-65: `s`, `t_w` and Σ nonces fresh per proof (spec review R-1) |

**ZAP-50 — No decryption oracle** ([ARCH-POS-13](../../decisions.md#ARCH-POS-13)). The sink has no known secret, so nobody
decrypts deposits. Delivery records are hybrid KEM ciphertexts (IND-CCA) that the payee decrypts off chain and drops
silently when malformed; no contract reacts to their content. The auditor decrypts only a proven ciphertext in state
(ZAP-40). Nothing decrypts a ciphertext an outsider chose and lets the outsider learn the result.

**ZAP-51 — Accepted risks.** `FORCE` does not reach pool value (ruling 9). Under `CREATOR` a note's creator computes its
nullifier and sees every spend of the notes it can open, the payee's later change notes included (ZAP-33's derived `ρ′`,
the consequence of ruling 11), the amount of a hidden-amount withdraw among them (`wMemo` under `nsec = ρ`, ZAP-64;
spec review R-1), and **a note made for another owner is revocable by the label's depositor until its value
leaves the pool**, the payee's withdraw front-runnable by that depositor's ragequit, and for as long as the token is
paused not even raceable (ZAP-33; spec review E-1: an
accepted property of the owner-ruled option, shown by the wallet, ZAP-59). Under `LINEAGE` a deposit for another owner
has no ragequit, and under an exclusion it is locked unless payer and payee cooperate (ZAP-46). The window liveness
(ZAP-60). The setup's one-honest-participant assumption. Jellyfish's Rust library is unaudited [cited]; the BLS12-381
Solidity verifier, the CP construction and the Σ links are new code: UNAUDITED until an audit round covers them
(ARCH-POS-14). **Blast radius (spec review E-2; accepted by the owner 2026-11-30, no on-chain bound or rate limit, §17 Q4):** hidden deposits make the pool's inflow
unknown to the contract, so no "out ≤ in" bound exists; one forged withdraw proof pays out of `SHIELD_POOL`, which backs
every Zether holder of the token, pool user or not, and a forged hidden or `ZETHER`-leg credit leaves later by
`mtxUnshield`. A token with the pool stakes its whole shielded supply on the pool's proofs. Zether itself is classical:
a quantum adversary forges its proofs and reads its amounts. **Against a quantum adversary, and against the auditor
under `FULL`, a hidden deposit is as linkable as a public one of that amount** (spec review F-9): `s` from `D_out` gives
`v`, every withdraw amount is public (or, for a hidden withdraw, read from its credit the same way), and the anonymity
set of a withdraw shrinks to the deposits whose amounts fit, in the worst case one. The hop's unlinkability rests on
PLONK's zero knowledge and Poseidon's hiding only where amounts do not link. The delivery records use the hybrid KEM
against harvest-now-decrypt-later.

## 12. Privacy: what each step reveals (SPECIFIED)

| Step | Reveals | Hidden |
|---|---|---|
| Hidden deposit | depositor Zether UA, time, label, that its balance dropped; the auditor (FULL) reads the amount; a delivery record shows a deposit for someone else | amount, the leaf's owner |
| Public deposit | depositor UA, denomination, time, label | the leaf's owner |
| Withdraw | recipient, leg, amount, relayer, fee, time, `validUntilBlock`, the root (its age bounds the spent leaf's index), `CREATOR`'s delivery record shows an in-pool transfer | which deposit (among the association set) |
| Hidden-amount withdraw | recipient Zether UA, relayer, fee, time, `validUntilBlock`, the root; the auditor (FULL) reads `w` from the copy; under `CREATOR` the label's depositor reads `w` from `wMemo` (`nsec = ρ`, ZAP-64) | the amount, which deposit |
| Ragequit | the deposit, the note, its value, the line's earlier withdraws | — |
| Exclusion | the label excluded and its `ref` | — |
| Auditor link (on) | to the auditor: each withdraw's label, so deposit ↔ withdraw | to everyone else as without it |

The anonymity set is every admitted deposit not yet ragequit, for hidden deposits (no amount filter at the deposit side);
for public ones the deposits of that denomination. A small pool or a quick withdraw links by timing. **ZAP-52 — Wallet
privacy rules:** prove against the newest root (an old root narrows the set and, as a habit, fingerprints a wallet); use
the relayers' public fee schedule (an odd fee links); submit through a relayer, never the user's own account; a payer
learns the payee's `a` for that address index, so a payee gives each payer a fresh index (ZAP-53). Further rules (spec
review E-10): **amounts** — a full public withdraw (`w + fee = v`) of a hidden deposit links to it for anyone who knows
`v` (the payer of a delivered note; the auditor under `FULL` even with the auditor link off), so the wallet prefers the
hidden-amount withdraw, else rounds or splits public amounts and warns before a full one; **expiry** — `validUntilBlock`
is taken from a fixed set of offsets from the current block, never a free value; **recipient** — the wallet warns on a
recipient linked to the depositor (the depositor UA itself on the `ZETHER` leg, a public account the depositor funded):
it undoes the hop. Stated leaks: the relayer sees recipient, leg, amount and the sender's network address before anyone
else; a delivery record present or absent marks a deposit as a payment or a self-deposit (a self-deposit may carry a
dummy record at ≈ 2.6 M state gas, a wallet option, not a rule).

## 13. SDK, node and wallet (SPECIFIED; node parts PLANNED where marked)

**ZAP-53 — Seed derivations** (the SDK; one rule for every client; spec review F-7). `poolSeed = HKDF-SHA256(ikm =
BIP-39 seed, salt = "scaas.zether-pool.v1", info = "scaas.zether-pool.1" ‖ zetherUA (32), L = 32)`, one per Zether UA,
its own branch: never derived from or into a signing, Zether, BLS or KEM key (controller call). Field elements:
`F(info) = OS2IP(HKDF-SHA256(ikm = poolSeed, salt = ∅, info, L = 64)) mod r` (64 bytes as CTR-ZTH-30, so the bias is
negligible); on a result 0, `be32(c)` is appended to `info`, `c` from 1 up, until it is non-zero; a vector at each.
`nk_0 = F("SCAAS-ZAP-NK-V1" ‖ chainUid ‖ token(20) ‖ be32(0))` for self-deposits and, for a receiving address `k ≥ 1`
(gap limit 20 per payment KEM version), `nk_k = F("SCAAS-ZAP-NK-V1" ‖ chainUid ‖ token(20) ‖ be32(k) ‖ be64(kemVersion))`:
the address is bound to the payment KEM version it is issued with (spec review R-6). The payment request's recipient UA
is the Zether UA whose `poolSeed` derives `a_k`, and the KEM record it names is that UA's own `zether-pool` record
(ZAP-54), so a wallet with several Zether UAs knows which seed rebuilds the leaf; a deposit's `ρ = F("SCAAS-ZAP-RHO-V1" ‖ chainUid ‖ token ‖ salt)`, `salt` the transfer's `t.salt` (hidden,
kept in `R`) or the public deposit's (kept in its record); under `LINEAGE` a change note's `ρ′ = F("SCAAS-ZAP-CHANGE-V1"
‖ chainUid ‖ token ‖ nf)`; under `CREATOR` `ρ′ = hash2(RHO, ρ, 0)` for a passed note (ZAP-33), else `ρ′_free =
F("SCAAS-ZAP-CHANGE-V1" ‖ chainUid ‖ token ‖ nf ‖ owner2)`, `owner2` (32 bytes) the change leaf's owner: `a` for own
change, the payee's `a_k` for an in-pool transfer (spec review R2-2: an attempt that does not land published its
delivery record to its payee; a retry of the note to another payee has another `ρ′`, so the first payee cannot follow
the second's note); the creator memo key `HKDF-SHA256(ikm = poolSeed, salt = ∅, info = "SCAAS-ZAP-CREATOR-MEMO-V1" ‖ chainUid ‖ token
‖ leaf, L = 32)` (ZAP-55).

**Recovery from the seed and state alone.** (1) Own deposits: for each own counter (the `sendCounter` history, a pool
deposit marked by `R`'s receiver key `Y_t1 = H_pool` on both disclosure paths, and on commit-reveal also by the memo's
`toUA_1 = 0`, ZAP-15 (7); `poolNonce`), compute the label and read `poolDeposit(label)`; rebuild `ρ` and `v` (hidden:
`R` by `entryRef`, `v` from the memo on commit-reveal, CTR-ZTH-50, and from the full record otherwise, `C_out −
s·H_pool = [v]G` with `s` rebuilt from the seed and `R`'s salt, CTR-ZTH-30, as the sender's recovery of any full-record
transfer; spec review R-10; public: the denomination) and check the stored
leaf against `nk_0`, then, under `CREATOR`, a deposit for another owner against the creator memo of that leaf's
delivery record (`a ‖ passed`; spec review A-7). (2) Each note's line: follow its nullifier record (ZAP-8; `nf` from
`nsec` and the index) to its change leaf, `v′ = v − w − fee` with `w` from the record (kind 1) or `w = wMemo −
hash2(WMEMO, nsec, changeLeaf)`, `changeLeaf = leaves[changeIndex]` (kind 3, ZAP-64); the owner first (`a`, or for a `CREATOR` in-pool transfer the
creator memo of the change leaf's delivery record), then `ρ′` per the rules above (under `CREATOR` it takes the owner);
until a ragequit or a zero change. (3) Received notes: ZAP-56's
scan, a spent one followed as (2) (spec review A-6). A test on a fresh install recovers, on a BUNDLE and a COMPACT token: a hidden deposit, two partial
withdraws (one of them hidden-amount) and a ragequit; a received note after one partial withdraw; under `CREATOR` a
deposit for another owner, the payee's partial withdraw and the creator's ragequit of the change.

<a id="ZAP-54"></a>**ZAP-54 — The payment KEM record: the one definition both pools use** (ruling 8; owner 2026-11-30,
§17 Q3; spec review A-9). The PQZ pool spec points here; the rule moves to `contracts/accounts.md` when built, beside
[CTR-UA-32](../../contracts/accounts.md#CTR-UA-32), never in its record space (the chat key is never a payment key).
Until the branches meet, the PQZ pool spec (branch `pqz-anonymity`, PQP-80 / PQP-81) still carries its own struct
(`bytes32 family`), seed path, KDF label, AAD and a view tag: it is to be replaced there by a pointer to this rule
(family 2), its view tag dropped or kept outside the shared KDF with its reason (spec review R-8). This rule lifts
CLI-SGN-43's `KemHolder` restriction for the payment KEM key only (§2); the chat KEM key keeps it.

```solidity
enum PaymentKemFamily { NONE, ZETHER_POOL, PQZ_POOL }   // 0 refused, 1 zether-pool, 2 pqz-pool
// encoded as uint8 everywhere (ABI, typed data, KDF info `u8(family)`); 0 and any value not listed by the registry
// release revert PaymentKemFamily
struct UAPaymentKemRecord { bytes32 ua; uint8 family; uint64 version; uint8 scheme; bytes32 kemPkHash; }
// typehash: UAPaymentKemRecord(bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash)
```

- **Signing:** `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)`, `PURPOSE_PAYMENT_KEM =
  keccak256("scaas.ua.purpose.payment-kem.v1")`, `digest` the record's EIP-712 digest under the registry's portable
  domain, as `UAKemRecord` (CTR-UA-07); any registered UA whose kind signs `uaMessage` may publish one, a Zether UA's
  Schnorr included (a pool payee need not be a CTR-UA-32 KEM holder; controller call).
- **Record:** scheme 1 only (ML-KEM-1024 + X25519, `kemPk = 0x01 ‖ ek (1,568) ‖ pk_X (32)`, 1,601 B, CTR-UA-32's form,
  CLI-SGN-43's combiner and checks); per `(ua, family)` its own versions and rotation, write-once in any order, never
  revoked; the registry stores the key and its hash and runs no KEM (no precompile, no verifier); views
  `paymentKemAt(ua, family, version)` (key and hash) and `paymentKemLatest(ua, family)`.
- **Seed path, per family:** `paymentKemSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.payment-kem.v1", info =
  "scaas.payment-kem.1" ‖ u8(family) ‖ ua (32) ‖ be64(version), L = 96)`; `(ek, dk) = ML-KEM-1024.KeyGen_internal(d =
  seed[0:32], z = seed[32:64])`, `sk_X = seed[64:96]`, as CLI-SGN-43; its own salt and the family byte, so it never
  equals the chat key or the other family's key.
- **Payment request:** names `(recipient UA, family, version, kemPkHash)` and the pool's own fields; the payer reads
  the key under [ARCH-POS-15](../../decisions.md#ARCH-POS-15) and refuses one whose `keccak256` is not `kemPkHash`, so a
  node cannot swap the payee's key (spec review A-14).
- **The family-labelled delivery KDF:** `deliveryKey(family, kemSecret, chainUid, token, leaf) = HKDF-SHA256(ikm =
  kemSecret, salt = ∅, info = "SCAAS-POOL-DELIVERY-V1" ‖ u8(family) ‖ chainUid (32) ‖ token (20) ‖ leaf, L = 32)`,
  `leaf` the family's fixed-length leaf encoding (`zether-pool`: the 32-byte big-endian `cm`); AES-256-GCM-SIV under it
  with a zero nonce (the key is single-use: one fresh encapsulation per record) and AAD `u8(family) ‖ chainUid ‖ token ‖
  leaf`. The sealed plaintext and the record layout are each pool's own (ZAP-55 here).
- A delivery record the recipient cannot open is the payer's to resend (the note stays in the pool), and the wallet says
  so.

**ZAP-55 — Delivery records.** A payment request (off chain; a QR payload kind is PLANNED) carries `(recipient UA,
family 1, payment KEM version, kemPkHash, k, a_k)` (ZAP-54). The payer reads and checks the key, encapsulates (`kemCt`,
1,600 B), takes `deliveryKey(1, kemSecret, chainUid, token, leaf)` and ZAP-54's AAD, and seals `be64(v) ‖ label ‖ ρ ‖
u8(passed) ‖ be32(k)` (77 B): `sealed` 93 B. Under `CREATOR`, a record for a leaf owned by another (a deposit with
`passed = 1`, an in-pool transfer) also carries `creatorMemo`: `a ‖ u8(passed)` (33 B) sealed with AES-256-GCM-SIV
under the creator memo key of ZAP-53 (zero nonce, single-use key, AAD `chainUid ‖ token ‖ leaf`), 49 B, so the label's
depositor reopens its line after a reinstall (spec review A-7). `ZetherPoolDelivery {uint8 kemScheme; bytes kemCt;
bytes sealed; bytes creatorMemo;}`; well formed means all empty, or `kemScheme == 1`, `|kemCt| = 1,600`, `|sealed| =
93`, and `|creatorMemo|` 49 under `CREATOR`, 0 under `LINEAGE` (`DeliveryMalformed`); `deliveryHash =
keccak256(abi.encode(delivery))`. The contract checks lengths only; the record never names the recipient. No view tag
(spec review F-8): a tag from the combined secret saves no decapsulation, only one AEAD that already rejects. The
recipient stays unnamed only if the KEM is key-indistinguishable (ANO-CCA): ML-KEM with implicit rejection is believed
so, an assumption of this rule. Self-deposits and own change notes need none (ZAP-53).

**ZAP-56 — Scanning** (wallet). **Reads** (spec review E-3, A-14): delivery records, leaves, roots and nullifier
records feed a decryption and the acceptance of a payment, so they follow ARCH-POS-15's rule for reads that feed a
decryption (named or default nodes, or discovered nodes only under the majority option with at least three); the wallet
downloads leaves in whole pages in order from its last position, never the pages around its own index, recomputes the
root and accepts only against a root of `poolRoots()` read that way. **Per record** from its last position:
decapsulate with each own `zether-pool` payment KEM version and open; take the sealed `k` and accept only if the leaf
rebuilt with `a_k` of that `k` **and the UA and version of the key that opened the record** (ZAP-53) equals `leaves[leafIndex]`. The
pairing is cryptographic, not remembered (spec review R-6, replacing E-4's request-log quarantine): a note made for an
`a_k` learned from one request and delivered under another key version fails the leaf check and is dropped, with no
device log, so a reinstall changes nothing (spec review E-4's linking stays closed). Residual, informational: a past
payer can still send dust under the pair it was given; the label check below covers what is shown. A note whose nullifier is spent is followed to its change leaf as ZAP-53 (2)
(spec review A-6) and dropped only when no leaf matches. **Before showing** a received note the wallet checks its label
(not `excluded`; under an association mode, in the current association root) and shows that the note's exit depends
on that label (spec review E-5); under `CREATOR` it shows the note as revocable by the label's depositor until
withdrawn (ZAP-33). Failures drop silently. ≈ one hybrid decapsulation per record and version (tens of microseconds;
10^6 records ≈ 30–60 s of one core, after which the scan is incremental [estimate, PQZ note §7.3]).

**ZAP-57 — Node.** The new entries get their `typed.rs` rows and `guard.rs` per-kind rules equal to the contract's
`mtxSelectors` both ways (the withdraws are jobs with no signer: the node builds their bytes from named fields, refuses
hex forms with `HEX_ARGS_REFUSED`, bounds every decode by length and depth); it simulates every pool job before sending
and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` / `UnknownAspRoot`, the client re-proves); it
never reports `dead` while the transaction may land; lane caps and quotes apply regular and total limits (ARCH-POS-33);
the indexer serves the pool's views from state (ZAP-66: leaves in pages of ≤ 100, roots, nullifier and deposit records,
deliveries, association labels and roots), never from logs alone, and serves leaves by page, so a client need not name
its leaf. A relayer publishes a fee schedule (gateway quote). **A node as relayer of an unsigned job** (spec review E-9):
it sends a pool withdraw only when the job pays this node at or above its quote (`relayer` is its UA and `fee ≥ quote`;
a hidden deposit's `t.beneficiaryUA` or outer fee likewise), and drops a queued withdraw whose nullifier is already
spent or pending in its own lanes; it orders a queued withdraw before newer inserts of its own lane (ZAP-60).

**ZAP-58 — Private submission for exclusions** (PLANNED): a node submit option that does not gossip a governance action
before inclusion, covering the whole sequence of ZAP-46 (`PAUSE` → exclusions → `FREEZE` → resume), not only the
exclusion (spec review E-6). Until it exists, an issuer accepts that a watched holder can withdraw first.

**ZAP-59 — Wallet.** Shows what each step reveals (§12) before signing; never submits a withdraw from the user's own
account; sets `passed = 1` on a `CREATOR` deposit for another owner and writes its creator memo; under `CREATOR` shows a
received note as revocable by the label's depositor until withdrawn, never as settled money, names that depositor and,
while the token is paused, says the depositor can still revoke it and the payee cannot withdraw (spec review E-1, A-17,
R2-5); warns before a deposit for another owner on kinds 10 / 11 or under `NAMED_ASP` that an
exclusion locks it unless both cooperate (ZAP-46); keeps pool notes in the device vault with the balance cache rules of
CTR-ZTH-19 / -24 (key `chainId:ua:token` plus the pool).

**ZAP-60 — The 30-root window's liveness.** A withdraw lands only if at most 29 inserts happen between its root and its
inclusion; 30 cheap pool operations (≈ 30 × 3.18 M regular [estimate from measured]; one zero-value note reused for
ever, ≈ 96 M gas per expiry round) expire every proof in flight. **Honest load alone** (spec review E-7; ruling 10 not
reopened): withdraws fail without any attacker once the pool sees more than `30 / (t_prove + t_queue + t_incl)`
inserts per second; at a 60 M block and ≈ 3.2 M per insert a block holds ≈ 18, so the window is under two full blocks,
and on a short block time a phone's proving time alone may exceed it. The ceiling is stated per prover target once
ZAP-48's proving times exist; each exclusion voids every association proof in flight as well. The SDK proves against
the newest root and re-proves on `POOL_ROOT_STALE`; a relayer orders a queued withdraw before newer inserts of its own
lane (ZAP-57); nothing on chain is added.

## 14. Vectors planned (SPECIFIED)

`smartcontracts/vectors/zether-pool/`, generated once and read by the Rust prover, `ua-rs`, `clientkeys` and the forge
tests (every language reads the same rows; one reproducer alone is a defect): Poseidon parameters from the Grain LFSR with
the reference-file equality and a KAT; `hash2` per tag; owner, leaf (both right-pair tags), nullifier (both modes, with
`poolId`), `ρ′` derivations; the empty-tree zeros and root, and the roots of an insert sequence (with a frontier
crossing); `poolId`, `H_pool` and `label` derivations; every typed struct's typehash and digest and `ctx` (with a
non-zero relayer and recipient); the transcript header at the 32- and 64-bit widths; the Σ transcripts and proofs (both
proof systems, the auditor link, the hidden credit) with one negative per equation; the delivery record (fixed KEM test
keys, AEAD, the creator memo) and its malformed forms; the seed derivations (the 64-byte expansion and a re-draw at each,
spec review F-7); proofs per circuit variant (all 16 withdraw keys, ZAP-9) under the product transcript and under a test
SRS marked insecure; the forged `+ r` proofs; the transcript update check of our contribution and the generator's output
(keys, CP bases). Added by the spec review (A-16 and the rows it names): the association tree (inserts, an exclusion,
inserts after it, equal to a tree rebuilt from scratch with the leaf at 0); the nullifier record, `withdrawMemos` and
deposit record packings; `deliveryHash`, `sigmaHash`, `auditorLinkHash`, `creditHash`; both digests of every entry (the
statement and the signed, F-1), each with a non-zero unbound field where one exists (AGENTS.md's canonicalisation trap);
the `PURPOSE_ZETHER_POOL` and payment-KEM `uaMessage` digests, `UAPaymentKemRecord`'s typehash, the payment KEM seed and
`deliveryKey` for both families (ZAP-54); the deposit's transfer statement under the pool `opTag` with
`envelopeBinding = statementDigest`, and the copied pair refused by both transfer entries (E-11); a `CREATOR` line (a
deposit with `passed = 1`, a spend, the creator's ragequit of the change; and the creator's ragequit after the payee's
partial withdraw, E-1); the cooperative ragequit of ZAP-46; the recovery rows of ZAP-53 (A-6, A-7); a `relayer =
SHIELD_POOL` and an unregistered-relayer negative (A-3); a deposit on a token with `minDecoyFee > 0` (A-4); the
`PoolKeyTranscript` refusal of a test-SRS key library (A-10); the CP conditions of ZAP-38 by tests that can fail (R-9):
forged proofs for a `cCp` not in the gate identity and a committed value on a public-input row, a transcript KAT with a
verifier mutant that absorbs `cCp` after `β`, a mutant that drops the Σ call killed by a value-mismatch fixture per
link (R2-3; the out-of-span `cCp` against the PoK-skip and Σ-drop mutants together), a
prover test of the fresh non-zero `B_3` coefficient (condition 6 is an audit-unit statement, no test); non-boolean
`passed`, `x`, `passed2` (F-4); a malformed point through the relay path reverting by name (E-8). Added by the second
fix round: the opening PoK of ZAP-67 per role and its negatives (another `cCp`, role, proof, digest; a scalar `≥ r`;
a garbage PoK against the skip mutant); two hidden withdraws of one note with different `w` whose masks differ, and two
with equal `change` whose masks differ by nothing but the public fee difference (R-1); the pool deposit's statement
under both pool `opTag`s accepted by the release's transfer verifier and refused under a plain transfer's entry, with
`minDecoyFee > 0` (R-2); `poolCredit(nf)` with its `keyEpoch` across an auditor key replacement (R-4); the
`poolAssocLabels` reader rebuilding the contract's root after an exclusion (R-5); `nk_k` per KEM version and a note
for `a_k` delivered under another version dropped (R-6); the deposit's recovery on a BUNDLE and a COMPACT token by
`Y_t1 = H_pool` (R-10). Added by the third fix round (R2): two proofs of one statement, and each Σ link with its
opening PoK, sharing no nonce (`pok.a` differs from the link's point, no response repeats) and a prover API that takes
no nonce from its caller (ZAP-68, R2-1); two `CREATOR` attempts of one note to two owners giving different `ρ′_free`
(ZAP-53, R2-2); per link a value-mismatch fixture against the Σ-drop mutant (ZAP-38 condition 4, R2-3); a kind 10 / 11
pool token created without `PAUSE` and without `FREEZE` accepted, its `poolExclude` refused as `freeze` is, and on a
token with `FREEZE` but no `PAUSE` an exclusion whose path a deposit made stale reverting `AssociationPathStale`
(ZAP-2, ZAP-25; the owner's revised ruling). Each positive row
has its negative; mutants per ARCH-POS-23.

## 15. Flows

Hidden deposit (ZAP-15, ZAP-16):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (Zether UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: ρ from seed + t.salt, p = hash2(PAIR, a, ρ), label from sendCounter, cm, statement digest
    W->>W: Zether transfer proof to H_pool (pool opTag, binding = statement digest), CP proof of cm with cCp, Σ link, opening PoK of cCp
    W->>W: Schnorr over the signed digest (statement + proof and Σ hashes)
    W->>R: named fields
    R->>T: mtxPoolDepositHidden(t, transferProof, cm, sigma, depositProof, delivery, validUntil, auth)
    T->>T: legs = [H_pool], label, signature, transfer verify, deposit proof, Σ, opening PoK
    T->>T: acc debited, sink += (C_out, D_out), record R, deposit record, insert cm (and the association leaf)
```

Withdraw (ZAP-20, ZAP-21):

```mermaid
sequenceDiagram
    participant O as Note owner (nk)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: read newest root and every leaf page from state (ARCH-POS-15), build the path locally
    O->>O: ctx = statement digest mod r, PLONK proof (root, nf, changeLeaf, w, fee, ctx, poolId)
    O->>R: named fields + proof (no signature)
    R->>T: mtxPoolWithdraw(w, delivery, link, proof)
    T->>T: root window, nullifier unspent, ctx, verify
    T->>T: nf spent, insert changeLeaf, pay w (PUBLIC or ZETHER leg) and fee to the relayer
```

Hidden-amount withdraw (ZAP-61 – ZAP-65):

```mermaid
sequenceDiagram
    participant O as Note owner (nk)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: read newest root, leaf pages, the recipient's key Y_rcpt and Y_a (ARCH-POS-15)
    O->>O: credit (cW, dW), auditor copy (cWa, dWa), cCpW, wMemo, ctx = statement digest mod r
    O->>O: PLONK proof (root, nf, changeLeaf, wMemo, fee, ctx, poolId; w committed), credit Σ link, opening PoK of cCpW
    O->>R: named fields + proof + Σ (no signature)
    R->>T: mtxPoolWithdrawHidden(w, credit, sigma, delivery, link, proof)
    T->>T: root window, nullifier unspent, ctx, verify, credit Σ, opening PoK
    T->>T: nf spent, wMemo stored, insert changeLeaf, R_w stored, pending[recipient] += (cW, dW), fee to the relayer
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
7. Ragequit reads the stored leaf (no path); ragequit and exclusion open under `PAUSE` (ZAP-22, ZAP-45; the ragequit
   part approved by the owner 2026-11-30, call 21).
8. Exclusion by the bit-5 `FREEZE` holder; the association window restarted by an exclusion (ZAP-25).
9. The pool verifier forwards `gas()` (CTR-ZTH-15) instead of the spike's fixed bounds (ZAP-37).
10. The auditor link on every withdraw once on (ZAP-40); zero-value withdraws allowed (ZAP-21).
11. The payment KEM key as its own registry record space (ZAP-54); the delivery record's layout (ZAP-55).
12. LegoGroth16's phase 1 from the Zcash Powers of Tau (ZAP-43).
13. No `decisions.md` entry of its own: `ZAP-` ids are not register ids and `docs_check` does not require one. The
    owner's answers (Q1–Q4, calls 21 and 23, the opening PoK) are recorded in ARCH-POS-31's Change, "Zether pool spec
    answers" (branch `pqz-anonymity`); the controller calls are listed there once the build starts (spec review A-17,
    R-7).

Added by the spec review's fix round (2026-11-30):

14. Two digests per entry with a proof or Σ link: a statement digest (gives `ctx`, absorbed by the Σ transcripts) and a
    signed digest nesting it with the proof hashes (§5; spec review F-1).
15. The hidden-amount withdraw as its own entry `mtxPoolWithdrawHidden`; one commitment per committed value; `wMemo`
    proven in the circuit from the nullifier's secret, so the `CREATOR` line stays recoverable (§5.7, ZAP-64, ZAP-65); its
    mask keyed by `changeLeaf`, not `nf` (spec review R-1).
16. The deposit's transfer under its own `opTag` (`SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/<mode>`) with `envelopeBinding =
    statementDigest` on every path; the sender memo's `toUA_1 = 0` on commit-reveal, `Y_t1 = H_pool` the marker on both
    paths (ZAP-15 (7); spec review A-4, E-11, R-10).
17. `minDecoyFee`'s floor exempted for the pool leg rather than a creation refusal (ZAP-15 (7); spec review A-4).
18. The shared payment KEM record: `family` a `uint8` enum (1 `zether-pool`, 2 `pqz-pool`), the portable domain, any
    `uaMessage`-signing kind may publish, the seed path keyed by `ua` and `version` as CLI-SGN-43, the
    `SCAAS-POOL-DELIVERY-V1` KDF (ZAP-54; spec review A-9). No view tag in the Zether record (ZAP-55; spec review F-8).
19. `poolSeed` per Zether UA from the BIP-39 seed; field elements by a 64-byte HKDF and a counter re-draw (ZAP-53).
20. `CREATOR`'s creator memo in the delivery record (ZAP-55; spec review A-7); `assocLabels` and `assocIndex` in state
    (ZAP-10, ZAP-12; spec review A-5); the sealed `k` and the quarantine of unrequested pairs (ZAP-56; spec review E-4; the quarantine replaced by call 27).
21. The ragequit's payout skips the receiver check `R` and `PAUSE` (ZAP-22; spec review A-15). **Approved by the owner
    2026-11-30** as a CTR-GOV-17 addition (ARCH-POS-31's Change).
22. Test-SRS keys refused by a pinned transcript hash at deploy and `initialize` (ZAP-9; spec review A-10).
23. No batch exclusion; `PAUSE` first instead (ZAP-25, ZAP-46; spec review E-6). No second output leaf for the `CREATOR`
    in-pool transfer (ZAP-33; spec review A-11). **Approved by the owner 2026-11-30**, with exclusion after a pause.
    **Revised by the owner 2026-11-30:** neither `PAUSE` nor bit 5 `FREEZE` is required on a pool token of kinds 10 / 11
    (it was: `PAUSE` required); without `FREEZE` no exclusion, without `PAUSE` an exclusion can be delayed by deposits
    (ZAP-2, ZAP-25).

Added by the second fix round (2026-11-30, spec review R-1 … R-10 and the owner's answers):

24. The opening PoK (ZAP-67) also on the auditor link's `link.cCp`, on both withdraws, beside the hidden-amount
    entries the owner named: the link's commitment rests on the same CP column, so no CP commitment's soundness waits
    on the written argument. **Approved by the owner 2026-11-30.**
25. A pool credit's `keyEpoch` stored with `R_w`; on-chain `ZetherDisclosure` does not cover a pool credit in this spec
    (off-chain opening from state only; ZAP-13, spec review R-4).
26. `poolAssocLabels` returns `(label, excluded)` per position and `assocLabels[i]` keeps the excluded label, rather
    than zeroing it (ZAP-12, ZAP-25; spec review R-5).
27. A receiving address bound to its payment KEM version in `nk_k`; the request's recipient UA is the Zether UA whose
    `poolSeed` derives `a_k`; the request-log quarantine dropped (ZAP-53, ZAP-56; spec review R-6).
28. `poolExclude` does not itself check `PAUSE` (the owner's "exclusion after a pause" read as the issuer's order,
    ZAP-25). **Approved by the owner 2026-11-30.**

## 17. Open questions for the owner

- **Q1 — Where the code lives.** The spike's pool is 45,313 B, of which Poseidon ≈ 33 KB [measured]; the Zether kinds are
  17.8–31.2 KB today, under the 60 M form line of ≈ 35 KB. Proposed: state in the token (ZAP-4), the bodies in a linked
  external library and Poseidon in a second one with one call per tree update (ARCH-POS-29's preferred split); the other
  option is a separate pool contract beside the token. A split is the owner's to approve. **Answered (owner 2026-11-30):
  as proposed: state in the token, the bodies and Poseidon in linked external libraries.**
- **Q2 — The hidden-amount withdraw** (a Σ link from a commitment to `w` to a fresh ElGamal credit and its auditor copy,
  ≈ 3.6 M [estimate], ZAP-48): ruling 2 names hidden deposits; build the hidden withdraw in the same release, or after?
  **Answered (owner 2026-11-30): in the same release.**
- **Q3 — The payment KEM key's form.** "A separate payment KEM key version": its own registry record space (proposed,
  ZAP-54, a registry release), or a dedicated version in the CTR-UA-32 record space named in the payment request (no
  registry change, but the chat client must never pick that version)? **Answered (owner 2026-11-30): its own registry
  record space (ZAP-54, a registry release); shared by the PQZ pool.**
- **Q4 — A forged withdraw proof reaches the whole token** (spec review E-2; answered, below). A setup trapdoor, a circuit,
  verifier or library bug (the unaudited `jf-plonk`, the new CP column) lets one forged withdraw pay out of
  `SHIELD_POOL`, which backs every Zether holder of the token; because hidden deposits make the pool's inflow unknown to
  the contract, nothing bounds the pool's outflow by its inflow. Options and their costs:
  - **(a) Accept**, with the blast radius `totalShielded` stated (ZAP-51, T15) and shown at token creation. Cost: none
    on chain; a token with the pool stakes its whole shielded supply on the pool's proofs until an ARCH-POS-14 round
    covers them.
  - **(b) A per-pool bound**: a counter of value in (public deposits, plus a proven hidden-deposit total) against value
    out (public `w + fee`, plus a proven hidden total), a withdraw refused past it. The public half is one slot and
    ≈ 5 k gas per entry. The hidden half has no cheap form: the sink's sum `sinkC` is a Pedersen commitment of the
    hidden total under `(G, H_pool)` whose blinding is the sum of every depositor's `s`, which nobody holds, so no party
    can prove "out ≤ in" over it; a proven total needs a party that reads every amount (the auditor under `FULL`, a
    trusted role the design avoids) or public deposit amounts (against ruling 2). A bound on the public half alone does
    not hold, since hidden-sourced value leaves by any leg. A variant that does fit: a **rate limit**, a per-window cap
    on the pool's outflow (a fraction of `totalShielded` per `N` blocks; two slots, ≈ 10 k gas), which bounds the speed
    of a drain, not its total, and delays large honest withdraws; it helps only where someone can then stop the pool
    (`PAUSE` exists on kinds 10 / 11 only).
  - **(c) A pool-ledger separation**: the pool's value kept apart from the token's other shielded supply, so a forged
    proof drains the pool only. Public deposits and `PUBLIC`-leg payouts could use a separate public-unit account; but a
    hidden deposit moves an unknown amount out of an account backed by `SHIELD_POOL`, and a hidden or `ZETHER`-leg
    credit lands in an ordinary account, so separating them needs either public amounts at the pool boundary or a
    second balance class per Zether account (pool-origin value that cannot be unshielded beyond a pool-held backing):
    a change to every Zether entry and to fungibility, the largest cost of the three.
  **Answered (owner 2026-11-30): (a), no rate limit.** The blast radius of a forged withdraw proof (a setup or soundness
  failure) is the token's `totalShielded`, an accepted risk stated in ZAP-51 and T15; no on-chain bound.
