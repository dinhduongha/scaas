# Zether anonymity: L2, the contract layer

**Status:** SPECIFIED; ZAP-0010's sender counter is BUILT in the EVM (L2 plan, the follow-up to Task 18; UNAUDITED), its auditor's reader is not. EVM built on branch `zether-pool-l2` (its L2 plan, Tasks 1–27 and 35; the release deploy, the gas rows
and the on-chain group are that plan's Tasks 31, 32 and 36, not built; [zether.md §23](../../contracts/zether.md#23-anonymity-pool-zetherpool)); the BLS12-381 verifiers, the CP construction and the Σ links are new code,
**UNAUDITED**. Layer L2 of the Zether anonymity design (owner 2026-12-01: one file per layer); the overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings (§1), the scope and the shared Zether
code changes (§2), security, privacy, vectors, flows, controller calls (§16) and open questions (§17). Rule ids and
section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6 CLI and bindings → L7 clients; the node
a side service. L1 here is EIP-2537 on the chain (ruling 12), no file of its own.

- **Consumes (the layers below):** L1: EIP-2537 on the chain; L0 ([core](2026-11-30-zether-anonymity-core.md)): the
  circuits, their public-input order and the verifiers' rules (ZAP-0027 … ZAP-0037, ZAP-0064), the Σ links and opening PoKs
  with their transcripts (ZAP-0038 … ZAP-0040, ZAP-0065, ZAP-0067, ZAP-0070) and the verifying keys and CP bases from the setup
  (ZAP-0041 … ZAP-0043, ZAP-0009); the Zether token, transfer verifier and `ZetherLib` (CTR-ZTH-*, with §2's changes); the
  registry's `requireAuthorized` (CTR-UA-*) and the GovernanceRouter (CTR-GOV-0028) with its op `mtxZetherPoolExclude`
  ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), which must land before or with this layer (owner 2026-12-01: in the
  contract release before the pre-freeze tag, with the next testnet reset, a new router address, since the factory takes
  its router once); the vectors (ZAP-0079).
- **Offers (the layers above):** the entries of §5 with named parameters, checks in order and named errors, their
  statement and signed structs with pinned typehashes (the type strings in §5, ZAP-0085), the views and ordered pages of
  ZAP-0066, the events, the payment KEM record space (ZAP-0054) and the delivery record (ZAP-0055); the gas figures of §10.
- **Build when:** L0 is merged (L1 is EIP-2537, nothing to build) and the router op of CTR-GOV-0034 is merged or lands
  with this layer; the verifying-key libraries and the proof-carrying tests are in from the start (owner 2026-12-01,
  build order (b)).

## 3. The token property and its creation options (SPECIFIED)

<a id="ZAP-0001"></a>**ZAP-0001 — The property.** `ConfidentialConfig` gains one field, `ZetherPoolConfig zetherPool`, valid on kinds 2
`NORMAL_ZETHER`, 3 `WRAPPED_ZETHER`, 10 `NORMAL_ZETHER_REGULATED` and 11 `WRAPPED_ZETHER_REGULATED`; a non-empty value on
any other kind reverts `ConfigFieldForOtherKind`. It is read at `initialize`, resolved once (below), stored, and
immutable (nothing deployed is upgraded; a different pool is a different token). **The pool field has three states**
(owner 2026-12-04, [ARCH-POS-0038](../../decisions/ARCH-POS-0038.md), one rule with the PQZ design's PQP-0001; it was a `bool
enabled`, off by default): `mode` 0 `DEFAULT`, the all-zero config, **on where the token is eligible** (ZAP-0002) with
this spec's defaults, off where it is not, with no revert for what the chain cannot verify; 1 `CUSTOM`, on with the creator's own fields, refused where
it cannot run; 2 `OFF`, no pool. On the plain kinds 2 / 3 `DEFAULT` is on when eligible; on the regulated kinds 10 / 11
the pool stays opt-in: `DEFAULT` resolves to off there and only `CUSTOM` turns it on. The resolved answer is the view
`poolOn()` (ZAP-0066), fixed for the token's life; a token created by a release that predates the pool release has no
such field and never gets a pool. **Each design reads its own field only** (public-wraps review round 1): on a
Zether kind the all-zero `pqzPool` is "empty", the other design's field, and the all-zero `zetherPool` is `DEFAULT`;
"off" is written as `zetherPool.mode = 2`, and a `mode = 2` in `pqzPool` on a Zether kind is a non-empty field of the
other kind, `ConfigFieldForOtherKind`. **`OFF` is accepted wherever the kind's own field exists** (public-wraps
review round 2): on a release that carries `zetherPool` without building the Zether pool, `DEFAULT` and `OFF` are both
accepted and resolve to off, and only `CUSTOM` is refused (`ConfigFieldForOtherKind`; public-wraps review round 3);
"must be empty" below is about the other design's kinds. **The error's number** (clarification 2026-12-06, from the L2 plan; one rule with PQP-0001): `ConfigFieldForOtherKind(uint8 field)` numbers the
groups of `TokenConfig` (`IFactoryToken`: 4 is `conf`), and both pool fields are inside `conf`, so every case of this
rule is `ConfigFieldForOtherKind(4)`. **Field order** (review X-4): the two anonymity designs' fields are
appended after `pqzOpening`, the PQZ design's `pqzPool` (its PQP-0001) then `zetherPool`, both present from the first
release that carries either; the field of a design that release does not build must be empty
(`ConfigFieldForOtherKind`). The node's `typed.rs` STRUCTS row, `ua-rs`'s create-token `initArgs` builder, the SDK's
create-token builder and the create-token vectors move once, with that release.

```solidity
struct ZetherPoolConfig {
    uint8 mode;                   // 0 DEFAULT (on if eligible, the defaults below; every other field zero / empty),
                                  // 1 CUSTOM (on, the fields below), 2 OFF (no pool; every other field zero / empty)
    uint64[] denominations;       // public deposits (ZAP-0017); empty = off, the default
    uint8 ragequitMode;           // 0 LINEAGE (default), 1 CREATOR (ZAP-0032)
    bool auditorLink;             // false by default (ZAP-0040)
    uint8 associationMode;        // 0 ALL (default), 1 CHAIN_DERIVED, 2 NAMED_ASP (ZAP-0044)
    bytes32 aspUA;                // NAMED_ASP only, else 0
    uint8 depositProofSystem;     // 0 CP_PLONK_KZG (default; circuit 18), 1 LEGOGROTH16 (circuit 19; PLANNED, refused
                                  // `DepositProofSystemNotBuilt` until its build round; ZAP-0002, ZAP-0043)
}
```

<a id="ZAP-0002"></a>**ZAP-0002 — Creation checks**, in order, each failure `PoolConfigInvalid(uint8 field)` with the field's 1-based position.
**The mode first** (owner 2026-12-04, ARCH-POS-0038): `mode > 2` is `PoolConfigInvalid(1)`.
**`OFF`** (`mode == 2`): every other field zero or empty,
else `PoolConfigInvalid` at the first non-zero one; that is the whole check, it succeeds, and the token has no pool, on
kinds 10 / 11 too: the association, ASP, auditor and verifier rules below apply to a `CUSTOM` pool only (Codex ALL-5).
**`DEFAULT`** (`mode == 0`; the all-zero config): every other field zero or empty by the same rule; then the token is
**eligible** iff its kind is 2 or 3 and the release publishes its pool verifier set (ZAP-0009) and that set's
`isSupportedOnThisChain()` answers true here (ZAP-0037: EIP-2537 with the pairing precompile `0x0f`; the token itself
exists only where Zether runs, CTR-ZTH-0052). An eligible token gets the pool with the all-zero fields, which are this
spec's defaults (no denominations, `ragequitMode` `LINEAGE`, no auditor link, `associationMode` `ALL`, no ASP,
`depositProofSystem` `CP_PLONK_KZG`); it builds that pool as `CUSTOM` would, so the key digests of ZAP-0009 still revert
on a release whose keys do not match (a broken release fails closed). A token that is not eligible (kinds 10 / 11, a
release or chain with no pool verifier set published, a set that does not run here) gets no pool: `DEFAULT` resolves to
off and **adds no revert of its own**, on every chain alike.
**The probe's answer is the chain's, never the sender's gas** (public-wraps review round 1,
[PWR-0002](2026-12-04-public-wraps.md#PWR-0002)). Before this rule a `false` from the support probe reverted the creation;
under `DEFAULT` it would be a creation with the pool off for the token's life, chosen by whoever sets the gas limit
(the relayer of a signed `mtxCreateToken`, a gas estimator converging on the cheaper pool-off path). Today's
`ZetherVerifier.isSupportedOnThisChain()` answers `false` on low gas (`gasleft() < 3 · PROBE_GAS`, and a
fixed-stipend probe that got less than its stipend). So: the pool verifier set's `isSupportedOnThisChain()` never
answers `false` because of gas, it reverts `ProbeGasLow(uint256 gasLeft)` (the factory's error, one selector) where it
has less than the gas of its whole probe; and the token calls it only when at least that gas is present, else `ProbeGasLow`, forwarding all its gas (a
presence check, never a stipend; public-wraps review round 5). **The figure
has a source** (review round 2): the verifier set declares it as a constant view, `probeGas()`, the least gas with
which the probe answers `true` on a supporting chain, found by bisection, plus 10 %, pinned by a test that re-derives it
on a test twin of the set whose floor is 0; the token reads it there by an ordinary call, whose failure reverts and is
never taken as "no pool verifier set". In `DEFAULT` and in `CUSTOM` alike a probe call that fails, or answers anything
but one word, is `ProbeGasLow`, never "off" and never `VerifierUnsupportedOnThisChain` (today's `ZetherLib` folds a
failed call into "unsupported"). With the whole gas present, `false` is the chain's answer. **Accepted assumption: the
chain's precompiles answer correctly; a faulty precompile is outside the threat model** (owner 2026-12-04,
[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md)): the floor does not give each refusal call (ZAP-0037) its own stipend,
since on a compliant chain a starved refusal call fails exactly as a real refusal does. **A must-succeed call of the
probe that fails reverts `ProbeGasLow`** (public-wraps review round 4), as op 15 does in the PQZ design: a compliant
chain that prices EIP-2537 above the bisection's chain would otherwise starve it into `false`. A missing precompile
still answers `false` (the call succeeds with no data). The must-succeed calls (G1ADD, the two valid G1MSM, the two
pairing answers) forward all their gas, so more gas cures a `ProbeGasLow` there; a chain where one fails for a reason
other than gas reverts every `DEFAULT` creation with `ProbeGasLow` at any gas, and a creator there writes `OFF`. Test: over every gas limit, a `DEFAULT` creation on an
eligible chain reverts or gives `poolOn() = true`, directly and relayed; mutants: the floor removed; a failed must-succeed call read as `false`; today's low-gas `return false` kept; `probeGas()` forwarded as a stipend. The must-succeed mutant is killed on a test
twin of the verifier set whose precompile addresses are constructor immutables, one must-succeed call priced above `probeGas()` (public-wraps spec, test 21).
**An auditor on the token does not change the
resolution** (owner 2026-12-04): with `auditorMode ≠ NONE`, `DEFAULT` still turns the pool on, with the auditor link
off (ZAP-0040's default). The auditor then has a blind spot: it cannot link a pool deposit to the withdrawal that spends
it, so value that passes through the pool leaves its view. A creator who wants no blind spot chooses `CUSTOM` and sets
`auditorLink`, or `OFF`; a wallet that creates a token with an auditor shows this before the creator signs
([public-wraps spec](2026-12-04-public-wraps.md) §3). Creation vectors: `DEFAULT` on kinds 2 /
3 eligible (pool on) and without a published pool verifier set (accepted, `poolOn()` false); `DEFAULT` with the
support probe starved (`ProbeGasLow`); `DEFAULT` on kinds 10 / 11 (accepted, off); `OFF` on kinds 2, 3, 10, 11
accepted; `OFF` on a release that does not build the Zether pool (accepted, off); `DEFAULT` with a failed probe call
(`ProbeGasLow`); `CUSTOM` with the support probe starved (`ProbeGasLow`); `CUSTOM` on a release that does not build the
Zether pool (`ConfigFieldForOtherKind`); `OFF` written in `pqzPool` on a Zether kind (`ConfigFieldForOtherKind`); `DEFAULT` or `OFF` with one non-zero
field refused; `mode = 3` refused; `CUSTOM` with `depositProofSystem = 1` on a release without circuit 19's key refused
`DepositProofSystemNotBuilt`, nothing deployed, the same config with `depositProofSystem = 0` accepted as its positive
control; `depositProofSystem = 2` refused `PoolConfigInvalid(7)`.
**`CUSTOM`** (`mode == 1`, the creator's own fields, with the refusals this rule had for `enabled = true`): `denominations` longer than 8, not strictly increasing, a zero entry, or an entry above
the token's `maxDecryptableShielded`; `ragequitMode > 1`; `auditorLink` on a token whose `auditorMode` is `NONE`;
`associationMode > 2`; `CHAIN_DERIVED` on kinds 2 / 3 (they have no freeze to exclude by); `CHAIN_DERIVED` with
`ragequitMode = LINEAGE` (reported as field 3; owner 2026-12-01, one rule with the PQZ design's PQP-0002: the label's
depositor always has an exit; kinds 10 / 11 take any association mode, ruling 9 as changed 2026-12-01); `aspUA` set without `NAMED_ASP`, or `NAMED_ASP` with `aspUA` zero or not a
registered UA; `depositProofSystem > 1`. **A deposit proof system the release does not build fails closed** (owner
2026-12-06, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; ZAP-0043): after the field checks above, `depositProofSystem = 1`
(LegoGroth16) on a release whose pool verifier set carries no key for circuit 19 reverts
`DepositProofSystemNotBuilt()`, a named error of its own, not `PoolConfigInvalid`: the value is valid and specified, its
verifier is not built yet. The L0 release is such a release. Only `CUSTOM` reaches the check (`DEFAULT` and `OFF` need
the field zero), so it changes neither of them. On kinds 10 / 11 the pool requires neither bit 7 `PAUSE` nor bit 5 `FREEZE`
in the administration word and changes neither bit's meaning (owner 2026-11-30, revised); what a pool token without
them lacks is stated in ZAP-0025. A `CUSTOM` pool needs the release's pool verifiers for every chosen option (ZAP-0009);
the token's verifier-support check covers them, with the pool verifier set's own `isSupportedOnThisChain()` (ZAP-0037:
the pairing precompile `0x0f` too; `VerifierUnsupportedOnThisChain`).
**The field numbers of `PoolConfigInvalid`** (clarification 2026-12-06, from the L2 plan): 1 `mode`, 2 `denominations`,
3 `ragequitMode`, 4 `auditorLink`, 5 `associationMode`, 6 `aspUA`, 7 `depositProofSystem`. A refusal reports the field
it reads (`CHAIN_DERIVED` on kinds 2 / 3 is 5); the stated exception stays (`CHAIN_DERIVED` with `LINEAGE` is 3). The
order of the list is the order of the checks, pinned by two-fault rows: `CHAIN_DERIVED` with `LINEAGE` on kind 2
reports 5, the earlier check.

<a id="ZAP-0003"></a>**ZAP-0003 — Fixed at `initialize`:** the sink key `H_pool` (ZAP-0005), the pool constant `poolId` (ZAP-0006), the empty-tree
root pushed into the root window (ZAP-0007), and under `CHAIN_DERIVED` the empty association root.

## 4. State (SPECIFIED)

<a id="ZAP-0004"></a>**ZAP-0004 — Namespace.** Pool state lives in the token, in its own ERC-7201 namespace `scaas.zether.pool` (pinned in
`test/v2/layout/`), beside `scaas.zether`. Nothing of it is a UA record.

<a id="ZAP-0005"></a>**ZAP-0005 — The sink.** `H_pool = hash_to_curve(msg, DST)`, suite `BLS12381G1_XMD:SHA-256_SSWU_RO_`, `msg = chainUid ‖
token(20)`, `DST = "SCAAS-ZETHER-POOL-SINK-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"` (zether.md §4's method, `HashToCurve`).
Nobody knows `log_G H_pool`. The sink keeps **no aggregate account** (owner 2026-12-01, the
contract-layer review's B-13): ruling 6's "its credits kept in state" is each deposit's own transfer record `R`, which
stays in state under the token's disclosure mode (CTR-ZTH-0038, CTR-ZTH-0048) like any transfer's, so never-lose-ciphertext
holds per deposit; no entry reads a sum, so none is written (`sinkC`, `sinkD`, `sinkCount` dropped). No entry rolls,
debits or proves from the sink, and no UA id names it. **Invariant (spec review E-11):** no entry but the
hidden deposit accepts `H_pool` as a receiver key. Two guards, each enough alone: the transfer entries refuse it (it is
no registered UA, and registration needs a proof of possession of `x`: `AccountNotRegistered`), and the deposit's
transfer statement carries the pool's own `opTag` and binding (ZAP-0015 (7)), so a `(t, transferProof)` copied from a
pending deposit verifies in no other entry. One negative vector: the copied pair refused by both transfer entries.

<a id="ZAP-0006"></a>**ZAP-0006 — The pool constant.** `poolId = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-ID-V1"), chainUid,
token))) >> 34` (222 bits, so `index + 2^32·poolId < r`). Every nullifier carries it (ZAP-0028, ZAP-0033).

<a id="ZAP-0007"></a>**ZAP-0007 — The note tree.** One append-only Poseidon tree (ZAP-0027) of depth 32: `nextIndex` (an insert at `2^32` reverts
`TreeFull`; ZAP-0069), `frontier[32]`, every leaf in state (`leaves[i]`, one slot: a wallet rebuilds a path from state alone), and
a ring of the last 30 roots (`roots[30]`, `rootCount`). Empty subtrees: `z_0 = 0`, `z_{i+1} = hash2(NODE, z_i, z_i)`, held
as code constants; the empty root is in the window from creation. A root is known when it is one of the last
`min(rootCount, 30)` pushed; every insert pushes one. A leaf is `< r` (`NotAField`).

<a id="ZAP-0008"></a>**ZAP-0008 — The nullifier set.** `nullifiers[nf]`, one slot, shared by withdraw and ragequit; non-zero means spent. The
slot holds the spend's record for seed recovery (no log needed): `kind (8: 1 withdraw, 2 ragequit, 3 hidden-amount
withdraw) ‖ changeIndex (32) ‖ w (64) ‖ fee (64)`, `w = 0` for kind 3, whose proven `wMemo` (ZAP-0064) is kept in
`withdrawMemos[nf]` (one slot). `nf` is `< r` (`NotAField`). **Spend log** (Codex ALL-1): `spends[i] = nf` in spend order and `spendCount`,
one slot per withdraw and ragequit, so a reader enumerates every spend, its record, memo, credit and auditor link in
ordered pages (`poolSpends`, ZAP-0066) without naming a nullifier (ZAP-0056).

<a id="ZAP-0009"></a>**ZAP-0009 — Verifying keys.** The pool verifiers are the release's, one canonical set fixed at deployment
([CTR-ZTH-0020](../../contracts/zether.md#CTR-ZTH-0020)); the creator never names one. One key per circuit variant: the
withdraw for each `amount (public / hidden) × ragequitMode × (association on / off) × auditorLink` (16 keys), the
ragequit for each `ragequitMode` (2), the deposit for each `depositProofSystem` (2): 20 keys specified. **19 are built** (16 withdraw, 2 ragequit, the CP-PLONK
deposit, circuit 18); circuit 19's key (LegoGroth16) is PLANNED and comes with that option's build round (ZAP-0043; owner
2026-12-06), so the L0 release carries 19 keys and `POOL_KEY_DIGESTS` over `circuitId` 0–18. The keys live in linked
key libraries (§17 Q1), grouped so each library stays under the form line: 19 keys of ≈ 2.5–3 KB are ≈ 48–57 KB
[estimate] (20 keys ≈ 50–60 KB), so at least two libraries; the build measures them and pins the split with `LinkClosure` pins.
**Key binding, per proof system and circuit (spec review A-10; Codex ALL-2).** A release pins each proof system's
ceremony artefacts: `POOL_TRANSCRIPT_SHA256` (the sha256 of the release's final transcript of ZAP-0041, `srs/eip4844-2p15.json`, the EIP-4844 2^15 sub-transcript extracted in the pool crate's form, not of the published `transcript.json`; the source of the 16 withdraw keys, the 2
ragequit keys, the CP-PLONK deposit key and the CP bases) and, for the LegoGroth16 option, `LEGO_PHASE1_SHA256` (ZAP-0043's
extended phase 1) and `LEGO_PHASE2_SHA256` (the deposit circuit's final phase-2 transcript, its whole contribution
chain), both PLANNED and pinned first by the release that builds circuit 19; and, per circuit, the generated key: `POOL_KEY_DIGESTS[circuitId]`, the sha256 of the key's canonical bytes
with its commitment bases where it has them, one entry for each key the release carries (19 until circuit 19 is built, then 20). Each key library reports `(circuitId,
keyDigest)` per key; the deploy script and the token's `initialize` refuse a library whose digest is not the release's
for that circuit (`PoolKeyDigest`). The digest is the library's own report, so this is a guard against accident; the
binding check, that each pinned digest comes from its proof system's pinned artefacts and the circuit, is the CI
generator of ZAP-0042 (3) and ZAP-0043. **Circuit ids and the digest preimage** (Codex RR-9; byte names of ZAP-0070).
`circuitId` is a `u8`: a withdraw `8·hidden + 4·ragequitMode + 2·association + auditorLink` (0–15; `hidden` 1 for the
hidden-amount variant, `association` 1 under `CHAIN_DERIVED` or `NAMED_ASP`), a ragequit `16 + ragequitMode` (16, 17),
a deposit `18 + depositProofSystem` (18 CP-PLONK, 19 LegoGroth16, PLANNED). `POOL_KEY_DIGESTS[circuitId] = sha256(preimage)`,
one versioned preimage per proof system, every point in its EVM form (`G1`, 128 B; a G2 point 256 B in EIP-2537's
encoding, ZAP-0036), never compressed, every scalar `Fr32be`, every list preceded by `u32be(length)`. PLONK:
`"SCAAS-ZETHER-POOL-KEY-PLONK-V1" ‖ u8(circuitId) ‖ u64be(domain size) ‖ u64be(public input count) ‖` the sigma
commitments, the selector commitments and the coset constants `k` (each list in `jf-plonk` 0.8.0's `VerifyingKey`
order) `‖ G1(g) ‖ G2(h) ‖ G2(β·h)` (the open key) `‖` the commitment list, per committed value in the order of ZAP-0064
`u8(role) ‖ u32be(j) ‖ G1(B_1)`, then `G1(B_2) ‖ G1(B_3)` (an empty list and no `B_2`, `B_3` where the circuit commits
nothing). LegoGroth16 (circuit 19): `"SCAAS-ZETHER-POOL-KEY-LEGO-V1" ‖ u8(circuitId) ‖` the key's fields under the
encodings above; **this serializer is pending** until the crate and its revision are pinned (ZAP-0043; Codex R2-6): this
revision does not fix its field list, so no release digest for circuit 19 is accepted until the release publishes the
ordered fields, each field's encoding and length and the exact placement of the commitment bases, with one full
preimage whose SHA-256 a second tool reproduces independently. The build publishes each system's field list as a
vector; CI regenerates the preimage bytes and compares them with the key material the
pinned release libraries serve (not only the digests they report); a format change is a new version string. How
LegoGroth16's phase 2 runs stays a cryptography-review item (ZAP-0043). Keys from the insecure test SRS exist only in a forge-only harness under `test/`,
never under `src/`. **How the entries reach their verifiers** (review B-5; build order (b), owner 2026-12-01): the pool
body calls its verifiers through the implementation's verifier references, as the transfer and burn verifiers are
(CTR-ZTH-0020: the release's verifier set fixed at deployment); `POOL_KEY_DIGESTS` belong to that verifier set, not to the
token; on a chain where the published pool verifier set's probe answers `false`, `mode = CUSTOM` reverts
`VerifierUnsupportedOnThisChain`; on a release with no pool verifier set it reverts `ConfigFieldForOtherKind` (ZAP-0001);
`mode = DEFAULT` resolves to off in both (ZAP-0002). `initialize` recomputes the `sha256` of the token's own keys, four (the public- and
the hidden-amount withdraw of its options, the ragequit of its `ragequitMode`, the deposit of its
`depositProofSystem`; R2-B-4), over the key words the library serves (a few thousand gas per key) and compares each
with its digest, so the contract, not the library's report, is the check.
The harness under `test/` deploys an implementation over a stub or test-key verifier set. **Contract tests** (build order (b)): the key libraries and every proof-carrying test are in from the contract's
first merge, L0 being merged before it. Negatives: a release-digest verifier set with one test-SRS key library, that library refused at deploy and
`initialize` (`PoolKeyDigest`; a whole test-key set carries its own digests, so the deploy script's release pins catch
it, not the contract; R2-B-4); a PLONK key from the right
transcript for another circuit variant refused; a LegoGroth16 key from another valid phase-2 output over the same phase
1 and circuit refused, by the digest and by the CI generator.
**Where the key libraries are linked, and what serves the words** (clarification 2026-12-06, from the L2 plan). The key libraries are
linked into the release's pool verifier set, the one contract the token's env references. That contract verifies with
them and serves, by declared views, each circuit's digest preimage bytes (the words `initialize` hashes) and
`POOL_KEY_DIGESTS[circuitId]`. The token holds no key code. The views' names and signatures are the build's, pinned
by its ABI test. A release without the LegoGroth16 option has 19 keys, not 20: circuit 19 has no key and a zero
digest (ZAP-0002 refuses the option there).
**The slot** (owner 2026-12-06, [CTR-TOK-0029](../../contracts/token-wrappers.md#CTR-TOK-0029)'s Change of that day). "The
implementation's verifier references" are the env's dependencies, and the Zether kinds use all four of the old cap.
The cap `ChainEnvCode.MAX_DEPS` moves from 4 to 5, and the pool verifier set is `deps[ENV_ZETHER_POOL]`, index 4,
after `ENV_ZETHER_DISCLOSURE` (index 3). The Zether kinds' `validateEnv` accepts four dependencies (a release that
publishes no pool verifier set) or five, the fifth with code; any other count is `BadInit`. "The release publishes its
pool verifier set" (ZAP-0002) is the fifth dependency present. Only a Zether release with the pool carries it: the env
is the release's, so each of its clones holds the five, whatever its `mode`; every other kind's env is unchanged.

<a id="ZAP-0010"></a>**ZAP-0010 — Deposit records**, keyed by `label` (ZAP-0024): `depositor (bytes32) ‖ ref (bytes32) ‖ leafIndex (u32) ‖
depositIndex (u32, the label's position in `depositLabels`, ZAP-0012) ‖ source (u8: 1 hidden, 2 public) ‖ excluded (bool) ‖
sendCounter (u64)`,
three slots. `ref` is the `entryRef` of a hidden deposit (its salt is `t.salt`, kept in its record `R`) and `denomination (u64) ‖ salt (bytes16)`
of a public one. A label already present reverts `LabelTaken`.

**Sender counter (BUILT, UNAUDITED; the auditor's reader of it, ZAP-0074, is SPECIFIED).** On a hidden deposit ZAP-0016 stores the checked `t.sendCounter` used for the
label and `entryRef`, before the sender's increment. On a public deposit the field is zero. Only `source`
distinguishes the two, since a hidden deposit can use counter zero. The field fits after `excluded` in slot
three (byte offset 10). Both `poolDeposit` and the ordered `poolDeposits` page return it as a named field.
Neither the transfer record `R` nor the label derivation changes.

<a id="ZAP-0011"></a>**ZAP-0011 — Delivery records**, in state by SSTORE2: `deliveryCount`, `deliveries[i] = (leafIndex, pointer)`; the data is
`kemScheme ‖ kemCt ‖ sealedNote ‖ creatorMemo` (ZAP-0055; `creatorMemo` empty under `LINEAGE`). No field names the recipient.

<a id="ZAP-0012"></a>**ZAP-0012 — Deposit list and association state.** In every mode the labels in deposit order, `depositLabels[i]` (one
slot per deposit; the record's `depositIndex` points back; Codex ALL-1, was `assocLabels` under `CHAIN_DERIVED` only),
and `poolDeposits(from, n)` returns each position's label and its record (ZAP-0010), so a payee's label check, an
auditor and a recovering wallet read every label in ordered pages, never by a label of their own (ZAP-0056).
`CHAIN_DERIVED`: a second depth-32 tree of association leaves `hash2(ASSOC, label, 0)` in deposit order (position `i`
is the deposit's `depositIndex`; frontier, the last 30 roots `assocRoots[30]`, `assocEpoch`), so a withdrawing wallet
and the issuer build any association path from state alone (spec review A-5). An excluded position is leaf 0 in the
tree; its label stays in `depositLabels[i]` (the record of what was admitted) and its record says `excluded`, so a
reader builds the contract's tree from the `poolDeposits` pages: `hash2(ASSOC, label, 0)`, or 0 where `excluded` (spec
review R-5). `NAMED_ASP`: a ring of the last 30 roots the ASP posted (`aspRoots[30]`, `aspSeq`). **Known roots** (review B-9): an
ASP root is known when it is one of the last `min(aspSeq, 30)` posted; an association root when it is one of those
pushed since the last `assocEpoch` restart (at most 30); a slot never written is never known. `assocNext`, the
association tree's next index, is the deposit count (`depositLabels.length`; review B-10).

<a id="ZAP-0013"></a>**ZAP-0013 — Auditor link and hidden-credit records.** Auditor link (option on): per withdraw, `auditorLinks[nf] =
(pointer, keyEpoch)`, the data `C_a ‖ D_a ‖ C_cp` (384 B, SSTORE2), `keyEpoch` the auditor key's epoch of
[CTR-ZTH-0095](../../contracts/zether.md#CTR-ZTH-0095). Hidden-amount withdraw: `poolCredits[nf] = (record, keyEpoch)`, the
credit record `R_w = Y_rcpt ‖ C_w ‖ D_w ‖ C_wa ‖ D_wa` (640 B; the auditor copy `O ‖ O` when left out) under the token's
disclosure mode as a transfer's `R` (BUNDLE inline, commit-reveal by SSTORE2 pointer, CTR-ZTH-0038), so the credit's
ciphertext stays in state, not only its sum in `pending`; `keyEpoch` is the token's `auditorEpoch` when the credit was
made (as `entryAuditorEpoch`, CTR-ZTH-0095; the credit Σ transcript absorbs it), so the auditor knows which key opens
`(C_wa, D_wa)` and its reader refuses a credit of another epoch (spec review R-4). `poolCredit(nf)` returns `R_w`,
`keyEpoch` and the auditor key of that epoch. **Disclosure:** `ZetherDisclosure`'s on-chain openings are keyed by
`entryRef` and do not cover a pool credit in this spec: the recipient opens `(C_w, D_w)` and the auditor `(C_wa, D_wa)`
off chain from state (controller call 25; an on-chain opening keyed by `nf` would be a later addition).

<a id="ZAP-0014"></a>**ZAP-0014 — Accounting.** A hidden deposit moves value from the depositor's `acc` into the sink: `totalShielded` moves only
by the transfer's `txFee` when a beneficiary is named, paid as for any transfer (CTR-ZTH-0005, ZAP-0016). A public deposit
moves `d·shieldScale` public units from the depositor to `SHIELD_POOL` and adds `d` to `totalShielded` (the `maxShielded`
cap as `mtxShield`). A payout on the `PUBLIC` leg, a public-source ragequit and every relayer fee move public units out of
`SHIELD_POOL` (`_poolMove`) and subtract from `totalShielded` (review B-1); a payout on the `ZETHER` leg adds `[w]G` to the recipient's `pending`,
and a hidden-amount withdraw adds `(C_w, D_w)` (no units move, `totalShielded` unchanged in both). The sink is never
debited, so CTR-ZTH-0026's "every balance ≤ `totalShielded`" excepts it (the sink never proves). `_poolMove` reverts on an
insufficient `SHIELD_POOL` balance; that stops only a payout above the whole token's shielded backing, never one above
the pool's own value, which the contract cannot know once deposits hide amounts (spec review E-2; accepted by the
owner 2026-11-30, no bound or rate limit: §11 T15, §17 Q4).
Invariant tested (in the forge harness, where every amount is known): Σ deposits = Σ (w + fee) + Σ ragequits + Σ live
note values, and `balanceOf(SHIELD_POOL) == totalShielded·shieldScale` (CTR-ZTH-0051), the handler calling both ragequit
sources.

## 5. Entry points (SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing, ARCH-POS-0029), `nonReentrant`, checks before effects,
and relayable by anyone with a fee of 0 too, **by a direct call only** (ZAP-0084's table; owner 2026-12-01; the
contract-layer review's B-3, B-4, B-2): no pool entry is on `mtxSelectors()` or `_uaAllowed`, so there is
no envelope to strip (CTR-ZTH-0034's attack has no surface here) and no envelope fee for `_regPre` to refuse under `PAUSE`
or for a frozen signer; a hidden deposit's relayer is paid by the transfer's inner fee to `t.beneficiaryUA`
(CTR-ZTH-0005), every other entry is relayed at fee 0 or sent by its signer, so a ragequit stays reachable under `PAUSE`
and for a frozen depositor. Signed entries are typed EIP-712 under the token's own domain, `SaltedEIP712`'s five fields
(name, version, `chainid`, `verifyingContract`, `salt = chainUid`, CTR-MTX-0002; review B-11), with `chainUid` in the
struct ([CTR-ZTH-0036](../../contracts/zether.md#CTR-ZTH-0036)); the token builds each struct from the entry's arguments,
hashing every `bytes` and nested object itself (as `PqzAuth`'s `proofHash`), so no caller-supplied hash is trusted. Every
pool signature goes through `registry.requireAuthorized(ua, PURPOSE_ZETHER_POOL, digest, auth)` with
`PURPOSE_ZETHER_POOL = keccak256("scaas.ua.purpose.zether-pool.v1")`. Points are `IZetherToken.G1` (EIP-2537, 128 B).
Typehashes are pinned (`*TypehashIsPinned`). The token fills `chainUid` into every signed struct from its own value;
only the two withdraw structs carry it as an argument (they are unsigned). Common checks, first on every entry: the pool
enabled (`PoolDisabled`), a withdraw's `chainUid` equal (`IAdmin.ChainUidMismatch(expected, got)`), `block.number ≤ validUntilBlock`
(`Expired`).

**Statement and signed digests (spec review F-1).** A proof or Σ link that takes a context never takes a digest that
contains its own bytes. Each such entry has a **statement digest**, the EIP-712 digest of a typed struct of every field
except proof and Σ bytes (for the auditor link and the hidden credit: their points only, never the Σ commitments `a_i`
or responses); it gives `ctx = uint256(statementDigest) mod r`, it is what every Σ transcript of the entry absorbs, and
the deposit's transfer proof binds it (ZAP-0015 (7)). A signed entry's UA signs a second struct that nests the statement
and adds the hashes of the proofs and Σ links, so the UA signs after proving (as `PqzAuth.proofHash`). Both typehashes
of each entry are pinned and have vectors.

### 5.1 Hidden deposit Z-a

```solidity
function mtxPoolDepositHidden(
    ZetherMulti calldata t,             // the transfer: one leg, to the sink; t.salt also seeds rho (ZAP-0053)
    bytes calldata transferProof,       // Zether's transfer proof (CTR-ZTH-0018), under the pool's opTag (ZAP-0015 (7))
    bytes32 leaf,                       // cm (ZAP-0028)
    ZetherPoolSigma calldata sigma,     // the Σ link (ZAP-0039)
    bytes calldata depositProof,        // CP-PLONK, or LegoGroth16 once built (ZAP-0043), by the token's option
    ZetherPoolDelivery calldata delivery, // empty for a self-deposit
    uint64 validUntilBlock,
    IUARegistry.UASig calldata auth     // the depositor Zether UA's Schnorr
) external returns (bytes32 label);

struct ZetherPoolSigma {
    G1 cCp; G1 a1; G1 a2; uint256 zV; uint256 zS; uint256 zR0; uint256 zR1;
    ZetherPoolOpeningPok pok;           // the opening PoK of cCp (ZAP-0067)
}
struct ZetherPoolOpeningPok { G1 a; uint256 zV; uint256 zR0; uint256 zR1; }
// statement: ZetherPoolDepositHiddenStatement(bytes32 chainUid,bytes32 depositor,ZetherMulti transfer,bytes32 leaf,
//   bytes32 label,bytes32 deliveryHash,uint64 validUntilBlock)G1(bytes32 x0,bytes32 x1,bytes32 y0,bytes32 y1)
//   ZetherLeg(G1 yTo,G1 cOut,G1 cAud,G1 dAud)ZetherMulti(uint64 accSeq,uint64 sendCounter,uint256 validUntilBlock,
//   bytes16 salt,bytes32 beneficiaryUA,uint256 decoyFee,G1 yFrom,G1 dOut,G1 cDeb,ZetherLeg[] legs,bytes sealedMemo)
// signed:    ZetherPoolDepositHidden(ZetherPoolDepositHiddenStatement statement,bytes32 transferProofHash,
//   bytes32 sigmaHash,bytes32 depositProofHash) followed by the referenced types G1, ZetherLeg, ZetherMulti,
//   ZetherPoolDepositHiddenStatement (EIP-712 order)
```

`transfer` is the typed `ZetherMulti` of typed-signing C3, hashed by the struct hash the transfer entries already use
(`ZetherLib`'s `UAZetherTransfer` types), never an opaque word, so a typed-data wallet shows the transfer's fields
(Codex ALL-16); both typehashes are pinned and the wallet's display of the nested transfer has a vector.

The entry's former `salt` argument is gone: `ρ` derives from `t.salt` under its own label (ZAP-0053), so one salt serves
the transfer's `s` (CTR-ZTH-0030) and the note, and the record stores it once, in `R` (spec review A-13). The two expiries
are both checked: `t.validUntilBlock` by the transfer's own check, the entry's by the common check.

<a id="ZAP-0015"></a>**ZAP-0015 — Checks, in order** (the transfer's cheap sequence and expiry checks of (7),
`accSeq`, `sendCounter` and `t.validUntilBlock`, run before the signature check of (6), so a stale deposit costs no
verify; review B-8; clarification 2026-12-06, from the L2 plan: they run directly before (6), after (5), so a stale counter
whose label is taken answers `LabelTaken`). (1) common checks; `PAUSE` on a regulated kind (the kind's error). (2) `t.legs.length == 1`
(`PoolDepositLegs`), `t.legs[0].yTo == H_pool` (`PoolSinkKey`), `t.decoyFee == 0` (`PoolDecoyFee`). (3) `depositor =
toUA(t.yFrom)` is a registered Zether UA, `kindOf == 0x0141` (`AccountNotRegistered`); on kinds 10 / 11 the
depositor's admission (ZAP-0045), in this order: `_regSender(depositor)` (`TokenPaused`, `Frozen`, `NotAllowed`,
`Denied`), then `_regReceiver(depositor)` (`NotAllowed`, `Denied`, then `NotEligible`, or `ComplianceRegistryUnavailable` under `KYC`, review R3-B-1; `IRegulatedToken`'s errors;
the contract-layer review's R2-B-1). (4) `leaf < r` (`NotAField`);
the delivery well formed (ZAP-0055). (5) `label` computed (ZAP-0024), absent (`LabelTaken`). (6) The statement digest (§5,
`transfer = hashStruct(t)`, the typed `ZetherMulti` of typed-signing C3; `deliveryHash` per ZAP-0055, 0 for its one empty
form); the
signed digest with `transferProofHash = keccak256(transferProof)`, `sigmaHash = keccak256(abi.encode(sigma))`,
`depositProofHash = keccak256(depositProof)`; `requireAuthorized(depositor, …)` over the signed digest; failure is the
registry's `UAUnauthorized`. (7) The transfer's own checks and verify as `mtxConfidentialTransfer` in the token's
disclosure mode (accSeq, sendCounter, the sender hooks passed in (3), auditor rules of CTR-ZTH-0042 / 0049, `StaleAccSeq` and
the rest unchanged), with four pool rules: the sink key is the receiver key (no UA, no registry lookup); the statement's
`opTag = keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/" ‖ mode)` (`mode` the token's, as the multi transfer's) and its
header carries `bindingTag = keccak256("ZTX_V1_DIRECT")` with `envelopeBinding = statementDigest` (a direct call, the
only path, §5; the depositor's signature is the authority, so the prover knows both at proving time; spec
review A-4, E-11); `minDecoyFee`'s floor does not apply (`d = 0` by (2): one leg, no decoy, and the sink has no public
balance to pay; spec review A-4), the exemption a parameter of `ZetherLib`'s floor check (§2); on commit-reveal the
sender memo's `toUA_1 = bytes32(0)` (no UA is 0); on both paths `R`'s receiver key `Y_t1 = H_pool` is the deposit's
marker, which recovery reads (ZAP-0053; spec review R-10). The transfer verifier accepts the pool `opTag` only by the
shared-code change of §2 (spec review R-2). (8) `ctx = statementDigest mod r`; the deposit proof under the token's key
with public inputs `(leaf, label, ctx)` and the commitment `sigma.cCp` (ZAP-0029; `BadProof`, `PrecompileMissing`). (9) The
Σ link (ZAP-0039; `BadSigma`). (10) The opening PoK `sigma.pok` of `sigma.cCp` (ZAP-0067; `BadOpeningPok`), in the same call
on the same `cCp`.

<a id="ZAP-0016"></a>**ZAP-0016 — Effects.** The transfer's effects with the sink in place of `pending_t`: `acc_f` debited (the
credit `(C_out, D_out)` kept in `R` only), `sendCounter_f++`, the record `R` (and memo) stored under `entryRef`, the inner fee to
`t.beneficiaryUA` (the relayer's pay, CTR-ZTH-0005; a native id or a registered SIGNING derived UA, under an unshield's recipient rule, by that
rule's Change of 2026-12-08, built by the L2 plan's Task 35, `45ace4a1b`); the deposit record (ZAP-0010, source hidden); `leaf` inserted;
`depositLabels` appended; under `CHAIN_DERIVED` the association leaf inserted (admission, ZAP-0045); the delivery record if any;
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

<a id="ZAP-0017"></a>**ZAP-0017 — Checks, in order.** Common checks; `denominations` non-empty (`PublicDepositsOff`); `PAUSE`; `denomination` in
the list (`DenominationUnknown`); `denomination ≤ maxShielded − totalShielded`, the room CTR-ZTH-0026's cap leaves
(`AmountOutOfRange(denomination, room)`, as `ZetherLib.shield`; Codex ALL-4: a listed denomination can exceed the room
left; vectors at exactly the room and one over, the nonce, balances and tree unchanged on the refusal); `rightPair < r`
(`NotAField`); `nonce == poolNonce[depositor]` (`PoolNonce`); the delivery well formed (ZAP-0055); `label` computed and absent; on kinds 10 / 11 the depositor's admission
(ZAP-0045) as ZAP-0015 (3), `_regSender(depositor)` then `_regReceiver(depositor)` with their errors (R2-B-1);
`requireAuthorized(depositor, …)` (any registered SIGNING UA or `msig`:
the public side of a Zether token may be any UA, CTR-ZTH-0051; an ML-DSA kind fits a transaction only through the
registry's expanded-key cache or a precompile: an uncached ML-DSA-65 verify alone is ≈ 19.0 M [cited,
`docs/audit/prompts/prompt-evm-ua-verifiers.md`, 2026-11-15], and the SDK refuses such a build by its measured gas table).
The entry has no proof, so its signed digest is its statement digest.

<a id="ZAP-0018"></a>**ZAP-0018 — Effects.** `poolNonce[depositor]++`; `denomination·shieldScale` public units
`depositor → SHIELD_POOL` by `_poolMove` as `_mtxShieldBody` does (`_uaMove` to `SHIELD_POOL` reverts
`ShieldPoolNotPayable` by design; spec review A-13; the payer's hooks are ZAP-0017's admission, `_poolMove` runs
none), `totalShielded += denomination`; the leaf `hash2(LEAF, hash2(PAIR,
denomination, label), rightPair)` computed on chain with the contract's own `denomination` and `label` (review F-7) and
inserted; the deposit record (source public); `depositLabels` appended; the association insert under `CHAIN_DERIVED`;
the delivery record; `PoolDeposited`.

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
    ZetherPoolOpeningPok pok;   // the opening PoK of cCp (ZAP-0067)
}
// statement: ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)
//   auditorLinkHash = keccak256(abi.encode(link.cA, link.dA, link.cCp)), zero when off (spec review F-1)
```

<a id="ZAP-0019"></a>**ZAP-0019 — The context word** is `ctx = uint256(statementDigest) mod r`, the EIP-712 digest of
`ZetherPoolWithdrawCtx` under the token's domain: chain (`chainid`, `chainUid`), token, pool (the token), root, `aspRoot`,
nullifier, change leaf, leg, recipient, amount, relayer, fee, expiry, the hash of the delivery record (ZAP-0055: 0 for its
one empty form) and the hash of the auditor link's statement points (zero when empty). The withdraw is unsigned, so this is its only digest; the PLONK
proof and the link's `a1..a3`, `z*` are outside it (they are bound to it through `ctx` and the link's transcript). It is
computed by the contract, never taken from calldata. The spike's `keccak(recipient, w, relayer, fee)` binds no chain,
pool or expiry and is not carried (review F-5).

<a id="ZAP-0020"></a>**ZAP-0020 — Checks, in order** (no signature: the proof of the spend secret is the authority, ruling 5). (1) Common checks; `PAUSE`.
(2) `leg ∈ {1, 2}` (`PoolLeg`); `recipient` non-zero and neither `SHIELD_POOL` nor `UA_POOL` (`PoolPayee`); `PUBLIC`: a
native id or a registered SIGNING UA, as `mtxUnshield`'s recipient (CTR-ZTH-0051); `ZETHER`: a registered Zether UA
(`AccountNotRegistered`); neither `recipient` nor `relayer` the token's own address (`PoolPayee`, before the
verify; review B-7); `relayer == 0` ⇒ `fee == 0` (`FeeWithoutRelayer`); a non-zero `relayer` passes the `PUBLIC`
recipient's check (`PoolPayee`: never `SHIELD_POOL` or `UA_POOL`, a native id or a registered SIGNING UA; spec review
A-3: `relayer = SHIELD_POOL` would move nothing and still lower `totalShielded`, breaking CTR-ZTH-0051's invariant for good;
one negative vector). (3) `nullifier < r`, `changeLeaf < r`
(`NotAField`); a free slot for the change, else `TreeFull` (ZAP-0069). (4) `root` known (`UnknownRoot`); under `ALL` `aspRoot == 0` (`AspRootForbidden`), else `aspRoot` in the
association or ASP window (`UnknownAspRoot`). (5) `nullifiers[nullifier] == 0` (`NullifierSpent`). (6) `delivery`
non-empty only under `CREATOR` (`DeliveryForbidden`) and well formed (ZAP-0055); `link` present exactly when
`auditorLink` is on (`AuditorLinkRequired`, `AuditorLinkForbidden`; absent means every field zero, the one canonical
form, else `AuditorLinkForbidden`; review B-11). (7) Regulated hooks: `_regReceiver` (the lists, then `R`) on a `PUBLIC`
recipient; `_regFeeTo` (`FeeRecipientFrozen`, then the lists, then `R`) on a non-zero relayer with `fee > 0` (a frozen or
denied account takes no relayer fee, CTR-AS-0005, CTR-GOV-0017; review B-8). (8) `ctx`;
the proof under the token's withdraw key with the public inputs of ZAP-0030 and, with the auditor link, the commitment
`link.cCp` (R2-B-2; `BadProof`, `PrecompileMissing`); the auditor link's Σ (ZAP-0040; `BadAuditorLink`) and the opening PoK of `link.cCp` (ZAP-0067; `BadOpeningPok`). The root scan and the nullifier read revert before the verify, so a stale proof
costs little.

<a id="ZAP-0021"></a>**ZAP-0021 — Effects.** `nullifiers[nullifier] = (1, changeIndex, amount, fee)`, `spends` appended; `changeLeaf` inserted
(a zero change is inserted too, so a full withdraw looks like a partial one); the
delivery record; the auditor link record; then the
payouts: `PUBLIC` `amount·shieldScale` `SHIELD_POOL → recipient`, `ZETHER` `pending[recipient] += [amount]G`,
`pendingSeq++`; `fee·shieldScale` `SHIELD_POOL → relayer`; accounting per ZAP-0014; event
`PoolWithdrawn(nullifier, leg, recipient, amount, relayer, fee, changeIndex)`. A zero-value withdraw (`amount = fee = 0`)
is allowed: refusing it would stop no window griefing (ZAP-0060) and it refreshes a note (controller call).

<a id="ZAP-0069"></a>**ZAP-0069 — A full tree** (a stated limit; Codex ALL-6). The tree holds 2^32 leaves: at a full tree
(`nextIndex == 2^32`) deposits and every withdraw revert `TreeFull` (each inserts a leaf, the change included), and
ragequit, which inserts nothing, stays open; a `LINEAGE` note made for another owner has then no exit by either
party alone, and the wallet shows the cooperative ragequit of ZAP-0022, which inserts nothing (Codex T-6). 2^32 inserts are ≈ 1.2 × 10^16 gas (≈ 74 years of full 60 M blocks at 12 s), unreachable in practice; the earlier
terminal spend is dropped with its circuit gadget, record bit, SDK rule and tests (owner 2026-12-01, the
contract-layer review's B-14).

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

<a id="ZAP-0022"></a>**ZAP-0022 — Checks, in order.** Common checks (no `PAUSE` check: ragequit stays open, ruling 9 and 10; owner
2026-11-30);
the deposit record of `label` exists (`LabelUnknown`); `leafIndex < nextIndex` (`LeafUnknown`; the live note's
position: a change note's is its spend's `changeIndex`, not the record's `leafIndex`, ZAP-0056); `nullifier < r`
(`NotAField`); unspent (`NullifierSpent`); `requireAuthorized(record.depositor, …)` over the signed digest (only the
recorded depositor; an excluded label is accepted; the freeze hook does not apply: a frozen depositor ragequits, ruling
9); `ctx = statementDigest mod r`; the proof under the ragequit key with public inputs `(leaves[leafIndex], leafIndex,
label, amount, nullifier, poolId, ctx)` (ZAP-0031; `BadProof`, review B-8). **Reachable under `PAUSE` and for a frozen
depositor** (owner 2026-12-01; review B-2): the entry is a direct call (§5), self-submitted or
relayed at fee 0; no new field. The stored leaf is read from state, so no membership path and no
association set are needed. The payout is a return to the deposit's own source account, so neither the receiver check
`R` (`DENYLIST`, `KYC`) nor `PAUSE` applies to it: a CTR-GOV-0017 addition (owner 2026-11-30, ARCH-POS-0031's Change: as
unwrap, ragequit is never paused, "ragequit always available"), for a public-source label in place of CTR-GOV-0017's
"`PAUSE` stops unshield" on this one path; a denied or frozen depositor's balance stays under the kind's rules where it
lands (spec review A-15, controller call 21 approved). Since the signer and the prover are separate inputs, a note's owner and the label's
depositor can also ragequit together: the owner proves over the statement digest, the depositor signs, the payout goes
to the depositor (the exit of ZAP-0046's lock).

<a id="ZAP-0023"></a>**ZAP-0023 — Effects.** `nullifiers[nullifier] = (2, 0, amount, 0)`, `spends` appended; nothing is inserted; the payout to the depositor by
the label's source: hidden → `pending[depositor] += [amount]G`, `pendingSeq++` (a public-amount credit to its own Zether
account); public → `totalShielded -= amount`, then `amount·shieldScale` `SHIELD_POOL → depositor` (review B-1). A frozen depositor receives it; it stays frozen there
(CTR-GOV-0017). Event `PoolRagequit(label, depositor, nullifier, amount)`. A ragequit reveals the deposit and the note it
spends, and, for a change note, may link its immediate predecessor: its `leafIndex` equals that withdraw's public
`changeIndex`; earlier hops may be inferable from other evidence (Codex T-8).

**Changed (owner 2026-12-27; SPECIFIED, nothing built), for ZAP-0021, ZAP-0023 and ZAP-0063:** a payout that credits a
Zether account writes that account's credit index at the credit, its word the nullifier; a ragequit's nullifier record
names the index of its deposit in free bits of its word (ZAP-0008's word uses 168 of 256), a field of its own in the
view, `changeIndex` reading 0; a spend whose nullifier is 0 is refused
([PFS-0007](2026-12-27-payment-from-state.md#PFS-0007), [ARCH-POS-0049](../../decisions/ARCH-POS-0049.md)). Until that
is built these rules describe the contract.

### 5.5 Labels

<a id="ZAP-0024"></a>**ZAP-0024 — The label is the contract's.** `label = uint256(keccak256(abi.encode(keccak256("SCAAS-ZETHER-POOL-LABEL-V1"),
chainUid, token, depositor, source, nonce))) mod r`, `nonce` the transfer's `sendCounter` on a hidden deposit (known when
proving, unique per Zether UA) and `poolNonce` on a public one. A depositor never chooses it; it is public at deposit and
a public input of the deposit proof, and the Σ transcript absorbs it. Deriving it from the depositor's own counter, not a
global counter, keeps concurrent hidden deposits from invalidating each other's proofs (controller call).

### 5.6 Governance and ASP

```solidity
function poolExclude(bytes32 label, bytes32 ref, bytes32[32] calldata siblings, bytes32 chainUid_) external; // CHAIN_DERIVED
function mtxPoolSetAspRoot(bytes32 root, uint64 seq, uint64 validUntilBlock, IUARegistry.UASig calldata auth)
    external;                                                                                     // NAMED_ASP
```

<a id="ZAP-0025"></a>**ZAP-0025 — Exclusion** (`CHAIN_DERIVED`, kinds 10 / 11): authorized as `freeze` is, the holder of governance bit 5
`FREEZE` (directly or through `GovernanceRouter`; controller call: exclusion is the pool side of a freeze). **Without
`FREEZE`** (not chosen at creation, or cleared later) nobody holds bit 5, so the token has no exclusion: every admitted
label stays in the association set (owner 2026-11-30, revised). **Holder and chain word** (Codex ALL-3;
[CTR-GOV-0028](../../decisions/CTR-GOV-0028.md) and its Change: every direct entry a role holder calls carries the word):
both checks `freeze` makes, in its order (Codex RR-2; `RegulatedBase._freezeBody` → `RegulatedLib.freeze`):
`subject = _holderOnChain(FREEZE, chainUid_)`, which checks the trailing word (`IAdmin.ChainUidMismatch(expected,
got)`) only for a caller with a role entry for bit 5 and lets any other caller through, then `GovernanceUse.use(FREEZE,
subject, 0)`, the authority: bit 5 enabled (`FeatureNotSet`), the caller holding it (`MissingRole`), and for a limited
holder its grant's expiry and budget, one use debited (`GrantExpired`, `GrantExhausted`). Neither alone is enough: the
first lets a stranger through, the second alone would let a holder act under another chain's word. Every later
refusal reverts the debit with the call. Checks, after that pair: the pool enabled (`PoolDisabled`), `CHAIN_DERIVED`
(`PoolFieldForMode`), `ref ≠ 0` (`IRegulatedToken.RefRequired()`, the regulated kinds' error, as `freeze`), label known (`LabelUnknown`), not excluded (`LabelExcluded`), `siblings` are the association
leaf's current path (the computed old root equals the current association root, else `AssociationPathStale`; retry
after a deposit). Effects: `excluded = true`; the leaf at the record's `depositIndex` `i` set to 0 and the root
recomputed from `siblings`; `depositLabels[i]` kept (a reader takes leaf 0 from the record's `excluded`, ZAP-0012; spec
review R-5);
the frontier entry at level `ℓ` is rewritten with the recomputed path node at `ℓ` exactly when it holds
that node, `(i >> ℓ) == (((assocNext − 1) >> ℓ) & ~1)` with `assocNext` the association tree's next index (a frontier lever of ZAP-0048 that changes which entries hold what
changes this rule with it; the vector of a tree rebuilt from scratch with the leaf at 0 catches a mismatch); the
association window restarts with that root alone (`assocEpoch++`: every earlier association root is void, review E-2
of PQZ anonymity, the same class); event `PoolLabelExcluded(label, ref)`. **An exclusion is permanent**: there is no
re-admission entry (a freeze expires, CTR-AS-0005; an exclusion does not); after a mistaken case the holder ragequits and
deposits again. Every deposit moves the association root, so on a busy pool `AssociationPathStale` repeats and a watched
holder can provoke it; the issuer therefore excludes after a pause (owner 2026-11-30): `PAUSE`, on a token that carries
it, stops deposits and withdraws and leaves exclusion open (ZAP-0045), in the order of ZAP-0046. **Without `PAUSE`** an
exclusion can be delayed by deposits that keep its association path stale, a stated limit of such a token (owner
2026-11-30, revised). `poolExclude` checks neither bit's state: it runs paused or not (on a quiet pool the path is not
raced; call 28), and its authority is `freeze`'s pair of checks above. **Relayed** as every
governance action is, only by the `GovernanceRouter`'s op `mtxZetherPoolExclude` (owner 2026-12-01,
[CTR-GOV-0034](../../decisions/CTR-GOV-0034.md), the regulated `freeze` pattern: its parameters, typehash
`UA_ZETHER_POOL_EXCLUDE` (`UAZetherPoolExclude`), the signed and forwarded words, the node rows and the vectors are the
router's rule; this design defines no relay path of its own, and the router release carrying the op lands before or
with this layer). **Pin** (R2-X-2; the router's side is CTR-GOV-0034's): the token's first merge pins
`poolExclude.selector`, of `poolExclude(bytes32,bytes32,bytes32[32],bytes32)`, against the router release's constant
for the Zether family, and runs CTR-GOV-0034's relayed vectors against the real token, so the call the deployed router
forwards decodes on it. The holder
signs the siblings, so a deposit between signing and inclusion stales the op (`AssociationPathStale`) and it is signed
again; under `PAUSE` nothing races it. Vectors: CTR-GOV-0034's authority set, direct and relayed (review X-6); a stale path
leaving the grant's use count, the association tree and the deposit records unchanged; a `poolExclude` on a disabled
pool (`PoolDisabled`) and on a pool not `CHAIN_DERIVED` (`PoolFieldForMode`), both after `freeze`'s two checks (review
B-8). There is no batch form (owner 2026-11-30):
under `PAUSE` the issuer's exclusions cannot be raced, so a batch would save only transactions (spec review E-6).

<a id="ZAP-0026"></a>**ZAP-0026 — ASP root** (`NAMED_ASP`): signed by `aspUA` (`ZetherPoolAspRoot(bytes32 chainUid,bytes32 root,uint64 seq,
uint64 validUntilBlock)`), the pool `NAMED_ASP` (`PoolFieldForMode`), `seq == aspSeq + 1` (`AspSeq`), `0 < root < r`
(`NotAField`; a zero root refused, review B-9); pushed into the ASP ring; event
`PoolAspRoot(root, seq)`. The ASP's tree uses the association leaf form of ZAP-0012 at positions of its choice.
**Witness data** (Codex ALL-7): the ASP publishes, for every root it posts, that root's whole leaf list (positions and
labels) off chain, at a location it publishes with its identity; the contract stores none. The list needs no signature: a wallet downloads whole lists (never a path for its own label, ZAP-0056),
rebuilds the tree and accepts a list only when it gives a root of `poolAspRoots()` read under ARCH-POS-0015. It fetches
the list of every posted root on its own schedule, whatever its labels (the fetch pattern says nothing about them), and
parses bounded (Codex RR-7): at most `2^32` entries and the size limit the wallet sets, each position `< 2^32`, a
duplicate position refuses the list. **Spendability is the contract's:** a note is spendable while some root of the
ASP window includes its label and the wallet holds that root's verified list; the wallet proves against the newest such
root (an older one, still accepted, only when no newer verified list includes the label, and it says this narrows the
set). Its states (Codex RR-7: absence is proven only by a verified list): *spendable* (the newest window root's verified
list includes the label); *spendable using an older root* (a verified older list includes it while a newer one omits it
or is unavailable; at risk: spend before newer posts push that root out); *excluded* (every root of the window has a
verified list and none includes the label); *no verified witness* (no verified list includes the label and some window
root's list is unavailable or does not rebuild: the ASP's data, not proven absence). Each not-spendable state names the
exit, the depositor's ragequit or the cooperative one (ZAP-0046). Vectors: an ASP root with the label, then one without
it, the note spendable against the first while it stays in the window and shown at risk; a list that does not rebuild
its root refused; the two mixed cases, an older list omitting the label with the newer list unavailable (*no verified
witness*) and an older list including it with the newer unavailable (*spendable using an older root*); a list with a
duplicate position and one over the bound refused.

<a id="ZAP-0066"></a>**ZAP-0066 — Views** (spec review A-13; every one reads state, ZAP-0057): `poolOn()` (the resolved state of ZAP-0001, false on a token without a pool), `poolConfig()`, `poolSink()` (`H_pool`), `poolId()`, `poolLeaves(from, n)` (n ≤ 100), `poolNextIndex()`, `poolRoots()` (the ring and
`rootCount`), `poolNullifier(nf)` (the record of ZAP-0008 and `withdrawMemos[nf]`), `poolDeposit(label)`, `poolNonce(ua)`,
`poolDeliveries(from, n)` (n ≤ 100), `poolAuditorLink(nf)`, `poolCredit(nf)` (`R_w`, `keyEpoch`, that epoch's auditor
key; ZAP-0013), and the ordered pages a recovering reader uses instead of the keyed ones (Codex ALL-1, ZAP-0056):
`poolDeposits(from, n)` (n ≤ 100, every mode: per position the label and its record, `excluded` included, ZAP-0012) and
`poolSpends(from, n)` (n ≤ 100: per position `nf`, its record, `withdrawMemos[nf]`, for kind 3 `R_w` with its
`keyEpoch`, and with the auditor link `(cA, dA, cCp)` with its `keyEpoch`; `spendCount`); under `CHAIN_DERIVED`
`poolAssocRoots()` with `assocEpoch`, under `NAMED_ASP` `poolAspRoots()` with `aspSeq` (the ASP signs `aspSeq + 1`);
`poolDepositCount()` and `poolDeliveryCount()` (review B-10). The views keyed by a nullifier or label serve
values already public in a job (a relayer's spent check, ZAP-0057), never a wallet's recovery. **The page bound** (clarification 2026-12-06, from the L2 plan; one rule with PQP-0042): a paged view with `n > 100` reverts
`PageTooLarge(uint256 n)`, the factory's error and selector (`OpenFactory.MAX_PAGE`); it never clamps. A `from` at or
past the end answers an empty page, and a page that crosses the end the records that exist. **Named fields** (review
B-10; storage may pack, readers never unpack): a nullifier record is returned as `kind`,
`changeIndex`, `amount`, `fee`; a deposit record's `ref` as `entryRef` (hidden) or `denomination` and `salt` (public).
A native id may be a public depositor (it signs with its own key; CTR-ZTH-0051). The hidden deposit emits the transfer's
event as `mtxConfidentialTransfer` does, its recipient word `bytes32(0)` (no UA is 0, ZAP-0015 (7)).

### 5.7 Hidden-amount withdraw (owner: in the same release, §17 Q2; spec review F-2, A-2)

A withdraw whose amount `w` stays hidden: it pays a fresh ElGamal credit to a registered Zether UA, proven equal to the
`w` the circuit takes from the note. One entry of its own (one entry per operation); `fee` stays public, so the relayer
is paid in public units as on the other withdraw.

```solidity
function mtxPoolWithdrawHidden(
    ZetherPoolWithdrawHidden calldata w,
    ZetherPoolCredit calldata credit,          // the fresh credit, its auditor copy, the commitment to w
    ZetherPoolCreditSigma calldata sigma,      // ZAP-0065
    ZetherPoolDelivery calldata delivery,      // CREATOR only, an in-pool transfer's note; else empty
    ZetherPoolAuditorLink calldata link,       // auditorLink only; else zero (ZAP-0040)
    bytes calldata proof
) external;

struct ZetherPoolWithdrawHidden {
    bytes32 chainUid; bytes32 root; bytes32 aspRoot; bytes32 nullifier; bytes32 changeLeaf;
    bytes32 recipient;    // a registered Zether UA
    bytes32 wMemo;        // w + hash2(WMEMO, nsec, changeLeaf) mod r, proven (ZAP-0064)
    bytes32 relayer; uint64 fee; uint64 validUntilBlock;
}
struct ZetherPoolCredit { G1 cW; G1 dW; G1 cWa; G1 dWa; G1 cCpW; }
// cW = w·G + s·Y_rcpt, dW = s·G; cWa = w·G + t_w·Y_a, dWa = t_w·G (both O when the auditor is left out);
// cCpW = the proof's commitment to w (ZAP-0038, its own row j_w); s and t_w fresh per proof (ZAP-0065)
struct ZetherPoolCreditSigma {
    G1 a1; G1 a2; G1 a3; G1 a4; G1 a5; uint256 zW; uint256 zS; uint256 zT; uint256 zR0; uint256 zR1;
    ZetherPoolOpeningPok pok;   // the opening PoK of cCpW (ZAP-0067)
}
// statement: ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,
//   bytes32 auditorLinkHash)   creditHash = keccak256(abi.encode(credit)); auditorLinkHash as ZAP-0019
```

<a id="ZAP-0061"></a>**ZAP-0061 — The context word**: `ctx = uint256(statementDigest) mod r` of `ZetherPoolWithdrawHiddenCtx` under the token's
domain, as ZAP-0019: every field of `w`, the credit's five points, the delivery hash and the auditor link's points; the
PLONK proof and both Σ links' `a_i`, `z*` are outside it.

<a id="ZAP-0062"></a>**ZAP-0062 — Checks, in order** (no signature, ruling 5). (1) Common checks; `PAUSE`. (2) `recipient` a registered Zether UA
(`AccountNotRegistered`), its key `Y_rcpt` read from the registry (`keyOf`), never from calldata; the relayer rules of
ZAP-0020 (2) (`FeeWithoutRelayer`, `PoolPayee`). (3) `nullifier`, `changeLeaf`, `wMemo` `< r` (`NotAField`); `changeLeaf`
as ZAP-0020 (3). (4) `root`
and `aspRoot` as ZAP-0020 (4). (5) `nullifiers[nullifier] == 0` (`NullifierSpent`). (6) `delivery` and `link` as ZAP-0020
(6). (7) The auditor copy by the token's `auditorMode` (CTR-ZTH-0049, CTR-ZTH-0042): `FULL` both `cWa, dWa ≠ O`, `NONE` both
`O`, `OPTIONAL` both `O` or both `≠ O` (`PoolAuditorCopy`); `dW ≠ O`, `cCpW ≠ O` (`BadCredit`). (8) Regulated hooks: the relayer's as ZAP-0020 (7),
`_regFeeTo` on a non-zero relayer with `fee > 0` (B-8-reopen); the recipient takes a shielded credit and is not checked (CTR-GOV-0017, ZAP-0047). (9) `ctx`;
the proof under the token's hidden-withdraw key with the public inputs of ZAP-0064 and the commitments `cCpW` (and
`link.cCp` when on, in that order; `BadProof`, `PrecompileMissing`); the auditor link's Σ (ZAP-0040; `BadAuditorLink`);
the credit's Σ (ZAP-0065; `BadCreditSigma`); the opening PoKs of `cCpW` and, when on, `link.cCp` (ZAP-0067;
`BadOpeningPok`). The root scan and the nullifier read revert before the verify.

<a id="ZAP-0063"></a>**ZAP-0063 — Effects.** `nullifiers[nullifier] = (3, changeIndex, 0, fee)`,
`withdrawMemos[nullifier] = wMemo`, `spends` appended; `changeLeaf` inserted (a zero change too); the delivery record; the auditor link record; the credit record `R_w`
(ZAP-0013); `pending[recipient] += (cW, dW)`, `pendingSeq++`; `fee·shieldScale` `SHIELD_POOL → relayer`, `totalShielded
-= fee` (the credit moves no units, ZAP-0014), `keyEpoch` with `R_w`; event `PoolWithdrawnHidden(nullifier, recipient, relayer, fee,
changeIndex)`. The recipient opens the credit as any incoming transfer (its `pending` and `R_w` from state); the auditor
reads `w` from `cWa − x_a·dWa`, a proven ciphertext in state (ZAP-0050), whenever the copy is present: always under
`FULL`, and under `OPTIONAL` when the withdraw carries it (Codex S-10).

**Change (owner 2026-12-22; SPECIFIED, nothing built): the taxed hidden withdraw is a second entry beside this
one.** `mtxPoolPayWithTax` ([ZPX-0010](2026-12-22-zether-pool-taxed-payment.md#ZPX-0010)) spends a note through
the same circuit, keys and public inputs, with `w` the sum of two or three credits (to the seller, the tax account
and optionally a relayer), its own context type and its own Σ link. For this spec it adds: spend kind 4 in ZAP-0008's
record (everything else of ZAP-0063's note side unchanged); a credit record of one `R_w` per leg in a store entry
of its own (`poolTaxCredits[nf]`, never under `poolCredits`, whose reader decodes one `R_w`) and a tax record, both
returned by a new ordered page view `poolTaxedSpends` beside `poolSpends`; `poolSpends`, `poolCredit` and their
types are unchanged, a kind 4 position answering with an all-zero credit (ZAP-0066;
[ZPX-0012](2026-12-22-zether-pool-taxed-payment.md#ZPX-0012)); the keyed
`poolTaxed(nf)` under ZAP-0066's rule for keyed views (a job's public checks, never a wallet's recovery); one row in
ZAP-0084's table (anyone sends it; not on the allow-lists; `PERMISSIONLESS`; the relayer's pay is `fee`, and a
hidden credit where the payment carries one). `mtxPoolWithdrawHidden`, its statement, vectors and gas rows do not
move.

### 5.8 Relay paths and type strings

<a id="ZAP-0084"></a>**ZAP-0084 — Relay paths per entry** (owner 2026-12-01; the contract-layer
review's B-3, B-4, B-2, X-3). Every pool entry is a direct call; none is on `mtxSelectors()` or `_uaAllowed`, none is
batchable. The node's rows (ZAP-0057) mirror this table, both directions.

| Entry | Who sends it | `mtxSelectors()` / `_uaAllowed` | `selector_audit/` class | The relayer's pay |
|---|---|---|---|---|
| `mtxPoolDepositHidden` | anyone, with the depositor's signature | no | `SIGNED` (the depositor's Schnorr; and its proof) | the transfer's inner fee to `t.beneficiaryUA` (CTR-ZTH-0005) |
| `mtxPoolDepositPublic` | anyone, with the depositor's signature | no | `SIGNED` | none (fee 0) |
| `mtxPoolWithdraw`, `mtxPoolWithdrawHidden` | anyone | no | `PERMISSIONLESS(unsigned; the proof of the spend secret is the authority, ruling 5)` | `fee` to `relayer` |
| `mtxPoolRagequit` | anyone, with the depositor's signature (also under `PAUSE`, and for a frozen depositor) | no | `SIGNED` (and its proof) | none (fee 0) |
| `mtxPoolSetAspRoot` | anyone, with the ASP's signature | no | `SIGNED` | none (fee 0) |
| `poolExclude` | a native holder of bit 5; else the router's `mtxZetherPoolExclude` (CTR-GOV-0034) | no | `BIT(5)` | — |

**Which round moves the node's rows** (clarification 2026-12-06, one rule with the PQZ design's
[PQP-0124](2026-11-30-pqz-anonymity-contract.md#PQP-0124); review of the two L2 plans, X-5). The node's allow-lists equal
`selector_audit/` in both directions (AGENTS.md "Node"; the node's `guard.rs` and `typed.rs` tests read the directory
and `typed_ops.json`). So the commit that moves either of them adds the node rows those tests read: the `typed.rs`
`TYPED` / `PLAIN` row and its `guard.rs` rule. For the router's `mtxZetherPoolExclude` that commit is the router
release, which carries both designs' `gov_router` rows ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)'s Change of
2026-12-06). "The node's rows (ZAP-0057)" above keeps the rest for the node's round: the job kinds, the relayer's
checks and its reads.

The class column uses `selector_audit/`'s own vocabulary (`SIGNED`, `PERMISSIONLESS(reason)`, `BIT(n)`; its test
fails an unclassified row; R2-B-3). **`relayer`** (the withdraws' field; R2-X-6) is the fee's payee id only and does
not bind `msg.sender`: anyone sends the call. This differs from the PQZ design, whose `relayer` is the one address
allowed to send (its PQP-0026, `PoolNotRelayer()`); the node's Zether rows do not copy that lane binding.

<a id="ZAP-0085"></a>**ZAP-0085 — The type strings** (the contract-layer review's B-11, X-13). Every typed struct of §5 is
hashed by EIP-712 in the token's domain (§5), its type string the fields in declaration order followed by the
referenced types sorted by name; the token pins each typehash. The deposit, public-deposit, ragequit and ASP-root
strings are written in full in §5.1, §5.2, §5.4 and ZAP-0026; the withdraws' are:

| Struct | Role | Type string |
|---|---|---|
| `ZetherPoolWithdrawCtx` (ZAP-0019) | `ctx` | `ZetherPoolWithdrawCtx(ZetherPoolWithdraw w,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdraw(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,uint8 leg,bytes32 recipient,uint64 amount,bytes32 relayer,uint64 fee,uint64 validUntilBlock)` |
| `ZetherPoolWithdrawHiddenCtx` (ZAP-0061) | `ctx` | `ZetherPoolWithdrawHiddenCtx(ZetherPoolWithdrawHidden w,bytes32 creditHash,bytes32 deliveryHash,bytes32 auditorLinkHash)ZetherPoolWithdrawHidden(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 recipient,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock)` |

`H_pool`, `poolId` and `label` bind `chainUid` and the token but not `chainid`: a recorded exception to CTR-ZTH-0036, with
no replay, since every entry's digest is under the domain, whose fields carry `chainid` (review B-11).

## 9. Regulated kinds and `CHAIN_DERIVED` (SPECIFIED)

<a id="ZAP-0044"></a>**ZAP-0044 — Association modes.** `ALL`: the set is every deposit, no second proof. `CHAIN_DERIVED`: deposits the contract
admitted and has not excluded. `NAMED_ASP`: a root the named ASP UA posts (an outside party only when the creator names
one; off by default). Kinds 2 / 3 take `ALL` or `NAMED_ASP`; kinds 10 / 11 take any of the three (owner 2026-12-01, ruling 9
as changed, one rule with the PQZ design), `CHAIN_DERIVED` only with `CREATOR` (ZAP-0002).

<a id="ZAP-0045"></a>**ZAP-0045 — Admission.** On kinds 10 / 11, in every association mode, a deposit lands only past the kind's
sender hooks (`_regSender`: `PAUSE`, `FREEZE`, the lists; they stop the proof's sender of the transfer and the public
payer) and the receiver check applied to the depositor itself (`_regReceiver`: the lists, then `R`), as the PQZ
design's PQP-0070 (owner 2026-12-01); both hooks run before the signature check, each with its own error (ZAP-0015 (3),
ZAP-0017); so every landed deposit is admitted, and under `CHAIN_DERIVED` its association leaf
is inserted in the same transaction and its record says so. Under `PAUSE` deposits and withdraws
stop (they move value like a transfer and an unshield); ragequit and exclusion stay open (ragequit: owner 2026-11-30; exclusion: controller call 7, consistent with the owner's
"exclusion after a pause").

<a id="ZAP-0046"></a>**ZAP-0046 — Exclusion and exit.** ZAP-0025. An excluded label's notes can no longer withdraw (membership fails under every
association root after the exclusion, the window restarted); its depositor ragequits (ZAP-0022), publicly, to its own
account; a frozen depositor's payout stays frozen. An exclusion is visible before it lands and a withdraw needs no UA,
so the issuer needs a private submission path (ZAP-0058). **Order (spec review E-6):** a freeze alone does not hold pool
value (a note needs no UA); the issuer excludes, or pauses, before the freeze becomes visible: on a token with both
bits, `PAUSE` → exclusions → `FREEZE` → resume, submitted as one private sequence (ZAP-0058).

**The lock of a deposit for another owner under `LINEAGE`** (spec review A-8, E-5; ruling 11's stated limit, not
reopened). Under `NAMED_ASP`, when the ASP leaves a label out (under `CHAIN_DERIVED` the token is `CREATOR`, ZAP-0002, so
the depositor ragequits the note it made), a note D deposited for P under an excluded label can be withdrawn by nobody (P's association proof fails) and
ragequit by neither alone (D has no spend secret of P's, P is not the depositor), and `FORCE` does not reach the pool. **Exit:** the
cooperative ragequit of ZAP-0022: P proves over the ragequit's statement digest, D signs, the value returns to D's own
account (frozen there if D is frozen); P and D settle off chain. A payer who expects an exclusion can use this to strand
a payee's value or extort it (the exit pays the payer). The wallet warns before a deposit for another owner under
`NAMED_ASP`, and the payee's wallet shows that a received note's exit depends on its label (ZAP-0056).

<a id="ZAP-0047"></a>**ZAP-0047 — Recipients and relayers on 10 / 11.** A credit is never refused for a freeze: a frozen recipient may receive a
withdraw. The `PUBLIC` leg applies the receiver check `R` (`DENYLIST`, `KYC`); the `ZETHER` leg is a shielded credit and
is not checked (CTR-GOV-0017). A frozen or denied relayer is refused (it would receive a fee). `FORCE` acts on public
balances only and does not reach value in the pool: an accepted risk (ruling 9).

## 10. Gas (SPECIFIED; ARCH-POS-0033)

A transaction fits when its regular gas ≤ the chain's per-transaction cap (2^24 where EIP-7825 applies) and regular + state
≤ the block gas limit. The spike's forge rows give regular and EIP-8037 state gas apart.

| Figure | Regular | State | Tag |
|---|---|---|---|
| PLONK verify, its own transaction | 487,432 | — | [measured] `test_gas_verify` |
| One `hash2` as a transaction / per permutation inside one | 84,978 / 69,185 | — | [measured] `test_gas_hash2` |
| Insert, ring full / ring filling / first insert | 2,689,693 / 2,713,983 / 2,738,273 | 97,920 / 195,840 / 3,427,200 | [measured] `test_gas_steady`, `test_gas_insert`, `test_gas_firstInsert` |
| Withdraw, pool part, ring full / filling | 3,176,735 / 3,215,260 | 195,840 / 293,760 | [measured] `test_gas_withdraw` |
| Zether transfer `M = 1`, BUNDLE, auditor on | 3,976,535 (execution; regular and state not apart, before ARCH-POS-0033's re-measure) | — | [measured] zether.md §19 (a) |
| `mtxRollOverSigned` (one Zether Schnorr via `requireAuthorized`) | 207,962 | — | [measured] zether.md §19 |
| Proof 1,984 B (the spike's circuit, no committed value); withdraw 8,185 gates, domain 2^13, 8,195 G1 powers | | | [measured] `bin/gen` |

The measured verify and withdraw rows (487,432; 3.18 M) are the 1,984 B form. **Proof length per `circuitId`** (ZAP-0009;
ZAP-0070: PLONK 1,984 B + 32 B per committed value, LegoGroth16 512 B; any other length `BadProof`, ZAP-0036; R2-X-3):

| `circuitId` | Circuit | Committed values (columns) | Proof |
|---|---|---|---|
| 0, 2, 4, 6 | public-amount withdraw, no auditor link | none | 1,984 B |
| 1, 3, 5, 7 | public-amount withdraw, auditor link | `label` (`link.cCp`) | 2,016 B |
| 8, 10, 12, 14 | hidden withdraw, no auditor link | `w` (`cCpW`) | 2,016 B |
| 9, 11, 13, 15 | hidden withdraw, auditor link | `w`, `label` (`cCpW`, `link.cCp`) | 2,048 B |
| 16, 17 | ragequit | none | 1,984 B |
| 18 | deposit, CP-PLONK | `v` (`sigma.cCp`) | 2,016 B |
| 19 | deposit, LegoGroth16 (PLANNED, ZAP-0043) | none in the proof (`D = sigma.cCp`, ZAP-0070) | 512 B |

**One column's verify work** (ZAP-0038) [estimate]: one more point in the opening's G1MSM (at most EIP-2537's 12,000 per
point before its discount), the 32 B evaluation `π_k(ζ)` (its calldata and absorb), and two field operations (`π_k(ζ)`
into `PI(ζ)`, `v^{10+k}·π_k(ζ)` into the opening's scalar): ≈ 0.01 M per column. The column's opening PoK (ZAP-0067,
≈ 0.06 M) and its Σ link are rows of their own; the research note's ≈ 0.05–0.08 M (§11.3) counted a pairing pair for a
proof of knowledge that ZAP-0067's PoK replaces, so it is not added again.

Per entry [estimate unless tagged], at the default options; `R` is the deposit's transfer record and memo (656 B + 57 B:
≈ 2.1 M state inline under BUNDLE, ≈ 1.3 M by SSTORE2 under commit-reveal), the delivery record 1,694 B (1,743 B with
`CREATOR`'s creator memo) × 1,530 ≈ 2.59 M (2.67 M). The verdict is per chain profile: regular ≤ 2^24 where EIP-7825
applies, and regular + state ≤ the profile's block limit (spec review A-12).

**Insert phases** (Codex ALL-17; from the measured rows above). Each tree's inserts cost, against the ring-full steady
state: the tree's **first insert** (once per token per tree: every frontier slot new) + 48,580 regular and + 3,329,280
state; **filling** (the first 30 inserts: a new ring slot) + 24,290 regular and + 97,920 state. The rows below are at
steady state. A deposit inserts into one tree, and under `CHAIN_DERIVED` into two (note and association), so the token's
first `CHAIN_DERIVED` deposit adds ≈ 6.76 M (≈ 6.66 M of it state) to its row. **New slots per entry** (Codex ALL-1):
`depositLabels` one per deposit in every mode, `spends` one per withdraw and ragequit, each 97,920 state and ≈ 0.01 M
regular [estimate]; included below. **SSTORE2:** each SSTORE2 write (`R` under commit-reveal, a delivery record, an
auditor link, `R_w` by pointer) also creates a contract; CREATE's regular cost and the new account's state gas, beyond
the per-byte figure, are not in these estimates. **Credits and pointers** (Codex RR-10): a credit to a Zether
account's `pending` writes `pendC` (and `pendD` for a hidden credit), each a 128-byte `bytes` of 5 slots, and the slot
holding `pendingSeq` (`ZetherLib.Account`): to an untouched account a hidden credit makes up to 11 new slots ≈ 1.08 M
state, a public-amount credit (the `ZETHER` leg, a hidden-source ragequit) 6, ≈ 0.59 M; after a roll-over (`pending`
deleted) 10 and 5, ≈ 0.98 M and ≈ 0.49 M; warm (≈ 0) only when the points the credit writes are already
populated: a public-amount credit writes `pendC` alone and leaves `pendD` empty, so a later hidden credit to that
`pending` still makes up to 5 `pendD` slots, 489,600 state (Codex R2-5). Each delivery record adds its
`deliveries[i]` slot (≈ 0.1 M) beside its payload, each auditor link and each SSTORE2 `R_w` its pointer slot (≈ 0.1 M);
`deliveryCount` and `spendCount` one new slot each, once per token. BUNDLE keeps `R` and `R_w` inline (one
slot per 32 B), commit-reveal by SSTORE2 (≈ 1,530 per byte, the pointer slot and the unmeasured creation). The rows
give warm figures and name the first-credit addition. **The minimum block limit is undetermined** until the build
measures the integrated maximum (ZAP-0048): a "block ≥" figure below is that row's estimate, not a requirement.
**Signer-dependent rows** (ragequit, ASP root, public deposit) add the
signing kind's verify: a Zether Schnorr ≈ 0.15 M, an `msig` its members', an uncached ML-DSA-65 ≈ 19.0 M [cited, ZAP-0017],
which fits only through the registry's cache or a precompile; a ragequit's depositor already used that path for its
deposit. **Every verdict is provisional** until the build measures the integrated entries (ZAP-0048).

| Entry | Regular | State | Regular + state | Verdict (steady; first insert where it moves it) |
|---|---|---|---|---|
| Hidden deposit, CP-PLONK, `ALL`, self (`circuitId` 18, 2,016 B, one column) | transfer 3.98 + Schnorr ≈ 0.15 + verify 0.49 [measured, 1,984 B form] + the `v` column ≈ 0.01 + Σ ≈ 0.08 + opening PoK ≈ 0.06 + insert 2.69 + record and label slot ≈ 0.06 ≈ **7.52 M** | leaf + record + label ≈ 0.49 + `R` ≈ 2.1 ≈ **2.6 M** | ≈ 10.1 M | fits 2^24; block ≥ 10.1 M; the token's first deposit ≈ 13.5 M |
| … LegoGroth16 (`circuitId` 19, 512 B, no column; PLANNED, ZAP-0043) | ≈ 7.27 M | as above | ≈ 9.9 M | as above, first ≈ 13.3 M |
| … `CHAIN_DERIVED` (association insert) | ≈ 10.21 M | ≈ 2.7 M | ≈ 12.91 M | fits 2^24; block ≥ 12.9 M; the token's first deposit ≈ 19.7 M |
| … with a delivery record | + ≈ 0.07 M (calldata, SSTORE2 create) | + ≈ 2.69 M (2.77 M `CREATOR`; payload and the record's slot) | | |
| Largest deposit: `CHAIN_DERIVED`, delivery, BUNDLE | ≈ 10.31 M | ≈ 5.4 M | ≈ 15.71 M (filling ≈ 16.0 M) | fits 2^24; ≈ 16 M; as the token's first deposit ≈ 22.56 M (itemized below the table) |
| Public deposit, `ALL` | ≈ 2.9 M + the depositor kind's signature | ≈ 0.49–0.59 M | ≈ 3.5 M + signature | fits with a signature that fits (above) |
| … `CHAIN_DERIVED` | ≈ 5.6 M + signature | ≈ 0.6 M | ≈ 6.2 M + signature | as above |
| Withdraw, `PUBLIC` leg, `ALL` (`circuitId` 0 or 4, 1,984 B, no column) | 3.18 [measured pool part] + leg, `ctx`, `poolId` ≈ 0.07 + spend slot ≈ 0.01 ≈ **3.26 M** | 0.30 M (+ 97,920 per new balance slot; `ZETHER` leg: + up to ≈ 0.59 M for a first credit) | ≈ 3.56 M | fits |
| … with association (2 or 6, 1,984 B) | ≈ 3.31 M | as above | ≈ 3.6 M | fits |
| … `CREATOR` in-pool transfer with delivery (4 or 6, 1,984 B) | ≈ 3.36 M | ≈ 3.07 M | ≈ 6.4 M | fits |
| … auditor link (the odd ids 1–7, 2,016 B, one column) | + ≈ 0.22 M (Σ, opening PoK ≈ 0.06, the `link.cCp` column ≈ 0.01) | + ≈ 0.69 M (384 B × 1,530 and the pointer slot) | | |
| Hidden-amount withdraw, `ALL` (ZAP-0061..0065; `circuitId` 8 or 12, 2,016 B, one column) | pool part 3.18 + `ctx` ≈ 0.07 + credit Σ ≈ 0.2 + the `cCpW` column ≈ 0.01 + opening PoK ≈ 0.06 + `pending` ≈ 0.05 + memo, record and spend slots ≈ 0.04 ≈ **3.61 M** | ≈ 0.3 + `withdrawMemos` 0.1 + `R_w` 640 B ≈ 1.1 (SSTORE2, pointer included) to ≈ 2.0 (inline) ≈ **1.5–2.4 M** warm; + up to ≈ 1.08 M for a first credit, + ≈ 0.49 M to a `pendC`-only `pending` | ≈ 5.1–6.0 M warm, up to ≈ 7.1 M | fits |
| … `CREATOR`, association, auditor link, delivery, BUNDLE (largest withdraw; `circuitId` 15, 2,048 B, two columns) | ≈ 3.97 M (two columns, two opening PoKs) | ≈ 5.9 M warm (both points populated; + ≈ 0.49 M to a `pendC`-only `pending`); ≈ 7.0 M with a first credit to an untouched recipient | ≈ 9.9 M warm, ≈ 11.0 M first credit | fits 2^24; the block minimum undetermined until measured (ZAP-0048) |
| Ragequit (`circuitId` 16 or 17, 1,984 B, no column) | verify ≈ 0.49 + payout ≈ 0.05 + spend slot ≈ 0.01 + the depositor kind's signature (Schnorr: ≈ **0.7 M**) | ≈ 0.2 M (nullifier, spend log; a hidden source + up to ≈ 0.59 M for a first credit) | ≈ 0.9 M with a Schnorr | fits with a signature that fits (above) |
| Exclusion | ≈ 4.7 M (64 permutations: the old root checked and the new one computed, 2 × 2,213,903, + siblings, frontier rewrites; spec review A-12); relayed by `mtxZetherPoolExclude` + the router's pipeline ≈ 0.1 M, the siblings' calldata (1,024 B) and the holder kind's signature (a Zether Schnorr ≈ 0.15 M; an `mldsa65` holder ≈ 0.24 M on the precompile, ≈ 5.81 M cached) [estimate] | ≈ 0 (rewrites); ≈ 0.1 M for the router's nonce slot on first use | ≈ 4.7 M direct; ≈ 5.0 M relayed by a Zether UA, ≈ 10.6 M by a cached `mldsa65` | fits |
| ASP root | ≈ 0.05 M + the ASP UA kind's signature | ≈ 0.1 M first ring slots | ≈ 0.15 M + signature | fits with a signature that fits |
| Payment KEM record (`setPaymentKemKey`, ZAP-0054) | ≈ 0.2 M (the KEM key's check of CTR-UA-0079 in it: + 85,617, row `payment-kem-0x0101_setPaymentKemKey_fresh_family1_regular` 128,702 → 214,319 at `b23ce536f`) + ≈ 1.6 KB of calldata and the signature's (64 gas a byte) + the UA kind's verify (`mldsa65` ≈ 0.24 M on the precompile, ≈ 5.8 M cached) | ≈ 3.1 M (the key by SSTORE2, a few slots) + ≈ 1,530 a signature byte (the signature stored with the key by `writeChunks`: 64 B ≈ + 0.1 M, `mldsa65` ≈ + 5.1 M; controller calls 92, 97, reviews R5-P-1, R6-C-1) | ≈ 3.4 to 3.6 M with a 64 B signature, by the kind's verify; an `mldsa65` UA, cached, 6.04 M regular and 14.23 M in all [measured, `smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json` rows `payment-kem-<kind>`] | fits with a signature that fits |
| Payment KEM entry at registration (`register`'s `attrs.paymentKems`, per family; ZAP-0054, owner 2026-12-02) | ≈ 0.2 M (the KEM key's check of CTR-UA-0079 in it, + 85,617 by the same row) + ≈ 1.8 KB of calldata and the signature's (64 gas a byte) + the UA kind's verify (`mldsa65` ≈ 0.24 M on the precompile, ≈ 5.8 M cached) | ≈ 3.1 M + the signature by SSTORE2 (≈ 1,530 a byte: 64 B ≈ + 0.1 M, `mldsa65` ≈ + 5.1 M) | added to the registration's: an `mldsa65` UA, cached, 6.01 M regular and 14.20 M in all for one family, 12.02 M and 28.40 M for two [measured, rows `payment-kem-one-0x0131`, `payment-kem-two-0x0131`] | ZAP-0054's auto-split, by the regular cap and ARCH-POS-0033's block share [estimate from measured, `clients/scaas-sdk/gas/reference/` rows `ua-0x0131`, `pqz-pop`, `kem`; review R5-P-1]: an `mldsa65` PQ registration with its proof and both entries is, on the precompile (the SCaaS testnet), ≈ 4.6 M regular and ≈ 106–109 M in all, one transaction or two to three by the block share; on the cached path ≈ 21.3 M regular, above 2^24, so the entries always leave by the regular cap, whatever the block (`register` with its proof ≈ 9.3 M regular, each `setPaymentKemKey` 6.04 M regular and 14.23 M in all, each fitting) |
| Published payment request (`setPaymentRequest`, ZAP-0054) | ≈ 0.05 M + the UA kind's signature | ≈ 0.2–0.4 M (two to four new slots; review R3-C-1) + the signature by SSTORE2, ≈ 1,530 per byte and its code account (its pointer packed, no new slot; a 64 B signature ≈ + 0.1 M, an `mldsa65` one ≈ + 5.1 M; controller call 79) [estimate] | ≈ 0.35–0.55 M + signature (64 B); ≈ 5.4 M + verify (`mldsa65`) | fits with a signature that fits |
| Token creation with the property | `H_pool`'s hash to curve, the token's four key digests recomputed (ZAP-0009, a few thousand each), the first ring slots [estimate, measured in the build] | the empty roots and the configuration slots | measured in the build (ZAP-0080's deploy check) | — |

**First use, itemized against the steady rows** (Codex R2-5; [estimate from measured]). The token's first hidden
`CHAIN_DERIVED` deposit with a delivery, BUNDLE: the steady 15.71 M, + the note tree's first insert (48,580 regular,
3,329,280 state), + the association tree's (the same) ≈ 22.47 M, + the first-use slot of `deliveryCount` (97,920) ≈ **22.56 M** (the sink aggregate is gone, B-13). The other
first-deposit figures in the rows add only the first inserts; one with a delivery also adds `deliveryCount` (≈ 0.1 M). A credit to `pending` has two cases apart: both points populated (warm, ≈ 0) and `pendC`
only (a hidden credit after a public-amount one: up to 5 new `pendD` slots, 489,600 state). The minimum block limit
stays undetermined (ZAP-0048).

**Two cautions on the rows above** (review B-15): the deposit rows add the transfer's 3.98 M execution figure (regular
and state together, measured before ARCH-POS-0033) to the regular column and count `R`'s ≈ 2.1 M state again in the state
column, so their regular + state is high by about that much until re-measured; and §2 puts the pool deposit's statement
builder and the sink path into `ZetherLib`, 31,727 B today against the ≈ 35 KB form line, so the build measures it first
and stops for the owner if it crosses (the standing rule on splits).

<a id="ZAP-0048"></a>**ZAP-0048 — Gas rules.** Every entry above is under 11 M regular [estimate], the signing kind's verify of the
signer-dependent rows excepted (its cache or precompile, ZAP-0017); a measured entry within ≈ 1 M of 2^24 stops the build and goes to the owner with
its numbers. The build measures every entry at every option (regular, state, total, and each chain profile's verdict; the
integrated maximum with a first credit, deliveries, the auditor link and BUNDLE, which sets the pool's minimum block
limit, Codex RR-10; the token's first hidden deposit with a delivery, and
a hidden credit to both a `pendC`-only and a fully populated `pending`, Codex R2-5),
regenerates `reference/` / `sdk_gas/` rows, and pins each with old → new in its commit. A worst-case root scan
(the last ring slot) adds ≈ 54 k (review A-5). Levers allowed when measured, none required: the frontier written only
where needed (≈ −0.33 M per insert, A-4), Poseidon's optimized partial rounds with a KAT, the zero subtrees as constants
(ZAP-0007 already), a root mapping beside the ring (≈ −63 k). **Prover figures the build measures** (none exists yet; no
wall-clock figure is taken beside other heavy work, and timing runs need the owner's go): proving time and peak memory
at domains 2^9 (deposit) and 2^14 (every withdraw variant with the key chain of ZAP-0028, ZAP-0034) on desktop, wasm32 and a mobile target, and the wallet's
reference-string download (the final transcript of ZAP-0041, `srs/eip4844-2p15.json`, 3,552,323 bytes, checked against `POOL_TRANSCRIPT_SHA256`; the
powers derived from it, no second pin, controller call 67); ZAP-0060's ceiling takes them.

## 13. The payment KEM record and the delivery record (part of §13; SPECIFIED)

<a id="ZAP-0054"></a>**ZAP-0054 — The payment KEM record: the one definition both designs use** (ruling 8; owner 2026-11-30,
§17 Q3; spec review A-9). The PQZ anonymity spec points here; the rule moves to `contracts/accounts.md` when built, beside
[CTR-UA-0032](../../contracts/accounts.md#CTR-UA-0032), never in its record space (the chat key is never a payment key).
Both pools share this record: the PQZ anonymity spec (branch `pqz-anonymity` at `2eefe1327`, PQP-0080 / PQP-0081) takes it with
family 2, the version list and its views included, restates none of it, and has no view tag (spec review R-8 closed
there); its delivery plaintext and layout stay its own, and its fixed-length anchor (below) is PQP-0081's: the deposit
record's `c` (hidden) or `p` (public), else the leaf. This rule lifts
CLI-SGN-0043's `KemHolder` restriction for the payment KEM key only (§2); the chat KEM key keeps it.

```solidity
enum PaymentKemFamily { NONE, ZETHER_POOL, PQZ_POOL }   // 0 refused, 1 zether-pool, 2 pqz-pool
// encoded as uint8 everywhere (ABI, typed data, KDF info `u8(family)`); 0 and any value not listed by the registry
// release revert PaymentKemFamily
struct UAPaymentKemRecord { bytes32 ua; uint8 family; uint64 version; uint8 scheme; bytes32 kemPkHash; }
// typehash: UAPaymentKemRecord(bytes32 ua,uint8 family,uint64 version,uint8 scheme,bytes32 kemPkHash)
```

- **Signing:** `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)`, `PURPOSE_PAYMENT_KEM =
  keccak256("scaas.ua.purpose.payment-kem.v1")`, `digest` the record's EIP-712 digest under the registry's portable
  domain, as `UAKemRecord` (CTR-UA-0007); any registered UA whose kind signs `uaMessage` may publish one, a Zether UA's
  Schnorr included (a pool payee need not be a CTR-UA-0032 KEM holder; controller call).
- **Record:** scheme 1 only (ML-KEM-1024 + X25519, `kemPk = 0x01 ‖ ek (1,568) ‖ pk_X (32)`, 1,601 B, CTR-UA-0032's form,
  CLI-SGN-0043's combiner and checks); per `(ua, family)` its own versions and rotation, write-once in any order, never
  revoked; the registry stores the key and its hash and runs no KEM (no precompile, no verifier), and per `(ua,
  family)` the versions in publication order (one slot each). Views: `paymentKemAt(ua, family, version)` (key,
  hash and the record's signature, kept after the key; controller call 79), `paymentKemCount(ua, family)`, `paymentKemVersions(ua, family, from, n)` (n ≤ 100, in publication order) and
  `paymentKemLatest(ua, family)` (the last published, not the highest number), and `paymentKemFamilies()` (a `uint256`
  bit mask, bit `f` set when the release lists family `f`; controller call 90). A restored wallet finds its own versions
  by count and pages (a read keyed by its own UA, ZAP-0056), sparse and out-of-order ones included (Codex ALL-9). These
  views and the version list are part of the shared record; the PQZ anonymity spec's PQP-0080 takes them with family 2.
- **The write entry** (review B-6; `setKemKey`'s twin, which cannot be reused: it refuses every non-PQ holder,
  `UAKemHolder`): `setPaymentKemKey(bytes32 ua, uint8 family, uint64 version, IUARegistry.KemKey kem, IUARegistry.UASig
  sig)` on the registry, anyone, no fee. Checks in order: an id this registry generation holds (`UAUnauthorized`); the
  family listed by the release (`PaymentKemFamily`); the version unused for `(ua, family)` (`UAKemVersion`); scheme 1
  (`UAKemScheme`); the assembled key 1,601 B (`UAKemKeyLength`); the signature over `uaMessage(kind,
  PURPOSE_PAYMENT_KEM, digest)` of the record with `kemPkHash = keccak256(kemPk)` (`UAUnauthorized`). Effects: `kemPk ‖
  sig` by `SSTORE2.writeChunks` (pieces of at most 32,768 B, a pointer list, exactly as `setKemKey`, so a signature of
  any length the kind allows is stored and no length check of its own exists; controller call 97, review R6-C-1), the
  hash, the version appended to the publication-order list; event `UAPaymentKemSet(ua, family, version, kemPkHash)`.
  Gas ≈ 2.5 M of state for the 1,601 B key by SSTORE2 and a few slots, plus ≈ 1,530 a signature byte stored with the
  key (controller call 92, review R5-P-1), plus the signer kind's verify [estimate]; its row is in §10. The record space lives in the
  registry generation the release names; a UA held by an older generation has no payment KEM key there (moot while every
  chain is reset; stated before mainnet).
- **Seed path, per family** (a root and a seed per version below it: owner 2026-12-02, the overview's ruling 14,
  review Z-1; wallet-side, nothing on chain moves): `paymentKemRoot = HKDF-SHA256(ikm = BIP-39 seed, salt =
  "scaas.ua.payment-kem.v1", info = "scaas.payment-kem.1" ‖ u8(family) ‖ ua (32), L = 32)`, `paymentKemSeed =
  HKDF-SHA256(ikm = paymentKemRoot, salt = ∅, info = "SCAAS-PAYMENT-KEM-VER-V1" ‖ u64be(version), L = 96)`; the root
  gives every version, later ones included (the shared view keys of ZAP-0087 and PQP-0126 carry it), a version's seed
  that version only; the path takes no chain, so version `v` is one key on every chain, and a dedication of ZAP-0087 is
  keyed by `(ua, family, version)` on every chain (review R2-Z-3); `(ek, dk) = ML-KEM-1024.KeyGen_internal(d =
  seed[0:32], z = seed[32:64])`, `sk_X = seed[64:96]`, as CLI-SGN-0043; its own salt and the family byte, so it never
  equals the chat key or the other family's key.
- **Payment request:** names `(recipient UA, family, version, kemPkHash)`, carries the key itself (`kemPk`, 1,601 B;
  controller call 64) and the pool's own fields (for the Zether pool the chain word and the token among them, ZAP-0055);
  the payer refuses a key whose `keccak256` is not `kemPkHash` (ZAP-0056); the key's match to the payee's registry record
  is the issuing wallet's check (ZAP-0053), and the request's integrity covers `kemPk` as it covers the recipient UA (spec
  review A-14). One request can serve many payers and payments without expiry and may be public.
  Only the [off-chain envelope](2026-11-28-qr-payloads.md#payment-requests) may suggest an amount.
  The registry request carries no amount. **The payer reads nothing secret of the payee** (controller call 64 as restated
  by the owner 2026-12-02; owner: yes): no secret key material keyed by the payee (nothing of the payee is secret on
  chain anyway); public data keyed by the payee (its `kemPk`, a published request, registry records) may be read. A
  lookup is not a privacy defect: a wallet may read many UAs' receiving data, cache it and spread its reads over its
  ARCH-POS-0015 node list, and a read proves no payment.
- **Published payment requests** (owner 2026-12-02; owner: yes; optional, both families): beside the payment KEM
  record a UA may publish, per token, a payment request in the registry, so that a payer pays with the payee's UA
  alone; an off-chain request keeps working as it is. The full `kemPk` per version is already the record's
  (`setPaymentKemKey` stores it, `paymentKemAt` returns it; one transaction per version); the request is one more
  transaction per token:

  ```solidity
  struct UAPaymentRequestRecord { bytes32 ua; uint8 family; bytes32 chainUid; address token; uint32 seq;
                                  uint64 kemVersion; bytes32 kemPkHash; uint32 k; bytes aK; }
  // typehash: UAPaymentRequestRecord(bytes32 ua,uint8 family,bytes32 chainUid,address token,uint32 seq,uint64 kemVersion,bytes32 kemPkHash,uint32 k,bytes aK)
  ```

  <a id="request-kem-hash"></a>**`kemPkHash` names the request's key, and is optional** (owner 2026-12-13, owner: yes; Codex L3L4 review, row D-2
  of this design and row D-1 of the PQZ design; this paragraph and the rules below that name the field are its one
  definition, every other layer links here). Status: **BUILT on EVM at the contract, the node and
  the vectors** ([CTR-UA-0075](../../contracts/accounts.md#CTR-UA-0075), Task 25d of the
  [plan that holds the pieces both pools share](../plans/2026-12-05-pqz-anonymity-l2.md), its Part S; UNAUDITED); the
  payer's check and the wallet's default SPECIFIED (L3, L4). **Non-zero**, it is `keccak256(kemPk)` of the payment KEM
  key the request was issued for: a payer by UA accepts only the payment KEM record of `(ua, family, kemVersion)`
  whose key hashes to it (the payer rule below), so no node can pair this request with another key published under
  the same version. **Zero** is absent: the request binds `kemVersion` alone, the behaviour before this field, with
  the limit stated under "What a lying node can still do". No rule requires a UA, of any kind, to fill it. The wallet
  fills it by default with the hash of its own key, the one its same-seed check rebuilt (ZAP-0053, PQP-0090). The
  typehash moves `0xa02d6f3b1d5c7d39fa8797c4ba23c510b170dac6df64637e9cb0aec11b03e629` →
  `0xb0a40e7b288cdbf3f6ea996e441604a4d80979a33e50a4048297c0a058a02f8a` [computed from the type string above]; an
  off-chain request is unchanged (it has always named `kemPkHash` and carried the key).

  `aK` is the address `a_k`, one crypto object: 32 B (`Fr32be`) for family 1, 64 B (8 `u64be` words at the token's
  hash instance, PQP-0090) for family 2. `seq` is the request's position in the token's list (below), so the signature
  binds the publication order (controller call 73, review R3-C-1). **Signing:** `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)`, `digest` the
  record's EIP-712 digest under the registry's portable domain, as the KEM record; any UA that may publish a payment KEM
  record may publish a request; an `msig`'s cosigners approve one only with the building member's custody attestation
  (role 3, `recordDigest` the request record's digest), and only when that member is the one named by the role-2
  attestation the cosigner kept when it approved the request's KEM version (ZAP-0053, PQP-0090; reviews R3-X-2, R4-X-2). **The write entry:**
  `setPaymentRequest(bytes32 ua, uint8 family, bytes32 chainUid, address token, uint32 seq, uint64 kemVersion, bytes32
  kemPkHash, uint32 k, bytes aK, IUARegistry.UASig sig)` (selector `0xd25ec809` [computed from this canonical signature];
  `0x55904983` before `kemPkHash`) on the registry,
  anyone, no fee (as `setPaymentKemKey`: the signature is the authority, so anyone lands it, with a fee of 0
  allowed; who sends it, and that no gateway route takes it, is the node's rule,
  [NODE-GW-0003](../../node/gateway.md#ua-standalone-writes) "A registered UA's standalone write"; fix re-read 2 of
  2026-12-14, Z-R10). Checks in order: an id this
  registry generation holds (`UAUnauthorized`); the family listed by the release (`PaymentKemFamily`); `chainUid` this
  chain's word (`UAPaymentRequestChain`); `token` non-zero (`UAPaymentRequestToken`); `kemVersion` published for `(ua,
  family)` (`UAPaymentRequestVersion`; `UAKemVersion` keeps its one meaning, a version already used, in
  `setPaymentKemKey`; review R3-C-2); `kemPkHash` zero, or the hash this registry stores for `(ua, family, kemVersion)`
  (`UAPaymentRequestKey`; the word the version check has just read, so a published request never names a key this
  chain does not hold for that version; owner 2026-12-13 for the field, the check a controller call the owner may
  override); `aK` of the family's length (`UAPaymentRequestLength`); `seq` equal to
  `paymentRequestCount(ua, family, token)` (`UAPaymentRequestSeq`): the order is per `(ua, family, chainUid, token)`,
  `chainUid` this chain's own, so a record signed and never landed (a sender that answered an error or
  kept it) dies once another lands for that token, and a landed one is never replayed, with no used-key slot
  (controller call 73, review R3-C-1); one with no successor stays landable by anyone, so the SDK keeps it as pending
  until it lands or dies (ZAP-0077, PQP-0116; controller call 80, review R4-C-1); the signature over `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)`
  (`UAUnauthorized`). The registry checks no derivation (it runs no pool hash): `a_k`'s match to the version is the
  issuing wallet's same-seed check before it signs (ZAP-0053, PQP-0090), and the words' range is the payer's (ZAP-0076's and
  PQP-0115's wire-form checks). Effects: the record and its signature appended to the per-`(ua, family, token)` list in publication order, write-once, never
  revoked (as the version list); the signature by SSTORE2, as `setPaymentKemKey` keeps its own, so every reader re-verifies
  the record (controller call 79, review R4-X-1), in one blob by `SSTORE2.write` (its pointer is packed in one slot):
  stored signature bytes over `write`'s bound (65,534 B), or a `CREATE` the chain refuses, revert the library's
  `SSTORE2WriteFailed` at this step, with no chain constant in the registry (controller call 97, review R6-C-1); event `UAPaymentRequestSet(ua, family, token, seq, kemVersion, k)` (unchanged by `kemPkHash`, which is read with the views, as `aK` is).
  **Views:** `paymentRequestCount(ua, family, token)`, `paymentRequests(ua, family, token, from, n)` (n ≤ 100, in
  publication order, each `(kemVersion, kemPkHash, k, aK, sig)`) and `paymentRequestLatest(ua, family, token)` (the last published,
  the one a payer by UA uses; at count 0 it returns `(0, 0, 0, "", "")`, the empty `aK` marking none, since a published
  `aK` is never empty; review R3-C-2). **Storage and gas** [estimate]: per request two slots (`kemVersion ‖ k ‖ sigPtr`
  packed, 8 + 4 + 20 B, and `aK` inline) for family 1, three for family 2, one more for a non-zero `kemPkHash` (a zero
  one writes no slot), and the list's length slot on a token's first
  request (`seq` is the index, not stored): two to five new slots, ≈ 0.2–0.5 M of state (≈ 97,920 per new slot), plus
  the signature by SSTORE2 at ≈ 1,530 per byte and its code account's creation (controller call 79: its pointer packed,
  so no new slot; a 64 B signature ≈ + 0.1 M, an `mldsa65` one, 3,309 B, ≈ + 5.1 M), plus ≈ 0.05 M regular and the UA
  kind's signature verify; the list's slots and the payment KEM record's pointer list (`setPaymentKemKey`'s store; controller call 106, review R7-C-1) sit at a pinned layout (a `test/v2/layout/` row and `ua-rs`'s layout
  constants when built) (spec fix 2026-12-22; owner: no: `test/ua/UAStoreLayout.t.sol` alone pins them today, and the `namespaces.json` rows are those [ZAP-0056](2026-11-30-zether-anonymity-sdk.md#ZAP-0056)'s Change of that day names, PLANNED), since the payer reads them as storage words; the entry adds
  ≈ 1–2 KB to the registry's runtime (the SSTORE2 write is `setPaymentKemKey`'s, so keeping the signature adds
  little), held to the size gate when built (a split is the owner's). Its row is in §10.
  **The payer by UA** (ZAP-0056, PQP-0092; controller call 79, review R4-X-1): a payment by UA alone is built only from
  records the payer verified itself, never from a node's word. It reads what `paymentRequestLatest(payee, family,
  token)` and `paymentKemAt(payee, family, kemVersion)` return, each record with its signature, as storage words and
  SSTORE2 code at the pinned layout under ARCH-POS-0015's decryption-read rule (CLI-SDK-0010: words, never views), refuses
  a token with none published (`AnonRequestNone`, zero sends) and a key whose `keccak256` is not the stored
  `kemPkHash` of the key record, or, when the request's own `kemPkHash` word is non-zero, is not that word (`KemHashMismatch`
  for both, zero sends: one refusal, the key against a hash that names it; owner 2026-12-13), rebuilds both digests from the words read (the `UAPaymentKemRecord` with `kemPkHash
  = keccak256(kemPk)`; the `UAPaymentRequestRecord` with `chainUid` the pinned chain's word, `token` the one it asked,
  `seq` the index read and `kemPkHash` the word read, a zero one as zero; the storage holds neither of the first two) and checks both signatures over `uaMessage(kind,
  PURPOSE_PAYMENT_KEM, digest)` under key data whose hash is the UA it was given (CTR-UA-0002: a native id is its key,
  any other id `keccak256(keccak256(kind_tag) ‖ key_data)`, so key data read from any node is checked against the id;
  no key rotates inside a UA, CTR-UA-0013), by `ua-rs`'s portable record checks (ZAP-0076). **The record's read** (controller call 106, review R7-C-1): the payment KEM record is read as `setKemKey`'s is: the pointer list's length word, that many pointer words, then each piece's code in order, joined; the first 1,601 B are the key, the rest the stored signature. The length word comes from the nodes read before any signature is checked, so it is bounded first: at most the pieces the key and the payee kind's largest stored signature need (one for every single-key kind; for an `msig` what its structure's limits allow, 256 members, two levels, a `ua-rs` constant when built); a larger count is `AnonRequestUnverified` with no piece read. **The key data and the forms** (controller call 94, review R5-U-1):
  the key data is the one `registrationOf` returns (for `bls12381-multi`, `0x0121`, expanded from the pointer's `ua ‖`
  48-byte-limb form; for a kind that stores no key (an `msig` among them, whose `keyPtr` after an `updateMsig` holds its current structure) the blob's key data alone; controller calls 102 and 105, reviews R6-U-1 and R7-U-1), hashed whole
  against the id for every kind, the group key taken from inside it; for a stored kind `keyOf`
  alone is the verification key (MuSig2 `Q`, FROST `Y`), which does not hash to the id, so a read of it alone is
  refused. Both records' `UASig` are in `requirePortable`'s form (a single key: `signature` only, `keyData` and
  `members` empty; an `msig`: `members` and its tag) and stored as CTR-UA-0074 says (the raw signature, or
  `abi.encode(MemberSig[])` followed by the tag); any other form is refused. An `msig`'s members' key data is read the
  same way, bounded by the structure's own limits (256 members, two levels). A quorum that needs an ERC-1271 member is
  refused in every case (its check is a call into the wallet's state, outside CLI-SDK-0010's words-only rule): the payer
  pays such a UA on an off-chain request. `setPaymentKemKey` stores any signature the kind allows (by `writeChunks`, as
  `setKemKey`); a request signature that `SSTORE2.write` cannot store (`SSTORE2WriteFailed`, above) leaves such a UA
  with no request on chain: it is paid on an off-chain request (controller call 97, review R6-C-1). **An `msig` payee, at any structure version**
  (controller call 93, review R5-F-1; CTR-UA-0074's reader rule): its current version and enabled word are state the id
  does not commit to (the version comes from the stored signature's tag, which whoever serves the record chooses, or
  from `msigStateOf` on the same node; after an `updateMsig` a version-0 record can never land, yet one node can serve
  one as stored, signed by slots disabled since), so it is paid by UA alone only under ARCH-POS-0015's agreement option
  with at least three nodes (a strict majority at one block), else refused; the same for a payee whose quorum uses an
  `msig` member. A single-signature payee keeps the one-node rule. Any failure (a signature that does not verify, key
  data that does not hash to the UA, an `msig` payee without that agreement, a malformed tag or form, an ERC-1271
  member in the quorum) is `AnonRequestUnverified`, zero sends. A payer whose list holds three or more nodes reads under the agreement option
  in every case (defence in depth; the signatures are the guard). It then builds the request form (`chainUid` and
  `token` as above), checks `aK` as the request's wire form, and pays as on an off-chain request; the form's
  `AnonRequestForeign` refusal is that form's, used to pay another token or chain (review R3-C-2). **What a lying
  node can still do** (the stated residue): withhold (`AnonRequestNone`, or a read that fails) or serve an earlier
  genuine request of that UA and token, or a genuine record that never landed; each is signed by the UA, so the
  payment goes to the payee's own address, under an earlier version, opened by the root key; no node chooses where
  the value goes. **The limit of a request whose `kemPkHash` is zero** (owner 2026-12-13) concerns only a UA whose
  holders can publish two payment KEM keys under one version, each from a seed of its own: the group UAs (`msig`,
  MuSig2, FROST, `bls12381-multi`); a single-seed UA has one key per version, since its root takes no chain. For such a UA a
  node can serve the request beside the other key's genuine record of that version: both signatures verify, the
  delivery is sealed to the other key while the address is the requesting holder's, and the note is undeliverable
  (stuck, not stolen: no one else can spend it). A request with `kemPkHash` set closes it; setting it stays the UA's
  choice. **With per-version keys** (ZAP-0087, PQP-0126): a payment
  through a published request falls under its version; a token's dedication (token → version) covers its published
  request as it covers its off-chain requests, so a separate receiving channel is a token-dedicated version the user
  publishes under, with no second dimension (controller call 74, review R3-X-1); a dedication made after the token's
  request was published republishes it under the dedicated version (ZAP-0087, controller call 77). A published request
  is public: every payer who uses it pays one `a_k`, so ZAP-0052's payer-linking applies among them, and it shows
  everyone that this UA receives this token through the pool, under which version (review R3-X-4). **Vectors and
  negatives** (ZAP-0079, PQP-0119): the record's typehash and digest; each check above refused one at a time against an
  accepted record, a stale `seq` among them (a record signed at count `n` refused once another landed at `n`); a
  token with none published refused by the payer; a published request for token A refused when paying
  token B; a `kemPk` that does not match its `kemPkHash` refused; the payer's verification (controller call 79,
  review R4-X-1): an `aK` substituted in an otherwise genuine record, a `kemPk` substituted with its matching hash,
  and a record signed by a key whose data does not hash to the UA, each refused (`AnonRequestUnverified`) beside the
  honest read; an older genuine request of that UA and token served as the latest verified and paid to the payee's
  own address, recovered by its root key (the residue, asserted), and the same record rebuilt for another token or
  chain word refused; a version-0-tagged record of an `msig` whose current version is 1, served by one node, refused
  (`AnonRequestUnverified`, zero sends), and an `msig` never updated refused with fewer than three nodes and paid with
  three that agree (controller call 93, review R5-F-1); a genuine version-0 record that landed before an `updateMsig`,
  read with three nodes that agree, still paid (CTR-UA-0074: the landed record stays valid), and one of three nodes
  serving a record signed by the retired version-0 slots outvoted, the payment built from the majority's record
  (controller call 104, review R6-T-1); a MuSig2 payee verified from its full key data and the same
  read with only `Q` refused, a quorum needing an ERC-1271 member refused (controller call 94, review R5-U-1); a
  `bls12381-multi` payee verified from the key data `registrationOf` returns (controller call 102, review R6-U-1); a
  valid `msig` request signature whose stored form is over 65,534 B refused `SSTORE2WriteFailed`, beside the same `msig` with one member signature fewer, under the bound, accepted (controller call 107, review R7-T-1), and a 40 KB `msig` signature accepted by `setPaymentKemKey` and read back whole by `paymentKemAt` (controller call 97, review R6-C-1); a node serving a pointer-list length word above the kind's bound refused `AnonRequestUnverified` with no piece read (controller call 106, review R7-C-1). No circuit or delivery-record change.
- **At UA registration** (owner 2026-12-02; owner: yes; optional, both families): the shared version (version 1 of
  each pool family the user enables: family 1 the Zether pool, family 2 the PQZ pool) is registered with the UA, as
  the confidential-balance key is, as an attribute of `register`'s `attrs`, checked as `setPaymentKemKey` is. Only
  for anonymity: the record serves pool tokens only (a token without a pool never reads it); it is per UA and family,
  never per token. The attribute holds
  `setPaymentKemKey`'s own arguments but `ua` (the id being registered), as named fields:

  ```solidity
  struct UAPaymentKemAttr { uint8 family; uint64 version; IUARegistry.KemKey kem; IUARegistry.UASig sig; }
  struct UAAttrs { bytes pqzKey; bytes32 pqzPopHash; KemKey kem; bytes32 kemPkHash; UAPaymentKemAttr[] paymentKems; }
  // the field is appended; empty = none, the registration as before
  ```

  **Checks and effects** (controller call 91): after the record is stored (CTR-UA-0007's step 8, [the register steps](../../contracts/accounts.md#registry)),
  each entry in array order goes through `setPaymentKemKey`'s checks in its order (the family listed by the release,
  `PaymentKemFamily`; the version unused for `(ua, family)`, `UAKemVersion`; scheme 1, `UAKemScheme`; 1,601 B,
  `UAKemKeyLength`; the signature over `uaMessage(kind,
  PURPOSE_PAYMENT_KEM, digest)` of `UAPaymentKemRecord{ua, family, version, scheme, keccak256(kemPk)}` against the
  record just stored, `UAUnauthorized`) and its effects (`kemPk ‖ sig` by `writeChunks`, the hash, the version appended to
  the publication-order list, `UAPaymentKemSet`): the same typed record, signature, write-once and version-list rules,
  one internal path. At most one entry per family: a second entry for a family is `PaymentKemFamily`, so a registry
  whose release lists no family refuses any entry. Any refusal reverts the whole registration. Every kind may carry
  entries on chain, `bls12381-multi` (`0x0121`) included, though it holds no chat KEM and no PQZ key (CTR-UA-0051): the
  entry is any kind's that signs `uaMessage` (review R5-X-1). **An `msig`** (controller call 87, review R5-C-2): a
  classical-dominant `msig` (an empty `pop`) has no accepted slot at registration, so its entry fails
  `UAUnauthorized`; a PQ-eligible one's `pop` slots are written as accepted in the registration itself (CTR-UA-0037),
  before the entries are checked, so an entry those slots sign is accepted. **Outside the PoP** (controller call 86):
  the entry's own signature is its authority, as on `setPaymentKemKey`; `UARegistration` does not cover it, so no
  typehash of CTR-UA-0007 moves, a copy of the registration to another chain may carry the entries or drop them (the
  PoP verifies either way), and a front-run may land the registration without them (the record is the same; the
  wallet then sends each missing entry as `setPaymentKemKey` with the same signature, the split's following step
  below). **`registrationOf` and the blob do not move** (controller call 88, review R5-C-1; CTR-UA-0031): as a PQZ key
  added by `setPqzKey` is not in `attrs`, the entries are the payment KEM store's, not the registration's;
  `registrationOf` returns `attrs.paymentKems` empty in every case, the registration blob keeps today's bytes, and the
  entries are read through `paymentKemAt` and listed by `paymentKemVersions` (key and signature both there, so a
  copier that wants them takes them from there). The registry's state after the one-transaction form therefore
  equals the split form's word for word, `registrationOf` included, and so do the two forms' `UARegistered` data. **Selectors and the event** (controller call 89,
  review R5-X-1; `UAAttrs` gains a field, so each of the **six** registration entries that take it moves; computed as
  keccak-256 of the canonical signature, each old value reproduced first and checked against CTR-UA-0036, NODE-GW-0003 and
  the forge pin): `register` `0x4e229efb` → `0xb0f5a5a1`, `registerMsig` `0x61947129` → `0x0d379d6f`,
  `registerWebAuthn` `0xee03a1fe` → `0x4fabfcbe`, `registerMuSig2` `0xe1eddcdf` → `0x0839f58c`, `registerFrost`
  `0x7bd63410` → `0x58c49db0`, `registerBlsMulti` `0x5f0c0ad6` → `0x8af5d800`, with the payment KEM record's registry
  release; the old values are not kept anywhere (a registry of an earlier release is no target of this release, below;
  controller call 98). `UARegistered` carries `UAAttrs`, so its topic 0 moves too
  (`0x32628882357d12dfde4238123ceb3f57598bc153123d1b890c0997721c16c2bd` →
  `0x4ec00da2333d3b261d859c3642549467171fc8e283cc43581d323073c04202da`); it emits `attrs.paymentKems` empty, as
  `registrationOf` returns it, the entries having their own `UAPaymentKemSet` (controller call 101, review R6-C-2);
  and `registrationOf`'s return tuple changes for every reader. What moves with them: the node's call-table and `PLAIN` (`REG`) rows of `typed.rs`, `guard.rs`'s
  registry rule, NODE-GW-0003 and `selector_audit/` (equal to the contract both ways; controller call 100, review
  R6-N-1), the node's indexer filter on `UARegistered`
  (`indexer.rs`, `abi.rs`), every client log and `registrationOf` reader (`clientkeys`, `ua-rs`, the SDK), every
  `ua-*` registration builder, and every row of `smartcontracts/vectors/ua/portable.json` and `ua/nested.json` that
  carries `args.attrs`, which gains `paymentKems`, empty in the existing rows, regenerated by their generator
  (`clients/clientkeys/scripts/ua-portable-vectors.mjs`, ZAP-0079, PQP-0119; controller call 99, review R6-X-2); their
  `registrationDigest` and `popMessage` do not move. The SDK's registration blob (`v: 1`) omits `paymentKems` (a
  copier takes the entries from `paymentKemAt`), so `registration_blobs.json` does not move either. **The family list** (controller call 90, review R5-S-1): the registry
  answers `paymentKemFamilies()`, a `uint256` bit mask (bit `f` set when the release lists family `f`); the wallet
  and the node read it before building or checking entries. **Size and gas** [estimate from measured,
  `clients/scaas-sdk/gas/reference/` rows `ua-0x0131`, `pqz-pop` and `kem`; controller call 92, review R5-P-1]:
  per entry ≈ 1.8 KB of calldata plus the signature (64 gas a byte, EIP-7976), `setPaymentKemKey`'s state (≈ 3.1 M,
  plus the signature by SSTORE2 at ≈ 1,530 a byte: a 64 B one ≈ + 0.1 M, an `mldsa65` one ≈ + 5.1 M) and the kind's
  verify (an `mldsa65` UA ≈ 0.24 M on the precompile, ≈ 5.8 M cached); its row is in §10. An `mldsa65` registration
  with its PQZ key's proof and both entries: on the precompile (the SCaaS testnet) ≈ 4.6 M regular and ≈ 106–109 M
  in all, one transaction or two to three by ARCH-POS-0033's block share; **without the precompile** (the cached path:
  the `ua-0x0131` row's 6.0 M regular and 15.2 M in all, the `pqz-pop` row's addition of 3.3 M and 79.5 M, the
  `payment-kem-two-0x0131` row's 12.0 M and 28.4 M for the entries, the KEM key's check of CTR-UA-0079 in them;
  `smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json`) ≈ 21.3 M regular, above 2^24, and ≈ 123 M in all
  (≈ 126 M with a chat KEM key), so it
  never fits one transaction: the entries leave by the regular cap (2^24) rule, whatever the block, and each step
  fits (`register` with its proof ≈ 9.3 M regular, each `setPaymentKemKey` 6.04 M regular and 14.23 M in all).
  The registry's runtime grows by ≈ 0.5–1 KB (the loop over `setPaymentKemKey`'s path and the family view), held to
  the size gate when built. **The auto-split** (the SDK's registration split of
  [CLI-SDK-0009](../../clients/scaas-sdk.md#CLI-SDK-0009), extended; its threshold is
  [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)'s block share, cited here without a figure, which follows ARCH-POS-0033
  once branch `register-split-66` merges; review R5-X-4): the SDK quotes the one-transaction form first; when its
  whole gas is above that share or its regular gas above `tx_gas_cap`, the payment KEM entries leave the registration
  first, each in a following `setPaymentKemKey(ua, family, version, kem, sig)` with the same signature; when the
  registration still does not fit, the PQZ key's proof leaves it too (`storePqzPop`, as before). Sent as `register`,
  then `storePqzPop` when the proof left too, then one `setPaymentKemKey` per entry; each step quoted on its own and
  held to the same limits (`GasAboveTxCap`, `GasAboveBlockShare`, nothing sent); the quote states every transaction;
  the entries wait in `sdk.state` until their `setPaymentKemKey` lands, as `pqzPop` does, and a restart resumes
  there. The node's relayed split ([NODE-GW-0003](../../node/gateway.md#NODE-GW-0003)) names the entries beside the
  proof. **The wallet rule** (owner correction 2026-12-02, replacing a condition on the chain's pool tokens): the
  record depends on no token. Private receiving is on by default: at registration the wallet registers version 1 of
  both families by default, whatever tokens the chain has (each family `paymentKemFamilies()` lists; a registry that
  lists none takes the registration with no entries; a `PaymentKemFamily` refusal at simulation registers without the
  entries, left to the first receive; controller call 90); the user may switch it off, per family. A registry of a
  release before the payment KEM record, without the view, is not a target of this release: the SDK refuses to
  register on it by name (`RegistryReleaseUnsupported`, zero sends), and neither the SDK nor the node keeps the
  earlier selectors or topic 0 (controller call 98, review R6-X-1; every chain is reset to this release). **A group carries none by
  default** (controller call 87, reviews R5-C-2, R5-X-3): an `msig` and the group-key kinds (MuSig2 `0x0110`,
  `0x0112`; FROST `0x0111`, `0x0113`; `bls12381-multi` `0x0121`) register with no entry, whatever the contract would
  accept, because a group's KEM version goes through ZAP-0053's custody terms: the version is derived from the seed of
  the one participant whose wallet builds it, who alone opens and spends what is paid to it. Such a UA registers its
  version at first receive on the group's explicit choice, and before any participant signs its `UAPaymentKemRecord`
  the wallet shows those custody terms. A UA registered without it (switched off, a group, a registry that listed no family then, a UA registered from a registration blob, whose `v: 1` omits `paymentKems`, a sponsored registration among them; controller call 108, review R7-X-1), or an older UA, registers version 1 at its first receive (its first payment request or publication,
  ZAP-0077, PQP-0116). Dedicated versions stay `*_publish_kem` on the user's choice (ZAP-0087, PQP-0126); per-token
  published requests stay `setPaymentRequest`. **Vectors and negatives** (ZAP-0079, PQP-0119): a registration with one
  entry per family landed, its versions read back by `paymentKemAt` and `paymentKemVersions`, and `registrationOf`
  returning `paymentKems` empty; the same registration split (`register` with its proof, then two
  `setPaymentKemKey` with the entries' signatures) giving the same state, word for word, `registrationOf` included,
  and equal `UARegistered` data (review R6-C-2);
  one refused for an entry's bad signature (`UAUnauthorized`, nothing stored), with a second entry for one family,
  and with an entry on a registry that lists no family (`PaymentKemFamily`); a classical-dominant `msig`'s entry
  refused `UAUnauthorized` and a PQ-eligible `msig`'s entry signed by its `pop` slots accepted (review R5-C-2); a
  `bls12381-multi` registration with an entry accepted; the six selectors and the event's topic 0 pinned, the node's
  `PLAIN` (`REG`) rows, `guard.rs`'s registry rule and `selector_audit/` equal to them both ways; a registration front-run without its entries, then repaired by
  `setPaymentKemKey`; a UA registered without it registering version 1 at its first payment request, the request issued after the record lands; a UA registered from a registration blob read back with no entry, repaired at its first receive (controller call 108, review R7-X-1).
- **The family-labelled delivery KDF:** `deliveryKey(family, kemSecret, chainUid, token, anchor) = HKDF-SHA256(ikm =
  kemSecret, salt = ∅, info = "SCAAS-POOL-DELIVERY-V1" ‖ u8(family) ‖ chainUid (32) ‖ token (20) ‖ anchor, L = 32)`,
  `anchor` the family's fixed-length anchor, a digest in state the payer knows before inclusion (`zether-pool`: the
  leaf, the 32-byte big-endian `cm`; `pqz-pool`: PQP-0081's 64-byte anchor, `c`, `p` or the leaf); AES-256-GCM-SIV under it
  with a zero nonce (the key is single-use: one fresh encapsulation per record) and AAD `u8(family) ‖ chainUid ‖ token ‖
  anchor`. The sealed plaintext and the record layout are each pool's own (ZAP-0055 here).
- A delivery record the recipient cannot open is the payer's to resend (the note stays in the pool), and the wallet says
  so. There is no on-chain repair (owner 2026-11-30, §17 Q5): the original record stays in state; a resent opening
  reaches the payee off chain only and the payee's wallet keeps it in its vault, outside seed-only recovery (a stated
  limit); under `CREATOR` the payer may instead ragequit and deposit again. **Importing a replacement opening** (Codex
  R2-4; controller call 43): the opening is off-chain input, so the payee's wallet accepts it only against its locally
  scanned canonical pages (ZAP-0056): it rebuilds the leaf with the owner key `a_k` of the sealed `k` and the UA and KEM
  version the request was issued under (ZAP-0053), requires it to equal `leaves[leafIndex]` of this pool (`chainUid`,
  token) at the position named, on a handle that holds the note's nullifier material follows the note's spend status in
  the `poolSpends` pages as ZAP-0053 (2) (a spent note is followed to its change, never shown at its old value), on an
  incoming handle keeps it receipt-only as its scan does ("received; this handle does not report spend status", never
  a balance, ZAP-0078; Codex T-3), and merges by `(pool, leafIndex)` with what the scan and
  the vault already hold, before any balance is shown. Failures stay local: dropped, no read keyed by the note, nothing
  sent back. Tests: a valid resend accepted once; a wrong opening (amount or position) refused; a resend of a spent note
  not shown as a balance; the same opening sent twice, and one the scan already found, merged to one note.

**Change (owner 2026-12-22; SPECIFIED, nothing built): the payment envelope is a second use of this record.** A taxed
confidential payment may carry its payment metadata sealed to the payee's record of the token's pool family
(`pqz-pool` on a PQZ token, `zether-pool` on a Zether token), and optionally to the tax account's: no new family,
record type or registration. The envelope's key is derived from the scheme's shared secret under its own label,
`scaas/pay-envelope/v1`, with the family and the role in the `info` and the chain, token, recipient, key version and
`payId` in the associated data; that label is used by no delivery or note of either pool, so one KEM key never yields
one derived key for two purposes. The envelope names the version it was sealed to; the token checks only that the
registry holds it. Accepted: whoever holds the record's secret, the holder of an exported view key of a tier that
carries it included, reads the pool deliveries and the envelopes. The one definition both designs use:
[PTX-0011](2026-12-22-pqz-taxed-payment.md#PTX-0011). The payer of an envelope authenticates the record as this
rule's payer does, an `msig` recipient's under the agreement of at least three nodes
([PTX-0043](2026-12-22-pqz-taxed-payment.md#PTX-0043)).

<a id="ZAP-0055"></a>**ZAP-0055 — Delivery records.** An [off-chain request](2026-11-28-qr-payloads.md#payment-requests)
or one reconstructed from the registry (ZAP-0054) supplies the pool fields `(chainUid, token,
recipient UA, family 1, payment KEM version, kemPkHash, kemPk, k, a_k)` (ZAP-0054). `a_k` derives from the chain word and the
token (ZAP-0053), so the payer's wallet shows both and refuses, before building, a request whose `chainUid` or token is not
the one it pays (Codex ALL-8: a note paid on another token or chain fails the payee's leaf check and is lost to the
payee); vector: one recipient and KEM version, a request for token A refused for token B and for another chain word.
The payer checks the request's key against its hash, encapsulates (`kemCt`, 1,600 B: the ML-KEM-1024 ciphertext, 1,568 B, then the X25519 ephemeral public key, 32 B; the
contract checks the length only; Codex L3L4 D-7), takes `deliveryKey(1, kemSecret, chainUid, token,
leaf)` (the Zether anchor is the leaf) and ZAP-0054's AAD, and seals `u64be(v) ‖ Fr32be(label) ‖ Fr32be(ρ) ‖ u8(passed) ‖ u32be(k)` (77 B): `sealedNote` 93
B. Under `CREATOR`, a record for a leaf owned by another (a deposit with `passed = 1`, an in-pool transfer) also carries
`creatorMemo`: `Fr32be(a) ‖ u8(passed)` (33 B) sealed with AES-256-GCM-SIV under the creator memo key of ZAP-0053 (zero
nonce, one key per leaf, deterministic; the plaintext is fixed by the leaf, so a rebuild repeats the same bytes; Codex
L3L4 D-13; AAD `chainUid ‖ token(20) ‖ Fr32be(leaf)`), 49 B, so the label's depositor reopens its line after
a reinstall (spec review A-7). `ZetherPoolDelivery {uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo;}` (the third
member renamed 2026-12-06 from `sealed`, a reserved word of Solidity; one name with the PQZ design's PQP-0081, in the
struct, the ABI, the node's JSON and the vectors; no Zether typehash names it, and `deliveryHash` is over
`abi.encode`, which carries no member name).
**One empty form and one hash** (Codex ALL-14), for every entry that carries a delivery (ZAP-0015, ZAP-0017, ZAP-0019,
ZAP-0061): empty is `kemScheme = 0` with `kemCt`, `sealedNote` and `creatorMemo` all empty, and its `deliveryHash` is
`bytes32(0)`; a populated record has `kemScheme == 1`, `|kemCt| = 1,600`, `|sealedNote| = 93`, and `|creatorMemo|` 49 under
`CREATOR`, 0 under `LINEAGE`, and `deliveryHash = keccak256(abi.encode(delivery))`; anything else (`kemScheme` 0 with a
non-empty field included) is `DeliveryMalformed`. Vectors pin the empty and a populated digest for the hidden deposit,
the public deposit and both withdraws. The contract checks lengths only; the record never names the recipient. No view
tag (spec review F-8): a tag from the combined secret saves no decapsulation, only one AEAD that already rejects. The
recipient stays unnamed only if the KEM is key-indistinguishable (ANO-CCA): ML-KEM with implicit rejection is believed
so, an assumption of this rule. Self-deposits and own change notes need none (ZAP-0053).

## 19. Families other than EVM (PLANNED)

<a id="ZAP-0072"></a>**ZAP-0072 — One rule on every chain, each family in its own round.** The property, its entries and its
rules are the same on every family; none is split by chain or family. Classical Zether runs on every chain with the
curve's precompiles or host functions ([CTR-ZTH-0052](../../contracts/zether.md#CTR-ZTH-0052)); per family
([chain-support](../../networks/chain-support.md) §3, the Zether column):

| Family | Status | Reason |
|---|---|---|
| Soroban | PLANNED with classical Zether's `zether-soroban` round (chain-support row 21: `P`) | that round ports Zether first; it then states this design's verifiers on Soroban's BLS12-381 host functions, its state budget and fee rows |
| Solana | PLANNED | no classical Zether kind yet, the family not surveyed (row 20: `M family round`); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |
| NEAR | PLANNED | no classical Zether kind yet, the family not surveyed (row 16); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |
| Algorand | PLANNED | no classical Zether kind yet, the family not surveyed (row 17); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |
| Move (Aptos, Sui) | PLANNED | no classical Zether kind yet, the family not surveyed (rows 19, 22); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |
| TON | PLANNED | no classical Zether kind yet, the family not surveyed (row 23); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |
| Cosmos | PLANNED | no classical Zether kind yet, the family not surveyed (row 18); target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) |

On a non-EVM family a missing host function runs in software where the family can
([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); on EVM there is no software path for this design (ruling 12, ZAP-0080); a limit
a family cannot fit goes to the owner with numbers.
