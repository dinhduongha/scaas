# PQZ anonymity: L2, the contract layer

**Status:** the EVM contracts are BUILT on branch `pqz-pool-l2` (the [L2 plan](../plans/2026-12-05-pqz-anonymity-l2.md);
where each rule is built and tested: [pq-zero-knowledge.md §9.9](../../contracts/pq-zero-knowledge.md#pqz-pool)); SPECIFIED:
the runs on a chain with the precompile that the plan still owes, the rows of the layers above, and PLANNED the other
families (PQP-0108). Every relation, hash and statement it uses is **UNAUDITED**, built or not. Layer L2 of the PQZ
anonymity design (owner 2026-12-01: one file per layer); the overview,
[2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings (§1), the scope (§2), security, privacy,
vectors, flows, controller calls (§17) and open questions (§18). Rule ids and section numbers are the design's,
unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-0022's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores → L6 CLI and bindings → L7 clients; the node
a side service.

- **Consumes (the layers below):** L1 ([verify](2026-11-30-pqz-anonymity-verify.md)): on a `PRECOMPILE` token the
  precompile's ops 8–12, 14 and 15, ids, opTags and lengths (PQP-0050, PQP-0051, PQP-0053) and its Merkle hash op 13
  ([PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054)), on an `OFFCHAIN` token a verifier UA's verdict
  (PQP-0060); L0 ([core](2026-11-30-pqz-anonymity-core.md)): the hash and the note (§5) with the generator's Solidity
  outputs (PQP-0010, PQP-0011), each statement's layout (§7); the PQZ token and op 1
  ([CTR-PQZ-0007](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0007), CTR-PQZ-0021, CTR-PQZ-0029, CTR-PQZ-0040), the registry's
  `requireAuthorized` and scoped key records ([CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023), CTR-UA-0042, CTR-UA-0043),
  the GovernanceRouter (CTR-GOV-0028) and its op `mtxPqzPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), which
  must land before or with this layer (owner 2026-12-01: in the contract release before the pre-freeze tag, with the next
  testnet reset, a new router address, since the factory takes its router once); the vectors of §15 (PQP-0119).
- **Offers (the layers above):** the entries of §6 with named parameters, checks in order and named errors; their
  typed structs and pinned typehashes (PQP-0109); the direct entry `poolExclude` the router op of PQP-0110 forwards to;
  the statement views of PQP-0061; the views, ordered pages and events of PQP-0042; the payment KEM record space (PQP-0080)
  and the delivery record (PQP-0081); the gas figures of §10.
- **Build when:** L1 is merged with its price calibration (L1's exit gate, PQP-0053, so the form constant of PQP-0003 is
  known at the first build) and the router op of CTR-GOV-0034 is merged or lands with this layer; the proof-carrying
  tests run from the start (owner 2026-12-01, build order (b)).

## 3. The token property and its creation options (BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0001"></a>**PQP-0001 — The property.** `ConfidentialConfig` gains one field `PqzPoolConfig pqzPool`, valid on kinds
4 `NORMAL_PQZ`, 5 `WRAPPED_PQZ`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`; a non-empty value on any other
kind reverts `ConfigFieldForOtherKind`. Read at `initialize`, resolved once (below), stored, immutable: a different pool
is a different token. **The pool field has three states** (owner 2026-12-04,
[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md); it was a `bool enabled`, off by default): `mode` 0 `DEFAULT`, the
all-zero config, **on where the token is eligible** (PQP-0002) with this spec's defaults, off where it is not, with no
revert for what the chain cannot verify; 1 `CUSTOM`, on with the creator's own fields, refused where it cannot run; 2 `OFF`, no pool. On the plain kinds
4 / 5 `DEFAULT` is on when eligible; on the regulated kinds 12 / 13 the pool stays opt-in: `DEFAULT` resolves to off
there and only `CUSTOM` turns it on. The resolved answer is the view `poolOn()` (PQP-0042), fixed for the token's life; a
token created by a release that predates the pool release has no such field and never gets a pool. **Each design
reads its own field only** (public-wraps review round 1): on a PQZ kind the all-zero `zetherPool` is "empty", the other
design's field, and the all-zero `pqzPool` is `DEFAULT`; "off" is written as `pqzPool.mode = 2`, and a `mode = 2` in
`zetherPool` on a PQZ kind is a non-empty field of the other kind, `ConfigFieldForOtherKind`. **`OFF` is accepted
wherever the kind's own field exists** (public-wraps review round 2): on a release that carries `pqzPool` without
building the PQZ pool, `DEFAULT` and `OFF` are both accepted and resolve to off, and only `CUSTOM` is refused
(`ConfigFieldForOtherKind`; public-wraps review round 3); "must be
empty" below is about the other design's kinds.
**The error's number** (clarification 2026-12-06, from the L2 plan): `ConfigFieldForOtherKind(uint8 field)` numbers the groups of `TokenConfig`
(`IFactoryToken`: 4 is `conf`), and both pool fields are inside `conf`, so every case of this rule is
`ConfigFieldForOtherKind(4)`: `pqzPool` non-empty on another kind, `mode = 2` in `zetherPool` on a PQZ kind, and
`CUSTOM` on a release that does not build the pool.
**Field order** (review X-4): the two anonymity designs' fields are appended after `pqzOpening`, `pqzPool` then
`zetherPool` (the Zether design's ZAP-0001), both present from the first release that carries either; the field of a design
that release does not build must be empty (`ConfigFieldForOtherKind`). The struct's rows move once, with that release:
the node's `typed.rs` STRUCTS row, `ua-rs`'s create-token `initArgs` builder, the SDK's create-token builder and the
create-token vectors.

```solidity
struct PqzPoolConfig {
    uint8 mode;               // 0 DEFAULT (on if eligible, the defaults below; every other field zero / empty),
                              // 1 CUSTOM (on, the fields below), 2 OFF (no pool; every other field zero / empty)
    uint8 hashMatrix;         // 0 CAUCHY_MDS (default, R_F = 10), 1 POSEIDON2 (R_F = 14) (PQP-0010)
    uint8 hashKind;           // 0 ALGEBRAIC (the only value accepted today); 1 SIS reserved (PQP-0012)
    uint8 ragequitMode;       // 0 LINEAGE (default), 1 CREATOR (PQP-0032)
    uint8 associationMode;    // 0 ALL (default), 1 CHAIN_DERIVED, 2 NAMED_ASP (PQP-0071)
    bytes32 aspUA;            // NAMED_ASP only, else 0
    bool auditorLink;         // false by default (PQP-0036)
    uint64[] denominations;   // public deposits (PQP-0024); empty = off, the default
    uint64 maxFee;            // the largest relayer fee of a pool entry (PQP-0026); 0 = no bound; non-zero on 12 / 13
}
```

<a id="PQP-0002"></a>**PQP-0002 — Creation checks**, in order; each failure `PoolConfigInvalid(uint8 field)` with the field's
1-based position. **The mode first** (owner 2026-12-04, ARCH-POS-0038): `mode > 2` is `PoolConfigInvalid(1)`.
**`OFF` (2):** every other field zero or empty, else `PoolConfigInvalid` at the first non-zero one; that is the whole
check, and the token has no pool. **`DEFAULT` (0):** every other field zero or empty by the same rule; then the token
is **eligible** iff all of: its kind is 4 or 5; its `pqzVerifyMode` is `PRECOMPILE`; its set has a pool
(`PqzSet.HAS_POOL`, PQP-0051: false at `n2816-kmax65536` only; the flag is read, never the set's name); the release
publishes the pool verifier set (the set's pool ids of PQP-0051 in its `PqzSet`, which every release from the pool
release on carries); and the precompile's pool self-test (op 15, PQP-0051) answers `PqzSet.POOL_SELFTEST` on this chain.
An eligible token gets the pool with the all-zero fields, which are this spec's defaults (`hashMatrix` 0 Cauchy,
`hashKind` 0, `ragequitMode` `LINEAGE`, `associationMode` `ALL`, no ASP, no auditor link, no denominations, `maxFee`
0), and the form of PQP-0003 those give; it builds that pool as `CUSTOM` would, so PQP-0005's `PoolSinkKeyMismatch()` still
reverts on an env whose sink pointer is missing or wrong (a broken environment fails closed). A token that is not
eligible gets no pool: `DEFAULT` resolves to off and **adds no revert of its own**, on every chain alike. The
ineligible cases: an `OFFCHAIN` token; kinds 12 / 13; a set without a pool; a release without the pool ids; and a chain
whose precompile passes op 6 and answers op 15 with another word, e.g. `…00` because the schedule in force has no pool
rows yet. (A `PRECOMPILE` token on a chain without the precompile is not among them: it reverts `SelfTestFailed`
whatever the pool field says.) Where `HAS_POOL` is false or the token is `OFFCHAIN`, no op 15 call is made. **The last
case is silent:** every `DEFAULT` token created between the pool release's publication and the pool schedule's
activation has no pool for ever, with no error. The publish order of the pool release keeps that case out; it is
stated once, by the release's env and the chain's precompile, in
[PWR-0016](2026-12-04-public-wraps.md#PWR-0016) of the public-wraps spec (owner rulings 2026-12-14; before them the
review of 2026-12-13, S-7, and its re-reviews R-2 and R2-4). Its tests are the plan's Task 27.
**The probe's answer is the chain's, never the sender's gas** (public-wraps review round 1,
[PWR-0002](2026-12-04-public-wraps.md#PWR-0002)). Before this rule a failed self-test reverted the creation; under `DEFAULT`
it would be a creation with the pool off for the token's life, chosen by whoever sets the gas limit (the relayer of a
signed `mtxCreateToken`, a gas estimator converging on the cheaper pool-off path). So the op 15 call decides only by a
32-byte answer, **in `DEFAULT` and in `CUSTOM` alike** (review round 2): `POOL_SELFTEST` is on; any other word is off
under `DEFAULT` and `PoolUnsupportedOnThisChain()` under `CUSTOM`. A call that fails, or returns anything but one
word, is out of gas and reverts `ProbeGasLow(uint256 gasLeft)` (the factory's error, one selector) in both modes, never
"off" and never "unsupported" (the price is the chain's schedule, so the token names no figure). This rests on the
precompile: ours answers an input it has no row for with 32 zero bytes and, for an input within `MAX_INPUT` as op 15's 5
bytes are, fails only when out of gas; a release for
another precompile keeps that form ([PWR-0019](2026-12-04-public-wraps.md#PWR-0019)). The tests run on a stand-in etched
at the precompile's address that burns the schedule's price (a `vm.mockCall` cannot run out of gas). Test: over every gas limit, a `DEFAULT` creation on an eligible chain reverts or gives `poolOn() = true`,
directly and relayed; mutant: a failed call read as "off". **Cost** (the same review): every `PRECOMPILE` kind 4 / 5
creation that leaves the field alone pays one op 15 call, `poolSelftestGas` where the schedule has the pool rows and
the smallest row's price where it has not; the kind 4 / 5 creation gas pins move with the pool release, old → new.
**An auditor on the token does not change the
resolution** (owner 2026-12-04): with `auditorMode ≠ NONE`, `DEFAULT` still turns the pool on, with the auditor link
off (PQP-0036's default). The auditor then has a blind spot: it cannot link a pool deposit to the withdrawal that spends
it, so value that passes through the pool leaves its view. A creator who wants no blind spot chooses `CUSTOM` and sets
`auditorLink`, or `OFF`; a wallet that creates a token with an auditor shows this before the creator signs
([public-wraps spec](2026-12-04-public-wraps.md) §3). **`CUSTOM` (1), the creator's own
fields**, with the refusals this rule had for `enabled = true`: `hashMatrix > 1`; `hashKind ≠ 0`; `ragequitMode > 1`;
`associationMode > 2`; `CHAIN_DERIVED` on kinds 4 / 5 (no freeze to admit or exclude by); `CHAIN_DERIVED` with
`ragequitMode = LINEAGE` (reported as field 4; owner 2026-12-01, review A-2: the label's depositor always has an exit;
kinds 12 / 13 take any association mode, ruling 9 as changed 2026-12-01); `aspUA` set without `NAMED_ASP`, or `NAMED_ASP` with `aspUA` zero or not a registered
UA (`isRegistered`; its PQZ key in the token's scope is checked when it posts, PQP-0038; owner 2026-12-16); `auditorLink` on a token whose `auditorMode` is `NONE`; `denominations` longer than 8, not strictly
increasing, a zero entry, or an entry above `maxShielded`; `maxFee` zero on kinds 12 / 13 (review A-8). Then the set: a token at `n2816-kmax65536` (no PQZH, `x^3` no
permutation of its field) reverts `PoolUnsupportedSet()`. Then the chain (PQP-0051, PQP-0060): a `PRECOMPILE` token whose
precompile's pool self-test (op 15, PQP-0051) answers another word than `POOL_SELFTEST` reverts
`PoolUnsupportedOnThisChain()`, and one whose call fails or returns no word reverts `ProbeGasLow` (above); a
`CHAIN_DERIVED` token with `hashMatrix = 0` where `poolAssocStep()` is 2 (PQP-0003) reverts `PoolConfigInvalid(2)` (owner
2026-11-30: such a token takes the Poseidon2-matrix variant). An `OFFCHAIN` token takes the pool under `CUSTOM` only
(PQP-0060). Creation vectors: `DEFAULT` on kinds 4 / 5 eligible (pool on, the default form) and on each ineligible case
above (accepted, `poolOn()` false), among them "op 6 passes, op 15 answers `…00`"; `DEFAULT` on a chain without the
precompile (`SelfTestFailed`, the token's own refusal); `DEFAULT` with a wrong sink pointer (`PoolSinkKeyMismatch`);
`DEFAULT` and `CUSTOM` with the op 15 call starved (`ProbeGasLow`); `DEFAULT` on kinds 12 / 13 (accepted, off); `OFF`
on the four kinds; `OFF` on a release that does not build the PQZ pool (accepted, off); `OFF` written in `zetherPool` on a PQZ kind (`ConfigFieldForOtherKind`); `DEFAULT` or `OFF` with one non-zero
field refused; `mode = 3` refused; every `CUSTOM` refusal above. Mutants: the set condition dropped, the `OFFCHAIN`
condition dropped, op 15's answer not compared with `POOL_SELFTEST`.
**One read decides the set and the release** (clarification 2026-12-06, from the L2 plan). `gen_set.py` writes the pool constants together
(PQP-0051): at a set with a pool `HAS_POOL` is true and both pool ids are non-zero; at a set without one `HAS_POOL` is
false and they are zero. So in a release that builds the pool, "the release publishes the pool verifier set" cannot be
false where `HAS_POOL` is true: the token reads `HAS_POOL` alone and does not compare the two ids. "A release without
the pool ids" is PQP-0001's release that carries the field without building the PQZ pool; it has no pool code and answers
`DEFAULT` and `OFF` with off and `CUSTOM` with `ConfigFieldForOtherKind(4)`.
**The field numbers of `PoolConfigInvalid`** (clarification 2026-12-06, from the L2 plan): 1 `mode`, 2 `hashMatrix`, 3 `hashKind`,
4 `ragequitMode`, 5 `associationMode`, 6 `aspUA`, 7 `auditorLink`, 8 `denominations`, 9 `maxFee`. A refusal reports the
field it reads: `CHAIN_DERIVED` on kinds 4 / 5 is 5, each `aspUA` case 6, `auditorLink` with `auditorMode = NONE` 7,
each `denominations` case 8, `maxFee` zero on kinds 12 / 13 9. The two stated exceptions stay: `CHAIN_DERIVED` with
`LINEAGE` is 4, and `CHAIN_DERIVED` with the Cauchy matrix where `poolAssocStep()` is 2 is 2. The order of the list is
the order of the checks, pinned by two-fault rows: `CHAIN_DERIVED` with `LINEAGE` on kind 4 reports 5, the earlier
check. `OFF` and `DEFAULT` report "the first non-zero one" by the same numbers.

<a id="PQP-0003"></a>**PQP-0003 — Fixed at `initialize`:** the pool constant `π` (PQP-0006), the sink key's shared pointer, checked against the expansion (PQP-0005), the
pool's proof-system id `poolPsid` (the set's id for `hashMatrix`, PQP-0051), the empty-tree root pushed into the root
window, under `CHAIN_DERIVED` the empty association root pushed into its window, and the **hidden withdraw's form**
`poolWithdrawForm()` (1 merged, 2 two-step; review A-1, F-5, E-3; Codex ALL-22): merged only when `associationMode =
ALL`, `auditorLink` is off, `hashMatrix = 0` (Cauchy), the token is `PRECOMPILE` and the set is `n2304-kmax4096` or
`n2048-kmax1024`, on every kind alike (kinds 12 / 13 included: the listed conditions alone decide, review R2-A-4); two-step otherwise (every association mode, the link, the Poseidon2 matrix,
every `OFFCHAIN` token, `n2560-kmax16384`). The figures here carry PQP-0011's key chain (§10's byte table; owner
2026-12-02). The merged circuit with an association path is ≈ 17.0 M at the design set,
over 2^24, and ≈ 16.3 M at `n2048-kmax1024`, under the ≈ 1 M headroom rule; with the Poseidon2 matrix its proof is
7,184–9,376 B larger (+0.46 to +0.60 M at the floor [computed from L1, `runs/2026-11-30-fix-measure.txt`]), so its
worst `CREATOR` row is ≈ 16.71–16.75 M (≈ 0.03–0.07 M under; ≈ 16.65 M before the chain), a form that is two-step
already; an `OFFCHAIN` verdict adds ≈ 0.21 M per `mldsa65` signature and a
`msig` verifier's quorum signs with several, changeable after creation by `pqzSetVerifier`, so the worst `OFFCHAIN` row
(≈ 16.9–17.0 M) is over [estimate, §10] (controller call 27). The SDK reads the view; the entry of the other form reverts
`PoolWithdrawForm(uint8 form)`. Under `CHAIN_DERIVED`, **where the association
leaf is inserted**, `poolAssocStep()` (owner 2026-11-30, §18 Q5): 1, at step 1, where step 1 fits 2^24, i.e. where the
chain has the ML-DSA precompile (read at `initialize` from the registry's verification path for ML-DSA, CTR-UA-0023: the
precompile, or the Solidity verifier); 2, at step 2, otherwise, with `hashMatrix = 1` required (PQP-0002). Either way the
hidden deposit stays two transactions and the association index is `depositNo`. The calibration (PQP-0053) is L1's exit
gate, before this layer is built (review R2-A-6). Before the three changes below, the merged form's figure at the
design set was `floor-bound` (PQP-0053): its calldata floor at `max_proof_len` (15,967,128 `U0`, 16,014,232 `U1`) was
above 2^24 − 1,000,000, and its figure the floor-binding price `48·calldata − execution`, 6,318,604 (`U0`) and
6,353,932 (`U1`) [computed, PQP-0053; historical; ≈ 6.2 M before, at the spike's measured proof length]. The check now
runs per shape (PQP-0053, the paragraph below): a calibrated price at or under each merged shape's figure keeps the
merged form (`POOL_MERGED_WITHDRAW` true); a price above a `floor-bound` shape's figure is a hard limit, not a ceiling
to raise: it goes to the owner with its numbers (ARCH-POS-0018), and the set's `POOL_MERGED_WITHDRAW` keeps its value
until the owner rules (ARCH-POS-0031, layout L3). The headroom the merged form keeps at the design set is an open owner
question (the overview's §18 Q7).
**How the form's set list is read** (clarification 2026-12-06, from the L2 plan): a generated constant of `PqzSet`, `bool
POOL_MERGED_WITHDRAW`, written by `gen_set.py` from the set's `set.toml` beside the pool constants of PQP-0051 (true at
`n2304-kmax4096` and `n2048-kmax1024`, false at the other sets). The token reads the flag, never the set's name, as
for `HAS_POOL` (PQP-0002). It is added in L0's `gen_set.py` change, which moves `SET_DIGEST` already (PQP-0051), so it
needs no gate of its own. **It is a contract-only constant** (review of the L2 plan, A-7): written into `PqzSet.sol`
alone, so inside `SET_DIGEST` (which hashes every constant of that file), and **outside the id-digest rows** of
PQP-0051 (`id-digests.json`'s preimages) and outside the Rust and C# outputs: it is a policy bit of the contract, no
parameter of a proof system. A set the calibration removes from the list is that set's `set.toml` value, the owner's
change with the calibration (PQP-0053), made before the first build of this layer; that flip, coming after L0 and L1
are gated, needs `gen_set.py --all --check` and the forge matrix, and neither a version bump of an id nor the pqz
gate.
**The read behind `poolAssocStep()`** (clarification 2026-12-06, from the L2 plan): `registry.verifierOf(mldsa65)` (kind `0x0131`, the
default holder kind of CTR-PQZ-0012), then that verifier's `PRECOMPILE()` (the getter CTR-UA-0023's verifiers carry). **The
answer is 1 iff `verifierOf` returns a non-zero address and the `PRECOMPILE()` call to it succeeds and returns exactly
one word that is non-zero; every other outcome is 2** (the form that always fits): no verifier, a verifier without the
getter, a failed call, an answer of another length, the zero word. The registry's own helper `UAStore.noPrecompile`
is not this read and is not reused for it: it is true only for a successful zero word, so it reads every non-answer
as "precompile present" (corrected 2026-12-06, review of the L2 plan, A-6). One precompile serves every ML-DSA kind of
a chain, so one kind is read. On a token that is not `CHAIN_DERIVED` nothing is read and `poolAssocStep()`
answers 0: it has no association insert.

**Re-evaluated with the Merkle hash op, lazy frontier writes and the packed wire form** (owner 2026-12-07, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-07). **The
conditions above do not change; the two-step form stays the fallback form.** The arithmetic is §10's and the rows are
§10.1's; every figure is an [estimate]: the calldata is `pool-ceilings.json`'s at `max_proof_len`, the insert is the
insert spike's, the verify times are the ring spike's p99 after its port and the path factoring (not calibrated
prices; the price rule of PQP-0053 is unchanged until the calibration). The figures above this paragraph, the
floor-binding prices included, are the ones before these three changes. Per form, its dearest row, at the calldata
floor, which binds every one of them. A `PRECOMPILE` token has no openings (its creation refuses `pqzOpening`,
[CTR-PQZ-0037](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)) and an empty verdict, so its dearest row is the
`CREATOR` withdraw with the auditor copy and a pass delivery:

| Form | On the spike's 548 B of fields | With the counted ABI, basic | With a `CREATOR` pass delivery | Result |
|---|---|---|---|---|
| Cauchy, `ALL`, no link, `PRECOMPILE`, `n2304-kmax4096` (merged today) | 15,678,360 | 15,772,568 | 15,891,352 | fits 2^24: **merged**, as before |
| the same at `n2048-kmax1024` | 14,799,768 | 14,893,976 | 15,012,760 | fits: **merged**, as before |
| Poseidon2 matrix, `n2304-kmax4096` | 16,231,320 | 16,325,528 | 16,444,312 | fits by 545,896 … 332,904: **two-step** until measured (below) |
| Poseidon2 matrix, `n2048-kmax1024` | 15,356,824 | 15,451,032 | 15,569,816 | the floor fits; no price is calibrated: **two-step** until the calibration |
| an association mode | — | — | — | no merged relation carries an association path (below): **two-step**, not a gas question |
| the auditor link | — | — | — | no merged relation carries the link, and its payout waits for the link transaction (PQP-0036): **two-step**, not a gas question |
| `OFFCHAIN`, Cauchy, `n2304-kmax4096` (a filled verdict; openings possible) | — | — | 16,778,136 (with both openings and a versioned flat `msig` verdict of three `mldsa65` members) | 920 over in this case, and the quorum can be raised after creation, so no bound holds: **two-step** |
| `n2560-kmax16384` (Cauchy) | 18,049,944 … 18,213,784 | 18,144,152 … 18,307,992 | hypothetical, `C1` only (`LINEAGE` refuses a delivery): 18,418,584 (`U0`) … 18,426,776 (`U1`) | the floor alone is over 2^24: **two-step** |

- **The Cauchy merged form.** With the Solidity insert the same row at the ring spike's verify time (24.6 ms, 9.18 M
  at 0.373 M per ms) is 18,836,100, over 2^24; the op's `APPEND` mode takes ≈ 5.30 M of regular gas off its standard
  side (5,545,534 → at most 247,148 in the spike harness, with its packing and no stored leaf, plus the op's price),
  which then sits ≈ 2 M under the floor. So the form fits at
  the spike's verify time. Its price check now runs per shape (PQP-0053): on the `CREATOR` `U1` key the scheduled price
  is bounded by 11,360,790 for the basic shape (`7825-margin`) and 11,445,230 for the pass delivery (`floor-bound`),
  after the proof call's length charge of 26,886 and each less the wire codec's gas, not measured [computed, at the
  spike's `APPEND` figure; the former 6,353,932 is historical]. The pool verify-timing record
  (`pqz-core/nethermind/runs/2026-12-07-pool-verify-timing.txt`, `19e25e615`) has two p99 values for this row,
  28.27 ms and 35.55 ms, 10,544,710 and 13,260,150 at 373,000 gas per ms, neither a calibrated price; the second is
  above both figures. The calibration decides (PQP-0053), and `POOL_MERGED_WITHDRAW` keeps its value until then; the
  headroom the form keeps is the owner's open question (the overview's §18 Q7).
- **The Poseidon2 matrix** stays a creation option (`hashMatrix = 1`), served by the Merkle hash op as the Cauchy matrix
  is. Its merged form fits 2^24 on these estimates, by 332,904 gas in the dearest case. That depends on numbers not
  measured, so the form stays two-step. What decides it: (1) the encoded bytes of this layer's built ABI at
  `max_proof_len` for the `CREATOR`, `U1` row with a pass delivery, which must be at most 261,909 B (counted from the
  structs of §6: 256,708 B); (2) the calibrated op 10 price under the Poseidon2 id, which must be at most the price up
  to which the entry stays at its floor (≈ 11.8 M less the codec; the spike's 28.1 ms is 10.48 M); (3) the wire
  codec's gas (PQP-0027), by PQP-0053's bound until this layer measures it. At `n2048-kmax1024` (2) and (3) are open, the
  price against that row's `7825-margin` ceiling (PQP-0053).
- **On the software path** (no Merkle hash op: an `OFFCHAIN` token, PQP-0007) the lazy Solidity insert is at most 4,893,409
  (Cauchy) and 3,336,385 (Poseidon2) of regular gas, against 5,545,534 and 3,988,498 before.

- **The association form and the op's `PATH` mode** (owner 2026-12-07). `PATH` does nothing for a withdraw: the
  association path is proven inside the circuit, the root is read from the window, and a withdraw writes no
  association node. No merged relation with an association path exists, so it has no ABI and no proof length to
  price. The owner chose two steps for this form.
- **What `PATH` does move: the association tree's writes** [estimate, §10.1]. The stored-node write of
  `poolAssocStep() = 2` falls from ≈ 4.4 M to ≈ 1.5 M, so step 2 there becomes floor-bound at ≈ 13.4 M (≈ 15.4 M
  before, the leaf's `H_6` and `H_5` counted); the exclusion falls from ≈ 9.2 M to ≈ 0.55 M where `poolAssocStep() = 1` (Cauchy, the leaf's
  `H_6` and `H_5` counted) and from ≈ 4.4 M to ≈ 1.5 M where 2. Two conditions rest on the Solidity cost of those writes and **stay as they are until measured**:
  `poolAssocStep() = 2` requiring `hashMatrix = 1` (PQP-0002: with `PATH` a Cauchy step 2 there is ≈ 8.90 M on its
  standard side, the leaf's two permutations counted once each, under its floor of ≈ 13.3 M), and `poolAssocStep()` itself (with `APPEND` a step 1 carrying the
  association insert without the ML-DSA precompile is ≈ 15.51 M with ML-DSA-65, Cauchy, the leaf
  `H_5(H_6(π; n))` counted, §10.1). What decides both: the EVM side of
  the stored-node write (64 slot reads and 66 slot writes around one `PATH` call, estimated at ≈ 1.4 M and never
  measured apart from the hash) and of step 1 with the association `APPEND`, in this layer's build, and the
  calibrated prices.

A change of any condition is a later ruling on those measurements (§10.1, open items); `POOL_MERGED_WITHDRAW` keeps
its values.

## 4. State (BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0004"></a>**PQP-0004 — Namespace and code.** Pool state lives in the token, in its own ERC-7201 namespace
`scaas.pqz.pool` (pinned in `test/v2/layout/`), beside `scaas.pqz`. Nothing of it is a UA record. The pool bodies and the
hash live in linked external libraries, the state in the token (owner, §18 Q4); each library is a `LinkClosure` release
pin.
**Hash libraries per kind** (clarification 2026-12-06, from the L2 plan): a build is one set and `hashMatrix` is a creation option
(PQP-0001), so each pool kind's link closure holds both hash libraries of its set, Cauchy and Poseidon2 (the overview's
§2: two hash libraries per set); a token calls the one its `hashMatrix` names. Both are deployed once per set and
shared by the four kinds: each closure has two hash pins, and no kind's runtime holds hash code.

<a id="PQP-0005"></a>**PQP-0005 — The sink.** `POOL_SINK = keccak256("scaas.pqz.pool.sink.v1")`, a reserved `bytes32` that no
UA id equals (no known preimage), used as `toUA` of a step-1 transfer. Its key `pk_pool` (`N` coefficients, `PqzCt.PK`
bytes) is **one per chain and parameter set** (owner 2026-12-01, review A-10: nothing needs a per-token key), expanded
from the public seed `keccak256(abi.encode("SCAAS-PQZ-POOL-SINK-V1", chainUid, keccak256(bytes(PqzSet.NAME))))` (the
set's own name, e.g. `n2304-kmax4096`; never `SET_DIGEST`, which moves with gas pins and self-test constants; owner
2026-12-01, review X-3): 8-byte big-endian words of `keccak256(seed ‖ be64(ctr))`, `ctr` from 0, each masked to the set's `LOG2Q`
bits and accepted below `q` (the spike's `expand`, PQP-0006's method), and stored once per chain and set by SSTORE2 by the release's deploy
script (PQP-0120), its pointer in the release's environment, read by every pool token of that set. **The slot** (clarification 2026-12-06, from the L2 plan): the pointer is the env dependency `deps[ENV_PQZ_POOL_SINK]`, index 1, after
`ENV_PQZ_VERIFIER` (index 0). The PQZ kinds' `validateEnv` accepts one dependency (a release that builds no pool, or
whose set has none) or two; the token's own check below is what refuses a missing or wrong pointer. The PQZ
kinds use two dependencies, under the cap; the cap's move to 5 is the Zether pool's (ZAP-0009, owner 2026-12-06). **The token checks
the pointer** (review R2-A-1, controller call 57): `initialize` expands the key from the seed with its own `chainUid`
and `PqzSet.NAME` and requires the pointer's code to be exactly `0x00 ‖ key` (SSTORE2's stored form), comparing the
pointer's whole code hash with `keccak256(0x00 ‖ key)` (review F-2, built `e748b0244`; the Fable review's F-2); a pointer
with no code or with any other byte, the leading one included, reverts `PoolSinkKeyMismatch()`, so no pool
token takes a key whose secret someone holds, whoever set the environment value (under 1 M regular gas, no state
[estimate, measured in the build]). Every other reader can recompute it too. A uniform MLWE key has a short secret with negligible probability, so nobody knows one. The
token's key read for `POOL_SINK` returns this pointer **only inside `mtxPoolDepositHidden`**; the registry is never
asked. **Reserved ids** (review A-13, E-9): every other entry that names a receiver or a fee recipient refuses
`POOL_SINK` (`PoolSinkReserved()`): op 1 and op 7 legs, `mtxShield`, the recipient of `mtxUnshield` and
`mtxUnshieldUnwrap` with their statement views (review 2026-12-18, B-3), every pool payout and every fee recipient; pool
payouts and fee recipients also refuse `SHIELD_POOL` and `UA_POOL` (the ledger's `ShieldPoolNotPayable` /
`UAPoolNotPayable`, which `prepareBurn` checks for `mtxUnshield` and the pool checks itself). A test per entry. Credits to
the sink are **sink records**, never pending slots:

| `sinkCredit[depositNo]` | Type | Role |
|---|---|---|
| `blob`, `uOff`, `vOff` | as a pending slot ([§7.1](../../contracts/pq-zero-knowledge.md#71-state-per-ua-token)) | where step 1's `u`, `v_t` sit in its op blob; the ciphertext stays in state ([CTR-PQZ-0007](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0007)) |
| `consumed` | bool | set by step 2, once |

No entry rolls, debits, decrypts or proves from the sink; the transfer into the sink does not move `totalShielded` (the
value stays shielded); step 1's own op-1 effects do (`shieldIn`, its fee; PQP-0009's ledger, Codex ALL-18).

<a id="PQP-0006"></a>**PQP-0006 — The pool constant.** `π` = six field words of `keccak256("SCAAS-POOL-DOM-V0" ‖ chainUid ‖
token(20) ‖ be64(ctr))` read as the spike's `hash::pool_dom` (8-byte words masked to `LOG2Q` bits, accepted below `q`),
derived once and stored (two slots). It is in the domain of every tagged hash of the pool except the key chain's `H_13`
and `C_14` and the address's `C_3`, whose domain is zero (the core spec's §5 table; PQP-0011). The untagged
tree compression `C(l, r)` takes no domain: the populated leaves it joins carry `π`, and the empty leaf `0^8` (PQP-0007)
is pool-independent (Codex R6, R7, R8 leads, controller calls 171, 190, 206). So a proof, a note or a nullifier of one pool is void in another.

<a id="PQP-0007"></a>**PQP-0007 — The note tree.** One append-only tree of depth 32 (PQP-0011's compression): `nextIndex` (an
insert at `2^32` reverts `TreeFull()`, in the reference code too: hash review CF-9), `frontier[32]`, every leaf in state
(`leaves[i]`, two slots: a wallet rebuilds a path from state alone), and a ring of the last 30 roots (`roots[30]`,
`rootCount`). **Capacity** (Codex ALL-9): `reservedLeaves` counts the
sink credits not yet consumed; step 1 reserves a slot (`nextIndex + reservedLeaves < 2^32`, else `TreeFull()`, before
the debit) and step 2 consumes it, so a funded step 1 always has its leaf; a public deposit and every withdraw with a
change need a free slot (`nextIndex + reservedLeaves < 2^32`). **The tree is full** when `nextIndex + reservedLeaves =
2^32`: then deposits and every withdraw (each inserts a change) revert `TreeFull()`, and ragequit, which inserts
nothing, stays open. A stated limit, not a mechanism: 2^32 inserts are ≈ 1.2 × 10^16 gas (≈ 74 years of full 60 M blocks at 12 s), unreachable in practice; the earlier
terminal spend is dropped with its circuit gadget, record bit, SDK rule and tests (owner 2026-12-01, the
contract-layer review's B-14). The empty subtrees `z_0 = 0^8`, `z_(h+1) = C(z_h, z_h)` are code constants; `root()` before the first insert
is `z_32`, written into the ring at creation (CF-2). A root is known when it is one of the last `min(rootCount, 30)`
pushed; every insert pushes one.

**The insert, and what the frontier holds** (owner 2026-12-07, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-07; measured in the research spike
`pqz-core/research/pool-insert-spike/RESULTS.md`, research code, UNAUDITED). An insert at index `n = nextIndex` reads
`frontier[i]` at every set bit `i` of `n` and no other frontier entry, computes 32 compressions, and writes **one
frontier entry: `frontier[t]` at the lowest zero bit `t` of `n`** (two slots; none at `n = 2^32 − 1`), then the root
into the ring, the leaf and the counters. It does not write the entries at the other zero bits of `n`: each of them is
written again, as the lowest zero bit of a later index, before any insert reads it. **So `frontier[i]` is current
only where bit `i` of `nextIndex` is set. An entry at a zero bit is unwritten or stale, and nothing may read it.**
That holds for every reader of the frontier: the insert itself, on both paths below; the exclusion on a frontier
association tree (PQP-0037); a test, a tool or a wallet that resumes a tree from the token's storage (the reference
tree resumes from the set-bit entries only). No view returns the frontier (PQP-0042): a wallet builds its paths from
`poolLeaves`. Level `t` (`0 ≤ t < 32`) is first used at `n = 2^t − 1`, so the inserts of a tree of `N` leaves
(`0 ≤ N ≤ 2^32`) have addressed `2·min(32, bit_length(N))` frontier slots, with `bit_length(0) = 0`, and
`2·popcount(N mod 2^32)` of them are current. Neither number says which slots are non-zero: an exclusion can clear
level 0's two (PQP-0037). State gas follows the zero-to-non-zero writes an insert actually makes (§10).

**Two paths, one storage.** A `PRECOMPILE` pool token computes the insert's hashes by the precompile's op 13 in its
`APPEND` mode ([PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054)): its `initialize` passed op 15, which covers the op and its prices. The op
computes hashes only; the token reads every input and writes all state. Every other pool token
(`OFFCHAIN`) computes it by the Solidity hash library (PQP-0004), the software path of
[ARCH-POS-0018](../../decisions/ARCH-POS-0018.md). The path follows from `pqzVerifyMode`, fixed at creation; an entry
never falls back from the op to the Solidity hash inside a call, so a sender's gas chooses nothing. Both paths follow
the rule above and leave **byte-identical storage** (every frontier slot, the root ring, the leaf, the counters).
Test: a differential run of both paths over an empty tree's first 1,000 inserts, a carry across `2^20` and the last
three indices, comparing every slot after each insert, at both matrices. **The op side of every such differential**
is the native op's answer, replayed: forge has no PQZ precompile, so the stand-in at the precompile's address matches
a call's whole input against a row of either source the overview's [PQP-0119](2026-11-30-pqz-anonymity.md#PQP-0119)
names for op 13 (`<set>/merkle-op.json` for the fixture-independent rows, among them PQP-0054's synthetic scenarios
of this layer; `entries.json` for the calls a scripted entry makes) and returns that row's status and bytes. It never
recomputes the hash in Solidity, which would compare the library with itself; an input found in neither source fails
the test, outside a negative the test configures (PQP-0119 holds the rule). The real token meets the
real op in the deploy e2e on the local Nethermind copy, in both modes, each root compared with a tree rebuilt from
the leaves.

**The token's own checks on the op path**, in order: `TreeFull()` before the call (the op takes a 32-bit index);
every lane of the leaf `< q` (`PoolNotCanonical()`, PQP-0008) before it is sent; the index and every node read from the
token's own storage, never from an argument; the call succeeds and returns exactly 128 bytes (64 at `n = 2^32 − 1`),
else `PoolMerkleHashFailed()`, which covers the precompile's refusal (its 32-byte zero word) and a call that ran out of
gas alike. The returned root and node are stored as returned. The op checks only the form of its input (PQP-0054), so
these checks are what binds the stored node to the tree: the node the token stores is the one computed from the
leaf it checked and the nodes it stored itself.

**Scope of `APPEND`.** The rule and the mode serve every frontier insert: the note tree (step 2, the public deposit,
every withdraw's and step A's change) and the association tree where `poolAssocStep() = 1` (PQP-0009). Mutants: the
node written at another zero bit; an entry at a zero bit read; the returned length not checked; the leaf's canonical
check dropped; `TreeFull()` checked after the call.

**The `PATH` mode and where each sibling comes from** (owner 2026-12-07; PQP-0054). The association tree's two other
updates hash one leaf's path, 32 compressions, by the op's `PATH` mode on a `PRECOMPILE` token and by the Solidity
library otherwise, with byte-identical storage and the same order of checks. The op cannot tell a tree's sibling
from any other digest, so **a sibling is never taken from a caller unchecked**:

| Use | Leaf and index | The 32 siblings | Calls | What the token writes |
|---|---|---|---|---|
| the stored-node association write (`poolAssocStep() = 2`: step 2, PQP-0021, and the public deposit, PQP-0024) | `H_5(label)` at `depositNo`, both from the deposit record | **read from the token's storage** by `nodeAt(h, i)` (PQP-0009: the stored node, or the constant `z_h` where unwritten); no argument carries one | one | the leaf and the 32 returned nodes as PQP-0009 keeps them, the root pushed |
| the exclusion where `poolAssocStep() = 2` (PQP-0037) | `0^8` at the record's `depositNo` | **read from storage** by `nodeAt`, as above; `path` must be empty | one | the level-0 node and the 32 returned nodes, the new root |
| the exclusion where `poolAssocStep() = 1` (PQP-0037; a frontier keeps no siblings) | first `H_5(label)`, then `0^8`, at the record's `depositNo` | **from the argument `path`, checked against a stored root:** the first call's last node must equal the current association root in storage (`PoolPathMismatch()`), before anything is written; the second call takes the same 32 digests from the same memory | two | the new root, the second call's last node, and the frontier repair of PQP-0037 |

In the third use the compression's collision resistance (the core's §5) is what binds the 32 siblings to the stored
root; the leaf of the first call is computed by the token from the record, never supplied. In every use the token
checks each digest canonical before the call (`PoolNotCanonical()`) and requires the call's success and exactly
2,048 bytes back (`PoolMerkleHashFailed()`). Tests: both paths (op and Solidity) leave the same slots after a
stored-node write into an empty subtree and into a written one, after two adjacent deposits completing out of
order, and after an exclusion in each `poolAssocStep()`; an exclusion with one sibling changed reverts
`PoolPathMismatch()` with nothing written; the frontier repair's tests are PQP-0037's. Mutants: the first call's root not
compared; the second call given other siblings than the first; a sibling taken from `path` where `poolAssocStep() = 2`;
a returned node written at the wrong level; the returned length not checked, one mutant per call position, the
second exclusion call's among them.

**`PoolMerkleHashFailed()`, both modes.** Negatives, each beside a successful operation as its control, with the
stand-in configured for one call at a time: at every reachable call position, a failed call, a successful 32-byte
zero word, and a successful result of another length, each substituted alone. The positions: an ordinary `APPEND`
(128 bytes expected), the terminal `APPEND` at `n = 2^32 − 1` (64), the single-call `PATH`, and each call of the
two-call exclusion while the other succeeds. Each reverts `PoolMerkleHashFailed()` with the tree, the record, the
epoch and the role use unchanged. Each length-check mutant above, the second exclusion call's included, fails its own
test.

<a id="PQP-0008"></a>**PQP-0008 — Digests.** A digest is 8 field words. On chain it is `struct PqzPoolDigest { uint256 w0;
uint256 w1; }`, `w0 = e0 << 192 | e1 << 128 | e2 << 64 | e3`, `w1` the same for `e4 … e7`: one canonical packing; a lane
`≥ q` reverts `PoolNotCanonical()` at every entry. In a statement a digest is 8 `be8` words. The nullifier set is keyed by
`keccak256(abi.encode(nf))`. A per-build **salt** (`bytes16`, fresh OS randomness per proof build, review F-1) enters a
statement as two field words `be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q`.

<a id="PQP-0009"></a>**PQP-0009 — Records.**

| Record | Key | Fields | Written by |
|---|---|---|---|
| deposit | `depositNo` (`depositCount`, from 0; `depositCount < 2^32`, else `PoolDepositsFull()`, so `n < q` at every set: hash review CF-8, review F-7) | `depositor bytes32`, `entryRef bytes32` (hidden), `salt bytes16`, `sendCounter uint64` and `keyVersion uint64` (hidden: the depositor's at step 1, for recovery, review A-18), `commitment PqzPoolDigest` (hidden: `c`, PQP-0020; public: the precommitment `p`, PQP-0024: a delivery's anchor, PQP-0081), `leafIndex uint32`, `source uint8` (1 hidden, 2 public), `status uint8` (1 in the sink, 2 in the tree), `denomination uint64` (public), `excluded bool` | step 1 / public deposit; step 2 sets `leafIndex`, `status` |
| deposits of a UA | `(depositor, i)` | `depositNo` | the same: `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, for recovery from state |
| nullifier | `keccak256(nf)` | `kind uint8` (1 withdraw, 2 ragequit, 3 step A), `changeIndex uint32`, `w uint64` (public, else 0), `fee uint64`, `salt bytes16`, `outBlob address` (a hidden payout's op blob, else 0), `auditorEpoch uint32` beside it in the same slot (the epoch of the auditor the blob's auditor copy is encrypted to, the one `entryAuditorEpoch[entryRef]` holds; 0 while `outBlob` is 0; no new slot, no state gas: a fresh auditor's state-only read of a merged hidden payout or a hidden ragequit finds the epoch in `poolSpends`, where two auditors may share a key version; review of 2026-12-13, S-5), `vMemo` (two field words, `CREATOR` only, PQP-0033); with the link, `recipient` and `feeRecipient` (paid by the link, PQP-0029) | withdraw, ragequit; two to four slots |
| step A | `keccak256(nf)` (two-step form only) | `cw`, `recipient`, `wMemo bytes8`, `feeB uint64`, `auditorEpoch uint32` (the auditor of the obligation, Codex ALL-14), `consumed` (the salt is the nullifier record's) | step A; step B consumes |
| completion log | position `completionCount` (from 0) | `completedDeposit[i]`, the `depositNo` of the `i`-th step 2 to land (`uint32`, packed 8 to a slot), so every reader learns in one append-only order which deposits completed, the association insert behind its cursor included (Codex R2-9; PQP-0092) | step 2 |
| spend log | position `spendCount` (from 0) | `spendKey[i]`, the full nullifier key `keccak256(abi.encode(nf))` (one slot), and `spendEvent[i]`, one byte per entry packed 32 to a slot (1 withdraw, 2 ragequit, 3 step A, 4 link landed, 5 step B landed), so a wallet follows its own spends in ordered pages and `poolSpends` reads each entry's records by its key (Codex ALL-7; RR-6: a 31-byte prefix does not name the mapping slot; PQP-0092) | every withdraw, ragequit, step A, link and step B |
| delivery | `deliveryCount` | `leafIndex uint32` (`2^32 − 1` while a hidden deposit is in the sink: then the deposit record's), `depositNo uint64` (the token's for a deposit; `2^64 − 1` for a withdraw's change), `pointer address` (SSTORE2 of the record, PQP-0081) | step 1, the public deposit, withdraws (no on-chain resend, PQP-0039) |
| association (`CHAIN_DERIVED`) | — | a second depth-32 tree of `H_5(label)` at index `depositNo`, `assocRoots[30]`, `assocEpoch`; where `poolAssocStep() = 1` a frontier (deposits land in `depositNo` order; PQP-0007's insert, the op's `APPEND` mode and the rule that only the entries at the set bits of the tree's next index are current), where 2 (its path hashed by the op's `PATH` mode with every sibling read from storage, PQP-0007) every node on an inserted leaf's path **level 0 (the leaf) included** (two slots each, keyed by level and index): one rule `nodeAt(h, i)` = the stored node, or the empty subtree `z_h` when unwritten, for inserts and exclusions alike (Codex ALL-11: two adjacent deposits completing out of order need the first one's leaf as the second's level-0 sibling), since step 2s land in any order; where 1 the leaves are derivable from the deposit records (inserted iff admitted and not excluded) | step 1 (1) or step 2 (2), public deposit, exclusion |
| association (`NAMED_ASP`) | — | `aspRoots[30]`, `aspSeq` | `mtxPoolPostAspRoot` |
| auditor link | `keccak256(nf)` | `linkCommit`, `feeL uint64`, `auditorEpoch uint32` (fixed at the withdraw / step A), `linked bool`, the link ciphertext's op blob pointer and the auditor's key version it is encrypted to (PQP-0036; Codex ALL-3, ALL-14: a state-only reader selects its key from the record) | a withdraw / step A with the link writes the commitment and the epoch; `mtxPoolLink` the rest |

**The delivery's leaf index** (clarification 2026-12-06, from the L2 plan). `2^32 − 1` in a delivery record is never read as a marker
on its own. A delivery with `depositNo ≠ 2^64 − 1` is a deposit's: its reader takes the leaf from the deposit record
(`status` 1: in the sink, no leaf yet; `status` 2: `leafIndex`). For a hidden deposit that is always so, since step 2
writes the deposit record and not the delivery record. A delivery with `depositNo = 2^64 − 1` is a withdraw's change,
and its `leafIndex` is the leaf, `2^32 − 1` included (the tree's last leaf, PQP-0007). No other marker is needed.

**The delivery log: its count, its order, the empty delivery** (owner 2026-12-14; contract surface, so fixed before
the release: a deployed token gains no view). (1) **The count.** `deliveryCount` is the number of records appended,
from 0, served by the view `poolDeliveryCount()` (`uint64`, PQP-0042). A record's index is the count before its
append; the log is append-only, and no entry rewrites or removes a record (step 2 writes the deposit record, never
the delivery record). A reader that holds every record below index `c` and reads `poolDeliveryCount() = c` at a
block has shown that the log holds nothing else at that block. (2) **The order.** Each entry that takes a
`PqzPoolDelivery` appends at most one record, in the transaction that lands it, so indexes follow the order in
which the entries land. Two orders hold inside the one log, and their records interleave by index as their
transactions land. *The deposits' records* (`depositNo ≠ 2^64 − 1`, step 1's and the public deposit's):
`depositNo` rises strictly with the index, since the same transaction takes `n = depositCount++`. *The records
that carry their leaf* (the public deposit's, and a withdraw's change, `depositNo = 2^64 − 1`): `leafIndex` rises
strictly with the index, since each names the leaf its own transaction inserts at the tree's next index
(PQP-0007); it is not contiguous, because a step 2's leaf and the leaf of an entry with an empty delivery take an
index and no record. So once a reader has seen a leaf-carrying record with `leafIndex > L`, no later record
delivers a leaf `≤ L` from a public deposit or a withdraw. *A hidden deposit's record is outside the leaf order:*
it holds `2^32 − 1` for ever and its leaf is the deposit record's, written by a step 2 that lands in any order; it
is found by its `depositNo`, in the first order. (3) **The empty delivery.** A delivery whose four fields are all
empty (PQP-0081's one empty form) appends no record on any entry: `deliveryCount` does not move, no SSTORE2
pointer is written and no `PoolDelivery` event is emitted. Vectors: an interleaved history (a step 1 with a
delivery, a public deposit with one and one without, a withdraw's pass, the step 2 of the first landing last)
read back by index; the count before and after each entry with the empty form.

**Accounting** (Codex ALL-18). Amounts are in shielded units; a public move is that amount `· shieldScale` public units
(`d`, `amount`, `fee`, `feeB`, `feeL`, a ragequit's `v`). `totalShielded` per transition: step 1 as op 1
(`+ shieldIn − fee`, op 1's beneficiary and verifier fees, CTR-PQZ-0007, CTR-PQZ-0036; the transfer into the sink itself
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

## 6. Entry points (BUILT on branch `pqz-pool-l2`, UNAUDITED; the runs on a chain with the precompile SPECIFIED)

Every entry is declared in the token's ABI (no fallback routing), `nonReentrant`, checks before effects, relayable by
anyone with a fee of 0 too, by the path PQP-0124's table gives each entry (step 1 as op 1,
[CTR-PQZ-0021](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0021); every other entry by a direct call; review X-3). No pool selector is batchable (`mtxBatch` / `uaBatch` refuse them,
`MtxNotBatchable`). Signed structs are typed EIP-712 in the token's own domain (`"SCaaS PqzToken"`, `"1"`, chain id,
token, salt `chainUid`), the token building each struct from the arguments and hashing every `bytes` itself; every
pool signature but step 1's goes through `registry.requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, auth)` (step 1's
`pqzAuth` is op 1's `PqzAuth` under op 1's own purpose; the folded `memoHash` is what marks it a deposit, review A-7) with `PURPOSE_PQZ_POOL =
keccak256("scaas.ua.purpose.pqz-pool.v1")`, and the signer must be a CTR-PQZ-0012 holder (`UAPqzHolder`). Typehashes are
pinned (`*TypehashIsPinned`). Every proof-carrying entry takes `PqzSignedVerdict pqzVerdict` last (empty on
`PRECOMPILE`, [CTR-PQZ-0029](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0029)).

**Common checks**, first, in order, on every pool entry whose struct carries the field (every entry below but the
exclusion, whose chain word and order are PQP-0037's, `freeze`'s; review X-1): the pool enabled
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
a recipient `≠ 0` (`PoolFeeRecipient()`), not a reserved id (PQP-0005), passing **the public payout's destination checks**
below; `fee`'s recipient is checked at the first spend, `feeL`'s at the link and `feeB`'s at step B (their structs
name them); on kinds 12 / 13 a fee recipient passes the fee-recipient hook (below) **at the payment**. A fee the spending
entry pays itself (the public withdraw and the merged withdraw without the link, step A's `fee` without the link): a
refusal reverts that entry before the spend. A deferred fee (the withdraw's or step A's `fee` and `feeL` the link pays,
`feeB` at step B): a fee recipient the hook **refuses by a decision** (`FeeRecipientFrozen`, `NotAllowed`, `Denied`,
`NotEligible`, read from the hook's checks without reverting; controller call 58, review R2-A-2) is paid nothing and
the fee goes to the payout's recipient, which receives the full value: added to a public payout's `amount`, or, beside
a hidden payout's credit, paid in public units to the recipient's account; nothing is burned and the paying entry lands
(owner 2026-12-01, review A-11; replaces controller call 42). Any other outcome of the hook is no decision
(`ComplianceRegistryUnavailable`, `ComplianceRegistryGasStarved`, any other revert): the paying entry reverts with it,
nothing consumed, so neither a registry outage nor a sender's chosen gas moves a fee. **A redirected fee follows the
payout's own path** (controller call 59, review R2-A-3): it is paid only after the payout's recipient passes
`_regReceiver` at the paying entry, at the link of a step A too (whose payout waits for step B); a refusal reverts
`PoolRecipientRefused(ua)` with nothing consumed, the fee and the payout held together as ruling 16's deferred payout.
Each redirect emits `PoolFeeRedirected(nf, from, to, amount)`: the refused fee recipient, the payout's recipient and
the fee, all public already (review R2-A-7). **Regulated checks** (kinds 12 / 13; review A-1): the token's own hooks, named so no list is skipped, since
`_poolMove` carries none: a payout recipient passes `_regReceiver` (the lists, CTR-AS-0031, then eligibility,
CTR-AS-0007), never a freeze check (a frozen recipient receives, CTR-AS-0005); a fee recipient passes `_regFeeTo` (its
freeze check, `FeeRecipientFrozen`, then the lists, then eligibility); a depositor passes PQP-0070's checks. One test per
entry with a `DENIED` account and a not-`ALLOWED` one. Pins: a linked public withdraw with
each of its two fee fields `fee`, `feeL`, and a linked step A with each of `fee`, `feeB`, `feeL`, at `maxFee` (lands)
and at `maxFee + 1` (`PoolFeeTooHigh()`, the nullifier unspent).
**Mode fields**: a non-zero `vMemo` or a non-empty
`delivery` on a `LINEAGE` withdraw reverts `PoolFieldForMode()`; under `CREATOR` `vMemo`'s lanes 2–7 are zero (only
lanes 0, 1 carry the memo; `PoolNotCanonical()`, Fable re-review R-7). **Public payout destination** (Codex ALL-6), on
every public payout and every fee recipient, at the entry that spends the nullifier (before the spend, so a payout
the link pays later cannot be committed to a destination it can never pay): a positive amount to zero reverts
`ZeroRecipient()` (as `prepareBurn`), `SHIELD_POOL` / `UA_POOL` / `POOL_SINK` revert as PQP-0005, and an address-form
recipient equal to the token reverts `TransferToSelf()` (as `_poolMove`, CTR-MTX-0018), and a derived one no generation
of the registry line holds, or whose kind does not sign, reverts `UANotRegistered(ua)` / `UAKindNotAccepted(ua, kind)`
([CTR-UA-0027](../../contracts/accounts.md#CTR-UA-0027), as every `mtx*` payee; review of the L2 build, F-1). **On a public withdraw with
the link, `recipient ≠ 0` whatever `amount`** (`ZeroRecipient()`, before the spend; review of 2026-12-13, S-1): the
link may redirect a refused fee recipient's `fee` or `feeL` to the payout's recipient (above), and a payment to zero
is `ERC20._update`'s burn (with lists and `KYC` off `_regReceiver(0)` passes), or, under `ALLOWLIST`, a link that
never lands (`setAllowed` refuses account zero). Tests, one per fee field (`fee`, `feeL`): a linked public withdraw
with `recipient = 0`, `amount = 0` and that fee positive reverts `ZeroRecipient()` with the nullifier unspent; the
same call with a non-zero recipient lands (the control); after that recipient's link redirects the fee,
`totalSupply()` is unchanged.

### 6.1 Hidden deposit, step 1: op 1 to the sink

<a id="PQP-0020"></a>**PQP-0020 — `mtxPoolDepositHidden(PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery
delivery, bytes proof, UASig pqzAuth, bytes accHint, PqzSignedVerdict pqzVerdict)`** and its `UAEnvelope` twin
`mtxPoolDepositHidden(UAEnvelope e, PqzTransferArgs t, PqzPoolDigest commitment, PqzPoolDelivery delivery, bytes proof,
UASig pqzAuth, bytes accHint, UASig auth, PqzSignedVerdict pqzVerdict)`, whose `auth` signs `UAPqzPoolDepositHidden`
(PQP-0109), as op 1's twin signs `UAPqzTransferSingle` (controller call 60, review R2-X-1): the
arguments of `mtxConfidentialTransferSingle` with `t.toUA` required to be `POOL_SINK` (else `PoolSinkRequired()`), plus
the hiding commitment `c = C_11(p, (β, 0^7); π)` of the new note (PQP-0011; owner 2026-11-30, review F-2) and an optional
delivery to the payee (PQP-0081; empty for a self-deposit). It runs **the token's own op-1 path and relation** (Codex
ALL-20), dispatched on the token's class before `memoHash` is folded: `R_TX` / `R_TX0` under `PQZL_ID`; on an opening
token `R_TXS` under `PQZL_SPLIT_ID` with its split randomness and `uFrom` (CTR-PQZ-0038, whose decoder refuses `R_TX`);
on a PQZH value token its PQZH op 1 — with `PqzAuth` carrying `proofHash` (gas-8037's release) over a statement whose `to` word is `POOL_SINK` and whose `pk_t` is
`pk_pool`; on an opening token `openingTo` is empty for the sink (it reads nothing) and `openingAuditor` as op 1,
present iff the leg carries `v_a` (**the absent opening's storage**, Codex RR-2: the blob keeps op 1's fixed layout
with its `O_t` slot `OPEN` zero bytes, and the openings' hash is `keccak256(0^OPEN ‖ [O_a])`, so op-1 readers' offsets
stay; op 1's writer, which requires a populated `openingTo`, takes this one exception for `toUA = POOL_SINK` inside
`mtxPoolDepositHidden` only; controller call 36) — with
one change to the statement: **its `memoHash` word** (header word 19, a hashed word: no circuit row reads it) is
`keccak256(abi.encode(m₁, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))`, with `m₁` the word op 1
would carry (CTR-PQZ-0023, -0034, -0040) and `POOL_DEPOSIT_TAG = keccak256("SCAAS-PQZ-POOL-DEPOSIT-V1")`. So the depositor's
`pqzAuth` (whose typed `PqzAuth` digest carries the header words verbatim) and the proof's transcript both bind the
commitment and the delivery, with no new statement word: each class's layout, `proofSystemId` and vectors stay;
the token, `pqz_kat.py`, the clients and the verifier compute the folded word (the statement view
`poolDepositHiddenStatement(t, commitment, delivery, binding)`, PQP-0061, `binding` the raw input op 1's
`transferSingleStatement(t, binding)` takes: zero for a direct call, the envelope's binding otherwise, which the view
folds itself, `PqzCore._bindMode`; verifier-service review R2-12). The op-1 checks the sink replaces (review A-13):
registration and `PqzhHolderKind` of the receiver, the receiver's key version, the receiver check on kinds
12 / 13 (the depositor's admission takes its place), the pending slot and its `Credited` event. Then, in order after
op 1's own checks:

1. `depositCount < 2^32` (`PoolDepositsFull()`); a free leaf slot, `nextIndex + reservedLeaves < 2^32` (`TreeFull()`,
   PQP-0007: the slot is reserved for step 2, Codex ALL-9); the delivery well formed (PQP-0081, `DeliveryMalformed()`).
2. On kinds 12 / 13: the depositor's admission (PQP-0070); a refusal `PoolNotAdmitted(ua)`.
3. Effects: the leg's credit becomes `sinkCredit[n]` (no pending slot), `reservedLeaves++`, `n = depositCount++` (so the label
   `H_6(π; n)` is fixed here, in state); the deposit record (`source = 1`, `status = 1`, `entryRef`, `salt = t.salt`,
   `sendCounter`, the depositor's key version, `commitment`), the per-UA list; the delivery record (`depositNo = n`,
   `leafIndex = 2^32 − 1`) if one is given; under `CHAIN_DERIVED` with `poolAssocStep() = 1` the association leaf
   `H_5(H_6(π; n))` inserted (its root pushed; §18 Q5). Event `PoolDepositPending(n, depositor, entryRef)`.

Everything op 1 stores (the op blob, the memo, the auditor copy) is stored as for any transfer, so the depositor's seed
recovers the credit's randomness (CTR-PQZ-0023) and the auditor on `FULL` reads the amount. **On an opening token**
(Codex ALL-5, RR-2) the sink has no reader of its own, so no honest receiver checks `openingAuditor` for the auditor.
Step 1 carries the auditor leg exactly when op 1 does: always on `FULL`, never on `NONE`, at the depositor's choice on
`OPTIONAL` (op 1's rule; the pool's own outputs always carry it, PQP-0035). The **auditor's sink read**, for a credit
that carries `v_a`, is CTR-PQZ-0040's check with the recipient opening absent by rule (`toUA = POOL_SINK`): it opens
`O_a`, re-derives the leg from `seed_leg`, re-encrypts `v_t` under `pk_pool` and `v_a` under its key at the recorded
version, and reads the digits only when both give the same digits byte for byte and `O_a` is the deterministic
opening; otherwise the credit is `Unreadable`, and nothing applies the auditor's PQZ key to it. **The condition that
keeps `FULL`** is the payee's: a delivery for a hidden deposit on an opening token seals that leg's `seed_leg` (PQP-0081),
and the payee's wallet checks before it shows the note (PQP-0092): **always the sink leg** (`u`, `v_t` re-encrypted
under `pk_pool` to the sealed `v`'s digits, byte for byte) and **the auditor leg and `O_a` exactly when the
authenticated step-1 record carries them** (the blob's auditor flag; a credit without them, on `NONE` or an
auditor-off `OPTIONAL` step 1, is accepted on the sink leg alone: the auditor has nothing to read there). So an honest
payee never accepts a note whose step-1 auditor opening is wrong (the sender's loss, as CTR-PQZ-0040 states for any
credit), and its wallet runs the check again before every proof that spends the note (owner 2026-12-24; PQP-0112). **A line that first passes to another owner** (Codex RR-3; `CREATOR` only, the one mode with an in-pool
pass, and a line passes once): the passer of a `β = 0` note of a hidden-deposit line on an opening token holds the
line's step-1 `seed_leg` (the depositor from its seed; a direct payee of a `β = 0` deposit from its delivery), and the
pass delivery seals it (`seedLeg`, PQP-0081); the pass payee runs the same check on the label's step-1 credit before it
shows the passed change, recovering the digits from `v_t − pk_poolᵀr − e2 = Δ·d` as the depositor's recovery does
(PQP-0091), and drops a pass whose line fails it. So a self-deposit whose auditor opening is unreadable reaches no
honest third party through a pass; the pass payee learns the line's deposit amount (§13; controller call 37). A line
never passed to an honest party has none: a depositor's wallet that skips the check is the case CTR-PQZ-0037 already
states for every opening-token credit between colluding wallets (a colluding pass payee included); under
`CHAIN_DERIVED` the auditor's tool lists every `Unreadable` sink credit, and the issuer may exclude its deposit
(PQP-0037), which leaves only its depositor's ragequit; under `ALL` such a self-deposit's value circulates unaudited
inside its own line until it leaves the pool, where every payout is audited (a hidden payout's opening is checked by
its recipient, a public one is public).

### 6.2 Hidden deposit, step 2: `R_NOTE_IN`

<a id="PQP-0021"></a>**PQP-0021 — `mtxPoolDepositComplete(PqzPoolNoteIn n, bytes proof, PqzSignedVerdict pqzVerdict)`**, no
signature (owner 2026-11-30, §18 Q3), with

```solidity
struct PqzPoolNoteIn { bytes32 chainUid; address token; uint64 depositNo; PqzPoolDigest leaf; uint64 validUntilBlock; }
```

Checks, after the common ones: the deposit record exists with `source = 1` (`PoolCreditUnknown(depositNo)`),
`sinkCredit[depositNo]` not consumed (`PoolCreditConsumed(depositNo)`); the statement built from state (§7.2: `π`, the
label `H_6(π; depositNo)`, the record's `commitment`, `pk_pool`, the credit's `u`, `v_t`; only `cm = n.leaf` from
calldata) and the proof verified (PQP-0060; `ProofRejected()`); no `TreeFull` here: step 1 reserved the slot (PQP-0007).
Effects: the credit consumed, `reservedLeaves−−`, the leaf inserted (root pushed), `status = 2`, `leafIndex`, the
completion log entry `depositNo` (PQP-0009; its `depositNo` is already public in this call and its event); under
`CHAIN_DERIVED` with `poolAssocStep() = 2` the association leaf `H_5(label)` written at index `depositNo` by `nodeAt`
(PQP-0009: its 32 siblings read, the level-0 sibling included, the leaf and the 32 nodes above it written, the root pushed), unless the record is `excluded` (then no association leaf; the note can only
ragequit). No compliance read here: admission was decided at step 1 (PQP-0070). Event `PoolDeposited(depositNo,
leafIndex, leaf)`.
The pending credit has no deadline: each step-2 attempt expires at its proof-bound `validUntilBlock` (the common
checks), and a fresh proof's attempt replaces it while the credit is unconsumed (node review ALL-25); **anyone may send it**, and whoever sends it, the same leaf
lands (a copy sent first only makes the honest sender's transaction revert, at the calldata floor, ≈ 13.3 M, and the
copier pays the same: informational, PQP-0094's "only for a requester it serves" is the control; Fable re-review R-7):
the commitment fixes `(β, p)`, the credit fixes `v` (the digits, research note §9.1), the state fixes the label,
so `cm = H_1(v, β, label, p)` is a function of state, and only a holder of `(β, p)` and of the credit's randomness can
prove it: the depositor, and on an opening token also the direct payee of a deposit for another owner (its delivery
seals `β`, `ρ` and `seedLeg`, and it knows its own `a`, hence `p`; Codex's re-review), who can only land the same
leaf; the auditor of an opening token holds the credit's randomness and digits (CTR-PQZ-0040) but not `p`, so it
cannot prove step 2 (review E-11). No race is reopened (owner condition, 2026-11-30): the label is fixed at step 1's
landing, before
step 2 is proved, and nothing step 2 proves depends on the order of other deposits; `ctx` binds `validUntilBlock`, and
the delivery is step 1's (signed), so a relayer of step 2 can refuse or delay it, never change it (under assumption A6 of PQP-0011, UNAUDITED). Open under `PAUSE` and
`FREEZE` (no value leaves the depositor; admission was decided at step 1, PQP-0070).

### 6.3 Public deposit (option)

<a id="PQP-0024"></a>**PQP-0024 — `mtxPoolDepositPublic(PqzPoolPublicDeposit d, UASig poolAuth)`**, no proof:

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
[CTR-UA-0018](../../contracts/accounts.md#CTR-UA-0018)); `FREEZE` on the depositor refuses (the token's freeze error,
CTR-AS-0005); on kinds 12 / 13 admission (PQP-0070); `maxShielded` (as `mtxShield`); the depositor's public balance
(the ledger's balance error); `depositCount < 2^32` (`PoolDepositsFull()`); a free slot, `nextIndex + reservedLeaves <
2^32` (`TreeFull()`, PQP-0007). Effects: `denomination ·
shieldScale` public units into `SHIELD_POOL`, `totalShielded += denomination`, `n = depositCount++`, label `H_6(π; n)`,
leaf `H_1(d_lo, d_hi, passed, label, precommitment)` computed and inserted, the deposit record (`source = 2`, `status =
2`, `commitment = precommitment`), the association leaf under `CHAIN_DERIVED`, the delivery record (`depositNo = n`, the
leaf's index) if one is given (PQP-0009: the empty form appends none). Event `PoolDeposited`.

### 6.4 Withdraw

<a id="PQP-0026"></a>**PQP-0026 — `mtxPoolWithdraw(PqzPoolWithdraw w, bytes proof, PqzSignedVerdict pqzVerdict)`**, a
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
`linkCommit` and `feeL` zero without the link (PQP-0036), `salt` fresh per build (PQP-0008; it seeds the pad and the link). `relayer` names one address, the lane key the relayer will send from; a job bound to a lane that cannot
send needs a new proof (review E-16). Checks, in order: `relayer ≠ 0` ⇒ `msg.sender == relayer` (`PoolNotRelayer()`);
the fee rules (§6: `fee` and, with the link, `feeL` at most `maxFee` here, Codex RR-1); `amount + fee + feeL < 2^64`
(`PoolAmountRange()`); `linkCommit` and `feeL` zero iff the token has
no link (`PoolFieldForMode()`); `recipient` not a reserved id (PQP-0005) and the public payout's destination checks (§6;
Codex ALL-6); <a id="auditor-key-before-spend"></a>**with the link, the auditor's key usable** (review of the L2 build, E-2; controller call 2026-12-19,
owner: no; [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#auditor-key-before-spend)'s Change of that day): the
current key of the auditor of the epoch this withdraw records, at the token's exact length
(`AccountNotRegistered(auditorUA)`), since an own-key token's first auditor is not read at init, its first key fixes its
length for good, and a link to a key of another length could never land once the nullifier is spent; a free slot for the change (PQP-0007, `TreeFull()`);
`root` known
(`UnknownRoot()`); under `CHAIN_DERIVED` / `NAMED_ASP` `aspRoot` in the association window of the current epoch
(`UnknownAspRoot()`), else zero (`PoolNotCanonical()`); the nullifier unspent (`NullifierSpent()`); on kinds 12 / 13
the recipient passes `_regReceiver` (§6; no freeze check, review A-4), when `amount ≠ 0` and, with the link, at `amount = 0`
too (a refused fee falls to it); the delivery well formed (PQP-0081, `DeliveryMalformed()`); the statement (§7.3) and
the proof (clarification 2026-12-06, from the L2 plan: the delivery check ran after the proof; it now runs before the
statement, as in PQP-0020 and PQP-0024, so a malformed delivery is refused before the verification is paid for;
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of that day). Effects: the nullifier record, the spend log entry (PQP-0009), the change leaf
inserted (a zero change too, so a full withdraw looks like a partial one), `amount`
public units to `recipient` and `fee` to `feeRecipient` out of `SHIELD_POOL` (as `mtxUnshield` pays its `recipient`),
`totalShielded −= amount + fee`, the delivery record if one is given (PQP-0009: the empty form appends none). **With the link** (PQP-0036) **nothing is paid here** (Codex ALL-4: a
positive `fee`, unbounded where `maxFee = 0`, could otherwise carry the whole note out before the link): the link record
keeps `linkCommit` and `feeL`, the nullifier record `amount`, `recipient`, `fee` and `feeRecipient`, and `mtxPoolLink`
pays all three when it lands. The change is inserted here and is spendable at once: every value exit from it is a
withdraw that is itself held for its own link, or a ragequit to its label's depositor, which names its deposit; a
`CREATOR` pass moves value only inside the pool. Event `PoolWithdrawn(nf, changeIndex, recipient, amount, fee)`.

<a id="PQP-0027"></a>**PQP-0027 — `mtxPoolWithdrawHidden(PqzPoolWithdrawHidden w, PqzPoolOutput out, bytes proof,
PqzSignedVerdict pqzVerdict)`**, the merged circuit, one transaction where `poolWithdrawForm() = 1` (PQP-0003; else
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

The merged form has no association root and no link (PQP-0003). `vAuditor` is present iff `auditorMode ≠ NONE` (PQP-0035);
the openings are present iff the token is an opening token
([CTR-PQZ-0040](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)), `openingsHash = keccak256(abi.encode(openingTo,
openingAuditor))` (0 otherwise). Checks: as PQP-0026 (without the association and link checks), plus **op 1's credit checks for the recipient** (review A-9): a registered PQZ holder whose current key version at the token's scope is
`recipientKeyVersion` (`AccountNotRegistered(ua)`, `StaleKeyVersion`), `PqzhHolderKind`, `recipient ≠ auditorUA` when
`vAuditor` is present (`AuditorAsParty`), `u` not all zero (`ZeroU`), `_regReceiver` on kinds 12 / 13 (§6); `out`'s lengths the
set's and its coefficients canonical (the wire form below: `BadPayload()`, `PoolNotCanonical()`), `openingsHash` matching. Effects: as PQP-0026, except the payout is a PQZ credit (review A-10): one
op blob in **op 1's complete layout** (CTR-PQZ-0023, CTR-PQZ-0034), by SSTORE2: `R ‖ P(v_f) ‖ tail`, on an opening token `R
‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖ tail` (CTR-PQZ-0040), with `R = salt ‖ P(u ‖ vRecipient) ‖ [P(vAuditor)] ‖ recipient`
and, **on every payout blob**, `tail = ownTag(32) ‖ be64(recipientVersion) ‖ [be64(auditorVersion)] ‖ u8(1 + a)`, `a` 1 with
the auditor copy: `rOf` reads the last byte as the number of key versions. The versions are the ones encrypted to; the
sender-only fields `P(u_f)`, `P(v_f)` and `ownTag` keep their full width, all zero (a pool payout has no sender leg; the
lengths: §10.1); `entryRef = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", chainUid, token,
nf))`, `entryPtr[entryRef]` = the blob; one pending slot of the recipient's queue (never refused, CTR-PQZ-0006) and
`Credited(recipient, index, entryRef)` as op 1 emits; the nullifier record pointing at the blob and its spend log
entry; only `fee` leaves
`SHIELD_POOL`. Op-1 readers (the wallet, the auditor's `FULL` listing) parse the blob unchanged; the disclosure path
(`verifyTransferAmount(entryRef, leg, …)`) supports leg 0, the recipient's, only.

**The output ciphertext's wire form** (owner 2026-12-07, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-07). `u`, `vRecipient` and `vAuditor` each travel in the
token's **stored form** ([pq-zero-knowledge.md §4.4](../../contracts/pq-zero-knowledge.md#stored-form)): every
coefficient in `PACK_BITS = LOG2Q` bits (42, 46 and 50 at the three sets with a pool), big-endian, coefficient 0
first, each component packed apart in its own named `bytes` field. A `u` is `N·PACK_BITS/8` bytes and a `v`
`2·PACK_BITS` bytes: 13,248 and 92 at the design set. This replaces the 64-bit-lane (`be8`) form on the wire for
these fields, in every pool entry that takes an output ciphertext: this one, step B and the hidden ragequit (`out`,
PQP-0028, PQP-0030) and the link (`PqzPoolLink`, PQP-0029). Step 1 is op 1 and keeps op 1's arguments. No field holds two
components.
Checks: each present field has exactly its stored length (`BadPayload()`); every coefficient is `< q`
(`PoolNotCanonical()`). No field has a bit that belongs to no coefficient (`PACK_BITS` is even and the counts are
multiples of 4 at these sets), so the decoder has no run-time check for it (owner 2026-12-13, question Q4 of the L2
plan); a forge assertion over `PqzSet`, run at every set with a pool, holds `N·PACK_BITS` and `16·PACK_BITS` multiples of
8 (`PqzPoolWithdrawHidden.t.sol` `test_packed_noUnusedBit`). Change (controller call T14-1 (b') of the L2 plan, 2026-12-14,
made under the owner's delegation of that day; owner: no, the owner may override): the assertion was to be a compile-time
one, a set with such a bit failing to build; the property asserted is the same. Then the token
**rebuilds the exact `be8` statement bytes** from the fields, by the expansion it already applies when it reads a
blob, and writes the fields into the blob as received: the stored form is the wire form, so no entry packs a
ciphertext on chain. The relations, the statement layouts (§7 of the core), the typehashes and `poolPsid` do not
change. The whole ciphertext stays in state, as before
([CTR-PQZ-0007](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0007)). **What the wire form does to a statement:** in ops 10,
11 and the hidden ragequit `ctx` binds `openingsHash` and not the fields of `out`, so the same openings and
coefficients give the same statement, and a proof over it stays valid. In the link `linkHash =
keccak256(abi.encode(link))` is over the packed fields, so op 14's `ctx`, its statement's bytes `[160, 192)`, changes
and nothing else in the statement does; the transcript absorbs it, so the link's proof, its statement and proof
hashes and any verdict over them are made anew.
Bytes saved per set: §10.1. Tests, each with its positive control: a coefficient equal to `q` and one above it in
each field; a field one byte short and one byte long; the statement the token rebuilds equal, byte for byte, to
`pqz-stmt`'s from the same ciphertext. Mutants: the canonical check dropped for one field; the expansion reading
the wrong width. Every encoder of these fields changes with the contract (§10.1, open items).

<a id="PQP-0028"></a>**PQP-0028 — The two-step hidden withdraw** where `poolWithdrawForm() = 2` (PQP-0003: every association
mode, the auditor link, `n2560-kmax16384`, where the merged circuit is 18.03 M [computed,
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

Checks as PQP-0026, with `cw` in place of `amount` (`fee + feeB + feeL < 2^64`, the fee rules on `fee`, `feeB` and `feeL`), and
**every credit check that does not depend on step B's ciphertext** (Fable re-review R-5): the recipient's
registration, `PqzhHolderKind`, `recipient ≠ auditorUA` when the token carries the auditor copy (`auditorMode ≠ NONE`,
`AuditorAsParty`), **that auditor's current key usable** (with the auditor copy, link or not: PQP-0026's
[check](#auditor-key-before-spend), step B and the link encrypt to it), and on kinds 12 / 13 the receiver check (`_regReceiver`, §6), made here before the spend and **again at step
B** (ruling 16, §18 Q8 = (a): no exception to CTR-AS-0007; a recipient denied in between makes step B revert
`PoolRecipientRefused(ua)` with nothing consumed, the step-A record kept with no deadline, until the recipient is
allowed again or frozen, a frozen one receiving with `FREEZE` holding the credit; an issuer that never acts holds the
payout, accepted); **the
auditor of the obligation is fixed here** (Codex ALL-14): the step-A record keeps `auditorEpoch`, and `AuditorAsParty`
is decided against that epoch's auditor UA, CTR-PQZ-0043, by `PqzCore.auditorUAOf`'s rule: the current `auditorUA`
when the epoch is the current one, else `auditorUAs[epoch]` (the history holds only replaced auditors; review of
2026-12-13, S-2), so a replacement between the steps
neither strands step B nor turns the recipient into its own auditor (tests: epoch 0, a non-zero current epoch and a
replaced epoch, each on step A's `AuditorAsParty`, step B's `pk_a` and the link's); the key version is read at step B; effects: the
nullifier spent, the spend log entry, the change inserted, `fee` paid (with the link:
nothing, the link pays it, as PQP-0026), the step-A record (`cw`, `recipient`, `wMemo`, `feeB`, `auditorEpoch`; the salt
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
payout is released only after the link transaction, PQP-0036); `relayer ≠ 0` ⇒ `msg.sender == relayer`; the fee rules
on `feeB` with this struct's `feeRecipient` (§6); on kinds 12 / 13 the recipient's receiver check (`_regReceiver`, §6)
at payout (ruling 16: a denied, unfrozen recipient reverts `PoolRecipientRefused(ua)` with nothing consumed; a frozen
one receives, CTR-AS-0005); `recipientKeyVersion` the recipient's **current** version at the token's scope
(`StaleKeyVersion`; the key is read at step B, so a rotation between the steps is met by re-proving step B at the new
version, review F-8); `pk_a` the current key of the record's epoch auditor (the auditor UA of `auditorEpoch` by
`auditorUAOf`'s rule, as step A, at the token's scope; the blob's `kv` tail records its version and
`entryAuditorEpoch[entryRef]` the epoch, as op 1 writes them); of op 1's credit checks only those over the ciphertext
and the keys actually used (`ZeroU`; `KeyReused` when `pk_R` and `pk_a` are the same bytes, op 1's guard, which the
recipient clears by rotating its own key; a stated limit on an `OFFCHAIN` token on a chain without the `0x0142`
verifier: `pk_a` is the **recorded** epoch's auditor's, so replacing that auditor does not end its power over the
epoch's pending step B: it may store a scoped version equal to the recipient's new key each time the recipient
rotates, and the recipient wins by landing step B first, not by the replacement (the Fable review's E-2;
CTR-PQZ-0043's accepted risk); registration and `AuditorAsParty` were decided at step A, so a step B waits only on
what can change back: a key rotation, met by re-proving, and the receiver check, met by the issuer's allow or freeze:
R-5, ruling 16; on `OFFCHAIN` a recipient key the verifier refuses (CTR-PQZ-0030: a scoped key stored `CHECKED_NONE`
whose proof fails, or a key another UA holds), met by the recipient's rotation and re-proving (the verifier checks the
recipient's key already for step A, [VS-0018](2026-11-30-pqz-verifier-service.md#VS-0018) step 7, **at the block it
pinned for step A's verdict**, and op 9's statement binds neither that key's version nor the auditor's, so the case
arises by a rotation after that block, before step A lands as well as after it: a step A whose verdict was signed
before the rotation still lands, the token checking the recipient's registration only, and its step B then waits as
above; the same interval holds for the epoch auditor's key: step B waits until the auditor of the **recorded** epoch
has rotated to a valid key, and the withdrawer's wallet then proves step B again and anyone sends it; replacing that
auditor does not help, since step B reads the auditor of the recorded epoch, and a step A that lands after a
replacement records the new epoch, whose auditor's key no verdict checked. Test: on `OFFCHAIN`, the verdict for step A
signed, the recipient rotated to another version, step A landing with that verdict; step B at the old version
`StaleKeyVersion`; step B at the new version landing with a verdict over the new key, the record consumed once; the
control, no rotation, step B at the first version landing. The verifier's half, the refused key and the zero verdict,
is VS-0018's pin; review of 2026-12-13, S-4, re-review R-3); and on `OFFCHAIN` a verifier quorum raised after step A
whose assembled verdict no longer fits 2^24, met by the issuer's setting a fitting quorum again, §18 Q9 = (a), a
stated limit: the step-A record stays, no deadline, and re-proving does not help); `out`'s lengths, `openingsHash`;
the statement from the record and the struct (§7.5), the proof; then the credit as PQP-0027, `feeB` to `feeRecipient`
out of `SHIELD_POOL`, `consumed`, and the spend log entry (event 5). Open under `PAUSE` (the note is already spent).
`wMemo = w XOR first 8 bytes of HKDF(fvkSeed, "SCAAS-PQZ-POOL-WMEMO-V1" ‖ chainUid ‖ token ‖ nf ‖ salt)` (`fvkSeed`
the full view branch, PQP-0090) lets a wallet stopped between the steps recover `w` (checked against `cw`).

**Change (owner 2026-12-22; SPECIFIED, nothing built): a taxed step B.** A step-A record can also be consumed by
`mtxPoolPayWithTax`, the taxed confidential payment from the pool, under its own pool id and op 17
([CTR-PQZ-0057](../../decisions/CTR-PQZ-0057.md), [spec](2026-12-22-pqz-pool-taxed-payment.md)). What it adds to the
rules of this spec, each defined there: PQP-0003's form rule gains one condition, ruled (a token with feature 23 is
two-step, PPX-0002); PQP-0009's spend log gains event 6 (PPX-0043); a taxed payout blob is not in op 1's layout of
PQP-0027 and is read by the blob record (PPX-0043, PPX-0044); PQP-0124's table gains the entry's row, relayed as step
B (PPX-0040); the taxed step B reads the payout's recipient as step B does (ruling 16, PPX-0042); the SDK's key
schedule of PQP-0092 gains the parties and KEM records of a landed taxed blob (PPX-0044); a payment in progress
is read once before step A and directly, on no schedule (PPX-0013). Step A and step B above do not change.

<a id="PQP-0029"></a>**PQP-0029 — `mtxPoolLink(PqzPoolLinkOpen l, PqzPoolLink link, bytes proof, PqzSignedVerdict
pqzVerdict)`**, the link transaction (PQP-0036), no signature, anyone may send it (only the withdrawer can prove it):

```solidity
struct PqzPoolLinkOpen {
    bytes32 chainUid; address token; PqzPoolDigest nullifier; bytes32 linkHash; address relayer; bytes32 feeRecipient;
    uint64 validUntilBlock;
}
struct PqzPoolLink { bytes u; bytes v; }   // the auditor link ciphertext in PQP-0027's wire form (the stored form)
```

`linkHash = keccak256(abi.encode(link))`; its `hashStruct` is op 14's `ctx`. Checks, after the common ones: the link
record exists and has not landed (`PoolLinkUnknown()`, `PoolLinkDone()`); `relayer ≠ 0` ⇒ `msg.sender == relayer`; the
fee rules on `feeL` with this struct's `feeRecipient` and, at payment, on the withdraw's recorded `fee` recipient (§6:
a fee recipient refused by a decision has its fee go to the payout's recipient, which passes `_regReceiver` first, for
a step A's link too; no decision reverts the link); for a public withdraw on kinds 12 / 13 the recorded
recipient's receiver check (`_regReceiver`, §6) at payout (ruling 16: a denied recipient reverts
`PoolRecipientRefused(ua)` with nothing consumed, until it is allowed again; a frozen recipient receives, CTR-AS-0005); the link's lengths and `linkHash`
(`BadPayload()`); the statement
(§7.8: `π`, `linkCommit` from the record, the current key of the record's epoch auditor (the auditor UA of
`auditorEpoch` by `auditorUAOf`'s rule, as PQP-0028's step A, Codex ALL-14; a rotation before the link lands is met by re-proving the link at the new version, as step B; on
`OFFCHAIN` a quorum raised over the cap is waited out as step B's, §18 Q9 = (a)), `link`)
and the proof. Effects: the ciphertext by SSTORE2, its two fields as received (the stored form, PQP-0027), and the key version it is encrypted to in the link record, `linked =
true`, the spend log entry (event 4), `feeL` to `feeRecipient` and the withdraw's `fee` to its recorded fee recipient
out of `SHIELD_POOL` (Codex ALL-4); for a public withdraw also `amount` to the recorded recipient (its destination
checks decided at the withdraw, its receiver check rechecked above), `totalShielded −= amount + fee + feeL`; for step A
`fee + feeL` (step B
pays `w` and `feeB`). Open under `PAUSE` (the note is already spent). Event `PoolLinked(nf)`.

### 6.5 Ragequit

<a id="PQP-0030"></a>**PQP-0030 — `mtxPoolRagequit(PqzPoolRagequit r, PqzPoolOutput out, bytes proof, UASig poolAuth,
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
`keyVersion`, `amount` 0, `out` as PQP-0027, `salt` fresh per build). Checks, after the common ones, in order (review
A-14, E-16): `payout ∈ {1, 2}` (`PoolPayoutKind()`); payout 1: `amount > 0` and `out` empty, payout 2: `amount = 0`,
`out`'s lengths (`BadPayload()`), `openingsHash` matching (else `PoolPayoutKind()` / their errors); the deposit record
exists with `status = 2` (`PoolCreditUnknown(depositNo)`) and `depositor == r.depositor` (`PoolNotDepositor()`);
`leafIndex < nextIndex` (`PoolLeafUnknown()`); the nullifier unspent; payout 2: `keyVersion` the depositor's current one
(`StaleKeyVersion`) and op 1's credit checks with the depositor as the recipient (PQP-0027); `poolAuth` by the depositor
(`AuthRejected()`, `UAPqzHolder`); the statement (§7.6) with the **stored** leaf (no membership path) and the proof. No
association check, no `PAUSE` or `FREEZE` refusal: ragequit is always open on `PRECOMPILE`; on `OFFCHAIN` it needs a
verdict like every proof (PQP-0060). Effects: the nullifier record (`kind = 2`), the payout to the depositor's own account
(public units out of `SHIELD_POOL` to its UA-ledger balance, or the credit, its blob as PQP-0027); a frozen depositor's value
stays frozen there. Event `PoolRagequit(nf, depositNo, leafIndex)`. **Receiver checks** (review A-3): payout 1 runs
none: the value returns to the admitted source account, where `FREEZE` and the lists hold it (ruling 9's exit, no
exception to CTR-AS-0007, which governs credits to others); payout 2 runs op 1's credit checks, `_regReceiver`
included, and a refusal leaves payout 1. **The cooperative exit** (Codex S-12, Fable F8-4; controller call 127, as
the Zether anonymity spec's ZAP-0022): the proof and `poolAuth` are separate inputs, so a note's owner and the deposit's
depositor can ragequit together: the owner proves over the statement (under `C0` its key chain, §7.6 of the core) and
hands the proof with the complete typed operation (PQP-0116) to the depositor, who signs `poolAuth` over `proofHash`; the payout is the depositor's; the SDK builds the cooperative
exit with payout 1 only (a hidden payout would have the owner build the depositor's credit and its seal, PQP-0064; not
offered). Two separate refusals: the owner's facade proves only after its confirmation (PQP-0114) and refuses
other terms (`Argument`, no proof), and the token refuses the proof without the depositor's `poolAuth`
(`AuthRejected()`). **When it is needed** (Fable F9-8, as the Zether anonymity spec's ZAP-0046): under `NAMED_ASP`
with `LINEAGE`, a note D deposited for P under a label the ASP leaves out can be withdrawn by nobody (P's association
proof fails) and ragequit by neither alone (D has no spend secret of P's, P is not the depositor); the cooperative
exit returns the value to D, and P and D settle off chain. A payer who expects an exclusion can use this to strand a
payee's value or extort it (the exit pays the payer). The wallet warns before a deposit for another owner under
`NAMED_ASP` with `LINEAGE` (PQP-0093), and the payee's wallet shows that a received note's exit depends on its label.
With payout 1 only, the cooperative exit of a hidden deposit's note makes its value public. Tests: both payouts under
`PAUSE`, and for a frozen, a denied and an excluded depositor; the cooperative exit of a note deposited for another
owner under `LINEAGE`, refused without the depositor's `poolAuth` and accepted with it.

<a id="PQP-0032"></a>**PQP-0032 — `LINEAGE`** (default). The withdraw relation fixes the change owner to the spender's `a`
and `β′ = 0`; the ragequit proves the note owner's spend secret through the key chain (`ask`, `nk`, `d_k`; PQP-0011, §7.6
of the core) and executes only with the depositor's `poolAuth` (PQP-0030), so the depositor alone ragequits only the
notes it owns: a deposit for another owner has no ragequit by its depositor alone (the stated limit, on unilateral
ragequit); the note's owner and the depositor can ragequit it together (PQP-0030's cooperative exit, as the Zether
anonymity spec's ZAP-0022). Nullifier `C_10(ρ, nk)` (PQP-0011).

<a id="PQP-0033"></a>**PQP-0033 — `CREATOR`** (option): one hop, every note ragequittable by its depositor with the live note's
complete opening (always on the `β = 1` path the wallet sets; a kept successor of a `β = 0` delivery takes a free `ρ′`
the depositor lacks; Codex U-15, controller call 151).

- A deposit for another owner sets `β = 1` (hidden: in the commitment; public: `passed`; the wallet's duty; a depositor
  that sets 0 loses only its own ragequit).
- A withdraw of a note with `β = 0` makes its change either **kept** (`a′ = a`, `β′ = 0`, `ρ′` free) or **passed**
  (`a′` free, `β′ = 1`, `ρ′ = H_8(ρ)` under the domain `π` with the build's salt added to words 0, 1, as tag 9's pad),
  chosen by a witness bit; a note with `β = 1` keeps its owner, `β′ = 1` and `ρ′ = H_8(ρ)` under `π`. The passing build's
  salt keys the first pass (Codex C-1, controller call 63): a payer whose pass to one payee expired and who then passes the
  same note to another, with a fresh salt (PQP-0008), gives the second payee a `ρ′` the first never received. So no note is
  passed twice, and the creator of a line, who knows its first `ρ` and reads each salt from the nullifier records, knows
  every later `ρ` that follows by `H_8` (each pass and each successor of a `β = 1` note), not the free `ρ′` of a kept
  successor of a `β = 0` delivery (the qualification above; Codex R6 lead, controller call 172). Vector: the expired pass to A and the landed pass to B, B's `ρ′` differing from A's and recovered by
  the creator.
- Every `CREATOR` withdraw publishes `vMemo = (v′_lo + pad_0, v′_hi + pad_1) mod q` with `(pad_0, pad_1)` the first two
  words of `C_9(ρ′, nf; π + salt)`, proven: the pad binds the consumed nullifier (unique per note and pool; hash review
  CF-6) and the build's salt (a retry of one note, review F-1), so no two published memos share a pad. The creator reads
  the change value of every note of its line whose `ρ′` it knows, as above, from the nullifier records (`nf`, `salt`
  public, `ρ′` its own), and ragequits a note only with its complete opening `(v′, β′, label, a′, ρ′)`; `a′` of a passed
  change comes from the creator memo (PQP-0081) of the pass's builder, so a pass another payer built (the holder of a
  `β = 0` delivery) leaves the creator without `a′` unless it learns `a′`: that memo opens to it, or the payer or holder supplies `a′`
  or the complete opening (an imported opening, PQP-0092; Codex R7, R8, R9 leads, controller calls 191, 207, 215). Nullifier `H_2(ρ)`, the same for a withdraw and a ragequit, so the first to land is paid.
- Limits (stated; ruling 5, not reopened; review E-4): the creator can compute its payee's nullifiers and so sees when the
  payee spends (the recipient, time and, on a public payout, the amount); a passed line cannot be passed on again; **a
  note received under `CREATOR` is never final while it is in the pool**: its line's depositor can ragequit it, or the
  remainder after any partial withdraw whose complete opening it holds (always on the `β = 1` path the wallet sets), at any time, and can front-run the payee's withdraw with its ragequit (the
  payee's relayer then loses the gas of a reverted transaction). The wallet shows such a note as revocable (PQP-0093). Two `β = 0` notes of one creator with one
`ρ`, passed to two payees under one first-pass salt, give both payees one `H_8` chain (each computes the other's nullifiers and
pads; distinct salts give distinct first-pass `H_8` inputs unless both 64-bit halves agree modulo `q` (the halves are
reduced, so the map is many-to-one; negligible for the OS-drawn salts of an honest wallet; the raw salt stays bound in
`ctx` and the HKDFs); Codex R7 lead, controller call 192): an honest
wallet never repeats a `ρ` (PQP-0090 derives it from a fresh salt), so this needs a fault of the creator's wallet
(stated, review P-10).

### 6.6 Auditor, association, exclusion, delivery, views

<a id="PQP-0035"></a>**PQP-0035 — The auditor on hidden outputs.** A hidden payout (PQP-0027, PQP-0028, PQP-0030) carries the
auditor copy `v_a` under the token's auditor key iff `auditorMode ≠ NONE`; on `OPTIONAL` the pool always carries it
(controller call C7). The auditor reads amounts and endpoints as for op 1 (deposits at step 1, payouts here).

<a id="PQP-0036"></a>**PQP-0036 — The auditor link** (option, off by default; owner 2026-11-30, ARCH-POS-0031 Change "after
its fix round and Fable's re-review", and its Q6 ruling of the same day): with the link on, **the payout is released
only by the link transaction**, so the link cannot be skipped: **a public withdraw is two transactions, a hidden
withdraw three** (step A, the link, step B). Nothing leaves the pool before the link (Codex ALL-4: the withdraw's `fee`
too, PQP-0026). The withdraw (public, or step A) proves `label = H_6(π;
n)` for the label it spends and publishes the commitment `linkCommit = cl = C_12(ρ_l, (n, 0^7); π)` (PQP-0011; `ρ_l` from
`HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-V1" ‖ chainUid ‖ token ‖ nf ‖ salt)`; the link group's `(r_l, e1_l, e2_l)` from
its own `HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-ENC-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ keccak256(pk_a))`, the key it
encrypts to inside as in `seed_out` (PQP-0064), so a link re-proved after the auditor's rotation (PQP-0029, Codex ALL-14)
never reuses its randomness under another key: one leg, no randomness shared with the payout, so CTR-PQZ-0004's hint
bound is untouched). The link
transaction `mtxPoolLink` (PQP-0029) proves that its ciphertext encrypts that `n` to the auditor key (`n`'s 16 digits with
**digits 8–15 zero**, so `n < 2^32 < q` and the plaintext is canonical: review F-7; the contract bounds `depositCount <
2^32`, PQP-0009), stores it by SSTORE2 under the nullifier (never-lose-ciphertext), and only then pays: a public withdraw's
`amount` to its recipient; for a hidden withdraw step B refuses until the link has landed (`PoolLinkPending()`), so a
linked hidden withdraw is three transactions (step A, the link, step B; step B cannot carry the link under the cap). The
auditor decrypts a proven ciphertext in state: CTR-PQZ-0024's ordinary flow, not an oracle, **on a `PRECOMPILE` token**,
where the precompile verified the proof. **On an `OFFCHAIN` token** (Codex ALL-3, ARCH-POS-0013) a verifier's signature,
not a proof, admitted the ciphertext, and the auditor's key stays under ARCH-POS-0013 on every such token but an own-key
token without the opening (its Change); so, one rule for every `OFFCHAIN` token, the auditor's tool applies its PQZ key to a link
ciphertext **only after it has verified an op-14 proof itself** (`pqz-offchain`, the verifier's own code; in
`ua-rs`'s `poolLinkRead`, PQP-0112, the same `pqz-ffi` dispatch, which refuses otherwise with the key unused): the statement
rebuilt from **current canonical state** (Codex R3-6), whose inputs are immutable once the link lands: `π`, the settled
link record's `linkCommit`, `auditorEpoch` and recorded key version, the epoch auditor's key at that version (registry
key records are never deleted, CTR-UA-0042 / CTR-UA-0043) and the ciphertext at the record's pointer; read under
ARCH-POS-0015's rule for reads that feed a decryption; the proof and the `ctx` struct taken from the link transaction's
calldata. For reading, the source of the proof needs no trust:
any proof that verifies against those state inputs shows the stored ciphertext well formed, with any `ctx`. A link
whose proof the tool has not verified stays **unread**: nothing is decrypted and the key is never touched; the tool
tells three cases apart and reports each as what it is (Codex RR-17): **history unavailable** (no node it reads serves
the link transaction, e.g. pruned history: not misconduct; it retries elsewhere), **unauthenticated or mismatched
evidence** (a proof whose transaction is not the one that landed the link in the canonical block, or whose `ctx`
struct does not hash to the landed one: discarded, not misconduct; another source is tried), and **a verified invalid
landed proof** (the link transaction itself, read by its hash from the canonical block under ARCH-POS-0015's
decryption-read rule, with its own calldata `ctx`, fails verification against the state inputs: evidence that the
verifier admitted a bad proof, T27's consequence, reported to the issuer with that transaction). The tool verifies
each link as it lands (its incremental scan, PQP-0092) and **keeps the verified evidence**, not a hash (Codex R2-6):
the proof bytes (≈ 200 KB), the exact `ctx` struct `PqzPoolLinkOpen` it verified with (op 14's statement absorbs
`ctx`, whose `relayer`, `feeRecipient` and `validUntilBlock` no record keeps) and a canonical locator (chain, block
number and hash, transaction hash, the call's position in that transaction, the link record's nullifier key), all
exported with the tool's state; a restored tool rebuilds the statement from current canonical state as above with the
exported proof and `ctx` and re-verifies with no history read, neither a transaction body nor historical state (Codex
R3-6); the locator serves misconduct attribution only. A later or replacement reader needs that export or a node that
serves the link transactions' history; with neither, the links stay unread (controller call 44). **Misconduct** is
reported only when the verified-invalid proof's statement hash and proof hash equal the ones the landed verdict
carries (PQP-0061) for the call at the located position; a **local verifier fault** (a resource limit, a verifier build
failing its self-test, an I/O error) is the tool's own fault, reported as such and never as a cryptographic
rejection: the link stays unread, the key untouched, no misconduct report. No contract change: the proof stays calldata (≈ 200 KB, which state
would price at ≈ 300 M of state gas). Cost [estimate, measured first]: the withdraw with the commitment ≈ +0.1 M (two permutations); the link transaction is `R_NOTE_OUT`'s shape with
one leg (§10): its floor 14,132,120 [computed] at the design set and 15,936,408 at `n2560-kmax16384`; its ciphertext
payload alone, 13,340 B and 16,100 B stored, is 20,410,200 and 24,633,000 of state gas, the earlier ≈ 28.5 M and
≈ 31.6 M having priced the ciphertext's `be8` size (18,560 B, 20,608 B), which the token does not store (corrected
2026-12-07, §10). That is not the transaction's state gas: the SSTORE2 account (183,600), its `STOP` byte (1,530) and
the `spendKey` (97,920) make at least 20,693,250 and 24,916,050 [computed], and the block check adds, once each, the
link record's and spend event's writes and the fresh slots the link can create ([fresh slots](#fresh-slots)). Fees: both paid by the link transaction, `fee` to the withdraw's recorded fee
recipient and `feeL` (in the withdraw's conservation, review A-6's pattern) to the link transaction's.

**Changed (owner 2026-12-27; SPECIFIED, nothing built).** On an `OFFCHAIN` token the link's record keeps `proofHash =
keccak256(proof)` of the landed verdict and the verifier's epoch of it, and the token keeps the verifier of every
epoch ([PFS-0031](2026-12-27-payment-from-state.md#PFS-0031)): one more word a link, read by `poolLink`. The rule
above stands as written: any proof that verifies against the state inputs is enough to read a link. The hash adds
this: the landed proof is recognised without the transaction; the hash alone never proves misconduct (an item with an
equal hash that does not verify is mismatched evidence, discarded, and a report still needs the landing call's own
`ctx` and the statement hash of the landed verdict, as above); an item with another hash that a source was asked for
by the hash, or that is offered as the landing transaction's, is discarded before the verification; an item with
another hash that the caller imports on purpose is a replacement proof (the withdrawer's wallet can make one again
from its seed), fully verified before the key is used, marked as not the landed one, never evidence of misconduct and
never written over kept landed evidence; and the proof hash of a misconduct report comes from state. The tool may ask
a verifier service that keeps link proofs, one more untrusted source
([PFS-0030](2026-12-27-payment-from-state.md#PFS-0030)). Until that is built this rule describes the contract.

<a id="PQP-0037"></a>**PQP-0037 — Exclusion** (`CHAIN_DERIVED`; kept as specified, owner 2026-12-01; the regulated
`freeze` pattern, [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)): the token's direct entry `poolExclude(uint64 depositNo,
bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid_)`, relayed for a holder that is no native account only by the
`GovernanceRouter`'s op `mtxPqzPoolExclude` (PQP-0110). Neither `FREEZE` nor `PAUSE` is required on a pool token (owner
2026-11-30): a token without `FREEZE` has no exclusion; the entry checks neither bit's state. **Checks, in order**,
`freeze`'s pair first in its order (review X-1): `subject = _holderOnChain(FREEZE, chainUid_)` (the trailing word
checked only for a caller with a role entry for bit 5, `IAdmin.ChainUidMismatch(expected, got)`; any other caller
passes to the next check), then `GovernanceUse.use(FREEZE, subject, 0)` (bit 5 enabled, `FeatureNotSet`; the caller
holding it, `MissingRole`; a limited holder's expiry and budget, one use debited, `GrantExpired`, `GrantExhausted`);
every later refusal reverts the debit with the call. Then: the pool enabled (`PoolDisabled()`); `CHAIN_DERIVED`
(`PoolFieldForMode()`); `ref ≠ 0` (`IRegulatedToken.RefRequired()`, as `freeze`); `depositNo < depositCount`
(`PoolCreditUnknown(depositNo)`, review A-6); the record not excluded (`PoolAlreadyExcluded()`); every `path` digest
canonical (`PoolNotCanonical()`); where `poolAssocStep() = 1`, `path` has 32 siblings and reproduces the current
association root from `H_5(label)` at index `depositNo` (`PoolPathMismatch()`; the hashing and the rule that binds
`path` to the stored root are PQP-0007's `PATH` table); where 2, `path` is empty (the token
reads its stored nodes, so no step 2 landing in between can void it, under `PAUSE` too; else `PoolPathMismatch()`).
**Effects:** a record whose association leaf is in the tree (inserted at step 1 where `poolAssocStep() = 1`, or by its
landed step 2): the leaf set to `0^8` (where 2, the stored level-0 node, by `nodeAt`, PQP-0009), the new root, every
stored node on the leaf's path (where 2) or the frontier repair below (where 1), `assocEpoch + 1`, the association
window restarted from the new root (every earlier root void), `excluded = true`; a record still `status = 1` with no
leaf (where 2): only `excluded = true`, the root, the epoch and the window stay, and its step 2 inserts no association
leaf. Event `PoolExcluded(depositNo, ref)` either way.

**The frontier repair** (where `poolAssocStep() = 1`). Let `j = depositNo`, `N` the association tree's next index
(`j < N ≤ 2^32`, so `N` takes 33 bits), and `h = ⌊log2(N XOR j)⌋`, the highest bit at which they differ, computed
without narrowing `N` to 32 bits. `N` has a one at bit `h` and `j` a zero, so `frontier[h]` is the one current entry
whose subtree holds leaf `j`. `PATH` is the result of the path hash from `0^8` (PQP-0007's second call, or the Solidity
library's same 32 nodes), indexed from zero: `PATH[i]` is the node at level `i + 1`, at byte `64·i`.

| `h` | The frontier write, after the old root was checked |
|---|---|
| 0 | `frontier[0] = 0^8`, the replacement leaf itself: `PATH` holds no level-0 node |
| 1 … 31 | `frontier[h] = PATH[h − 1]` |
| 32 (`N = 2^32`, the tree is full) | none: there is no such entry |

In every case the new root is `PATH[31]`, and the epoch, window and record effects above apply. No other entry is
written: the rest are stale or do not hold `j` (PQP-0007). Tests, each root compared with a tree rebuilt from the leaves:
an exclusion and then an append, at `h` = 0 (`N = 1`, `j = 0`: a wrong `frontier[0]` shows only at the next append),
at a middle `h` and at 31 (a sparse tree, its other leaves `0^8`, reaches the high levels); consecutive exclusions in
different subtrees, then an append; an exclusion at capacity (`N = 2^32`), with the root and epoch moved and no frontier
slot written. On the op path these tests run at the level
[PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054) gives the synthetic scenarios. Mutants: `PATH[h]` in place of
`PATH[h − 1]`; `PATH[0]` stored at `h = 0`; `N` narrowed to 32 bits.

**An exclusion is permanent:** there is no re-admission entry; after a mistaken
case the depositor ragequits (under `CHAIN_DERIVED` the token is `CREATOR`, PQP-0002) and deposits again. Ragequit stays
open for the excluded deposit. **Vectors** (each with its positive control; the authority set is CTR-GOV-0034's, run
direct and relayed): a `status = 1` record excluded (the flag only, root and epoch unchanged, its step 2 inserting no
association leaf); the wrong path form for `poolAssocStep()` (32 siblings where 2, empty where 1) refused;
`depositNo ≥ depositCount` refused with nothing written (review X-6).

<a id="PQP-0038"></a>**PQP-0038 — `NAMED_ASP`:** `mtxPoolPostAspRoot(PqzPoolAspRoot a, UASig auth)` with `struct
PqzPoolAspRoot { bytes32 chainUid; address token; PqzPoolDigest root; uint256 batch; uint256 nonce; uint64
validUntilBlock; }`, signed by `aspUA` under `PURPOSE_PQZ_POOL`, pushes `root` into the 30-root ring. **The ASP's key**
(owner 2026-12-16, [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md#ARCH-POS-0031)): creation checks only that `aspUA` is a registered UA
(PQP-0002); the post checks that `aspUA` holds a usable PQZ key of the token's class, in the token's scope where the
token has its own key (`UAPqzHolder(ua)`), before its signature (§6's pool signature rule). A pool whose ASP has no such
key gets no roots; ragequit still exits (PQP-0030). The ASP builds its
tree of `H_5(label)` off chain; the withdraw proves membership as under `CHAIN_DERIVED` (the two-step form, PQP-0003).
**Witness data** (Codex ALL-13; the Zether anonymity spec's ZAP-0026 rule taken over): for every root it posts, the ASP publishes
that root's whole leaf list (positions and labels) off chain, at a location it publishes with its identity; the
contract stores none and the list needs no signature. **The list's bytes** (2026-12-26, as the SDK reads them;
UNAUDITED; no vector row holds the form yet: the L6 plan's Task 22 adds it): one record a leaf, `u32be(position) ‖
label`, the label's 64 bytes as
its `PqzPoolDigest` (PQP-0008), 68 bytes a record, with no header and in any order. A list that is empty, is no whole
number of records, holds a label word that is not below `q`, or names a position twice is refused.
A wallet downloads whole lists (never a path for its own label),
parses them bounded (at most `2^32` entries and the wallet's size limit, each position `< 2^32`, a duplicate position
refuses the list), rebuilds the tree and accepts a list only when it gives a root of `poolAspRoots()` read under
ARCH-POS-0015; it fetches the list of every posted root on its own schedule, whatever its labels. Spendability is the
contract's: a note is spendable while some root of the ASP window includes its label and the wallet holds that root's
verified list; the wallet proves against the newest such root. Its four states (absence proven only by a verified
list): *spendable* (the newest window root's verified list includes the label); *spendable using an older root* (a
verified older list includes it while a newer one omits it or is unavailable: spend before newer posts push that root
out); *excluded* (every root of the window has a verified list and none includes the label); *no verified witness*
(no verified list includes the label and some window root's list is unavailable or does not rebuild: the ASP's data,
not proven absence). Each not-spendable state names the exit, the depositor's ragequit where one exists (PQP-0032:
none by the depositor alone for a `LINEAGE` note deposited for another owner, for which the wallet shows the
cooperative exit of PQP-0030, which needs neither an association proof nor a new leaf; Codex R2 on ALL-13, Codex T-6).

<a id="PQP-0039"></a>**PQP-0039 — No on-chain resend** (owner 2026-11-30, ARCH-POS-0031 Change: no on-chain repair of an
unreadable delivery record, one rule with the Zether anonymity spec's ZAP-0054 / its Q5 for the shared payment KEM record). The
earlier `mtxPoolDeliver` is dropped: no entry, selector, node row or gas row. A record the recipient cannot open stays
in state as it is; the payer resends the opening off chain (the sealed content of PQP-0081, by any channel) **to the
note's custodian** (Codex R2-4): encapsulated to the `pqz-pool` payment KEM version the original payment request named
(whose key PQP-0090 tied to the seed that derives `a_k`) and to no other key, **never to the UA's latest version as
such** (Codex R3-3: no signed payload binds a replacement transport key to the original request, so none is
accepted):
on a group UA another member may have published a later version, and that member could read the opening (a sink
`seedLeg` included) without being able to rebuild or spend the leaf. The payee's wallet validates the resend against
the original leaf and its scanned pages and keeps it in its vault, outside seed-only recovery (a stated limit;
PQP-0092); under `CREATOR` the payer may instead ragequit and deposit again.

<a id="PQP-0042"></a>**PQP-0042 — Views and events** (review A-15). Views: `poolOn()` (the resolved state of PQP-0001, false on a token without a pool), `poolConfig()`, `poolConstant()` (`π`),
`poolSink()` (`POOL_SINK`, the shared `pk_pool` pointer and its seed), `poolPsid()`, `poolWithdrawForm()`,
`poolAssocStep()` (review X-9), `poolRoots()`,
`poolLeaves(from, count)` (`count ≤ 100`), `poolNextIndex()`, `poolReservedLeaves()`, `poolNullifier(nf)`, `poolStepA(nf)`,
`poolLink(nf)`, `poolDeposit(n)`, `poolDepositCount()`, `poolDepositCount(ua)`, `poolDepositAt(ua, i)`, `poolDeliveries(from,
count)` (`count ≤ 100`, by index, the order of PQP-0009), `poolDeliveryCount()` (`deliveryCount`, so a reader shows
that nothing follows its last record; owner 2026-12-14), `poolAssocRoots()` (with `assocEpoch`), `poolAspRoots()` (with `aspSeq`) (of a ring's 30 slots only the first
`min(rootCount, 30)` are live: an exclusion restarts the association ring at `rootCount` 1, and the slots past it keep the
previous window's roots, which the token refuses; the Fable review's A-2), the statement views of PQP-0061, and
**the ordered pages a wallet or the auditor reads instead of the keyed views** (Codex ALL-7, the Zether anonymity spec's ZAP-0066
taken over): `poolDeposits(from, count)` (`count ≤ 100`: per position the deposit record, `excluded` and `status`
included), `poolCompletions(from, count)` (`count ≤ 100`: per completion log position the completed `depositNo`;
`completionCount`; Codex R2-9) and `poolSpends(from, count)` (`count ≤ 100`: per spend log position its full key and event (PQP-0009) and, as of
the block read, the nullifier record, the step-A record and the link record under that key; `spendCount`). The views
keyed by a nullifier, deposit number or leaf serve values already public in a job (a relayer's checks, PQP-0094), never a
wallet's or the auditor's reads of its own notes (PQP-0092). A view keyed by a nullifier takes canonical lanes only
(`PoolNotCanonical()`, as PQP-0008): a lane `>= q` names no nullifier, and an empty record would read as unspent (review
2026-12-18, F-3). Events: `PoolDepositPending`, `PoolDeposited`,
`PoolWithdrawn`, `PoolWithdrawHidden(nf, changeIndex, recipient, fee)`, `PoolStepA(nf, changeIndex, recipient, fee,
feeB)`, `PoolStepB(nf, recipient, feeB)`, `PoolLinked(nf)`, `PoolFeeRedirected(nf, from, to, amount)` (§6),
`PoolRagequit`, `PoolExcluded`, `PoolAspRoot(root, seq)`, `PoolDelivery(index,
leafIndex)`; a hidden payout also emits op 1's `Credited`. Events are for indexing only: every read that matters is a
view over state (PQP-0094).
**The page bound** (clarification 2026-12-06, from the Zether L2 plan's question on ZAP-0066; one rule for both
designs): a paged view with `count > 100` reverts `PageTooLarge(uint256 n)`, the factory's error and selector
(`OpenFactory.MAX_PAGE`); it never clamps. A `from` at or past the end answers an empty page, and a page that crosses
the end the records that exist.

### 6.7 Relay paths per entry

<a id="PQP-0124"></a>**PQP-0124 — Relay paths and allow-lists, per entry** (review X-3; the node's rows,
[NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030), mirror this table, both directions). No pool entry is batchable
(`MtxNotBatchable`). An unsigned entry stays off the generic self-call so that no envelope signer is published beside an
anonymous spend, and a bound `relayer` is `msg.sender`.

| Entry | How it is relayed | On `mtxSelectors()` / `_uaAllowed` | `selector_audit/` class | Node row |
|---|---|---|---|---|
| step 1 `mtxPoolDepositHidden` | its `UAEnvelope` twin, as op 1 (the direct overload is the twin's inner self-call; its statement reads the ticket's binding, CTR-PQZ-0021; the outer fee from the signer's public balance, 0 allowed), `auth` over `UAPqzPoolDepositHidden` (PQP-0109) | the direct overload, as op 1's | both overloads `SIGNED`, as op 1's | `ua_metatx`, `typed.rs` row `UAPqzPoolDepositHidden` (the node's round) |
| step 2 `mtxPoolDepositComplete` | a direct call by anyone | no | `PERMISSIONLESS(a proof over the step-1 credit; the leaf is a function of state)` | `call` |
| `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `mtxPoolWithdrawStepA`, `mtxPoolWithdrawStepB`, `mtxPoolLink` | a direct call; with `relayer ≠ 0` only from that address | no | `PERMISSIONLESS(a proof of the note's spend secret, or of the recorded obligation; ctx binds every payee)` | `call` |
| `mtxPoolRagequit` | a direct call by anyone (`poolAuth` in its arguments) | no | `SIGNED` (`poolAuth`, the depositor) | `call` |
| `mtxPoolDepositPublic`, `mtxPoolPostAspRoot` | a direct call by anyone, the signature in its arguments, its signed struct carrying `batch` and `nonce` (the UA ledger's nonce map); no envelope (controller call 61, review R2-X-4) | no | `SIGNED` (`poolAuth` / `auth`) | `call` |
| `poolExclude` | a direct call by a native holder of bit 5; else the router's `mtxPqzPoolExclude` (CTR-GOV-0034) | no | `BIT(5)`, error `MissingRole(uint8,bytes32)` as `freeze` | the router's `gov_router` row |

**Which round moves the node's rows** (clarification 2026-12-06, from the L2 plan). The node's allow-lists equal
`selector_audit/` in both directions (AGENTS.md "Node"; the tests of the node's `guard.rs` read its files). So the
commit that moves `selector_audit/` or `typed_ops.json` adds the node rows those tests read: the `typed.rs`
`TYPED` / `PLAIN` row and its `guard.rs` rule, as [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md) puts the two
`gov_router` rows in the router's release. "The node's round" in the table keeps the rest: the job kinds, the
relayer's checks and the reads of NODE-JOB-0030 (PQP-0094).

## 9. The `OFFCHAIN` path (BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0060"></a>**PQP-0060 — Who verifies.** A `PRECOMPILE` pool token calls the precompile with `(op, statement,
proof)`; an `OFFCHAIN` pool token never calls it and checks the inline `PqzVerdict` (CTR-PQZ-0029's `_check`, in its
order) over the same statement and proof. Every pool proof goes one of these two ways; there is no Solidity Ligero
verifier (≈ 400–530 M gas [estimate]). On a chain without the PQZ precompile the pool runs only on an `OFFCHAIN` token,
whose verifier UA's verdict decides soundness: a dishonest verifier can drain the pool (T27, accepted, ruling 13): the
maximum loss is the token's, `min(totalShielded, maxShielded) · shieldScale`, now including every note in the pool. On
`OFFCHAIN` "ragequit is always open" holds against the issuer, not against the verifier: with no verdict nothing leaves
the pool, ragequit included (review E-14; T27's own consequence, stated).

<a id="PQP-0061"></a>**PQP-0061 — The verdict for a pool entry.** The token's `_check` for a pool proof compares field 2
(`proofSystemId`) with `poolPsid`, not the token's PQZL id (`PqzVerdictMismatch(2)` otherwise); the statement hash is
over the statement the token built (§7), the proof hash over the calldata proof. The deposit's step 1 is an op-1 debit
and keeps **the token's own id** (its PQZL id, or its PQZH value id on a PQZH value token; review A-17). **Verifier fee**
(review A-12, CTR-PQZ-0036): step 1 pays op 1's `verifierFee` as op 1 does; every other pool entry carries none (its
statements have no fee word; the verifier service checks a fee only inside its statement rebuild, VS-0018 step 6, and
its request carries no fee field); a verifier paid for
pool proofs is paid off chain by whoever requests the verdict (a relayer, PQP-0094) — a controller call. Pool statement
views `poolDepositHiddenStatement(t, commitment, delivery, binding)` (the binding word as op 1's view, verifier-service
review R1-24), `poolNoteInStatement(PqzPoolNoteIn n)` (the token computes
`ctx` from the struct, as every view; Fable re-review R-7),
`poolWithdrawStatement(w)`, `poolWithdrawHiddenStatement(w, out)`, `poolStepAStatement(w)`,
`poolStepBStatement(b, out)`, `poolLinkStatement(l, link)`, `poolRagequitStatement(r, out)` return the exact bytes (and serve the SDK's proving and its
cross-check). The four views that take a packed ciphertext field (`poolWithdrawHiddenStatement`, `poolStepBStatement`,
`poolLinkStatement`, `poolRagequitStatement`; owner 2026-12-07; BUILT on branch `pqz-pool-l2`, UNAUDITED) decode it with the entry's packed-field
decoder of [PQP-0027](#PQP-0027): a present field of the wrong length reverts `BadPayload()`, a coefficient `≥ q`
`PoolNotCanonical()`; a field has no unused bit at a pool set (PQP-0027's assertion and its Change).
Tests: those two refusals at each view, a `PqzSet` whose `N·PACK_BITS` is not a multiple of 8 failing that assertion (its
negative, a mutant), and a successful view's bytes equal to
the independent statement builder's (`pqz-stmt`). The parity is of argument decoding and statement construction only: a
view does not repeat an entry's authorization, balance or state checks.

## 10. Gas (BUILT on branch `pqz-pool-l2`, UNAUDITED: forge pins and the calibrated schedule; the chain measurements SPECIFIED)

The SDK's pricing items of this section (a PQZH value token's step 1 as the SDK prices it, the continuations priced before the first spend) are in the [SDK file](2026-11-30-pqz-anonymity-sdk.md)'s §10; the rows below are the contract's figures they read.

Regular gas = `max(15,000 + 64 · calldata, 15,000 + 16 · calldata + precompile + execution)` against
2^24; regular + state against the chain's block gas limit (ARCH-POS-0033). Rows at the design set `n2304-kmax4096`, layout
L3, `PRECOMPILE` with the ML-DSA precompile (≈ 0.24 M per depositor signature), the `R_REG` price; "spike" = the
spike's measured proof bytes and computed gas ([measured] bytes, [computed] gas,
`pqz-core/research/pool-spike/runs/2026-11-30-layouts.txt`, whose calldata counts the proof, the ciphertexts and its
fields: 548 B for the withdraws, `RQ_FIELDS` = 3,633 B for the ragequits and `NOTE_IN_FIELDS` = 3,569 B for step 2, both
with a 3,309 B depositor signature, `src/bin/pool_measure.rs`); "this spec" replaces each row's spike fields once by its
final ABI and adds the parts of the byte table below; a floor-bound row's figure is its calldata floor at
`max_proof_len` with the packed wire form and the counted ABI (§10.1) [computed], Cauchy, `PRECOMPILE` unless named
(review A-3, A-4; Codex ALL-21: the ragequit rows
counted their signature twice and step 2 kept one it no longer has). **The key chain** (PQP-0011, owner 2026-12-02)
adds two permutations to every withdraw, step A, the merged hidden withdraw and the `C0` ragequit: its row in the byte
table, and the rows that carry it name it; step 1, step 2, step B, the link transaction and the exclusion do not move
[estimate, until the L0 build measures the proofs]. State gas: 97,920 per new
slot, SSTORE2 ≈ 1,530 per byte [measured, `pqz-pack.md`].

| Part this spec adds (beyond the spike's calldata) | Bytes | At the floor (64 / B) |
|---|---|---|
| the verdict parameter, empty on `PRECOMPILE` (CTR-PQZ-0029) | 480 | +0.03 M |
| a withdraw's named struct beyond its 548 B (offsets, salt, every named field; the verdict apart) [computed, §10.1] | 512 public, 608 step A, 992 merged (with `out`'s heads) | +32,768; +38,912; +63,488 |
| a ragequit's struct, `out` and `poolAuth` against `RQ_FIELDS` (its signature already counted; the verdict apart) [computed] | +1,011 | +64,704 |
| step 2's struct (`PqzPoolNoteIn`, 260 B with selector and proof offsets) against `NOTE_IN_FIELDS` (no signature) [computed] | −3,309 | −211,776 |
| a delivery (`kemCt` 1,600, `sealedNote` 133, `creatorMemo` 81, ABI) beyond the empty one [computed] | 1,856 | +118,784 |
| openings `O_t ‖ O_a` (opening token, CTR-PQZ-0040), 1,632 B of ABI each [computed] | 3,264 | +208,896 |
| a filled verdict with a single-key `mldsa65` verifier signature (`OFFCHAIN`); a versioned flat `msig` of `k` members `32 + 3,520·k` [computed] | +3,328 | +212,992 |
| an association path (`A1`) | 15,696 of proof [measured, (b) − (a)] | +1.00 M |
| the auditor link in the withdraw (PQP-0036): `label = H_6(π; n)` and `linkCommit = C_12(…)`, two permutations, and 72 B of statement | ≈ 1,500 | ≈ +0.1 M |
| the hash against the spike: the `LINEAGE` nullifier one permutation fewer; `CREATOR` two more (`H_8`, the pad) | ∓ ≈ 0.7 rows each | ∓ ≈ 0.05 M each |
| the key chain (PQP-0011): `ak = H_13(ask)` and `o = C_14(ak, nk)`, two permutations, in every withdraw, step A, the merged hidden withdraw and the `C0` ragequit | ≈ 1,000–1,600 of proof | ≈ +0.06–0.10 M where the floor binds; less where the standard side binds |

| Entry | Spike | This spec, regular | Headroom under 2^24 | State (EIP-8037) | Binds |
|---|---|---|---|---|---|
| Step 1, op 1 to the sink, `ALL` | op 1 with auditor 9.17 M / 21.44 M state [measured, pq-zero-knowledge.md §9.3] | ≈ 9.3 M (+ commitment, records; a delivery + 0.03 M) | ≈ 7.4 M | ≈ 22.0 M; + ≈ 2.9 M with a delivery | standard |
| Step 1, `CHAIN_DERIVED`, `poolAssocStep() = 1` (the ML-DSA precompile) | — | ≈ 14.9 M (+ the association insert, 5,545,511 [measured, `runs/2026-11-30-hashfix.txt`]; the leaf `H_5(H_6(π; n))`, two permutations, not counted here: §10.1) | ≈ 1.9 M | ≈ 22.0 M (+ delivery) | standard |
| Step 2, `R_NOTE_IN` | 203,080 B, 13.24 M | 13,263,768 (Poseidon2 13,400,984) | 3,513,448 | ≈ 0.4 M, plus the slots it may create wherever it lands: maximum additional state gas 293,760 ([fresh slots](#fresh-slots)), less the known-state deductions of the [admission rule](#admission); the first note-tree insert was ≈ 6.7 M before the lazy rule | floor |
| Step 2, `CHAIN_DERIVED`, `poolAssocStep() = 2` (Poseidon2 matrix) | — | ≈ 15.4 M: the standard side ≈ 12.35 M less the Cauchy insert 5.55 M, plus the note insert 3.99 M, the association write ≈ 4.4 M (32 compressions as the insert, 64 sibling reads, 66 node writes with the level-0 node, Codex ALL-11) and the leaf `H_5(H_6(π; n))` in Solidity, 2 × 89,490: 12,350,000 − 5,545,534 + 3,988,498 + 4,400,000 + 178,980 = 15,371,944 [estimate; the spike's 12.35 M itemises neither hash, the statement's `H_6` and the write's `H_5` are each charged once; Fable's ≈ 14.8 M counts two frontier inserts]; the floor 13,400,984 | ≈ 1.4 M | ≈ 0.9 M, plus the slots it may create wherever it lands: maximum additional state gas 6,952,320 ([fresh slots](#fresh-slots), the association path's 66 among them, Codex RR-16), less the known-state deductions of the [admission rule](#admission); the first deposit was ≈ 13.6 M before the lazy rule took 62 note-frontier slots, 6,071,040, off it | standard |
| Public deposit | — | ≈ 6.4 M (insert + 4 permutations + signature); `CHAIN_DERIVED` ≈ 12.1 M | ≥ 4.7 M | ≈ 0.6 M (+ delivery) | standard |
| Withdraw, public, `ALL` (with the key chain) | 186,264 B, 11.97 M | 12,254,104; a `CREATOR` pass 12,372,888 | 4,523,112 | ≈ 0.4 M | floor (with op 13) |
| Withdraw, public, association (with the key chain) | 201,960 B, 12.98 M | 13,360,024; a `CREATOR` pass 13,478,808 | 3,417,192 | ≈ 0.4 M | floor |
| Withdraw, public, + link commitment (PQP-0036; with the key chain) | — | `ALL` 12,254,104 (`LINEAGE`), 12,393,368 (`CREATOR`); association 13,360,024, 13,499,288 | 4,383,848; 3,277,928 | ≈ 0.5 M | floor |
| The link transaction (PQP-0029, op 14) | `R_NOTE_OUT`'s shape, 202,856 B, 14.21 M | 14,132,120 (one leg, no openings); a single-key `mldsa65` verdict 14,345,112 | 2,645,096 | the ciphertext payload only: 20,410,200 (13,340 B as stored; ≈ 28.5 M before priced its 18,560 B `be8` size); with the SSTORE2 account (183,600), its `STOP` byte (1,530) and the `spendKey` (97,920) at least 20,693,250, before the link record, the spend event and the payments ([fresh slots](#fresh-slots)) | floor |
| **Merged hidden withdraw** (`U1`, `LINEAGE`; `PRECOMPILE`, Cauchy only, PQP-0003; with the key chain) | 227,112 B, **15.78 M** | **15,772,568** | **1,004,648** at the floor (an open owner question, §18 Q7) | the payout blob (§10.1: 13,621 B, 20,840,130), plus what §10.1 adds to it | floor; `7825-margin`, 4,648 under its boundary (PQP-0053's per-shape check; the former `floor-bound` figures 6,318,604 `U0` / 6,353,932 `U1` are historical) |
| Merged hidden, `CREATOR` (with the key chain) | 225,656 B, 15.69 M | 15,772,568; a pass delivery 15,891,352 | 1,004,648; **885,864** at the floor (open, §18 Q7) | as above (+ delivery) | floor; basic `7825-margin`, the pass `floor-bound` (PQP-0053) |
| Merged hidden, forms PQP-0003 sends to two steps (Codex ALL-22; with the key chain) | — | Poseidon2 matrix 16,325,528 (no pass) to 16,444,312 (`CREATOR` pass); `OFFCHAIN` Cauchy with both openings 16,194,456 (a single-key `mldsa65` verdict) to 16,778,136 (a `CREATOR` pass and a versioned `msig` verdict of three `mldsa65` members) | 451,688 … 920 over | | floor |
| Merged hidden with an association path | — | no merged relation carries an association path | — : the two-step form (PQP-0003) | | — |
| Step A, association (with the key chain) | 186,808 B, 12.01 M (no `A1`) | 13,366,168 (`LINEAGE`), 13,505,432 (`CREATOR`); a `CREATOR` pass 13,624,216; + link commitment 13,505,432 (the link transaction apart) | 3,411,048 … 3,153,000 | ≈ 0.5 M | floor |
| Step B, `R_NOTE_OUT` | 202,856 B, 14.21 M | 14,168,984 (`U1`); a single-key `mldsa65` verdict 14,381,976; an opening token (always `OFFCHAIN`) with an EOA verdict 14,384,024, with an `mldsa65` verdict 14,590,872 | ≥ 2,186,344 | the payout blob (§10.1: 20,840,130; opening token 46,152,450, with the auditor), plus what §10.1 adds to it | floor |
| Ragequit, public | 165,064 B, 10.81 M (`poolAuth` included) | 11,101,080; Poseidon2 `C0` 11,240,344 | ≥ 5,536,872 | ≈ 0.2 M | floor |
| Ragequit, hidden | 205,264 B, 14.58 M (`poolAuth` included) | 14,541,720 (`U1`); a single-key `mldsa65` verdict 14,754,712; an opening token with an EOA verdict 14,756,760, with an `mldsa65` verdict 14,963,608; Poseidon2 `C0` up to 15,102,872 | ≥ 1,674,344 | as step B | floor |
| Exclusion | — | ≈ 9.2 M (64 compressions at 142,423 [measured]); where `poolAssocStep() = 2` ≈ 4.4 M (stored nodes, 32 compressions at the Poseidon2 matrix) [estimate] | ≈ 7.5 M | ≈ 0 | standard |
| Exclusion, relayed (`mtxPqzPoolExclude`, CTR-GOV-0034) | — | the row above + the router's pipeline ≈ 0.1 M + the holder's signature (an `mldsa65` holder ≈ 0.24 M on the ML-DSA precompile, ≈ 5.81 M cached without it) + the path's calldata (2,048 B, ≈ 0.03 M standard) [estimate]: ≈ 9.6 M where `poolAssocStep() = 1` (the precompile is there), ≈ 10.4 M where 2 | ≥ 6.4 M | ≈ 0.1 M (the router's nonce slot on first use) | standard |
| ASP root (`mtxPoolPostAspRoot`) | — | ≈ 0.05 M (the struct and a ring write) + the ASP's signature (≈ 0.24 M on the precompile, ≈ 5.81 M cached without it) [estimate] | ≥ 10.9 M | ≈ 0.1 M for each of the first 30 ring slots | standard |

Other sets [computed: the floors at `max_proof_len` with the packed wire form and the counted ABI, Cauchy, `U1`,
`PRECOMPILE` unless named]: `n2048-kmax1024` merged 14,893,976 (1,883,240 under; a `CREATOR` pass 15,012,760, the worst
`PRECOMPILE` Cauchy row, 1,764,456 under), step A with association 12,682,136 (`LINEAGE`) and 12,821,400 (`CREATOR`),
`R_NOTE_IN` 12,438,424, step B 13,044,632, the link transaction 13,007,768, ragequit hidden 13,558,680 (`LINEAGE`) and
13,419,416 (`CREATOR`); `n2560-kmax16384` step A 13,144,984 (association 14,619,544 and 14,783,384; the dearest,
Poseidon2 with association, the link commitment and a `CREATOR` pass, 16,268,184, 509,032 under), step B 15,975,320
(801,896 under; a single-key `mldsa65` verdict 16,188,312, 588,904; an opening token with an EOA verdict 16,190,360,
586,856, with an `mldsa65` verdict 16,397,208, 380,008), `R_NOTE_IN` 15,053,720 (1,723,496 under), the hidden ragequit
by shape in the table below, and the link transaction 15,936,408 (840,808 under) with a ciphertext payload of
24,633,000 of state (16,100 B stored; 20,608 B is its `be8` size), at least 24,916,050 with the account, its `STOP` byte
and the `spendKey` (as the design-set row). The merged circuit at `n2560-kmax16384` is 18.03 M on the spike's fields
and 18,144,152 to 18,307,992 with the counted ABI: two transactions (PQP-0028).

<a id="ragequit-n2560"></a>**The hidden ragequit at `n2560-kmax16384`**, by shape (the customer-chain limit of ruling
17) [computed: floors at the generated `max_proof_len` with the packed wire form and the counted ABI; the depositor a
single-key ML-DSA-65 holder, its 3,309 B signature padded to 3,328 B, since PQP-0030 requires a CTR-PQZ-0012 holder and no
EOA depositor exists; each opening adds 1,632 B, an EOA verdict 96 B and a single-key `mldsa65` verdict 3,328 B; an
opening token is `OFFCHAIN`, with two openings under the auditor copy and one without; `C0` is `LINEAGE`, `C1`
`CREATOR`; the Poseidon2 matrix's `C1` proof bound equals the Cauchy one, so its `C1` rows are the Cauchy rows; key
class and verification path are separate properties, Fable re-review R-7]:

| Matrix, `C`, auditor leg | Openings | Verification, verdict signer | Floor | Against 2^24 |
|---|---|---|---|---|
| Cauchy `C0`, `U1` | 0 | `PRECOMPILE`, empty | 16,538,520 | 238,696 under |
| Cauchy `C1`, `U1` | 0 | `PRECOMPILE`, empty | 16,374,680 | 402,536 under |
| Poseidon2 `C0`, `U1` | 0 | `PRECOMPILE`, empty | 16,704,408 | 72,808 under |
| Cauchy `C0`, `U1` | 0 | `OFFCHAIN`, single-key `mldsa65` | 16,751,512 | 25,704 under |
| Cauchy `C1`, `U1` | 0 | `OFFCHAIN`, single-key `mldsa65` | 16,587,672 | 189,544 under |
| Poseidon2 `C0`, `U1` | 0 | `OFFCHAIN`, single-key `mldsa65` | 16,917,400 | **140,184 over** |
| Cauchy `C0`, `U1` | 2 | `OFFCHAIN`, EOA | 16,753,560 | 23,656 under |
| Cauchy `C1`, `U1` | 2 | `OFFCHAIN`, EOA | 16,589,720 | 187,496 under |
| Poseidon2 `C0`, `U1` | 2 | `OFFCHAIN`, EOA | 16,919,448 | **142,232 over** |
| Cauchy `C1`, `U0` | 1 | `OFFCHAIN`, single-key `mldsa65` | 16,683,928 | 93,288 under |
| Cauchy `C1`, `U1` | 2 | `OFFCHAIN`, single-key `mldsa65` | 16,796,568 | **19,352 over** |
| Cauchy `C0`, `U1` | 2 | `OFFCHAIN`, single-key `mldsa65` | 16,960,408 | **183,192 over** |
| Poseidon2 `C0`, `U1` | 2 | `OFFCHAIN`, single-key `mldsa65` | 17,126,296 | **349,080 over** |

The listed hidden shape exceeds the budget at maximum proof length. If the chosen exit fails its applicable fit
check, the SDK returns `AnonExitUnfit` with zero sends (over only with its verdict lists: `NO_FITTING_PATH`,
[PQP-0098](2026-11-30-pqz-anonymity-sdk.md#PQP-0098)). A public ragequit requires a separate choice, fit check, proof
and depositor authorization. A floor under 2^24 is not yet a fit: the standard side (the verify price or the
verdict's checks, and the depositor's authorization, PQP-0053) and the block (the payout blob, §10.1) are checked before
the SDK admits that hidden payout (the SDK file's §10).

- **The calibration** (PQP-0053) sets every precompile price, one per schedule key, and checks it against every eligible
  shape of that key under the shape's own kind, keeping every disposition. At the design set the merged withdraw's
  basic shapes are `7825-margin` and its `CREATOR` pass shapes `floor-bound`; PQP-0053 gives their figures and pins (the
  former single `floor-bound` figure, 6,318,604 `U0` / 6,353,932 `U1`, is historical). A price above a `floor-bound`
  shape's figure goes to the owner with its numbers and `POOL_MERGED_WITHDRAW` keeps its value until the owner rules;
  each merged shape's headroom at the calibrated price goes before the owner (§18 Q7, open); the calibration is L1's
  exit gate (PQP-0003).
- **`OFFCHAIN`:** the standard side loses the precompile row and gains the verdict (480 B empty, ≈ 3.8 KB with an
  `mldsa65` signature, and its check, 38–53 k for an EOA verifier [measured, §9.3 there]); the floor-bound rows move by
  the bytes above.
- **Without the ML-DSA precompile** a depositor signature is the Solidity verifier, ≈ 5.81 M on the cached key
  [measured, CTR-UA-0023] (ML-DSA-44 4.11 M, FN-DSA-512 a 2.5 M budget): step 2 is unaffected (no signature); step 1 `ALL`
  ≈ 14.9 M fits; the floor-bound ragequit keeps its row (its standard side ≈ 12.8 M stays below the floor), so the
  hidden-payout ragequit fits (the measurement Q3 asked for, [computed]); step 1 under `CHAIN_DERIVED` with the
  association insert would be ≈ 20.4 M (ML-DSA-65), ≈ 18.7 M (ML-DSA-44), ≈ 17.1 M (FN-DSA-512), over 2^24, so on such
  a chain the insert moves to step 2 (`poolAssocStep() = 2`, owner, §18 Q5) and step 1 is the `ALL` row's ≈ 14.9 M;
  the `CHAIN_DERIVED` public deposit there (Poseidon2 matrix: the note insert 3.99 M, the stored-node association write
  ≈ 4.4 M) is ≈ 14.8 M with ML-DSA-65 [estimate], under 2^24.
- **`OFFCHAIN` without the ML-DSA precompile** (review A-5; [computed] from the rows above, the precompile row the
  3.32 M estimate): a verdict's signatures are checked on the UA path (`requireAuthorized(verifier,
  PURPOSE_PQZ_VERDICT, …)`), so each costs its kind's Solidity verify: an EOA ≈ 0.04–0.05 M, FN-DSA-512 its 2.5 M
  budget, ML-DSA-44 ≈ 4.11 M, ML-DSA-65 ≈ 5.81 M (cached key) [measured, CTR-UA-0023]. An entry's standard side is its row
  less the precompile price plus those verifies: step 2 under `CHAIN_DERIVED` (`poolAssocStep() = 2`) ≈ 17.7 M with one
  `mldsa65` signature, over 2^24; step 2 under `ALL` ≈ 14.8 M with one and ≈ 20.7 M with two; the public withdraw
  ≈ 14.5 M and ≈ 20.4 M. **Stated limit:** on such a chain an `OFFCHAIN` pool token works only with a verifier whose
  verdict's verifies fit every entry it serves (EOA members; at most one ML-DSA signature outside `CHAIN_DERIVED`); the
  SDK prices this before the first irreversible step and shows the deposit availability (the SDK file's §10), so a
  funded step 1 meets an unfit step 2 only after the issuer changes the verifier (§18 Q9 = (a)).
- **Two more costs outside an `OFFCHAIN` verifier's bound** ([CTR-PQZ-0028, limits (c) and
  (d)](../../decisions/CTR-PQZ-0028.md#verifier-rest-figures); controller 2026-12-19; [measured] at `n2304-kmax4096`, step
  A's standard side without the link, 9,695,089 on a registry of one generation). **Stated limit:** a payee whose record an
  older generation of the registry line holds costs the walk to it, 9,717,397 / 9,735,535 / 9,971,497 with both payees in
  the first of two / three / sixteen generations. The payer avoids each payee's part separately: the fee recipient's with a
  native one or one of the token's own generation, the payout recipient's only with one of the token's own generation
  (step A reads its kind and scoped key whatever the fee recipient is). An auditor whose key an older generation holds costs the same walk, 12,254 / 20,904 /
  133,354, which the payer does not avoid: the issuer does, with an auditor registered in the token's own generation or a
  verifier below the edge of the bound; a successor registry costs 2,358 whatever anyone chooses. The entry names the
  verifier quorums with less headroom than that (no single key); since the re-review R2-1, `REST`'s 50,000 margin holds the
  two-generation part for every admitted verifier, and at sixteen generations the quorums with less than 85,712 of
  headroom remain (6 with ML-DSA in Solidity, 57 on its precompile; the earlier list is historical). Their holders may lose new step A withdraws at the
  verifier's caps; this walk alone does not close the ragequit, the deposits, a pending step B or link or, without the
  link, the public withdraw, each under its own limits (step 2 with `poolAssocStep() = 2`, the hidden ragequit at
  `n2560-kmax16384`, the holder's own signature check on a relayed entry). **Stated limit:** a named ASP that posts 30 roots with one first word makes step A 62,901 dearer (9,757,029); it
  can withhold its roots already, and the ragequit, which reads no ASP root, is the exit.

- **Blocks** (regular + state, at the design set with the auditor; §10.1's floors and blob bytes): the merged hidden
  withdraw is ≈ 36.6 M and step B on an opening token ≈ 60.5 M [computed], each before account creation, the records
  and any delivery, and step B before its verdict's signature; an op 1 is ≈ 30.6 M today. A chain whose block is below
  an entry's total cannot take it (the SDK refuses by name, ARCH-POS-0033's limits): step B's total is checked before
  step A, and the hidden ragequit's, which writes the same blob, when that payout is chosen.

- <a id="fresh-slots"></a>**Fresh slots at landing** (Codex ALL-23, RR-16; controller call 43 as changed by the lazy
  rule; 2026-12-07): an entry is priced before it lands, and other transactions can land first, so the SDK's inclusion
  check (regular + state against the block, ARCH-POS-0033) counts a slot as new unless it is non-zero in every state the
  entry can land in. A place that only goes from unwritten to written is priced on the current state, since a later
  landing only costs less: the counters (`nextIndex`, `rootCount`, `completionCount`, `spendCount`) and the note tree's
  root ring while it fills (its first 29 inserts: `z_32` takes the first entry at creation, PQP-0007). The slots an entry
  creates wherever it lands are in its steady row: the leaf (2) and, where the entry writes them, `spendKey`, the
  delivery entry, `pending[i]`, `entryPtr`, a non-zero `entryAuditorEpoch` (step B's before step A: the table) and the
  per-nullifier, step-A and link records. The places whose new slots depend on where the entry lands are budgeted up to
  the maxima below for every entry that can write them (PQP-0007, PQP-0009), less what the known state rules out (the
  admission rule after the sums):

  | Place | Written by | Budget | Why the current state does not bound it |
  |---|---|---|---|
  | the note frontier | every note insert | 2 slots | level `t`'s first use is index `2^t − 1`; step 1 reserves a leaf, not an index, so a step 2 priced at index 62, which reuses level 0, lands at 63, level 6's first use, when another insert takes 62 first |
  | the association frontier (`poolAssocStep() = 1`) | step 1, the public deposit | 2 | as the note frontier; and an exclusion can write `0^8` into `frontier[0]` (PQP-0037): insert leaf 0, exclude it at next index 1, insert leaves 1 and 2, and the insert at index 2 pays for both slots again |
  | the stored association path (`poolAssocStep() = 2`) | step 2, the public deposit | 66 (33 nodes) | completions land in any order, so a step 2 into an untouched subtree of a non-empty tree allocates its path below the existing root |
  | the association root ring | the entries that write the association tree | 2 | an exclusion restarts the window (PQP-0037) |
  | the completion log | step 2 | 1 | eight `uint32` to a slot: a new slot at position `8k`, or one entry later where the slot's first value is `depositNo` 0 |
  | the spend log's `spendEvent` bytes | every withdraw and ragequit, step A, the link, step B | 1 | 32 to a slot; step A's and the link's own entries move step B's position |
  | the recipient's queue header (`acct[ua][keyVersion]`, its `pendingCount` slot) | the merged withdraw, step B, the hidden ragequit | 1 | the first credit under a key version; the recipient can rotate its key after step A |
  | each public balance paid | fees and public payouts | 1 per recipient, and 1 for `UA_POOL`'s ERC-20 balance when a recipient is a UA-ledger account | a balance can be emptied before the entry lands, and a deferred entry's fee recipient is named when it is sent |
  | `entryAuditorEpoch[entryRef]` | step B with the auditor leg | 1 (97,920), charged once: before step A exactly when a successful landing of step A can record a non-zero epoch; after step A when its recorded epoch is non-zero (0: no word) | step A's struct binds no epoch: on a token created with bit 32 (auditor replacement, CTR-PQZ-0043) a replacement can apply between the preflight and step A, which then lands and records epoch one, and step B writes the word. A token that disabled replacement for good at epoch 0 (CTR-GOV-0031) records 0 in every step A; one that disabled it after a replacement applied keeps its non-zero epoch and the charge. Without bit 32 the epoch stays 0 and the word is never written |

  The deferred entries' **profile maxima** [computed, 97,920 a slot]: step 2 293,760 (3 slots), 6,952,320 where
  `poolAssocStep() = 2` (71); step B 195,840 (2), 391,680 with `feeB > 0` (4), each + 97,920 for the epoch word where
  the table charges it; the link 391,680 after step A (its event, two recipients and `UA_POOL`) and 489,600 after a
  public withdraw (three recipients). Before the lazy rule the first insert created all 32 frontier levels, ≈ 6.27 M
  [computed, 64 × 97,920]: the spike measures 6,658,560 → 587,520 of state at index 0 on its harness (68 → 6 slots).
  Nothing is pre-initialised at creation, whose own creation must fit first.

  <a id="admission"></a>**Admission counts what the known state allows** (Codex re-review A-2, E-2). A maximum is not a ground for refusal by
  itself. For each deferred transaction the SDK's admission check counts the distinct physical words that can go from
  zero to non-zero in a successful landing, given the token's immutable configuration, the committed amounts, the
  mandatory predecessors (a continuation lands only after its parent) and the known terminal or excluded state; the
  maxima hold wherever ordering, rotation or redirection can reach them [computed, 97,920 a word]:

  | Known for the continuation | Effect on its budget |
  |---|---|
  | step 1 takes the last reservation, at next index `2^32 − 1`, with no other reservation outstanding | its step 2 can only take the terminal index, where `APPEND` returns the root alone and writes no frontier word: −195,840 |
  | a pending deposit is already excluded when its step 2 is priced (stored-node profile, `poolAssocStep() = 2`) | step 2 writes neither the 66 association-path words nor the two ring words: −6,658,560; before step 1 lands the record can still be admitted, and the full budget stays |
  | the keyed association root's two physical words stay non-zero through the landing | at most 64 of the 66 path words can be fresh, 6,266,880; the ring is apart, and restarting its valid window alone does not show that a physical ring word was cleared |
  | a link after step A pays `fee = feeL = 0` | of its four variable words only the packed spend-event word can be fresh: −293,760; with one positive fee at most three words, 293,760, a new `UA_POOL` balance included |
  | a link or step B follows its landed parent spend | the parent advanced `spendCount` already, so its first zero-to-non-zero write is not charged again; likewise a known `depositNo = 0` cannot itself make a zero packed completion-log word non-zero |

  Ordinary reordering still counts: a non-terminal completion priced at next index 62 can land at 63 and need both
  frontier words (the SDK file's refusal pins; its admission pin is the terminal reservation).
- **Initialisation:** the sink key is stored once per chain and set by the deploy script, ≈ 28 M of state gas
  (18,433 B) [estimate], not per token (owner 2026-12-01, review A-10); a token's creation reads its pointer from the
  release's environment, checks it against the expansion (PQP-0005, under 1 M regular [estimate]) and must fit the chain's
  block, measured in the build.

Gas pins (forge, `isolate = true`) per entry and set move only with old → new figures in the commit; `reference/`,
`sdk_gas/` gain a row per entry (regular, state, total) per profile and key class, the worst row per set named.

### 10.1 After the Merkle hash op, lazy frontier writes and the packed wire form (BUILT on branch `pqz-pool-l2`, UNAUDITED; figures marked [estimate] stay so until measured)

Owner 2026-12-07 ([ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change of 2026-12-07). The standard-bound rows of
§10's table were computed with the Solidity insert that writes every zero-bit node and stay the record of that state
until this layer's build measures its own; its floor-bound rows and its other sets are the floors with this
subsection's packed widths and counted ABI. Where a figure here differs, this subsection holds. State gas counts
against the block only, never against 2^24 (ARCH-POS-0033).

**The insert** [measured, the insert spike §3, §5: its harness at `n2304-kmax4096`, which keeps digests in its own
packing and stores no leaf; research code]:

| Path | Regular, largest over the indices | At index 0 (the first insert) | At index 999 |
|---|---|---|---|
| Solidity, every zero-bit node written (before) | 5,545,534 Cauchy / 3,988,498 Poseidon2, at index 0 | the same + 6,658,560 state (68 slots) | 5,379,350 |
| Solidity, lazy: the software path (PQP-0007) | 4,893,409 / 3,336,385, at index `2^32 − 3` | 4,690,878 + 587,520 state (6 slots) | 4,745,294 |
| op 13 `APPEND`, lazy: the EVM side, before the op's price | 247,148, both matrices, at index `2^32 − 3` (2 cold reads per set bit) | 103,204 + 587,520 state | 140,976 |

The lazy rule alone saves 854,656 regular and 6,071,040 state at index 0 and 634,056 regular at index 999 on the
Solidity path; the saving falls to zero as the index fills. The op path saves 5.30 M (Cauchy) and 3.74 M
(Poseidon2) of regular gas before its price, worst case against worst case; its price is PQP-0054's, a spike
measurement of 88,000 and 130,000 at this set until the calibration. Not measured: the EVM side at the other two
sets and in this layer's own layout; whether the node keeps the precompile's address warm (a cold call costs 3,124
more).

**The packed wire form** (PQP-0027) [computed from the stored-form lengths, each field padded to a 32-byte word by the
ABI]:

| Set | Two `v` legs: `be8` → packed, bytes saved, at the floor | One `v` leg: bytes saved, at the floor |
|---|---|---|
| `n2048-kmax1024` | 16,640 → 10,944: 5,696 B, −364,544 | 5,664 B, −362,496 |
| `n2304-kmax4096` | 18,688 → 13,440: 5,248 B, −335,872 | 5,216 B, −333,824 |
| `n2560-kmax16384` | 20,736 → 16,256: 4,480 B, −286,720 | 4,480 B, −286,720 |

The standard side loses 16 gas per byte saved, stops packing the ciphertext for the blob and starts expanding it for
the statement; that codec's gas is not measured.

**The ABI bytes** [computed from the structs of §6, `PqzOpening`, `PqzSignedVerdict` and `UASig`], beside the padded
proof and ciphertext fields. Op 10 has 2,020 B: the selector and 63 words (4 outer offsets, 19 of `w`'s head, 7 of the
empty delivery, 18 of `out` with empty openings and its lengths, the proof's length, 14 of the empty verdict), 1,472 B
more than the spike's 548. Step A has 1,636 B. A populated delivery adds 1,856 B. On an `OFFCHAIN` token only, each
populated opening adds 1,632 B and a versioned flat `msig` verdict of `k` `mldsa65` members `32 + 3,520·k` B. The
merged form's shapes (Cauchy, `PRECOMPILE`: no opening, an empty verdict), calldata and floor at `max_proof_len`;
`LINEAGE` and a `CREATOR` withdraw without a pass share the basic figures:

| Set | `U0`, basic | `U1`, basic | `U0`, pass delivery | `U1`, pass delivery |
|---|---|---|---|---|
| `n2048-kmax1024` | 232,388 B, 14,887,832 | 232,484 B, 14,893,976 | 234,244 B, 15,006,616 | 234,340 B, 15,012,760 |
| `n2304-kmax4096` | 245,380 B, 15,719,320 | 246,212 B, 15,772,568 | 247,236 B, 15,838,104 | 248,068 B, 15,891,352 |

<a id="payout-blob"></a>**The payout blob** (PQP-0027's complete layout) [computed]. With `K` the bytes of a packed `u`,
`V` of a packed `v`, `a` 1 with the auditor copy, `n = 1 + a` and `o` 1 on an opening token, its payload is
`16 + K + (2 + a)·V + 32 + (33 + 8n) + o·(K + 1,648n)` bytes, at 1,530 of state gas each:

| Layout | `n2048-kmax1024` | `n2304-kmax4096` | `n2560-kmax16384` |
|---|---|---|---|
| ordinary, no auditor | 11,009 B, 16,843,770 | 13,521 B, 20,687,130 | 16,289 B, 24,922,170 |
| ordinary, auditor | 11,101 B, 16,984,530 | 13,621 B, 20,840,130 | 16,397 B, 25,087,410 |
| opening token, no auditor | 23,409 B, 35,815,770 | 28,417 B, 43,478,010 | 33,937 B, 51,923,610 |
| opening token, auditor | 25,149 B, 38,477,970 | 30,165 B, 46,152,450 | 35,693 B, 54,610,290 |

To a payout's state gas add SSTORE2's one `STOP` byte (1,530), the account creation, the entry's new records and, in
the transaction that writes one, the delivery. The link's blob is its two fields alone, 13,340 B (20,410,200, the
ciphertext payload only) at the design set and 16,100 B (24,633,000) at `n2560-kmax16384`, plus the same `STOP` byte
and the rest of PQP-0036's transaction total.

**Ops 9 and 10 at the design set**, the dearest row of each [estimate: the insert spike §4 for the first two
columns, then this subsection's bytes; verify at the ring spike's p99, 21.6 / 25.3 ms for op 9 and 24.6 / 28.1 ms
for op 10, not calibrated prices]:

| Entry | Matrix | Before (Solidity insert) | With op 13 (`APPEND`) | + packed wire | with the counted ABI, basic | + a `CREATOR` pass delivery |
|---|---|---|---|---|---|---|
| op 9, `WITHDRAW-COMMIT` `A1C1L1U0` | Cauchy | 17,072,492 | 13,435,800 | — | 13,505,432 | 13,624,216 |
| op 9, the same | Poseidon2 | 17,102,928 | 14,265,240 | — | 14,334,872 | 14,453,656 |
| op 10, `WITHDRAW-HIDDEN` `A0C1L0U1` | Cauchy | 18,836,100 | 16,014,232 | 15,678,360 | 15,772,568 | 15,891,352 |
| op 10, the same | Poseidon2 | 18,722,816 | 16,567,192 | 16,231,320 | 16,325,528 | 16,444,312 |

From "with op 13" on, every cell is the calldata floor, which binds: the standard side sits 0.6–2.5 M under it, so
neither the op's price nor the codec moves an entry unless it exceeds that. Under 2^24 (16,777,216), op 10 Cauchy
keeps 1,098,856, 1,004,648 and 885,864; op 10 Poseidon2 keeps 545,896, 451,688 and 332,904, a form that is two-step
(PQP-0003). Without the op (the software path at the same verify price) op 9 is 16,420,367 / 16,450,815 and op 10 is
over 2^24; no `PRECOMPILE` pool token is in that case (PQP-0054's schedule check), and an `OFFCHAIN` token pays no
verify price.

<a id="tree-writes"></a>**The tree writes of each entry**, the hash work a gas row counts (PQP-0053 reads this table). A
`PRECOMPILE` token makes each by the op, an `OFFCHAIN` token by the Solidity library (PQP-0007):

| Entry | Note tree | Association tree (`CHAIN_DERIVED`) |
|---|---|---|
| step 1 (op 1) | none | one `APPEND` where `poolAssocStep() = 1` |
| step 2 (op 8) | one `APPEND` | one `PATH` where 2, unless the record is excluded |
| public deposit | one `APPEND` | one `APPEND` where 1, one `PATH` where 2 |
| public withdraw, step A (op 9) | one `APPEND` (the change) | none |
| merged hidden withdraw (op 10) | one `APPEND` (the change) | none |
| step B, both ragequits, the link (ops 11, 12, 14) | none | none |
| exclusion of an inserted leaf | none | two `PATH` where 1, one where 2 |
| exclusion of a record without a leaf | none | none |

**Other entries** [estimate, not recomputed by the spike]: a row whose standard side holds a frontier insert loses
it on the op path: the public deposit ≈ 6.4 M → ≈ 1.2 M; step 1 under `CHAIN_DERIVED` with `poolAssocStep() = 1`
≈ 14.9 M → ≈ 9.91 M (Cauchy, the ML-DSA precompile: the `ALL` step 1's ≈ 9.3 M, one `APPEND` at 247,148 + 88,000,
and the leaf `H_5(H_6(π; n))` at 2 × 138,147, each hash charged once); a floor-bound row (step 2, the withdraws) keeps its floor. Step B, the hidden ragequit and the
link lose the packed form's bytes at their floor (≈ 0.33 M at the design set; §10's rows hold them). At
`n2560-kmax16384` the hidden ragequit's Poseidon2 `C0` row, `over-cap` in `pool-ceilings.json` at 263,761 B, is
260,772 B with the packed form and the counted ABI (`U1`, `PRECOMPILE`, an empty verdict), a floor of 16,704,408,
72,808 inside 2^24 [computed]; with a single-key `mldsa65` verdict, or with two openings, it is over (§10's [table](#ragequit-n2560)). The public ragequit carries no ciphertext and does not move.

**The association tree's writes with `PATH`** (PQP-0007) [estimate; `PATH` is not measured: its price is taken as
`APPEND`'s spike figure at the design set, 88,000 Cauchy and 130,000 Poseidon2, and the EVM side of a stored-node
write as the ≈ 1.4 M that §10's ≈ 4.4 M leaves after its 32 Poseidon2 compressions at 93,766; the token's own
permutations at their Solidity figures, 138,147 Cauchy and 89,490 Poseidon2 [measured,
`pqz-core/research/pool-spike/runs/2026-11-30-fix-forge.txt`]]:

| Entry | Before (§10) | With `PATH` | Note |
|---|---|---|---|
| the stored-node association write alone (`poolAssocStep() = 2`) | ≈ 4.4 M (Poseidon2) | ≈ 1.5 M, either matrix | 64 slot reads, 66 slot writes, one call |
| step 2, `CHAIN_DERIVED`, `poolAssocStep() = 2` | ≈ 15.4 M, standard | 13,400,984, floor-bound | the standard side ≈ 8.89 M: ≈ 12.35 M less the Cauchy insert, plus the note `APPEND` ≈ 0.4 M, the write ≈ 1.5 M and the leaf's `H_6` and `H_5` once each: 12,350,000 − 5,545,534 + (247,148 + 130,000) + (1,399,488 + 130,000) + 2 × 89,490 = 8,890,082 (Cauchy, the hypothetical of PQP-0002, with 88,000 and 2 × 138,147: 8,903,396) |
| the `CHAIN_DERIVED` public deposit | ≈ 12.1 M; ≈ 14.8 M | ≈ 1.68 M where `poolAssocStep() = 1` (Cauchy: 12,100,000 − 2 × 5,545,534 + 2 × (247,148 + 88,000) = 1,679,228; the 12.1 M already holds the leaf's work); ≈ 8.3 M where 2 (≈ 14.8 M before) | where 2 the chain has no ML-DSA precompile: the ML-DSA-65 signature by the Solidity verifier, ≈ 5.81 M, remains |
| exclusion, `poolAssocStep() = 1` | ≈ 9.2 M (64 Solidity compressions) | ≈ 0.55 M Cauchy (≈ 0.54 M Poseidon2) | two calls, ≈ 0.1 M of entry and writes, and the first call's leaf `H_5(H_6(π; n))` in Solidity: 100,000 + 2 × 88,000 + 2 × 138,147 = 552,294 (Poseidon2 100,000 + 2 × 130,000 + 2 × 89,490 = 538,980) |
| exclusion, `poolAssocStep() = 2` | ≈ 4.4 M | ≈ 1.5 M | one call, the stored nodes rewritten |
| exclusion, relayed (CTR-GOV-0034) | ≈ 9.6 M; ≈ 10.4 M | ≈ 0.93 M where 1 (Cauchy: 552,294 + the router 100,000 + an `mldsa65` holder on the precompile 240,000 + 2,048 B × 16 = 925,062); ≈ 7.5 M where 2 | where 2 the chain has no ML-DSA precompile, so the holder's signature (≈ 5.81 M) is what remains |

An `OFFCHAIN` token has none of these `PATH` savings, and the "before" column is not its cost either: its row is
computed from its tree writes (the table above), each by the Solidity library with the lazy insert (at most 4,893,409
Cauchy and 3,336,385 Poseidon2 per `APPEND` [measured, above]), its verdict's cost in place of a verify price, and the
packed widths where it carries an output ciphertext. State gas does not move with `PATH`.

**Open items** (follow-ups for the plans; none is a code change of this spec):

1. **L0 / L1, before the full gate on the final core tree:** the self-test's move from op 13 to op 15 (owner
   2026-12-08), op 13 in both modes, the optimised compression with its differential
   test, op 15's new preimage, `POOL_SELFTEST` and the `SET_DIGEST` that follows, the four schedule prices and the
   schedule check, the native boundary's result length, the op's vector rows (PQP-0054) and its fuzz target (PQP-0111);
   and the part of the packed wire form the gate reads: the link's packed inputs in the vector generator, `clientkeys`'
   and `pqz_kat.py`'s own packing of them, the typed `ctx`, the link's statements, proofs and proof hashes, and the
   input-digest pins that depend on them (PQP-0027: op 14 only).
2. **The calibration** (the owner's timing run, PQP-0053): the op's four prices beside the verify prices (`PATH`'s native time has no measurement yet); then
   `pool_ceilings` regenerated by PQP-0053's rule, per entry and shape, and the codec's bound it asks for before this
   layer exists.
3. **This layer's build measures:** the `APPEND` insert's EVM side at the three sets in its own layout (PQP-0008's digests, the
   leaf stored); the cold or warm call; the wire codec; ops 8, 11, 12 and 14 with all three changes; the pins that
   move, old → new.
4. **The packed wire form lands in every other layer with the contract** (the rows the gate reads are item 1's): the
   contract's ABI and its tests; the encoders of `ua-rs` (PQP-0112) and the other signers; the SDK's builders; the
   node's named job fields and the bytes it rebuilds; the verifier service's statement rebuild from an entry's
   arguments; the remaining `clientkeys` encoders and vector rows that carry an output ciphertext; and the packed
   requests of `smartcontracts/vectors/pqz/verify_request.json`
   ([VS-0080](2026-11-30-pqz-verifier-service.md#VS-0080)). `requestId` hashes the entry's arguments (VS-0002, VS-0007), so a
   packed op 11 `out` gives a new `requestId` and `requestSig` over the same statement and proof; a hidden ragequit's
   `requestId` moves too, and its `poolAuth` does not. The specs of those layers take the form from PQP-0027 in their
   own fix rounds.
5. **Forms a measurement decides** (PQP-0003): the Poseidon2 merged form at `n2304-kmax4096` (the built ABI's bytes,
   the calibrated price, the codec) and at `n2048-kmax1024` (the calibrated price, the codec). A change of form is the
   owner's.
6. **`poolAssocStep()` and its `hashMatrix = 1` requirement** (PQP-0002, PQP-0003): with `APPEND` a step 1 that carries
   the association insert without the ML-DSA precompile is ≈ 15.51 M with ML-DSA-65, Cauchy [estimate: the `ALL`
   step 1 without the ML-DSA precompile, ≈ 14.9 M (≈ 20.4 M less the Solidity insert), plus one `APPEND` at 247,148 + 88,000 and the leaf `H_5(H_6(π; n))` at 2 × 138,147, each
   hash charged once], and with `PATH` a Cauchy step 2 where `poolAssocStep() = 2` is under its
   floor [estimate]. Both rules stay as they are until this layer's build measures the stored-node write's EVM side
   and step 1 with the association `APPEND`, and the owner rules.
7. **`PATH` is unmeasured:** its native time, its EVM side in each of the three uses of PQP-0007, and the exclusion's
   two-call cost; the rows of the table above are replaced by the build's.
8. **A structured Poseidon2 product in the native code** (it would lower the Poseidon2 prices of both modes); not built.
9. **The calibration's check per shape** (PQP-0053; code built later, from a plan): `pqz-core/nethermind/pool_ceilings.py`
   emits, per schedule key, every eligible shape (basic and `CREATOR` pass, with its auditor leg) with its kind and its
   figure as a bound on the scheduled `G_op`, the proof call's length charge on the expanded frame deducted once and, on
   a ragequit, the depositor's authorization in `E`; it drops the reduction to one figure per key (its `RANK` / `below`
   comparison); `pqz-core/nethermind/Calibrate/Pool.cs` checks the one scheduled price against every shape of its key
   under that shape's kind, records every disposition (a `7825-margin` raise and a `floor-bound` escalation side by
   side) and reports each merged shape's headroom at the calibrated price for the owner (the overview's §18 Q7); the
   L0/L1 plan's pins of the former single figure (6,318,604 / 6,353,932) become historical, and PQP-0053's two pins on
   the design-set Cauchy `CREATOR` `U1` key (scheduled 11,373,114 and 11,473,114) replace them.

## 11. Regulated kinds and `CHAIN_DERIVED` (BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0070"></a>**PQP-0070 — Admission.** On kinds 12 / 13, in every association mode (ruling 9 as changed by the
owner 2026-12-01: `CHAIN_DERIVED` is not required), a deposit (step 1 or public) follows the token's own rules for the
value it moves (review A-1): its depositor passes the receiver check applied to itself (`_regReceiver`: the lists, then
CTR-AS-0007's eligibility, the value staying its own inside the pool), otherwise `PoolNotAdmitted(ua)`, then the sender
rows (`_regSender`, whose lists are the same: not paused, not frozen, CTR-AS-0005, CTR-AS-0031; checked by the pool entry
whatever op 1's debit checks for step 1), where a pause and a freeze keep their own errors (`TokenPaused`, `Frozen`);
nothing moves on either. The receiver check runs first, so a list refusal is `PoolNotAdmitted`, not the hook's error
(review 2026-12-18, B-2). Admission is decided at step 1, so a freeze between the
steps leaves no credit half-admitted: step 2 lands, and the issuer may exclude (PQP-0037). Under `CHAIN_DERIVED`, where `poolAssocStep() = 1`
step 1 inserts the association leaf; where 2 step 2 inserts it from the admitted record without a new read, and not for
a record excluded in between (§18 Q5).

<a id="PQP-0071"></a>**PQP-0071 — What the issuer keeps and loses.** Exclusion by bit 5 with a non-zero `ref` (PQP-0037), its
association window restarted; ragequit stays open, so an excluded or frozen depositor exits publicly to its own account,
where `FREEZE` holds the value; under `CHAIN_DERIVED` the token is `CREATOR` (PQP-0002), so a deposit made for another
owner keeps its depositor's exit too (review A-2). Withdraw recipients pass the receiver check and fee recipients the
fee-recipient hook (§6's regulated checks; review A-4).
**`FORCE` does not reach value in the pool** (only the note's spend secret or the depositor's ragequit moves it): an accepted risk (ruling
9). **Neither `PAUSE` nor `FREEZE` is required** (owner 2026-11-30); the limits of a token without them are stated
(reviews A-19, E-5):

- **Without `FREEZE`** the token has no exclusion: only a holder of bit 5 calls `poolExclude`.
- **Without `PAUSE`** an exclusion can be delayed: its path must reproduce the current association root, and every
  deposit moves that root, so the excluded depositor (or anyone) can land one deposit ahead of each attempt
  (`PoolPathMismatch()`), one deposit per attempt, its value recoverable, while the excluded line's notes withdraw.
  **With `PAUSE`** the issuer's sequence is `PAUSE` → exclusions (open under `PAUSE`, no deposit moves the root) →
  `FREEZE` of the parties → resume; the exclusion checks neither bit's state, and there is no batch exclusion.
- **Freezing a UA does not reach its notes**: a withdraw carries no UA, so the issuer also excludes each
  `poolDepositAt(ua, i)`, one transaction each, each voiding every association proof in flight; notes the frozen
  party received from other depositors carry those depositors' labels and cannot be reached without excluding an
  uninvolved deposit.
- **Outside `CHAIN_DERIVED`** (kinds 12 / 13 under `ALL` or `NAMED_ASP`, ruling 9 as changed 2026-12-01; review
  R2-A-5) the issuer has no exclusion (PQP-0037 is `CHAIN_DERIVED` only), and under `NAMED_ASP` only the ASP's roots: a
  party frozen after it deposited withdraws its notes to any recipient that passes the receiver check, and nothing stops
  them leaving. The issuer accepts this with the mode it chooses at creation.
- An exclusion is visible before it lands and a withdraw needs no UA, so a watched holder can withdraw first unless
  the issuer submits privately (PQP-0094, PLANNED, covering the whole sequence).

## 14. The payment KEM record and the delivery record (part of §14; BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0080"></a>**PQP-0080 — The payment KEM record** is ZAP-0054's, the one definition both designs use (Zether anonymity spec
on branch `zether-anonymity`; owner 2026-11-30: PQZ anonymity takes its family 2): `UAPaymentKemRecord{bytes32 ua; uint8
family; uint64 version; uint8 scheme; bytes32 kemPkHash}` with `family = 2` (`PQZ_POOL`), its signing under
`PURPOSE_PAYMENT_KEM`, scheme 1 (ML-KEM-1024 + X25519), the per-family seed path (a root per UA, `u8(2)` in its
`info`, and a seed per version below it; review Z-1), the views and the
family-labelled delivery KDF are ZAP-0054's; nothing of it is restated here, and its rule moves to `accounts.md` when
built. (This replaces the earlier `bytes32 family`, seed path and KDF label of this spec.) That includes ZAP-0054's
version list (Zether spec, Codex ALL-9): per `(ua, family 2)` versions are write-once in any order and kept in
publication order, read through `paymentKemAt(ua, 2, version)`, `paymentKemCount(ua, 2)`, `paymentKemVersions(ua, 2,
from, n)` (`n ≤ 100`) and `paymentKemLatest(ua, 2)` (the last published, not the highest number); a payment request
names its version explicitly, and a restored wallet finds every own family-2 version, sparse or out of order, by count
and pages (PQP-0092). It includes ZAP-0054's **published payment requests** (owner 2026-12-02; owner: yes; optional):
`UAPaymentRequestRecord` with `family = 2` and `aK` the 64-byte address at the token's hash instance, its optional
`kemPkHash` (owner 2026-12-13, Codex L3L4 D-1: [ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash)'s field,
check and stated limit, nothing restated here),
`setPaymentRequest`, its views and its gas row, the same rule for both families; a published family-2 request is a
note-only request (PQP-0090): a hidden PQZ-account payout still takes an off-chain request with its payout-key bundle.
It includes ZAP-0054's **payment KEM entry at UA registration** (owner 2026-12-02; owner: yes): `register`'s
`attrs.paymentKems` carries the family-2 shared version (version 1) as a `UAPaymentKemAttr` with `family = 2`, checked
and stored as `setPaymentKemKey`, outside the PoP; its gas row, the auto-split into a following `setPaymentKemKey`, the
wallet's default (both families on, the user may switch one off; a group UA none, controller call 87) and the first-receive fallback are ZAP-0054's, one rule
for both families.

<a id="PQP-0081"></a>**PQP-0081 — The delivery record** (the PQZ anonymity spec's own plaintext and layout, ZAP-0054's KDF).
(**the third member is `sealedNote`**, renamed 2026-12-06 from `sealed`, a reserved word of Solidity that solc 0.8.38
refuses as an identifier; one name in every layer: the type string `D` of PQP-0109, the Solidity member, the ABI
component, the node's JSON field and the vectors; controller call, the owner may override)
`struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo; }`: all empty, or `kemScheme ==
1`, `|kemCt| = 1,600`, `|sealedNote| = 133`, `|creatorMemo| = 81` (`DeliveryMalformed()`). **The empty form is `kemScheme
== 0` with the three `bytes` fields of length 0, and it writes nothing** (owner 2026-12-14; PQP-0009): no record,
`deliveryCount` unchanged, no pointer, no event, on every entry that takes a delivery. A non-empty delivery
appends exactly one record. The payer encapsulates to the
recipient's family-2 key (`kemSecret`), takes `deliveryKey(2, kemSecret, chainUid, token, leaf)` with **the pqz-pool
leaf encoding = the record's anchor** (8 × `be8`, 64 B), and ZAP-0054's AAD (`u8(2) ‖ chainUid ‖ token ‖ anchor`), and
seals
`be64(v) ‖ u8(β) ‖ ρ (8 × be8) ‖ be64(depositNo) ‖ be32(k) ‖ seedLeg (32)` (117 B) with AES-256-GCM-SIV (zero nonce,
single-use key): 133 B. `seedLeg` is the step-1 sink leg's `seed_leg` (CTR-PQZ-0019's Change) in a hidden deposit's
record on an opening token, so the payee can check the auditor's opening (PQP-0020, PQP-0092; Codex ALL-5; it tells the
payee nothing it does not know: the leg encrypts the `v` sealed beside it, and the sender's own `v_f` uses split
randomness, CTR-PQZ-0038), in a `CREATOR` pass of a hidden-deposit line on an opening token the line's step-1
`seed_leg`, so the pass payee checks the line's sink credit (PQP-0020, Codex RR-3; it tells that payee the line's
deposit amount, §13), and 32 zero bytes otherwise. In a deposit's record the payer seals `depositNo = 2^64 − 1` (it
cannot know the number) and the token writes the
deposit's number into the delivery record (PQP-0009); in a withdraw's pass the payer seals the label's deposit number and
the record's is `2^64 − 1`. **The anchor** (Fable re-review R-3; review A-11) is a digest in state that the payer
knows before inclusion and the recipient reads without opening anything: for a record written by a deposit (its
`depositNo ≠ 2^64 − 1`) the deposit record's `commitment` (`c` of a hidden deposit, the payer's own; the precommitment
`p` of a public deposit, stored there by PQP-0024); otherwise `leaves[leafIndex]` (a withdraw's pass: its `changeLeaf`,
which the payer computes). `p` itself is never the anchor of a hidden deposit or a
pass: it is not public there and must not be (a clear `p` lets anyone test amounts against `cm`, review F-2), so the
recipient could not form the key (the defect R-3 found in the earlier `p` binding). The wallet's leaf rebuild (PQP-0092)
ties the opened content to the note. A controller call (§17 item 16). **No view tag** (aligned to ZAP-0055: a tag from the combined
secret saves no decapsulation, only one AEAD that already rejects). **`creatorMemo`** (review F-4): `a ‖ u8(β)` (65 B)
sealed with AES-256-GCM-SIV under the creator memo key (PQP-0090; zero nonce, single-use key, AAD `chainUid ‖ token ‖
id`, `id` as in PQP-0090): 81 B, on every non-empty delivery, so the depositor of a deposit for another owner completes step 2 and, under
`CREATOR`, ragequits after a reinstall. The record never names the recipient (the KEM's key-indistinguishability is an
assumption, as ZAP-0055); the contract checks lengths only and stores it (SSTORE2, ≈ 1.8 KB: the three fields' 1,814 B and
the scheme byte, its framing as built). Self-deposits and kept
change notes need none.

## 23. Families other than EVM (PLANNED)

<a id="PQP-0108"></a>**PQP-0108 — One rule on every chain, each family in its own round.** The property, its entries and
its rules are the same on every family; none is split by chain or family. Only EVM has PQZ tokens today
([chain-support](../../networks/chain-support.md) §3, the PQZ column), so on every other family the design is PLANNED
with that family's PQZ round, which brings the PQZ kinds first; every family aims at the PQZ kinds and this pool
([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)):

| Family | Status | Reason |
|---|---|---|
| Soroban | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (chain-support row 21: PQZ `M family round`; the `zether-soroban` part of the Soroban plan keeps PQZ out) |
| Solana | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (row 20) |
| NEAR | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (row 16) |
| Algorand | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (row 17) |
| Move (Aptos, Sui) | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (rows 19, 22) |
| TON | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (row 23) |
| Cosmos | PLANNED | no PQZ kind yet, the family not surveyed; target per [ARCH-POS-0040](../../decisions/ARCH-POS-0040.md) (row 18) |

Such a round states for its family how PQP-0060's two verification paths are carried (a host verifier, or the
`OFFCHAIN` verdict; a missing host function runs in software, [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)), the state
budget of the trees and records, and the family's gas or fee rows; a limit it cannot fit goes to the owner with numbers.

## 24. Typed structs and typehashes (BUILT on branch `pqz-pool-l2`, UNAUDITED)

<a id="PQP-0109"></a>**PQP-0109 — The type strings.** Each struct of §6 is hashed by EIP-712 in the token's domain (§6):
its type string lists the struct's fields in declaration order, followed by every referenced type sorted by name; the
token pins each typehash (`*TypehashIsPinned`), and every client takes these strings from here and the vectors
(PQP-0119), never its own. `D` = `PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)`, `G` =
`PqzPoolDigest(uint256 w0,uint256 w1)`, appended in that order where referenced:

| Struct | Role | Type string |
|---|---|---|
| `UAPqzPoolDepositHidden` (PQP-0020) | signed (`auth`): the outer envelope of step 1's twin, `PURPOSE_METATX`, as op 1's `UAPqzTransferSingle` (controller call 60) | `UAPqzPoolDepositHidden(bytes32 from,PqzTransferArgs args,PqzPoolDigest commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,bytes32 x25519Eph,bytes sealedSeed)` D G `PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)` (op 1's strings, [CTR-PQZ-0021](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0021)) |
| `PqzPoolPublicDeposit` (PQP-0024) | signed (`poolAuth`) | `PqzPoolPublicDeposit(bytes32 chainUid,address token,bytes32 depositor,uint64 denomination,uint8 passed,PqzPoolDigest precommitment,bytes16 salt,PqzPoolDelivery delivery,uint256 batch,uint256 nonce,uint64 validUntilBlock)` D G |
| `PqzPoolRagequit` (PQP-0030) | `ctx` of op 12, and nested in `PqzPoolRagequitAuth` | `PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)` G |
| `PqzPoolRagequitAuth` (PQP-0030) | signed (`poolAuth`), after the proof | `PqzPoolRagequitAuth(PqzPoolRagequit op,bytes32 proofHash)` G `PqzPoolRagequit(bytes32 chainUid,address token,bytes32 depositor,uint64 depositNo,uint32 leafIndex,PqzPoolDigest nullifier,uint8 payout,uint64 amount,uint64 keyVersion,bytes16 salt,bytes32 openingsHash,uint64 validUntilBlock)` |
| `PqzPoolAspRoot` (PQP-0038) | signed (`auth`, the ASP) | `PqzPoolAspRoot(bytes32 chainUid,address token,PqzPoolDigest root,uint256 batch,uint256 nonce,uint64 validUntilBlock)` G |
| `PqzPoolNoteIn` (PQP-0021) | `ctx` only | `PqzPoolNoteIn(bytes32 chainUid,address token,uint64 depositNo,PqzPoolDigest leaf,uint64 validUntilBlock)` G |
| `PqzPoolWithdraw` (PQP-0026) | `ctx` only | `PqzPoolWithdraw(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 amount,address relayer,uint64 fee,bytes32 feeRecipient,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)` D G |
| `PqzPoolWithdrawHidden` (PQP-0027) | `ctx` only | `PqzPoolWithdrawHidden(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,uint64 recipientKeyVersion,address relayer,uint64 fee,bytes32 feeRecipient,bytes32 openingsHash,PqzPoolDelivery delivery,uint64 validUntilBlock)` D G |
| `PqzPoolWithdrawStepA` (PQP-0028) | `ctx` only | `PqzPoolWithdrawStepA(bytes32 chainUid,address token,PqzPoolDigest root,PqzPoolDigest aspRoot,PqzPoolDigest nullifier,PqzPoolDigest changeLeaf,PqzPoolDigest vMemo,bytes16 salt,bytes32 recipient,PqzPoolDigest cw,bytes8 wMemo,address relayer,uint64 fee,bytes32 feeRecipient,uint64 feeB,PqzPoolDelivery delivery,PqzPoolDigest linkCommit,uint64 feeL,uint64 validUntilBlock)` D G |
| `PqzPoolWithdrawStepB` (PQP-0028) | `ctx` only | `PqzPoolWithdrawStepB(bytes32 chainUid,address token,PqzPoolDigest nullifier,uint64 recipientKeyVersion,bytes32 openingsHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)` G |
| `PqzPoolLinkOpen` (PQP-0029) | `ctx` only | `PqzPoolLinkOpen(bytes32 chainUid,address token,PqzPoolDigest nullifier,bytes32 linkHash,address relayer,bytes32 feeRecipient,uint64 validUntilBlock)` G |

A `bytes` member is encoded as EIP-712 encodes `bytes` (`keccak256` of its content), a struct member by its
`hashStruct`. Step 1's `pqzAuth` signs no new struct: it is op 1's `PqzAuth` over the folded `memoHash` (PQP-0020); only
the twin's envelope `auth` signs a struct of this design, `UAPqzPoolDepositHidden` (its fields in the entry's argument
order, `pqzAuth`, `auth` and the verdict left out as op 1's twin leaves them out).
`PqzPoolOutput` and `PqzPoolLink` are not typed: their ciphertexts are statement inputs (§7), their openings and bytes
enter `ctx` through `openingsHash` and `linkHash`.

<a id="PQP-0110"></a>**PQP-0110 — The exclusion relayed through the GovernanceRouter** (owner 2026-12-01,
[CTR-GOV-0034](../../decisions/CTR-GOV-0034.md), replacing controller call 52). The regulated `freeze` pattern: all logic
and state are the token's direct entry `poolExclude` (PQP-0037); a holder of bit 5 that is no native account relays it only
by the router's op `mtxPqzPoolExclude`, whose parameters, typehash `UA_PQZ_POOL_EXCLUDE` (`UAPqzPoolExclude`),
forwarding, node rows and vectors are CTR-GOV-0034's. This layer defines no relay path of its own; `poolExclude` is on no
`mtxSelectors()` or `_uaAllowed` list of the token; the router release carrying the op lands before or with this layer: in the contract release before the pre-freeze
tag, with the next testnet reset (a new router address; the factory takes its router once; owner 2026-12-01,
CTR-GOV-0034's Change). **Pins** (review R2-X-2, CTR-GOV-0034's Change of 2026-12-02), since the router may be fixed before
this layer is built: this layer's first merge pins the token's `poolExclude.selector` against the router's constant for
`poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)` and `PqzPoolDigest`'s typehash against the router's, and runs
CTR-GOV-0034's relayed vectors through the router's forwarded call against the real token, which must decode and land
it; a mismatch is a red test, never a new router.
