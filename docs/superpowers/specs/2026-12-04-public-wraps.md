# Public wraps and the pool on by default: design

**Status:** SPECIFIED; Part A and Part B of the [build plan](../plans/2026-12-04-public-wraps.md) BUILT on branch
`public-wraps-build`, not merged, UNAUDITED (the factory entry and view, the helpers, the kind 3 and kind 5 hooks, the
node row and lane, the SDK's read and action, the deploy; commits, tests and chain records in
[CTR-TOK-0032](../../decisions/CTR-TOK-0032.md)'s status); §7 and §8 say which of their rules are built and where the
others are; still PLANNED: the node row on the PQZ copy, the relay's exact `gas_limit` rule (open point 2) and the relay
of an underlying whose estimate exceeds 2^24. Owner rulings of 2026-12-02 and 2026-12-04 (owner: yes), recorded in
`decisions.md` as [CTR-TOK-0032](../../decisions/CTR-TOK-0032.md) (the public wraps), a Change of
[CTR-TOK-0016](../../decisions/CTR-TOK-0016.md) (the read) and
[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md) (the pool on by default). Background and the field-by-field reasons:
[research/2026-12-02-public-default-wrap.md](../../research/2026-12-02-public-default-wrap.md) (not normative). The
pools this spec builds on are SPECIFIED and **UNAUDITED**
([PQZ](2026-11-30-pqz-anonymity-contract.md), [Zether](2026-11-30-zether-anonymity-contract.md)); Zether ≠ PQZ
throughout. Every chain is test-only, so there is no migration: the entry is part of a new factory build (a new factory
address, with a testnet reset), and the pool field changes before any pool release exists.

Spec review rounds 1 to 8 (2026-12-04, the last by the owner's word: fresh Fable agents each round, one per area: contract, adversarial,
cryptography, and in every round but 3 and 8 cross-layer; no P0, rounds 2 to 8 no P1) are applied in this text, with the
owner's answers (§1 items 7 to 11; after round 3 the owner kept "as many as the gas allows" and declined a switch to
one creation per call). A Codex review of 2026-12-07 (areas contract, cryptography, cross-layer, adversarial; every
row checked by a fresh Fable agent, [ARCH-POS-0037](../../decisions/ARCH-POS-0037.md); no P0, no P1) is applied too (§11
item 21). The design stays **UNAUDITED**.

**Build when:** the pool field (§3) with the pool releases, whenever they are built; the factory entry and view (§4)
with the next factory build, which may come before the pool; the release hook (§5) in the first pool release of kinds 3
and 5. **A factory build deployed ahead of the pool carries the five-dependency env cap** (`MAX_DEPS` = 5,
CTR-TOK-0029's Change of 2026-12-06 on the pool branches): the Zether pool release names a fifth dependency, and a
factory with the cap at 4 could not publish it, so the pool would need another factory generation. Until a release with the hook exists on a chain, `createPublicWraps` reverts there and `publicWraps` answers six
zeros (owner 2026-12-02: the public wrap waits for the pool).

## 1. The rulings and the scope (SPECIFIED)

1. **Pool on by default** (2026-12-04). The anonymity pool is on by default when the token is eligible, on kinds 2 / 3
   (Zether) and 4 / 5 (PQZ); the regulated kinds 10–13 stay opt-in. The pool field has three states: 0 default (on if
   eligible, the pool spec's defaults), 1 on with the creator's own parameters, 2 off. PQZ eligibility: the PQZ
   precompile (`PRECOMPILE` mode with the pool self-test), a set other than `n2816-kmax65536`, a release that publishes
   the pool verifier set. Zether eligibility: the release publishes its pool verifier set, on a chain where Zether runs.
   A token created before the pool release never gets a pool. On an ineligible chain state 0 resolves to off, never a
   revert; state 1 keeps today's refusals.
2. **The entry** (2026-12-02 placement (A); 2026-12-04 shape and name). `OpenFactory.createPublicWraps(address
   underlying, PublicWrapKind kind) returns (address[3])`, `enum PublicWrapKind { ZETHER, PQZ }`, `ZETHER = 0` the
   default. A call creates the missing wraps of the decimals `d ∈ {0, 2, 6}` of the kind, in that order, as many as
   its gas allows (item 7); an existing wrap is skipped; `PQZ` without the PQZ precompile reverts with a named error, no
   `OFFCHAIN` public PQZ wrap. The entry never encodes `TokenConfig`:
   the release builds its own public default config. CREATE3, one address per `(underlying, kind, d)`, under the public
   creator id.
3. **The read** (2026-12-04). `publicWraps(address underlying) returns (address[6])`, in the order `[Zether d = 0, d =
   2, d = 6, PQZ d = 0, d = 2, d = 6]`; `address(0)` = not created, or not possible on this chain; no predicted address.
4. **Remainder** (2026-12-02). A wrap pulls only the multiple; the rest stays with the sender.
5. **Names** (2026-12-04, final). `createPublicWraps` and `publicWraps` state provenance only: the public creator made
   the wrap and it has no admin. No interface, error, event, document or client string calls a public wrap "official"
   or "safe".

6. **Answers to this spec's questions** (2026-12-04). The size lever is **(a) + (b)**: the creation engine and the
   three view-only checks both move into `OpenFactoryLib`, the engine through a struct storage pointer, not a
   hard-coded slot (§2, PWR-0018; standing word of 2026-12-02: `OpenFactory` may move code into, or split,
   `OpenFactoryLib` when needed). The entry uses the kind's **latest release only**, with its own notice rule: the
   kind's first release at once, a newer one 7 days after its publication (PWR-0017); `createToken`'s `usableFrom` is
   unchanged. A public wrap whose pool would be off is refused (`PublicWrapNeedsPool`, PWR-0011). The default pool on a
   token with an auditor stays as specified: `DEFAULT` turns the pool on with the auditor link off, so the auditor is
   blind across pool withdrawals; a creator who wants no blind spot chooses `CUSTOM` and sets `auditorLink` (PWR-0002).
7. **As many as the gas allows** (2026-12-04, on review round 1's question: three PQZ creations are not shown to fit
   one transaction once the precompile's self-tests are priced, §2). `createPublicWraps` creates as many of the missing
   wraps as the remaining gas allows, in the order `d` = 0, 2, 6. Before each creation it compares `gasleft()` with a
   fixed reserve of the kind, a named constant; if the gas is short it stops and returns the three addresses, zero for
   the ones not created. It never reverts for lack of gas between two creations. A call that creates none while some
   are missing reverts with a named error. Zether and PQZ follow the same rule; for Zether one call normally creates
   the three. The SDK, a wallet and the node lane repeat the call until nothing is left to create: since item 8, until
   a **simulated** call reverts `PublicWrapsComplete` or the kind's three places are set (PWR-0005, PWR-0013). This replaces
   "one call makes the three".
8. **A call that creates nothing reverts; the relay path stays open** (2026-12-04, on review round 2's relay row,
   which it reverses). A call that creates no wrap reverts whatever the reason: `PublicWrapGasLow(reserve)` when wraps
   are missing and the gas stopped it, `PublicWrapsComplete()` when nothing can be created (every wrap exists, or the
   remaining ones are impossible for the underlying). Skipping a `d` inside a call that creates at least one stays as
   ruled. `createPublicWraps` may be the inner call of `RelayFeeRouter.relay`, with any fee including 0, beside the
   direct unsigned row; since `relay` reverts as a whole on an inner failure, a replay after completion takes no fee.
   What remains, stated: the relayer chooses the gas, so one paid signature may buy one to three creations; the SDK
   signs one fee per send and simulates before the signature leaves it (PWR-0005, PWR-0014, PWR-0015). The contract takes any
   fee.
9. **A faulty precompile is outside the threat model** (owner 2026-12-04, amending review round 3's probe-floor row).
   The chain's precompiles are assumed to answer correctly: a chain whose precompile answers wrongly breaks everything
   else as well. So `probeGas()` stays the bisected figure of round 2 and no per-call floor is added; the guards that
   cover a missing precompile or a lack of gas stay (PWR-0002, PWR-0013, ARCH-POS-0038).
10. **The client computes the gas** (owner 2026-12-04, after review round 5; item 7's "as many as the gas allows"
    stays). Neither the contract nor the node searches for a gas limit; the reserve is a measured figure with a
    margin, pinned by one forge test; a direct send goes out at a fixed limit; in the relay form the client names its
    `gas_limit` (item 11). **The fee's value is the node's** (owner 2026-12-04): the SDK computes only the gas limit. **No
    market price** (owner 2026-12-04): a relay fee is never tied to a market price of a token; the node prices from
    its operator-set per-token fee file. The rules are PWR-0013 (the reserve, the cap, the senders), PWR-0014 (the node)
    and PWR-0015 (the SDK).
11. **The relay form has no rule of its own** (owner 2026-12-04, closing the review after round 8). The relay of
    `createPublicWraps` follows the node's generic relay-fee rules. The client's simulation at exactly the job's
    `gas_limit` decides; on a revert the client sends directly or waits. Relay client and lane details belong to
    the SDK and node plans (PLANNED).

**Not in scope:** the pools themselves (their specs); families other than EVM (PLANNED, §9); any wrap of a kind other
than 3 and 5; an `OFFCHAIN` public PQZ wrap (ruled out).

## 2. Measurements (SPECIFIED)

Plain forge measurements at the default set `n2304-kmax4096`, Foundry 1.9.0, `isolate = true`, on `dev` `d067a93aa`
(today's releases, which carry no pool). No calibration run was made. The scratch harness is not committed.

**Gas of one creation and of three** (`createToken` with the public default config of §5 on an 18-decimal ERC-20; each
row one transaction, `vm.lastCallGas`: regular gas with intrinsic and calldata, EIP-8037 state gas apart; the PQZ
precompile is the fixtures' stand-in, its self-test priced as a plain call):

| Transaction | Regular | State | Regular + state |
|---|---:|---:|---:|
| kind 3 `WRAPPED_ZETHER`, the underlying's first wrap | 751,790 | 3,261,960 | 4,013,750 |
| kind 3, a later wrap of the same underlying | 751,802 | 2,870,280 | 3,622,082 |
| kind 3, three creations (`d` = 0, 2, 6) in one transaction | 2,021,245 | 8,806,680 | 10,827,925 |
| kind 5 `WRAPPED_PQZ`, the underlying's first wrap | 517,784 | 3,268,080 | 3,785,864 |
| kind 5, a later wrap of the same underlying | 517,796 | 2,876,400 | 3,394,196 |
| kind 5, three creations in one transaction | 1,325,445 | 8,825,040 | 10,150,485 |

A new storage slot is 97,920 state gas here: the first row of each kind writes four index slots the later rows find
written, the three-in-one rows two. On today's releases, with the fixtures' free stand-in, three creations on an
underlying with nothing indexed are therefore **≈ 2.02 M regular + 9.00 M state = 11.0 M** for Zether and **≈ 1.33 M +
9.02 M = 10.3 M** for PQZ, plus the entry's own reads (the reserve read and three `publicWrapConfig` calls, each
reading the underlying's `decimals()` and `symbol()`: under 0.1 M regular, no state gas [estimate]).

**What the fixture leaves out: the precompile's self-tests** (review round 1). On a chain every kind 5 `initialize` in
`PRECOMPILE` mode pays the op 6 self-test at the schedule's fixed price (`PqzSafety.requirePqz`), which the stand-in
does not charge, and a pool-on creation pays the pool's self-test, op 15, as well:

| Per PQZ creation, regular gas | Figure | Source |
|---|---:|---|
| op 6 `OP_SELFTEST` | 2,012,000 | `selftestGas`, `pqz-core/nethermind/chain/engine-pqz.json` (the SCaaS testnet schedule) |
| | 2,567,000 | `docs/contracts/pq-zero-knowledge.md` §9 |
| | 3,337,000 | the provisional schedules, `pqz-core/nethermind/chain/engine-pqz-provisional-n*.json` |
| op 15 `OP_POOL_SELFTEST` | **not priced yet** | `poolSelftestGas` (PQP-0051, PQP-0053): the pool release must pin it |
| the sink check of PQP-0005 | under 1 M [estimate] | PQP-0005 |
| the pool's `initialize` writes | about 22,100 regular and 97,920 state per new slot [estimate: 8 slots] | PQP-0003 |

Three PQZ creations in one transaction, regular gas, from the measured 1.33 M:

| op 6 price | + 3 × op 6 | + 3 × op 15 at the same price [assumption] |
|---:|---:|---:|
| 2,012,000 | 7.36 M | 13.40 M |
| 2,567,000 | 9.03 M | 16.73 M |
| 3,337,000 | 11.34 M | 21.35 M |

**These prices are the estimates of 2026-12-04, kept as the record of the sizing** (review of 2026-12-14, A-2).
Since the owner's calibration of 2026-12-13 ([PQP-0053](2026-11-30-pqz-anonymity-verify.md#PQP-0053)) the SCaaS
testnet schedule, `engine-pqz.json`, prices op 6 at 2,232,000 (`selftestGas`) and op 15 at 2,439,000
(`poolSelftestGas`), and holds op 13's four prices ([PQP-0054](2026-11-30-pqz-anonymity-verify.md#PQP-0054)) beside
the pool rows. Wherever this spec says "2,012,000" or "op 15 is not priced yet" (this section, PWR-0002, PWR-0013,
"Left to the builds"), read the estimate of that date; a build takes its figures from the installed schedule, and
the reserve's pin is measured at the installed prices.

before the sink checks (up to 3 M more) and the pool's writes. Against EIP-7825's 2^24 = 16,777,216 regular gas per
transaction (Nethermind enforces it, in `eth_call` too; forge does not by default, so a forge test on the stand-in
cannot see it): **three PQZ creations in one transaction are not shown to fit, and at two of the three recorded prices
they do not.** The owner's rule for it is §1 item 7 and PWR-0013: the entry creates as many as the call's gas allows and
the caller repeats. At these prices a PQZ call creates one wrap (PWR-0013: the reserve holds the state gas). Zether has no fixed-price self-test: its three
creations are 2.02 M regular before the pool, the pool adds the verifier set's `isSupportedOnThisChain()` probes (up
to 300,000 gas each in today's `ZetherVerifier` form), the key digests of ZAP-0009 and the pool's writes, and one call
normally creates the three.

- **EIP-8037** (a transaction is included only if regular + state fits the block gas limit): one creation is ≈ 4.0 M
  regular + state today (the first wrap of an underlying), more with the pool. Whether a creation fits a chain is
  read from that chain's cap when it is sent (PWR-0013); no block limit of ours is assumed, and the factory's own
  deployment (about 53 M state gas, 34,712 B × 1,530) shows nothing about a later block limit.
- **Not measured: the pool,** and op 15's price. PWR-0013 turns both into a pinned figure of the pool release, the
  reserve.

**Size of `OpenFactory`** (`forge build src --sizes`, `scripts/size_gate.py`: 0 errors):

| | Runtime | Against the `plain` T-1 line, 35,286 B |
|---|---:|---:|
| today (`size-baseline.json` pins the same figure) | 34,712 | 574 B left |
| + `_create` taking the creator id and `initArgs` from memory (PWR-0005 needs it) | 34,897 | 389 B left |
| + `createPublicWraps` | 36,227 | 941 B over |
| + `publicWraps` | 36,493 | 1,207 B over |
| + the public notice (PWR-0017) | **36,799** | **1,513 B over** |

The last four rows are a compiled sketch of §4 (the research note's 312 B was measured before the lever of
2026-12-02). The entry, the view and the notice cost **2,087 B**; they do not fit. The init code (37,027 B) and the
131,072 B ceiling are not the limit; the T-1 line is.

**The library option** (owner 2026-12-04: lever approved, measured, then ruled: both moves, PWR-0018). Two moves of factory code into
`OpenFactoryLib` (1,610 B today; the library line is 35,694 B), each compiled as a sketch on top of the last row above
and reverted; nothing is applied to `src/`:

- **(a) the creation engine:** `_instance` and `_index` (the CREATE3 clone with its env, the record and the two index
  pushes) for the three creation entries, and the rest of `_create` (`initialize`, the `chainUid()` post-check, the
  underlying index, `TokenCreated`). The library works on the factory's storage through storage pointers.
- **(b) the three view-only checks:** `_checkImplementation`, `_checkModules` and the generic `_checkRelease` (with
  `_validateEnv`, `_supports` and the release's `factoryInfo()` read), called when a release is deployed or an
  unregistered implementation is used. `view`, as the library's two functions of today.

| Sketch (entry + view + notice in all) | `OpenFactory` runtime | Against 35,286 B | `OpenFactoryLib` |
|---|---:|---:|---:|
| no lever | 36,799 | 1,513 B over | 1,610 |
| (a) | 35,342 | **56 B over** | 5,817 |
| (b) | 35,224 | 62 B left | 5,485 |
| (a) + (b) | **33,213** | **2,073 B left** (and under the T-2 notice line, 33,516 B) | 9,344 |

(a) frees 1,457 B and (b) 1,575 B alone; together 3,586 B, more than their sum, because the `ChainEnv` builder and its
encoder leave the factory only when no factory code uses them.

Gas, regular (state gas is the same in every row; the same harness as above, the hook answered by a stand-in, so the
`createPublicWraps` rows compare the options and are not the entry's final figure):

| Transaction | today | no lever | (a) | (b) | (a) + (b) |
|---|---:|---:|---:|---:|---:|
| `createToken` kind 3 | 751,790 | 752,221 | 759,700 | 752,221 | 759,832 |
| `createToken` kind 5 | 517,784 | 518,210 | 525,689 | 518,210 | 525,821 |
| `createPublicWraps` kind 3, three created | — | 2,008,206 | 2,024,254 | 2,008,206 | 2,024,650 |
| `createPublicWraps` kind 5, three created | — | 1,312,363 | 1,328,551 | 1,312,363 | 1,328,947 |
| `createPublicWraps`, the three exist | — | 39,365 | 39,293 | 39,365 | 39,293 |

(The last row was measured on a sketch in which a call with nothing to create returned; it now reverts
`PublicWrapsComplete` after the same reads.)

So (a) costs a `createToken` about **+7,900 gas** over today (+1.1 % on kind 3, +1.5 % on kind 5; +430 of it is the
entry's own refactor, present without any lever) and a `createPublicWraps` about **+16,100 to +16,600** (+0.8 %, +1.3 %);
(b) costs the creation paths nothing: it adds one DELEGATECALL to a release's deployment and to
`createTokenUnregistered` (not measured, a few thousand gas [estimate]).

**What (a) changes besides size**, checked on the sketch:
- **Storage.** The library declares no state and writes the factory's five index maps (`_rec`, `_wrappers`,
  `_byUnderlying`, `_all`, `_byCreator`: slots 8–12, consecutive) and reads the release's `Env` through a storage
  pointer. The sketch names slot 8 in the library; the build should instead declare the five maps as one struct in the
  factory at the same position (the same slots, since a mapping's slot is its position) and pass the pointer, with a
  test that keeps `_rec` at slot 8, which the Zether state vectors read. No slot moves either way.
- **`this`.** Under DELEGATECALL `address(this)` is the factory: the CREATE3 proxy is created by the factory, so every
  address is unchanged, and the tokens see the factory as the caller of `initialize`. In the sketch's run the tokens
  initialized and the second `createPublicWraps` found the three records at the addresses the factory computes, so the
  library wrote the slots the factory reads. A direct call to the library cannot create anything: solc's call
  protection refuses a state-changing library function that is not delegate-called.
- **`msg.sender`.** Unchanged under DELEGATECALL, and not read by the library: the creator id is still computed in the
  factory (`_creatorId`, the router's `subject()`), and passed in.
- **Events and errors.** `TokenCreated` is emitted from the factory's address with the same signature; the library's
  reverts are the factory's own errors and pass back verbatim. The record is still written before any token code runs
  (CTR-GOV-0033 G-1), inside the library.
- **`LinkClosure` pins.** None moves: `test_libraryOpcodes` pins the libraries of the releases' link closures, and
  `OpenFactoryLib` is the factory's library, in no release's closure. What does change is the library's own stated
  property (today: no storage, no state change, `view` only): with (a) it holds CREATE2, SSTORE and LOG, still no
  SELFDESTRUCT, CALLCODE or DELEGATECALL of its own. Its header and any opcode pin written for it say so.
- **(b)** is `view`: `address(this)` is the factory there too (the `factory()` and `factoryInfo()` comparisons), and
  the ERC-165 probe's `ProbeGasLow` guard is evaluated inside the library, where the probe is made.
- **Not run on the sketches:** the factory suites, the CREATE3 known answers and the state vectors; only the size
  build and the gas harness. They are the build's first gate.

**Ruled: (a) + (b) together** (owner 2026-12-04; PWR-0018). Neither fits alone with a margin ((a) is 56 B over, (b)
62 B under, and the levers note treats under 1 KB as none); together they leave about 2,073 B, for about 1 % of a
creation's regular gas and a 9.3 KB library.

## 3. The pool on by default (SPECIFIED)

<a id="PWR-0001"></a>**PWR-0001 — Three states.** `PqzPoolConfig` and `ZetherPoolConfig` open with `uint8 mode` in place of
`bool enabled`: 0 `DEFAULT`, 1 `CUSTOM`, 2 `OFF`. The all-zero config, which a creator who ignores the field sends, is
`DEFAULT`. Each design reads its own field only: on a Zether kind the all-zero `pqzPool` is "empty" (the other
design's field, which must stay empty) and the all-zero `zetherPool` is `DEFAULT`, and the reverse on a PQZ kind; "off"
is written in the kind's own field, and `mode = 2` in the other design's field is `ConfigFieldForOtherKind`. `OFF` is
accepted wherever the kind's own field exists: on a release that carries the field without building that kind's pool
(the two designs' fields arrive together, their pools need not), `DEFAULT` and `OFF` both resolve to off and only
`CUSTOM` is refused, by name: `ConfigFieldForOtherKind` (PQP-0001, ZAP-0001: the release builds no pool for that field). The rules are [PQP-0001 and PQP-0002](2026-11-30-pqz-anonymity-contract.md#PQP-0001) and
[ZAP-0001 and ZAP-0002](2026-11-30-zether-anonymity-contract.md#ZAP-0001), edited with this spec; in short:

| `mode` | Other fields | Kinds 2 / 3, 4 / 5 | Kinds 10–13 |
|---|---|---|---|
| 0 `DEFAULT` | all zero or empty, else `PoolConfigInvalid(first non-zero field)` | on if eligible (PWR-0002) with the pool spec's defaults; else off, with no revert for what the chain cannot verify | off |
| 1 `CUSTOM` | the creator's, checked as the pool specs checked `enabled = true` | on, or the named refusal (`PoolConfigInvalid`, `PoolUnsupportedSet`, `PoolUnsupportedOnThisChain`, `VerifierUnsupportedOnThisChain`; `ConfigFieldForOtherKind` on a release that does not build the kind's pool; `ProbeGasLow` for a starved probe) | the same |
| 2 `OFF` | all zero or empty, else `PoolConfigInvalid` | off | off |
| > 2 | — | `PoolConfigInvalid(1)` | the same |

<a id="PWR-0002"></a>**PWR-0002 — Eligibility, resolved once.** At `initialize`, for `DEFAULT` only:
- **PQZ (kinds 4 / 5):** `pqzVerifyMode = PRECOMPILE`; the release's set has a pool (`PqzSet.HAS_POOL`, PQP-0051: false
  at `n2816-kmax65536` only, read from the flag and never from the set's name); the release publishes the pool verifier
  set (its `PqzSet` carries the set's pool ids, PQP-0051); the precompile's pool self-test (op 15) answers
  `PqzSet.POOL_SELFTEST` on this chain. An `OFFCHAIN` token is not eligible: its pool is `CUSTOM` only (PQP-0060). Where
  `HAS_POOL` is false, or the token is `OFFCHAIN`, no op 15 call is made.
- **Zether (kinds 2 / 3):** the release publishes its pool verifier set (ZAP-0009) and that set's
  `isSupportedOnThisChain()` is true (ZAP-0037). The token exists only where Zether runs
  ([CTR-ZTH-0052](../../contracts/zether.md#CTR-ZTH-0052)).

**A probe's answer is the chain's, never the sender's gas** (review round 1). Until this rule a failed chain probe
reverted the creation, so starving it changed nothing. Under `DEFAULT` a failed probe would be a successful creation
with the pool off for the token's life, chosen by whoever sets the gas limit: the relayer of a signed
`mtxCreateToken`, or a wallet whose gas estimator converges on the cheaper pool-off path. So, in the words of PWR-0009's
symbol probe: each eligibility probe runs only with the gas for its whole price, and reverts `ProbeGasLow` otherwise.
The error is the factory's `ProbeGasLow(uint256 gasLeft)`, one signature and one selector on the factory and on the
tokens (PWR-0011 declares the token side).
- **PQZ.** The op 15 call decides only by a 32-byte answer, in `DEFAULT` and in `CUSTOM` alike: `POOL_SELFTEST` is on;
  any other word (e.g. `…00` from a schedule without the pool rows) is off under `DEFAULT` and
  `PoolUnsupportedOnThisChain` under `CUSTOM`. A call that fails, or returns anything but one word, reverts
  `ProbeGasLow` in both modes, never "off" and never "unsupported" (the price is the chain's schedule, so the token
  names no figure). **This rests on the precompile:** ours answers an input it has no row for with 32 zero bytes and,
  for an input within `MAX_INPUT` as op 15's 5 bytes are, fails only when out of gas. A release for another precompile
  (PWR-0019) must keep that: its adapter answers op 15's
  place with one word and never fails for a reason other than gas, or every `DEFAULT` creation there reverts
  `ProbeGasLow` at any gas.
- **Zether.** The pool verifier set declares its probe floor as a constant view, `probeGas()`: the least gas with
  which `isSupportedOnThisChain()` answers `true` on a chain that supports it, found by bisection, plus 10 % (review round
  2; the bisection runs on a test twin of the verifier set whose floor is 0, since the probe itself reverts under its
  floor). The token reads it by an ordinary call, whose failure reverts and is never taken as "no pool verifier set",
  and calls the probe only when at least `probeGas()` is present (with the 64/63 of the call), else `ProbeGasLow`,
  **forwarding all its gas: the floor is a presence check, never a stipend** (review round 5). In `DEFAULT` and in `CUSTOM` alike a probe call that
  fails, or answers anything but one word, is `ProbeGasLow`, never "off" and never "unsupported" (today's `ZetherLib`
  folds a failed call into "unsupported"), and the pool verifier set's probe has no low-gas `return false` (today's
  `ZetherVerifier` has one, `gasleft() < 3 · PROBE_GAS`): with the floor present, `false` is the chain's answer, off
  under `DEFAULT` and `VerifierUnsupportedOnThisChain` under `CUSTOM`. **Inside the probe a must-succeed call that
  fails reverts `ProbeGasLow`,** as op 15 does (review round 4): the floor is bisected at one chain's EIP-2537 prices,
  and a compliant chain that prices those calls higher would starve a call that must succeed, which read as `false`
  would turn the pool off by the sender's gas. A missing precompile still answers `false`: a call to an empty address
  succeeds with no data. The must-succeed calls are G1ADD, the two valid G1MSM and the two pairing answers; they
  forward all their gas (a valid input does not burn what it is given), so `ProbeGasLow` there is cured by more gas.
  The refusal calls keep a cap (G1MSM as built; the `0x0f` ones a cap of the same form, ZAP-0037), and there is no floor
  per call. **What it costs, as for op 15:** a chain where a must-succeed call fails for a reason other than gas
  reverts every `DEFAULT` creation of kinds 2 / 3 with `ProbeGasLow` at any gas; a creator there writes `OFF`.
- **Accepted assumption: the chain's precompiles answer correctly; a faulty precompile is outside the threat model**
  (owner 2026-12-04). A chain whose precompile answers wrongly breaks everything else as well, so no rule here guards
  against one. Review round 3 asked for a floor computed per refusal call (`stipend · 64 / 63`), so that a starved
  refusal call (a bad point the precompile must reject) could not pass for a refusal on a chain whose precompile
  accepts the bad point; the owner rejected it: on a compliant chain a starved refusal call fails exactly as a real
  refusal does, so the answer is right. The guards that stay cover a missing precompile and gas: the op 6 and op 15
  words, the positive probes, `ProbeGasLow`.

The rule is written in PQP-0002 and ZAP-0002.

**What "never a revert" means.** `DEFAULT` adds no revert of its own for what the chain cannot verify: the same
all-zero config is accepted on every chain. It still reverts for a non-zero field (`PoolConfigInvalid`), for a starved
probe (`ProbeGasLow`), and wherever the token itself is refused (a `PRECOMPILE` token on a chain without the precompile
reverts `SelfTestFailed` before the pool is looked at, PWR-0011). And an eligible token builds its pool as `CUSTOM` would,
so a broken environment still fails closed: `PoolSinkKeyMismatch()` when the env's sink pointer has no code or other
bytes (PQP-0005), a key digest that does not match (ZAP-0009). **The silent case** is a precompile that passes op 6 and
answers op 15 with `…00` because the schedule in force has no pool rows yet: every `DEFAULT` token created then has no
pool for ever, with no error. The publish order of the kind 4 / 5 pool release keeps it out: PWR-0016's, the one rule,
stated there only.

The answer is stored and served by the view `poolOn()` of each pool design (beside `poolConfig()`, PQP-0042 and ZAP-0066);
nothing changes it later. One rule on every chain: the same config is accepted everywhere, and what differs by chain is
only what the chain can verify. A `poolOn()` read that fails is an error, never "off".
**Change (owner 2026-12-20; owner: yes):** no pre-pool release is considered; the chain's capabilities are the only
distinction (was: a token of a release older than the pool release shown with no pool and not asked `poolOn()`).
**`DEFAULT` on a token with an auditor** (owner 2026-12-04): `auditorMode ≠ NONE`
does not change the resolution. The pool is on and the auditor link is off, the pool specs' default, so **the auditor
has a blind spot**: it reads the token's transfers as before, but cannot link a pool deposit to the withdrawal that
spends it, and value that passes through the pool leaves its view. A creator who wants no blind spot chooses `CUSTOM`
and sets `auditorLink` (PQP-0036, ZAP-0040), or `OFF`.

**What default-on costs** (review round 1; recorded in ARCH-POS-0038). Every plain kind 4 / 5 `PRECOMPILE` `createToken`
that leaves the pool field alone pays one op 15 call more than today: `poolSelftestGas` where the schedule has the
pool rows, and the smallest row's price (2,012,000 on the SCaaS testnet schedule) where it has not and the answer is
`…00`, i.e. for a token that then gets no pool. The kind 4 / 5 creation gas pins and the per-chain gas rows of the
release data move with the pool release, old → new. And every default-pool token's whole shielded total rests on the
pool proof system, holders who never use the pool included (PQP-0060's loss bound; for Zether the pool adds the reference
string of ZAP-0041 to a token whose transfer proofs needed none).

**What moves, by layer.** Contract: the two structs and the checks above, in the pool releases (L2 of each pool
design). `ua-rs` (L3), `clientkeys` (`factory.js`: the `CONFIG` table and `creationInitArgs`, with the known answer
`smartcontracts/vectors/factory/create_config.json`) and the SDK (L4): the create-token `initArgs` builder writes
`mode`; the SDK's create-token
request names it `pool: "default" | "custom" | "off"` with the custom fields required only for `custom`, and a token's
pool is read from `poolOn()`, never inferred from the config. **The default lives in one place, the SDK request:** an
omitted `pool` there is written as `mode = 0` in the config the SDK builds and signs. **The node job requires `mode`**
([NODE-JOB-0026](../../node/job-api.md#NODE-JOB-0026): every field of `config` named, no default): a `config` without it is
refused by name at accept, `BAD_PAYLOAD: … mode: missing`, as the last fields added were; a default in the node would
rebuild other bytes than an old-shape client signed and hide the shape change behind a bad signature. **A
create-token request with an auditor and the default pool** carries the named warning `AUDITOR_BLIND_TO_POOL`, decided
**on the request alone**: `auditorMode ≠ NONE`, `pool` `"default"` or omitted, kind 2, 3, 4 or 5. No chain read
decides it (`poolOn()` exists only after creation, and re-deriving PQP-0002 / ZAP-0002 off chain would be a second copy of a
contract rule), so it says "may": "where the chain can run the default pool, it leaves the auditor blind to pool flows;
choose custom with the auditor link, or off". The SDK returns it in the prepared create-token operation the wallet
reviews before signing, and a wallet shows it before the creator signs. It is a notice, not a refusal: the
contract accepts the config. Node: the `typed.rs` STRUCTS row of `TokenConfig` (the `mtxCreateToken` job's `config`),
`mode` a named number; the node's pool services read `poolOn()`. Vectors: the create-token vectors of the pool specs
(PQP-0002 and ZAP-0002 list the rows). App cores and clients: a token list shows "pool" from `poolOn()`, and no pool for a
token older than the pool release (PWR-0002). No other layer file
of the two pool designs names the old `enabled` field; the PQZ overview's one mention (the verifier service's "serve a
pool token only if …") now reads `poolOn()`.

## 4. The factory (SPECIFIED; BUILT on branch `public-wraps-build`, UNAUDITED)

<a id="PWR-0003"></a>**PWR-0003 — The entry and the view**, declared in `IOpenFactory` (no fallback routing,
[ARCH-POS-0029](../../decisions/ARCH-POS-0029.md)):

```solidity
/// The public wrap kinds, an enum of its own: `TokenKind` 0 is `NORMAL`.
enum PublicWrapKind {
    ZETHER, // 0, the default: kind 3 WRAPPED_ZETHER
    PQZ     // 1: kind 5 WRAPPED_PQZ
}

/// Anyone. Creates the public wraps of `underlying` of `kind` that do not exist yet, in the order d = 0, 2, 6, as
/// many as the call's gas allows, and returns the three addresses; address(0) where no public wrap of that d is
/// possible for this underlying, or where the call stopped for gas before it. A call that creates nothing reverts:
/// a caller repeats until a simulated call reverts PublicWrapsComplete, and does not send that one.
function createPublicWraps(address underlying, PublicWrapKind kind) external returns (address[3] memory wraps);

/// The public wraps of `underlying` that exist: [Zether d=0, d=2, d=6, PQZ d=0, d=2, d=6]; address(0) = not created,
/// or not possible on this chain. Never a predicted address.
function publicWraps(address underlying) external view returns (address[6] memory wraps);

/// The kind's latest release has no public-wrap hook (it predates PWR-0008: no `publicWrapGas()`).
error PublicWrapUnsupported(TokenKind kind, uint64 version);
/// The release's `publicWrapConfig(underlying, decimals)` failed with no data, or answered no ABI `bytes`.
error PublicWrapConfigFailed(TokenKind kind, uint64 version, uint8 decimals);
/// Something is missing and the gas left is under the release's reserve before the first creation: nothing created.
error PublicWrapGasLow(uint256 reserve);
/// Nothing can be created: every wrap of the kind exists for this underlying, or the remaining ones are impossible.
error PublicWrapsComplete();
// Existing, reused by the reserve read of PWR-0005 step 2: error ProbeGasLow(uint256 gasLeft);
```

Two named, typed parameters; no `TokenConfig`, no `bytes`, no version, no salt. `underlying = address(0)` is the native
coin ([CTR-TOK-0026](../../decisions/CTR-TOK-0026.md)). An enum value above 1 fails ABI
decoding. **Two kind numberings, never one name:** the entry's parameter is a `PublicWrapKind` (0 / 1), the errors
and the address formula carry the `TokenKind` (3 / 5). Outside the ABI the first is always named `wrapKind` /
`wrap_kind` with the values `zether` / `pqz`, the second `tokenKind` / `token_kind` (PWR-0014, PWR-0015, PWR-0016).

<a id="PWR-0004"></a>**PWR-0004 — The public creator id and the addresses.** The public creator id is the factory's own
address as a native id, `PUBLIC_CREATOR = bytes32(uint256(uint160(address(factory))))`. No caller can create under it
through any other entry: `_creatorId()` answers `pad(msg.sender)`, and the factory never calls its own creation
entries; through the router it answers `subject()`, a UA the router authenticated, and the factory has no key, no
ERC-1271 answer and no fallback, so it authenticates as nothing. The factory's address is the same on every chain, so
the id is too. The public wrap of `(underlying, kind, d)` is the CREATE3 instance of

```
salt     = keccak256(abi.encode(underlying, uint8(d)))
address  = Create3.addressOf(factory, keccak256(abi.encode(PUBLIC_CREATOR, CLASS_TOKEN = 1, uint16(tokenKind), salt)))
```

with `tokenKind` 3 or 5: today's `_s` and `predictAddress(PUBLIC_CREATOR, 1, tokenKind, salt)`, unchanged. Neither the
release version, the implementation nor the env is in it (CTR-TOK-0029), so there is **one address per `(underlying, kind,
d)` per factory**, and the first creation holds it for ever: a public wrap made by a release that is later
deprecated keeps the address, `publicWraps` goes on answering it, and only a new factory generation makes another
(PWR-0007, PWR-0015's warning). **The address is not an identity.** A client never funds or approves a public wrap's address
before the factory's record exists (anything sent earlier is a surplus that anyone sweeps to the vault, PWR-0010), and
never treats equal addresses on two chains as the same wrap: the same underlying address on another chain can hold
another contract.

<a id="PWR-0005"></a>**PWR-0005 — `createPublicWraps`, in order.** `configured` (`ChainNotConfigured`). `tokenKind` = 3 for
`ZETHER`, 5 for `PQZ`. Then for `d` = 0, 2, 6, in that order:

1. **Exists.** The address of PWR-0004. If the factory has a record there, it is the answer for this `d`; nothing else
   runs for it. The record is read here, per `d`, inside the loop, never from a set computed before it.
2. **The release and its reserve**, once per call, at the first `d` without a record. `version =
   latestVersion(tokenKind)`, the latest only (owner 2026-12-04; the caller chooses no version and there is no fallback
   to an older one): `VersionUnknown(tokenKind, 0)` on a chain with no release of the kind. Then the reserve of PWR-0013:
   a `staticcall` of the release implementation's `publicWrapGas()` with a fixed 30,000 gas, made only when the gas for
   that whole stipend is present (`ProbeGasLow`, the factory's `_supports` rule: the answer never depends on the
   sender's gas). The floor is measured after the implementation's address is read and its account accessed (review
   Codex A-1, owner 2026-12-21): those cold charges come before `gasleft()`, so at the floor the read gets its whole
   30,000. A call that fails, or returns anything but exactly one 32-byte word, is
   `PublicWrapUnsupported(tokenKind, version)`: the release predates the hook (no pool release yet), and the entry
   refuses it (PWR-0011).
3. **Gas.** If `gasleft() < reserve`, the entry **stops**: for this `d` and every later one it calls no hook and
   creates nothing; a later place still answers its record if it has one (step 1), else `address(0)`. If the call has
   created nothing so far, it reverts `PublicWrapGasLow(reserve)` instead.
4. **The config.** A `staticcall` of the implementation's `publicWrapConfig(underlying, d)` (PWR-0008) with the gas left.
   The accepted answer is one ABI `bytes`: the first word is 32 and `returndatasize = 64 + ⌈len / 32⌉ · 32`. A revert
   with data is bubbled unchanged (the release's named refusal of the underlying, PWR-0010). A failure with no data, or
   any other answer, is `PublicWrapConfigFailed(tokenKind, version, d)`: the hook exists (step 2) and did not answer,
   e.g. an underlying that burned the gas of its `decimals()` read, or a hook that tried to write state; it is never
   reported as "no hook". An empty `bytes` (`len = 0`) means no public wrap of this `d` for this underlying: the answer
   is `address(0)`, nothing is created, and the loop goes on.
5. **The release's state**, once per call, at the first `d` with a non-empty config: `VersionDeprecated`; then the
   public notice of PWR-0017 (`VersionNotYetUsable`), which replaces `createToken`'s `usableFrom` test for this entry. It
   runs only when something can be created: a call for an underlying whose missing places are all impossible (step 4
   answered empty) never reads the release's state, and ends in `PublicWrapsComplete` (below).
6. **The creation:** today's `_create` with `creatorId = PUBLIC_CREATOR`, the salt of PWR-0004, the release's env and the
   returned bytes as `initArgs`, so every step of [CTR-TOK-0025](../../contracts/token-wrappers.md#CTR-TOK-0025) and
   CTR-TOK-0027 holds as for `createToken`: `KindDisabled`, the CREATE3 clone with its env, the record before any token
   code runs, `initialize(PUBLIC_CREATOR, version, initArgs)`, the `chainUid()` post-check, the underlying index and
   `TokenCreated`. A revert of `initialize` is bubbled (PWR-0011's, and every error a `createToken` of the same config
   could give).

**What a call returns, and when it reverts.** A call that returns has created at least one wrap. Each of its three
places is a record's address, an address created in this call, or `address(0)`: no public wrap of that `d` for this
underlying, or not reached for gas. **The gas stop of step 3 is the only partial outcome.** A revert of step 2, 4, 5 or
6 reverts the whole call, the creations it had made included: an `initialize` that reverts at `d = 6` leaves no token
of `d` = 0 or 2 from that call.

**A call that creates nothing reverts, whatever the reason** (owner 2026-12-04):

| Why nothing was created | Error |
|---|---|
| wraps are missing and the gas stopped the call before the first creation (step 3) | `PublicWrapGasLow(reserve)` |
| nothing can be created: every place has its record, or an empty config (`D < d`, `D − d > 28`) | `PublicWrapsComplete()` |
| any other refusal (steps 2, 4, 5, 6) | that step's own error |

`PublicWrapsComplete` is raised after the loop, when no creation was made and no step stopped or reverted. It does not
depend on the release's state: with the three present nothing of the release is read, and with only impossible places
left the hook answers empty before step 5, so a deprecated or not-yet-usable release never turns "complete" into
another error (`D < 6`: `PublicWrapsComplete` on every call once `d` = 0 and 2 exist). With less gas than the reserve
the same call reverts `PublicWrapGasLow`, since the entry cannot tell an impossible place from a missing one without
the hook. Two callers racing: the one included second creates what the first left, or reverts `PublicWrapsComplete`
if nothing is left. **Why a revert and not an empty success:** as the inner call of `RelayFeeRouter.relay` a success
pays the relayer, and `relay` reverts as a whole on any inner failure; so a replay after completion, or a relay sent
with too little gas, takes no fee (PWR-0014).

**A caller repeats.** It simulates the call. A simulated `PublicWrapsComplete` means nothing is left to do, and so does
a `publicWraps` answer with the kind's three places set: nothing is sent. **After a simulated `PublicWrapsComplete`
the caller reads `publicWraps` again and answers the places of that read,** never those of a read made before the
simulation: another sender may have completed the wraps in between, and the earlier read would give zeros for wraps
that exist (PWR-0014, PWR-0015). The simulation and that read are one logical read, at one block on one endpoint: a
read answered a block behind the simulation would show the same zeros. Otherwise it sends, and starts again. Three
sends at most (PWR-0013 for the gas limit, PWR-0014 for the node lane, PWR-0015 for the SDK).

No new event: `TokenCreated` carries `creatorId = PUBLIC_CREATOR`. The entry holds no value, takes none (`msg.value`
refused, not `payable`), and has no reentrancy surface beyond `createToken`'s: steps 2 and 4 are `staticcall`s, step 6
writes the record before the token's code runs (CTR-GOV-0033 G-1), and step 1 reads the record per `d`, so a release
that called back into the entry during `initialize` would find the records written so far and the outer call would
skip what the inner one made; the innermost such callback finds nothing left and reverts `PublicWrapsComplete`.

<a id="PWR-0017"></a>**PWR-0017 — The public notice** (owner 2026-12-04; `createPublicWraps` only). When the entry may use
the kind's latest release:

- **The kind's first release: at once.** If the latest release is the first release ever deployed for that kind on
  this factory, there is no wait, whatever its `usableFrom`.
- **A newer release: 7 days after its publication**, and never later than its `usableFrom`.

Read on chain, with no clock but `block.timestamp`:

| Word | What it reads |
|---|---|
| publication of a release | the block timestamp of its `deployTokenImplementation` transaction. The catalogue already holds it: `releaseOf(kind, version).usableFrom − noticePeriod()`, exact because the release is written with `usableFrom = block.timestamp + noticePeriod` and `noticePeriod` is written once, by `configureChain`. **No publication field is added.** |
| 7 days | the constant `PUBLIC_NOTICE = 7 days` = 604,800 seconds |
| the kind's first release | **one new catalogue field**, `mapping(TokenKind => uint64) _firstVersion`, appended after the last sequential state variable: `deployTokenImplementation` writes the version there when the kind has no release yet (`latestVersion(kind) == 0`), once per kind, never again. The catalogue cannot answer "is this the only release" otherwise: releases are keyed by version and not counted. |

```
version    = latestVersion(kind)
publicFrom = version == _firstVersion[kind]
                 ? 0
                 : min(usableFrom, usableFrom − noticePeriod + PUBLIC_NOTICE)      // publication + min(noticePeriod, 7 days)
block.timestamp < publicFrom  →  VersionNotYetUsable(kind, version, publicFrom)
```

The error is `createToken`'s, its third word the public time. Consequences, stated: with a `noticePeriod` of 7 days or
less the two entries open together (but for a first release); with a longer one the public entry opens first, so a
public wrap can be made from a release `createToken` still refuses; from a newer release's publication until its
`publicFrom`, at most 7 days, no new public wrap of that kind is created (latest only), and existing ones are
untouched; versions deployed out of numeric order follow the same two lines (the latest is "first" only if it was the
first deployed). `createToken`, `createTokenUnregistered`, `createDex` and `createInstance` keep `usableFrom` unchanged.
**Publication is the deploy, and anyone with a live approval makes it** (`deployTokenImplementation` needs the approval,
which lives up to 30 days, not the admin). So the caller of the deploy picks the publication time within the approval's
life, and with two live approvals of a kind on a fresh factory it picks which release is "first": deploying the higher
version first makes it the first release, usable at once, and the lower one deployed later changes nothing (`_latest`
stays the higher). The operating rule is PWR-0016's: at a kind's start, one live approval at a time, unless either
release may be the first.
No view is added: a client learns the answer by simulating the call, or computes it from `releaseOf` and
`noticePeriod()` once it has seen any earlier `ImplementationDeployed` of the kind. Measured on the sketch: **+306 B**
of factory runtime (36,493 → 36,799), one more storage write at a kind's first release, two more reads in a creating
call.

<a id="PWR-0006"></a>**PWR-0006 — What the factory does not know.** The factory reads no decimals, no symbol, no feature
bit and no pool field, and decodes nothing of `initArgs`. It knows three things: which two kinds are public, the three
values of `d`, and the salt. A release that changes `TokenConfig` (the pool release, any later one) changes its own
`publicWrapConfig`; the factory's code and address do not move. A later release changes the config of public wraps
created after it, never of one that exists; a wallet reads a wrap's own views (`versionOf`, `features()`, `poolOn()`,
the legs) and does not assume that two public wraps share a release.

<a id="PWR-0007"></a>**PWR-0007 — `publicWraps`.** For index `i` = 0 … 5: `tokenKind` = 3 for `i < 3`, else 5; `d` = 0, 2, 6
by `i mod 3`; the address of PWR-0004 if the factory's record there is a token, else `address(0)`. Pure address
arithmetic and six storage reads; no external call, so no underlying or release can make it revert or lie. It does
not look at the release's state either: a wrap of a deprecated release is answered like any other, and a client reads
that state itself (PWR-0015). It is
[CTR-TOK-0016](../../contracts/token-wrappers.md#CTR-TOK-0016)'s provenance lookup with the creator fixed: "the wraps the
public creator made of this underlying". It says nothing about the underlying, and it is not "the" wrapper of the
asset: every creator's own wraps of it coexist (`getWrapper`, `deployedFor`). The other provenance reads need no
change and agree with it: `creatorOf(wrap) = factory`, `infoOf(wrap).creatorId = PUBLIC_CREATOR`,
`getWrapperCount(PUBLIC_CREATOR, underlying) ≤ 6`, `contractsOfCreator(PUBLIC_CREATOR, 1, …)` pages every public wrap
of the chain, and on the token `creator() = factory`, `admin() = 0`.

## 5. The token release (SPECIFIED; BUILT on branch `public-wraps-build` for kinds 3 and 5, UNAUDITED)

<a id="PWR-0008"></a>**PWR-0008 — The hook: `publicWrapConfig` and `publicWrapGas`.** Every release of kinds 3 and 5 from
the first pool release on declares, in its ABI:

```solidity
/// The `initArgs` of this release's public default wrap of `underlying` with `decimals` decimals, i.e.
/// abi.encode(TokenConfig) in this release's own encoding; empty when no public wrap of these decimals exists for
/// this underlying. A view of the implementation: it reads the underlying and the factory, never the instance's env.
function publicWrapConfig(address underlying, uint8 decimals) external view returns (bytes memory initArgs);

/// `PUBLIC_WRAP_GAS`: the gas the factory must have left before it starts one public creation of this release
/// (PWR-0013). A constant of the release; its presence is also how the factory knows the release has the hook.
function publicWrapGas() external pure returns (uint256 reserve);
```

It is the release that builds its config, for its own `initialize`, which keeps
[IFactoryToken](../../contracts/token-wrappers.md#CTR-TOK-0025)'s rule that `initArgs` is opaque to the factory and may
change encoding by release. It is also a public **preview** of the config: anyone reads the exact bytes a public wrap
of this release would be made from at the state queried (the hook reads the underlying's `decimals()` and `symbol()`
in that call). It is not a record of a wrap that exists: an underlying whose answers have changed since (PWR-0010's
proxy) gives other bytes, and what an existing wrap was made with is read from the wrap's own views (its leg, name,
`features()`, `poolOn()`) and the factory's record. A declared view, called by `staticcall` on the implementation
like `kind()`, `modules()` and `validateEnv`; its body sits in the kind's linked library (`ZetherWrappedLib`, 12,263 B
today, and `PqzWrappedLib`, 5,881 B, against the 35,694 B library line) behind a declared forwarder on the release's
face (24,073 B and 27,437 B against 35,386 B); no body module and no `fallback`. A creation through `createToken` with
the same bytes gives the same token under the caller's creator id: the config is not a privilege, the creator id is the
provenance.

<a id="PWR-0009"></a>**PWR-0009 — The public default config.** For an underlying `U` of `D` decimals and `d ∈ {0, 2, 6}`
(research §2, §3; owner 2026-12-02 for the bits, the rate and `rescueTo`):

| Field | Kind 3 `WRAPPED_ZETHER` | Kind 5 `WRAPPED_PQZ` |
|---|---|---|
| `name` | `"Public Zether wrap of " S " (" d " decimals)"` | `"Public PQZ wrap of " S " (" d " decimals)"` |
| `symbol` | `"zt" S "." d` | `"pq" S "." d` |
| `decimals` | `d` | `d` |
| `features`, `lockedFeatures` | `0x20001` (bit 0 `PAYABLE`, bit 17 `RESCUABLE`), both | the same |
| `admin`, every role, `grantDelay` | 0 | 0 |
| `legs` | one: `(U, num = 1, den = 10^(D − d))` | the same |
| `rate` | `(0, 0)` (bit 3 clear) | the same |
| `rescueTo` | 0 = the `RescueVault` ([CTR-GOV-0025](../../decisions/CTR-GOV-0025.md)) | the same |
| `initialSupply`, `initialHolder`, `maxSupply`, `maxWrapSupply`, `reg` | 0 / empty | 0 / empty |
| `conf.shieldScale` | 1 | 1 |
| `conf.maxShielded` | `2^54` ([CTR-ZTH-0026](../../contracts/zether.md#CTR-ZTH-0026)) | `2^62` |
| `conf.confidentialFee`, `minDecoyFee` | 0, 0 | 0, 0 |
| `conf.disclosureMode`, `auditorMode`, `auditorKey` | `BUNDLE`, `NONE`, empty | the same |
| `conf` PQZ fields | all zero (another kind's) | `pqzVerifyMode = PRECOMPILE`, `proofStore = NONE`, every other zero |
| pool | `zetherPool` all zero: `mode = DEFAULT` (PWR-0001) | `pqzPool` all zero: `mode = DEFAULT` |

One wrap unit is `10^(D − d)` underlying units, and with `shieldScale = 1` a shielded unit is the same; an unwrap pays
exactly `wrapped · 10^(D − d)`. `S` is the underlying's `symbol()`, display only: read by `staticcall` with a fixed
30,000 gas, at most 128 bytes of the answer copied. **Accepted**, and kept as `S`: return data of at least 64 bytes
whose first word is exactly `0x20`, a length word of 1 to 11, `returndatasize ≥ 64 + length`, and every byte in
`[A-Za-z0-9]`. Everything else is `"TOKEN"` (a revert, no data, another offset, a longer or empty string, another
byte); the native coin is `"NATIVE"`. The probe runs only with the gas for the whole stipend (`ProbeGasLow`, the
factory's `_supports` rule), so the answer does not depend on the gas the caller forwards. It can still depend on the
access state: a `symbol()` that costs over 30,000 gas cold and under it warm gives the real symbol or `"TOKEN"` by the
first caller's choice (an access list, an earlier call in the transaction), and the three `d` of one underlying may
differ. The name is fixed by the creation and is display only: nothing reads the name or symbol for a decision, and a
client never labels by it (PWR-0015).

**What the config adds up to** (review round 1). The owner ruled each field; together they mean: the whole reserve of a
public wrap rests on the kind's proof systems, the pool's included (for PQZ the pool's new PQZH relations, for Zether
the reference string of ZAP-0041 as well), with no admin, no cap under the kind's maximum, no switch and one address for
ever. The first pool release of kinds 3 and 5 is **UNAUDITED** until an audit round covers it at its commit.

<a id="PWR-0010"></a>**PWR-0010 — Underlyings.** `publicWrapConfig`, in order:
- `decimals ∉ {0, 2, 6}`: empty.
- `U` is a token of this factory of a confidential kind (2, 3, 4, 5, 10–13, by the factory's `versionOf`): revert
  `UnderlyingConfidential(U)`; a public wrap of a confidential token is a second cap and a nesting with no use.
- `D`: 18 for the native coin, else `decimals()` by `_addLeg`'s rule (one word `≤ 255`), else `DecimalsUnreadable`.
  The hook copies at most one word of the answer and checks `returndatasize()` apart (exactly 32 bytes; review Codex
  A-3, owner 2026-12-21): an oversized successful answer is `DecimalsUnreadable`, never copied whole.
  The hook makes no code check of its own: an address without code answers the read with no data, so a code-less `U`
  ends here, `DecimalsUnreadable`, bubbled by PWR-0005 step 4.
- `D < d`, or `D − d > 28` (`10^29 > 2^96 − 1`, `RateInvalid` at the leg): empty. So an underlying of 2 decimals has
  public wraps of `d` = 0 and 2 only, and `createPublicWraps` returns `address(0)` third.
- Otherwise the encoded config of PWR-0009.

Everything else is `initialize`'s, unchanged, and reverts the call: a registered SCaaS token with bit 6 `FORCE` or bit
21 `MODERATE`. (`initialize`'s `UnderlyingInvalid` for no code at `U` is not reached through this entry, the hook having refused
first, except on a chain where an EOA delegated by EIP-7702 answers `decimals()`; the `FORCE` / `MODERATE` refusal
above is `UnderlyingInvalid(U)` too; the SDK names it `UnderlyingRefused`, the node decodes it, review G-2 / E-8.) Accepted as for any wrap, and disclosed by the wallet: SCaaS public kinds 0, 1, 8, 9; a fee charged
from the amount (the wrap credits the measured delta); an issuer that can freeze the reserve. Unsupported and
undetectable at creation, as [CTR-TOK-0011](../../contracts/token-wrappers.md#CTR-TOK-0011) says: a fee on top, a rebasing
underlying. **A fee on top is refused by the client, not warned of:** unwrap reverts on such an underlying and that
reserve is stuck (CTR-TOK-0011: unsupported, the UI refuses), and a public wrap has no guardian to disable a broken
leg; so for an underlying known to charge the sender on top the client refuses the wrap, the deposit of
it (`UNDERLYING_FEE_ON_TOP`; PWR-0015 says where it applies). A rebasing underlying is not refused: the wallet shows the surplus rule below.

**Limits, stated** (review round 1; no on-chain fix without reopening the shape):
- **A surplus is not locked on a public wrap.** Bit 17 `RESCUABLE` is locked on and `rescueTo` is the `RescueVault`
  (owner 2026-12-02), so `rescue(U)` is callable by anyone and pays `balance − reserve` to the vault, whose rescuer is
  a SCaaS address. On a rebasing underlying every positive rebase is such a surplus: **the holders' yield goes to the
  vault**, on anyone's call. The same holds for a donation and for anything sent to the address before its creation.
  CTR-TOK-0011's "excess locked; harmless" describes a wrap without bit 17. The wallet shows `rescueTo()` and this
  sentence among the wrap's facts (PWR-0015).
- **The first caller picks when the metadata is sampled.** The underlying need not be hostile: a proxy deployed in one
  transaction and initialized in the next answers `decimals() = 0` and an empty `symbol()` in between. A call made
  then creates only `d = 0`, with the rate `10^0 = 1` and the name `"TOKEN"`; once the underlying has 18 decimals that
  wrap counts one wrap unit as one base unit, for ever, and later calls make only `d = 2, 6`. The same choice exists
  for any underlying whose `decimals()` or `symbol()` can change (an upgradeable token). The place is spent for one
  creation's gas. The SDK compares each wrap's leg with the underlying's `decimals()` now and warns on a mismatch
  (`RATE_MISMATCH`, PWR-0015).
- An underlying that answers `decimals()` differently between the view and `initialize` gets a wrap whose rate and
  displayed decimals disagree; it harms the wraps of that underlying only, which depend on its honesty anyway.

<a id="PWR-0011"></a>**PWR-0011 — A public wrap has a pool, or is not created.** In `initialize` of kinds 3 and 5, after
the pool's resolution (PWR-0002): if `creatorId` is `pad(factory())` and the pool resolved to off, revert
`PublicWrapNeedsPool()`. With PWR-0005 step 2 this is the whole refusal of "a release without a pool": a release before
the pool has no hook, a pool release on a chain that cannot run the pool creates no public wrap. **Approved by the owner 2026-12-04.** Why: the
address of `(underlying, kind, d)` is used once and its config never changes; a wrap created without a pool would hold
that address for ever, and the owner ruled that the public wrap waits for the pool. A refusal costs nothing lasting:
the address stays free for the release or chain upgrade that makes the pool possible, and any creator's own wrap of
the kind is still creatable there with `createToken` ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md): no kind is
disabled). The token's own rule stays as ruled: `DEFAULT` on an ineligible chain is off and no revert for every other
creator.

**A public PQZ wrap needs the registry's PQZ key kind** (review round 1). A `PRECOMPILE` PQZ token reads its holders'
keys from its env's registry, kind `0x0142`; nothing checked that the registry has it (`validateEnv` asks only for a
registry with code, `initialize` reads no key when there is no auditor). A release published with the verifier in its
env and a registry deployed before the precompile would give three public wraps nobody can ever key, at addresses spent
for ever. So in `initialize` of kind 5, when `creatorId` is `pad(factory())`, after the self-test and before the pool's
check: `home = IUARegistry(registry).kindHome(0x0142)`; `home == address(0)` reverts
`PublicWrapNeedsKeyKind(0x0142)`. **And the keys must be of the release's set** (review round 2): a home alone does not
show that; a holder's key is usable only if it is of the token's set. So the same check requires that the home's
`verifierOf(0x0142)` answers `PROOF_SYSTEM_ID()` with the release's `PqzSet.PQZL_ID`, one 32-byte word, else the same
error. It is the registry's own construction rule (the `0x0142` verifier answers the registry build's PQZL id:
CTR-UA-0043's check, built on branch `core-l0-t2`, plan task T2a), read here against the release's set, which no publish
check compares. Only the public creator is refused: any other creator's token on such a registry is its own choice, as
today.

**A public Zether wrap needs the registry's Zether account kind** (Codex review 2026-12-07). Every shield into a
Zether token needs a registered account of kind `0x0141`, and so does every hidden pool deposit (ZAP-0015); the
registry's kind table is the list its constructor was given, and the Zether env check asks only for a registry with
code. A kind 3 pool release whose env names a registry line without that kind would give three public wraps with the
pool on that nobody can shield into or deposit to, at addresses spent for ever: the case this rule refuses, for the
other kind. So in `initialize` of kind 3, when `creatorId` is `pad(factory())`, before the pool is resolved:
`IUARegistry(registry).kindHome(0x0141) == address(0)` reverts `PublicWrapNeedsKeyKind(0x0141)`. The kind has no set,
so nothing more is compared. Only the public creator is refused, as for kind 5.

**A public PQZ wrap is PQZL** (review round 3). `requirePqz` accepts the set's PQZH id too, so a kind 5 release whose
env names the PQZH-id `PqzKeyVerifier` is a valid release at a set with `PQZH_VALUE` (today `n2048-kmax1024` only; at
`n2304-kmax4096` and `n2560-kmax16384` such a release is `PqzhValueUnsupported`, at `n2816-kmax65536` `NotPqz`); public wraps made while it is the latest would be PQZH
value tokens at their one address, which an `msig` UA and every holder kind outside PQZH's five can never hold, and
the wraps of two underlyings would differ in proof system by their creation date. So in `initialize` of kind 5, when
`creatorId` is `pad(factory())`, after the self-test: the token's proof-system id must be the release's
`PqzSet.PQZL_ID`, else `PublicWrapNeedsPqzl()`. A check of the contract, not a pin of a deploy script.

**The token-side errors**, declared in the kind's interface (`IZetherToken`, `IPqzToken`) with the pool release, as
PWR-0003 declares the factory's:

```solidity
error PublicWrapNeedsPool();                    // kinds 3 and 5: a public creation whose pool resolved to off
error PublicWrapNeedsKeyKind(uint16 kind);      // kind 5, 0x0142: the env registry cannot key holders of the release's
                                                // set; kind 3, 0x0141: it has no Zether account kind
error PublicWrapNeedsPqzl();                    // kind 5: a public creation whose proof system is not the set's PQZL
error UnderlyingConfidential(address underlying); // the hook, PWR-0010
error ProbeGasLow(uint256 gasLeft);             // PWR-0002: the factory's signature, the same selector
```

**`PQZ` without the precompile.** The public config is `PRECOMPILE`, so on a chain without the PQZ precompile
`initialize` reverts with today's named error `PqzSafety.SelfTestFailed(address)`, before the pool is looked at:
`SelfTestFailed(address(0))` when the release's env names no `PqzKeyVerifier` (the zero-dependency env of such a
chain; the verifier's constructor cannot run without the precompile), `SelfTestFailed(PQZ)` when it names one and the
precompile does not answer the set's self-test. On a chain with no kind 5 release at all the entry reverts
`VersionUnknown(WRAPPED_PQZ, 0)`. PWR-0019 says what happens when the chain gains the precompile. There is no `OFFCHAIN` public PQZ wrap: its verifier would be an
operator the wrap could never leave. On such a chain the public wraps are the Zether ones, and `publicWraps` answers
zero in places 3–5. A PQ UA still uses the Zether wrap: its signatures authorize the public side (wrap, unwrap, pay,
the shield's and unshield's public leg, [CTR-ZTH-0051](../../contracts/zether.md#CTR-ZTH-0051)); the confidential account
of a Zether token is a classical BLS12-381 key by nature, and the wallet says so.

**What a public PQZ wrap needs of the chain, in one place.** Chain and catalogue state → the outcome of
`createPublicWraps(U, PQZ)` for a place that is missing and possible, in the order the checks run:

| State | Outcome |
|---|---|
| no kind 5 release in the catalogue | `VersionUnknown(WRAPPED_PQZ, 0)` |
| the call has less than the stipend of the reserve read (PWR-0005 step 2) | `ProbeGasLow(gasLeft)` |
| the latest kind 5 release predates the hook, or its `publicWrapGas()` read fails | `PublicWrapUnsupported(WRAPPED_PQZ, version)` |
| less than the reserve is left before the first creation (PWR-0005 step 3) | `PublicWrapGasLow(reserve)` |
| the hook does not answer (PWR-0005 step 4) | `PublicWrapConfigFailed`, or the hook's own revert bubbled |
| the latest release is deprecated | `VersionDeprecated` |
| a newer release inside its public notice (PWR-0017) | `VersionNotYetUsable(kind, version, publicFrom)` |
| kind 5 is not enabled on the factory (`_enabled` starts with kinds 0 and 1 only) | `KindDisabled(WRAPPED_PQZ)` |
| the release's env names no `PqzKeyVerifier` (catalogued while the chain had no precompile) | `SelfTestFailed(address(0))` |
| the verifier's `PRECOMPILE()` is not `0x…5caa0f01`, or its proof-system id is not one of the release's set | `NotPqz(pqz, psid)` |
| a verifier is named; no precompile at `0x…5caa0f01`, or op 6 does not answer the release's `PqzSet.SELFTEST`; also an op 6 call starved of gas (`PqzSafety` unchanged, PWR-0015 re-confirms) | `SelfTestFailed(PQZ)` |
| op 6 passes; the release's verifier carries the set's PQZH id at a set without `PQZH_VALUE` | `PqzhValueUnsupported()` |
| op 6 passes; the env's registry has no home for key kind `0x0142`, or its `0x0142` verifier is not of the release's set | `PublicWrapNeedsKeyKind(0x0142)` |
| op 6 passes; the release's verifier carries the PQZH id at a set with `PQZH_VALUE`, which is `n2048-kmax1024` only (the proof system is not PQZL) | `PublicWrapNeedsPqzl()` |
| op 6 passes; the release's set has no pool (`PqzSet.HAS_POOL` false: `n2816-kmax65536`) | `PublicWrapNeedsPool()`; no op 15 call |
| op 6 passes; op 15 answers another word than `POOL_SELFTEST`, e.g. `…00`: the schedule in force is not PQP-0051's complete one (every exported row of ops 8–12 and 14, a positive `poolSelftestGas`, and op 13's four positive prices `poolAppendMdsGas`, `poolAppendP2Gas`, `poolPathMdsGas`, `poolPathP2Gas`; [PQP-0051](2026-11-30-pqz-anonymity-verify.md#PQP-0051)) | `PublicWrapNeedsPool()` |
| the op 15 call fails or returns no word (gas) | `ProbeGasLow(gasLeft)` |
| the pool builds; the env's sink pointer has no code or other bytes | `PoolSinkKeyMismatch()` (PQP-0005) |
| all present | the wrap is created, pool on |

The order of the rows is the order of the checks; with two faults at once the earlier row's error is the one returned
(no key kind and a set without a pool: `PublicWrapNeedsKeyKind`; no key kind and a PQZH verifier at `n2048-kmax1024`:
`PublicWrapNeedsKeyKind`, `PqzStateLib`'s order, review A-1). For `ZETHER` the first eight rows hold with kind 3;
then, in the order of kind 3's checks:

| State (kind 3) | Outcome |
|---|---|
| the env's registry has no home for the Zether account kind `0x0141` | `PublicWrapNeedsKeyKind(0x0141)` |
| the pool verifier set's probe lacks its gas, or a must-succeed call of it fails (PWR-0002) | `ProbeGasLow(gasLeft)` |
| the pool resolved to off (the probe answers `false`) | `PublicWrapNeedsPool()` |
| the pool builds; a key digest does not match (ZAP-0009) | ZAP-0009's error |
| all present | the wrap is created, pool on |

A starved `PROOF_SYSTEM_ID()` read gives `PublicWrapNeedsKeyKind` too (kind 5); a starved `kindHome` or `verifierOf`
read, a typed call, reverts with no data, which the SDK takes as out of gas and steps down (PWR-0013; review A-3).
The SDK confirms a `PublicWrapNeedsKeyKind` at ample gas before it reports "not on this chain as it stands" (PWR-0015).

With these:
- **Op 6 is one word for the whole set**: it covers the set's PQZL and PQZH known answers together. A precompile that
  implements PQZL only cannot pass at a set that has PQZH; such a chain takes a release built for a `PqzSet` whose
  `SELFTEST` that precompile answers (PWR-0019).
- **The proof system of a public PQZ wrap is the set's PQZL**, checked at creation (`PublicWrapNeedsPqzl`, above).
  The id comes from the release's verifier (`PqzKeyVerifier.PROOF_SYSTEM_ID`); the hook chooses none.
- **The pool needs more than the token:** a set with PQZH and the pool constants, and a schedule that prices every
  pool row. A chain with the precompile on a pre-pool schedule passes op 6 and gets `PublicWrapNeedsPool`, not
  `SelfTestFailed`.
- **The registry key** is the registry's own kind `0x0142`, the `PRECOMPILE` class. The scoped records of
  [CTR-UA-0043](../../contracts/accounts.md#CTR-UA-0043) are the `OFFCHAIN` classes and play no part: there is no
  `OFFCHAIN` public PQZ wrap.
- **No post-quantum signature precompile is needed** to create a public wrap or to run its default pool: `initialize`
  reads no ML-DSA or Falcon path, and the pool reads one only under `CHAIN_DERIVED`, which `DEFAULT` never is. A PQ
  holder's relayed call verifies its signature in software where the chain has no such precompile
  ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)); its gas is the UA gas rows', not this spec's.
- **Per set:** at the three sets with a pool a public PQZ wrap is creatable; at `n2816-kmax65536` none is, with the
  precompile present and healthy, and `publicWraps` keeps zero in places 3–5 (a stated limit of that set, which is for
  customer chains).

<a id="PWR-0019"></a>**PWR-0019 — A chain that gains the PQZ precompile later** (owner 2026-12-04; e.g. a chain where PQZ
does not run today). Checked against the code at `dev` `d067a93aa`:

- **Decided at call time, nothing stored.** `createPublicWraps(U, PQZ)` holds no per-chain capability: the factory has
  no flag, list or cache for it. The answer is the kind 5 release's own `initialize` (`PqzStateLib.init`): the
  release's env must name its `PqzKeyVerifier` (`deps[ENV_PQZ_VERIFIER]`), and `PqzSafety.requirePqz` then runs the
  precompile's self-test live. **A refused call spends no address:** it reverts as a whole, so the CREATE3 proxy and
  the record are rolled back and the three addresses of PWR-0004 stay free.
- **When the precompile arrives, the same entry creates the PQZ wraps, with no factory change.** What is needed is in
  the catalogue, not in the factory's code: the release's `PqzKeyVerifier` deployed on the chain (its constructor now
  passes), a kind 5 env that names it, and a kind 5 release deployed with that env. One precision: a release keeps the
  env version it was deployed with, so a kind 5 release that was catalogued earlier with the zero-dependency env does
  not start working by itself; a **new release version** (the same code will do) is published with the new env, and
  `createPublicWraps` uses it as the latest. By PWR-0017 it is usable at once if it is the kind's first release on this
  factory, and 7 days after its publication if an earlier kind 5 release exists there. The pool must be on as for
  every public wrap, and the registry must hold the PQZ key kind (PWR-0011's table lists every state and its outcome).
- **A precompile that differs from ours** (another address or another interface, e.g. one standardised by an EIP).
  The precompile's address, the self-test word and the call format are compiled into the release's code (`PqzSafety`,
  the set's `PqzSet`), not into the factory. So a new kind 5 release, with its `PqzKeyVerifier` or an adapter for that
  precompile, is all the token side needs; **the factory stays as it is.** Such a release is new cryptographic code
  (a new `proofSystemId` and vectors if the transcript or relation differs, UNAUDITED until its round), and it gets
  public wraps only if that precompile also verifies the pool's statements, else PWR-0011 refuses them. Op 6 is one
  word for the whole set, so a precompile that covers only part of a set (PQZL without PQZH) needs a release built for
  a `PqzSet` whose `SELFTEST` it answers. An adapter keeps the self-tests' form: one word for op 6's and op 15's place,
  and no failure but out of gas (PWR-0002's rule rests on it).
- **The contrast with `UARegistry`, and one thing the entry does not remove.** The registry fixes its kind table at
  construction, so a chain change there takes a new registry generation
  ([CTR-UA-0005](../../contracts/accounts.md#CTR-UA-0005)); the public-wrap entry needs no new factory, because the
  release carries the capability. But a `PRECOMPILE` PQZ token reads its holders' PQZ keys from the registry (kind
  `0x0142`), and a registry generation deployed while the chain had no precompile does not list that kind
  (`UAKindDisabled(0x0142)`). On such a chain the first PQZ release therefore comes with a registry generation that
  lists `0x0142`, named in the release's env (the factory's existing publish check: the router's registry, or a
  generation of its line). That is the registry's rule, unchanged; no factory change follows from it. **The
  registry's kind is checked, not left to the deploy:** a public PQZ creation on a registry without a home for
  `0x0142`, or whose `0x0142` verifier is of another set, reverts `PublicWrapNeedsKeyKind(0x0142)` (PWR-0011). The check
  shows a home of the release's set and no more. It does not show that a holder can register a key there: a registry
  whose verify cap is under the registration proof's cost, or with no holder kind that may carry a PQZ key, is a
  deploy error those two reads cannot see. That part is PWR-0016's approval rule: one PQZ key registered and proven on
  that registry line before the kind 5 approval exists.

<a id="PWR-0012"></a>**PWR-0012 — The remainder.** With `den = 10^(D − d)` most amounts are not a multiple of the rate.
`WrappedLib` pulls only the multiple (`used`, as `previewWrap` computes it) and leaves the rest with the sender; a
`used` of 0 is `WrapTooSmall` (owner 2026-12-02, Q2; every wrapped kind). That change is built apart, plan task T2d on
branch `core-l0-t2`, and is not specified here. The public wraps require it: no public wrap is created by a release
without it (it ships in or before the first pool release of kinds 3 and 5). What it cannot remove: a fee-on-transfer
underlying can still leave less than one wrap unit in the reserve, locked, as today.

## 6. Gas and size rules (SPECIFIED)

<a id="PWR-0013"></a>**PWR-0013 — As many as the gas allows: the reserve, the cap and the senders' rules** (owner
2026-12-04, §1 items 7 and 10). For `d` = 0, 2, 6 in turn `createPublicWraps` skips a wrap that exists, stops if
`gasleft() < PUBLIC_WRAP_GAS`, and otherwise creates (PWR-0005 step 3). It never reverts for lack of gas between two
creations; a call that creates nothing reverts (PWR-0005). At 2^24 a Zether call creates two and the next one (the
built kind 3 creation measures 6,291,858 gas, its reserve 7,865,000), a PQZ call one (§2; review E-6).

- **The reserve is the release's:** the constant `PUBLIC_WRAP_GAS` of each release of kinds 3 and 5, from the first
  pool release on, served by its declared view `publicWrapGas()` (PWR-0008). The factory reads it from the kind's latest
  release in each call that finds something missing, and holds no gas figure of its own, so the pool release and
  every later one change it with no factory change (the reason the config is the release's too, PWR-0006).
- **The figure: `PUBLIC_WRAP_GAS ≥ measured × 1.25`,** where `measured` is the gas used by one public creation of the
  release:
  - **regular plus state gas, with no reservoir.** The EIP-8037 reservoir is only the part of a gas limit above 2^24,
    and the `GAS` opcode cannot see it; at or under 2^24, and on a chain without EIP-8037, a creation takes its state
    gas from `gasleft()` (kind 3 before the pool: 0.75 M regular, about 3.3 M state). It is the regime forge runs;
  - in its dearest case: the hook and the `symbol()` probe; the clone, the record and the index writes with nothing
    indexed; `initialize` with every check it runs (kind 5: op 6, op 15, the sink check of PQP-0005, the pool's first
    writes; kind 3: the pool verifier set's probe, the key digests of ZAP-0009, the pool's first writes);
  - for kind 5 on the priced stand-in of §10, at the costliest recorded schedule of the release's set; on the
    reference underlying, a plain ERC-20 without a proxy (`_addLeg` forwards all its gas to `decimals()`, so an
    underlying's cost has no bound);
  - the 25 % (controller call, owner may override; the owner's figure was 10 %) holds the 63/64 kept back over the
    five or six call levels under the check, about 5 to 10 %, and a costlier honest underlying. Under the cap a
    larger reserve costs at most one creation fewer per call.
- **Where it lives:** in the release's own source, an ordinary gas pin, old → new in the commit; never in `set.toml`
  or the set's generated files. Kind 5: one literal per set, chosen by `PqzSet.NAME`, folding to one literal per
  build; the last arm of the selection is `type(uint256).max`, so an unknown set name fails closed with
  `PublicWrapGasLow`. At `n2816-kmax65536` (no pool) the literal is the measured gas that reaches
  `PublicWrapNeedsPool`, times 1.25. Kind 3: one constant.
- **The pin is one forge test per release, kind and set:** it measures one creation (the reference underlying with
  one possible place, `D = 0`) and asserts the bound. **Op 15 is not priced yet:** the pool release pins
  `poolSelftestGas` (PQP-0053) before the reserve.
- **The ceiling, two of them.** `gasleft()` is regular gas and never exceeds the chain's `tx_gas_cap` (2^24 =
  16,777,216 under EIP-7825). In a direct call the entry sees that less its cost before the check, about 16.7 M;
  through `relay` it sits under two more calls and sees about 16.2 M (`× (63/64)²`, less the router's code). The
  check passes only if the reserve is under the bound, and **the lower one is the trigger**. Direct: a measured
  creation of at most about 13.35 M under 25 % (15.2 M under 10 %); through `relay` about 12.95 M. At the recorded prices with op 15 priced as op 6, one kind 5 creation is about 12.4 M at the 3,337,000
  schedule, its reserve about 15.5 M: about 0.7 M under the lower bound [computed, not measured]; at the 2,012,000 schedule
  about 9.8 M and 12.2 M. An op 15 above about 3.85 M at the 3,337,000 schedule puts the reserve over the lower
  bound (no relayed public PQZ creation), above about 4.3 M over the direct one (none at all), by the check alone.
  The pool release pins `poolSelftestGas` and measures the creation at that price; **if the reserve exceeds the lower bound, the numbers go to the owner before the
  release is published** (nothing changes now), and the pin test asserts the reserve is under it.
- **A reserve that is wrong for a chain.** Too small (a dearer schedule, an underlying dearer than the margin): a
  creation can run out of gas, which reverts the whole call with the creations it had made; nothing is half-made, no
  address is spent, and that chain takes a release version with a larger constant. Too large: fewer per call.
- **The cap,** defined here once, bounds a transaction's whole gas limit: the lowest of the chain's block gas limit
  (15 M on Hedera); the chain's `tx_gas_cap`, where it has one and no EIP-8037 (under EIP-8037 that cap bounds the
  regular gas only, and a limit above it is normal: the part above is the state-gas reservoir); the lane's
  `max_gas_per_tx`, for a send through a lane; and, for a sender's own transaction, what its balance covers at its
  fee and what the caller chooses. Which regime a chain is in, and its `tx_gas_cap`, are the node's per-chain reading
  ([submit lanes](../../node/submit-lanes.md#NODE-LANE-0023), the networks book), never a literal and never a chain
  id. A cap under one reserve shows in the simulation as `PublicWrapGasLow`: nothing is sent.
- **The senders' rules,** defined here once. The sender chooses the gas; the contract and the node search for none.
  No `eth_estimateGas` (it ends at the lowest limit that does not revert, which is one creation), no fallback limit,
  and no gas figure in SDK or node code.
  1. **Direct send** (the SDK or a wallet with a native account; the node's unsigned row): simulate and send at
     2^24, or at the chain's `tx_gas_cap` or the cap where lower; a wallet that builds its own transaction may name
     more, up to the block gas limit where the regime allows it. The repeat, and when it stops, are PWR-0005's (a
     simulated `PublicWrapsComplete`: a place can stay zero for ever, so "while some are missing" is not the test).
     Unused gas is not charged, but the underlying's code runs at this limit, so a hostile one can consume all of it:
     a wallet that builds its own transaction shows the limit before it sends for an underlying it has no record of.
     **The SDK's and the CLI's `CreatePublicWraps` action** (owner 2026-12-21, review E-5 = C-5 = Codex C-2 = Codex
     E-9): the create call itself is the caller's word on gas; `CreatePublicWraps` has no gas field and no prepare
     step; the SDK keeps choosing the limit as built (each send at the limit above, lowered to what the payer's
     balance covers at the fee, at most three sends).
  2. **Step-down, for a client's own direct transaction only** (controller call, owner may override). If the
     simulation runs out of gas, or reverts with no data (an empty revert counts as out of gas: a creation started
     at the reserve and could not finish), the client lowers the limit by one `PUBLIC_WRAP_GAS` and simulates again,
     at most 3 tries, and sends at the first limit that succeeds. A named revert is the answer, not a step. The
     node's direct row has no step-down: its one `eth_call` decides.
  3. **Relay:** no rule of its own (§1 item 11). The client names a `gas_limit` and simulates the signed `relay` at
     exactly it; that simulation decides, and on a revert the client sends directly or waits.

<a id="PWR-0018"></a>**PWR-0018 — The size lever: the creation engine and the three view-only checks move into
`OpenFactoryLib`** (owner 2026-12-04; size lever 1, a linked external library, ARCH-POS-0029's first choice). The entry,
the view and the public notice add 2,087 B to a factory with 574 B left (§2); with both moves the sketch is 33,213 B,
about 2,073 B under the `plain` line, the library 9,344 B. **Not in the sketch:** the gas rule of PWR-0013 (the reserve
read, the check, the stop and its two errors), added after it, a few hundred bytes of the factory [estimate, not
compiled]. The build measures it first; if the margin under the line falls below 1 KB, the sizes go to the owner
before anything else is moved.

- **(a) The creation engine.** `_instance`, `_index` and the rest of `_create` run in the library for `createToken`,
  `createTokenUnregistered`, `createPublicWraps`, `createDex` and `createInstance`. The factory declares its five index
  maps (`_rec`, `_wrappers`, `_byUnderlying`, `_all`, `_byCreator`) as **one struct at their present position** and
  passes its storage pointer, with the release's `Env` storage pointer; **the library names no slot**. The slots do
  not move (`_rec` stays at slot 8, pinned by a test, since the Zether state vectors read it). The creator id, the
  kind switch, the release checks and the notice stay in the factory; the library reads no `msg.sender`.
- **(b) The three view-only checks.** `_checkImplementation`, `_checkModules` and `_checkRelease` (with
  `_validateEnv`, `_supports` and the release's `factoryInfo()` read) run in the library, `view`, with the same errors
  in the same order.
- Every entry stays declared in `IOpenFactory` with its signature, errors and events; nothing is reached through a
  `fallback`. `TokenCreated` keeps the factory as emitter.

**The build's obligations**, each a gate of the factory build:
1. **Behaviour unchanged.** The factory suites (`test/v2/` and every suite that creates through the factory), the
   CREATE3 known answers (`smartcontracts/vectors/factory/create3_kat.json`, `test/v2/Create3Kat.t.sol`) and the
   Zether and PQZ state vectors pass **unchanged**: no expected value, address, slot or event is edited to make them
   pass. A differential test runs the pre-move factory and the new one on the same inputs at the same addresses: return
   and revert data, logs, every slot written, every contract created. The pre-move factory is built for that test from
   git, at the commit before the move, into a directory of its own with its own library (`legacy/` is not built, and
   the copy kept there is the backup, not the test's input); it stays out of `forge build src` and of the size gate.
2. **The library's header is corrected.** `OpenFactoryLib`'s NatSpec says today "no storage, no `msg.sender`, no state
   change (`view`)"; with (a) it writes the factory's index, creates (CREATE2) and emits. The header states what each
   function does, that the library is only ever delegate-called by the factory, and that it still holds no
   SELFDESTRUCT, no CALLCODE and no DELEGATECALL of its own; an opcode test pins that, as `LinkClosure` does for the
   releases' libraries (whose pins do not move: `OpenFactoryLib` is in no release's closure).
3. **The checks of a library split** (AGENTS.md): DELEGATECALL storage (the struct pointer, the layout test),
   `this` (the factory: the CREATE3 deployer and the caller of `initialize`), `msg.sender` (not read), return data
   and reverts (verbatim), the record before any token code runs (CTR-GOV-0033 G-1), a direct call to the library
   refused.
4. **Pins move old → new, in the commit; two pins are created.** The size ratchet, in
   `smartcontracts/evm/size-baseline/factory.json` (the gate reads the `size-baseline/` directory; it was the one file
   `size-baseline.json` when §2 was measured): `OpenFactory` 34,712 → the built figure (sketch 33,213), with the
   reason. `OpenFactoryLib` has **no row today**: the build adds one with its `_forms` entry (form `library`, 1,610 B
   today → the built figure, sketch 9,344). `test/v2/layout/` has **no `OpenFactory` layout file
   today**: the build adds it (`_rec` at slot 8 and the four maps after it, `_firstVersion` last); obligation 1's "no
   expected value edited" is about the pins that exist, and these two are new, stated as new. Every gas pin a creation
   moves
   (about +7,900 regular gas per `createToken`, §2) with its old and new figure; the set-sensitive tests at the other
   three sets, since their pins move with bytecode.
5. **Deploy.** The library is deployed and linked before the factory as today (`open_factory_lib` in the books), and
   verified with it; the factory's address moves with this build in any case (a reset).

## 7. The node (SPECIFIED; BUILT on branch `public-wraps-build`, not merged, UNAUDITED, where marked)

<a id="PWR-0014"></a>**PWR-0014 — `createPublicWraps` is relayable, as a plain permissionless row, off by default.** It
is not an `mtx*` entry: it reads no subject, takes no signature and no fee, and gives the same result whoever sends it
(the creator id is the factory's, never the sender's). It is still worth a row, because a subject whose only key is not
a native one holds no gas coin and needs the wrap to exist before its first relayed `mtxWrap`. So:

- **The row.** `typed.rs` `PLAIN`: `("createPublicWraps", ["open_factory"], "address underlying,uint8 wrapKind")`; the
  job's `op` is `{entry: "createPublicWraps", contract: "open_factory", token: <OpenFactory>, validUntil, args:
  {underlying, wrapKind}}`. The target is `op.token`, as for every plain row (there is no `args.target`: an `args` key
  outside the row is refused), and `validUntil` is the job's own, since the entry carries none. The node builds the
  calldata from the named fields (no hex; `HEX_ARGS_REFUSED`). `wrapKind` is the `PublicWrapKind` number, 0 `ZETHER` or
  1 `PQZ`; a `TokenKind` (3 / 5) appears in no job field.
- **The contract kind `open_factory` is new in the node** (today `OpenFactory` has no node row; the label exists only
  in the audit test). Its `guard.rs` rule: the target equals the chain's configured `token_factory`, bound to this
  chain; unset, or another address, is `CALL_TARGET_REFUSED`. The kind `factory` stays the `SmartKeyAccountFactory`.
  `selector_audit/`: `OpenFactory.createPublicWraps` is class `PERMISSIONLESS(unsigned …)`, the allow-list equal to
  the audit in both directions ([NODE-JOB-0019](../../node/job-api.md#NODE-JOB-0019)). `publicWraps` is a view, no row.
- **Two ways to relay it, the node's built ones** (owner 2026-12-04: the relay path stays open; round 2's removal is
  reversed). The job is an unsigned write with a free `underlying`.
  - **Direct, the lane pays:** under the chain's `params.relay_unsigned_public_wraps = true` (default `false`:
    `UNSIGNED_WRITE_NOT_PAID`, nothing read or sent), the gate form of the unsigned `PqChat` and `PqVault` writes
    ([call table](../../node/job-api.md#call-table)).
  - **As a relay fee's inner call:** `RelayFeeRouter.relay` with `createPublicWraps` as `target`'s call (an
    `mtxRelayFee` job with `call`), **under the node's generic relay-fee rules, with nothing specific to this
    function** (owner 2026-12-04, §1 item 11). The guard rule of `open_factory` runs on the inner target as on the
    direct path. Sponsoring is the direct row. Two generic node rules this form relies on, both for every relay-fee
    job and both written into the node docs with the build: a job that names a `gas_limit` gets one `eth_call` at
    exactly that limit and is sent at exactly it, or is refused by name (an addition to
    [NODE-LANE-0023](../../node/submit-lanes.md#NODE-LANE-0023), SPECIFIED); and the fee's value is the node's, read by
    the client from a generic fee quote (PLANNED), priced by the node's own per-token fee rule and never a market
    price (branch `relay-fee-per-token`). This spec defines no pricing. **Relay client and lane details belong to
    the SDK and node plans (PLANNED).**
  - `createPublicWraps` is not an `mtx*` entry; whoever has no relay sends the transaction itself, from any native
    account.

  It is a namespace job with the
  grant, as every factory job; door A (`POST /v1/op`) takes no factory job, and this spec adds none. **So the direct
  row is posted through the job API by a client that holds a granted namespace's key** (an operator's or a sponsor's
  service); a wallet's SDK holds no such key and posts no plain job (PWR-0015, the action's sends). **Built state**
  (2026-12-14, plan A7; UNAUDITED): the row, the kind `open_factory` and its guard on the direct path and on a
  relay's inner target, the flag, and the lane's steps 1 to 4 are BUILT on branch `public-wraps-build`, not merged, UNAUDITED; the generic exact-`gas_limit` rule and the
  fee quote of the relay-fee form are not, and have no plan yet (the node relay plan's). Sponsorship
  ([NODE-SPN-0001](../../node/sponsorship.md#NODE-SPN-0001)) is SPECIFIED, not built: once built, its rules apply to this
  row as the booking of who paid, and a policy for it names its underlyings; it is not this row's gate. **What the
  flag costs the operator, stated:** up to one transaction at the lane's cap per send, for any contract address a
  client of a granted namespace names. A hostile underlying can answer `decimals()` cheaply in the simulation and burn
  its forwarded gas at inclusion, so the send reverts at the limit, not at one creation's cost; that job ends, and
  another underlying is another job. The per-subject grief score ([NODE-LANE-0015](../../node/submit-lanes.md#NODE-LANE-0015))
  has no subject on an unsigned job, so it bounds nothing here; the bounds that apply are the namespace's grant and
  the lane's gas breaker.
- **The lane's steps for one job**, the node's own guarantee, whoever the consumer is:
  1. Read `publicWraps(underlying)` through the chain's node list
     ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), and compute PWR-0004's three addresses of the kind itself. A
     non-zero answer that differs is refused `PUBLIC_WRAP_ADDRESS_MISMATCH`: nothing is sent, the job never ends
     with an address the node did not compute, and it stays `queued` as on a transport error, since it is one
     RPC node's wrong answer and another node of the list may answer rightly. The check proves the address, not the existence: that a wrap
     exists rests on the node list.
  2. Simulate the call at the direct-send limit of PWR-0013, as an `eth_call` at that explicit limit with the return decoded: the
     limit it then sends at, with no step-down.
     This is an exception to [NODE-LANE-0023](../../node/submit-lanes.md#NODE-LANE-0023)'s form (an `eth_estimateGas`
     with no gas field, no return data), the third beside `mtxSettle` and the cache
     parts, written into `submit-lanes.md` with the build. A simulated `PublicWrapsComplete` **completes the job**
     and nothing is sent: so also for an underlying one of whose places stays zero for ever (2 decimals: `[a0, a2,
     0]`), which "the three are set" alone would never satisfy. **The job's result is then a second read:** the lane
     reads `publicWraps` again, as in step 1 with its address check, and answers the places of that read.
     **The simulation and that read are one logical read:** both on one endpoint pinned to one block hash, or as
     the sticky read where the chain profile has no pinned reads
     ([scaas-rpc](../../clients/scaas-rpc.md#CLI-RPC-0004), "The sticky read"; its `HeadMoving` is a transient
     put-back at the lane, as a transport error); a second read answered a block behind the simulation would end
     the job `consumed` with zeros. The read follows the simulation's endpoint whatever the list's policy
     (PWR-0015's action says why). The places
     of the first read are not the result: wraps completed by another sender between that read and the simulation
     would be answered as three zeros. Any other simulated revert is the job's refusal, with the decoded error, as
     for any plain job whose simulation reverts.
  3. Otherwise send, wait for the receipt, and start again at step 1, whatever the receipt. A send that reverted is
     no failure by itself: another sender may have made the wraps between the simulation and the inclusion (the send
     then reverts `PublicWrapsComplete`), and step 2 finds the job complete. The job ends with an error only when a send
     reverted and step 2 does not find it complete (no automatic resend of the same failure), or
     when three sends have been made and something is still to create; never `dead` while a transaction may still
     land. One job in flight per `(chain, underlying, wrapKind)`.
     <a id="public-wraps-reverted-send"></a>**What the job names for a send that reverted** (2026-12-14, on Part
     A's build, §11 item 22; BUILT on branch `public-wraps-build`, not merged, UNAUDITED, plan A7). A receipt carries no revert reason, and the lane recovers none: it makes no replay
     of the call at the receipt's block and asks no trace of the chain's nodes. A replay runs on that block's
     state, not at the transaction's place in it, and an underlying can answer a call otherwise than it ran at
     inclusion (the operators' note), so a replayed reason would be a guess stated as a fact. The reason is what
     steps 1 and 2 find after the receipt, at the head: complete, the job is `consumed`; a simulated revert, the
     job is `dead` with that decoded error, which is the head simulation's and is not stated as the send's; a
     simulation that succeeds (something is still to create and the same
     call would now pass), the job is `dead` with **the reverted send's hash** and the statement that the wraps
     are not complete, and no decoded error. The receipt is settled by then, so no transaction of the job may
     still land. Whoever needs the reason reads the transaction by its hash.
  4. **The direct job's states are the node's existing ones** ([job states](../../node/job-api.md#states)): no
     state and no edge is added, there is no `done` state, and the transition vector the clients share does not
     change.
     - **Every send is the lane's own journaled send,** as the cache parts of
       [NODE-JOB-0029](../../node/job-api.md#NODE-JOB-0029) are: a row of its own in the node store, `signed` at its nonce
       and hash before the send (no row, no send), tied to the job, and tracked, bumped and settled `mined` or
       `reverted` by its receipt, after a restart too.
     - **The send count is the number of those rows,** read from the store and never a counter in memory: "three
       sends" holds across restarts.
     - **The job stays live while a send is in flight or something is left to create:** `leased`, and back `queued`
       (`leased → queued`) under the reason `PUBLIC_WRAPS_PENDING`, its status naming the sends made and the one in
       flight. **A put-back under `PUBLIC_WRAPS_PENDING` counts no attempt:** the lease incremented `attempt_count`
       and the put-back writes `attempt_count − 1` in its own state write, as the verdict put-back of
       [job-api](../../node/job-api.md#NODE-JOB-0022) does, so the attempt cap
       ([NODE-LANE-0014](../../node/submit-lanes.md#NODE-LANE-0014)) never ends a job between its sends. The wait
       cannot loop for ever: every send row settles, by its receipt or its gap-fill's, and each round before that
       ends before any simulation or send. While the send rows cannot be read the job waits the same way, uncounted
       and past `validUntil` too, for as long as the store fails: that bound is the operator's store, not a receipt. The job itself is never `signed`, `broadcast`, `mined` or `reverted`: those are its sends' states, so a
       client that follows the status feed never takes the first receipt for the job's end.
     - **It ends `consumed`** (`leased → consumed`: the chain shows the job's effect, whoever sent it) when step 2
       finds it complete, with the places of step 2's second read and the hashes of its own sends. A job that finds
       nothing to send ends the same way, with no send.
     - **It ends `dead`** (`leased → dead`) with its error and the hashes of the sends it made (the error decoded
       where a simulation gave one; for a reverted send, [the send's hash](#public-wraps-reverted-send)), in three
       cases: step 3's two, and step 2's refusal (a simulated revert other than `PublicWrapsComplete`), which can
       come after one or two sends, e.g. a newer release's notice opening between them.
     - **Every `dead` of a job that has made a send waits until its sends are settled,** whatever the cause (the
       three above, expiry at `validUntil`, the attempt cap, a deny entry): the job is "before submit" for its
       whole life in the table's terms, so without this rule those edges would end it with a transaction that may
       still land. Settled means: each row `mined` or `reverted` by its receipt, or `dead` by its gap-fill's
       receipt; none `signed` or `broadcast`. Until then the job stays `queued` under `PUBLIC_WRAPS_PENDING`; then
       steps 1 and 2 run once more and decide: `consumed` if they find it complete, else that end, which carries
       the hashes of the sends made as the three error cases do.
     - **A cancel while any send of the job is unsettled is refused `409 TOO_LATE`,** the answer a broadcast job
       gets (its body `{state}`, as the last row of NODE-JOB-0007's table), and the job is unchanged; there is no
       waiting cancel. Once every send is settled, cancel works as for any job.
     - **A send row is journaled only for a job that is `leased` in the same store transaction,** and a deny entry
       is ordered the same way. The job row makes no `leased → signed` step, the write that orders a cancel against
       a send for every other job, so this property takes its place: a cancel that races a send's journal ends
       either `cancelled` with zero sends from then on, or the row journaled and the cancel `409 TOO_LATE`, never
       `cancelled` with a send that lands.
     - <a id="public-wraps-where"></a>**Where these rules hold** (2026-12-14, on Part A's build, §11 item 22). They are of two
       kinds, by who holds the job's row.
       - **The lane's, on every path that brings a job to it** (BUILT on branch `public-wraps-build`, not merged, UNAUDITED, plan A7, the legacy pull path included): each
         send is a row of the node store, journaled before the send; the send count is the number of those rows;
         while one of them is unsettled the lane puts the job back under `PUBLIC_WRAPS_PENDING` and reports no end,
         past `validUntil` too; the lane reports the job `queued`, `consumed` or `dead`, never `signed`,
         `broadcast`, `mined` or `reverted`.
       - **The node store's, for a job whose row the node holds** (the node's own queue,
         [NODE-JOB-0021](../../node/job-api.md#NODE-JOB-0021)): the cancel `409 TOO_LATE`, the put-back that counts no
         attempt, and the send row journaled only for a job `leased` in the same transaction. BUILT on branch `public-wraps-build`, not merged, UNAUDITED: built and tested there in
         the store and the own queue (plan A7); no EVM chain is served by the own queue yet, so no EVM job reaches
         them today (plan follow-up F1). The wait of the edges the store makes by itself, the attempt cap and a
         deny entry, is SPECIFIED: those edges are built with the own queue's scheduler and take the wait with them.
       - **This spec claims none of the store's rules for a job of the legacy pull path**
         ([NODE-JOB-0010](../../node/job-api.md#NODE-JOB-0010)). There the job's row, state, attempt count, deadline
         and cancel are the producer's, the path is transitional, and no rule is written here for a producer. What
         the node guarantees there is the lane's part above. So on that path a producer that ends its own row
         while a send is unsettled ends that row only: the send row is the lane's, stays tracked in the node store
         and may land; and the send is journaled without the `leased` check, since the store holds no state of
         that job.
  5. **The relay-fee form is an ordinary relay job,** one send per job: steps 2 to 4 are the direct row's alone.
     `relay` returns nothing, so the places created come from the receipt's `TokenCreated` logs; the repeat is the
     client's, with a new signature.
- The indexer needs nothing new: a public wrap is a `TokenCreated` with `creatorId = PUBLIC_CREATOR`.

**Operators' note.** New: a plain row, the contract kind `open_factory` (it needs `token_factory` configured), an audit
class row, and the parameter `relay_unsigned_public_wraps` (default off). No job shape of an existing entry changes.
Also new, written into `job-api.md` with the build: the refusal code `PUBLIC_WRAP_ADDRESS_MISMATCH` (the job stays
`queued`) and the waiting reason `PUBLIC_WRAPS_PENDING` (a direct job `queued` between its sends). A direct job ends
`consumed`, never `mined`: its sends are the lane's own journaled rows (PWR-0014 step 4). Two things a consumer sees
that differ from another never-published job: a cancel while one of its sends is unsettled answers `409 TOO_LATE`
where NODE-JOB-0007's table answers `cancelled` (a job of the node's own queue; on the legacy pull path the cancel
is the producer's, [step 4](#public-wraps-where)); and the job can stay `queued` under `PUBLIC_WRAPS_PENDING` past its
`validUntil` until its sends are settled. A note, not a rule of this spec, for a producer on the legacy pull
path (`ops.md` carries it): a put-back under `PUBLIC_WRAPS_PENDING` reports no failed attempt, and ending a row
whose reason names a send in flight does not stop that send.
**The flag closes the direct row only:** an operator that serves relay fees also serves `createPublicWraps` as a
relay fee's inner call, under its relay-fee settings. That inner call runs the code of an underlying the client
names, at the lane's gas, so a send can end at its limit with no fee; the bounds are the namespace's grant, the gas
breaker, and the payer's grief score once built. **The lane's gas cap, for the direct row:** `max_gas_per_tx` must
be a little over one `publicWrapGas()` of the kind's latest release; the default 3,000,000 is below every creation
(the built creations measure about 6.3 M for kind 3 and more for kind 5, `publicWrapGas()` the reserve), and under one reserve the simulation reverts `PublicWrapGasLow` and the job is
refused. A cap between one and three creations makes more sends per job. The pool field's `mode` (§3) does change the `mtxCreateToken` job's `config` shape, with the pool release: `mode`
is a named field, and a job without it is refused `BAD_PAYLOAD: … mode: missing` (NODE-JOB-0026; no default in the
node).

## 8. `ua-rs`, the SDK and the clients (SPECIFIED; BUILT on branch `public-wraps-build`, not merged, UNAUDITED, where marked)

<a id="PWR-0015"></a>**PWR-0015 — How a wallet uses it.**
- **`ua-rs` (L3):** nothing to sign. Three helpers beside the factory's others (`factory.rs`, where CREATE3 lives): the
  calldata of `createPublicWraps(address,uint8)`; the decoder of `publicWraps(address)`'s six words into six named
  places (each word an address or 0, any other shape refused); and `public_wrap_address(factory, underlying,
  wrap_kind, d)`, PWR-0004's arithmetic. **The entry's own return is decoded apart:** `createPublicWraps` returns three
  words, which the node lane and the SDK read from a simulation; its decoder (three named places, 96 bytes, any other
  shape refused) sits beside the six-word one, and neither accepts the other's length. `wrap_kind` is `zether` /
  `pqz` (0 / 1 at the ABI only); the `token_kind` 3 / 5 exists only inside the address formula. The bindings over
  `ua-rs` (`ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb`) carry them. **`clientkeys`, the JS reference, gets them too** (review round 2): `factory.js` already holds CREATE3
  (`create3Salt`, `create3Address`) and the creation config encoder, so it takes the `mode` change (§3) and
  `publicWrapAddress`, the calldata and the two decoders, read against `public_wraps.json`. **The four identity-layer ports
  are PLANNED** (`ua-py`, `ua-go`, `ua-cs`, `ua-dart`): they have no factory surface (no CREATE3, no call encoder) and
  nothing in them would read a public wrap; the vectors of PWR-0016 are there for the day one of them gains it.
- **SDK (L4), the read:** `public_wraps(chain, underlying) -> PublicWraps { zether: { d0, d2, d6 }, pqz: { d0, d2, d6
  } }`, each an optional address: named fields, never a positional array. It reads the view through the chain's node
  list ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): failover by default, the majority option on request) and checks
  every non-zero answer against `public_wrap_address`: an RPC node that answers another address is refused, since the
  address is a pure function of public inputs. The check proves the address, not the existence: a node can answer the
  right address for a wrap never created, so existence rests on the node list, and a wallet that moves value on it
  uses the majority option.
- **SDK, the action:** `create_public_wraps(chain, underlying, wrap_kind)` is PWR-0005's loop: read; simulate; on a
  simulated `PublicWrapsComplete` read `publicWraps` again (with the address check) and return the places of that
  read, the simulation and that read being one logical read (one endpoint pinned to one block hash, or the sticky
  read, as the lane's step 2). **Under the majority option the action's result still rests on the simulation's
  endpoint,** as the simulation does: the read is tied to it and is not an agreed read. It moves no value;
  existence, for a wallet, is the agreed `public_wraps` read and the facts read below; with the three places set, return; else send; read again; three sends at most.
  <a id="public-wraps-sends"></a>**The SDK's sends are two** (2026-12-14, on Part A's build, §11 item 22):
  - **the transaction itself,** with a native account and the caller's word (BUILT on branch `public-wraps-build`, not merged, UNAUDITED, plan A8; UNAUDITED);
  - **a relay-fee job,** for a subject with no native account (SPECIFIED; built with the SDK's generic relay-fee
    flow, in the SDK relay plan, which is not written yet: no task of the public-wraps plan builds it).

  **The node's plain job is not a send of the SDK.** PWR-0014's direct row is a namespace job with the grant and no
  door takes it, so it is posted by a client that holds a namespace key, through the job API, and the lane runs the
  loop itself; a wallet then sees the wraps by `public_wraps`. An SDK send of it would need a door that takes the
  job, which this spec does not add: not specified; the plan's open point 3 puts it to the owner. The gas rules
  are PWR-0013's and are not repeated here. **With a relay
  fee** (SPECIFIED, as the second send above) the SDK follows its generic relay-fee flow (§1 item 11): it names a `gas_limit`, takes the fee from the node
  and computes none, signs, and simulates the signed `relay` at exactly that limit. If the simulation reverts, runs
  out of gas or reverts with no data, it hands nothing over and returns `not_now(relay_limit)`: the caller sends
  directly or waits. After a send lands it signs again for what is still missing. The details are the SDK relay
  plan's (PLANNED). `not_now(relay_limit)` is that send's result and is built with it: the result type names it
  today (BUILT on branch `public-wraps-build`, not merged, UNAUDITED, plan A8) and no path of the SDK returns it.
  The relayer chooses the gas, so a
  signature may buy more than one creation, never less than one: a transaction that creates none reverts and takes no
  fee. The places come from the receipt's `TokenCreated` logs and the read after it. It returns one named result per
  `d`:

  | Result | When |
  |---|---|
  | `exists(address)` | the record was there before the call, or is there after it without this call's `TokenCreated` (another sender made it meanwhile); also a place the read made after a simulated `PublicWrapsComplete` shows set |
  | `created(address)` | made by this call: the receipt's `TokenCreated` and the read after it agree |
  | `not_possible(reason)` | no public wrap at this place: `decimals` (an empty config, PWR-0010; a place still zero in the read made after the simulation reverted `PublicWrapsComplete`), `no_release` (`VersionUnknown(kind, 0)`), `no_hook` (`PublicWrapUnsupported`), `no_precompile` (`SelfTestFailed(address(0))`; `SelfTestFailed(PQZ)` and `NotPqz` once confirmed, below), `no_pool` (`PublicWrapNeedsPool`), `no_key_kind` (`PublicWrapNeedsKeyKind`, kind 5's `0x0142` or kind 3's `0x0141`), `not_pqzl` (`PublicWrapNeedsPqzl`, `PqzhValueUnsupported`), `underlying_refused` (a bubbled refusal of PWR-0010, its error named) |
  | `not_now(reason)` | `relay_limit` (the simulation of the signed `relay` at the job's `gas_limit` did not succeed: send directly or wait; SPECIFIED, with the [relay-fee send](#public-wraps-sends)); `not_yet(public_from)` from `VersionNotYetUsable(kind, version, publicFrom)`; `deprecated` from `VersionDeprecated`; `kind_disabled` from `KindDisabled` |
  | an error | everything else, verbatim: `PublicWrapConfigFailed`, `ProbeGasLow`, `PublicWrapGasLow` at the chain's limit, a transport failure, `EndpointNoMajority` under the majority option |

  so a wallet tells "not on this chain as it stands" from "after `public_from`" without a mapping of its own. **No
  `not_possible` reason is cached.** `decimals` holds for the `decimals()` read made in that call: an underlying
  whose answer changes later (PWR-0010's proxy: `D = 0`, then 18) gains places. A release or a chain upgrade cures each
  of the others (PWR-0011, PWR-0019).
  **`no_precompile` is confirmed, not inferred:** `SelfTestFailed(PQZ)` is also what an op 6 call starved of gas gives
  (`PqzSafety` forwards `gas()` and reads a failed call as a failed test), and low-gas calls are ordinary under the
  gas rule. For `SelfTestFailed(PQZ)` the SDK reports `no_precompile` only after its own `staticcall` of op 6 at ample gas does
  not answer the set's word; otherwise the error is a gas error, returned verbatim. `SelfTestFailed(address(0))` is
  an env read, not a gas-dependent call, and needs no confirmation. `NotPqz` is `not_possible(no_precompile)` too
  (a verifier for another address or set). **`no_key_kind` is confirmed the same way:** a starved read of the
  registry gives `PublicWrapNeedsKeyKind` too, so the SDK reads the registry itself at ample gas before it reports
  it: `kindHome(0x0141)` for the Zether kind; `kindHome(0x0142)`, `verifierOf(0x0142)` and its `PROOF_SYSTEM_ID()` for
  PQZ.
- **SDK, the default `d`:** six public wraps per underlying split its users into six anonymity sets, so the SDK names
  one: `d = 6`, the usual precision of the underlyings wrapped, or for an underlying of fewer decimals the largest of
  0, 2, 6 not above them. A wallet offers that one first and the others on request.
- **SDK, the default `wrap_kind`, decided with the default `d` as a pair:** the two kinds split the set once more,
  so the SDK names one pair `(wrap_kind, d)` per chain and underlying, `d` the default above. It is `pqz` where the
  PQZ wrap **of that `d`** exists in `publicWraps`, or that place is missing and a PQZ creation is possible **now**
  (the call `createPublicWraps(underlying, PQZ)` ends in a creation; PWR-0005's repeat then reaches the place); else
  `zether`; the other kind on request. A PQZ wrap of another `d` does not decide: with only `d = 0` made and a newer
  release inside its notice, `(pqz, 6)` could not be used for up to 7 days, so the pair is `(zether, 6)`. Every other
  **answer of the chain** to that call gives `zether` for the time being: `not_possible`, `not_now` (`kind_disabled`,
  `deprecated`, `not_yet`: for up to the 7 days of PWR-0017 a new underlying defaults to the Zether wrap) and a named
  revert returned as an error (`PublicWrapConfigFailed`, `ProbeGasLow`, `PublicWrapGasLow`). **A read that got no
  answer of the chain decides nothing:** a transport failure, and under the majority option `EndpointNoMajority`, is
  returned as that error with **no default kind**; the wallet asks again, or the user chooses. **The
  default moves, once:** when a chain gains its first kind 5 pool release (or the precompile, PWR-0019) every wallet's
  default turns to `pqz`, the Zether public pool of that underlying stops receiving new deposits, and its holders
  withdraw from a set that only shrinks; a wallet keeps showing a holder the wrap it already holds. **The reads that
  decide the kind follow [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)**: failover by default; under the majority
  option both of them, the `publicWraps` read and the `createPublicWraps` call, are **agreed reads at one block**
  ([CLI-RPC-0005](../../clients/scaas-rpc.md#CLI-RPC-0005): an `eth_call` whose revert is a value, compared by its data).
  The call is here a read of the chain's state, not the simulation before a send, which stays failover. **It is the
  same request to every endpoint:** one explicit gas limit (2^24, or the chain's `tx_gas_cap` or block gas limit where lower; never a lane's cap, a balance or a caller's choice) and one fixed sender, a constant of the SDK, the zero address, never the user's account
  (the entry reads no `msg.sender`: the creator id is the factory's, PWR-0004); a request with no gas field would run at each endpoint's own call cap, and two honest endpoints would
  return a different number of places. **Its compared value is "success, or the revert's data"** and nothing else
  of the answer: the decision reads no more, and endpoints that clamp the limit differently still agree while each limit holds one creation. Only the
  majority option keeps one node from turning the choice from the post-quantum kind to the classical one (by an
  answer of `SelfTestFailed`, or by no answer); under failover one node's answer can, and what holds in both modes is
  that the kind and its reason are shown. The SDK returns which kind it chose and why, and a wallet shows it.
- **The facts a wallet shows before it moves value into a wrap,** read from the token and the factory: the
  underlying's address (never only its symbol); `infoOf(wrap).creatorId = PUBLIC_CREATOR` on the factory the client
  trusts; `admin = 0`; `features = 0x20001`; the rate `10^(D − d)`; `rescueTo()`, with "a surplus on this wrap is swept
  by anyone to this address" (PWR-0010); `poolOn()`; the release version and `isTokenDeprecated(kind, version)`; and for
  the Zether wrap that the confidential side is classical.
- **Warnings**, named, shown before value moves in, none a refusal: `RELEASE_DEPRECATED` (the wrap's release is
  deprecated; the wrap keeps its address and only a new factory generation makes another, PWR-0004); `RATE_MISMATCH`
  (the wrap's leg is not `10^(D_now − d)` for the underlying's `decimals()` now, PWR-0010: a wallet never presents such a
  wrap as "the `d` wrap" of the underlying); `AUDITOR_BLIND_TO_POOL` on a create-token request (§3).
- **One refusal**, named: `UNDERLYING_FEE_ON_TOP`. For an underlying the client knows to charge the sender a fee on
  top of the amount, the client refuses the wrap of it and builds nothing
  ([CTR-TOK-0011](../../contracts/token-wrappers.md#CTR-TOK-0011): unwrap reverts and the reserve is stuck; PWR-0010). The
  knowledge is the client's own record of the underlying, since no contract can detect the case; a fee charged from
  the amount stays a disclosure. <a id="public-wraps-fee-on-top"></a>**Where it applies** (2026-12-14, on Part A's
  build; §11 item 22): one record, given by the caller as a named field of the request, two places.
  - **The wrap, which is the rule.** With the record set, every operation the SDK prepares that deposits the
    underlying into a wrap is refused before anything is built or signed, **with no read of the chain: whatever
    the wrap, public or not.** This is CTR-TOK-0011's "the UI refuses them" made the SDK's rule, so the refusal
    rests on no label and no node's answer. The entries are, today, `mtxWrap`, `mtxWrapLeg`, `mtxWrapToUA`, `mtxWrapShield`, `mtxWrapOrder` and
    `mtxAddReserve`; a test classifies every entry the SDK prepares as a deposit or not, so a later entry cannot
    be left out unseen. It is the deposit that is stuck, so this is the
    guard. SPECIFIED (plan B2).
  - **The creation.** `create_public_wraps` is refused under the same record, before any read (BUILT on branch `public-wraps-build`, not merged, UNAUDITED, plan A8;
    UNAUDITED). It guards no value: the entry is permissionless, another sender makes the same wraps, and a wrap
    that exists is not made safe by it. It keeps a payer from spending a creation's gas on a wrap its own client
    will not fund.

  The record refuses nothing else: not the read `public_wraps`, and never an unwrap, the one way out for whoever
  holds such a wrap: an unwrap's request has no such field, and the SDK keeps the record nowhere between requests.
- **The label.** A client says "public wrap" only when `infoOf(wrap).creatorId = PUBLIC_CREATOR` on the factory it
  trusts, always beside the underlying's address, and never from a name or symbol: anyone can `createToken` a token
  named `"Public Zether wrap of USDC (6 decimals)"`, and a hostile underlying whose `symbol()` is `"USDC"` gets a
  genuine public wrap of that name.
- **Wording:** the SDK's types and the clients' strings say "public wrap" (made by the public creator, no admin). They
  never say "official", "safe", "verified" or "default token of" an asset: the factory vouches for no underlying.
- **App cores, CLI, bindings, clients:** one read and one action each, named as the SDK's; no gas figure in SDK code
  (the reserve is read from the release, PWR-0013; the per-chain gas table is release data).

## 9. Vectors, deploy, catalogue, other families (SPECIFIED; other families PLANNED)

<a id="PWR-0016"></a>**PWR-0016 — Vectors and the catalogue.**
- **Vectors** (`smartcontracts/vectors/factory/`, generated by a forge test, read by `ua-rs`, `clientkeys` and the
  SDK, and by any port that later gains the helpers): `public_wraps.json` with rows `(factory, underlying, wrap_kind, token_kind, d) →
  salt, address` for the two kinds (both numbers in every row, under their two names), the three `d`, an ERC-20 and the
  native coin (the CREATE3 KAT's form); and `public_wrap_config.json` with, per pool release and kind, `publicWrapGas()`
  (kind 5: one row per set, keyed by the set's name, the `n2816-kmax65536` row being the figure that reaches
  `PublicWrapNeedsPool`) and the `publicWrapConfig` bytes (equal across sets: no field of PWR-0009 depends on the set) for underlyings of `D` = 18, 6, 2 and 0 decimals and for each row of PWR-0009's symbol
  rule (a valid symbol, an unreadable one, an over-long one, another offset word, a length word above 128, a byte
  outside `[A-Za-z0-9]`). The pool `mode` rows are the pool specs' create-token vectors. No signed digest is involved,
  so no canonicalisation trap.
- **Deploy:** the entry ships with a factory build: a new factory address on every chain, so a testnet reset with its
  usual steps (every contract verified, the books in `deployments/<key>.json`). No script creates a public wrap: SCaaS
  deploys the factory, the community creates the wraps ([CTR-TOK-0015](../../contracts/token-wrappers.md#CTR-TOK-0015)). A
  deploy script's self-check may call `publicWraps` and expect six zeros. Kinds 3 and 5 start disabled on a fresh
  factory (`_enabled` holds kinds 0 and 1): the deploy enables them (`setTokenKindEnabled`), else the entry reverts
  `KindDisabled`. **Publish order for the pool release of kinds 4 / 5** (the one statement of it: PWR-0002, PQP-0002,
  PQP-0120 and the plans refer here). Owner rulings of 2026-12-14; they replace the text of two fix rounds (Codex
  review of 2026-12-07, K-4; pool review of 2026-12-13, S-7); the review record of the text as rewritten is the
  [specs README](README.md)'s public wraps row (re-review 2 of 2026-12-14, D-7). The order binds pool releases
  only, and a pool release exists only at a set with a pool (`PqzSet.HAS_POOL`; "What a pool release is", below).
  It has two inputs, the release's env and the PQZ precompile of the chain the release is published on:

  | The release's env | The PQZ precompile on the chain | Publish |
  |---|---|---|
  | names no `PqzKeyVerifier` (`deps[ENV_PQZ_VERIFIER]` zero) | not asked | after the sink pointer check |
  | names a `PqzKeyVerifier` | this set's | after the pool schedule is in force at the head block and the sink pointer check; kind 5 also after one proven PQZ key |
  | names a `PqzKeyVerifier` | none, or another set's | refused by name, `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`: the env is wrong for this chain |
  | names a `PqzKeyVerifier` | could not be read | refused by name, `PUBLISH_PRECOMPILE_UNREAD` |

  **How the chain's precompile is read:** by one call at the head block, `06 00000000` to the precompile's address
  (op 6, the set's self-test). *This set's precompile:* the call succeeds and returns the one word `PqzSet.SELFTEST`.
  *None, or another set's:* the call succeeds and returns anything else (no data, as an address without code gives;
  another set's word). *Could not be read:* the call fails, or the read does not complete (ARCH-POS-0015).
  `PqzSafety.selfTest`'s one boolean folds the last two together; the check reads the call's success and its return
  data apart.

  **An env that names no `PqzKeyVerifier`** (the zero-dependency env of a chain without the precompile, PWR-0011;
  PWR-0019's first release; the `OFFCHAIN` pool of PQP-0060) has no silent case (PWR-0002): a `PRECOMPILE` creation
  reverts `SelfTestFailed(address(0))` there and an `OFFCHAIN` token is never `DEFAULT`-eligible. The release is
  approved with the sink pointer check alone, and nothing is asked of the chain's precompile.

  **An env that names a `PqzKeyVerifier`, on a chain with this set's precompile:** the release is published only
  after that chain's pool schedule is in force, meaning active at the head block and not merely present in the
  chainspec (the complete schedule of [PQP-0051](2026-11-30-pqz-anonymity-verify.md#PQP-0051): every pool row,
  `poolSelftestGas` and op 13's four prices, each positive), and its sink pointer is stored (PQP-0005); before that
  every `DEFAULT` token would be created without a pool, silently and for ever (PWR-0002). **A kind 5 release also
  waits for one proven PQZ key** (Codex review 2026-12-07): its approval is created only after one holder's PQZ key
  has been registered and proven on the env's registry line
  ([CTR-UA-0029](../../contracts/accounts.md#CTR-UA-0029)). **The line, not one generation's list** (review of
  2026-12-14, B-3; controller call, the owner may override; owner: no): each generation keeps its own `0x0142` list
  ([CTR-UA-0071](../../contracts/accounts.md#CTR-UA-0071)), so the check walks `predecessor()` from the env's
  registry, at most `MAX_GENERATION` = 16 generations
  ([CTR-UA-0070](../../contracts/accounts.md#CTR-UA-0070)), skips a generation that answers
  `kindEnabled(0x0142) = false`, and is met by one UA in any list it reads. Reason: the owner's Change of
  2026-12-14 says "on the env's registry line", and a key proven in an older home keys its holder on every later
  generation's tokens. Old: "that registry's `0x0142` list", under which a generation that enables the kind with no
  registration of its own would block the release beside a proven key in its predecessor. That shows what
  PWR-0011's two reads cannot: that a registration passes on the line. Stated limit: a key in a predecessor does
  not show that the newest generation's own verify cap admits a registration. The key rule binds this row only: no other row with a verifier publishes.

  **An env that names a `PqzKeyVerifier`, on a chain with no precompile or another set's:** nothing is approved or
  published, and the script refuses by name (`PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`). `PqzKeyVerifier` is a contract on
  the chain that wraps the precompile (op 3), and its constructor runs `PqzSafety.requirePqz` and a probe, so it
  cannot be deployed on a chain without this set's precompile. The state therefore has two origins only: a
  misconfigured env (the named address has no code, or is another set's verifier), or a chain that removed or
  switched its precompile after the verifier was deployed. In both the env is wrong for the chain, and the release
  is published there under the zero-dependency env, the first row. That is how a chain without the precompile gets
  its pool, `CUSTOM` on an `OFFCHAIN` token (PQP-0060), so no kind is disabled
  ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)). A chain that gains the precompile later publishes a new
  release version under an env that names the verifier (PWR-0019), which is the second row and waits for the pool
  schedule. Old (pool review of 2026-12-13, S-7): published after the sink pointer alone, with an operating rule for
  the chain that gains the precompile later and an open point on the kind 5 key; both are gone with it.

  **An env that names a `PqzKeyVerifier`, on a chain whose precompile could not be read:** nothing is approved or
  published, and the script refuses by name (`PUBLISH_PRECOMPILE_UNREAD`). A failed read is not an absence. A
  probe's answer is the chain's, never the caller's gas (ARCH-POS-0038, PWR-0002): our precompile fails on this
  input only when out of gas, so a starved read on a chain with this set's precompile, taken for "none", would send
  the operator to the zero-dependency env on a chain that has the precompile (pool re-review of 2026-12-13, R-2).
  The two refusals keep their own names because their remedies differ: read again with the call's whole price, or
  change the env.

  **The order is bound to the approval, not to a script:** anyone with a live approval publishes (PWR-0017), so the
  approval of a kind 4 / 5 pool release whose env names a `PqzKeyVerifier` is created only after the chain's
  precompile was read as this set's at a mined block and op 15 has answered `POOL_SELFTEST` there in a mined block;
  for kind 5 only after a `0x0142` list of the line holds one UA; and for every pool release only after the sink pointer's data
  equals PQP-0005's expansion. No approval is created in the two refused rows. **The native admin's own deploy
  needs no approval** (the factory's deploy gate passes its call; review of 2026-12-14, B-1), so the same checks
  come before that deploy too: every script that publishes as the admin, the deploy script and the standalone
  `script/pqz/e2e.py` alike, makes them before its publishing send, and a refusal leaves no approval and no
  catalogue row. **The checks above are the off-chain guard, and it binds the repository's publishing harnesses
  only** (owner ruling 2026-12-14; owner: yes; re-review 4 of 2026-12-14, B-10 to B-12): the deploy script,
  `script/pqz/e2e.py` and the on-chain run's scripts named below. The SDK and the CLI are generic signing tools:
  their typed approval entry (`UAApproveTokenRelease`, which a payer self-relays,
  [CTR-GOV-0023](../../decisions/CTR-GOV-0023.md)) and their native send, which signs any calldata, a direct
  `approveTokenRelease` or `deployTokenImplementation` among it, make no publish-order check, and no tool outside
  this repository makes one. They are outside the harness check and inside the contract's, next. Old (re-review 3
  of 2026-12-14, B-8; controller calls, owner: no; never built): the SDK's approval entry made the guard's checks
  before its signature, by the set its build carries, with the refusal `PUBLISH_ENV_UNPUBLISHED`; withdrawn: an
  approval's hashes name no parameter set, an SDK build with the admin entry may carry no PQZ set, and the native
  send passes beside the entry.

  **The publish order on-chain** (owner ruling 2026-12-14; owner: yes; SPECIFIED, the pool L2 plan's Task 24b;
  nothing built; UNAUDITED when built). The precompile's rows are enforced by the pool release's own code, in
  `validateEnv`. `OpenFactory` calls it by `staticcall` at every `deployTokenImplementation`, after the deploy
  gate (a live approval consumed, or the native admin's own call) and before the catalogue row is written, and
  bubbles its revert: the transaction reverts whole, with no catalogue row, the kind's `latestVersion` unchanged
  and the approval still live. A confidential kind enters a catalogue by that entry only
  (`UnregisteredConfidentialKind`), and a release's env version is fixed there. **Entered** for kinds 4 and 5, in
  a build whose set has a pool (`PqzSet.HAS_POOL`, the constant of the release's own build), under an env whose
  `deps[ENV_PQZ_VERIFIER]` is non-zero. The check then makes two calls to the precompile's address
  (`PqzSafety.PQZ`), `06 00000000` and op 15's pool self-test, and reads each call's success and its return data
  apart:

  | Off-chain row | What the release reads | On-chain |
  |---|---|---|
  | the env names no `PqzKeyVerifier` | nothing: no call to the precompile | accepted as before this rule |
  | this set's precompile, the pool schedule in force | op 6 returns the one word `PqzSet.SELFTEST`, op 15 the one word `PqzSet.POOL_SELFTEST` | accepted |
  | this set's precompile, the pool schedule not in force | op 6 as above; op 15 succeeds with anything else (`…00`: no pool rows) | reverts `PublishPoolScheduleNotInForce()` |
  | no precompile, or another set's | op 6 succeeds with anything but that word (no data; another set's word) | reverts `PublishEnvVerifierNoPrecompile()` |
  | the precompile could not be read | either call fails | reverts `PublishPrecompileUnread()` |

  A call that fails for gas is the last row, a refusal, so no gas limit turns a starved read into a publication
  (ARCH-POS-0038's probe rule); a `validateEnv` that itself runs out of gas returns no data and the factory
  reverts `EnvRefused`. Op 15 is not asked when op 6 has refused. **Not entered:** kinds 12 and 13 (`DEFAULT`
  resolves to off there and has no silent case), every build at a set without a pool, and an env that names no
  verifier; their `validateEnv` is unchanged. **What the contract does not check**, and why each is no silent
  case: (a) *the approval.* `OpenFactory` is one bytecode for every set and an approval holds hashes only, so the
  factory cannot tell a pool release at `approveTokenRelease`; the approval publishes nothing, and the deploy
  under it meets the check, so an approval made before the schedule publishes nothing before it. (b) *The sink
  pointer at publication:* the token's own check at creation (`PoolSinkKeyMismatch()`, PQP-0005); the off-chain
  guard checks it before the send. (c) *The kind 5 key rule:* a condition on the registry line that only the
  off-chain guard checks; it shows that a registration passes on the line and keeps no silent case out. (d) *A release whose code omits the check* is another release: the admin's approval or own deploy
  names the code by its hash, as for every rule a release's code carries. (e) *After publication:* a chain that
  drops its pool rows later creates `DEFAULT` tokens without a pool; a chain is assumed to keep an activated
  schedule. **The off-chain guard stays, as an extra layer:** it refuses before a send, with the operator's
  remedy in its line, and holds (b) and (c); its two refused rows and its schedule row now also revert on-chain.
  **Change (owner 2026-12-16, T24b-7; owner: yes; status: BUILT on branch `pqz-pool-l2`, UNAUDITED): op 6 is dropped
  from `validateEnv`; the release reads the env's `PqzKeyVerifier` instead.** The entered check makes one call to
  `deps[ENV_PQZ_VERIFIER]`, `PRECOMPILE()`, and requires its success and one 32-byte word equal to `PqzSafety.PQZ`
  (zero above the address's 20 bytes), else it reverts `PublishEnvVerifierNoPrecompile()`; op 15 is not asked then.
  Op 15 stays as before: its word `PqzSet.POOL_SELFTEST` or `PublishPoolScheduleNotInForce()`, a failed call
  `PublishPrecompileUnread()`. No call `06 00000000` is made at publication. Why: a `PqzKeyVerifier` with code on
  this chain ran, in its constructor, `PqzSafety.requirePqz` (this set's self-test on the precompile) and the
  pinned `R_REG` probe at `PqzSafety.PQZ`, on this chain; a second op 6 at publication adds nothing that read does
  not, and costs `selftestGas` (2,232,000 on the SCaaS testnet schedule) per deploy. Old: op 6 then op 15, the
  table above, `PublishPrecompileUnread()` also for a failed op 6. New, the table's rows: "this set's precompile"
  reads the verifier bound to `PqzSafety.PQZ`; "no precompile, or another set's" is an env verifier not bound to
  it (its read failing, short, dirty, or another address), since no `PqzKeyVerifier` deploys on such a chain; "could
  not be read" is op 15 failing. The off-chain guard's op 6 row is unchanged. Gas: the deploy pays op 15's price and
  one `PRECOMPILE()` read. Measured again after the relocation pass before Task 26 (`test_publishOnChain_gasNote`,
  default set, op 15 at the SCaaS testnet's `poolSelftestGas` 2,439,000 added by arithmetic): kind 4 regular
  4,432,624, regular + state 46,302,604 (was 48,534,604 with op 6); kind 5 regular 4,971,248, regular + state
  59,319,908 (was 61,551,908), now within the ethereum-mainnet (59,941,408) and moonbeam (60,000,000) blocks.
  **Nothing deployed is upgraded** ([CTR-TOK-0003](../../decisions/CTR-TOK-0003.md): the catalogue is append-only):
  the check ships in the code of the pool release of kinds 4 / 5, a new version in each factory's catalogue, and
  `OpenFactory`'s code is unchanged by it. **Gas:** a guarded deploy pays the two calls' prices once (on the
  SCaaS testnet schedule `selftestGas` 2,232,000 and `poolSelftestGas` 2,439,000; a chain's own schedule decides)
  on top of the release deploy; the plan's task measures the deploy against the transaction cap and the block and
  stops for the owner if it does not fit. No creation and no token call pays it. **What a pool release is** (re-review of 2026-12-14, B-1; controller call, the owner may
  override; owner: no): a kind 4 / 5 release at a set with a pool (`PqzSet.HAS_POOL`) whose env names a
  `PqzKeyVerifier` or carries the sink slot (`deps[ENV_PQZ_POOL_SINK]`, PQP-0005). **At a set without a pool**
  (re-review 2 of 2026-12-14, B-5; `HAS_POOL` false, at `n2816-kmax65536` only, read from the flag and never from
  the set's name) no release is a pool release and no row above applies. The plugin refuses there a schedule that
  mentions the pool ([PQP-0051](2026-11-30-pqz-anonymity-verify.md#PQP-0051)), so the second row's schedule never
  comes; and `POOL_SELFTEST` is the zero word there, which is op 15's answer without a row, so the comparison
  would pass and show nothing. Kinds 4 and 5 are published there as before this rule, under an env that names a
  verifier too: no pool schedule waited for, no op 15 read, no sink pointer, and no key asked for kind 5 (a public
  PQZ wrap is not creatable at that set, `PublicWrapNeedsPool()`). A release under an env of exactly one dependency, zero, is none: without
  a verifier it has no silent case (the first row's reason), and without the slot every creation with the pool on
  reverts `PoolSinkKeyMismatch()` by the token's own check, so no token of it holds a pool and none lacks one
  silently. The on-chain run's scripts publish such releases on factories of their own; they check that env shape
  before they send (`PUBLISH_HARNESS_ENV`) in place of the rows above. The deploy script and `script/pqz/e2e.py`
  never publish that shape at a set with a pool, so a chain without the precompile still gets its pool from the
  first row. The pool L2 plan's Task 27 lists every publisher with its treatment, the signing tools outside the off-chain guard as a class of their own,
  under a test that fails on one it does not list. A deployment whose registry line is new holds no proven key: its kind 5 release under a verifier
  env is published in a later run, after the first proven registration. The deploy script makes the same
  checks (the env's verifier; then the precompile's row, op 15's answer and, for kind 5, the `0x0142` list; the sink
  pointer always) as the second guard, and refuses to publish otherwise. Tests (the pool L2 plan's Task 27): this
  set's precompile, refused before the schedule and published after it; no precompile (no data) and another set's
  word, the sink pointer stored: refused `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`, nothing approved or published, the
  same chain answering `PqzSet.SELFTEST` with the pool rows being published (the control); the unread case on the
  stand-in with the pre-pool schedule, the read starved below its price: refused `PUBLISH_PRECOMPILE_UNREAD`, never
  `PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`, the same stand-in read at its whole price being the row of this set's
  precompile (the control). Mutants: a release published after the sink pointer alone where the precompile is
  absent or another set's; a failed read taken for "none". At the set without a pool (B-5): a release of kinds 4
  and 5 under an env that names a verifier is published with no pool schedule and no op 15 read; mutant: the guard
  entered there. The env without a verifier, the kind 5 key rule with its
  walk of the line, and the admin's own deploy are that Task 27's too, with their tests and mutants (review of
  2026-12-14, B-1 to B-3; was: the build plan's Task B6 rows, a request to Task 27); the build plan's Task B6 shows
  a kind 5 release with the hook passing through the same guard. What a creation does where op 15 answers `…00` is the
  creation's own rule, tested there (PQP-0002's rows: `poolOn() = false` with no error; `POOL_SELFTEST` gives the
  pool). **[ARCH-POS-0038](../../decisions/ARCH-POS-0038.md)'s sentence on the silent case** is aligned with these
  rows by the entry's Change of 2026-12-14 (owner), which supersedes its Change of 2026-12-07 where the two differ.
- **Catalogue:** nothing new is published. Which release makes the next public wrap is the catalogue's own state
  (`latestVersion` of kinds 3 and 5); a release's hook and reserve are its code, pinned by the release's approval hash
  like the rest of it. Deprecating the latest release of a kind stops new public wraps of the kind until a newer one is
  usable; it touches no wrap that exists, and a wrap made by the deprecated release keeps its address for the life of
  the factory (PWR-0004; the `reason` of a pending `deprecateToken` is public, so a public wrap can still be made from
  that release until the deprecation lands). **Operating rule** (PWR-0017): at a kind's start keep one live approval at
  a time, unless either release may be the kind's first; anyone with a live approval publishes.
- **Other families (PLANNED):** each family's round states its public wraps when its confidential kinds and pool
  exist; the rules that carry over unchanged are one address per `(underlying, kind, d)` under a creator id nobody
  holds, the config and the gas reserve owned by the token code, the provenance-only names, and the pool field's three
  states with its default ([ARCH-POS-0038](../../decisions/ARCH-POS-0038.md); ZAP-0072 and PQP-0108 take it in each family's
  pool round).

## 10. Test plan (SPECIFIED)

Red first: each property is written against the code before the change and must fail there, and each negative has a
positive control beside it.

**The stand-in for the PQZ precompile** (review round 2). Every test below that depends on gas (10, 13, 19's starved
rows, 21's sweep, and the mutants they kill) runs for kind 5 on a **priced stand-in**, never on `vm.mockCall`, which
costs nothing and cannot run out of gas: code etched at `0x…5caa0f01` that, per op, fails and consumes all its gas when
given less than the schedule's price `P`, else burns `P` and answers `PqzSet.SELFTEST` at op 6, `POOL_SELFTEST` for
exactly the op 15 input `0f00000000` and 32 zero bytes for any other input without a row (a malformed self-test input
included), charged the same price, as the precompile
does: a token that sent a malformed op 15 input would otherwise pass forge and resolve every `DEFAULT` pool off on a
chain, and the stand-in's self-test pairs the two inputs at one price. It is a new test contract after the pattern of `RowBurner`
(`test/pqz/PqzStateGas.t.sol`, used by `test/research/PqzProofStoreGas.t.sol`), not `RowBurner` itself, which answers
1 to every input; or the local PQZ Nethermind copy. The reference underlying is a plain ERC-20 without a proxy. The Zether half runs on revm's EIP-2537; its one stand-in is a **test twin of the pool verifier set** whose
precompile addresses are constructor immutables, so a must-succeed call can be pointed at a priced test contract (a precompile address itself is dispatched before any etched code; test 21).

**Factory (`test/v2/`):**
1. With ample gas, one `createPublicWraps(U, ZETHER)` on a fresh `U` of 18 decimals creates three kind-3 tokens at
   PWR-0004's addresses (compared with `predictAddress` and with the vector), each with `creatorOf = factory`,
   `infoOf.creatorId = PUBLIC_CREATOR`, three `TokenCreated`; the same for `PQZ` and kind 5 (the per-set expectation is
   test 19's).
2. **A call that creates nothing reverts**, each case with its error and an empty state diff: the three exist:
   `PublicWrapsComplete`, also when the latest release is deprecated, not yet usable, or the kind has since been
   disabled; `U` of 2 decimals after `d` = 0 and 2 exist: `PublicWrapsComplete`, under a deprecated and under a
   not-yet-usable release too; `U` whose three places are all impossible (`D − d > 28` for each): `PublicWrapsComplete`
   on the first call; something missing and gas under the reserve: `PublicWrapGasLow` (10d), never
   `PublicWrapsComplete`. The control: with one place missing and creatable the same call returns and creates it.
3. With one of the three created beforehand by a first call under a release that allowed only it (a stub release whose
   hook answers empty for two `d`), a later call under a full release creates exactly the two missing.
4. `U` of 2 decimals: `[a0, a2, 0]`; `U` of 0 decimals: `[a0, 0, 0]`; the bound as a pair: `D − d = 28` creates,
   `D − d = 29` answers zero at that place.
5. `publicWraps(U)`: six zeros before; the fixed order after each of the two calls; zero at a place whose address
   holds code or a record of another class is impossible by construction (asserted on the salt's class word); a wrap
   of a deprecated release is still answered.
6. Nobody reaches `PUBLIC_CREATOR` otherwise, each an asserted negative: `createToken` from any caller, from the
   router with every subject kind, and a nested creation from an `initialize`, never produce a public wrap's address;
   `createInstance` and `createDex` (another class word) never do; `createTokenUnregistered` refuses the confidential
   kinds; `SaltAlreadyUsed` never fires on a public address from another creator's salt (fuzz over callers and salts).
7. Refusals, each with its named error and no state change: no release (`VersionUnknown(kind, 0)`), deprecated, not
   yet usable, kind disabled, `msg.value ≠ 0`, an unconfigured factory. A release without `publicWrapGas()`, and one
   whose answer is not one word: `PublicWrapUnsupported`. The reserve read with less than its stipend: `ProbeGasLow`,
   never `PublicWrapUnsupported`. A hook that fails with no data, that burns all its gas, that tries to write state
   (the `staticcall` refuses it), or that answers malformed bytes (another offset word, trailing bytes, a short
   answer): `PublicWrapConfigFailed`, never a skip and never `PublicWrapUnsupported`. A hook reverting with data:
   bubbled verbatim.
8. The public notice (PWR-0017), each with `createToken` on the same release as the control: a kind's first release
   makes public wraps in the block after its deployment while `createToken` reverts `VersionNotYetUsable`; a second
   release with `noticePeriod` 30 days reverts `VersionNotYetUsable(kind, version, publication + 7 days)` one second
   before that time and creates at it, while `createToken` still reverts; with `noticePeriod` 3 days the public time
   is `usableFrom`; with `noticePeriod` 0 both open at once; a first release numbered above a later one stays "first";
   `_firstVersion` is written once per kind (a third release leaves it); two live approvals, the higher version
   deployed first by a stranger: it is the first release, with no notice, and the lower one deployed later changes
   nothing.
9. A revert reverts the whole call: `initialize` reverting at `d = 6` leaves no token of `d` = 0 or 2 from that call.
10. **The gas rule (PWR-0013)**, on a stub release with a known reserve `R` and a measured cost per creation, and again
    on each real release:
    a. ample gas: one call creates the three;
    b. gas for one, and for two: the call succeeds, creates exactly `d = 0`, or `d = 0, 2`, emits that many
       `TokenCreated`, and returns zero in the places after;
    c. the repeat completes: a second, then a third call creates the rest, and the final three equal the addresses of
       (a);
    d. something missing and less than `R` left before the first creation: `PublicWrapGasLow(R)`, no state change;
    e. a stop at `d = 2` with `d = 6` already there returns `[a0, 0, a6]`: an existing record is answered after a
       stop, and nothing is created after it;
    f. a sweep of the gas limit, from the least gas that reaches step 2's stipend guard (under it the entry simply
       runs out of gas, which the sweep does not cover) to ample: every limit gives `ProbeGasLow`, `PublicWrapGasLow`,
       or `k ∈ {1, 2, 3}` creations in order with `k` non-decreasing in the gas; never an out-of-gas revert, never a
       `d` created after one that was skipped for gas. On a real kind 5 release it runs on the priced stand-in. The
       sweep is over the transaction's gas limit **under 2^24**, with no reservoir: the regime in which a reserve
       without the state gas, or one whose margin does not carry the 1/64 kept back per call level, runs out;
    g. two stub releases with different reserves: the call uses the latest's, read in that call;
    h. the gas of a call that creates three is pinned: one reserve read and one release-state check per call, not
       per `d`.
11. Reentry: a stub release whose `initialize` calls back `createPublicWraps(U, kind)` by a low-level call and
    swallows `PublicWrapsComplete` (the innermost callback finds nothing left; any other failure bubbles). The outer
    call ends with three records, no `SaltAlreadyUsed`, one index entry each.
12. Size gate; the storage layout (a new pin, PWR-0018): `_rec` at slot 8 and the four maps after it, `_firstVersion`
    appended last (PWR-0017), nothing else moved; PWR-0018's obligations 1–3 (suites, known answers and state vectors
    unchanged, the differential test against the factory built from git, the library's opcode pin, a direct library
    call refused).

**Release (`test/zether/`, `test/pqz/`; for PQZ at the four sets per the per-set rule, with the expected result of each
test stated per set):**
13. `publicWrapConfig` equals the vector for each `(D, d)`; a `createToken` with those bytes and a `createPublicWraps`
    give tokens whose config-derived views are equal (PWR-0009's fields, the leg, `features()`, `poolOn()`,
    `poolConfig()`). The creator differs, and with it the address and every view bound to it (`poolId()` and the
    sink for Zether, `poolConstant()` for PQZ): each of those equals the value derived from that token's own address,
    and the two tokens' values differ. `publicWrapGas()` equals the release's `PUBLIC_WRAP_GAS`, and
    PWR-0013's pin holds, per set: one creation measured (the priced stand-in at the set's costliest recorded schedule,
    the one-place reference underlying, no reservoir) and `PUBLIC_WRAP_GAS ≥ measured × 1.25`, and under the lower ceiling of PWR-0013 (the bound through `relay`);
    `publicWrapGas()` at
    each of the four sets is that set's own literal; at `n2816-kmax65536` the same for the gas that reaches
    `PublicWrapNeedsPool`. **The selection's last arm:** a test reaches the kind 5 selection with a set name that is
    no set's and reads `type(uint256).max` (each of the four builds folds to its own arm and never reaches the last). The Zether verifier set's `probeGas()` is pinned on its test twin with floor 0:
    `probeGas() ≥ ⌈least × 1.10⌉`, `least` the least gas with which the probe answers `true`.
14. The created token: `admin() = 0`, every role 0, `features = lockedFeatures = 0x20001`, no entry of any admin, role
    or feature path succeeds for any caller (the kind's governance negatives run against it), `rescue` pays only
    `balance − reserve` of the leg and never the token's own units, `rescueTo` the vault; a positive rebase of the
    underlying is swept to the vault by any caller (PWR-0010's stated limit, pinned as behaviour).
15. The rate: wrap of `k · 10^(D − d) + r` mints `k`, pulls `k · 10^(D − d)`, leaves `r` with the sender (T2d's own
    tests, run on a public wrap); unwrap of `k` pays `k · 10^(D − d)`; shield and unshield at `shieldScale = 1`.
16. Symbol: a valid one kept; empty, 12 bytes, a non-alphanumeric byte, a non-string answer, an offset word other than
    `0x20`, a length word above 128, an answer of 4,096 bytes that returns within the stipend (the probe copies at most
    128 bytes of it: its memory does not grow with the answer), a 1 MiB answer (which cannot be returned within the
    stipend, so it shows the callee's failure only), a revert, an infinite loop each give `"TOKEN"` within the stipend;
    too little gas gives `ProbeGasLow`, never `"TOKEN"`; a `symbol()` that costs over the stipend cold and under it
    warm gives `"TOKEN"` cold and the symbol warm (PWR-0009's stated limit, pinned as behaviour).
17. `UnderlyingConfidential` for each confidential kind's token of this factory; accepted for kinds 0, 1, 8, 9 and an
    outside ERC-20; a same-address token of another factory accepted. The uninitialized-proxy case of PWR-0010: a call
    while `decimals() = 0` creates only `d = 0` with rate 1. A `U` without code: the hook's `DecimalsUnreadable`,
    bubbled; `UnderlyingInvalid` only for a `FORCE` / `MODERATE` token (PWR-0010) or a delegated EOA (review G-2).
18. PWR-0011, the pool: a public creation on a chain state where the pool resolves off reverts `PublicWrapNeedsPool`,
    while the same bytes through `createToken` succeed with `poolOn() = false`. The key kind: on an env registry
    without a home for `0x0142` a public PQZ creation reverts `PublicWrapNeedsKeyKind(0x0142)`, while the same bytes
    through `createToken` succeed. The Zether account kind: on an env registry without a home for `0x0141` a public
    Zether creation reverts `PublicWrapNeedsKeyKind(0x0141)` and leaves no record, while the same bytes through
    `createToken` succeed.
19. PWR-0011's table, one test per row, with the row's exact error: no release; no hook; a hook that does not answer;
    deprecated; inside the notice; kind disabled (`KindDisabled`); env without a verifier
    (`SelfTestFailed(address(0))`); a verifier of another precompile address or another set (`NotPqz`); op 6 failing,
    and op 6 starved on the priced stand-in (`SelfTestFailed(PQZ)` both); a PQZH verifier at a set without `PQZH_VALUE`
    (`PqzhValueUnsupported`); a PQZH verifier, with the expected error per set: `PublicWrapNeedsPqzl` at `n2048-kmax1024` (while the same bytes
    through `createToken` succeed), `PqzhValueUnsupported` at `n2304-kmax4096` and `n2560-kmax16384`, `NotPqz` at
    `n2816-kmax65536`; the reserve read starved (`ProbeGasLow`) and the gas under the reserve
    (`PublicWrapGasLow`); no key kind, and a `0x0142` verifier of another set (`PublicWrapNeedsKeyKind`); a set
    without a pool; op 15 answering `…00` (`PublicWrapNeedsPool`); op 15 starved on the priced stand-in
    (`ProbeGasLow`); a wrong sink pointer (`PoolSinkKeyMismatch`); all present. The order: one state with two faults
    (no key kind and a set without a pool) gives `PublicWrapNeedsKeyKind`. **Kind 3's own rows** (PWR-0011's second
    table), one test each: no home for `0x0141` (`PublicWrapNeedsKeyKind(0x0141)`); the probe starved
    (`ProbeGasLow`); the pool resolved off (`PublicWrapNeedsPool`); all present; and the order: no home for `0x0141`
    on a state whose pool resolves off gives `PublicWrapNeedsKeyKind`.
    **Per set:** at `n2048-kmax1024`, `n2304-kmax4096` and `n2560-kmax16384` tests 1, 10, 13, 14, 15 and 20 create
    kind-5 public wraps; at `n2816-kmax65536` every public PQZ creation reverts `PublicWrapNeedsPool` with the
    precompile healthy, `publicWraps` keeps zero in places 3–5, and those tests assert exactly that. Test 10 there:
    every limit of 10f gives `ProbeGasLow`, `PublicWrapGasLow` or, from the reserve up, `PublicWrapNeedsPool` with an
    empty state diff, and never a creation; 10a to 10c and 10e run at the three sets with a pool and on the stub.
20. PWR-0019, on one factory: with a kind 5 release whose env names no verifier, `createPublicWraps(U, PQZ)` reverts
    `SelfTestFailed(address(0))` and leaves no code, proxy or record at the three addresses; after a second release
    version with an env naming the verifier is deployed (the precompile now answering), the same call creates the
    three at those same addresses once the notice of PWR-0017 has passed; `createToken` on the first release version
    with the same bytes still reverts `SelfTestFailed(address(0))`.
21. Pool `mode` (PWR-0001, PWR-0002): the rows PQP-0002 and ZAP-0002 list: `DEFAULT` accepted with the pool off on every
    ineligible case, each `CUSTOM` refusal unchanged, `DEFAULT` with an auditor (pool on, `auditorLink` off), "off"
    written in the other design's field refused (`ConfigFieldForOtherKind`), `OFF` in the kind's own field accepted on
    a release that does not build that kind's pool and `CUSTOM` refused there by name
    (`ConfigFieldForOtherKind`), a starved op 15 under `CUSTOM` (`ProbeGasLow`, not
    `PoolUnsupportedOnThisChain`) and a starved Zether probe under `CUSTOM` (`ProbeGasLow`), no op 15 call where `HAS_POOL` is false or the token is `OFFCHAIN`. **The gas sweep, both designs:** `createToken` with `DEFAULT` on an eligible chain,
    over every gas limit from too little to ample, directly and through a relayed `mtxCreateToken`: each limit gives a
    revert or a token with `poolOn() = true`; none gives success with `poolOn() = false`. The PQZ half runs on the
    priced stand-in, with M33's **positive control**: with the mutant applied and op 15's price above 64 × the measured
    cost of what follows the probe, one limit of the sweep gives a created token with `poolOn() = false`; without the
    mutant none does. **The Zether half, on the test twin** (review rounds 5 and 6): with a must-succeed G1MSM priced
    above `probeGas()` itself (the test contract returns what it does not use), ample gas creates with the pool on:
    the floor is a presence check with all gas forwarded, and the stipend mutant gives `ProbeGasLow` at any gas
    there. With that call made to fail at any gas, `DEFAULT` and `CUSTOM` both revert `ProbeGasLow`: the positive
    control of M44's must-succeed mutant, which gives a token with `poolOn() = false`.

**Relay (`test/metatx/`, on the built `RelayFeeRouter`):** `relay` with `createPublicWraps` as the inner call and a
fee creates the wraps and pays the fee once; the same signed relay replayed, and a new signature sent after
completion, revert as a whole (`PublicWrapsComplete` inside) and move no fee; a relay given gas under the reserve
reverts (`PublicWrapGasLow` inside) and moves no fee; a fee of 0 is accepted by the contract (the wraps are created,
nothing moves).

**Node:** the plain row builds the vector's calldata from named fields and refuses hex; the job object PWR-0014
documents parses as written, and the same object with `args.target`, or without `validUntil`, is refused by name; the audit and `guard.rs` agree
in both directions; the kind `open_factory` accepts only the configured `token_factory` (`CALL_TARGET_REFUSED`
otherwise, and when unset); the row is refused `UNSIGNED_WRITE_NOT_PAID` with the parameter off and runs with it on;
as the inner call of `RelayFeeRouter.relay` it runs with the flag off, as any relay job (the generic rules' own
tests are the node plan's); the lane refuses a `publicWraps` answer
that is not PWR-0004's address (`PUBLIC_WRAP_ADDRESS_MISMATCH`, nothing sent); a job for an underlying of 2 decimals
whose two wraps exist ends `consumed` with nothing sent (the simulation reverts `PublicWrapsComplete`); **two heads:**
the first read answers three zeros, another sender completes the wraps, the simulation reverts `PublicWrapsComplete`:
the job's result holds the three addresses of the second read, not three zeros; **with an ample cap and a stub reserve `R` the direct job makes the three
in one send, at the direct-send limit** (a limit taken from `eth_estimateGas` makes one per send: the test that can
fail); a mismatch answer leaves the job `queued`; a job on a lane whose cap holds one creation sends three times and ends
`consumed` with the three, `queued` under `PUBLIC_WRAPS_PENDING` between its sends and never `mined` at a receipt;
**a restart after the first receipt:** the lane reads one send from the store, makes at most two more, and a job
restarted after its third send makes no fourth; a job restarted while its third send is in flight stays `queued`
under `PUBLIC_WRAPS_PENDING` and is not `dead` before that send's receipt; **a job whose `validUntil` passes with a
send in flight** is not `dead` before that send's receipt, and ends `consumed` if the send completed the wraps; **a
cancel with a send unsettled** is refused `409 TOO_LATE` and the job is unchanged, and the same cancel after every
send is settled is accepted; a job put back six times under `PUBLIC_WRAPS_PENDING` at the default `max_attempts` is
`queued`, not `ATTEMPTS_EXHAUSTED`; **a cancel racing a send's journal** ends either `cancelled` with zero sends, or
the row journaled and the cancel `409 TOO_LATE`; a second read answered one block behind the simulation is not
answered as zeros (the read is on the simulation's endpoint and block); a simulated `VersionNotYetUsable` after one send ends the job `dead` with that error and the
send's hash; a lane cap under
one reserve is refused with the simulated `PublicWrapGasLow`, nothing sent; a wrap created by another sender between the simulation and the send
ends `consumed` although that send reverted; a send that reverted for another reason is not resent and the job ends
`dead` naming that send's hash, or the decoded error where the simulation after it reverts; every state the job passes through is an edge of the shared transition vector, which is unchanged; one send in flight under concurrency; an `mtxCreateToken` job whose
`config` has no `mode` is refused `BAD_PAYLOAD` by name. The cancel rows, the put-back row and the journal race are
the node store's and run on the store and the own queue; the other rows run on the lane
([where the rules hold](#public-wraps-where)).

**SDK and clients:** the SDK refuses an RPC answer that is not PWR-0004's address; `public_wraps` returns the named
places; `create_public_wraps` sends nothing when the simulation reverts `PublicWrapsComplete` (the three exist; 2
decimals with two), and after that simulation it returns the places of a second `publicWraps` read: with three
zeros read first and the wraps completed by another sender before the simulation, the three are `exists`, none
`not_possible(decimals)`; a second read answered one block behind the simulation is not returned as zeros; a direct send goes out at the direct-send limit of PWR-0013, a balance that covers less lowers it, and its step-down (an out-of-gas
simulation lowers the limit by one reserve, at most 3 tries, a named revert returned without a step) is never applied to a relay; an empty revert in that simulation counts as out of gas; with a relay fee, a signed
`relay` whose simulation at its `gas_limit` does not succeed is not handed over and gives `not_now(relay_limit)`
(a row of the SDK relay plan, with the rest of the relay flow: the send is built there, PWR-0015); `no_key_kind` is not reported from a starved read; `SelfTestFailed(address(0))`
is `no_precompile` with no confirmation and `PqzhValueUnsupported` is `not_pqzl`; the default kind is `zether` on
`kind_disabled`, `deprecated`, `not_yet` and a named revert returned as an error, and `pqz` only where the PQZ wrap of
the default `d` exists or a creation is possible now; **the pair:** with only the PQZ `d = 0` wrap made and a newer
kind 5 release inside its notice, the default for an 18-decimal underlying is `(zether, 6)`; under the majority
option one node's answer does not turn the default kind, and **with two endpoints** one that fails, or one that
answers `SelfTestFailed` against the other's creation, gives the error (`EndpointNoMajority`) and no default kind,
never `zether`; two honest endpoints with different `eth_call` gas caps, each holding one creation, agree (the request names its gas limit and
sender, and only "success, or the revert's data" is compared); a transport failure under failover gives its error
and no default kind; the chosen kind and its
reason are returned; an underlying recorded as charging a fee on top is refused `UNDERLYING_FEE_ON_TOP` with nothing
built, and the same underlying without that record proceeds, **at both places of PWR-0015:** each deposit
entry of the SDK, one row per entry, whatever the target address (nothing built or signed, no request made;
its controls: the same request without the record proceeds, and after a refusal an unwrap of the same wrap is
prepared) and `create_public_wraps` (no read made);
makes the three in one send under an ample limit, repeats to completion under a limited gas, reports a place another
sender made meanwhile as `exists`, and maps each named refusal to PWR-0015's result; `SelfTestFailed(PQZ)` from a starved
call is not reported `no_precompile` (the re-confirmation at ample gas answers the word); the default `wrap_kind` is
`pqz` where the PQZ wrap of the default `d` exists or can be made, else `zether`; `RELEASE_DEPRECATED` on a
wrap of a deprecated release; `RATE_MISMATCH` on the uninitialized-proxy wrap; `AUDITOR_BLIND_TO_POOL` on a request
with an auditor and the default or omitted pool on kinds 2–5, and not with `custom` + link, `off`, no auditor, or
another kind, with no chain read made; an omitted `pool` builds `mode = 0`; a look-alike made by `createToken` with a
public wrap's name is not labelled "public wrap"; the default `d` is 6, and 2 or 0 for an underlying of fewer
decimals; `ua-rs` and `clientkeys` reproduce the address vectors with both kind numbers, and `clientkeys` encodes
`mode` as `create_config.json` has it; a string check refuses "official" and "safe"
beside "public wrap" in SDK and client text, with a planted string as its positive control.

**Mutants** (through `scripts/mutant_guard.py`, one change each; every one must be killed). 45 rows:

| # | Mutant | Killed by |
|---|---|---|
| M1 | creator id `pad(msg.sender)` instead of `PUBLIC_CREATOR` in the entry | 1, 6 |
| M2 | salt without `d`, or without `underlying` | 1, 4 |
| M3 | `tokenKind` swapped between `ZETHER` and `PQZ` | 1, 5 |
| M4 | an existing wrap reverts instead of being skipped | 2, 3 |
| M5 | the release's state checked before the existence check, or before the hook (a call with nothing to create reverts `VersionDeprecated`, not `PublicWrapsComplete`) | 2 |
| M6 | an empty config creates with empty `initArgs` instead of answering 0 | 4 |
| M7 | a hook failure without data treated as "empty" (skip), or reported as `PublicWrapUnsupported` | 7 |
| M8 | `publicWraps` returns the predicted address without the record check | 5 |
| M9 | `publicWraps` order: kinds or `d` permuted | 5 |
| M10 | `den = 10^(D − d)` off by one in the exponent; `num` and `den` swapped | 13, 15 |
| M11 | `lockedFeatures` 0, or `features` with one more bit | 13, 14 |
| M12 | `admin` or one role non-zero in the public config | 13, 14 |
| M13 | the symbol probe without the stipend guard; the offset word or the length bound not checked; the whole return data copied (no 128-byte bound) | 16 |
| M14 | `PublicWrapNeedsPool` dropped, or applied to every creator | 18 |
| M15 | `DEFAULT` on kinds 10–13 resolves on; `DEFAULT` on an ineligible chain reverts; `OFF` resolves on | 21 |
| M16 | `UnderlyingConfidential` dropped for one kind | 17 |
| M17 | node: the pre-read or the simulation skipped; the lane's own address check dropped; the row accepted on another contract kind or another target | node tests |
| M18 | the public notice applied to `createToken`; `usableFrom` applied to the public entry | 8 |
| M19 | 7 days counted from `usableFrom` instead of the publication; `max` for `min`; `_firstVersion` overwritten by a later release, or never written | 8 |
| M20 | the library writes a map other than the one named (two members of the index struct swapped); the record written after `initialize` | 1, 12 |
| M21 | the gas check dropped (`gasleft() < reserve` never stops) | 10f (an out-of-gas revert appears) |
| M22 | the stop reverts although at least one wrap was created in the call | 10b |
| M23 | nothing created and stopped for gas: returns instead of `PublicWrapGasLow`, or reverts `PublicWrapsComplete` | 10d, 2 |
| M24 | after a stop, an existing later record answered zero; or a later `d` still created | 10e, 10f |
| M25 | the reserve a factory constant, or read from a release other than the latest | 10g |
| M26 | the reserve read without its stipend guard | 7 |
| M27 | the hook reached by `call` instead of `staticcall` | 7 (the writing hook) |
| M28 | a hook revert with data swallowed (a skip, or another error) | 7 |
| M29 | the existence check hoisted before the loop | 11 |
| M30 | the bound `D − d > 28` moved to 27 or 29 | 4 |
| M31 | `PublicWrapNeedsKeyKind` dropped, or applied to every creator, on kind 5 (`0x0142`) and on kind 3 (`0x0141`), each its own form; the `0x0142` verifier's set not compared | 18, 19 |
| M32 | pool eligibility: the set condition dropped (`DEFAULT` resolves on where `HAS_POOL` is false); the `OFFCHAIN` condition dropped; op 15's answer not compared with `POOL_SELFTEST` | 19, 21 |
| M33 | a failed op 15 call, or a starved or failed `isSupportedOnThisChain()`, resolves to off instead of `ProbeGasLow` | 21 (the sweep, with its positive control) |
| M34 | `PUBLIC_WRAP_GAS` set under `measured × 1.25`, or over the lower ceiling (through `relay`) with the pin still green; the selection's last arm another literal than `type(uint256).max`; or measured with the reservoir filled (regular gas only); a set's literal answering another set's | 13 (the last arm by its unknown-name row); 10f under 2^24 |
| M35 | node: the unsigned gate ignored on the direct path; the relay-fee form refused; completion decided by "the three are set" alone; the first read's places answered after a simulated `PublicWrapsComplete`; a fourth send; the send count kept in memory (a restart sends a fourth); the job `mined` at its first send's receipt; the job `dead` while one of its sends is `signed` or `broadcast` (by an error case or by expiry); a cancel accepted while a send is unsettled; a send row journaled for a job not `leased` in that transaction; the second read not tied to the simulation's endpoint and block; a put-back under `PUBLIC_WRAPS_PENDING` counted as an attempt; a failed send resent; a send that lost a race ends the job with an error | node tests |
| M36 | SDK: the cross-check against `public_wrap_address` dropped; the decoder's six places permuted; a send when the simulation reverts `PublicWrapsComplete`; the first read's places returned after that simulation; the second read not tied to the simulation's endpoint and block; a relay job handed over although its simulation at its `gas_limit` failed; the step-down dropped, unbounded, applied to a named revert or to a relay, or an empty revert not taken as out of gas | SDK tests |
| M37 | SDK: the label taken from the name; `RELEASE_DEPRECATED` or `RATE_MISMATCH` never raised; `AUDITOR_BLIND_TO_POOL` decided by a chain read; `no_precompile` reported without the re-confirmation; `UNDERLYING_FEE_ON_TOP` shown as a warning (the wrap goes on; the creation goes on); the refusal dropped from one deposit entry; a new entry left unclassified as deposit or not | SDK tests |
| M38 | step 4's acceptance relaxed: the offset word not checked, or trailing bytes accepted | 7 |
| M39 | the reserve read, or the release's state, per `d` instead of once per call | 10h |
| M40 | node and SDK: a direct send's gas limit taken from `eth_estimateGas` instead of the cap; node: `mode` defaulted when missing | node and SDK tests (three in one send; `BAD_PAYLOAD`) |
| M41 | nothing creatable returns instead of reverting `PublicWrapsComplete`: with the three present; with only impossible places left | 2; the relay test (a replay then pays a fee) |
| M42 | `PublicWrapsComplete` raised although a wrap was created in the call, or although a place is missing and creatable | 1, 3, 10b |
| M43 | `PublicWrapNeedsPqzl` dropped, or applied to every creator (run at `n2048-kmax1024`, the one set where the row is reachable) | 19 |
| M44 | `CUSTOM` accepted, or resolved to off, on a release that does not build the kind's pool; a starved Zether probe under `CUSTOM` read as `VerifierUnsupportedOnThisChain`; a must-succeed Zether probe call that fails read as `false` (killed on the test twin, with its positive control); the old low-gas `return false` restored; `probeGas()` forwarded as a stipend | 21 |
| M45 | SDK: `no_key_kind` reported without the confirmation; under the majority option, the default kind decided by one node's answer; a transport failure or `EndpointNoMajority` read as `zether`; the default kind decided by a PQZ wrap of another `d`; the default kind `pqz` on `kind_disabled` | SDK tests |

## 11. Decisions made where the rulings left room

Controller calls of this spec (owner: no) unless marked approved; each of the others is overturned by one word from
the owner.

1. **The hook is a view, `publicWrapConfig(underlying, decimals) → initArgs`,** not a second initializer and not a
   config published in the env: it reuses `initialize` and `_create` unchanged, keeps `initArgs` opaque, and lets
   anyone read the config (PWR-0008).
2. **Public creator id = `pad(factory)`** (PWR-0004), salt `keccak256(abi.encode(underlying, uint8(d)))`.
3. **The release is the kind's latest version**, no fallback to an older one (PWR-0005): **approved by the owner
   2026-12-04**, with the notice rule of PWR-0017 in place of `createToken`'s.
4. **Refuse a public wrap without a pool** (PWR-0011): the entry refuses a release without the hook, the release refuses
   a public creation whose pool resolves off: **approved by the owner 2026-12-04**.
5. **Per-`d` impossibility is a skip (`address(0)`), a chain- or underlying-level impossibility a revert** (PWR-0005,
   PWR-0010).
6. **`PQZ` without the precompile reverts with the existing `SelfTestFailed`** (or `VersionUnknown` with no release),
   no new error (PWR-0011).
7. **The research note's proposals adopted as written:** names and symbols, `maxShielded` at the kind's maximum, fees
   0, `BUNDLE`, no auditor, `proofStore = NONE`, confidential underlyings refused; plus the symbol probe's stipend
   guard, which the note did not have.
8. **Relayable as a plain permissionless row**, off by default behind the node's built gate for unsigned writes on the
   direct path, and as a relay fee's inner call with any fee (PWR-0014; owner 2026-12-04, reversing round 2's removal).
9. **No new event; one new catalogue field** (`_firstVersion`, PWR-0017), no other factory state (PWR-0005, PWR-0007).
10. **The reserve is read from the release** (`publicWrapGas()`, PWR-0013): of a factory constant, a factory setting and
    the release, the one that survives the pool release with no factory change. The same read tells the factory that
    the release has the hook.
11. **The gas stop is the only partial outcome;** any other revert reverts the whole call (PWR-0005).
12. **The release's state is checked after the hook,** so a call with nothing to create reverts `PublicWrapsComplete`
    whatever the release's state, never `VersionDeprecated` (PWR-0005;
    review round 1).
13. **Review round 1's contract additions:** `PublicWrapConfigFailed` (a hook that did not answer is not "no hook"),
    `PublicWrapNeedsKeyKind` (PWR-0011), `ProbeGasLow` on the pool's eligibility probes (PWR-0002), the pool release's
    publish order (PWR-0016). **Its client additions:** the SDK's named places and results, the default `d = 6`, the
    warnings `RELEASE_DEPRECATED` and `RATE_MISMATCH`, the label rule, `AUDITOR_BLIND_TO_POOL` decided on the request
    alone, the helpers in `ua-rs`, `clientkeys` and the SDK (PWR-0015).
14. **Review round 2:** the reserve is the least gas that completes one creation, by bisection on a priced stand-in,
    plus 10 %, regular gas only (PWR-0013; "regular only" reversed by item 15); the node job requires `mode`
    (PWR-0002); the key-kind check also compares the registry's `0x0142` verifier with the release's set (PWR-0011);
    `CUSTOM` takes the `ProbeGasLow` rule too (PWR-0002); the publish order is bound to the approval (PWR-0016); the SDK's
    default `wrap_kind` and its confirmed `no_precompile` (PWR-0015).
15. **Review round 3:** the reserve holds regular and state gas, measured with no reservoir, and the pin has a named
    procedure and a lower bound only (PWR-0013); the Zether probe floor stays bisected, and a faulty precompile is outside the threat model
    (owner 2026-12-04, PWR-0002); the relay form in the order sign, simulate, send (its pricing and `k` search of that round are removed by item
    16); a public PQZ wrap is PQZL
    (`PublicWrapNeedsPqzl`, PWR-0011).
16. **Review round 4:** the relay form follows the node's generic relay-fee flow, with no rule of its own (PWR-0014); a
    must-succeed Zether probe call that fails reverts `ProbeGasLow` (PWR-0002); `PUBLIC_WRAP_GAS` is a literal of the
    release's source per set, an ordinary gas pin (PWR-0013); the SDK's default kind is `pqz` only where a creation is
    possible now (PWR-0015).
17. **After review round 5** (owner 2026-12-04, §1 item 10): the client computes the gas; the bisected reserve of
    rounds 2 to 4 and its five-step pin are removed. `PUBLIC_WRAP_GAS` is the
    measured gas of one creation plus 25 % (controller call; the owner's figure was 10 %), pinned by one forge test; a direct send goes out at the chain's cap; the
    relay form names its `gas_limit`, under one generic node rule (PWR-0013, PWR-0014, PWR-0015). The probe floor is a
        presence check with all gas forwarded (PWR-0002). The relay fee's value is the node's: the SDK computes only the
    gas limit and reads the fee from a generic quote read, PLANNED (owner 2026-12-04, PWR-0014, PWR-0015).
18. **Review round 6:** the gas rules are written once, in PWR-0013: the cap, the direct send, its step-down (a
    client's own direct transaction only), the relay limit `missing × PUBLIC_WRAP_GAS + fee leg + overhead`. The
    relay's `payee` is bound to the lane; the caller confirms the quoted fee or names a ceiling; the fee comes from
    the node's per-token fee file, never a market price (owner 2026-12-04); the quote read takes the job's fields
    (PWR-0014, PWR-0015).
19. **Review round 7:** under EIP-8037 the cap does not hold 2^24, which bounds regular gas only; the relay limit
    counts creatable places and the `(63/64)²` of `relay`'s two calls, and has no fallback; the quote's `payee` is the
    address of the lane that will send, with routing by payee a generic node rule (PLANNED); the spec lists no field
    of the fee file (PWR-0013, PWR-0014, PWR-0015).
20. **Final pass** (owner 2026-12-04: the review ends after round 8, §1 item 11). The relay form has no rule of its
    own: the relay limit formula, the quote's `payee` and routing by payee, the fee ceiling and re-quote rule, the
    relay sizing in the operators' note and the relay-specific tests and mutants of items 16, 18 and 19 are removed;
    relay client and lane details belong to the SDK and node plans. From round 8: the chain's `tx_gas_cap` in place
    of a 2^24 literal, the cap's regime as the node's per-chain reading, two ceilings with the lower as the owner's
    trigger, and an empty revert counted as out of gas (PWR-0013).
21. **Codex review, 2026-12-07** (controller rulings on rows a fresh Fable agent verified; owner: no). A public Zether
    wrap needs the registry's Zether account kind, `PublicWrapNeedsKeyKind(0x0141)` (PWR-0011). The publish order's
    op 15 condition binds only a release whose env names a `PqzKeyVerifier`, and the kind 5 approval also waits for
    one proven PQZ key on the env's registry line (PWR-0002, PWR-0016, PWR-0019). After a simulated `PublicWrapsComplete`
    the places are read again (PWR-0005, PWR-0014, PWR-0015). The direct job uses the node's existing states: its sends are
    the lane's own journaled rows, their count read from the store, the job `consumed` at completion (PWR-0014). The
    default `(wrap_kind, d)` is decided as a pair; under the majority option the deciding reads are agreed reads,
    and no answer gives no default (PWR-0015). The client refuses a fee on top, `UNDERLYING_FEE_ON_TOP` (PWR-0010,
    PWR-0015). Text only: the job example, `not_possible(decimals)`, the prepared operation, a token without
    `poolOn()`, `DecimalsUnreadable` for a code-less underlying, the hook as a preview, test 13's address-bound
    views, test 10 at the set without a pool, the stand-in's exact op 15 input, the symbol probe's copy bound, the
    unknown-set row of M34, the size ratchet's file, the factory ahead of the pool with the five-dependency cap.
    **Re-review of these fixes, 2026-12-07** (Fable, verified by a fresh Fable; controller rulings): every `dead`
    of a direct job waits for its sends, a cancel with a send unsettled is `409 TOO_LATE`, and a put-back counts no
    attempt (PWR-0014); the agreed deciding call
    names its gas limit and sender and compares "success, or the revert's data" (PWR-0015); the simulation and the
    second read are one logical read (PWR-0005, PWR-0014, PWR-0015).
    Rejected: a check of the schedule's op 1 row (the chain's PQZ schedule breaks every `PRECOMPILE` PQZ token
    alike, and a later schedule cures it at the same address).
22. **On Part A's build, 2026-12-14** (controller calls by the spec writer on four points of the builder, reviewed
    by a fresh Fable agent and its rows verified, [ARCH-POS-0037](../../decisions/ARCH-POS-0037.md); owner: no, the
    owner may override each). [Where the store's rules hold](#public-wraps-where): the cancel `409 TOO_LATE`, the
    uncounted put-back and the leased-only journal are the node store's and are not claimed for a job of the
    legacy pull path (PWR-0014). [A reverted send](#public-wraps-reverted-send): the job names the send's hash,
    and no reason is replayed at the receipt's block (PWR-0014). [The SDK's sends](#public-wraps-sends) are two,
    its own transaction and a relay-fee job; the node's plain job is a namespace's, and an SDK send of it is not
    specified (PWR-0015; the plan's open point 3). [The fee-on-top record](#public-wraps-fee-on-top) refuses the
    wrap and, as built, the creation (PWR-0015); **widened on the review:** with the record set every deposit
    entry of the SDK is refused into any wrap, public or not, with no read of the chain, which is CTR-TOK-0011's
    "the UI refuses them" made the SDK's rule and goes beyond the public wrap this spec is about.
23. **The publish order by the env and the chain's precompile** (owner rulings 2026-12-14; PWR-0016). A pool
    release (at a set with a pool, `PqzSet.HAS_POOL`; re-review 2 of 2026-12-14, B-5) whose env names a `PqzKeyVerifier` is published only on a chain with this set's precompile, after the pool
    schedule; on a chain with no precompile or another set's it is refused by name
    (`PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`), since the env is wrong for the chain, and the release is published there
    under the zero-dependency env; an unread precompile is refused as `PUBLISH_PRECOMPILE_UNREAD` (old name
    `PUBLISH_OP6_UNREAD`). Old: published after the sink pointer alone where the precompile is absent (pool review
    of 2026-12-13, S-7). The rule is stated by the chain's precompile; op 6 is named once, as how the check is made.
    **Enforced on-chain** (owner ruling 2026-12-14; re-review 4, B-10 to B-12): the pool release's `validateEnv`
    refuses the env at the factory's deploy unless op 6 and op 15 answer this set's words, so the SDK's and the
    CLI's approval entry and native send, which take no off-chain check, cannot publish before the schedule; the
    off-chain guard binds the repository's harnesses, as an extra layer. Old: the SDK's approval entry under the
    guard (re-review 3, B-8; withdrawn).
    Review record: the [specs README](README.md)'s public wraps row.







## 12. Open questions for the owner

None. Answered by the owner 2026-12-04 and written in above: the size lever, (a) + (b) into `OpenFactoryLib` (§2,
PWR-0018); the release and its notice (PWR-0005, PWR-0017); the refusal of a public wrap without a pool (PWR-0011); `DEFAULT` on
a token with an auditor, kept as specified with the blind spot stated (PWR-0002); and, on review round 1's question, as
many creations as the gas allows, with a reserve read from the release (§1 item 7, PWR-0013); and, on review round 2's
relay row, a call that creates nothing reverts and the relay path stays open (§1 item 8).

Left to the builds, with their owner named in the rule: op 15's price (`poolSelftestGas`, the pool release, PQP-0053);
the reserve's figure per release and kind (PWR-0013's pin); the factory's size with the gas rule (PWR-0018).
