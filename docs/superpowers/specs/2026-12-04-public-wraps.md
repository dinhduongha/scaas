# Public wraps and the pool on by default: design

**Status:** SPECIFIED; nothing built. Owner rulings of 2026-12-02 and 2026-12-04 (owner: yes), recorded in
`decisions.md` as [CTR-TOK-32](../../decisions.md#CTR-TOK-32) (the public wraps), a Change of
[CTR-TOK-16](../../decisions.md#ctr-tok-16--getwrapper-keyed-by-creator-and-underlying) (the read) and
[ARCH-POS-38](../../decisions.md#ARCH-POS-38) (the pool on by default). Background and the field-by-field reasons:
[research/2026-12-02-public-default-wrap.md](../../research/2026-12-02-public-default-wrap.md) (not normative). The
pools this spec builds on are SPECIFIED and **UNAUDITED**
([PQZ](2026-11-30-pqz-anonymity-contract.md), [Zether](2026-11-30-zether-anonymity-contract.md)); Zether ≠ PQZ
throughout. Every chain is test-only, so there is no migration: the entry is part of a new factory build (a new factory
address, with a testnet reset), and the pool field changes before any pool release exists.

**Build when:** the pool field (§3) with the pool releases, whenever they are built; the factory entry and view (§4)
with the next factory build, which may come before the pool; the release hook (§5) in the first pool release of kinds 3
and 5. Until a release with the hook exists on a chain, `createPublicWraps` reverts there and `publicWraps` answers six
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
   default. One call creates the three decimals `d ∈ {0, 2, 6}` of the kind; an existing wrap is skipped; `PQZ` without
   the PQZ precompile reverts with a named error, no `OFFCHAIN` public PQZ wrap. The entry never encodes `TokenConfig`:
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
   hard-coded slot (§2, PWR-18; standing word of 2026-12-02: `OpenFactory` may move code into, or split,
   `OpenFactoryLib` when needed). The entry uses the kind's **latest release only**, with its own notice rule: the
   kind's first release at once, a newer one 7 days after its publication (PWR-17); `createToken`'s `usableFrom` is
   unchanged. A public wrap whose pool would be off is refused (`PublicWrapNeedsPool`, PWR-11). The default pool on a
   token with an auditor stays as specified: `DEFAULT` turns the pool on with the auditor link off, so the auditor is
   blind across pool withdrawals; a creator who wants no blind spot chooses `CUSTOM` and sets `auditorLink` (PWR-2).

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
written, the three-in-one rows two. The worst `createPublicWraps` on today's releases (nothing indexed yet for the
underlying or the public creator) is therefore **≈ 2.02 M regular + 9.00 M state = 11.0 M** for Zether and **≈ 1.33 M
+ 9.02 M = 10.3 M** for PQZ, plus the entry's own reads (three `publicWrapConfig` calls, each reading the underlying's
`decimals()` and `symbol()`: under 0.1 M regular, no state gas [estimate]).

- **EIP-7825** (2^24 = 16,777,216 regular gas per transaction): 2.0 M and 1.3 M, so 14.7 M and 15.4 M of room.
- **EIP-8037** (a transaction is included only if regular + state fits the block gas limit): ≈ 11.0 M and 10.3 M. The
  factory itself deploys in one transaction of about 53 M state gas (34,712 B × 1,530), so every chain that can hold
  the factory includes `createPublicWraps` about five times over; no block limit of ours is assumed.
- **Not measured: the pool.** A pool release adds the pool's `initialize` writes (PQP-3, ZAP-3: the constant, the sink
  key or pointer, the first root) to every creation, at 97,920 state gas and about 22,100 regular gas per new slot
  [estimate: 8 slots per token would add 2.9 M to the call]. PWR-13 turns this into a pinned test of the pool release.

**Size of `OpenFactory`** (`forge build src --sizes`, `scripts/size_gate.py`: 0 errors):

| | Runtime | Against the `plain` T-1 line, 35,286 B |
|---|---:|---:|
| today (`size-baseline.json` pins the same figure) | 34,712 | 574 B left |
| + `_create` taking the creator id and `initArgs` from memory (PWR-5 needs it) | 34,897 | 389 B left |
| + `createPublicWraps` | 36,227 | 941 B over |
| + `publicWraps` | 36,493 | 1,207 B over |
| + the public notice (PWR-17) | **36,799** | **1,513 B over** |

The last four rows are a compiled sketch of §4 (the research note's 312 B was measured before the lever of
2026-12-02). The entry, the view and the notice cost **2,087 B**; they do not fit. The init code (37,027 B) and the
131,072 B ceiling are not the limit; the T-1 line is.

**The library option** (owner 2026-12-04: lever approved, measured, then ruled: both moves, PWR-18). Two moves of factory code into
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
  (CTR-GOV-33 G-1), inside the library.
- **`LinkClosure` pins.** None moves: `test_libraryOpcodes` pins the libraries of the releases' link closures, and
  `OpenFactoryLib` is the factory's library, in no release's closure. What does change is the library's own stated
  property (today: no storage, no state change, `view` only): with (a) it holds CREATE2, SSTORE and LOG, still no
  SELFDESTRUCT, CALLCODE or DELEGATECALL of its own. Its header and any opcode pin written for it say so.
- **(b)** is `view`: `address(this)` is the factory there too (the `factory()` and `factoryInfo()` comparisons), and
  the ERC-165 probe's `ProbeGasLow` guard is evaluated inside the library, where the probe is made.
- **Not run on the sketches:** the factory suites, the CREATE3 known answers and the state vectors; only the size
  build and the gas harness. They are the build's first gate.

**Ruled: (a) + (b) together** (owner 2026-12-04; PWR-18). Neither fits alone with a margin ((a) is 56 B over, (b)
62 B under, and the levers note treats under 1 KB as none); together they leave about 2,073 B, for about 1 % of a
creation's regular gas and a 9.3 KB library.

## 3. The pool on by default (SPECIFIED)

<a id="PWR-1"></a>**PWR-1 — Three states.** `PqzPoolConfig` and `ZetherPoolConfig` open with `uint8 mode` in place of
`bool enabled`: 0 `DEFAULT`, 1 `CUSTOM`, 2 `OFF`. The all-zero config, which a creator who ignores the field sends, is
`DEFAULT`. The rules are [PQP-1 and PQP-2](2026-11-30-pqz-anonymity-contract.md#PQP-1) and
[ZAP-1 and ZAP-2](2026-11-30-zether-anonymity-contract.md#ZAP-1), edited with this spec; in short:

| `mode` | Other fields | Kinds 2 / 3, 4 / 5 | Kinds 10–13 |
|---|---|---|---|
| 0 `DEFAULT` | all zero or empty, else `PoolConfigInvalid(first non-zero field)` | on if eligible (PWR-2) with the pool spec's defaults; else off; never a revert | off |
| 1 `CUSTOM` | the creator's, checked as the pool specs checked `enabled = true` | on, or the named refusal (`PoolConfigInvalid`, `PoolUnsupportedSet`, `PoolUnsupportedOnThisChain`, `VerifierUnsupportedOnThisChain`) | the same |
| 2 `OFF` | all zero or empty, else `PoolConfigInvalid` | off | off |
| > 2 | — | `PoolConfigInvalid(1)` | the same |

<a id="PWR-2"></a>**PWR-2 — Eligibility, resolved once.** At `initialize`, for `DEFAULT` only:
- **PQZ (kinds 4 / 5):** `pqzVerifyMode = PRECOMPILE`; the release's set is not `n2816-kmax65536`; the release publishes
  the pool verifier set (its `PqzSet` carries the set's pool ids, PQP-51); the precompile's pool self-test (op 13)
  passes on this chain. An `OFFCHAIN` token is not eligible: its pool is `CUSTOM` only (PQP-60).
- **Zether (kinds 2 / 3):** the release publishes its pool verifier set (ZAP-9) and that set's
  `isSupportedOnThisChain()` is true (ZAP-37). The token exists only where Zether runs
  ([CTR-ZTH-52](../../contracts/zether.md#CTR-ZTH-52)).

The answer is stored and served by the view `poolOn()` of each pool design (beside `poolConfig()`, PQP-42 and ZAP-66);
nothing changes it later. One rule on every chain: the same config is accepted everywhere, and what differs by chain is
only what the chain can verify. A token of a release older than the pool release has no pool field and no pool, for
ever (nothing deployed is upgraded). **`DEFAULT` on a token with an auditor** (owner 2026-12-04): `auditorMode ≠ NONE` does not change the resolution. The
pool is on and the auditor link is off, the pool specs' default, so **the auditor has a blind spot**: it reads the
token's transfers as before, but cannot link a pool deposit to the withdrawal that spends it, and value that passes
through the pool leaves its view. A creator who wants no blind spot chooses `CUSTOM` and sets `auditorLink` (PQP-36,
ZAP-40), or `OFF`.

**What moves, by layer.** Contract: the two structs and the checks above, in the pool releases (L2 of each pool
design). `ua-rs` (L3) and the SDK (L4): the create-token `initArgs` builder writes `mode`; the SDK's create-token
request names it `pool: "default" | "custom" | "off"` with the custom fields required only for `custom`, and a token's
pool is read from `poolOn()`, never inferred from the config. **A create-token request with an auditor and `pool:
"default"`** on a kind and chain where the pool would be on carries a named warning in the SDK's preview
(`AUDITOR_BLIND_TO_POOL`), and a wallet shows it before the creator signs: "the default pool leaves the auditor blind
to pool flows; choose custom with the auditor link, or off". It is a notice, not a refusal: the contract accepts the
config. Node: the `typed.rs` STRUCTS row of `TokenConfig` (the
`mtxCreateToken` job's `config`), `mode` a named number; the node's pool services read `poolOn()`. Vectors: the
create-token vectors of the pool specs (PQP-2 and ZAP-2 list the rows). App cores and clients: a token list shows
"pool" from `poolOn()`. No other layer file of the two pool designs names the old `enabled` field; the PQZ overview's one
mention (the verifier service's "serve a pool token only if …") now reads `poolOn()`.

## 4. The factory (SPECIFIED)

<a id="PWR-3"></a>**PWR-3 — The entry and the view**, declared in `IOpenFactory` (no fallback routing,
[ARCH-POS-29](../../decisions.md#ARCH-POS-29)):

```solidity
/// The public wrap kinds, an enum of its own: `TokenKind` 0 is `NORMAL`.
enum PublicWrapKind {
    ZETHER, // 0, the default: kind 3 WRAPPED_ZETHER
    PQZ     // 1: kind 5 WRAPPED_PQZ
}

/// Anyone. Creates the public wraps of `underlying` of `kind` that do not exist yet, d = 0, 2, 6 in that order, and
/// returns the three addresses; address(0) where no public wrap of that d is possible for this underlying.
function createPublicWraps(address underlying, PublicWrapKind kind) external returns (address[3] memory wraps);

/// The public wraps of `underlying` that exist: [Zether d=0, d=2, d=6, PQZ d=0, d=2, d=6]; address(0) = not created,
/// or not possible on this chain. Never a predicted address.
function publicWraps(address underlying) external view returns (address[6] memory wraps);

/// The kind's latest release does not build a public default config (it predates the hook of PWR-8).
error PublicWrapUnsupported(TokenKind kind, uint64 version);
```

Two named, typed parameters; no `TokenConfig`, no `bytes`, no version, no salt. `underlying = address(0)` is the native
coin ([CTR-TOK-26](../../decisions.md#ctr-tok-26--a-leg-may-be-the-native-coin)). An enum value above 1 fails ABI
decoding.

<a id="PWR-4"></a>**PWR-4 — The public creator id and the addresses.** The public creator id is the factory's own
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
release version, the implementation nor the env is in it (CTR-TOK-29), so there is **one address per `(underlying, kind,
d)` per factory**, and the first creation holds it for ever. For an underlying that has the same address on several
chains the wrap has too. A wallet that wants the address before creation computes it with `predictAddress`.

<a id="PWR-5"></a>**PWR-5 — `createPublicWraps`, in order.** `configured` (`ChainNotConfigured`). `tokenKind` = 3 for
`ZETHER`, 5 for `PQZ`. Then for `d` = 0, 2, 6:

1. The address of PWR-4. If the factory has a record there, it is the answer for this `d`; nothing else runs for it.
2. Otherwise, once per call, the release: `version = latestVersion(tokenKind)`, the latest only (owner 2026-12-04; the
   caller chooses no version and there is no fallback to an older one): `VersionUnknown(tokenKind, version)`, so
   `VersionUnknown(tokenKind, 0)` on a chain with no release of the kind; `VersionDeprecated`; then the public notice
   of PWR-17 (`VersionNotYetUsable`), which replaces `createToken`'s `usableFrom` test for this entry.
3. The config: a `staticcall` of the release implementation's `publicWrapConfig(underlying, d)` (PWR-8). A call that
   fails with no return data, or answers anything but one ABI `bytes`, is `PublicWrapUnsupported(tokenKind, version)`:
   the release has no hook (no pool release yet), and the entry refuses it (PWR-11). A revert with data is bubbled
   unchanged (the release's named refusal of the underlying, PWR-10). An empty `bytes` means no public wrap of this `d`
   for this underlying: the answer is `address(0)` and nothing is created.
4. The creation: today's `_create` with `creatorId = PUBLIC_CREATOR`, the salt of PWR-4, the release's env and the
   returned bytes as `initArgs`, so every step of [CTR-TOK-25](../../contracts/token-wrappers.md#CTR-TOK-25) and
   CTR-TOK-27 holds as for `createToken`: `KindDisabled`, the CREATE3 clone with its env, the record before any token
   code runs, `initialize(PUBLIC_CREATOR, version, initArgs)`, the `chainUid()` post-check, the underlying index and
   `TokenCreated`. A revert of `initialize` is bubbled (PWR-11's two, and every error a `createToken` of the same
   config could give).

The call is atomic: a revert at any `d` creates nothing. A call that finds the three present changes no state and
returns them, whatever the release's state (step 2 runs only when something is missing): two callers racing both
succeed. No new event: `TokenCreated` carries `creatorId = PUBLIC_CREATOR`. The entry holds no value, takes none
(`msg.value` refused, not `payable`), and has no reentrancy surface beyond `createToken`'s: step 3 is a `staticcall`,
and step 4 writes the record before the token's code runs (CTR-GOV-33 G-1).

<a id="PWR-17"></a>**PWR-17 — The public notice** (owner 2026-12-04; `createPublicWraps` only). When the entry may use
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
No view is added: a client learns the answer by simulating the call, or computes it from `releaseOf` and
`noticePeriod()` once it has seen any earlier `ImplementationDeployed` of the kind. Measured on the sketch: **+306 B**
of factory runtime (36,493 → 36,799), one more storage write at a kind's first release, two more reads in a creating
call.

<a id="PWR-6"></a>**PWR-6 — What the factory does not know.** The factory reads no decimals, no symbol, no feature
bit and no pool field, and decodes nothing of `initArgs`. It knows three things: which two kinds are public, the three
values of `d`, and the salt. A release that changes `TokenConfig` (the pool release, any later one) changes its own
`publicWrapConfig`; the factory's code and address do not move. A later release changes the config of public wraps
created after it, never of one that exists; a wallet reads a wrap's own views (`versionOf`, `features()`, `poolOn()`,
the legs) and does not assume that two public wraps share a release.

<a id="PWR-7"></a>**PWR-7 — `publicWraps`.** For index `i` = 0 … 5: `tokenKind` = 3 for `i < 3`, else 5; `d` = 0, 2, 6
by `i mod 3`; the address of PWR-4 if the factory's record there is a token, else `address(0)`. Pure address
arithmetic and six storage reads; no external call, so no underlying or release can make it revert or lie. It is
[CTR-TOK-16](../../contracts/token-wrappers.md#CTR-TOK-16)'s provenance lookup with the creator fixed: "the wraps the
public creator made of this underlying". It says nothing about the underlying, and it is not "the" wrapper of the
asset: every creator's own wraps of it coexist (`getWrapper`, `deployedFor`). The other provenance reads need no
change and agree with it: `creatorOf(wrap) = factory`, `infoOf(wrap).creatorId = PUBLIC_CREATOR`,
`getWrapperCount(PUBLIC_CREATOR, underlying) ≤ 6`, `contractsOfCreator(PUBLIC_CREATOR, 1, …)` pages every public wrap
of the chain, and on the token `creator() = factory`, `admin() = 0`.

## 5. The token release (SPECIFIED)

<a id="PWR-8"></a>**PWR-8 — The hook: `publicWrapConfig`.** Every release of kinds 3 and 5 from the first pool release
on declares, in its ABI:

```solidity
/// The `initArgs` of this release's public default wrap of `underlying` with `decimals` decimals, i.e.
/// abi.encode(TokenConfig) in this release's own encoding; empty when no public wrap of these decimals exists for
/// this underlying. A view of the implementation: it reads the underlying and the factory, never the instance's env.
function publicWrapConfig(address underlying, uint8 decimals) external view returns (bytes memory initArgs);
```

It is the release that builds its config, for its own `initialize`, which keeps
[IFactoryToken](../../contracts/token-wrappers.md#CTR-TOK-25)'s rule that `initArgs` is opaque to the factory and may
change encoding by release. It is also the public record of the config: anyone reads, before or after creation, the
exact bytes a public wrap of this release is made from. A declared view, called by `staticcall` on the implementation
like `kind()`, `modules()` and `validateEnv`; its body sits in the kind's linked library (`ZetherWrappedLib`, 12,263 B
today, and `PqzWrappedLib`, 5,881 B, against the 35,694 B library line) behind a declared forwarder on the release's
face (24,073 B and 27,437 B against 35,386 B); no body module and no `fallback`. A creation through `createToken` with
the same bytes gives the same token under the caller's creator id: the config is not a privilege, the creator id is the
provenance.

<a id="PWR-9"></a>**PWR-9 — The public default config.** For an underlying `U` of `D` decimals and `d ∈ {0, 2, 6}`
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
| `rescueTo` | 0 = the `RescueVault` ([CTR-GOV-25](../../decisions.md#CTR-GOV-25)) | the same |
| `initialSupply`, `initialHolder`, `maxSupply`, `maxWrapSupply`, `reg` | 0 / empty | 0 / empty |
| `conf.shieldScale` | 1 | 1 |
| `conf.maxShielded` | `2^54` ([CTR-ZTH-26](../../contracts/zether.md#CTR-ZTH-26)) | `2^62` |
| `conf.confidentialFee`, `minDecoyFee` | 0, 0 | 0, 0 |
| `conf.disclosureMode`, `auditorMode`, `auditorKey` | `BUNDLE`, `NONE`, empty | the same |
| `conf` PQZ fields | all zero (another kind's) | `pqzVerifyMode = PRECOMPILE`, `proofStore = NONE`, every other zero |
| pool | `zetherPool` all zero: `mode = DEFAULT` (PWR-1) | `pqzPool` all zero: `mode = DEFAULT` |

One wrap unit is `10^(D − d)` underlying units, and with `shieldScale = 1` a shielded unit is the same; an unwrap pays
exactly `wrapped · 10^(D − d)`. `S` is the underlying's `symbol()`, display only: read by `staticcall` with a fixed
30,000 gas, at most 128 bytes of the answer copied, kept only if it is one ABI string of 1–11 bytes of `[A-Za-z0-9]`,
else `"TOKEN"`; the native coin is `"NATIVE"`. The probe runs only with the gas for the whole stipend (`ProbeGasLow`,
the factory's `_supports` rule): otherwise the first caller could starve the read and fix the name `"TOKEN"` for ever.
Nothing reads the name or symbol for a decision.

<a id="PWR-10"></a>**PWR-10 — Underlyings.** `publicWrapConfig`, in order:
- `decimals ∉ {0, 2, 6}`: empty.
- `U` is a token of this factory of a confidential kind (2, 3, 4, 5, 10–13, by the factory's `versionOf`): revert
  `UnderlyingConfidential(U)`; a public wrap of a confidential token is a second cap and a nesting with no use.
- `D`: 18 for the native coin, else `decimals()` by `_addLeg`'s rule (one word `≤ 255`), else `DecimalsUnreadable`.
- `D < d`, or `D − d > 28` (`10^29 > 2^96 − 1`, `RateInvalid` at the leg): empty. So an underlying of 2 decimals has
  public wraps of `d` = 0 and 2 only, and `createPublicWraps` returns `address(0)` third.
- Otherwise the encoded config of PWR-9.

Everything else is `initialize`'s, unchanged, and reverts the call: no code at `U` (`UnderlyingInvalid`), a registered
SCaaS token with bit 6 `FORCE` or bit 21 `MODERATE`. Accepted as for any wrap, and disclosed by the wallet: SCaaS
public kinds 0, 1, 8, 9; a fee charged from the amount (the wrap credits the measured delta); an issuer that can freeze
the reserve. Unsupported and undetectable at creation, as [CTR-TOK-11](../../contracts/token-wrappers.md#CTR-TOK-11)
says: a fee on top, a rebasing underlying; a public wrap has no guardian to disable a broken leg, so the client warns
before a wrap. An underlying that answers `decimals()` differently between the view and `initialize` gets a wrap whose
rate and displayed decimals disagree; it harms the wraps of that underlying only, which depend on its honesty anyway.

<a id="PWR-11"></a>**PWR-11 — A public wrap has a pool, or is not created.** In `initialize` of kinds 3 and 5, after
the pool's resolution (PWR-2): if `creatorId` is `pad(factory())` and the pool resolved to off, revert
`PublicWrapNeedsPool()`. With PWR-5 step 3 this is the whole refusal of "a release without a pool": a release before
the pool has no hook, a pool release on a chain that cannot run the pool creates no public wrap. **Approved by the owner 2026-12-04.** Why: the
address of `(underlying, kind, d)` is used once and its config never changes; a wrap created without a pool would hold
that address for ever, and the owner ruled that the public wrap waits for the pool. A refusal costs nothing lasting:
the address stays free for the release or chain upgrade that makes the pool possible, and any creator's own wrap of
the kind is still creatable there with `createToken` ([ARCH-POS-18](../../decisions.md#ARCH-POS-18): no kind is
disabled). The token's own rule stays as ruled: `DEFAULT` on an ineligible chain is off and no revert for every other
creator.
**`PQZ` without the precompile.** The public config is `PRECOMPILE`, so on a chain without the PQZ precompile
`initialize` reverts with today's named error `PqzSafety.SelfTestFailed(address)`, before the pool is looked at:
`SelfTestFailed(address(0))` when the release's env names no `PqzKeyVerifier` (the zero-dependency env of such a
chain; the verifier's constructor cannot run without the precompile), `SelfTestFailed(PQZ)` when it names one and the
precompile does not answer the set's self-test. On a chain with no kind 5 release at all the entry reverts
`VersionUnknown(WRAPPED_PQZ, 0)`. PWR-19 says what happens when the chain gains the precompile. There is no `OFFCHAIN` public PQZ wrap: its verifier would be an
operator the wrap could never leave. On such a chain the public wraps are the Zether ones, and `publicWraps` answers
zero in places 3–5. A PQ UA still uses the Zether wrap: its signatures authorize the public side (wrap, unwrap, pay,
the shield's and unshield's public leg, [CTR-ZTH-51](../../contracts/zether.md#CTR-ZTH-51)); the confidential account
of a Zether token is a classical BLS12-381 key by nature, and the wallet says so.

<a id="PWR-19"></a>**PWR-19 — A chain that gains the PQZ precompile later** (owner 2026-12-04; e.g. a chain where PQZ
does not run today). Checked against the code at `dev` `d067a93aa`:

- **Decided at call time, nothing stored.** `createPublicWraps(U, PQZ)` holds no per-chain capability: the factory has
  no flag, list or cache for it. The answer is the kind 5 release's own `initialize` (`PqzStateLib.init`): the
  release's env must name its `PqzKeyVerifier` (`deps[ENV_PQZ_VERIFIER]`), and `PqzSafety.requirePqz` then runs the
  precompile's self-test live. **A refused call spends no address:** it reverts as a whole, so the CREATE3 proxy and
  the record are rolled back and the three addresses of PWR-4 stay free.
- **When the precompile arrives, the same entry creates the PQZ wraps, with no factory change.** What is needed is in
  the catalogue, not in the factory's code: the release's `PqzKeyVerifier` deployed on the chain (its constructor now
  passes), a kind 5 env that names it, and a kind 5 release deployed with that env. One precision: a release keeps the
  env version it was deployed with, so a kind 5 release that was catalogued earlier with the zero-dependency env does
  not start working by itself; a **new release version** (the same code will do) is published with the new env, and
  `createPublicWraps` uses it as the latest. By PWR-17 it is usable at once if it is the kind's first release on this
  factory, and 7 days after its publication if an earlier kind 5 release exists there. The pool must be on as for
  every public wrap (PWR-11): the precompile's pool self-test, the set and the release's pool verifier set.
- **A precompile that differs from ours** (another address or another interface, e.g. one standardised by an EIP).
  The precompile's address, the self-test word and the call format are compiled into the release's code (`PqzSafety`,
  the set's `PqzSet`), not into the factory. So a new kind 5 release, with its `PqzKeyVerifier` or an adapter for that
  precompile, is all the token side needs; **the factory stays as it is.** Such a release is new cryptographic code
  (a new `proofSystemId` and vectors if the transcript or relation differs, UNAUDITED until its round), and it gets
  public wraps only if that precompile also verifies the pool's statements, else PWR-11 refuses them.
- **The contrast with `UARegistry`, and one thing the entry does not remove.** The registry fixes its kind table at
  construction, so a chain change there takes a new registry generation
  ([CTR-UA-05](../../contracts/accounts.md#CTR-UA-05)); the public-wrap entry needs no new factory, because the
  release carries the capability. But a `PRECOMPILE` PQZ token reads its holders' PQZ keys from the registry (kind
  `0x0142`), and a registry generation deployed while the chain had no precompile does not list that kind
  (`UAKindDisabled(0x0142)`). On such a chain the first PQZ release therefore comes with a registry generation that
  lists `0x0142`, named in the release's env (the factory's existing publish check: the router's registry, or a
  generation of its line). That is the registry's rule, unchanged; no factory change follows from it.

<a id="PWR-12"></a>**PWR-12 — The remainder.** With `den = 10^(D − d)` most amounts are not a multiple of the rate.
`WrappedLib` pulls only the multiple (`used`, as `previewWrap` computes it) and leaves the rest with the sender; a
`used` of 0 is `WrapTooSmall` (owner 2026-12-02, Q2; every wrapped kind). That change is built apart, plan task T2d on
branch `core-l0-t2`, and is not specified here. The public wraps require it: no public wrap is created by a release
without it (it ships in or before the first pool release of kinds 3 and 5). What it cannot remove: a fee-on-transfer
underlying can still leave less than one wrap unit in the reserve, locked, as today.

## 6. Gas and size rules (SPECIFIED)

<a id="PWR-13"></a>**PWR-13 — One transaction, pinned.** `createPublicWraps` with three creations is one transaction
on every chain: its regular gas stays under 2^24 with at least 1 M of headroom, and its regular + state gas is recorded
per kind. A forge test of each pool release measures both on a fresh underlying (the worst index case of §2) and pins
them; the pins move only with old → new figures in the commit. Senders (node, SDK) set an explicit gas limit from an
estimate of regular + state, × 1.05, within the block gas limit
([NET-EVM-11](../../networks/evm.md#NET-EVM-11)); `TX_EXCEEDS_CHAIN_LIMIT` otherwise, never a silent split. If a pool
release's `initialize` took three creations over 2^24 − 1 M, that is a finding for the owner with the numbers, not a
reason to change the entry in place.

<a id="PWR-18"></a>**PWR-18 — The size lever: the creation engine and the three view-only checks move into
`OpenFactoryLib`** (owner 2026-12-04; size lever 1, a linked external library, ARCH-POS-29's first choice). The entry,
the view and the public notice add 2,087 B to a factory with 574 B left (§2); with both moves the sketch is 33,213 B,
about 2,073 B under the `plain` line, the library 9,344 B.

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
   pass. A differential test runs the pre-move factory (kept under `legacy/`) and the new one on the same inputs at the
   same addresses: return and revert data, logs, every slot written, every contract created.
2. **The library's header is corrected.** `OpenFactoryLib`'s NatSpec says today "no storage, no `msg.sender`, no state
   change (`view`)"; with (a) it writes the factory's index, creates (CREATE2) and emits. The header states what each
   function does, that the library is only ever delegate-called by the factory, and that it still holds no
   SELFDESTRUCT, no CALLCODE and no DELEGATECALL of its own; an opcode test pins that, as `LinkClosure` does for the
   releases' libraries (whose pins do not move: `OpenFactoryLib` is in no release's closure).
3. **The checks of a library split** (AGENTS.md): DELEGATECALL storage (the struct pointer, the layout test),
   `this` (the factory: the CREATE3 deployer and the caller of `initialize`), `msg.sender` (not read), return data
   and reverts (verbatim), the record before any token code runs (CTR-GOV-33 G-1), a direct call to the library
   refused.
4. **Pins move old → new, in the commit.** `size-baseline.json`: `OpenFactory` 34,712 → the built figure (sketch
   33,213), `OpenFactoryLib` 1,610 → the built figure (sketch 9,344), with the reason; every gas pin a creation moves
   (about +7,900 regular gas per `createToken`, §2) with its old and new figure; the set-sensitive tests at the other
   three sets, since their pins move with bytecode.
5. **Deploy.** The library is deployed and linked before the factory as today (`open_factory_lib` in the books), and
   verified with it; the factory's address moves with this build in any case (a reset).

## 7. The node (SPECIFIED)

<a id="PWR-14"></a>**PWR-14 — `createPublicWraps` is relayable, as a plain permissionless row.** It is not an `mtx*`
entry: it reads no subject, takes no signature and no fee, and gives the same result whoever sends it (the creator id
is the factory's, never the sender's). It is still worth a row, because a subject whose only key is not a native one
holds no gas coin and needs the wrap to exist before its first relayed `mtxWrap`. So:

- `typed.rs` `PLAIN`: `("createPublicWraps", ["open_factory"], "address underlying,uint8 kind")`; the job is `{entry:
  "createPublicWraps", args: {target: <OpenFactory>, underlying, kind}}` with `kind` 0 or 1, and the node builds the
  calldata from the named fields (no hex; `HEX_ARGS_REFUSED`).
- `selector_audit.json`: `OpenFactory.createPublicWraps` is class `PERMISSIONLESS(unsigned …)`; `guard.rs` carries its
  rule for contract kind `open_factory`, the allow-list equal to the audit in both directions. `publicWraps` is a view,
  no row.
- Before sending, the lane reads `publicWraps(underlying)`: if the three of the kind are set the job is `done` with the
  addresses and nothing is sent; one send in flight per `(chain, underlying, kind)`. The gas limit is PWR-13's.
- No envelope means no fee: the relayer pays about 11 M gas (§2) for nothing. The row is therefore subject to the
  operator's sponsorship policy ([NODE-SPN-01](../../node/sponsorship.md#NODE-SPN-01)) like the other unsigned rows
  (`deploy`, `cacheExpandedKey`), and an operator that does not sponsor it refuses the job with its policy's named
  reason. That refusal costs a client nothing but a relay: any native account sends the same call directly.
- The indexer needs nothing new: a public wrap is a `TokenCreated` with `creatorId = PUBLIC_CREATOR`.

Operators' note: a new plain row and a new audit class row; no job shape of an existing entry changes. The pool
field's `mode` (§3) does change the `mtxCreateToken` job's `config` shape, with the pool release.

## 8. `ua-rs`, the SDK and the clients (SPECIFIED)

<a id="PWR-15"></a>**PWR-15 — How a wallet uses it.**
- **`ua-rs` (L3):** nothing to sign. Two ABI helpers beside the factory's others: the calldata of
  `createPublicWraps(address,uint8)` and the decoder of `publicWraps(address)`'s six words (each word an address or 0,
  any other shape refused), plus `public_wrap_address(factory, underlying, kind, d)`, PWR-4's arithmetic, for the
  cross-check below. The other `ua-*` libraries and `clientkeys` get the same three, from the vectors of PWR-16.
- **SDK (L4):** `public_wraps(chain, underlying) -> [Option<Address>; 6]` reads the view through the chain's node list
  ([ARCH-POS-15](../../decisions.md#ARCH-POS-15): failover by default, the majority option on request) and checks
  every non-zero answer against `public_wrap_address`: an RPC node that answers another address is refused, since the
  address is a pure function of public inputs. `create_public_wraps(chain, underlying, kind)` reads first, returns at
  once if the three are set, else sends the plain job to the node (PWR-14) or, with a native account and the
  caller's word, the transaction itself; it returns the three addresses from the receipt's `TokenCreated` events and a
  second read. Before a wallet moves value into a wrap it shows the wrap's own facts, read from the token and the
  factory: the underlying's address (never only its symbol), `creatorOf = factory`, `admin = 0`, `features = 0x20001`,
  the rate `10^(D − d)`, `poolOn()`, the release version, and for the Zether wrap that the confidential side is
  classical.
- **Wording:** the SDK's types and the clients' strings say "public wrap" (made by the public creator, no admin). They
  never say "official", "safe", "verified" or "default token of" an asset: the factory vouches for no underlying.
- **App cores, CLI, bindings, clients:** one read and one action each, named as the SDK's; no gas figure in SDK code
  (the per-chain gas table is release data).

## 9. Vectors, deploy, catalogue, other families (SPECIFIED; other families PLANNED)

<a id="PWR-16"></a>**PWR-16 — Vectors and the catalogue.**
- **Vectors** (`smartcontracts/vectors/factory/`, generated by a forge test, read by every language): `public_wraps.json`
  with rows `(factory, underlying, kind, d) → salt, address` for the two kinds, the three `d`, an ERC-20 and the native
  coin (the CREATE3 KAT's form); and `public_wrap_config.json` with, per pool release and kind, the `publicWrapConfig`
  bytes for underlyings of `D` = 18, 6, 2 and 0 decimals, an unreadable symbol and an over-long one. The pool `mode`
  rows are the pool specs' create-token vectors. No signed digest is involved, so no canonicalisation trap.
- **Deploy:** the entry ships with a factory build: a new factory address on every chain, so a testnet reset with its
  usual steps (every contract verified, the books in `deployments/<key>.json`). No script creates a public wrap: SCaaS
  deploys the factory, the community creates the wraps ([CTR-TOK-15](../../contracts/token-wrappers.md#CTR-TOK-15)). A
  deploy script's self-check may call `publicWraps` and expect six zeros.
- **Catalogue:** nothing new is published. Which release makes the next public wrap is the catalogue's own state
  (`latestVersion` of kinds 3 and 5); a release's hook is its code, pinned by the release's approval hash like the rest
  of it. Deprecating the latest release of a kind stops new public wraps of the kind until a newer one is usable; it
  touches no wrap that exists.
- **Other families (PLANNED):** each family's round states its public wraps when its confidential kinds and pool
  exist; the rules that carry over unchanged are one address per `(underlying, kind, d)` under a creator id nobody
  holds, the config owned by the token code, and the provenance-only names.

## 10. Test plan (SPECIFIED)

Red first: each property is written against the code before the change and must fail there, and each negative has a
positive control beside it.

**Factory (`test/v2/`):**
1. `createPublicWraps(U, ZETHER)` on a fresh `U` of 18 decimals creates three kind-3 tokens at PWR-4's addresses
   (compared with `predictAddress` and with the vector), each with `creatorOf = factory`, `infoOf.creatorId =
   PUBLIC_CREATOR`, three `TokenCreated`; the same for `PQZ` and kind 5.
2. A second call returns the same three, emits nothing, writes no slot (state diff empty), and succeeds when the latest
   release is deprecated or not yet usable.
3. With one of the three created beforehand by a first call under a release that allowed only it (a stub release whose
   hook answers empty for two `d`), a later call under a full release creates exactly the two missing.
4. `U` of 2 decimals: `[a0, a2, 0]`; `U` of 0 decimals: `[a0, 0, 0]`; `D − d > 28`: zero at that place.
5. `publicWraps(U)`: six zeros before; the fixed order after each of the two calls; zero at a place whose address
   holds code or a record of another class is impossible by construction (asserted on the salt's class word).
6. Nobody reaches `PUBLIC_CREATOR` otherwise: `createToken` from any caller, from the router with every subject kind,
   and a nested creation from an `initialize`, never produce a public wrap's address; `SaltAlreadyUsed` never fires on
   a public address from another creator's salt (fuzz over callers and salts).
7. Refusals, each with its named error and no state change: no release (`VersionUnknown(kind, 0)`), deprecated,
   not yet usable, kind disabled, a release without the hook (`PublicWrapUnsupported`), a hook answering malformed
   bytes, a hook reverting with data (bubbled verbatim), `msg.value ≠ 0`, an unconfigured factory.
8. The public notice (PWR-17), each with `createToken` on the same release as the control: a kind's first release
   makes public wraps in the block after its deployment while `createToken` reverts `VersionNotYetUsable`; a second
   release with `noticePeriod` 30 days reverts `VersionNotYetUsable(kind, version, publication + 7 days)` one second
   before that time and creates at it, while `createToken` still reverts; with `noticePeriod` 3 days the public time
   is `usableFrom`; with `noticePeriod` 0 both open at once; a first release numbered above a later one stays "first";
   `_firstVersion` is written once per kind (a third release leaves it).
8b. Atomicity: `initialize` reverting at `d = 6` leaves no token of `d` = 0 or 2.
9. Gas (PWR-13): three creations on a fresh underlying, regular under 2^24 − 1 M, both figures pinned, per kind.
10. Size gate; the storage layout: `_rec` at slot 8 and the four maps after it, `_firstVersion` appended last
    (PWR-17), nothing else moved; PWR-18's obligations 1–3 (suites, known answers and state vectors unchanged, the
    differential test, the library's opcode pin, a direct library call refused).

**Release (`test/zether/`, `test/pqz/`, at the four sets for PQZ per the per-set rule):**
11. `publicWrapConfig` equals the vector for each `(D, d)`; a `createToken` with those bytes and a `createPublicWraps`
    give tokens equal in every view but the creator.
12. The created token: `admin() = 0`, every role 0, `features = lockedFeatures = 0x20001`, no entry of any admin, role
    or feature path succeeds for any caller (the kind's governance negatives run against it), `rescue` pays only
    `balance − reserve` of the leg and never the token's own units, `rescueTo` the vault.
13. The rate: wrap of `k · 10^(D − d) + r` mints `k`, pulls `k · 10^(D − d)`, leaves `r` with the sender (T2d's own
    tests, run on a public wrap); unwrap of `k` pays `k · 10^(D − d)`; shield and unshield at `shieldScale = 1`.
14. Symbol: a valid one kept; empty, 12 bytes, a non-alphanumeric byte, a non-string answer, a 1 MiB answer, a revert,
    an infinite loop each give `"TOKEN"` within the stipend; too little gas gives `ProbeGasLow`, never `"TOKEN"`.
15. `UnderlyingConfidential` for each confidential kind's token of this factory; accepted for kinds 0, 1, 8, 9 and an
    outside ERC-20; a same-address token of another factory accepted.
16a. PWR-19, on one factory: with a kind 5 release whose env names no verifier, `createPublicWraps(U, PQZ)` reverts
     `SelfTestFailed(address(0))` and leaves no code, proxy or record at the three addresses; after a second release
     version with an env naming the verifier is deployed (the precompile now answering), the same call creates the
     three at those same addresses once the notice of PWR-17 has passed, and the first release still refuses.
16. PWR-11: a public creation on a chain state where the pool resolves off reverts `PublicWrapNeedsPool`, while the
    same bytes through `createToken` succeed with `poolOn() = false`; kind 5 with no precompile reverts
    `SelfTestFailed`.
17. Pool `mode` (PWR-1, PWR-2): the rows PQP-2 and ZAP-2 list, including "`DEFAULT` never reverts" on every ineligible
    case, each `CUSTOM` refusal unchanged, and `DEFAULT` with an auditor: pool on, `auditorLink` off. SDK: the preview
    of that request carries `AUDITOR_BLIND_TO_POOL`, and not with `custom` + link, `off`, or no auditor.

**Node, SDK, clients:** the plain row builds the vector's calldata from named fields and refuses hex; the audit and
`guard.rs` agree in both directions; the lane sends nothing when the three exist and once under concurrency; the
SDK refuses an RPC answer that is not PWR-4's address; every `ua-*` reproduces the address vectors; a string check
refuses "official" and "safe" beside "public wrap" in SDK and client text.

**Mutants** (through `scripts/mutant_guard.py`, one change each; every one must be killed):

| # | Mutant | Killed by |
|---|---|---|
| M1 | creator id `pad(msg.sender)` instead of `PUBLIC_CREATOR` in the entry | 1, 6 |
| M2 | salt without `d`, or without `underlying` | 1, 4 |
| M3 | `tokenKind` swapped between `ZETHER` and `PQZ` | 1, 5 |
| M4 | an existing wrap reverts instead of being skipped | 2, 3 |
| M5 | the release checks run before the existence check | 2 |
| M6 | an empty config creates with empty `initArgs` instead of answering 0 | 4 |
| M7 | a hook failure without data treated as "empty" (skip) instead of `PublicWrapUnsupported` | 7 |
| M8 | `publicWraps` returns the predicted address without the record check | 5 |
| M9 | `publicWraps` order: kinds or `d` permuted | 5 |
| M10 | `den = 10^(D − d)` off by one in the exponent; `num` and `den` swapped | 11, 13 |
| M11 | `lockedFeatures` 0, or `features` with one more bit | 11, 12 |
| M12 | `admin` or one role non-zero in the public config | 11, 12 |
| M13 | the symbol probe without the stipend guard | 14 |
| M14 | `PublicWrapNeedsPool` dropped, or applied to every creator | 16 |
| M15 | `DEFAULT` on kinds 10–13 resolves on; `DEFAULT` on an ineligible chain reverts; `OFF` resolves on | 17 |
| M16 | `UnderlyingConfidential` dropped for one kind | 15 |
| M17 | node: the pre-read skipped; the row accepted on another contract kind | node tests |
| M18 | the public notice applied to `createToken`; `usableFrom` applied to the public entry | 8 |
| M20 | the library writes a map other than the one named (two members of the index struct swapped); the record written after `initialize` | 1, 10 |
| M19 | 7 days counted from `usableFrom` instead of the publication; `max` for `min`; `_firstVersion` overwritten by a later release, or never written | 8 |

## 11. Decisions made where the rulings left room

Controller calls of this spec (owner: no) unless marked approved; each of the others is overturned by one word from
the owner.

1. **The hook is a view, `publicWrapConfig(underlying, decimals) → initArgs`,** not a second initializer and not a
   config published in the env: it reuses `initialize` and `_create` unchanged, keeps `initArgs` opaque, and lets
   anyone read the config (PWR-8).
2. **Public creator id = `pad(factory)`** (PWR-4), salt `keccak256(abi.encode(underlying, uint8(d)))`.
3. **The release is the kind's latest version**, no fallback to an older one (PWR-5): **approved by the owner
   2026-12-04**, with the notice rule of PWR-17 in place of `createToken`'s.
4. **Refuse a public wrap without a pool** (PWR-11): the entry refuses a release without the hook, the release refuses
   a public creation whose pool resolves off: **approved by the owner 2026-12-04**.
5. **Per-`d` impossibility is a skip (`address(0)`), a chain- or underlying-level impossibility a revert** (PWR-5,
   PWR-10).
6. **`PQZ` without the precompile reverts with the existing `SelfTestFailed`** (or `VersionUnknown` with no release),
   no new error (PWR-11).
7. **The research note's proposals adopted as written:** names and symbols, `maxShielded` at the kind's maximum, fees
   0, `BUNDLE`, no auditor, `proofStore = NONE`, confidential underlyings refused; plus the symbol probe's stipend
   guard, which the note did not have.
8. **Relayable as a plain permissionless row**, under the operator's sponsorship policy (PWR-14).
9. **No new event and no new factory state** (PWR-5, PWR-7).

## 12. Open questions for the owner

None. Answered by the owner 2026-12-04 and written in above: the size lever, (a) + (b) into `OpenFactoryLib` (§2,
PWR-18); the release and its notice (PWR-5, PWR-17); the refusal of a public wrap without a pool (PWR-11); `DEFAULT` on
a token with an auditor, kept as specified with the blind spot stated (PWR-2).
