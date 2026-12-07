### CTR-TOK-0025 — Creation API: createToken, createTokenUnregistered, TokenConfig, TokenCreated
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/token-wrappers.md#CTR-TOK-0025 · superseded-by: —

**Why.** One `TokenConfig` (name, symbol, decimals, features, lockedFeatures, owner, roles, initial supply, legs, rate, confidential parameters) replaces the per-kind `initData`; `CREATE2` clone and `initialize` in one call; one `TokenCreated` event; registry views `isToken`, `isDex` and `versionOf`; `createDex` and `DexConfig` (CTR-DEX-0024); one `IOpenFactory` and one `IFactoryToken`.
**Cost if wrong.** Per-kind encodings keep a second parsing surface in the factory, node and clients; a deployed-but-uninitialized clone can be front-run.
**Source.** `history/specs/2026-10-08-token-tree-design.md` §7.

Change (2026-10-20): owner 2026-10-19, option (a) (plan 5g-Z1) — `createTokenUnregistered` refuses every confidential kind
(`UnregisteredConfidentialKind`, kinds 2–7) and stays for the plain kinds, recorded as version 0 and flagged unvetted
(`isRegisteredToken` false); `ConfidentialConfig.verifier` must be 0 (the release's verifier, CTR-ZTH-0020; the field stays
until the creation API is replaced in plan 5g-Z2). Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): owner rulings 2026-10-20 (plan 5g-Z2) — **generic creation API.** `createToken(kind, version, bytes
initArgs, salt)`, `createTokenUnregistered(kind, implementation, bytes initArgs, salt)` (plain kinds only) and
`createDex(version, bytes initArgs, salt)`; every implementation answers `initialize(address creator, uint64 version,
bytes initArgs)`; the kinds of this repository decode `initArgs = abi.encode(TokenConfig)`, `SCaaSDex`
`abi.encode(DexConfig)`; the factory never reads `initArgs`. **Owner ruling 2026-10-20 (confirmed): `initialize` takes no
`Env`**, and the split stays explicit — the implementation carries what never changes for it (the `Env` in its
constructor: verifiers, registry, chain, libraries), each instance carries its own configuration from `initArgs`
(rates, features, roles, the confidential settings). `ConfidentialConfig.verifier` is removed (7 fields). The factory's
index and the one `TokenCreated` read the token's `underlyings()`, `features()`, `lockedFeatures()` and `owner()` after
`initialize`; `createToken` refuses an unknown, deprecated or not-yet-usable release and a disabled kind (`KindDisabled`).
Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0001 with its Change, -04, -06, -12): `TokenConfig.owner` and the initial holders are UA ids (`bytes32`); `TokenConfig` gains `grantDelay`, `rescueTo` and `maxSupply`, each fixed at creation. Status: BUILT on branch `governance` (T7 `c2525e28`, T9 `20620a1e`, T10 `dc9bfde0`, T10b `ac29de05`).
Change (2026-11-07, factory index and chain-neutral releases, CTR-TOK-0027, CTR-TOK-0029): the creation order is CREATE3 (with the instance's `ChainEnv` appended to the clone's code) → `initialize(creatorId, …)` → the post-init `chainUid()` check → the index record → the event; `predictAddress(creatorId, class, kind, salt)`; `TokenCreated` and `DexCreated` carry `bytes32 indexed creatorId` (the signing UA through the router); the index record replaces the per-token info behind the registry views. Status: BUILT (T67 `658f684f`, T71 `b61ac38d`, T72 `612981b9`, T76 `e8ca069b`).

Change (owner 2026-11-11, group 3t, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); status: BUILT on `ua-mtx-3t`, UNAUDITED): `TokenConfig.conf` gains `uint64 verifierFee` and `uint64 verifierFeeMax` after `proofStore`, so the encoding of every kind's `TokenConfig` moves (all chains test-only: no alias); every kind but an `OFFCHAIN` PQZ token requires both 0 (`ConfigFieldForOtherKind(4)`, or `PqzVerifyConfigInvalid()` on a `PRECOMPILE` PQZ token).
Change (2026-11-11, Fable review A-3; controller call under the owner's leave; status: BUILT on branch `ua-mtx-fix-contracts`, UNAUDITED): `requireRegOfKind` tests the fifth `RegulatedParams` field too: a plain kind (0–5) with `reg.taxRecipient ≠ 0` reverts `ConfigFieldForOtherKind(6)` instead of dropping it. Test: `test/as/RegConfig.t.sol` (`_regs` five rows).
