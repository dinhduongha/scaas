### CTR-DEX-0024 — Factory-made DEX clones; the DEX registry is advisory
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/dex.md#CTR-DEX-0024 · superseded-by: —

**Why.** `OpenFactory.createDex` makes an `SCaaSDex` clone with `admin` written once by `initialize` and the `DexPuller` deployed by `initialize`; `isDex` serves clients and the node, and tokens never consult it, because requiring a factory-made DEX would give the factory admin too much power over trades (CTR-DEX-0019 unchanged).
**Cost if wrong.** If tokens required `isDex`, the factory admin could stop trading; without the registry, clients and the node have no on-chain list of genuine DEX versions.
**Source.** `history/specs/2026-10-08-token-tree-design.md` T12, §7.

Change (2026-10-20): owner 2026-10-20 (plan 5g-Z1) — `deprecateDex(version, reason)` (registrar, immediate,
`DexImplementationDeprecated`) and `isDexDeprecated`; `createDex` refuses a deprecated version (`DexVersionDeprecated`);
DEXes already made are untouched. Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): owner rulings 2026-10-20 (plan 5g-Z2) — `createDex(version, bytes initArgs, salt)` with
`initArgs = abi.encode(DexConfig)` and `SCaaSDex.initialize(creator, version, initArgs)`; the DEX release is deployed by the
factory on a published DEX env (`publishDexEnv`, `deployDexImplementation(version, envVersion, initcode, implArgs)`, the
`SmartKeyAccount` implementation and the linked `TradeLib` from the env; the explicit `envVersion` is the interim
controller proposal of CTR-TOK-0003, owner may override) and is usable after the notice period
(`DexVersionNotYetUsable`). Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0001 with its Change, CTR-GOV-0004, CTR-GOV-0006): `DexConfig.owner` is a UA id (`bytes32`), `DexConfig` gains `grantDelay` (≤ 30 days) and `rescueTo`, both immutable; ownership moves by `transferOwnership`, no longer "written once"; `DexCreated`'s last field is `owner`. Status: BUILT on branch `governance` (T7 `c2525e28`, T10 `dc9bfde0`, T10b `ac29de05`).
Change (2026-11-07, CTR-TOK-0027, CTR-TOK-0029): the DEX's record is in the factory index (class 2, kind 0) and `isDex` / `dexVersionOf` read it; `DexCreated` carries `bytes32 indexed creatorId`; the DEX's chain values come from its clone's code (`chainEnv()`, `SMART_KEY_ACCOUNT_IMPL()`, `GOV_ROUTER()`), its release takes `(factory_, implArgs)` only. Status: BUILT (T67, T71, T72).
