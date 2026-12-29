### CTR-TOK-0003 — One factory OpenFactory; append-only kinds; chainUid check
- old: R130 · status: current · owner: yes · date: 2026-10-08 · normative: contracts/token-wrappers.md#CTR-TOK-0003 · superseded-by: —

**Why.** With nothing deployed, the owner kept only the factory v2 code, renamed `OpenFactory`; the version catalogue stays append-only and the factory registers only implementations whose `chainUid()` equals its own, so a clone's domain salt has one source. The kinds are [CTR-TOK-0021](../contracts/token-wrappers.md#CTR-TOK-0021) and the creation API [CTR-TOK-0025](../contracts/token-wrappers.md#CTR-TOK-0025).
**Cost if wrong.** Two factories split provenance and tender checks; a mismatched implementation would mint clones whose signatures verify on no chain.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:66`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-4, MG-9, §7 (CTR-TOK-0003/0012 row).

Change (2026-10-20): owner rulings 2026-10-19 / 2026-10-20 (plan 5g-Z1) — the constructor takes `Canonical` (the
confidential verifiers, CTR-ZTH-0020) and `registerImplementation` checks a confidential release against it
(`NotCanonicalVerifiers`); `deprecate` is immediate and `createToken` refuses a deprecated version (`VersionDeprecated`;
tokens already made are untouched; was "marks but never blocks"); the record per (kind, version) stays a plain mapping so
a later `usableFrom` notice period (plan 5g-Z2) is a small addition. Status: built, commit `690a295a` (plan Task 5g-Z1).

Change (2026-10-20): owner rulings 2026-10-20 (plan 5g-Z2) — **the factory deploys every release on a versioned
environment.** The constructor is `(registrar, chainUid, noticePeriod)` (5g-Z1's `Canonical` removed). The registrar
publishes per kind (and one DEX domain) a versioned, append-only, never-changed `Env {factory, chainUid, registry,
smartKeyAccountImpl, hedera, deps, libs, libCodeHashes}` (`publishEnv`, `publishDexEnv`; the factory's own factory and
`chainUid`, else `EnvInvalid`) and releases code with `deployTokenImplementation(kind, version, envVersion, initcode,
implArgs)` / `deployDexImplementation(version, envVersion, initcode, implArgs)`: the factory checks each library's code
hash, `CREATE2`s `initcode ‖ abi.encode(envVersion, env, implArgs)`, checks `kind()` / `factory()` / `chainUid()` and
records `Release {implementation, envVersion, envHash, usableFrom, deprecated}`; the events carry the env hash, the
init-code hash (without the appended arguments) and the code hash. `registerImplementation` /
`registerDexImplementation` are removed. (1) **Notice period** (owner ruling 2026-10-20, confirmed): a release is
usable `noticePeriod` seconds after its deployment (`VersionNotYetUsable`); the deploy's `NOTICE_PERIOD` defaults to
10 minutes on the SCaaS testnet, 3 days on 22776, 0 elsewhere. (2) **Library pins** (owner ruling 2026-10-20, confirmed):
`Env.libs` is the registrar's list of the libraries the release links, each pinned by code hash
(`LibraryCodeHashMismatch`); the factory does not parse the init code to compare the list with its link references.
(3) **Env binding** (owner ruling 2026-10-20: **no** to "`deployTokenImplementation` binds the kind's latest env"; the final
rule belongs to a later governance-matrix spec): interim, **controller proposal 2026-10-20, owner may override** —
`deployTokenImplementation` / `deployDexImplementation` take an explicit `envVersion` that must be published for that kind
or the DEX (`EnvUnknown(domain, envVersion)`), recorded in the `Release`; an older env stays usable for a new release.
Status: built on branch `rev2-zether-z2`, commit `0f88e66f` (plan Task 5g-Z2).

Change (2026-10-20): **owner ruling 2026-10-20 — every mainnet gets a notice period of at least 3 days** (replaces the
defaults of item (1) above) and the review 5g-Z2 fixes. (1) `DeployBase` is safe by default: a fixed list of test / dev
chains (31337, 1337, the node e2e's anvils 31900–31999, 7622, Hedera 296–298 and the public testnets of
`chain-uids.json`: 11155111, 560048, 17000, 63, 97, 10200, 80002, 84532, 11142220, 44787, 11155420, 421614, 43113,
59141) may use any period (default 10 minutes on the SCaaS testnet, 0 on the others); every other chain is a mainnet (22776, Hedera
295, Ethereum, BSC, an unknown chain) with default and floor 3 days, and a `NOTICE_PERIOD` below it reverts. A
`NOTICE_PERIOD` over `uint64` reverts instead of truncating. (2) The `OpenFactory` constructor caps the period at 30 days
(`MAX_NOTICE_PERIOD`, `NoticePeriodTooLong`; controller choice: near `2^64` every `deployTokenImplementation` overflows
`usableFrom` and the immutable period would brick the catalogue). (3) `publishEnv` / `publishDexEnv` refuse a library
code hash `0` (no account) or `keccak256("")` (no code), a pin that checks nothing (`EnvInvalid`). Status: built on
branch `rev2-zether-z2` (review-fix commits listed in `smartcontracts/evm/runs/2026-10-20-5gz2-wip.txt`).

Change (2026-10-30, **owner ruling D5** — deployer-, registrar- and creator-chosen code must be a contract; status: current, decided (owner); commit: `no7702` `955f5337`): the code checks use `SigCheck.isContract` (code, not an EIP-7702 designator) instead of `code.length != 0`: `OpenFactory` DEX implementation and `_checkImplementation` (`deployTokenImplementation`, `createTokenUnregistered`: `ImplementationNotAContract`), `UARegistry` `smartKeyAccountImpl_`, kind verifiers and (no7702 review m2, `2738caee`) the gen-2 `predecessor_` (`UAConfig`), the underlying leg (`UnderlyingInvalid`), the Zether registry / transfer verifier / burn verifier / disclosure and inner-product verifier, the PQZ verifier and registry (`BadInit`). Left: `TokenCall`'s `extcodesize(token)` (order-signer chosen, audit optional), SSTORE2 pointer sizes and CREATE2 slot checks (correct as they are). Why: a designator implementation is a mutable backdoor — clones `DELEGATECALL` through it and its owner can re-delegate; a designator verifier or registry likewise. Cost if wrong: none found (a real deployment never uses an EOA there). The `OpenFactory` registrar is also refused as a delegated caller (D2, CTR-MTX-0018). Sizes: `OpenFactory` 15,468 → 15,651 B (+183), `UARegistry` init +69, Zether verifiers init +75. Tests: `test_designatorImplementationRefused`, `test_constructorDesignatorRefused`, the designator rows of Tier2 `test_initRefusals`, PqzNormal `test_constructorChecksTheEnv`, ZetherRevertPaths `test_constructorNeedsTheEnvDependencies`. Source: the EIP-7702 audit of 2026-10-30 (`research/eip7702-audit-2026-10-30.md`) §5, §6.3 D5.

**Change (2026-11-10, owner ruling; BUILT on branch `ua-mtx-merge`): the release entry points renamed.** Old: `deployImplementation(kind, version, envVersion, initcode, implArgs)` was the token-kind path and `deployRelease(id, envVersion, initSelector, interfaceId, initcode, implArgs)` the generic class path. New: the token-kind path is `deployTokenImplementation` (selector `0x276344e9` -> `0x7d847eae`), the generic class path is `deployImplementation` (`0x72fb13f7` -> `0x8968d1ae`); `deployDexImplementation` keeps its name. Arguments, checks, events (`ImplementationDeployed`, `DexImplementationDeployed`, `ReleaseDeployed`) and errors are unchanged. Renamed everywhere at once in current code and docs (`src/`, `test/`, `script/` with `script/onchain/`, `scaas-node/tests/e2e.rs`, the current docs, specs and plans, this register's older entries included); `legacy/`, `docs/history/`, `docs/research/` and the run records under `runs/` keep the names of their time. No selector table, audit row or client encodes either entry. The factory already deployed on the SCaaS testnet is immutable and keeps the old names; a factory built from this code answers only the new ones.
Change (2026-11-07, chain-neutral releases, CTR-TOK-0029): the constructor takes the registrar only; `configureChain(chainUid, noticePeriod, govRouter, refBlock, refHash)` sets the chain's values once and every publish, deploy and creation entry refuses before it (`ChainNotConfigured`); envs carry no factory, `chainUid` or router, and `deployTokenImplementation` no longer reads a release's `chainUid()` (a release is chain-neutral; the clone's is checked after `initialize`). The deploy scripts and the sibling order of the deploy gate follow (T73 `bbcbbe85`). Status: BUILT (T71 `b61ac38d`, T72 `612981b9`, T73).
