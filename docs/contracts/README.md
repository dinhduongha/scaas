# Contracts — common rules

This folder specifies the on-chain programs of SCaaS: the meta-transaction layer every token carries, the token
tiers and their factory, subject accounts and mandates, the order-book DEX, the sealed-bid tender, the asset suite,
classical and post-quantum confidential tokens (Zether), and the Universal Account (UA) registry. This page holds
the rules every one of them shares. Status tags (**BUILT**, **SPECIFIED**, **PLANNED**) follow the convention of
[docs/README.md](../README.md).

| File | Covers | Status |
|---|---|---|
| [accounts.md](accounts.md) | the three account forms; Universal Account (ids, kinds, registry, verifiers, credentials, migration); passkeys on chain; the optional `SmartKeyAccount` smart account and its factory, guardians | UA **SPECIFIED**; `SmartKeyAccount` **BUILT** |
| [metatx.md](metatx.md) | the one base `ERC20MetaTx`: `MetaTransaction` struct, typehash, `mode`, 2D nonces, `mtxExecute` (generic self-call, ticket, selector allowlist, fee classes), `mtx` names, pay references and the pay-once horizon, payee fee | **SPECIFIED** (built as the v1/v2 lines) |
| [token-wrappers.md](token-wrappers.md) | three token tiers, conversion rates, multi-underlying wrappers, signature wrap, the one `OpenFactory`, allowance rule | tiers **BUILT** (EVM; Hedera's code behind `IS_HEDERA` too, nothing deployed there); one base and factory **SPECIFIED** |
| [dex.md](dex.md) | `SCaaSDex` with token-verified `TradeOrder`s, outside-token legs through the `DexPuller`, the exchange path against AMMs (`mtxExchange`), managed-market venue contract | **SPECIFIED** (built: `SCaaSDex`, P2b-1, P2b-2, P2c; `SCaaSDexV1` with DEX-signed orders over allowances) |
| [tender.md](tender.md) | `SealedBidTender` | **SPECIFIED** |
| [asset-suite.md](asset-suite.md) | regulated module, vesting, distributions, corporate actions, templates | **SPECIFIED** |
| [zether.md](zether.md) | classical Zether (BLS12-381), byte-exact; limits; decryption bound; the `mtx*` interface shared with PQZ ([CTR-ZTH-0045](zether.md#CTR-ZTH-0045)); `SHIELD_POOL` ([CTR-ZTH-0051](zether.md#CTR-ZTH-0051)) | **BUILT, UNAUDITED** (dev chains) |
| [pq-zero-knowledge.md](pq-zero-knowledge.md) | post-quantum Zether on private/PoA chains: ciphertexts in contract state, unbounded ordered queue, proof-free shield, `SHIELD_POOL` | **SPECIFIED, UNAUDITED** (token contracts built on the test chains; 5h part A: state redesign, today's parameters) |
| [mandates.md](mandates.md) | `MandateWallet`: delegated, capped payment from the payer's own wallet; auto-pay client integration | **BUILT**; revocation epoch **SPECIFIED** |
| [pqchat.md](pqchat.md) | `PqChat` (UA-7), a factory kind (class 3, kind 0): post-quantum chat sessions, epochs and KEM wraps in chunks, the home-instance slot, admins and leave, on-chain and stored messages, recovery from state alone, public topics with replies, edits and votes | **BUILT, UNAUDITED** (EVM, branch `ua-mtx-merge`); clients **PLANNED** |
| [pqvault.md](pqvault.md) | `PqVault`, a factory kind (class 4, kind 0): post-quantum encrypted notes and passwords in contract state, vaults of one member or more on PqChat's epochs and KEM wraps, every item version kept, batch creation, recovery from state alone | **SPECIFIED**, nothing built |
| [settlement.md](settlement.md) | map of every settlement kind: entry points, who checks what, fees, finality (adds no rules) | overview |

<p align="center"><img src="../assets/token-axes.svg" width="860" alt="Token model on two axes. Kind = confidential layer: NORMAL and WRAPPED (plain, built in P1), NORMAL_ZETHER and WRAPPED_ZETHER (built in P3, unaudited), NORMAL_PQZ and WRAPPED_PQZ (built on the private chains, unaudited); the combined kinds NORMAL_ZETHER_PQZ and WRAPPED_ZETHER_PQZ were dropped on 2026-10-20. Who signs = the account: an EOA (ECDSA, built), a SmartKeyAccount (ERC-1271, built) or a Universal Account with a PQ key mldsa44, mldsa65 or fndsa512 through the UA ledger in the token base (specified, not built); every kind accepts the same intents from each."></p>

How the families relate:

```mermaid
flowchart TD
    MTB["MetaTxBase<br/>signed self-calls, 2D nonces, selector allowlist"]
    MTB --> TOK["ERC20MetaTx → MetaTokenBase<br/>tokens and wrappers (token-wrappers)"]
    MTB --> MW["MandateWallet (mandates)"]
    MTB --> SKA["SmartKeyAccount (accounts)"]
    FAC["OpenFactory"] -->|creates clones| TOK
    FAC -->|creates clones| DEX["SCaaSDex (dex)"]
    TOK --> ZT["Zether kinds (zether, pq-zether)"]
    DEX -->|"mtxTrade on the token"| TOK
    TND["SealedBidTender (tender)"] -->|"mtxExecuteTransfer"| TOK
    UA["UARegistry (accounts)"] -.->|"ua* path"| TOK
```

The node that relays these contracts is specified in [docs/node/](../node/README.md); the per-family programs
(Hedera, Cosmos, Soroban, Sui, Aptos, Solana, GRAM) in [docs/networks/](../networks/README.md).

**Contents**

1. [Conventions](#1-conventions)
2. [Immutable at deploy](#2-immutable-at-deploy)
3. [Admin powers (complete list)](#admin-powers-complete-list)
4. [Production gates (UNAUDITED)](#production-gates-unaudited)
5. [Build, CI and pins](#build-ci-and-pins)
6. [Issuer choices are not protocol decisions](#6-issuer-choices-are-not-protocol-decisions)
7. [Availability](#7-availability)
8. [Governance](#governance)

## 1. Conventions

Built interfaces are quoted from `smartcontracts/evm/src` (Solidity 0.8.38, EVM `amsterdam`, OpenZeppelin 5.7). Proposed interfaces
are normative targets for future versions and keep the built conventions: custom errors, EIP-712 domains on the
contract itself, lane nonces, contract-only allowances, no proxy upgrades.

EIP-712 domains: name per implementation (`"SCaaS MetaToken"`, `"SCaaS ZetherToken"`, `"SCaaS MandateWallet"`,
`"SCaaS SmartKeyAccount"`, `"SCaaS Dex"`, `"SCaaS PqzToken"`, `"SCaaS UARegistry"`), version `"1"` (the UA
registry: its generation), `chainId`,
`verifyingContract` = the clone or contract itself, `salt` = the chain's `chain_uid` ([CTR-GEN-0005](#CTR-GEN-0005)). All
clones of one implementation share the name; replay safety comes from `verifyingContract` and the salt
([CTR-MTX-0002](metatx.md#CTR-MTX-0002)). Clients read `eip712Domain()` (ERC-5267), never a constant.

<a id="CTR-GEN-0005"></a>**CTR-GEN-0005** — **`salt = chain_uid` in every EIP-712 domain of a SCaaS contract and in every
chain-bound non-EIP-712 digest** (owner). Every domain is `(name, version, chainId, verifyingContract, salt =
chain_uid)` and `eip712Domain()` returns fields `0x1f`; one helper, `SaltedEIP712` (OpenZeppelin `EIP712` has no salt),
serves every contract and rebuilds the separator whenever `address(this)` differs from the cached one (clones share
the implementation's immutables). `chain_uid` is the chain's word of [NET-ALL-0022](../networks/README.md#NET-ALL-0022),
`keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId))` (Change 2026-12-02, owner; **BUILT** by plan `2026-12-02-chain-uid-derived` T1–T4; Solidity helper `ChainUid.derive` in
`src/common/ChainUid.sol`). Digest
formulas do not change, only the word's value. Where it comes from:

| Contract | Source of `chain_uid` |
|---|---|
| every factory-made contract (token kinds, `SCaaSDex`, generic classes such as `PqChat`) | the **clone's own code**: the factory appends the instance's `ChainEnv` to it and the code reads it by `EXTCODECOPY` on every use, no cache, never an immutable; the implementation reads an all-zero env and signs nothing (`ChainUidZero`) ([CTR-TOK-0029](token-wrappers.md#CTR-TOK-0029); BUILT, T71–T72) |
| `OpenFactory` | set once by `configureChain`, equal to `ChainUid.derive(genesis hash, block.chainid)` whenever the EVM can prove the genesis hash (`BLOCKHASH(0)`, EIP-2935; BUILT 2026-12-02); every creation checks the clone's `chainUid()` after `initialize` ([CTR-TOK-0003](token-wrappers.md#CTR-TOK-0003)) |
| `SmartKeyAccount` | the factory's constructor argument, passed to `new SmartKeyAccount(chainUid)` |
| `MandateWallet`, `HederaMandateWallet` | constructor argument from the chain profile; the node checks it before relaying for that wallet |
| `SCaaSDexV1` (legacy) | none (its domain is unsalted; constructor `(admin)`) |
| `UniversalAccountRegistry` (legacy, `legacy/ua3/`, not built) | constructor immutable, in its PoP challenge; it checks raw digests, so every caller's digest carries `chainUid` ([CTR-ZTH-0036](zether.md#CTR-ZTH-0036)) |
| `UARegistry` | constructor immutable ([CTR-UA-0007](accounts.md#CTR-UA-0007)) |
| any later contract with a signature (tender, asset suite) | the same helper, constructor argument |

The deploy script derives the word from the RPC's block 0 and chain id; the deploy gate and the node, at chain activation and every
start, require each contract's `chainUid()` = that derived word = the chain profile (BUILT 2026-12-02), and refuse a mismatch (the node
also refuses to relay for a wallet or account whose `chainUid()` differs). A contract cannot read its own genesis hash
after block 256, so this is checked off chain. A wrong value makes correct signatures fail; it is unsafe only if it
equals **another** chain's `chain_uid`, which the per-contract check against the RPC excludes. Signing clients fill
`domain.salt` from the chain profile (works offline) or from `eip712Domain()` (read once, cached); wallets such as
MetaMask sign the domain they are given and check only `chainId`, and clientkeys refuses a `salt` that differs from the
profile.

What protects is the contract: on chain B the digest uses B's `chain_uid`, so a signature for chain A reverts
there, whichever wallet produced it. **Limit:** `chain_uid` separates chains that differ in genesis block or in chain id (another network on the SCaaS
testnet, a private chain re-created with a new genesis, Ethereum and ETC). It does not separate two
branches of a fork (they share genesis and chain id) nor a PoA chain re-created from the **same** genesis file under the same
chain id; and a contract keeps the word it was deployed with, so a fork that changes its chain id and keeps its state is a
residual of its own ([NET-ALL-0025](../networks/README.md#NET-ALL-0025)). The second is closed
by the deploy gate: every private chain's genesis carries a unique `extraData` nonce, and a genesis hash already
present in any chain profile is refused. The first is ruled by the owner: a fork of a chain we run is a **new chain** —
new chain id and `chain_key` — enforced by the deploy gate; on public chains, where a fork without a chain-id change
replays on both branches, it is a documented residual. On Hedera the genesis input is the relay's block-0 hash, fixed only
after the Hedera profile confirms it is stable across mirror-node and relay restarts. **Transitional (BUILT):** only
the UA registry design carries the salt; built token, wallet, account and DEX domains have none.

## 2. Immutable at deploy

<a id="CTR-GEN-0002"></a>**CTR-GEN-0002** — **Every program that holds subject value is immutable from the moment it is
deployed.** There are no proxy upgrades anywhere (no UUPS, Transparent, Beacon or Diamond proxy). A bug fix is a new
deployment at a new address plus voluntary migration by the owners of the balances, never an in-place upgrade.
Versions live in the factory, immutability lives in the token, including its `features` and `lockedFeatures` (the `owner` and the role holders are not immutable)
([CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022)):

| | Who can change it | Affects |
|---|---|---|
| Version catalogue in the factory | the registrar can add a version | only tokens deployed **after** that |
| A deployed token | **nobody** | — |

Three catalogue invariants: (1) **append-only** — a registered `(kind, version)` never points elsewhere
(`VersionAlreadyRegistered`), so "I want v1" is never a moving target; (2) **`deprecateToken()` marks, never blocks** —
`createTokenUnregistered` bypasses the catalogue anyway, so a block would buy only the power to stop others from
deploying; the real job is a signal (event, wallet warning, indexer flag); (3) **`createTokenUnregistered` exists** — a
token created this way has `version() == 0`, visibly, so wallets can tell "runs published v2" from "runs code its
creator brought". A bug in v1 is permanent for every v1 token; the only remedy is migration (unwrap v1, wrap v2),
one holder at a time, nobody forced. With EIP-1167 clones the `init_code` depends only on the implementation, so
`predictAddress` is fully determined and computable off chain.

The same rule on every family:

| Family | How immutability is reached at deploy |
|---|---|
| EVM, Hedera | 45-byte EIP-1167 clones of never-upgraded implementations; no proxy |
| Aptos | `Move.toml` `upgrade_policy = "immutable"`; the package registry at the package address reports policy immutable |
| Sui | `0x2::package::make_immutable(UpgradeCap)` in the same deploy run, right after `sui client publish`; the `UpgradeCap` object no longer exists |
| Solana | deploy with a temporary authority, run `initialize` (its `Initialize` accounts require the upgrade authority, `account.rs:16-26`; it takes no `network` argument, the network is a build-time constant), then `solana program set-upgrade-authority <id> --final`; `solana program show <id>` reports `Authority: none`; the `Config` PDA cannot be re-created afterwards (PDA `init` + no authority) |
| Cosmos | instantiate with `--no-admin` ("no proxy upgrade on any contract that holds value") |
| GRAM, Soroban | immutable as built |

- **Deploy-script gate.** `smartcontracts/scripts/deploy.sh` (aptos, sui) and `solana/scripts/deploy.sh` end with a
  check that fails the run (non-zero exit) if the deployed program is still upgradeable — Aptos registry policy ≠
  immutable, Sui `UpgradeCap` still present, Solana `Authority` ≠ none, Cosmos contract admin ≠ empty. Local test
  validators are not exempt (the gate is the same everywhere, so tests exercise it).
- **Existing dev deployments** that are still upgradeable (single key) are abandoned and redeployed immutable; node
  chain profiles and client chain data get the new package/program ids (dev funds only).
- **Node check.** The node reads upgradeability per chain and halts a chain whose program is upgradeable
  ([NODE-STO-0007](../node/store.md#NODE-STO-0007)).
- Why it matters: a held upgrade key lets one server-side key publish a `drain` entry over the stored
  `ExtendRef`/PDA seeds for every subject on that chain — the failure mode of hosted node and wallet services that
  SCaaS exists to remove.
- Tests: each deploy script run against its local network ends green only when the gate passes; a negative test
  (skip the freeze step) makes the gate fail; a Solana `initialize` after `--final` fails.

Status: EVM, Hedera, GRAM, Soroban **BUILT**; Aptos, Sui, Solana freeze steps, Cosmos `--no-admin` and the
deploy-script gate **SPECIFIED**.

## <a id="admin-powers-complete-list"></a>3. Admin powers (complete list)

"Your key, your funds" holds for every value-holding contract except the powers listed here. Features are fixed at
creation or deployment (disableable flags can only be cleared); roles are granted and revoked by the owner, a new holder or a wider grant only after `grantDelay`
([CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022), [governance](#governance)); all public on chain. None can touch a reserve or upgrade code. None can move, freeze or pause
a subject's balance, except the regulated flags (5–9) chosen at creation (freeze, forced transfer against a
recorded order, bounded pause, the receiver check) and `MODERATE` (bit 21, later); no kind of this release takes them. Minting is a supply power of a
token's own `MINTABLE` holders only, never a balance power; a hybrid's minted units are unbacked, and the disclosure says so
([CTR-GOV-0012](../decisions.md#ctr-gov-0012--hybrid-underlying-wrap-and-issuer-mint-on-one-token-the-reserve-can-run-out)).

| Contract | Holder | Powers | Rule |
|---|---|---|---|
| `OpenFactory` | `registrar` (immutable; an EOA by default — the deployer — and a multisig before mainnet) | `publishTokenEnv` / `publishDexEnv` (versioned, never changed), `deployTokenImplementation` / `deployDexImplementation` (the factory deploys each release on a named env, usable after `noticePeriod`), `deprecateToken` / `deprecateDex`, `setTokenKindEnabled`; the generic catalogue's `publishClassEnv`, `deployImplementation`, `deprecateRelease`, `setClassKindEnabled` ([CTR-TOK-0028](token-wrappers.md#CTR-TOK-0028)); `configureChain` once ([CTR-TOK-0029](token-wrappers.md#CTR-TOK-0029)); none over any token or instance | [token-wrappers](token-wrappers.md#factory) |
| Any token (EVM) | the `admin` (the former `owner`, CTR-GOV-0023), a UA id (`bytes32`; optional, 0 = none) | `grantRole` / `setGrant` for the bits of set flags, in two calls within `[eta, eta + grantDelay]` when they add a holder or widen a grant; `cancelGrant`; `revokeRole` at once; `disableFeature(bit)` one-way on a flag not locked at creation; on a wrapped kind with bit 31, `setMaxSupply` / `setMaxWrapSupply` after `grantDelay` (BUILT, build 3zb + 3zc, [CTR-GOV-0030](../decisions.md#CTR-GOV-0030)); two-step `transferAdmin`, not delayed; `renounceAdmin`, refused while a bit that is not locked has a live root; no power touches a reserve or upgrades code | [CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022), [CTR-GOV-0004](../decisions.md#ctr-gov-0004--two-call-grantdelay-and-holdercount) |
| Any token (EVM), holders of a bit | the holders of bit 1 `MINTABLE`, 3 `RATE_ADJUSTABLE` (a native id with code), 4 `WRAP_DISABLEABLE`, 30 `BURNER` (BUILT, build 3zb + 3zc), each whole or within a `Grant`; the regulated bits 5–7 and 10 when built (several holders allowed, may `renounceRole`) | the power of the bit only, each direct call with the token's chain word ([CTR-GOV-0028](../decisions.md#CTR-GOV-0028)'s Change, BUILT, build 3zb + 3zc) (mint to a public balance, on a hybrid under `maxSupply`; burn its own balance under `BURNER`, [CTR-GOV-0029](../decisions.md#CTR-GOV-0029); a bounded timelocked rate change; `disableWrap`; freeze / forced transfer against a recorded order / bounded pause, later); none touches a reserve or upgrades code | [CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022), [CTR-TOK-0006](token-wrappers.md#CTR-TOK-0006), [CTR-TOK-0007](token-wrappers.md#CTR-TOK-0007) |
| Any token (EVM), `rescue` | anyone (bit 17 `RESCUABLE`, always locked) | `rescue(asset)` sends what the token does not owe to `rescueTo`, an address fixed at creation (0 with the bit: the constant dev address, [CTR-GOV-0025](../decisions.md#CTR-GOV-0025); no bit: no rescue); a leg's balance never falls below its reserve, and no other leg's balance moves | [CTR-GOV-0006](../decisions.md#ctr-gov-0006--rescue-to-an-immutable-rescueto) |
| `SCaaSDex` | the `owner`, a UA id set at creation ([CTR-DEX-0024](dex.md#CTR-DEX-0024)), two-step transfer and renounce (a Safe, a multisig or a UA through the `GovernanceRouter` in production; the venue operator's multisig for a managed market); holders of bit 11 `LISTING` and bit 12 `FEE_ROUTING` | `LISTING`: `setMarket` (list or delist a pair), `setExchangeTarget` (list or delist an exchange target or executor), `setListedOnly` (DEX-wide listed-only mode for the exchange path); `FEE_ROUTING`: `setFeeSplit` (relayer share and treasury of the signed fee; never the amount); none touches funds; from build 3zb + 3zc (SPECIFIED) the four take the DEX's chain word and run in its governance module ([dex.md](dex.md#dex-governance-module)). `DexPuller.rescue(token)`: anyone, to its immutable `rescueTo` | [CTR-DEX-0003](dex.md#CTR-DEX-0003), [CTR-DEX-0023](dex.md#CTR-DEX-0023) |
| `GovernanceRouter` (one per chain and UA registry; BUILT on branch `governance`) | none: no owner, no state, holds nothing (a stray: anyone's `rescue` to the constant dev address, [CTR-GOV-0026](../decisions.md#CTR-GOV-0026)) | none of its own: it relays the closed table of typed owner and power ops a subject signed (`mtx<Op>`, `ua<Op>`, fee 0) and names that subject to the target only for the call; the target decides | [CTR-GOV-0015](../decisions.md#ctr-gov-0015--no-operator-delay-on-a-governance-holder), governance spec §3 |
| `NORMAL_ZETHER` / `WRAPPED_ZETHER` | the token `owner` and role holders per kind and flags ([CTR-TOK-0022](token-wrappers.md#CTR-TOK-0022)); the auditor key is immutable (built, P3: set once by `initialize`; the old `ZetherToken` is in `legacy/p3/`) | as the flags — nothing touches a reserve or a shielded balance | [CTR-ZTH-0009](zether.md#CTR-ZTH-0009) |
| `SealedBidTender`, `VestingGrant`, `Distribution`, `ExchangeOffer`, `UARegistry` | none | — | per file |
| `UARegistry`, `OpenFactory`, `GovernanceRouter`, `RelayFeeRouter`, `PqChat`, `rescue` | anyone | the whole balance of a stray asset to the constant dev address, nothing else | [CTR-GOV-0026](../decisions.md#CTR-GOV-0026) |
| Non-EVM tier-1 tokens: Soroban `scaas-token`, GRAM `ScaasJettonMaster`, CosmWasm CW20 | Soroban and GRAM `admin`, CW20 `minter` (optional) | `mint` / `Mint`, unlimited on that token (a supply power, not a balance power) | [soroban](../networks/soroban.md#contracts), [ton](../networks/ton.md#overview), [cosmos](../networks/cosmos.md#contracts) |
| Soroban `scaas-dex` | `admin` | `set_market` (per-pair fees ≤ 1 %, on/off) | [soroban](../networks/soroban.md#dex) |
| GRAM `ScaasDex` | admin | `SetMarket` (fees ≤ 1 %, on/off); `WithdrawFees` (fees only, never bounced or unclaimed value; no admin refund of bounced payouts) | [NET-TON-0019](../networks/ton.md#NET-TON-0019), [NET-TON-0003](../networks/ton.md#NET-TON-0003) |
| Cosmos DEX | admin | `SetMarket` only; the `Sweep` of the built version is removed (SPECIFIED) | [NET-COS-0004](../networks/cosmos.md#NET-COS-0004) |
| Sui | `meta::AdminCap` | `set_network` once, create `Dex`, `set_market` (fees, listing) | [sui](../networks/sui.md#objects) |
| Aptos | `Root.admin` (the code-object owner) | `create_dex`, `list_market`, `set_market` (fee, on/off), `admin_sweep` of an asset sent by mistake to Root, the Dex or a Market (refuses every Account and Mandate) | [aptos](../networks/aptos.md#dex) |
| Solana | `Config.admin` | `list_market`, `set_market` (fee, on/off); never a SmartKeyAccount or Mandate | [solana](../networks/solana.md#dex) |

## <a id="production-gates-unaudited"></a>4. Production gates (UNAUDITED)

<a id="unaudited"></a>

<a id="audit-labels"></a>Audit labels and rounds: [ARCH-POS-0014](../decisions.md#ARCH-POS-0014) (an AI audit, `AI-AUDITED` or `UNAUDITED`).
Every value-holding contract family needs its AI audit round before it holds real funds; the factory registrar moves to a
multisig before mainnet; real deployments are recorded in `deployments/<key>.json` ([NET-EVM-0013](../networks/evm.md#NET-EVM-0013)). The confidential-token families carry stronger gates, enforced in code:

| Gate | Rule | Status |
|---|---|---|
| Classical Zether chain gate | none by chain id (owner ruling 2026-10-31): open on every chain with the BLS12-381 precompiles `0x0b`–`0x10`; a chain without them fails the verifier deploy and `initialize` (`VerifierUnsupportedOnThisChain`); `OpenFactory.tokenKindEnabled` starts `false` for kinds 2–3 (`setTokenKindEnabled`, registrar; plan 5g-Z2), enabling is an admin act per chain; `createToken` of kinds 2–3 reverts when the kind is off, `createTokenUnregistered` always; never on Hedera ([CTR-ZTH-0052](zether.md#CTR-ZTH-0052)) | **BUILT** |
| Production curve for classical Zether | bn254 vs BLS12-381; BLS12-381 is more secure and **not** cheaper ([CTR-ZTH-0032](zether.md#CTR-ZTH-0032)) | open |
| Cryptographic audit | AI audit ([audit labels](#audit-labels)) of the Σ-Bulletproofs protocol, the transcript, the inner-product argument and the registry PoP **before** production funds | open |
| Gas before public chains | the bn254 transfer (3.33 M execution gas) exceeds the 2.5 M per-transfer kill criterion; optimization is required before a public chain | open |
| PQ Zether gate | no chain-id allowlist (owner ruling 2026-10-31): the constructor / `initialize` precompile self-test on any chain id; `OpenFactory.tokenKindEnabled` starts `false` for kinds 4–5; release gates: **G-LIC** (licences/patents) and audit ([CTR-PQZ-0001](pq-zero-knowledge.md#CTR-PQZ-0001)) | **SPECIFIED** |
| Clients | every Zether and PQ Zether contract carries **UNAUDITED** in its NatSpec; client chain/token screens show an UNAUDITED warning | **BUILT** (NatSpec) |

## <a id="build-ci-and-pins"></a>5. Build, CI and pins

<a id="build-pins"></a>

<a id="CTR-GEN-0001"></a>**CTR-GEN-0001** — Contracts have their own CI workflow (`.github/workflows/ci.yml`),
run on every PR/push that touches `smartcontracts/**` or `scaas-node/**`: (a) forge (Foundry from `.github/actions/foundry`: the release tarball at its sha256) with
`lib/` installed and checked by `scripts/vendor.sh` (group `core`, [ARCH-POS-0024](../decisions.md#ARCH-POS-0024); `scripts/evm_libs.sh`
wraps it) at pinned commits, each with the sha256 of its files and its git tree id — OpenZeppelin v5.7.0 (`cab19933`),
forge-std v1.17.0 (`f3dae6e6`), in `vendor/`, `lib/<name>` a link to each — because `lib/` is not committed
(`check` also verifies a local `lib/` before a deploying build; review W-N, 2026-10-19); both profiles; (b) cargo test + clippy `-D warnings` + the anvil end-to-end tests; (c) one job per on-chain
family, `contract-<family>` (`contract-evm`, `contract-soroban`, `contract-solana`, `contract-near`, `contract-algorand`,
`contract-aptos`, `contract-sui`, `contract-cosmos`, `contract-ton`), each running `smartcontracts/scripts/test.sh <family>`
with the local toolchain versions; `contract-evm` runs the whole forge suite at every PQZ parameter set (`at-set.sh`).

| Pin | Value |
|---|---|
| Solidity | `solc_version = "0.8.38"`, `evm_version = "amsterdam"`, `optimizer_runs = 200`, `via_ir = false` (the 13-parameter named function is decoded by hand instead, see [metatx.md](metatx.md#named-functions)) |
| OpenZeppelin, forge-std | releases v5.7.0 (`cab19933`), v1.17.0 (`f3dae6e6`), each with the sha256 of its files and its tree id, in `scripts/vendor.sh` (W-N, ARCH-POS-0024) |
| EVM profiles | every profile is `amsterdam` ([NET-EVM-0006](../networks/evm.md#NET-EVM-0006), owner 2026-10-21): `scaas-testnet` (the SCaaS testnet, [NET-EVM-0002](../networks/evm.md#NET-EVM-0002)), `zether`, `gnosis`, `celo`, `bsc`, `polygon`, `base`; test chains run anvil `--hardfork amsterdam --gas-limit 200000000 --code-size-limit 65536` (`scripts/e2e-zether.sh`: 131072, [CTR-GOV-0019](../decisions.md#ctr-gov-0019--build-first-on-the-scaas-testnet-at-a-higher-code-size-ceiling-reduce-later)) |
| Invariant runs | `[invariant] runs = 64, depth = 32, fail_on_revert = true` |
| Storage layout | `extra_output = ["storageLayout"]`; the v2 layout is pinned by `test_storageLayoutIsPinned` against committed JSON |
| Size | CI runs `scripts/size_gate.py` ([CTR-TOK-0024](token-wrappers.md#CTR-TOK-0024)): token implementations ≤ 20,480 B, other contracts ≤ 24,576 B (EIP-170), init code ≤ 49,152 B (EIP-3860); a contract in `size-baseline/` may not exceed its recorded size; above every limit and row the ceiling of [CTR-GOV-0019](../decisions.md#ctr-gov-0019--build-first-on-the-scaas-testnet-at-a-higher-code-size-ceiling-reduce-later), 131,072 B runtime and 262,144 B init, and the contracts above 65,536 B are a pinned list, `_above64KiB` (today `WrappedPqzToken`), an error when it differs in either direction |
| EIP-1153 | `TLOAD`/`TSTORE` is a prerequisite of every token (transient reentrancy guard); a chain without it cannot hold an eligible token |

<a id="deploy"></a>Deploy (EVM): `script/Deploy.s.sol` (forge script; env `PRIVATE_KEY` = deployer and default registrar,
`REGISTRAR` optional, `DEMO_SUPPLY`/`DEMO_HOLDER` optional) reads the genesis hash from the RPC and deploys, through
the CREATE2 deployer ([CTR-GEN-0006](#CTR-GEN-0006)), `SmartKeyAccountFactory`, `OpenFactory` with the token
implementations (each taking the factory address and `chain_uid`) registered as version 1 of their kinds, and
the `SCaaSDex` implementation (registered as DEX version 1; built, no clone) and `SCaaSDexV1(registrar)` (its constructor takes the admin, here the registrar; unsalted domain); optionally a tier-1 demo token (**SPECIFIED**); with `DEPLOY_ZETHER=1` (any chain but Hedera), also the Zether stack (built, P3; [flags](../networks/evm.md#deployments)).

It writes
`deployments/<key>.json` ([NET-EVM-0013](../networks/evm.md#NET-EVM-0013)) to seed the node's chain configuration and client chain data. Production: every contract
owner/admin is a Safe from the first block, and deployer keys come from a hardware wallet or KMS. **Transitional
(BUILT, P1e):** every contract is deployed by `new X{salt: DEPLOY_SALT}` through forge's deterministic deployer (default
salt `keccak256("scaas.deploy.v1")`; a re-run on the same chain collides, so a new version needs a new salt), the script
stops without the deployer and checks `chainUid()` of the token factory, of the `NORMAL` implementation and of the `SCaaSDex` implementation against `chain_uid` (the v1 contracts have no
`chainUid()`; controller ruling, pending the owner). The script reads the RPC's block 0 hash (at any head by
rolling to block 1), refuses a zero block 0 before deriving, and derives the word from that hash and the chain id; `CHAIN_UID`,
when set, must equal the derived word, else the script stops; unset it defaults to that word (BUILT 2026-12-02,
[CTR-GEN-0005](#CTR-GEN-0005)).

The script creates `deployments/` itself. It deploys `OpenFactory` with `NormalToken` as version 1 of `NORMAL` (`WrappedToken` is over
EIP-170 and waits for the size work) and, for the node until P5, the v1 line: `OpenFactoryV1` with `MetaToken` (version 1
of `META`, when the registrar is the deployer), `MetaTxDex` and `SCaaSDexV1`, plus `SmartKeyAccountFactory`. The JSON gains
`token_factory`, `implementation_normal`, `dex_implementation` (the `SCaaSDex` implementation) and `chain_uid`. `forge script … --broadcast` needs `--sender <deployer address>`; `DEPLOY_SALT` is optional.

<a id="CTR-GEN-0006"></a>**CTR-GEN-0006** — **Every SCaaS EVM contract is deployed through a deterministic CREATE2
deployer with a fixed salt** (owner): implementations, factories, registries and the DEX, instead of `new` (CREATE,
address = f(deployer, nonce)). A contract whose constructor takes `chain_uid` (implementations, factories,
`SmartKeyAccountFactory`, `SCaaSDex`, the registries) gets a **different address on each chain**, because its init
code differs; so does every clone, whose CREATE2 address depends on the implementation and the factory, and so does a
user's `SmartKeyAccount` (the node and app predict it per chain). A contract with no chain-specific constructor
argument gets the **same address on every chain**. Safety never rests on the address: the salt is in every digest
([CTR-GEN-0005](#CTR-GEN-0005)).

**Transitional (BUILT, P1e).** Linked libraries (`GovernanceLib`, `HederaLib`, `WrappedLib`) are still placed by forge from
the sender's nonce, not by CREATE2 (controller ruling, pending the owner), so their addresses differ per deployer.

<a id="CTR-GEN-0003"></a>**CTR-GEN-0003** — On-chain code lives in its own tree at the repository root, one directory
per network family, each with its native layout and tool; `smartcontracts/scripts/` is the one place to build,
test, deploy and run a devnet:

```text
smartcontracts/
├── evm/          Foundry (forge): src/ test/ script/; real EVM chains = FOUNDRY_PROFILE
│                 (scaas-testnet, gnosis, celo); Hedera lives here too (src|test|script/hedera)
├── move/aptos/   Aptos Move package `scaas`
├── move/sui/     Sui Move package `scaas`
├── soroban/      Stellar Soroban cargo workspace (contracts/*)
├── cosmos/       CosmWasm cargo workspace
├── ton/          Tolk + jest
├── solana/       cargo workspace (programs/*), LiteSVM tests
└── scripts/      build.sh, test.sh, deploy.sh, devnet.sh
```

Shared cross-implementation vectors live in `evm/test/vectors/` (contracts, node, clients) and per family.

## 6. Issuer choices are not protocol decisions

<a id="CTR-GEN-0004"></a>**CTR-GEN-0004** — SCaaS deploys a protocol (an open factory), not tokens. Choices that belong to
whoever creates a token are not made by the protocol: the curve of a confidential token (chosen by its security
horizon), the ring size of a verifier (ring 2 reveals identities by design), whether a loyalty balance needs to be
confidential, which chain and archetype a loyalty programme uses, whether a confidential token has an auditor key
(optional per token), and any compliance profile (a property of the client system that chooses which tokens it
interacts with, not of the contract). The protocol provides the switches; the creator sets them and carries them.

## 7. Availability

Per-family availability of every contract area is one matrix in
[networks/README.md](../networks/README.md#availability) ([NET-ALL-0017](../networks/README.md#NET-ALL-0017),
[NET-ALL-0018](../networks/README.md#NET-ALL-0018), [NET-ALL-0019](../networks/README.md#NET-ALL-0019)). In short: v2 token
tiers, payee fee, the tender and the asset suite are EVM first (Hedera's code included; Hedera is tier 3, [NET-EVM-0020](../networks/evm.md#NET-EVM-0020)); classical Zether is EVM only (dev
chains); PQ Zether is the private EVM chain only; the meta-transaction model itself exists natively on every family.

## <a id="governance"></a>8. Governance

Status: **BUILT on branch `governance`, EVM** (`GovernanceBase` on the six token kinds and `SCaaSDex`, the `Grant` record,
the two-call delay, hybrid underlying, rescue, identity by UA, the `GovernanceRouter`, the node rows and the clients' vectors; plan tasks T1–T16), **UNAUDITED**. **SPECIFIED:** the regulated implementations (bits 5–10, 21; CTR-GOV-0017, -0018), `_delayedRelaxBits()` (CTR-GOV-0009). **PLANNED:** every other family (CTR-GOV-0007, Part D7 first for Soroban). The rules are the register's [CTR-GOV-0001](../decisions.md#ctr-gov-0001--governancebase-on-every-token-kind-and-the-dex) to
[CTR-GOV-0019](../decisions.md#ctr-gov-0019--build-first-on-the-scaas-testnet-at-a-higher-code-size-ceiling-reduce-later); the
design, field by field, is `superpowers/specs/2026-11-02-governance.md` with its
[UA identity Change](../superpowers/specs/2026-11-04-governance-ua-identity.md).

A bit says whether a right exists on a contract; a holder entry says who has it; an optional `Grant` says within what
(amounts, a budget, a window, an expiry, a use count, one level of delegation); the owner changes holders and grants, a
new holder or a wider grant only after `grantDelay` (fixed at creation, ≤ 30 days); a lock makes a bit permanent, and
features only lose bits. Bits 0–127 mean the same on every SCaaS contract (`GovernanceBits`, and
`smartcontracts/vectors/governance/governance_bits.json` for wallets: name, type and disclosure sentence per bit); bits
128–255 belong to the application, named by `bitLabel(bit)`; no band is refused, a contract's `_validBits()` is the only
check ([CTR-GOV-0010](../decisions.md#ctr-gov-0010--bit-bands-0-127-one-meaning-128-255-per-application-none-refused)).
**Every identity is a UA id (`bytes32`)**, the same on every family: a native account is its padded address, a derived
UA (PQ key, `msig`, …) its registered id. Payout destinations (`rescueTo`, the DEX `treasury`) stay addresses. A plain
transfer reads no governance slot (CTR-GOV-0011, pinned on every kind).

| Piece | What it is |
|---|---|
| `GovernanceBase` | abstract, inherited by every governed contract: the `IGovernance` ABI as one-line wrappers, the masks per kind (`_validBits`, `_roleBits`, `_contractOnlyBits`, `_scalarBits`, `_scopeBits`), `_govSubject()`, the immutable `GOV_ROUTER`; `use(bit, holder, scalar)` (`GovernanceUse`) guards every power |
| `GovernanceLib` | external library, DELEGATECALL, one body: `init`, `grantRole`, `setGrant`, `cancelGrant`, `revokeRole`, `renounceRole`, `disableFeature`, the ownership entries, `useLimited`, rescue; storage `erc7201:scaas.governance` |
| `GovernanceRouter` | one per chain and UA registry, CREATE2 (the PQZ e2e stack's own registry has its own), no owner, no state, holds nothing: its ops are typed `mtx<Op>` entries (since the ua/mtx merge one per operation, signed by any registered UA kind or a native signer), fee mode `NONE`, relayable at fee 0; no generic path (`mtxSelectors()` empty); among them the pool tokens' exclusions `mtxPqzPoolExclude` and `mtxZetherPoolExclude` (BUILT on the router, UNAUDITED; the tokens' `poolExclude` they forward to is SPECIFIED; [CTR-GOV-0034](../decisions.md#CTR-GOV-0034)) |
| `UARegistry` | verifies a UA's authorization for the router (`requireAuthorized`, `PURPOSE_METATX`): a PQ key, an `msig` up to its accepted threshold, every registered kind |

```mermaid
flowchart LR
    N["native account<br/>(EOA, Safe, SmartKeyAccount)"] -->|"1a. direct call:<br/>grantRole, mint, setMarket, …"| T
    S["UA subject<br/>(PQ key, msig, …)"] -->|"1b. signs ua&lt;Op&gt; / mtx&lt;Op&gt;"| RL["relayer<br/>(scaas-node, token fee 0)"]
    RL -->|"2. ua&lt;Op&gt;(envelope, target, params, sig)"| GR["GovernanceRouter<br/>one per chain and UA registry"]
    GR -->|"3. requireAuthorized(subject, digest, auth)"| UAR["UARegistry"]
    GR -->|"4. target.&lt;op&gt;(params)<br/>transient (subject, target)"| T["governed contract<br/>GovernanceBase: token kind, SCaaSDex"]
    T -->|"5. _govSubject(): msg.sender == GOV_ROUTER<br/>→ router.subject()"| GR
    T -->|"6. use(bit, subject, scalar)<br/>DELEGATECALL"| GL["GovernanceLib<br/>scaas.governance"]
```

A native caller is its own subject (`_govSubject()` is its padded address, arithmetic only). A call from `GOV_ROUTER`
takes the subject the router authenticated, and only while that call is live (0 otherwise, refused). No signature is
verified in the governed contract, and no governance operation is on a governed contract's `mtx*` or `ua*` allow-list
(the relay rule; `test/vectors/selector_audit/` classifies every non-view entry). Who controls a power changes only
by the governed contract's own rule: the admin grants or revokes, and the admin role moves by `transferAdmin` and
`acceptAdmin`, both signed by the UA through the router when it is no native account. The node relays the router's
rows as contract kind `gov_router`, config `governance_routers` ([NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)).
