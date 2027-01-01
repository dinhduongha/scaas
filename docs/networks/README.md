# Networks — the common model for every family

SCaaS runs the same three on-chain roles on eight families: a **token** with `pay` and a contract-level meta
operation, a **mandate** (delegated, capped payments), and a **DEX** settlement contract — plus a multi-key subject
account where the chain needs one. This page states what every family shares; each family page
([EVM](evm.md), [Hedera](hedera.md), [Cosmos](cosmos.md), [Soroban](soroban.md), [Sui](sui.md), [Aptos](aptos.md),
[Solana](solana.md), [GRAM](ton.md)) states only what differs.

Status tags: **BUILT** (in code, tested), **SPECIFIED** (normative, code pending), **PLANNED** (direction, not yet
specified in detail).

**Contents**

1. [Families and chains](#families-and-chains)
2. [Principles](#2-principles)
3. [Common on-chain model](#3-common-on-chain-model)
4. [Signing domains](#4-signing-domains)
5. [Passkeys (WebAuthn P-256)](#5-passkeys-webauthn-p-256)
6. [Universal Account on non-EVM families](#6-universal-account-on-non-evm-families)
7. [Key lifecycle per family](#7-key-lifecycle-per-family)
8. [Head-of-line per adapter](#8-head-of-line-per-adapter)
9. [Finality per family](#9-finality-per-family)
10. [Design lessons](#10-design-lessons)
11. [DEX per family](#dex-per-family)
12. [Availability of component features](#12-availability-of-component-features)

## <a id="families-and-chains"></a>1. Families and chains

The family taxonomy is an owner decision. **EVM** ([§1.1](#families-evm)): every chain with an Ethereum-compatible EVM, by chain
profile; Hedera is an EVM chain with its own page. **Non-EVM** ([§1.2](#families-non-evm)): Cosmos (CosmWasm), Soroban (Stellar
and Pi Network), Move (Sui and Aptos), GRAM (formerly TON), Solana, NEAR (owner 2026-10-17; built on branch `near-algorand`,
[near.md](near.md)), Algorand (owner 2026-10-17; built on the same branch, [algorand.md](algorand.md)). Specified, no code yet:
the Internet Computer (ICP; owner 2026-12-03: the UA base and the token family first, [icp.md](icp.md)). Planned: TRON (TVM) as its own
non-EVM family (owner 2026-12-05): it runs Solidity on the TVM, which is not the EVM. New, owner 2026-12-05, not surveyed: Monad and Sei (EVM). Every family aims at Zether, the PQ kinds, PQZ and both anonymity pools ([ARCH-POS-0040](../decisions/ARCH-POS-0040.md)); a survey per family decides what
fits (owner 2026-12-05).

Pay-meta ([CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)) and the relay fee ([CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027)) are built on the EVM, Hedera, Soroban, Solana, Cosmos, Sui, Aptos and GRAM families (see each family's "Pay-meta and relay fee" section). NEAR carries the same two rules from its first build (wrappers and an escrow router, [near.md](near.md#paymeta-relayfee)); so does Algorand (one atomic group with an executor LogicSig, [algorand.md](algorand.md#paymeta-relayfee)). Work item owner 2026-10-27, spec approved 2026-10-28, branch `near-algorand`.

<p align="center"><img src="../assets/chain-families.svg" width="860" alt="Chain families in two groups, as in networks/README.md section 1. EVM, by tier (NET-EVM-0020; public chain profiles seeded draft). Tier 1, supports Glamsterdam: the SCaaS testnet 22779 (built, first target), Sepolia 11155111 and Hoodi 560048 (Glamsterdam since 2026-12-15, owner 2026-12-16). Tier 2, deploys once the chain raises its code size: Ethereum 1, BNB Smart Chain 56, Polygon PoS 137, Avalanche C-Chain 43114, Linea 59144 and Linea Sepolia 59141, Moonbeam 1284 and Moonbase Alpha 1287, and Base Sepolia 84532. Tier 3, not yet eligible: Fuji 43113, Amoy 80002, BSC testnet 97, Polkadot Hub's EVM side 420420419 and Paseo 420420417, Base 8453, Celo 42220 and Celo Sepolia, OP Mainnet 10 and OP Sepolia, Arbitrum One 42161 and Arbitrum Sepolia, Gnosis 100 and Chiado, opBNB 204 and its testnet; and Hedera 295 to 298, drawn apart: not a deployment target while HSCS lacks EIP-2537 (owner 2026-12-05), code built behind IS_HEDERA, nothing deployed. Anvil 31337: built, dev only, no tier. Not yet in a tier: Monad and Sei, planned and not surveyed; Sei's CosmWasm side is linked to the Cosmos family. Non-EVM, one card per family: Soroban (Stellar, Pi Network; not on the mesh), Move (Aptos, Sui), Solana and Cosmos (CosmWasm) built; GRAM (former TON) built but blocked except the ERP pull path; NEAR and Algorand built on branch near-algorand; ICP specified; TRON (TVM) and Polkadot's Substrate side (DOT balance read only) planned. A legend gives the status marks and the three tiers."></p>

What each chain supports today, one row per chain (contract, node relay and index, `ua-rs` signing, `scaas-rpc` read and write,
SDK, self-relay, native account), against the owner's done rule of 2026-11-21: [chain-support.md](chain-support.md).

<a id="pq-state"></a>**Post-quantum and confidential state.** The tables of §1.1 and §1.2 end with four short columns, a summary
of [chain-support.md §3.2](chain-support.md#pq-confidential), which holds the full matrix (ML-DSA, FN-DSA and SLH-DSA apart,
classical Zether too) and names the evidence of each cell. **PQ signatures**: the UA kinds ML-DSA (`mldsa44`, `mldsa65`,
`mldsa87`), FN-DSA (`fndsa512`, `fndsa1024`) and SLH-DSA (`slhdsa128s`), verified by the chain. **PQZ**: the PQ confidential
token and its verification mode. **PQZ pool**, **Zether pool**: the two anonymity pools; the Zether pool is classical and
needs EIP-2537 ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md)). Marks: `B` built (code and tests in the tree); `B‡` built,
not deployed there (the deploy waits for the chain); `fits` the chain's limits hold it, by a probe sample or a calculation;
`disabled` by the owner; `P` planned in the named task or round; `M` missing, for the family's own round; `record` the key
is stored and not verified; `est.` estimated in a note, nothing ran on the chain; `n/m` not measured; `n/s` not surveyed. No
cell means "no such kind": where a kind or a pool is not built it is only estimated or not yet surveyed
([ARCH-POS-0040](../decisions/ARCH-POS-0040.md)).

The signature and key schemes of the UA kinds, by scheme, beside Sui's signature flags, Cellframe's DAP SDK and the native
schemes of the other families: [key-schemes.md](key-schemes.md).

Lane keys come from one 24-word BIP-39 mnemonic or a raw private key per lane (Pi Network overrides the SLIP-44
`coin_type`)
([NODE-LANE-0008](../node/submit-lanes.md#NODE-LANE-0008)); `scaas-node addresses` prints every lane address to fund.
Soroban is not on the mesh: its replay protection is the host's per-entry auth nonce, so peers have no readable
per-subject sequential nonce ([NODE-MESH-0007](../node/mesh.md#NODE-MESH-0007); owner: job API only).

### <a id="families-evm"></a>1.1 EVM

Every EVM chain runs the same contracts, the same way: a contract-level EIP-712 meta operation (`ERC20MetaTx`); the subject
signs with ECDSA secp256k1 (EOA) or through ERC-1271 (`SmartKeyAccount`: P-256 WebAuthn, secp256k1); the relayer lane key is
secp256k1 `m/44'/60'/0'/0/i`; mesh v1 yes. Contracts, relay and index are BUILT for every chain profile
([chain-support.md](chain-support.md)). Exceptions are named in the Notes. **Tier** per [NET-EVM-0020](evm.md#NET-EVM-0020): **tier 1**
supports Glamsterdam and deploys today; tier 2 deploys once the chain raises its code size; *tier 3* is not yet eligible. A chain
profile is seeded `draft` and becomes `enabled` after the probes of [NET-EVM-0019](evm.md#NET-EVM-0019)
(`smartcontracts/evm/src/chains/<key>/`). The four short columns at the end of the table summarise
[chain-support.md §3.2.1](chain-support.md#pq-confidential-evm).

| Chain | Chain id(s) | Tier | Chain profile | PQ signatures | PQZ | PQZ pool | Zether pool | Notes |
|---|---|---|---|---|---|---|---|---|
| **SCaaS testnet** | 22779 | **1** | BUILT, first target | `B`, all | `B`: `PRECOMPILE`, `OFFCHAIN` | `B` | `B` | private reference chain; Amsterdam from block 1 |
| Anvil | 31337 (also 1337) | — (test tool) | BUILT, dev only | — | — | — | — | |
| `scaas-testnet-pre`; `scaas-testnet-noprecompile` | 22780; 22781 | — (local test chains) | SPECIFIED ([NET-EVM-0022](evm.md#NET-EVM-0022)) | precompile; software path | `PRECOMPILE`, `OFFCHAIN`; `OFFCHAIN` | on both, by the PQZ mode | on both | long-lived, data kept between runs; agents may reset them |
| Ethereum mainnet; **Sepolia**; **Hoodi** | 1; 11155111; 560048 | 2; **1**; **1** | `draft` | `B‡` fits, all | `B‡` `OFFCHAIN` | `B‡` | `B‡` | Hoodi: tier 1 (Glamsterdam since 2026-12-15, owner 2026-12-16); Holesky unreachable |
| BNB Smart Chain; *testnet* | 56; 97 | 2; *3* | `draft` | `B‡` n/m | `B‡` n/m | `B‡` n/m | `B‡` n/m | testnet not measured |
| Polygon PoS; *Amoy* | 137; 80002 | 2; *3* | `draft` | `B‡` n/m | `B‡` n/m | `B‡` n/m | `B‡` n/m | 32,768-B contracts; Amoy not measured |
| Avalanche C-Chain; *Fuji* | 43114; 43113 | 2; *3* | `draft` | `B‡` fits, all; Fuji: ML-DSA disabled | `B‡` `OFFCHAIN`; Fuji: disabled | `B‡`; Fuji: disabled | disabled | Fuji: its block gas limit is below those kinds (owner 2026-11-22) |
| Linea; Linea Sepolia | 59144; 59141 | 2 | `draft` | `B‡` fits, all | `B‡` `OFFCHAIN` | `B‡` | `B‡` | |
| Moonbeam; Moonbase Alpha | 1284; 1287 | 2 | `draft` | `B‡` fits, all | `B‡` `OFFCHAIN` | `B‡` | `B‡` | Polkadot parachain; pinned reads not trusted ([NET-EVM-0017](evm.md#NET-EVM-0017)) |
| *Polkadot Hub* (EVM side); *Paseo* | 420420419; 420420417 | *3* | `draft` | `P` CA-T13 | `P` CA-T14 | `P` CA-T14 | disabled | REVM's hard 24,576-B runtime cap; relay PLANNED (CA-T14); Substrate side in [§1.2](#families-non-evm) |
| *Base*; Base Sepolia | 8453; 84532 | *3*; 2 | `draft` | Base: ML-DSA disabled, FN-DSA and SLH-DSA `B‡` fits; Base Sepolia: `B‡` fits, all | Base: disabled; Base Sepolia: `B‡` `OFFCHAIN` | Base: disabled; Base Sepolia: `B‡` | `B‡` | Base mainnet: its block gas limit is below those kinds (owner 2026-11-22) |
| *Celo*; *Celo Sepolia* | 42220; 11142220 | *3* | `draft` | ML-DSA disabled; FN-DSA, SLH-DSA `B‡` fits | disabled | disabled | `B‡` | the chain's gas limit is below those kinds (owner 2026-11-22) |
| *OP Mainnet*; *OP Sepolia* | 10; 11155420 | *3* | `draft` | ML-DSA disabled; FN-DSA, SLH-DSA `B‡` fits | disabled | disabled | `B‡` | the chain's gas limit is below those kinds (owner 2026-11-22) |
| *Arbitrum One*; *Arbitrum Sepolia* | 42161; 421614 | *3* | `draft` | ML-DSA disabled; FN-DSA, SLH-DSA `B‡` fits | disabled | disabled | `B‡` | the chain's gas limit is below those kinds (owner 2026-11-22) |
| *Gnosis*; *Chiado* | 100; 10200 | *3* | `draft` | `B‡` n/m | `B‡` n/m | `B‡` n/m | `B‡` | block gas limit not measured |
| *opBNB*; *opBNB testnet* | 204; 5611 | *3* | none | n/m | n/m | n/m | n/m | not measured |
| *Hedera* | 295 / 296 / 297 / 298 | *3* | code BUILT behind `IS_HEDERA`; nothing deployed | ML-DSA `M` (numbers pending, ARCH-POS-0018); FN-DSA, SLH-DSA `B‡` fits | `M` (refused in both modes) | `M` | disabled | own page, [hedera.md](hedera.md); not a deployment target while HSCS lacks EIP-2537 (owner 2026-12-05, NET-EVM-0006's Change); the same Solidity on HSCS through a JSON-RPC relay; ECDSA (EVM alias) or ED25519 through HIP-632 `isAuthorizedRaw`; lane key secp256k1 `m/44'/3030'/0'/0/i`; mesh family `hedera` |
| Monad | to survey | not classified | PLANNED, not surveyed | n/s | n/s | n/s | n/s | EVM-compatible L1 (owner 2026-12-05) |
| Sei | to survey | not classified | PLANNED, not surveyed | n/s | n/s | n/s | n/s | runs an EVM and CosmWasm side by side (owner 2026-12-05); see Cosmos in [§1.2](#families-non-evm) |

### <a id="families-non-evm"></a>1.2 Non-EVM

The four short columns at the end of the table summarise [chain-support.md §3.2.2](chain-support.md#pq-confidential-non-evm).

| Family | Chains | Meta-tx mechanism | Subject signature | Relayer lane key | Mesh v1 | Status | PQ signatures | PQZ | PQZ pool | Zether pool |
|---|---|---|---|---|---|---|---|---|---|---|
| Cosmos | CosmWasm chains (`cosmos:<chain-id>`); Sei's CosmWasm side: see Sei in [§1.1](#families-evm) | contract-level `Relay{payload, auth}` | ADR-036 secp256k1 (Keplr/Leap `signArbitrary`) / WebAuthn P-256 | secp256k1 `m/44'/118'/0'/0/i` | yes | BUILT | `M`; est. | `M`; est. | `M`; n/s | `M`; n/s |
| Soroban | Stellar (`pubnet`, `testnet`, `standalone`), Pi Network (`pi-mainnet`, `pi-testnet`) | native Soroban authorization (`SorobanAddressCredentials`, nonce + ledger expiry) | ed25519 (Freighter `signAuthEntry`) / custom account `__check_auth` with `secp256r1_verify` | ed25519 `m/44'/148'/i'`; Pi `m/44'/314159'/i'` | **no** | BUILT | ML-DSA `B` (host functions); FN-DSA (`fndsa512`), SLH-DSA `record` | `M`; verify measured: no fit; key `record`; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| Move — Aptos | 1 / 2 / 4 | contract-level, one `Account` object per owner, lanes inside | ed25519 (Wallet Standard `signMessage`) / WebAuthn P-256 (pure-Move verifier) | ed25519 `m/44'/637'/i'/0'/0'` | yes | BUILT | `M`; SLH-DSA est., the rest n/m | `M`; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| Move — Sui | mainnet / testnet / devnet / localnet | contract-level, shared `Account<T>` per subject, lanes inside | ed25519 / secp256k1 / secp256r1 / passkey (`signPersonalMessage`) | ed25519 `m/44'/784'/i'/0'/0'` | yes | BUILT | `M`; est. (ML-DSA, FN-DSA: no fit) | `M`; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| GRAM | -239 / -3 | custom jetton wallet verifies `SignedOp` | TON Connect `signData` (cell) / passkey | ed25519 `m/44'/607'/i'` (W5R1 lane wallets) | yes (`pay`) | BUILT; **blocked** for every path except the transitional ERP pull path until its node computes the op's digest ([NET-TON-0014](ton.md#NET-TON-0014)) | `M`; n/m | `M`; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| Solana | `solana:<genesis hash>` | program-level, `SmartKeyAccount` PDA + `LanePda` | raw ed25519 / off-chain message / passkey, verified through the precompile instruction | ed25519 `m/44'/501'/i'/0'` | yes (`pay`) | BUILT | `M`; FN-DSA est., the rest n/m | `M`; est. no fit on chain; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| NEAR | `near:<genesis hash, base58>` (near-sandbox built; testnet / mainnet not deployed) | contract-level `MetaOp` v1 in Borsh, verified by the NEP-141 token against SCaaS key records ([near.md](near.md)) | ed25519 (NEP-413 `signMessage`) / secp256k1 / WebAuthn P-256 (in wasm) / msig; never a NEAR access key; a mandate's delegate is a `Holder` | ed25519 `m/44'/397'/0'/0'/i'` (implicit account) | no (job API only) | BUILT (branch `near-algorand`) | `P` `ua-near`; ML-DSA-65 host fn, the rest n/m | `M`; est. no fit on chain; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| Algorand | `algorand:<genesis hash, base64>` (localnet built; testnet / mainnet not deployed) | app-level `MetaOp` v1 in ARC-4, ARC-200 token in boxes, one shared `account` app ([algorand.md](algorand.md)) | ed25519 (`"MX"` sign-bytes, current authority) / secp256k1 / WebAuthn P-256 / msig | ed25519 `m/44'/283'/0'/0'/i'` | no (job API only) | BUILT (branch `near-algorand`) | `P` `ua-algorand`; ML-DSA opcode, FN-DSA est., SLH-DSA n/m | `M`; est. no fit on chain; `OFFCHAIN` est. | `M`; n/s | `M`; n/s |
| ICP | `icp-mainnet`, `icp-local` (PocketIC); ICP has no public test network | contract-level `MetaTransfer` in a fixed layout, verified by the token canister through the `ua_registry` canister ([icp.md](icp.md)) | every derived UA kind, verified in wasm; a native principal only as the caller of a direct entry | ed25519 `m/44'/223'/0'/0'/i'` (a principal; it pays cycles credit, no coin) | no (job API only) | SPECIFIED; nothing built ([NET-ICP-0001](icp.md#NET-ICP-0001)) | `P` `ua-icp`; n/m | `M`; est. fits | `M`; n/s | `M`; n/s |
| TRON (TVM) | TRON mainnet / Nile / Shasta | the EVM Solidity contracts on TRON's TVM, which is not the EVM: TIP-712 typed data, energy / bandwidth fees, base58 addresses, TRC-20; one VM, no separate EVM side (owner 2026-12-05) | ECDSA secp256k1 | secp256k1 `m/44'/195'/0'/0/i` | — | PLANNED | n/s | n/s | n/s | n/s |
| Polkadot (Substrate side) | Polkadot Hub's Substrate side; Paseo | none: the native account only, no SCaaS contract (Hub's EVM side, [§1.1](#families-evm), maps onto these accounts) | sr25519 | — | — | native DOT balance read BUILT; Substrate sends deferred to after the freeze (owner 2026-11-22; chain-support row 14) | n/a | n/a | n/a | n/a |

## 2. Principles

<a id="principles"></a>

1. **The client signs, the relayer pays.** No server ever holds a key to sign for a subject. The only exception is
   an explicitly delegated, capped custodial or mandate wallet with four-eyes control
   ([CTR-ACC-0006](../contracts/mandates.md#CTR-ACC-0006)).
2. <a id="r30-path"></a><a id="NET-ALL-0002"></a>**NET-ALL-0002** — **Contract-level meta-transactions are the default
   path on every network; the subject's account sequence is never an ordering lock.** An account sequence (Stellar
   sequence, Cosmos account sequence, GRAM wallet seqno, the Hedera account transaction path) queues *every*
   operation of a subject on *every* contract, so one stuck transaction locks the subject everywhere — a severe
   failure mode of blockchains. On every network the subject only **signs** a domain-separated payload (network +
   contract + lane + nonce + expiry + operation hash); **each contract keeps its own lane/nonce space** (on EVM a
   payment takes any lane of its payer since pay-meta-tax O3, `payLane(entryRef)` at nonce 0 a client convention; the other
   families derive the lane from the payment reference, nonce 0, until their rounds: [CTR-MTX-0003](../contracts/metatx.md#CTR-MTX-0003)); a relayer
   submits from **its own** account and pays native gas. Native sponsorship features (Sui sponsored transactions,
   Soroban fee-bump, Cosmos feegrant, GRAM W5) are used only so that a **relayer** pays, never so that the subject's
   sequence orders anything. A relayer runs many signing lanes (accounts derived from one mnemonic by account
   index), each with its own sequence; jobs spread across lanes; the fee sink is a fixed cold wallet and never a
   lane. SCaaS has no ERC-4337 dependency: the meta-transaction lives in the token contract. On EVM and Hedera
   `mtxExecute(UAMetaTransaction, UASig)` (on ids since the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030);
   `executeMetaTransaction` the EIP-1776 alias over the address struct) runs a self-call of one of the contract's **own**
   functions on that implementation's selector allowlist — never a call to another contract — and a token's transfers and
   payments are `UAMetaTransfer`s ([CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023), [NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)); the
   other families sign the same two kinds ([NET-ALL-0026](#NET-ALL-0026)); every entry point whose authority is a subject's
   signature is named `mtx…` in the family's case ([NET-ALL-0028](#NET-ALL-0028)).
3. **The relayer is not a new global lock**: every adapter's head-of-line behaviour is in
   [NET-ALL-0003](#NET-ALL-0003).
   Every relayer simulates on its own RPCs before signing: EVM and Hedera `eth_call`/`eth_estimateGas` (no vendor fork
   service such as Tenderly), Sui `sui_devInspectTransactionBlock`, Soroban and Solana `simulateTransaction`, Cosmos
   `tx/simulate`, Aptos `/v1/transactions/simulate`, GRAM get-method reads ([NET-TON-0017](ton.md#NET-TON-0017)).
4. **Owner invariants hold on every network:** no ordinary account is ever a spender (allowance and delegation go to
   contracts/programs only — [CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)), and on a SCaaS token only a
   contract may call `approve`, so an ordinary account never grants an allowance either (a trade order names its DEX,
   a contract, as the only place its funds may go; a wrap of a SCaaS underlying is signed, not approved), no replay, every signature
   expires, mandate limits per payment and per period, and the client keeps four-eyes control and a snapshot of its
   receiving wallets.
5. <a id="deploy-gate"></a>**Immutable at deploy.** Every program that holds subject value is immutable from the
   moment it is deployed ([CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002)); a fix is a new deployment plus a
   voluntary migration by the owners. Per family: Aptos `upgrade_policy = "immutable"`
   ([NET-APT-0020](aptos.md#NET-APT-0020)); Sui `0x2::package::make_immutable(UpgradeCap)` in the same deploy run
   ([NET-SUI-0015](sui.md#NET-SUI-0015)); Solana upgrade authority `None` after `initialize`
   ([NET-SOL-0020](solana.md#NET-SOL-0020)); Cosmos instantiated `--no-admin` ([NET-COS-0007](cosmos.md#NET-COS-0007)); GRAM
   code and Soroban contracts are immutable as built; EVM tokens are non-upgradeable clones. Every deploy script
   ends with a gate that **fails the run (non-zero exit) if the deployed program is still upgradeable** — Aptos
   registry policy ≠ immutable, Sui `UpgradeCap` still present, Solana `Authority` ≠ none, Cosmos contract admin ≠
   empty — and local test validators are not exempt, so tests exercise the gate; a negative test (skip the freeze
   step) makes it fail. The node re-checks at chain activation and at every start and holds an upgradeable chain
   `halted` ([NODE-STO-0007](../node/store.md#NODE-STO-0007)). Why: a held upgrade key lets one server-side key publish a
   `drain` entry over the stored `ExtendRef`/PDA seeds for every subject on that chain — the failure mode SCaaS
   exists to remove. Cost: no hotfix in place.

Principle 2 in a picture:

```mermaid
flowchart LR
    subgraph ACC["Account sequence as the ordering (not the SCaaS path)"]
        SQ["subject account sequence"] --> X1["op on contract 1, stuck"] --> Y1["op on contract 2, blocked behind it"]
    end
    subgraph LANE["Contract-level lanes (default on every network)"]
        SG["subject signs: network, contract, lane,<br/>nonce, expiry, operation hash"] --> C1["contract 1: own lane and nonce"]
        SG --> C2["contract 2: own lane and nonce"]
        C1 --> RL["relayer submits from its own account<br/>and pays native gas"]
        C2 --> RL
    end
```

## 3. Common on-chain model

<a id="model"></a>

Three pieces, as on EVM:

1. **Token.** Our contract holds the balances; `pay(from,to,amount,payRef)` emits
   `PaymentSettled{from,to,amount,payRef}`; the contract-level signed entries (`mtx_pay`, `mtx_transfer`, one `mtx_<name>` per gasless
   function, [NET-ALL-0027](#NET-ALL-0027)) check the subject's signature over the domain-separated payload, its lane/nonce, `validUntil` and the optional `relayer`
   binding. Where the chain has allowances, only a contract may be a spender.
2. **Mandate.** As the EVM `MandateWallet`: funds sit in the contract, a delegate signs, limits per payment and per
   period, a payee, an expiry, revocation, each `payRef` once. NEAR: the delegate is a `Holder` (`MandateTerms.delegate`, a NEAR
   account or a UA id; [NET-NEAR-0017](near.md#NET-NEAR-0017)). Algorand: the delegate is a holder (kind u8 + 32-byte id;
   [NET-ALG-0010](algorand.md#NET-ALG-0010)).
3. **DEX.** Two signed legs, fill-or-kill per pair, no allowance to an ordinary account — except GRAM, which uses an
   escrow (actor model, no cross-contract atomicity; [GRAM DEX](ton.md#dex)). EVM and Hedera (SPECIFIED): one taker
   against one or more makers per settlement; each SCaaS leg is a role-free `TradeOrder` verified by its own sell token,
   which moves the funds only into the DEX; no allowance at all ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)).

<a id="metacall"></a><a id="NET-ALL-0026"></a>**NET-ALL-0026** — **Two signed kinds on every non-EVM family, as on EVM:
`MetaCall` for any gasless function, `MetaTransfer` for transfers and payments** (owner 2026-10-08). Status:
**SPECIFIED**. Family encoding; every field mandatory:

```text
MetaCall     { domain "scaas.metacall.v1",     network, contract, function, args_hash, from, lane, nonce, valid_until, relayer }
MetaTransfer { domain "scaas.metatransfer.v1", network, contract, asset, from, to, amount, entry_ref, lane, nonce, valid_until, relayer }
```

- `function` = the entry's stable name: Move `module::function`, CosmWasm the `ExecuteMsg` variant, GRAM the internal
  opcode (`uint32`), Solana the 8-byte Anchor discriminator, Soroban the host's `function_name`. `args_hash` = the
  family hash (Aptos `sha3_256`, Sui `blake2b256`, CosmWasm and Solana `sha256`, GRAM the cell hash) of the canonical
  encoding of the entry's arguments other than the `MetaCall` and the auth.
- `MetaTransfer` is each family's own struct and carries the fields of the EVM `UAMetaTransfer`
  ([CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023)), its `from` the family's native account in its own form; a derived
  subject signs the family's UA form (the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030); no non-EVM
  code moved in that round). `entry_ref` 0 = a plain
  transfer, ≠ 0 = a payment (`PaymentSettled` with that reference); it keeps the typed fields wallets and the indexer
  read. Family-specific signed bounds stay in the family's `MetaTransfer` (GRAM: the forward-TON floor,
  [NET-TON-0014](ton.md#NET-TON-0014)).
- `network` = the chain identity of [NET-ALL-0022](#NET-ALL-0022).
- No token-fee field off EVM: the lane pays the gas fee, as for EVM contracts that are not tokens
  ([CTR-MTX-0022](../contracts/metatx.md#CTR-MTX-0022)); a family that ever charges a token fee adds it to `MetaTransfer`
  only ([INT-ERP-0006](../integration.md#INT-ERP-0006), [NODE-MESH-0005](../node/mesh.md#NODE-MESH-0005)).
- One lane space per contract for both kinds ([CTR-MTX-0003](../contracts/metatx.md#CTR-MTX-0003)). DEX orders keep their
  own signed structs, as EVM keeps `UATradeOrder` for a SCaaS token and `TradeOrder` for an outside one
  ([CTR-DEX-0013](../contracts/dex.md#CTR-DEX-0013)).

Soroban maps both kinds onto the host authorization preimage and has no struct of its own
([NET-SOR-0016](soroban.md#NET-SOR-0016)). On EVM and Hedera the two kinds *are* the EIP-712 `UAMetaTransaction` and
`UAMetaTransfer` ([Hedera mapping](hedera.md#payload)). Transitional (BUILT): the token's generic `relay(op, auth)` checks **`MetaOp` v1** in every
family — `domain = "scaas.metaop.v1"` ‖ network ‖ contract ‖ op (pay | trade | mandate_pay | revoke; GRAM also set_key)
‖ from ‖ to ‖ amount (u128) ‖ payRef (32) ‖ lane (32) ‖ nonce (u64) ‖ validUntil (u64, seconds) ‖ relayer ‖ extra
(H(op parameters); for `trade` the parameters travel verbatim next to it) — and key management and mandates use
structs of their own (`KeyOp`, `ForwardOp`, `MandateInit`, the Cosmos mandate JSON, GRAM `MandatePay`).

<a id="NET-ALL-0027"></a>**NET-ALL-0027** — **Verify generically, dispatch statically** (owner 2026-10-08). Status:
**SPECIFIED**. Move has no call by name and Solana declares every account up front, so the shared part is verification:
one library per family checks a `MetaCall` or `MetaTransfer` — domain, expiry, relayer binding, lane nonce, signature
(key, passkey, account) — and returns the authorised subject; each gasless function is a typed entry of its own
contract that calls the library with its own `function` and the hash of its own arguments. The allowlist is the set of
entries that call the verifier; a contract adds a gasless function by adding one entry.

| Family | Library | Generic entry | Typed path |
|---|---|---|---|
| Aptos | `scaas::metacall::verify(…, function, args_hash): address` (`public`) | `mtx_<name>(lane, from, args…, lane_id, nonce, valid_until, relayer, auth)` rebuilds the `MetaCall` from typed arguments | `mtx_transfer`, `mtx_pay`, `mtx_execute_transfer`, `mtx_batch_transfer` |
| Sui | `scaas::metacall::verify` (`public`) | as Aptos | `mtx_transfer<T>`, `mtx_pay<T>`, `mtx_execute_transfer<T>` |
| Soroban | none: the host verifies; `SmartKeyAccount.__check_auth` checks contexts ([NET-SOR-0004](soroban.md#NET-SOR-0004)) | the function itself, `from.require_auth_for_args(args)`, named `mtx_<name>` | SEP-41 `transfer` (standard name), `mtx_pay` |
| CosmWasm | `scaas-metacall` crate: `verify(deps, env, info, payload, auth) -> Addr` | `MtxExecute{payload, auth}`, `payload.msg` = the inner allowlisted message, matched in the contract's own `execute` with the verified `from` (never a self-message, which would carry the contract as sender) | `MtxTransfer`, `MtxPay`, `MtxExecuteTransfer` |
| GRAM | Tolk verifier functions (`MetaCallVerifier`; Tolk has no traits) | `MtxExecute{call, auth, body}`: `hash(body) == args_hash`, then the contract dispatches `body`'s opcode over its allowlist | `MtxTransfer`, `MtxPay`, `MtxExecuteTransfer` |
| Solana | `scaas-metacall` crate (instruction-sysvar signature check, lane PDA) | one instruction `mtx_<name>` per gasless function with its fixed accounts ([NET-SOL-0004](solana.md#NET-SOL-0004)); the library checks `function` = its own discriminator | `mtx_transfer`, `mtx_pay`, `mtx_execute_transfer` |
| ICP (SPECIFIED) | `smartcontracts/icp/common`: rebuilds the fixed layout, asks the registry's `authorize`, then checks expiry, relayer and lane nonce in the reply ([NET-ICP-0007](icp.md#NET-ICP-0007), [NET-ICP-0009](icp.md#NET-ICP-0009)) | one Candid entry `mtx_<name>` per function, named typed arguments | `mtx_transfer`, `mtx_pay` |

A third-party contract (the owner's family-tree example) on Aptos: `mtx_add_person(lane, from, parent, data, lane_id,
nonce, valid_until, relayer, auth)` calls `metacall::verify(…, b"family::add_person", sha3_256(bcs(parent, data)))` and
runs its body with the returned subject; the relayer lane pays gas. Every family has the same shape: one typed entry,
one call into the library.

<a id="NET-ALL-0028"></a>**NET-ALL-0028** — **Every entry point whose authority is a subject's signature is named `mtx` in
the family's case, and the typed path matches EVM** (owner 2026-10-08). `mtx_` snake case in Move, Soroban and Solana;
`Mtx` Pascal case for CosmWasm `ExecuteMsg` variants and GRAM messages ([CTR-MTX-0021](../contracts/metatx.md#CTR-MTX-0021)).
Parity with EVM ([CTR-MTX-0009](../contracts/metatx.md#CTR-MTX-0009), [CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023),
[CTR-MTX-0024](../contracts/metatx.md#CTR-MTX-0024)):

| EVM | Non-EVM | Rule |
|---|---|---|
| `mtxTransfer` | `mtx_transfer` / `MtxTransfer` (Soroban: SEP-41 `transfer`) | `UAMetaTransfer{entryRef: 0}` / `MetaTransfer{entry_ref: 0}` |
| `mtxPay(UAMetaTransfer, UASig, PayMeta)` | `mtx_pay` / `MtxPay` | EVM: `entryRef == metaPayId(meta)`, any lane of the payer (pay-meta-tax O3, [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)); non-EVM until its round: `entry_ref = payId`, lane derived on chain as `H("scaas.pay.lane" ‖ payId)`, `nonce = 0` |
| `mtxExecuteTransfer` | `mtx_execute_transfer` / `MtxExecuteTransfer` | the transfer struct on a client-chosen lane (Move: fields as typed arguments); not on Soroban (host nonces, no lanes) |
| `mtxBatchTransfer`, `mtxBatch` | multi-message transactions (Cosmos messages, Solana instructions, Sui PTB commands, GRAM messages from one lane); Aptos `mtx_batch_transfer` with parallel vectors | atomic per transaction |
| `mtxTransferWithFee`, `mtxPayWithPayeeFee` (`mtxExecuteWithFee` is in legacy, typed-signing) | none while non-EVM tokens charge no token fee | added with a token fee |

One rule (the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030); BUILT on EVM, SPECIFIED elsewhere):
per operation a contract has its direct entry and at most one contract-verified signed entry, which takes every subject the
chain's host cannot authorize for a call someone else submits (on EVM native and derived ids, one `mtx<Op>` over `UASig`; on
Soroban derived ids only, natives by host auth on the direct entry, [NET-SOR-0020](soroban.md#NET-SOR-0020)); on EVM a token also
keeps the EIP-1776 alias `executeMetaTransaction` beside `mtxExecute` (owner 2026-11-01). NEAR and Algorand state their
mechanism in their rounds. ICP (SPECIFIED, [NET-ICP-0007](icp.md#NET-ICP-0007), [NET-ICP-0008](icp.md#NET-ICP-0008)): derived ids only;
`mtx_transfer` with `entry_ref == 0` and `mtx_pay` with `entry_ref == metaPayId(meta)` (the v3 form, `PayMeta` last) on any
lane of the payer from the first build; no `mtx_execute_transfer` until the service pull.

Entry points whose authority is the native transaction signer (owner-native calls, guardian recovery, admin) and chain
standard interfaces (SEP-41, CW20 `Transfer`/`Send`) keep their names. Programs are immutable at deploy, so the renames
ship as new deployments ([CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002)).

<a id="NET-ALL-0029"></a>**NET-ALL-0029** — **Key management and mandate operations are `MetaCall` entries** (owner
2026-10-08). `KeyOp` (`"scaas.keyop.v1"`: Aptos, Sui, Solana), Sui `ForwardOp`, `MandateInit` and the signed mandate
close/revoke messages, the Cosmos mandate JSON (`"scaas.mandate.v1"`), GRAM `MandatePay` and op `set_key` are SCaaS
structs, not chain standards; each becomes a `MetaCall` entry of its contract — `mtx_add_key`, `mtx_remove_key`,
`mtx_set_guardian`, `mtx_cancel_recovery`, `mtx_mandate_open`, `mtx_mandate_pay`, `mtx_revoke`, … — on the contract's
lanes, with one vector set per family. Where the account's keys have no address of their own, the account signs as
itself, as `SmartKeyAccount` on EVM ([CTR-ACC-0010](../contracts/accounts.md#CTR-ACC-0010)). Native key rotation of the
chain account (Aptos `rotate_authentication_key`) is untouched. DEX `Order`/`Cancel`/min-nonce structs stay
([CTR-DEX-0013](../contracts/dex.md#CTR-DEX-0013)); the op byte `trade` disappears — where a DEX leg is signed to the token
(Cosmos, GRAM) it becomes the token's `MetaCall` entry `MtxTrade`, with the binding `relayer = to = the DEX` unchanged.

**Account-sequence lanes** (Cosmos, Stellar, GRAM): before each job the runner reads the lane's **committed**
sequence; the outer transaction carries a timebound / `valid_until` equal to the payload's expiry, so a transaction
that never lands expires together with the payload and the sequence never hangs.

<a id="lane-pruning"></a><a id="NET-ALL-0001"></a>**NET-ALL-0001** — **Families that prune executed lane state keep an
executed lane for at least the horizon H after the op's `validUntil`.** Pay-once ("at most once per request") holds
only if every signature on a pay lane has `validUntil ≤ t_first_issue + H` (`H = LANE_HORIZON = 30 d`,
[CTR-MTX-0004](../contracts/metatx.md#CTR-MTX-0004)) **and** every pruning family keeps the executed lane for ≥ H:
GRAM two `LANE_TTL` generations (`LANE_TTL` = 30 days), Aptos and Solana `PRUNE_DELAY_S`, Sui `LANE_HORIZON_S`
(30 d). The constants are pinned equal in tests (GRAM `LANE_TTL`, Aptos/Solana `PRUNE_DELAY_S`, node `LANE_TTL_S`,
client `LANE_HORIZON_S`); a node chain on a pruning family must have `max_valid_for_secs ≤ H` and refuses
`max_valid_for_secs > LANE_HORIZON` ([NODE-STO-0001](../node/store.md#NODE-STO-0001)); every signing client refuses an op beyond the horizon
([NET-APT-0024](aptos.md#NET-APT-0024), [NET-SOL-0025](solana.md#NET-SOL-0025)). Issuers that sign terms on a lane beyond H
get no pay-once guarantee. Both conditions hold in the code today (SPECIFIED: the constant-equality tests and the
node refusal).

<a id="service-pull-families"></a><a id="NET-ALL-0085"></a>**NET-ALL-0085** — **A service pull on every family: one rule, each
family's native form.** Status: **BUILT** on the EVM and Hedera for the token side, the reference service (test only) and the
node kind (group 3i, T77–T79); **SPECIFIED** or **PLANNED** elsewhere as the table says. The contract rule is
[CTR-MTX-0032](../contracts/metatx.md#CTR-MTX-0032). On every chain: the payer signs once; the authorization is bound to the
service as executor and to one operation, runs once, and expires; the service takes exactly the signed amount; and the payer
never pays for an operation that did not happen (on the asynchronous families an explicit refund).

| Family | Native form (the executor binding) | Today | Status |
|---|---|---|---|
| EVM | `mtxExecuteTransfer`, `relayer == msg.sender` | possible, atomic | token BUILT; rule BUILT as the reference service (test only) and the node kind |
| Hedera | the same bytecode | possible, atomic | as EVM (the 64-byte HIP-632 payer tested, T77) |
| Soroban | a native holder's auth tree rooted at `S.op(args)` with `token.pay(…, pay_ref = op digest, …)` as a sub-invocation; a UA holder `ua_pay(…, relayer = Some(S), auth)` | possible, atomic | SPECIFIED; built in a Soroban round |
| NEAR | `mtx_execute_transfer(op, auth)` with `op.relayer = S`; the transfer a separate receipt, S refunds in its callback | possible, asynchronous | SPECIFIED; PLANNED with `ua-near` |
| Algorand | an inner app call `mtx_execute_transfer` (never `mtx_pay`) with `relayer == Txn.sender`, S's app address | possible, atomic | SPECIFIED; PLANNED with `ua-algorand` |
| ICP | `mtx_execute_transfer` with `relayer` = S's canister principal, the caller the IC authenticates; S refunds in its reply path | not offered in `ua-icp`; asynchronous when built | PLANNED, the step after `ua-icp` ([NET-ICP-0019](icp.md#NET-ICP-0019)) |
| Solana | a CPI to `relay_pay` with S's PDA as the `lane` signer; not through the relay-fee router (inference) | possible by direct CPI | PLANNED |
| TON | a `SignedOp` to the payer's jetton wallet with `relayer == sender`, S; the digest in `pay_ref` | possible, asynchronous; node paths blocked ([NET-TON-0014](ton.md#NET-TON-0014)) | PLANNED |
| Cosmos | `ExecuteMsg::Relay{payload, auth}` op `pay`, `relayer == info.sender`, by submessage | possible, atomic | PLANNED |
| Sui | not possible with today's package (`relayer == ctx.sender()`) | no | PLANNED; needs a token change in its round |
| Aptos | not possible with today's package (`relay_pay` is a `package entry fun`) | no | PLANNED; needs a token change in its round |

## 4. Signing domains

<a id="signing-domains"></a>

Where the network identity in each family's signed payload comes from:

| Family | Network in the signed payload comes from | Contract / app binding |
|---|---|---|
| EVM (incl. Hedera) | `block.chainid` (runtime) + `verifyingContract` + `salt = chain_uid` in every SCaaS domain ([NET-ALL-0022](#NET-ALL-0022); as built, only the Universal Account domains carry it) | EIP-712 domain |
| Aptos | `chain_id::get()` (runtime) | AIP-62 `application ∈ origins` |
| Sui | per-network object ids (`Config`, `Account`) | none ([NET-ALL-0023](#NET-ALL-0023)) |
| Soroban | `network_id` (host preimage) | host auth preimage (contract + function + args) |
| Cosmos | `env.block.chain_id` (runtime), `env.contract.address` | ADR-036 sign doc (`chain_id: ""`, domain inside the payload) |
| GRAM | config 19 global id, master and wallet addresses | signData `domain`, checked on chain against the wallet's domain set ([NET-TON-0002](ton.md#NET-TON-0002)) |
| Solana | the genesis hash fixed at build time ([NET-SOL-0001](solana.md#NET-SOL-0001)) | none ([NET-ALL-0023](#NET-ALL-0023)) |
| NEAR | the genesis hash, passed at `new` and immutable; checked by the node at start | the token account id in the `MetaOp` and NEP-413 `recipient` |
| Algorand | `global GenesisHash` (runtime) | the token app address in the `MetaOp` |

Every signature also expires (`validUntil`, compared with chain time) and is bound to one contract and one lane
nonce, so a signature from a test network or another chain is worthless elsewhere. Expiry is per chain
(`max_valid_for_secs`) and bounded by the lane horizon, not a fixed global window.

<a id="chain-identity"></a><a id="NET-ALL-0022"></a>**NET-ALL-0022** — **A chain is identified by its `chain_uid`, never by its chain
id alone, and `chain_uid` is the `salt` of every SCaaS signing domain.** `chain_uid` (`bytes32`, `≠ 0`) is derived from the
chain's genesis block hash and its chain id (Change 2026-12-02, owner; status **BUILT** for EVM and Hedera by plan
[`2026-12-02-chain-uid-derived.md`](../superpowers/plans/2026-12-02-chain-uid-derived.md) T1–T6; the non-EVM rows below as
marked):

```text
chain_uid = keccak256( "scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId) )
            18 ASCII bytes ‖ 32 raw bytes ‖ 32 bytes big-endian; Solidity abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId)
```

On EVM and Hedera `genesisHash` is block 0's hash as the RPC reports it and `chainId` the EIP-155 chain id; the SCaaS testnet's
known answer (`genesisHash` `0xa9962a6f…d87d`, chain id 22779) is `0x3bd22be9dbf3e28db2172bd3c14ead8428c066d503820c9c9f956cc2578cb7f5`, and
the vector file `smartcontracts/vectors/chainuid/chain_uid.json` (BUILT) pins the rows ([spec](../superpowers/specs/2026-12-02-chain-uid-derived.md) §3).
Two chains that share a genesis and differ in chain id (Ethereum and ETC, Avalanche C-Chain and Fuji) have different words. On EVM and Hedera every SCaaS
contract that checks a signature or binds a digest to a chain exposes it as `chainUid()`, from one of two sources, the same on
every chain (Change 2026-11-07, owner; chain-neutral releases, [CTR-TOK-0029](../contracts/token-wrappers.md#CTR-TOK-0029)):

- **Factory-made contracts and the factory** are chain-neutral bytecode at the same address on every chain. The factory's
  `chain_uid` is written once by its registrar after the deterministic deploy (`configureChain`) and must equal the genesis
  hash whenever the EVM can still prove it (`BLOCKHASH(0)`, EIP-2935; from 2026-12-02, BUILT: equal to the word derived from
  that hash and `block.chainid`), in a transaction tied to this chain by a reference
  block hash whenever the chain can answer for it; every token, DEX and generic instance carries the factory's value in its
  own code, appended by the factory when it is created, and the factory refuses an instance that reports another. An
  implementation carries none (`chainUid()` = 0) and cannot sign.
- **Every other SCaaS contract** (the Universal Account registry, the governance router, the subject account factory and its
  accounts, mandate wallets) takes it as a constructor immutable, and so has a different address on each chain.

It is the `salt` of every SCaaS EIP-712 domain: `(name, version, chainId, verifyingContract, salt = chain_uid)`, ERC-5267
`eip712Domain()` fields `0x1f`.

It is also bound into the `metatx-cancel` digest (the registry's proof of possession is portable since UA-8 and carries no
chain, [CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007)) and into the confidential token's statement, envelope, rollover,
mode, disclosure and `entryRef` digests beside `chainId`, since those are not EIP-712 domains. The EVM cannot read its
own genesis hash after block 256, so a contract cannot always *prove* `chain_uid`; the deploy script derives it from the RPC's
block 0 and chain id, and the deploy gate and the node require each contract's `chainUid()` = the word derived from the RPC's
block 0 and the configured chain id, which the endpoint's `eth_chainId` must equal first, = the chain profile
([NODE-GW-0007](../node/gateway.md#NODE-GW-0007), [NET-EVM-0005](evm.md#NET-EVM-0005)). A contract stores the word it was deployed with
and never derives it again.
Pruned RPCs (EIP-4444) may not serve block 0, so deploy scripts and the node read
[`chain-uids.json`](../../smartcontracts/evm/chain-uids.json) (each row's `genesisHash` and its derived `chainUid`, BUILT).

A wrong value makes correct signatures
fail; it is unsafe only if it equals another chain's `chain_uid`, which that comparison excludes. The guarantee is that
honest contracts on two chains sharing a chain id (22779 or any other) never accept each other's signatures, whichever
wallet produced them. A replica deployed elsewhere from a copy of our chain profile is trusted by nothing of ours: tokens
bind the registry address at `initialize`, and the node binds every contract's `chainUid()` and the RPC's block 0 and chain id
per chain profile and refuses a mismatch (BUILT 2026-12-02). On a chain id shared by several live chains the factory is configured on each
of them before any other registrar transaction there, so a replayed configuration cannot bind one to the other's
`chain_uid`; on the factory a wrong value is permanent for the canonical address on that chain, so the gate dry-runs it
first. **Addresses.** Contracts are deployed through a CREATE2 deployer with a fixed salt ([NET-EVM-0005](evm.md#NET-EVM-0005)):
a contract whose constructor takes `chain_uid` has a **different address on each chain**, so a user's subject account does
too; the factory, its libraries and the releases have the same address everywhere. An instance's address depends only on the
factory, the creator's UA id, the class, the kind and the salt (CREATE3), so a creator has the same token, DEX or instance
address on every chain; the address says nothing about the version, the code or the configuration on a given chain, which
are read per chain.

Safety does not rest on the address: the salt is in every
digest. Limit: `chain_uid` does not separate the two branches of a fork, which share genesis and chain id
([NET-ALL-0025](#NET-ALL-0025)). Non-EVM families: the signed payload binds the family's own network identity, as its runtime or
host checks it (Soroban network id, Solana and NEAR genesis hash, Algorand `global GenesisHash`, Aptos chain id, Cosmos
chain id, GRAM global id, Sui `Root.network`), each fixed with vectors; it is the `network` field of `MetaCall`/`MetaTransfer`
([NET-ALL-0026](#NET-ALL-0026)) and does not change. Hedera runs the EVM contracts and follows the EVM rule: block 0's hash as the
JSON-RPC relay reports it, fixed only once it is confirmed stable across mirror-node and relay restarts
([hedera.md#payload](hedera.md#payload)), and chain ids 295–298. Where SCaaS names a non-EVM chain by one word (a chain profile,
a signed-operation blob, a record naming a home chain), the word is `chain_uid` of the formula above with a family label and the
family's strongest identity in the `genesisHash` input and chain id 0 (owner ruling 2026-12-02, through the controller; status:
**BUILT** for every family on branch `chain-uid-derived`: `ua-rs` `chain_uid_family`, `deploybook.py chain-uid-family`, the
`family` section of `vectors/chainuid/chain_uid.json`, and the SDK's chain profile check at `Sdk::open` with the identity in
`FamilyParams` (plan T7a for Soroban, Solana, NEAR and Algorand; T7b for Sui, Cosmos, Aptos and GRAM, its reads confirmed on
public networks' recorded answers, owner ruling 2026-12-03, the GRAM localnet end-to-end run later; UNAUDITED)):

```text
genesisHash = sha256( label ‖ 0x00 ‖ identity )      label: the family id in lower-case ASCII; one zero byte; identity raw
chainId     = 0
```

| Family (label) | `identity` | Bytes | Read from the RPC by |
|---|---|---|---|
| Soroban (`soroban`) | network id, `sha256(passphrase)`; Soroban RPC serves no genesis ledger, so no genesis-level hash is read | 32 | `getNetwork` → `passphrase` |
| Solana (`solana`) | genesis hash | 32 | `getGenesisHash` |
| NEAR (`near`) | genesis hash | 32 | `status` → `genesis_hash` |
| Algorand (`algorand`) | genesis hash | 32 | `GET /v2/transactions/params` → `genesis-hash` |
| Sui (`sui`) | genesis checkpoint digest (not `Root.network`) | 32 | checkpoint 0's `digest` |
| Cosmos (`cosmos`) | genesis hash: the first block's block hash (not `sha256(chain_id)`); CometBFT serves no hash of the genesis document | 32 | CometBFT `block?height=<initial_height>` → `block_id.hash` (hex) and REST `blocks/<initial_height>` → `block_id.hash` (base64), the same 32 bytes; `initial_height` from the chain profile |
| Aptos (`aptos`) | `chain_id`; Aptos exposes no genesis-level hash that a pruned node keeps serving | 1 | `GET /v1` → `chain_id` |
| GRAM (`ton`) | masterchain zero-state hash: root hash, then file hash (not 32 zero bytes) | 64 | TON Center v2 `getMasterchainInfo` → `init` |
| ICP (`icp`) | root public key, the raw BLS12-381 G2 key ([NET-ICP-0004](icp.md#NET-ICP-0004); BUILT in `deploybook.py`'s width table and the vectors' `icp-kat` and `icp-mainnet` rows; the SDK's `FamilyParams::Icp` is PLANNED) | 96 | `GET /api/v2/status` → `root_key` on a development instance; a chain profile constant on mainnet, proven by a certificate |

The label is inside the hashed input, so two families never share a word, and a non-EVM word is never an EVM word: every non-EVM
word is derived with chain id 0, which the node refuses for an EVM chain profile; elsewhere the separation rests on the hash (an EVM
block hash would have to equal a SHA-256 output). Known answer: identity `00 01 … 1f` under `solana` gives
`0x6e535a2187d121e2de7435660d0362247b9c298a748da5e113f3ead96029ca71`, under `near`
`0xadd4cb9389d411f7b216da5cdf409931b38ab9be282398100e5ff95a00c2c6ae`. The node derives Soroban's word for
`GET /v1/gateway`, from the network its endpoint named (BUILT, [gateway.md](../node/gateway.md#NODE-GW-0005)), and no other non-EVM word (PLANNED); the SDK checks its own chain profiles. The
encoding, its limits (Aptos localnets share chain id 4; a Soroban test network reset under an unchanged passphrase keeps its
word; a weaker payload identity on Sui, Cosmos and GRAM) and the vectors are in the
[spec](../superpowers/specs/2026-12-02-chain-uid-derived.md) §9.

Why: chain ids are a registry convention, not unique — 9000 is also Evmos
Testnet, which is why the private chain moved to the SCaaS testnet ([NET-EVM-0002](evm.md#NET-EVM-0002)). Status: the two sources BUILT on branch `ua-mtx-merge` (T71–T74; the factory's
`configureChain`, the env appended to each clone's code, CREATE3 on every creation path).

<a id="chain-profile"></a><a id="NET-ALL-0024"></a>**NET-ALL-0024** — **A chain profile carries the chain's `chain_uid`
and its list of SCaaS DEX contracts.** Status: **SPECIFIED**. Every EVM and Hedera chain profile — the node's chain row
with its registered contracts ([store.md](../node/store.md)), the signer's own pinned chain profile
([CLI-SGN-0008](../clients/signers-clientkeys.md#CLI-SGN-0008)) and the app's chain configuration — holds `chain_uid` and
the list of DEX contracts deployed by SCaaS on that chain (each with its `chainUid()` checked), each DEX row with its
liquidity mark (a module of group 11 among its `modules()`, [CTR-DEX-0030](../contracts/dex.md#CTR-DEX-0030): the node reads it
before a `mtxLiquidity` job, BUILT; the chain profile's published mark SPECIFIED).

Clients fill
`domain.salt` from `chain_uid` and refuse to build or sign a trade order whose `dex` is not on the list
([CLI-SGN-0033](../clients/signers-clientkeys.md#CLI-SGN-0033), [CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035));
the node routes and settles orders only for listed DEXes ([NODE-DEX-0016](../node/dex-venue.md#NODE-DEX-0016)). A
client takes both values from its own pinned chain profile (built in, or pinned by the user) and uses a server's
`/v1/gateway` answer only to detect a disagreement, never as the source. Why: the token requires only that a trade
order's `dex` is a contract (owner, 2026-10-08), so the list of genuine DEXes has to live where the signer and the
relayer can check it. Cost: a new DEX reaches users only with a chain profile update.
Change (2026-11-09, group 3i): a chain profile also lists its services, the `chain_contract` rows of kind `service` (the
node's `[[chains.services]]` today, [NODE-JOB-0025](../node/job-api.md#NODE-JOB-0025)), advisory as the DEX list is: a client
warns for a service off the list.
Change (2026-12-16, controller call, owner: no; re-review 9, RR9-5): a chain profile of every family also carries
`pay_meta_any_lane` (bool): whether the family's pay-meta entry accepts a payment on a lane other than
`payLane(pay_ref)` ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)). SPECIFIED: true on the EVM; false on every
other family until its `ua-<family>` round sets it (PLANNED). A client reads it from its own pinned chain profile.

<a id="chain-forks"></a><a id="NET-ALL-0025"></a>**NET-ALL-0025** — **A chain we run that forks becomes a new chain, and
no two chain profiles share a `chain_uid`.** Owner ruling 2026-10-08; the one-word form is the owner's Change of 2026-12-02
([NET-ALL-0022](#NET-ALL-0022); BUILT by the plan's T3 and T4: one word in `deploybook.py`, `DeployBook.sol` and the node), which
ends the pair wording, a controller call of 2026-11-21 ([ARCH-POS-0019](../decisions/ARCH-POS-0019.md) Q8; the pair check BUILT on branch `chains-arweave` (plan T1): `script/deploybook.py`, `script/DeployBook.sol` and the node's start check `CHAIN_PAIR_TAKEN` / `CHAIN_UID_PRIVATE`, run again at lane start over the pair the RPC resolves, so a
chain profile without `chain_uid` is checked too). Two branches of a fork share their
genesis block, so `chain_uid` cannot tell them apart and a signature made on one replays on the other. For chains SCaaS runs,
a fork is a new chain: a new chain id (EIP-155 practice) and a new `chain_key`, with its own chain profile; the deploy gate
enforces it. A private chain re-created from the **same** genesis file would also repeat its genesis hash, so every
private chain's genesis carries a unique `extraData` nonce, and the deploy gate and the node refuse a private chain whose
genesis hash is already present in any chain profile or table row, under any chain id (`CHAIN_UID_PRIVATE`, compared on the
row's `genesisHash`; the node compares by chain id, not by key). Public chains may share a genesis (Avalanche C-Chain and Fuji,
Ethereum and ETC); their chain ids differ, so their `chain_uid`s differ, and the deploy gate and the node refuse a chain profile
whose `chain_uid` is already present. Among chains that each have their own deployment, every record that binds `chain_uid`,
the `homeChain` records of PqChat (`PqChatSession`, `PqTopic`) and PqVault and the UA registry's `UAMsigUpdate` and scoped PQZ
keys under the portable domain included, therefore names one chain; the deploy gate's kind lists (`homeChainKinds`,
`HOME_CHAIN_SHARED_GENESIS`, 2026-11-21, ARCH-POS-0020 C18) are retired (BUILT, plan T3). Residual: a contract stores the word it was
deployed with, so on a public chain that forks into a new chain id and keeps its state, the inherited contracts of the new branch
hold the parent's word; a domain with `chainId` stays separated by the live chain id, a record that binds `chain_uid` without
the chain id replays between the two branches until the new one is redeployed (as with the raw genesis hash before). A chain id
change, in place or by such a fork, makes a new chain: the word derived from block 0 and the new id is not the one the inherited
contracts hold, the node refuses them, the factory at the canonical address cannot be configured again, and the chain is served
only by a fresh deployment under a new `DEPLOY_SALT`, a new `chain_key` and a new chain profile. A portable record binds no chain by design. A chain is private (ours) when its `chain-uids.json` row says
`"private": true`; every row carries the field. On public chains SCaaS relies on the fork's own chain-id change; a fork without one is a documented
residual (signatures replay on both branches until the chain profile is withdrawn). Cost: a fork of our own chain needs fresh
deployments and chain profiles.

## 5. Passkeys (WebAuthn P-256)

<a id="webauthn"></a>

A WebAuthn assertion `{authenticatorData, clientDataJSON, r, s}` on P-256; the challenge in `clientDataJSON` is
`base64url(op digest)` — the EIP-712 digest on EVM, the family's typed digest elsewhere.

<a id="NET-ALL-0004"></a>**NET-ALL-0004** — **One WebAuthn rule and one bounded `clientDataJSON` grammar for every
family.** Every passkey verifier checks, in order:

1. `authenticatorData` ≥ 37 bytes;
2. `rpIdHash` (its first 32 bytes) equals the stored one (`SHA-256(rpId)`);
3. flags UP **and** UV;
4. `type == "webauthn.get"`: `clientDataJSON` matches exactly `{"type":"webauthn.get","challenge":"<b64url(digest)>","origin":"` + origin +
   `"` followed by either `}` (end of input) or `,"crossOrigin":false` followed by `}` (end) or `,`;
   `crossOrigin: true` and any `topOrigin` are refused, as is any member before `crossOrigin` and any whitespace;
5. the origin bytes equal a stored origin **exactly** (no prefix match — a prefix rule accepts
   `https://a.example.evil` for `https://a.example`);
6. `s ≤ n/2` (low-s);
7. P-256 over `sha256(authenticatorData ‖ sha256(clientDataJSON))`.

The check is the bounded parsing algorithm of WebAuthn Level 3 (§5.8.1.2 of that standard): a fixed prefix
`{"type":"webauthn.get","challenge":"<b64url>","origin":"`, then the origin up to the next `"`, compared with the stored
origin (EVM stores `originHash` = keccak(origin) in the key), then only the allowed suffixes. No client-supplied
`typeIndex/challengeIndex` is needed; a browser that orders members differently fails closed.

Shared vectors (accept cases in the Safari Level 2 and Chrome/Firefox Level 3 shapes; reject cases: `crossOrigin:true`,
`topOrigin`, a member before `crossOrigin`, whitespace, an origin extended by a suffix, wrong rpIdHash, UV unset, high-s, the
challenge of another digest) run in every family's test suite: PLANNED (no shared file exists yet; each family's tests carry
these cases inline). Why: a page that can obtain an assertion for the rpId (sibling subdomain, related origin,
delegated iframe) would otherwise sign any op; a cross-origin iframe yields assertions that carry the RP's origin.
Status: BUILT on EVM and Aptos, on NEAR, on Algorand, and on Soroban (round `soroban-ua-gaps`: the registry and new
`SmartKeyAccount` deployments; an account deployed earlier keeps its old check); SPECIFIED for the strict grammar and exact
origin on Sui, GRAM and Solana and
for rpIdHash/origin/UV/low-s on Cosmos ([NET-COS-0003](cosmos.md#NET-COS-0003)).

Client side: WebAuthn returns a **DER** signature and authenticators do not enforce low-s, so the client decodes DER
into `(r, s)` and normalises `s := n − s` when `s > n/2` (still valid) before sending.

**Batching** (EVM and Soroban only; other families verify one digest per assertion): the challenge is the Merkle
root (keccak on EVM, sha256 elsewhere) of the op digests; leaves are double-hashed `H(H(0x00 ‖ digest))` against
second preimages; each op carries `(assertion, proof)`; the verifier checks proof(digest → root), then the assertion
on the root. One biometric prompt for N lines, every line bound to the signed root.

Verifier primitive per family: EVM and Hedera OpenZeppelin 5.2 `P256.verify` (RIP-7212 / EIP-7951 precompile at
`0x100` when present — probed per chain as `has_p256_precompile` — else a Solidity verifier of ~200–330 k gas); Sui
`ecdsa_r1::secp256r1_verify`; Soroban `env.crypto().secp256r1_verify` (CAP-51); Cosmos `secp256r1_verify` of
cosmwasm-std 2.1+; GRAM `P256_CHKSIGNU/P256_CHKSIGNS` (TVM upgrades of 2023/2024, used through `asm` in Tolk); Aptos a pure-Move verifier ([NET-APT-0014](aptos.md#NET-APT-0014)); Solana the
secp256r1 precompile through instruction introspection ([NET-SOL-0012](solana.md#NET-SOL-0012)); NEAR RustCrypto `p256` in
wasm, 20.005 Tgas per verify ([NET-NEAR-0013](near.md#NET-NEAR-0013)); Algorand `ecdsa_verify Secp256r1`
([NET-ALG-0006](algorand.md#NET-ALG-0006)). Each family's subject
account or contract stores the passkey; a passkey-signed op takes the same meta-transaction path as any other op of
that family. Client rules for creating and using passkeys: [CLI-SGN-0009](../clients/signers-clientkeys.md#CLI-SGN-0009).

<a id="readable-signing"></a><a id="NET-ALL-0023"></a>**NET-ALL-0023** — **Solana and Sui wallet-key signatures: no
blind blobs; origin binding through the passkey path or an opt-in account policy.** On-chain *application* binding
of a wallet's `signMessage` / `signPersonalMessage` is not possible on Solana and Sui: unlike AIP-62 (an
`application:` line written by the wallet) and WebAuthn (`origin` written by the browser), these wallets put no
requesting origin into the signed bytes, so any line a contract checks could be written by the phishing page itself.
Therefore:

1. **Readable payload, rebuilt on chain.** The signed bytes are UTF-8 text the contract re-renders from the `MetaTransfer`
   ([NET-ALL-0026](#NET-ALL-0026)) and compares byte for byte (a `MetaCall` renders `SCaaS <function>`, `Args: <args_hash>`,
   the network, expiry and digest; the app and clientkeys decode its arguments before signing):

   ```
   SCaaS <op>
   Amount: <decimal> <symbol>
   To: <address>
   Network: <id>
   Valid until: <unix>
   Ref: <hex>
   Digest: <hex>
   ```

   Solana as an off-chain message v1 (restricted UTF-8, `\xffsolana offchain` envelope), Sui as a UTF-8 personal
   message (not BCS). Decimals and symbol come from the on-chain token or config object. A wallet then shows what is
   paid, so the wallet path is as safe as signing a wallet transaction on that page.
2. **Origin-bound path by default.** Portal and app flows on Solana and Sui offer the passkey first (origin and
   rpIdHash checked on chain, [NET-ALL-0004](#NET-ALL-0004)).
3. **Opt-in on-chain binding.** An account policy bit `POLICY_PASSKEY_FOR_VALUE` (Solana `SmartKeyAccount.policy`,
   `account.rs:254`; Sui `Keys.policy`), set by a key operation, makes value ops (`pay`, `trade`, mandate setup) require a passkey
   signature; wallet keys then authorise key operations only.

Residual risk, stated to users: a user who approves a readable "pay X to Y" message on a phishing page has
authorised it, as with any wallet transaction. Tests: the readable text verifies; a hex-only text is refused; a text
whose amount or `to` differs from the `MetaTransfer` is refused; with the policy bit a wallet-key `pay` is refused and a
passkey `pay` passes. Status: SPECIFIED (built today: Solana signs `"<label>:" ‖ hex(sha256(MetaOp))`, Sui signs
BCS). Client rendering: [CLI-SGN-0027](../clients/signers-clientkeys.md#CLI-SGN-0027).

**EVM and Hedera (typed-signing, owner 2026-10-31, one rule: each family has its own readable form).** The readable form of the EVM family is the **typed EIP-712 struct** of the operation, whose fields are the operation's own explicit parameters: the chain-bound operations are the named structs of [CTR-MTX-0028](../contracts/metatx.md#CTR-MTX-0028) (`Unwrap`, `PqzTransfer`, `CancelOrder`, `RelayFee`, …) signed with `eth_signTypedData_v4` in the contract's domain, and the portable UA records are typed under the domain `("SCaaS UA Portable", "1")` ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007)). Other families keep the readable forms above and hash the portable records byte-identically; none is changed by the EVM form (never split by chain kind). `0x0108` in MetaMask is not built.

## 6. Universal Account on non-EVM families

<a id="ua-registries"></a><a id="NET-ALL-0020"></a>**NET-ALL-0020** — **Per-family registries share the kind table, the
tags, the derivations and one vector file** (`smartcontracts/vectors/ua/kinds.json`,
[CTR-UA-0005](../contracts/accounts.md#CTR-UA-0005)); each family realises the registry in its own idiom. GRAM
has no registry in v1: a derived key on GRAM is bound by the native wallet owner's `set_key`, which **also carries a
signature by the bound key** over `uaMessage(kind, POP_TAG, pop_digest)` (the chain-bound wallet-binding digest of UA-3, not the portable registration PoP of UA-8: TON gets a portable registry only with its own registry design, UA-8 P10; `registry_id` = the jetton-wallet address;
TVM `CHKSIGNS` for ed25519, `P256_CHKSIGNS` for P-256), so binding is consent **and** possession; chain-wide keyHash
uniqueness is not enforced there (the other purpose layers still hold, and the wallet refuses binding the same key
under two wallets). Why: GRAM calls are asynchronous, and owner consent alone would let a wallet claim someone else's
key. Owner-confirmed.

<a id="ua-passkey-ids"></a><a id="NET-ALL-0021"></a>**NET-ALL-0021** — **Non-EVM passkey owners become the
`webauthn-p256` UA id, and a derived id is never shown in a native address format.** Cosmos: the passkey account is
the 32-byte UA id instead of a 20-byte truncated hash; Solana: the passkey owner is the UA id instead of
`sha256("scaas.owner.p256" ‖ pk33)`. Both change at the family's next version. These ids are ledger keys inside our
contracts, not accounts of the chain: nobody can sign for them as an x/auth account or a Solana pubkey, so a bank
`MsgSend`, a SOL transfer or an ATA created for one burns funds. They are therefore **displayed and encoded only as
`urn:scaas:ua:v1:<kind>:<hex32>`** (never the chain's account HRP, never base58 as a pubkey), and wallets and
clientkeys refuse a native send to that form. `<kind>` is the kind's **name** as in `kinds.json` (e.g.
`urn:scaas:ua:v1:webauthn-p256:<hex32>`), never its numeric code; `<hex32>` is the 32-byte id in lower-case hex
(owner 2026-10-30). Why: a 20-byte form is exactly the truncation the UA id space forbids
(2^80 collision work against secp256k1 accounts, [CTR-UA-0003](../contracts/accounts.md#CTR-UA-0003)); an
account-shaped form invites native sends to a keyless address. Cost: dev passkey accounts re-open; users copy a URN,
not an address. Owner-confirmed.

<a id="ua-family-checklist"></a><a id="NET-ALL-0084"></a>**NET-ALL-0084** — **Every family's UA spec answers the same
checklist** (owner 2026-10-30). The questions come from the first non-EVM UA round, the UA-Soroban spec (its §0 rows
S1–S18, `docs/superpowers/specs/2026-10-30-ua-soroban-design.md`). A family spec answers every row in its own §0
(row, options considered, choice and why, cost if wrong, who decided), or says why the row does not apply. The **shared**
column is the same answer on every chain ([NET-ALL-0020](#NET-ALL-0020), one rule everywhere); only the **family** column
differs, and it states the chain's own mechanics (NEAR ≠ Algorand ≠ Soroban …), never a lumped answer. Names (owner 2026-10-30): a family's round is the **UA family round** `ua-<family>` (`ua-soroban`, `ua-near`,
`ua-cosmos`, …); its UA-8 portable-registry step is `ua-portable-<family>` (owner 2026-11-19; called `ua8-<family>` before, which
the rounds' plan, spec and run file names and the history keep) and a classical Zether track `zether-<family>`; the
branch, the spec / plan file names and the commit prefixes use these names.

| # | Question | Shared answer (every family) | Family-specific part | UA-Soroban |
|---|---|---|---|---|
| 1 | Where the records live | one registry per chain holding the UA-8 records; chain-wide `keyHash` uniqueness | a registry contract, a factory, a lazy open, an account app … | S1 |
| 2 | Registration form | the UA-8 portable `register` (same record bytes and digests as EVM, [CTR-UA-0031](../contracts/accounts.md#CTR-UA-0031)): the typed portable records hashed byte-identically under the domain `("SCaaS UA Portable", "1")` ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007)), explicit named registry arguments, no packed blob ([CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036)), a `kind_name` view ([CTR-UA-0035](../contracts/accounts.md#CTR-UA-0035)) | encoding of the call on the chain; the chain's own readable signing form ([NET-ALL-0023](#NET-ALL-0023)) | S2 |
| 3 | Kinds enabled in generation 1 | classical kinds first, PQ where the chain verifies it; a kind without an on-chain verifier only in relayer-checked mode; every kind **must be supported** ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)): host functions or precompiles where present, else software with the same checks; `bls12381-multi` `0x0121` likewise (PLANNED in each family round; [CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054)), disabled on a chain only with the owner's confirmation (Hedera: disabled) | which verifiers the chain has | S3 |
| 4 | PQ verifier | ML-DSA / Falcon only through a chain-native or measured on-chain verifier | host function, precompile, opcode, or none | S4 |
| 5 | SDK, toolchain and network pins | exact versions pinned, local network first | the chain's SDK / node versions | S5 |
| 6 | UA ledger in tokens | UA balances live in our tokens, never in a native account a UA cannot sign for ([NET-ALL-0021](#NET-ALL-0021)) | storage shape of the ledger | S6 |
| 7 | Replay protection | per-UA lanes and nonces; a payment on any lane of its payer (pay-meta-tax O3; built on EVM, each other family in its round, until then its pay lane, nonce 0) | where the lanes are stored | S7 |
| 8 | Relayer binding | every UA entry relayable (token fee may be 0); an optional bound relayer authenticates itself | how the relayer proves itself | S8 |
| 9 | Who may receive | only a UA that can spend on that chain | the chain's spend check | S9 |
| 10 | `msig` members | members verified by their own kinds; a member the chain cannot verify carries no signing weight there; a stored `msig` signature (`pop`, KEM, PQZ key) is minimal: `T ≥ N` and `T − weight(i) < N` for every slot `i` (`T` the slots' total weight, `N` the threshold), and a classical-dominant `msig` registers with an empty `pop` (owner 2026-10-31; built on EVM and Soroban; [CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007), [NET-SOR-0018](soroban.md#NET-SOR-0018); NEAR UA round: a written requirement, NEAR has no UA registry yet; Algorand UA round: a written requirement, Algorand has no UA registry yet) | which native members exist | S10 |
| 11 | Storage, expiry, archival | records stay in state; nothing is only a hash; an archived or frozen record is restorable, never deleted; a 64-member `bls12381-multi` record holds ≈ 12.6 KB of key data on EVM (`d` 16,772 B): each round checks the cap against its entry limit and rent model and never lowers it (PLANNED; [CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054)) | rent / TTL / storage-deposit / MBR model | S11 |
| 12 | Who pays gas fees, storage and restores | the relayer; users and UAs need no native coin | the chain's fee and deposit flows | S12 |
| 13 | Classical Zether (not post-quantum) | its own item, never lumped with PQZ; the Zether PoP kind 0x0141 is enabled only with a Zether token on that chain | whether a verifier fits the chain | S13a |
| 14 | PQZ | its own item; PQZ ciphertexts stay in state ([never lose ciphertext](../contracts/pq-zero-knowledge.md)); without a PQZ verifier the PQZ attributes are stored unproven | whether a PQZ verifier exists | S13b |
| 15 | Code authority | an account signs with its own key, no delegated code authority ([CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024), [NET-ALL-0083](#NET-ALL-0083)) | the chain's ways to hand authority to code and which are detectable | S14 |
| 16 | Node job kinds | UA entries are `ua_metatx` jobs, registry writes are `call` jobs | the adapter's build of each | S15 |
| 17 | Upgrade and admin | no admin and no upgrade path on the registry; relayer lists fixed at deploy | how the chain makes code immutable | S16 |
| 18 | Test order | unit tests, then a local network, then the public testnet | the chain's devnet / sandbox | S17 |
| 19 | Order inside the round | stated per round, with its branches | — | S18 |
| 20 | Explicit parameters | every entry and every job takes named, typed parameters, as in a REST / JSON / RPC API; no packed `bytes` bundling several fields; a genuine cryptographic blob (`proof`, `ciphertext`, `kemPk`, `pqzKey`, `signature`) is its own named parameter; the statement and digest bytes the verifiers hash stay byte-identical, and what is stored is what the packed bytes were (owner 2026-10-31, [CTR-MTX-0029](../contracts/metatx.md#CTR-MTX-0029), [CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036)) | the chain's own argument types (`contracttype` structs on Soroban, ARC-4 structs on Algorand, per-token records on NEAR); a family answers this row in its UA round, NEAR and Algorand each in its own | — (the `ua8-soroban` branch carries Soroban's) |
| 21 | Signed entries per operation | per operation a direct entry and at most one contract-verified signed entry, taking every subject the chain's host cannot authorize for a call someone else submits ([NET-ALL-0028](#NET-ALL-0028)) | how the host authorizes a native subject | one, `ua_*`, derived ids only; natives by `require_auth` on the direct entry ([NET-SOR-0020](soroban.md#NET-SOR-0020)) |

<a id="registry-line-families"></a>**Later verifiers for records an earlier deployment holds** (PLANNED on every family but EVM;
the principle is [CTR-UA-0066](../contracts/accounts.md#CTR-UA-0066), BUILT on EVM as the registry line of
[accounts.md §1.8.1](../contracts/accounts.md#registry-line)). One principle everywhere: a later registry or verifier deployment
may verify, through its own verifier (e.g. a host function or precompile that did not exist at the first deploy), records an
earlier deployment holds for the same kind, reading them and writing nothing; equivalence and "never laxer" as
[CTR-UA-0062](../contracts/accounts.md#CTR-UA-0062); the holding deployment keeps its software path and authenticates every write;
nothing deployed is upgraded. Each family round answers how, beside the checklist above:

| Family | Where the principle lands | Status |
|---|---|---|
| EVM (Hedera included) | a later `UARegistry` generation carries the kind verify-only, the line walked by `holderOf` | BUILT (EVM contracts, deploy, node, scaas-sdk, clients' target check) |
| Soroban | no generations: a new kind is a new registry with new tokens ([NET-SOR-0017](soroban.md#NET-SOR-0017)); a later registry deployment that reads an earlier one's records | PLANNED, `ua-soroban` round |
| Solana, Move (Aptos, Sui), TON, Cosmos | the family's registry design, in its round | PLANNED, each `ua-<family>` round |
| NEAR | no registry: the records live per token, so the principle applies to a later token release reading an earlier one's records | PLANNED, `ua-near` round |
| Algorand | no registry: the records live in the deployment's `account` app, so the principle applies to a later account-app release | PLANNED, `ua-algorand` round |

## 7. Key lifecycle per family

<a id="key-lifecycle"></a><a id="NET-ALL-0005"></a>**NET-ALL-0005** — **Key rotation and recovery are stated per family;
every gap is listed, never implied away.** The subject-account "equivalents per family" are:

| Family | Rotation | Guardian / recovery | Gap |
|---|---|---|---|
| EVM | `SmartKeyAccount` add/remove/rotate through `mtxExecute` signed by the account ([CTR-ACC-0010](../contracts/accounts.md#CTR-ACC-0010)) | guardian + `RECOVERY_DELAY` (default 2 days, cancellable by a key) | — |
| Hedera | native account key update (no `SmartKeyAccount` on Hedera) | native | — (stated) |
| Aptos | account keys + origins in `Account` | guardian + `RECOVERY_DELAY` | — |
| Sui | per `Account<T>` as built → per subject `Keys` object ([NET-SUI-0002](sui.md#NET-SUI-0002), SPECIFIED) | guardian per `Account<T>` as built | moves to `Keys` |
| Soroban | account-authorised add/remove | **seam only** ([NET-SOR-0003](soroban.md#NET-SOR-0003)) | guardian + delayed recovery (SPECIFIED) |
| Cosmos | **none** (passkey owner = `webauthn-p256` UA id, [NET-ALL-0021](#NET-ALL-0021)) | **none** | passkey account contract with rotation (design first) |
| GRAM | wallet key follows the owner's wallet; **a passkey cannot rotate** | **none** | guardian + delayed passkey rotation (SPECIFIED) |
| Solana | key operations add/remove/policy | `start_recovery` / `finish_recovery` | — |
| NEAR | key ops per token contract (a subject's key op fans out to every token it uses) | guardian-signed start and finish, `RECOVERY_DELAY` 2 days, recovery adds a key | — |
| Algorand | key ops in the deployment's one `account` app | guardian-signed start and finish, `RECOVERY_DELAY` 2 days, recovery adds a key | — |
| ICP (SPECIFIED) | **none** in `ua-icp`: a derived UA is one key (or an `msig`), a native holder's key is its principal | **none** | key and recovery operations, with the first `MetaCall` entries ([NET-ICP-0019](icp.md#NET-ICP-0019), PLANNED) |

The **backup-key switch** ([CLI-SGN-0012](../clients/signers-clientkeys.md#CLI-SGN-0012)) applies per family as follows:

| Family | Subject account | Max keys | Guardian | Satisfiable by | On-chain bit | Client-side check by the ERP |
|---|---|---|---|---|---|---|
| EVM, Hedera | `SmartKeyAccount` | unbounded | yes | 2 keys or key + guardian | no | yes |
| Sui | `Account<T>` | 8 | yes | as EVM | no | no |
| Aptos | `Account` object | 8 | yes | as EVM | no | no |
| Solana | `SmartKeyAccount` PDA | 8 | yes | as EVM | opt-in (no de-duplication) | no |
| NEAR | subject record in each token | 8 | yes | as EVM | opt-in (`POLICY_PASSKEY_FOR_VALUE`) | no |
| Algorand | subject record in the `account` app | 8 | yes | as EVM | opt-in (`POLICY_PASSKEY_FOR_VALUE`) | no |
| Soroban | `SmartKeyAccount` `C…` | multi | no | **≥ 2 distinct keys** (owner) | no | no |
| GRAM | `ScaasJettonWallet` | 2 (`pubkey` + one passkey) | no | **both keys** (owner) | no | no |
| Cosmos | none (native; multi-key seam) | 1 | no | seed: native; passkey-only: **unsatisfiable** | no | no |

<a id="code-authority"></a><a id="NET-ALL-0083"></a>**NET-ALL-0083** — **Non-EVM analogues of EIP-7702 (residual risk).** Owner rule 2026-10-30, after the
EIP-7702 sweeper drain: an account signs with its own key, no delegation, and an account runs no code. Families where
a key-holder account's authority can be handed to code:

- **Algorand:** a rekey to a LogicSig or an app address, and a delegated LogicSig (the key signs a TEAL program that
  anyone may then satisfy). A rekey is readable (`AcctAuthAddr`) but is also Algorand's key rotation (to a multisig,
  a hardware key, a Falcon key for the post-quantum migration) and looks the same on chain as a rekey to code, so SCaaS
  does not refuse rekeyed senders (owner 2026-10-30: the proposed refusal, D6, was dropped). Signature ops verify the
  current authority, which code cannot be. A delegated LogicSig is invisible to apps.
- **Aptos:** account abstraction (AIP-104 dispatchable authentication functions) and `offer_signer_capability` hand
  the account to Move code; whether a contract can query it is unverified.
- **Cosmos:** `authz` `MsgGrant` to any grantee, a CosmWasm contract included, which then `MsgExec`s as the granter;
  the contract sees `info.sender` = the granter and cannot tell.
- **TON:** W5 wallet extensions and v4 plugins send arbitrary messages from the wallet; the jetton wallet sees the
  owner wallet as sender.
- **NEAR:** `DeployContract` / full-access `AddKey` on the user's own account (also inside a NEP-366
  `DelegateAction`); the code then acts with `predecessor` = the account, with no synchronous on-chain check.
- **Hedera:** an account key can be a ContractID / delegatable ContractID key, handing HTS authority to code; HIP-1340
  (EIP-7702 itself on Hedera) is unverified. SCaaS EVM tokens on Hedera follow the EVM rule.
- **None** on Solana (a program never makes a keypair account a signer), Sui (an address is the hash of a key scheme)
  and Soroban (G-accounts add only key, hash and pre-auth-tx signers; C-accounts are contracts already).

SCaaS contracts refuse none of these (only the Algorand rekey is detectable, and it is indistinguishable from key rotation). Wallet guidance for every family:
**never authorise code over your account** (no rekey to a program or an app, no signed LogicSig, no account
abstraction or signer capability, no authz grant to a contract, no wallet extension or plugin, no contract deployed or
full-access key added on your own account, no contract key).

## 8. Head-of-line per adapter

<a id="head-of-line"></a><a id="NET-ALL-0003"></a>**NET-ALL-0003** — **Every adapter states how it avoids head-of-line
blocking, and every family passes the anti-lock test.**

| Family | Who submits | Ordering on the relayer side | Why one stuck transaction locks nothing else |
|---|---|---|---|
| EVM | lane EOA | nonce per lane; pipeline, replacement, gap-fill | the subject has no account nonce on the path; other lanes continue |
| Hedera | lane ECDSA account | one transaction in flight per lane (`lane_runner`), committed nonce read before each job | no mempool; meta-tx lanes live inside each contract ([NET-HED-0008](hedera.md#NET-HED-0008)) |
| Sui | lane address, own gas coin | no nonce; one gas coin and one transaction in flight per lane | object version per lane; the subject's shared object has no sequence |
| Aptos | lane account | sequence-number transactions; each `(lane, seq)` runs exactly once | no object locks, so no equivocation |
| Soroban | lane account | sequence per lane, one transaction in flight | the subject's auth entry uses a non-sequential nonce |
| Cosmos | lane account | account sequence per lane, one transaction in flight | the subject sends no transaction |
| GRAM | lane wallet (W5) | seqno per lane, one transaction in flight | the subject sends no transaction; the subject's jetton wallet keeps its own lanes/nonces |
| Solana | lane key with its own durable nonce account | one durable-nonce value per landed transaction | write-locks of two ops of one subject on different contracts are disjoint ([NET-SOL-0004](solana.md#NET-SOL-0004)) |
| NEAR | lane implicit account | access-key nonce per lane, one transaction in flight; `submit` waits until `INCLUDED` | receipts are asynchronous and the subject sends no transaction; its lanes live in each token ([NET-NEAR-0024](near.md#NET-NEAR-0024)) |
| Algorand | lane account | no sequence: replay protection is the txid within `FirstValid..LastValid` | nothing orders two groups of one lane or one subject ([NET-ALG-0019](algorand.md#NET-ALG-0019)) |
| ICP (SPECIFIED) | lane principal (an ed25519 key; it pays only its cycles credit) | no sequence: any number of update calls in flight; a nonce ahead of the subject lane's next nonce is retried until the earlier of `valid_until` and the job's lifetime | nothing orders two calls of one lane; the subject's lanes live in each token ([NET-ICP-0014](icp.md#NET-ICP-0014)) |

```mermaid
sequenceDiagram
    participant S as Subject
    participant R as Relayer
    participant C1 as Contract 1
    participant C2 as Contract 2
    S->>R: signed op X (contract 1)
    S->>R: signed op Y (contract 2)
    R--xC1: X held back or stuck
    R->>C2: Y
    C2-->>R: Y succeeds
    R->>C1: X
    C1-->>R: X succeeds
```

Mandatory test per network (**anti-lock**): the subject signs op X on contract 1 and op Y on contract 2; X is held
back (not sent, or sent stuck); Y still succeeds; then X succeeds. Soroban is off the mesh, so its anti-lock test runs
on the job-API path only.

## 9. Finality per family

The node's finality gate and event-set quorum are node rules
([NODE-IDX-0001](../node/indexer-feeds.md#NODE-IDX-0001)): `final_head` is the minimum height reported by ≥ `quorum`
endpoints with the same block/ledger/checkpoint hash at that height, and `events(from, to)` must return the **same
normalised list** from ≥ `quorum` endpoints; `quorum = 1` is single-provider trust and is reported as such. The
per-family inputs:

| Family | Final when | Event source agreed across the quorum |
|---|---|---|
| EVM | `tag finalized` (Gnosis ~160–240 s), or a configured depth (SCaaS testnet: depth 1) | `eth_getLogs` |
| Hedera | record file accepted (`instant`, depth 0) | `eth_getLogs` through the relay (1 000 blocks per call) |
| Cosmos | committed block (`instant`, CometBFT) | `status` + `block` at the minimum height and the tx events of the range |
| Soroban | closed ledger (`instant`, SCP) | `getEvents` per ledger range |
| Sui | certified checkpoint | event query per checkpoint range |
| Aptos | committed block (AptosBFT), cursor bounded by the Indexer API's processed version | per-transaction agreement (BUILT) |
| GRAM | masterchain block (`depth 0`) | `masterchainInfo` + the jetton wallets' transactions of the range |
| Solana | commitment `finalized` | per-signature transaction agreement (`emit_cpi` inner data) |
| NEAR | `final` block; transaction `final_execution_status == FINAL` | NEP-297 logs of successful receipts of transactions sent to a configured token, router or DEX |
| Algorand | confirmed round (one-round finality) | ARC-28 logs of the round's block (msgpack) |

Status: BUILT for Aptos and for EVM/Hedera head hashes; SPECIFIED for event-set agreement on the other families and
for Cosmos and GRAM honouring a configured quorum (today a single endpoint).

Every adapter normalises events to one shape ([NODE-IDX-0005](../node/indexer-feeds.md#NODE-IDX-0005)) with
family-specific address forms: EVM lowercase `0x`, bech32, `0x` + 64 hex, `G…`/`C…` strkeys, raw `wc:hex`, base58.
Heights are block / height / ledger / checkpoint / masterchain seqno / slot.

## 10. Design lessons

<a id="design-lessons"></a>

Lessons from the first families' reviews, designed into every family from the start:

- <a id="NET-ALL-0006"></a>**NET-ALL-0006** — **The indexer filters by the registered contracts in the family's own
  address form, and an empty list never advances the cursor.** The token list comes from the node store per
  namespace ([NODE-JOB-0012](../node/job-api.md#NODE-JOB-0012)); `events(from,to,contracts)` filters by `nc.tokens`;
  there is no static contract list in adapter parameters (`params.contracts`); the shared `index_step` holds the cursor;
  unfinalised ranges are never queried.
- <a id="NET-ALL-0007"></a>**NET-ALL-0007** — **End-to-end fakes return real token ids and refuse unregistered
  emitters.** The fake job-API client returns the address the test just deployed; ingest refuses `contract ∉
  tokens`; a second deployment of the same code emitting identical events is ignored.
- <a id="NET-ALL-0008"></a>**NET-ALL-0008** — **Every amount chosen by the relayer that decides whether value arrives
  must be inside the payer's signature.** Gas, compute units and priority fees chosen by the relayer may only affect
  the relayer: an out-of-gas rolls back everything except the lane's gas fee and nonce. A billed failure is rebuilt
  **once** at the configured cap, then reported `reverted` ([NET-APT-0021](aptos.md#NET-APT-0021),
  [NET-SOL-0023](solana.md#NET-SOL-0023); Solana at `max_cu`). The forward-TON cap ([NET-TON-0014](ton.md#NET-TON-0014),
  the unsigned `forwardTon` amount) is the case that taught it.
- <a id="NET-ALL-0009"></a>**NET-ALL-0009** — **A permanent refusal at submit frees the lane at once** (`Rejected`),
  and a billed on-chain failure is `Rejected` at most once, then `reverted`
  ([NODE-LANE-0014](../node/submit-lanes.md#NODE-LANE-0014)).
- <a id="NET-ALL-0010"></a>**NET-ALL-0010** — **Lanes are crash-safe: no equivocation, no sequence used twice.**
  Each family states which chain mechanism enforces it (EVM nonce journal, Sui lane journal, Aptos sequence numbers,
  Solana durable nonce, where `sequence(lane)` = the nonce value so the shared `recover_lane` is exact).
- <a id="NET-ALL-0011"></a>**NET-ALL-0011** — **Multi-key accounts with origins and a guardian survive an origin
  change.** Up to 8 keys and 8 origins where the family has a subject account; a new origin under the **same rpId**
  is added by that passkey's own signature, so moving a portal domain does not brick the account; the
  "backup key required" policy is default off.
- <a id="NET-ALL-0012"></a>**NET-ALL-0012** — **Coins sent directly to an account or contract address stay spendable.**
  Balances are the chain's own stores of the account address (no internal ledger that ignores direct deposits), and
  markets/mandates that can receive stray funds have a `sweep`.
- <a id="NET-ALL-0013"></a>**NET-ALL-0013** — **No shared object serialises all markets.** One `Market` object per pair;
  nonces and fills per market; no global counter written on the hot path.
- <a id="NET-ALL-0014"></a>**NET-ALL-0014** — **A client verifies a signature only with a key it can prove belongs to
  the payer** ("signer == payer"). A verifier returns `True` only when the public key derives the payer's address;
  a passkey or a key added later yields "unknown", and the node's simulation decides ([INT-ERP-0003](../integration.md#INT-ERP-0003)).
- <a id="NET-ALL-0015"></a>**NET-ALL-0015** — **Lane and nonce state is prunable and its storage is refunded.** Every
  lane/fill/mandate-reference entry stores `valid_until` (and, where rent exists, the `rent_payer`); `prune` is
  permissionless after expiry plus the horizon ([NET-ALL-0001](#NET-ALL-0001)) and refunds the storage to the right
  party; signer-chosen expiries are capped on chain so entries always become prunable.
- <a id="NET-ALL-0016"></a>**NET-ALL-0016** — **Base58 addresses and ids are never case-folded.** Solana signatures are
  64 bytes, so a `tx_id` is `0x` + 128 hex (safe against `.lower()`) and ingest accepts 64-byte `tx_hash` for the
  `solana` family; addresses never pass through a lower-case normalisation
  ([client address rules](../integration.md#addresses)).

## <a id="dex-per-family"></a>11. DEX per family

<a id="dex-per-family"></a>

The book, matcher, gateway and client mirror are shared (they depend on no EVM detail beyond addresses and hashes).
Each family supplies a "settlement adapter" — a settlement contract that keeps the same invariants:

1. Signed orders are domain-separated (network + DEX contract + every order field) and verified on chain with the
   subject's key; no account sequence; nonces and `filled` are held by the DEX contract. EVM and Hedera (SPECIFIED):
   a SCaaS leg is verified by its sell token in the token's domain (network + token + `chain_uid`), which holds the
   order's fill state and cancels; only outside-token legs are verified and held by the DEX
   ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)).
2. `filled[orderHash]` on chain, no overfill, cross-multiplied price check, `maxFeePpm` inside the order, fee cap
   1 %.
3. Cancel closes `filled` with the owner's signature; `minNonce` raises in bulk, capped below `2^(w−1)` for the
   family's nonce width `w` — `min_nonce < 2^(w−1)` (Sui/Aptos `u128`, Solana `u64`;
   [CTR-DEX-0010](../contracts/dex.md#CTR-DEX-0010)). As built, the three accept `u128::MAX` / `u64::MAX`, so one mistaken
   signature locks a maker out of a market forever (`sui dex.move:295`, `aptos dex.move:299`, `solana dex.rs:340`;
   SPECIFIED fix).
4. Value moves person to person inside one transaction: Soroban two `require_auth`; Sui `Account<T>` two legs;
   Cosmos CW20 `TransferFrom` with the allowance to the DEX contract; GRAM escrow (the one exception that holds funds
   briefly, since jettons have no `transferFrom`); NEAR escrow too (two tokens are two contracts, receipts are
   asynchronous); Algorand both legs inside one atomic `settle` call (EVM shape).
5. Events equivalent to `OrderFilled/Matched/MatchFailed`, so the watcher and the client mirror work unchanged.
6. Settlement is bound to the relayer ([CTR-DEX-0009](../contracts/dex.md#CTR-DEX-0009)): the order names a `relayer`
   (0 = open, except Soroban, which has no open form, [NET-SOR-0010](soroban.md#NET-SOR-0010)) and the contract checks
   the submitter. BUILT on Sui (`dex.move:321`), Aptos (`dex.move:382`), Solana (`dex.rs:187`), NEAR
   ([NET-NEAR-0016](near.md#NET-NEAR-0016)) and Algorand ([NET-ALG-0011](algorand.md#NET-ALG-0011)); SPECIFIED for
   Cosmos (as built `Settle` does not check `info.sender` and `OrderParams` has no relayer,
   `cosmos/dex/src/lib.rs:29-34, 145`; fix: add `relayer` to `OrderParams`, `info.sender == relayer` when set),
   Soroban (as built `require_auth_for_args((order,))` binds only the order, not the counter-order, `maker_fill` or the
   submitter, `lib.rs:158-159`; fix: `relayer: Address` in `Order` + `relayer.require_auth()`) and GRAM (as built
   `receive(Match)` is open, `dex.tolk` `Match`; fix: optional `relayer` in `TradeParams`, compared with `sender()` at
   `Match` and on the hint path). Without it, a mempool watcher copies the auth entries, inserts its own pair and
   takes the taker's price improvement.

Accepted differences, which the adapter, matcher and client must know:

| Difference | Families |
|---|---|
| No partial fill (fill-or-kill orders only) | Cosmos, GRAM |
| No `minNonce` (bulk cancel) | Cosmos, Soroban, GRAM |
| IOC closes at its first fill (one maker, [NODE-DEX-0009](../node/dex-venue.md#NODE-DEX-0009)) | Sui, Aptos, Solana |
| One fee recipient for the whole DEX, not per market | Cosmos (`InstantiateMsg`), Soroban (`Key::FeeRecipient`) |
| One `fee_ppm`, no maker/taker split (`dex.rs:74-97`) | Solana |
| Minimum received measured **after** the DEX fee (EVM: `buyAmount`, target `receiveAmount`, gross) | Cosmos, GRAM |
| No on-chain self-trade check (the node still skips self-trades) | Cosmos, Soroban |
| No partial fill (fill-or-kill); a failed counter-leg **closes** the order (funds back), so clients bind orders to a relayer by default; no DEX fee | NEAR (escrow DEX) |
| No partial fill (fill-or-kill), both legs in one atomic call: a failed leg closes nothing; no DEX fee; a passkey-msig leg's auth is carried in a separate `carry` call | Algorand (stateless DEX) |

Non-EVM books are served after the venue moves into the node store ([CLI-APP-0021](../clients/app.md#CLI-APP-0021)).

## 12. Availability of component features

<a id="availability"></a>

- <a id="NET-ALL-0017"></a>**NET-ALL-0017** — **The asset suite is specified for EVM and Hedera only.** When: each
  other family gets its own short specification after the EVM+Hedera build and after its token-wrapper work, and must
  satisfy the asset-suite rulings or amend them explicitly ([contracts/asset-suite](../contracts/asset-suite.md));
  candidate native mechanisms below are named for that assessment only, and none is relied on.
- <a id="NET-ALL-0018"></a>**NET-ALL-0018** — **The sealed-bid tender ships on EVM and Hedera first** (owner): the same
  bytecode on HSCS — the tender verifies no signature, so no Hedera child is needed, and HIP-632 bidders are handled by
  the deposit token. Prerequisite EIP-1153 (`TLOAD`/`TSTORE`) for the reentrancy guard; it is not new, since every
  deposit token already needs it (`MetaTxCore.nonReentrant`, `MetaTxCore.sol:38-44`, inherited by the v2 tiers and
  the Hedera children; `ERC20MetaTx.sol:35-41` for v1); the deploy script probes `TSTORE` and refuses a chain without
  it (no storage-guard fallback). Cosmos, Soroban, Sui, Aptos, GRAM, Solana, NEAR and Algorand are PLANNED with the notes below
  ([contracts/tender](../contracts/tender.md)).
- <a id="NET-ALL-0019"></a>**NET-ALL-0019** — **Token wrappers v2 are EVM and Hedera only**; Move and Solana need no
  wrapper for gaslessness; Cosmos, Soroban, GRAM, NEAR and Algorand wrappers are PLANNED
  ([contracts/token-wrappers](../contracts/token-wrappers.md)).

| Component | EVM | Hedera | Cosmos | Soroban (Stellar, Pi) | Move (Aptos, Sui) | GRAM | Solana | NEAR | Algorand |
|---|---|---|---|---|---|---|---|---|---|
| Regulated module | SPECIFIED | SPECIFIED (HSCS contracts + HIP-632 + fail-closed HTS underlying checks; HTS-native tokens not used, owner) | PLANNED: CW20 variant with the same rules | PLANNED: SEP-41 variant; native flags (auth-required, clawback) to assess | PLANNED: native mechanisms to assess (Aptos FA `TransferRef` freeze/transfer; Sui regulated-coin deny list) | PLANNED: jetton master + wallet with order records | PLANNED: Token-2022 extensions to assess (permanent delegate, default frozen state, transfer hook) | PLANNED | PLANNED |
| ComplianceRegistry | SPECIFIED | SPECIFIED | PLANNED | PLANNED | PLANNED | PLANNED | PLANNED | PLANNED | PLANNED |
| VestingGrant, Distribution, ExchangeOffer | SPECIFIED | SPECIFIED | PLANNED | PLANNED | PLANNED (subject account holds any asset; contracts as Move modules) | PLANNED | PLANNED | PLANNED | PLANNED |
| Snapshot builder | SPECIFIED | SPECIFIED (same indexer) | with each family's token | 〃 | 〃 | 〃 | 〃 | 〃 | 〃 |
| Managed markets | SPECIFIED | SPECIFIED | where an order book exists | — | — | — | — | — | — |
| Sealed-bid tender | SPECIFIED | SPECIFIED (same bytecode on HSCS; the tender checks no signature, so no Hedera child; deposit token = Hedera v2 meta token; tight gas limit since HSCS charges ≥ 80 % of it) | PLANNED: contract holds the deposit; commit = the meta token's signed `Relay` op with a `pay` memo = `depositRef`, executed by the tender via submessage; commitment over `(chain_id, contract, tender, bidder, price, salt)` with SHA-256 | PLANNED: the bidder's `require_auth` entries for `commit_bid` (deposit = SAC/token `transfer` sub-invocation in the same auth tree); reveal/withdraw permissionless | PLANNED: tender object / resource; deposit coin moved by the relayer-submitted PTB / entry function under the bidder's signed op; time from `Clock` / `timestamp` | PLANNED: async — deposit arrives as a jetton `transfer_notification` with `forward_payload = (tenderId, commitment)`; reveal/withdraw are internal messages; bounce handling on refunds | PLANNED: program + PDA vault per tender; deposit through the token-program CPI under the bidder's precompile-verified op | PLANNED | PLANNED |
| Payee fee | EVM v2 | Hedera v2 | — | — | — | — | — | — | — |
| Gas sponsorship policy (node) | all | all | book and limit only | 〃 | 〃 | 〃 | 〃 | 〃 | 〃 |
| Token wrappers v2 | SPECIFIED | SPECIFIED ([hedera wrappers](hedera.md#wrappers)) | today `scaas-token` (CW20 + meta-op, `minter`, `initial_balances`, tier 1): tier 1 unchanged (gets `Burn` and minter renounce with its next version); wrapper of a bank denom (`info.funds`) or a CW20 (`Receive`) with the same rate/reserve rules and `wrap_rate_vectors.json`: PLANNED | today SEP-41 token + `pay`, admin `mint`, `burn` (tier 1): unchanged; wrapper of a Stellar Asset Contract (e.g. USDC): PLANNED | none needed (the subject `Account` holds any FA / `Coin<T>`; gasless for every asset) | today Tact jetton + custom wallet + `SignedOp`, admin `Mint` (tier 1): unchanged; third-party jettons cannot carry `SignedOp`, so a wrapper minter (receive `transfer_notification`, mint; unwrap with bounce handling) is the only gasless route: PLANNED, highest value of the three | none needed (the `SmartKeyAccount` PDA owns SPL token accounts for any mint) | PLANNED (no NEP-141 wrapper yet) | PLANNED (no ASA / ARC-200 wrapper yet) |
| Post-quantum Zether (PQZ) | BUILT. `PRECOMPILE` mode: any EVM chain whose client has the `PQZ` precompile and passes its self-test (no chain-id allowlist, owner ruling 2026-10-31); today the SCaaS testnet (precompile in our client); dev chains tests only (anvil cannot host the precompile, so forge mocks it with `vm.mockCall` on KAT inputs; end to end on a SCaaS testnet copy). `OFFCHAIN` mode: every other EVM chain ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)); per chain, [chain-support.md §3.2](chain-support.md#pq-confidential) | not built: refused in both modes (CTR-PQZ-0027), no disablement confirmed | not built: estimated ([§1.2](#families-non-evm)); Cosmos SDK private chains feasible later (Go module calling `libpqz` via cgo; own spec) | not built: the verify measured, does not fit; the key is stored unproven ([NET-SOR-0026](soroban.md#NET-SOR-0026)) | not built ([§1.2](#families-non-evm)) | not built ([§1.2](#families-non-evm)) | not built ([§1.2](#families-non-evm)) | not built ([§1.2](#families-non-evm)) | not built ([§1.2](#families-non-evm)) |
| Crypto-shredding commitments | keccak256 | keccak256 | SHA-256, tag `scaas.commit.sha256.v1` | 〃 | 〃 | 〃 | 〃 | 〃 | 〃 |

Common to all wrappers: token fees are `NONE` off EVM, so token-fee policies are EVM only (Hedera's code included); named meta-tx functions are
EVM/Hedera (non-EVM ops are already named — `pay`, `Relay{payload}`, `SignedOp`); a multi-underlying guardian and
rate timelock, when built elsewhere, follow the EVM rules verbatim. Payee fee is unavailable on v1, Zether and
non-EVM families; there the options are payee self-relay and sponsorship. Sponsorship cost fields apply on every
family and `signed_op` jobs match on the decoded op. Classical Zether feasibility per family:
[contracts/zether](../contracts/zether.md).
