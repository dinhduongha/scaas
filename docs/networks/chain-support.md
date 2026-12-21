# Chain support: one row per chain

What each chain has today, against the owner's rule for when the SDK work is done. One table, one place: other documents link
here. State read on 2026-11-22. SPECIFIED (a status table; each cell says what is built).

## 1. The rule (owner 2026-11-21, 2026-11-22)

Status: SPECIFIED.

- The SDK work is done only when **every row** has: node relay and node index, signing in `ua-rs`, `scaas-rpc` reads, `scaas-rpc`
  writes where they can be done, and SDK support.
- **Self-relay on every chain with a SCaaS contract** (owner 2026-11-22): a user's own native key submits a signed SCaaS
  operation, its own or one someone else signed and handed over (a payment to that user, for example), and pays the chain's
  gas fee and storage. It includes, on every such chain, reading the balance of the native coin that pays gas and signing and broadcasting a
  native transaction with the user's key.
- **A native column on every row** (owner 2026-11-22): the chain's own native account model, its balance read, a plain native
  transfer signed with the user's key and sent, apart from the SCaaS operations. So there is no native NEAR row and no native DOT
  row: NEAR's native account is the NEAR row's Native cell, and DOT's is the Polkadot Hub row's (the Substrate side, plain sr25519
  accounts; Hub's EVM side only maps onto them). Hub's Native read is BUILT (SDK plan T32's read part, before BTC's, as NEAR's was done); its Substrate sends are **deferred** (owner 2026-11-22). Native and Self-relay share
  the native transaction builder, the native balance read and the broadcast on each chain; Self-relay adds the signed SCaaS
  operation it carries.
- **Native BTC** keeps its row: no SCaaS contract exists there, so only its Native cell applies. Native accounts need no node
  relay or index. BTC is read through RPC: Esplora (address balances and history) and Bitcoin Core JSON-RPC (sends and
  cross-checks).
- **Zether, PQ and PQZ are status columns**, not part of the rule: their missing cells belong to each family's own rounds
  (`zether-<family>`, `ua-<family>`, a `pqz-<family>` round). The SDK's `confidential` module is required wherever the contract
  exists.
- **Contract deployment is not part of the rule.** A public chain deploys when its fork allows it (owner 2026-10-21;
  [NET-EVM-0006](evm.md#NET-EVM-0006)).
- **EVM tiers** ([NET-EVM-0020](evm.md#NET-EVM-0020), owner 2026-11-26): each EVM row names its chains' tier, **tier 1 in bold**
  (supports Glamsterdam: the SCaaS testnet, Sepolia), tier 2 plain (deployable once the chain raises its code size), *tier 3
  in italics* (not yet eligible). The tier is evm.md's; this table only repeats it.
- One row per chain, never a group; every EVM chain profile of `smartcontracts/evm/chain-uids.json` has its own row, its testnets in the
  same row, but Ethereum Classic, dropped by the owner on 2026-11-22 (decisions CLI-SDK-0032).

## 2. Legend

Status: SPECIFIED.

| Mark | Meaning |
|---|---|
| `B` | BUILT: code and tests exist |
| `B‡` | built; the deploy waits for the chain (its fork, or its code-size limit) |
| `P` | PLANNED: the named task covers it |
| `M` | MISSING: the named task or round is to build it |
| `n/a` | not applicable, for the reason in §4 |
| `deferred` | deferred by the owner (Polkadot Hub's Substrate sends, 2026-11-22) |
| `PRECOMPILE`, `OFFCHAIN` | column "PQZ + anonymity mode": which PQZ verification mode a PQZ token, and the PQZ pool on it, uses on the chain (§4, the note on that column) |
| `after the freeze (owner 2026-11-22)` | moved by the owner to after the freeze: this round's T41 is `evm`, `soroban` and `arweave` only; neither BUILT nor failed (decisions CLI-SDK-0032) |
| `disabled` | disabled by the owner (ARCH-POS-0018 confirmed: OP, Arbitrum, Base, Celo and Avalanche Fuji, the kinds above the chain's limit, 2026-11-22; classical Zether on an EVM chain without EIP-2537, 2026-12-21, [ARCH-POS-0046](../decisions/ARCH-POS-0046.md)) |
| `T<n>` | task T<n> of the SDK plan (`docs/superpowers/plans/2026-11-17-scaas-sdk.md`); `rpc T24.<x>` its `scaas-rpc` tasks |
| `CA-T<n>` | task T<n> of the chains-arweave plan (`docs/superpowers/plans/2026-11-21-avax-polkadot-arweave.md`) |
| `ARCH-POS-0018` | a software path to measure, or a disablement for the owner to confirm ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)) |
| `family round` | the family's own Zether, UA or PQZ round, outside this rule |

Columns: **Contract** the SCaaS contracts for the chain; **Relay** and **Index** the node's submit lanes and indexer; **Signing**
`ua-rs` signs what the chain verifies (a SCaaS operation; a native transfer is the Native column); **rpc read** and **rpc write**
`scaas-rpc` reads and direct broadcast; **SDK** the SDK's reads and writes on the chain; **Zether** classical Zether; **PQ** the PQ
UA kinds (ML-DSA, FN-DSA, SLH-DSA registration and verification, precompile or software); **PQZ** the PQ confidential token; **Self-relay** the user's own native key submits a signed SCaaS operation (its own, or one
handed to it) and pays the gas fee and storage, with the native coin's balance read and the native transaction signed and broadcast
by the SDK (§4); **Native** the chain's own native account: its balance read, a plain native transfer signed with the user's key
and sent (`(read B)`: the read is built, the send is not).

## 3. The matrix

Status: SPECIFIED.

| # | Chain (testnet in the same row) | Contract | Relay | Index | Signing | rpc read | rpc write | SDK | Zether | PQ | PQZ | PQZ + anonymity mode | Self-relay | Native |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | **scaas-testnet** (22779; tier 1) | B | B | B | B | B | B | B | B | B | B | `PRECOMPILE`, `OFFCHAIN` | B T41.evm | B |
| 2 | Ethereum L1: Ethereum mainnet (1; tier 2); **Sepolia** (tier 1); **Hoodi** (560048; tier 1, Glamsterdam since 2026-12-15, owner 2026-12-16); Holesky unreachable | B‡ | B | B | B | B | B | B | B‡ | B‡ | B‡ | `OFFCHAIN` | B T41.evm | B |
| 3 | BNB Smart Chain (56; tier 2); *testnet 97* (tier 3, not measured) | B‡ | B | B | B | B | B | B | B‡ | B‡ | B‡ | `OFFCHAIN` | B T41.evm | B |
| 4 | Polygon PoS (137; tier 2); *Amoy 80002* (tier 3, not measured) | B‡ | B | B | B | B | B | B | B‡ | B‡ | B‡ | `OFFCHAIN` | B T41.evm | B |
| 5 | *Base* (8453; tier 3); Base Sepolia (84532; tier 2) | B‡ | B | B | B | B | B | B | B‡ | B‡ (`mldsa44`, `mldsa65`, `mldsa87` disabled on Base mainnet) | B‡ (disabled on Base mainnet) | `OFFCHAIN` (Base Sepolia; disabled on Base mainnet) | B T41.evm | B |
| 6 | *Gnosis* (100; *Chiado* 10200; tier 3, not measured) | B‡ | B | B | B | B | B | B | B‡ | B‡ | B‡ | `OFFCHAIN` | B T41.evm | B |
| 7 | *Celo* (42220; *Celo Sepolia* 11142220; tier 3; Alfajores unreachable) | B‡ | B | B | B | B | B | B | B‡ | B‡ (`mldsa44`, `mldsa65`, `mldsa87` disabled) | disabled | disabled | B T41.evm | B |
| 9 | *OP Mainnet* (10; *OP Sepolia* 11155420; tier 3) | B‡ | B | B | B | B | B | B | B‡ | B‡ (`mldsa44`, `mldsa65`, `mldsa87` disabled) | disabled | disabled | B T41.evm | B |
| 10 | *Arbitrum One* (42161; *Arbitrum Sepolia* 421614; tier 3) | B‡ | B | B | B | B | B | B | B‡ | B‡ (`mldsa44`, `mldsa65`, `mldsa87` disabled) | disabled | disabled | B T41.evm | B |
| 11 | Linea (59144; Linea Sepolia 59141; tier 2) | B‡ | B | B | B | B | B | B | B‡ | B‡ | B‡ | `OFFCHAIN` | B T41.evm | B |
| 12 | *Hedera* (295; 296; tier 3, not yet eligible) | B‡ | B | B | B | B | B | B | disabled (no EIP-2537, ARCH-POS-0046) | M ARCH-POS-0018 | M ARCH-POS-0018 | n/a (PQZ refused in both modes, CTR-PQZ-0027) | B T41.evm (EVM side, a `hedera_ecdsa` payer; the native side's: after the freeze (owner 2026-11-22)) | B (EVM side; native side: after the freeze (owner 2026-11-22), T41.hedera read and ed25519 sends, gRPC-web by default, `tonic` under `fam-hedera-grpc`, owner Q-R5) |
| 13 | Avalanche C-Chain (43114; tier 2); *Fuji* (43113; tier 3) | B‡ | B | B | B | B | B | B | disabled (no EIP-2537, ARCH-POS-0046) | B‡ (`mldsa44`, `mldsa65`, `mldsa87` disabled on Fuji) | B‡ (disabled on Fuji) | `OFFCHAIN` (C-Chain; disabled on Fuji) | B T41.evm | B |
| 14 | *Polkadot Hub* (EVM and Substrate sides; *Paseo*; tier 3; Westend dropped, owner 2026-11-22) | B‡ | P CA-T14 | B | B | B (`max_tx_gas`: P CA-T14) | B | B (`max_tx_gas`: P CA-T14) | disabled (no EIP-2537, CA-T12; ARCH-POS-0046) | P CA-T13 | P CA-T14 | `OFFCHAIN` (P CA-T14) | P CA-T14 (its `max_tx_gas` from T13's Paseo measurement, on the owner's word) | after the freeze (owner 2026-11-22) (read B; T41.dot's sends) |
| 15 | Moonbeam (Moonbase Alpha; tier 2) | B‡ | B | B | B | B (pinned reads refused: `pinnedReads` false) | B | B (pinned reads refused: the chain profile's `pinned_reads` false, owner 2026-11-22) | B‡ | B‡ (T15 checks its storage gas) | B‡ (T15) | `OFFCHAIN` | B T41.evm (pinned reads refused, plain reads) | B |
| 16 | NEAR (SCaaS family) | B | B | B | B | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | P `ua-near` | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 17 | Algorand | B | B | B | B | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | P `ua-algorand` | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 18 | Cosmos (CosmWasm) | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | M family round | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 19 | Aptos | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | M family round | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 20 | Solana | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | M family round | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 21 | Soroban (Stellar; Pi) | B | B | B | B T27.soroban | B | B T30.soroban | B T28, T29.soroban | P `zether-soroban` | M family round | M family round | M family round | B T41.soroban | B T41.soroban |
| 22 | Sui | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | M family round | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 23 | TON (GRAM) | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | M family round | M family round | M family round | M family round | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 24 | native BTC (no SCaaS contract) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | after the freeze (owner 2026-11-22): T35 (sign), T36 (send; its reads B), T37 (SDK) |
| 25 | Arweave (store) | n/a | n/a | n/a | B | B | B | B | n/a | n/a | n/a | n/a | n/a | B |
| 26 | Internet Computer (ICP; no public test network) | P `ua-icp` | P `ua-icp` | P `ua-icp` | P `ua-icp` | P `ua-icp` | M family SDK slice | P `ua-icp` (chain profile, balance reads; writes: M family SDK slice) | M family round | P `ua-icp` | M family round | M family round | M family SDK slice | M family SDK slice |


Row 8 (Ethereum Classic, 61; Mordor 63) is removed: the owner dropped ETC on 2026-11-22 (decisions CLI-SDK-0032: ETC has no
finalized block); its chain profiles are in `smartcontracts/evm/legacy/chains/`. The other rows keep their numbers.

Counts (25 rows; row 26, ICP, added 2026-12-03 as SPECIFIED, nothing built): Contract B 22 (13 B‡), P 1, n/a 2. Relay B 21, P 2, n/a 2. Index B 22, P 1, n/a 2. Signing B 18, P 1, after the freeze 5, n/a 1. rpc read B 23, P 1, n/a 1. rpc write B 16, M 1, after the freeze 7, n/a 1. SDK B 16, P 1, after the freeze 7, n/a 1. Zether B 11 (10 B‡), P 1, M 8, disabled 3, n/a 2. PQ B 12 (11 B‡; on 5 of them kinds disabled), P 4, M 7, n/a 2. PQZ B 9 (8 B‡; on 2 of them disabled on one network), P 1, M 10, disabled 3, n/a 2. Self-relay B 14, P 1, M 1, after the freeze 7, n/a 2. Native B 15, M 1, after the freeze 9 (8 of them with the read built).

**SDK plan T39's re-read (2026-11-22, at `origin/ua-rs-sign` fe435934b).** This round's T41 is `evm`, `soroban` and `arweave` only
(owner 2026-11-22: this round's T41 is only the current slices, the rest after the freeze; decisions CLI-SDK-0032); the other families' cells read "after the freeze", counted as neither BUILT nor failed.
chains-arweave's node tasks: CA-T3 BUILT and merged (`[[chains]] max_inflight`, `Breaker::below_cost`, their tests); CA-T9 BUILT
and merged (`guard.rs` `Rule::ChatStore` for `pqchatstore`, the code hash at the final block, tests
`a_pqchatstore_job_runs_on_the_pinned_code_under_the_lane_policy` and `a_pqchatstore_pass_is_read_at_the_final_block_and_not_kept_for_ever`);
CA-T14 not built: it takes T13's Paseo measurement, a deploy on the owner's word. The rule's cells still `P` in this round's
scope, each with what it waits for: Polkadot Hub's Relay, the `max_tx_gas` parts of rpc read and SDK, and Self-relay (CA-T14).
Moonbeam's SDK and Self-relay waited for the SDK's `pinnedReads` wiring: BUILT on 2026-11-22 (owner: done at once,
with sdk-binding), a `ChainProfile` field `pinned_reads` through every binding.
Soroban's Self-relay and Native cells ran on a local Protocol 30 network too (plan T39: a hand-off landed by the payee, the blob
then `ImportConsumed`, an own op self-relayed from another key of the same seed, a native XLM send); a self-relay paid by the
op's own subject key is open for the Soroban round (the simulation's `SourceAccount` auth entry, refused by `scaas-rpc`).
`pqvault-core` (merged at b0ee76349; [CLI-PQV-0014](../decisions/CLI-PQV-0014.md), [CLI-PQV-0015](../decisions/CLI-PQV-0015.md)) is
an app core above the SDK, not a column: it reaches chains only through the SDK's EVM calls (`read_app`, the PqVault signing
calls, the KEM wrap, the generic KEM key rotation `Account::prepare_set_kem_key`), tested on anvil with a two-generation
registry line, so it adds no cell and moves none; on the other families it waits for their SDK writes (after the freeze).

## 4. Notes on the cells

- **PQZ + anonymity mode** (owner 2026-12-16; SPECIFIED). `PRECOMPILE`: the chain runs the `PQZ` precompile, so a PQZ token may verify on chain and its release carries a `PqzKeyVerifier`; today only the SCaaS testnet. `OFFCHAIN`: no `PQZ` precompile, so the PQZ release takes `env.deps = [0]` and only `OFFCHAIN` tokens initialize, a verifier UA's verdict standing in for the on-chain check ([pqz-offchain-releases](evm.md#pqz-offchain-releases), [CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)). The PQZ pool (anonymity) follows its token's mode: a `PRECOMPILE` token takes it where the precompile's pool self-test (op 15) passes, an `OFFCHAIN` token under the `CUSTOM` association mode only ([PQP-0060](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0060)); the pool's contracts are built on the `pqz-pool-l2` branch, not yet in `dev`. `disabled`: the chain profile's `disabledKinds` holds `pqz` (the PQZ cell's reason). The Zether pool is not in this column: it needs EIP-2537 and has no software path ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md)), as the Zether cell says.

Status: SPECIFIED.

- **EVM rows 2–15.** The contracts, the node's EVM runner and indexer, `ua-rs`'s `EvmTx` and `scaas-rpc`'s EVM reader serve every
  EVM chain by chain profile values. Base, Celo and OP charge the OP Stack L1 data fee: the node prices it (`params.l1_fee =
  "op-stack"`) and the SDK's quote adds it (SDK plan T38: the chain profile's `l1_fee = OpStack`, `GasPriceOracle.getL1Fee` over the
  unsigned transaction read at the quote's block, again over the signed calldata at `submit`; `FeeAboveCap` counts it); their
  `chain-profile.json` files carry `"l1Fee": "op-stack"`.
- **Rows 2 and 9–11 (SDK plan T40).** `draft` chain profiles in `smartcontracts/evm/src/chains/<key>/chain-profile.json` ([evm.md](evm.md));
  `scaas-rpc` tests per chain profile (the chain pair check, a `finalized` read pinned by hash) and the SDK's (each chain profile loads, a
  native send's type follows the base fee, a disabled kind refused). The probes' first sample (2026-11-22,
  `clients/scaas-rpc/runs/2026-11-22-evm-probes-summary.txt`) decides Zether, PQ and PQZ: EIP-2537 is present on 2, 9, 10 and 11
  (`B‡`, the precompile path). PQ by accounts.md's MD-5 rule (regular × 1.05 < 2^24, (regular + state) × 1.05 within the
  chain's transaction or block limit) on each kind's largest transaction: every kind fits Ethereum (60 M, Sepolia 200 M) and
  Linea (2,000 M); on OP (block 40 M) and Arbitrum (a transaction at most 32 M) the ML-DSA cache's largest part does not
  (`mldsa44` 41.5 M, `mldsa65` 43.5 M, `mldsa87` 45.6 M with state gas) and PQZ does not (an operation about 43 M,
  `storePqzPop` 49.1 M at `n2304-kmax4096`): the owner disabled exactly those there on 2026-11-22 (ARCH-POS-0018 confirmed,
  decisions CLI-SDK-0032; each chain profile's `disabledKinds`, the SDK's `KindDisabled`); `fndsa512`, `slhdsa128s` and `fndsa1024`
  fit and stay. The same rule and ruling on Base mainnet (block 40 M) and Celo (block 30 M, mainnet and Sepolia): `mldsa44`,
  `mldsa65`, `mldsa87` and PQZ disabled; on Base Sepolia (block 120 M) every kind fits and none is disabled. Row 8 (ETC) was dropped by the owner the same day. OP's SDK and Native cells take T38's L1 fee. Arbitrum's and Linea's
  (rows 10, 11; T26 B2-1, decisions (140)): the chain profile's `"l1Fee": "in-estimate"` is `L1Fee::InEstimate` (a table-quoted
  self-relay's gas limit adds `NodeInterface.gasEstimateL1Component` over its calldata, with the margin; a native send's
  `eth_estimateGas` holds the L1 part already) and `"linea"` is `L1Fee::Linea` (the fees are `linea_estimateGas`'s over the
  transaction, never below the chain's own); `tests/l1_fee.rs`, `src/op/tests.rs`.
- **Hedera (row 12), `B‡`, tier 3: not yet eligible** ([NET-EVM-0020](evm.md#NET-EVM-0020)). Its gas limit is small (each
  transaction within 15 M gas, below EIP-7825's 2^24), and the token kinds, the DEX, the registry pair and the factory do not
  fit it until it raises its code size (owner 2026-11-09; the public Hedera testnet refused runtime above 24,576 B); a small
  contract that needs none of them can deploy. Nothing is deployed on Hedera; the code behind `IS_HEDERA` (HIP-632, HTS
  `0x167`, `HederaMandateWallet`) stays unchanged (owner 2026-11-26). HCS is outside the EVM and has no code here. Classical Zether needs EIP-2537 ([CTR-ZTH-0032](../contracts/zether.md#CTR-ZTH-0032)),
  which HSCS lacks: a confirmed disablement since 2026-12-21 ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md)).
  PQZ is refused there ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)) and `mldsa87` does not fit the 10.5 M verify
  budget: neither of these two is a confirmed disablement under ARCH-POS-0018, so each waits for its numbers.
- **Avalanche, Polkadot Hub, Moonbeam (rows 13–15).** Draft chain profiles (chains-arweave T2, T11; `src/chains/<key>/`) with their
  `scaas-rpc` and SDK chain profile tests, the node's lanes and indexer audited (T3: `max_inflight` and the in-flight cost alert
  built; the rest held), and one sample of every probe (T12; `clients/scaas-rpc/runs/2026-11-22-evm-probes-summary.txt`).
  Relay, Index, rpc and SDK are the chain-neutral EVM code on these chain profiles, tested against fakes answering each chain profile's
  identity, no deploy: every chain profile stays `draft` until NET-EVM-0019's windows pass. The owner's answers of 2026-11-22
  ([ARCH-POS-0020](../decisions/ARCH-POS-0020.md)): Hub's identity is its Substrate genesis (its eth-rpc serves no block 0 on
  mainnet and Paseo, so each endpoint needs a checkpoint); Moonbeam's pinned reads are not trusted (H2: a made-up block hash
  answered), so `scaas-rpc` refuses them there; Westend Hub is dropped; Moonbeam mainnet needs an independent second source
  before any deploy; Fuji disables `mldsa44`, `mldsa65`, `mldsa87` and PQZ (above its 32 M block), C-Chain keeps every kind.
  Avalanche and Hub have no EIP-2537: classical Zether is refused there, with no software BLS12-381 path (owner
  2026-12-21, [ARCH-POS-0046](../decisions/ARCH-POS-0046.md)). Hub's gas is no Ethereum gas:
  its relay cap, PQ and PQZ cells wait for the Paseo measurement (T13, a deploy, on the owner's word) and T14.
- **SCaaS families (rows 16–23).** The node relays and indexes all eight (the job API's pull path); the public gateway door
  (`POST /v1/ops`, SDK plan T28) takes Soroban only, keyed on the digest the node rebuilds; the other seven are
  `FAMILY_NOT_SUPPORTED` there until their slice builds the node-side digest (after the freeze). The SDK reads balances on all eight (plan T24; TON last, T24.ton); its writes are BUILT on Soroban (T28, T29.soroban) and after the freeze on the other seven (owner 2026-11-22). `ua-rs` signs NEAR's, Algorand's and Soroban's operations (T27.soroban); the other five families' envelopes are after the freeze. TON's paths other
  than the job API's pull path stay blocked until the forward-TON cap lands ([NET-TON-0014](ton.md#NET-TON-0014)).
- **Native BTC (row 24).** No SCaaS contract, so every column but Native is n/a (owner 2026-11-22; Relay and Index were n/a by the
  owner's rule of 2026-11-21). Its Native cell: `ua-rs` `BitcoinTx` (SDK plan T35), the `scaas-rpc` `bitcoin` module (T36: Esplora
  reads, Bitcoin Core sends and cross-checks), the SDK's balance, UTXOs, history and send (T37).
- **Native (column 12).** EVM rows: the native coin through the EVM account, `balances`' `native` and `prepare_native_send`
  (BUILT, SDK spec §8.5) wherever the row's chain profile and SDK are (rows 1–7, 9–12; HBAR through the JSON-RPC Relay with an
  `hedera_ecdsa` account; Hedera's native side, `0.0.x` accounts with ed25519 keys, HBAR and HTS under `fam-hedera`: mirror-node
  reads and the HAPI format PLANNED (SDK plan T41.hedera, HCS T43), its broadcast gRPC-web by default and `tonic` gRPC under `fam-hedera-grpc`, the owner's answer to SDK spec Q-R5), else the row's chain profile task (T38, T40, chains-arweave CA-T2,
  CA-T11). Polkadot Hub (row 14): the Substrate side, plain sr25519 accounts (`ua-rs` sr25519, CLI-SGN-0053), `System.Account`
  reads (BUILT: SDK plan T32's read part, before T36, owner 2026-11-22; `scaas-rpc` `substrate`, the chain profile's
  `FamilyParams::Substrate`, `balances` of an SS58 id; tested on answers recorded from Westend Asset Hub, the public Paseo Hub
  endpoints answering no plain HTTP JSON-RPC that day) and a Substrate transfer extrinsic (T33, T34: deferred, owner
  2026-11-22); this is DOT's native account, and the former native DOT row now lives here. NEAR (row 16): the former native NEAR row, `view_account`'s `amount` (BUILT, T24.near) and
  the native transfer (the former T31, now in T41.near). The other seven families: the account of the native coin that pays gas (ALGO, the Cosmos
  chain's denom, APT, SOL, XLM, SUI, GRAM), its balance BUILT by T24; XLM's send BUILT (T41.soroban), the other six sends after
  the freeze (owner 2026-11-22), in T41.<family> on the builder that Self-relay uses (Algorand also needs its key network in `ua-rs`).
- **Self-relay (column 11).** Contracts: every family lets any account submit an operation whose `relayer` is unbound, and an
  operation bound to an account lets that account submit: EVM `MetaTxLib.canon` zeroes an unbound relayer and fee recipient,
  and the payee may self-relay with token fee 0, paying the gas fee itself ([CTR-MTX-0008](../contracts/metatx.md#CTR-MTX-0008), "payee self-relay",
  [metatx §12](../contracts/metatx.md#payers)); NEAR `relayer: Option<AccountId>` against the predecessor, storage from the
  submitter's attached deposit ([NET-NEAR-0009](near.md#NET-NEAR-0009)); Algorand `relayer` zero = any, the MBR paid by a payment
  in the submitter's group ([NET-ALG-0002](algorand.md#NET-ALG-0002)); Cosmos `relayer` empty = any, else `info.sender`; Aptos and
  Sui `@0x0` = any, else the sender; Solana `relayer` 0 = any, else exactly the fee payer, who pays the lane PDA's rent
  (refunded to it at `prune`) and any missing ATA; Soroban's `pay` is unbound (the host does not bind the transaction
  source); TON `relayer` = `addr_none` or the sending wallet. So no contract change is needed. On EVM the SDK self-relays the
  holder's **own** operations (`SubmitPath::SelfRelay`) and, since T41.evm, the hand-off: `Op::hand_off` signs and writes the
  row, `Op::import_signed` checks the blob in order and relays it by the payee's key, an `evm` or `hedera_ecdsa` payer
  (decisions CLI-SDK-0033 (49)); BUILT on every EVM row whose chain profile and SDK are. On Soroban the self-relay, the hand-off and the native XLM send are BUILT (T41.soroban); on the other seven families the SDK has
  the native balance read (T24) and no native transaction and no self-relay path: after the freeze (owner 2026-11-22;
  T41.<family>, which also builds the Native column's send on the same builder). Design: SDK spec §27.5.
- **The PQZ anonymity pool on an EVM chain** (BUILT on branch `pqz-pool-l2`, UNAUDITED;
  [pq-zero-knowledge.md §9.9](../contracts/pq-zero-knowledge.md#pqz-pool)). A chain with the PQZ cell gets the pool
  releases of kinds 4, 5, 12, 13 by `deploy.sh evm` under one rule: the sink key stored once per chain and set, and the
  publish order of PWR-0016. A chain whose precompile answers this set's self-test publishes kinds 4 and 5 once the pool
  schedule is in force (op 15); a chain without the precompile publishes them under the env that names no
  `PqzKeyVerifier` (the software path, [ARCH-POS-0018](../decisions/ARCH-POS-0018.md)), never by dropping a verifier
  from an env. Each kind's pool creation is about 1.0 M to 1.4 M regular gas and 4.3 M to 6.5 M regular + state in
  forge (op 15 unpriced), within every chain profile's block of this table; the per-chain rows are Task 28's.
- **ICP (row 26).** SPECIFIED, nothing built ([icp.md](icp.md)): the `ua-icp` round covers the canisters, the node's relay and index, `ua-rs` signing, `scaas-rpc` reads, the SDK's chain profile and balance reads, and every PQ kind (verified in wasm); `scaas-rpc` writes, the SDK's writes, Self-relay and the native ICP coin belong to the family's SDK slice; Zether and PQZ to `zether-icp` and `pqz-icp` (owner 2026-12-03: later rounds). On ICP the canister pays for execution, so Self-relay there means a user's own principal with cycles credit ([NET-ICP-0010](icp.md#NET-ICP-0010)).
- **Arweave (row 25).** A store: no SCaaS contract, and a client posts its signed item to a bundler and reads from gateways itself,
  so the node has nothing to relay or index; Self-relay is n/a (no SCaaS operation; the client pays for its own item); Native is
  the user's Arweave key signing and posting its own items (chains-arweave CA-T17, CA-T19, CA-T20).

The evidence for every cell (file and line) and the designs for the missing ones are in the SDK spec, §27
(`docs/superpowers/specs/2026-11-17-scaas-sdk.md`).
