# Chain support: one row per chain

What each chain has today: against the owner's rule for when the SDK work is done ([§3.1](#rule-columns)), and its
post-quantum and confidential state ([§3.2](#pq-confidential)). One place: other documents link here. The rule's columns were
read on 2026-11-22; the post-quantum and confidential columns on 2026-12-26, at `dev` `7abe683cf`. SPECIFIED (a status table;
each cell says what is built).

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
- **Zether, the PQ signature kinds, PQZ and the two anonymity pools are status columns** ([§3.2](#pq-confidential)), not part
  of the rule: their missing cells belong to each family's own rounds (`zether-<family>`, `ua-<family>`, a `pqz-<family>`
  round). Every family aims at all of them ([ARCH-POS-0040](../decisions/ARCH-POS-0040.md)): a cell that is not built says
  what is known (measured, estimated, not surveyed), never "no such kind". The SDK's `confidential` module is required
  wherever the contract exists.
- **Contract deployment is not part of the rule.** A public chain deploys when its fork allows it (owner 2026-10-21;
  [NET-EVM-0006](evm.md#NET-EVM-0006)).
- **EVM tiers** ([NET-EVM-0020](evm.md#NET-EVM-0020), owner 2026-11-26): each EVM row names its chains' tier, **tier 1 in bold**
  (supports Glamsterdam: the SCaaS testnet, Sepolia), tier 2 plain (deployable once the chain raises its code size), *tier 3
  in italics* (not yet eligible). The tier is evm.md's; this table only repeats it.
- One row per chain, never a group; every EVM chain profile of `smartcontracts/evm/chain-uids.json` has its own row, its testnets in the
  same row, but Ethereum Classic, dropped by the owner on 2026-11-22 (decisions CLI-SDK-0032). Rows 27 to 30 (opBNB, Monad,
  Sei, TRON) are the chains [networks README §1](README.md#families-and-chains) lists beside these; the rule predates them
  ([§4](#4-notes-on-the-cells), rows 27 to 30).

## 2. Legend

Status: SPECIFIED.

| Mark | Meaning |
|---|---|
| `B` | BUILT: code and tests exist |
| `B‡` | built; the deploy waits for the chain (its fork, or its code-size limit) |
| `P` | PLANNED: the named task covers it |
| `M` | MISSING: the named task or round is to build it; in §3.2 an `M` with no name is the family's own round |
| `fits` | §3.2, after `B‡`: the kind's largest transaction fits the chain's limits, by one probe sample (2026-11-22), by evm.md's block figure or by the deploy rule's calculation; not deployed and not run on that chain |
| `record` | §3.2: the key is stored in contract state, marked relayer-checked or unproven; the chain verifies nothing of it and it never signs |
| `host fn`, `opcode` | §3.2: the note named in §4 found a host function or opcode of the chain that verifies the kind; no SCaaS code calls it |
| `no fit` | §3.2: measured, does not fit the chain's limit |
| `est.` | §3.2: estimated or reasoned in the note named in §4; nothing ran on that chain. `est. fits`, `est. no fit` where the note concludes |
| `n/m` | not measured: the limit or cost that decides the cell was not read |
| `n/s` | not surveyed: nobody looked. Never "no such kind" ([ARCH-POS-0040](../decisions/ARCH-POS-0040.md)) |
| `n/a` | not applicable, for the reason in §4 |
| `deferred` | deferred by the owner (Polkadot Hub's Substrate sends, 2026-11-22) |
| `PRECOMPILE`, `OFFCHAIN` | §3.2.1 column "PQZ mode": which PQZ verification mode a PQZ token, and the PQZ pool on it, uses on the chain (§4.1, the note on that column) |
| `after the freeze (owner 2026-11-22)` | moved by the owner to after the freeze: this round's T41 is `evm`, `soroban` and `arweave` only; neither BUILT nor failed (decisions CLI-SDK-0032) |
| `disabled` | disabled by the owner (ARCH-POS-0018 confirmed: OP, Arbitrum, Base, Celo and Avalanche Fuji, the kinds above the chain's limit, 2026-11-22; classical Zether and the Zether pool on an EVM chain without EIP-2537, 2026-12-21, [ARCH-POS-0046](../decisions/ARCH-POS-0046.md)) |
| `T<n>` | task T<n> of the SDK plan (`docs/superpowers/plans/2026-11-17-scaas-sdk.md`); `rpc T24.<x>` its `scaas-rpc` tasks |
| `CA-T<n>` | task T<n> of the chains-arweave plan (`docs/superpowers/plans/2026-11-21-avax-polkadot-arweave.md`) |
| `ARCH-POS-0018` | a software path to measure, or a disablement for the owner to confirm ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)) |
| `family round` | the family's own Zether, UA or PQZ round, outside this rule |

Columns of §3.1: **Contract** the SCaaS contracts for the chain; **Relay** and **Index** the node's submit lanes and indexer;
**Signing** `ua-rs` signs what the chain verifies (a SCaaS operation; a native transfer is the Native column); **rpc read** and
**rpc write** `scaas-rpc` reads and direct broadcast; **SDK** the SDK's reads and writes on the chain; **Self-relay** the user's
own native key submits a signed SCaaS operation (its own, or one handed to it) and pays the gas fee and storage, with the native
coin's balance read and the native transaction signed and broadcast by the SDK (§4); **Native** the chain's own native account:
its balance read, a plain native transfer signed with the user's key and sent (`(read B)`: the read is built, the send is not).

Columns of §3.2, each the registration and the on-chain verification of what it names, by precompile, host function or software:
**ML-DSA** the UA kinds `mldsa44`, `mldsa65`, `mldsa87`; **FN-DSA** `fndsa512`, `fndsa1024`; **SLH-DSA** `slhdsa128s`; **Zether**
classical Zether (BLS12-381, not post-quantum); **Zether pool** its anonymity pool; **PQZ pool** the PQZ anonymity pool. PQZ, the PQ confidential
token, has two columns in each table: in §3.2.1 (EVM) **PQZ**, the token, and **PQZ mode**, the verification mode a PQZ token takes there; in
§3.2.2 (non-EVM) **PQZ proof on chain**, the state of verifying its proof on the chain, and **PQZ OFFCHAIN path**, the state of
the `OFFCHAIN` path. Zether and PQZ are separate items, and so are their pools.

## 3. The matrix

Status: SPECIFIED. Two parts with the same rows: the rule's columns, then the post-quantum and confidential
columns, those in two tables (EVM, non-EVM).

### <a id="rule-columns"></a>3.1 The rule's columns

Status: SPECIFIED.

| # | Chain (testnet in the same row) | Contract | Relay | Index | Signing | rpc read | rpc write | SDK | Self-relay | Native |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **scaas-testnet** (22779; tier 1) | B | B | B | B | B | B | B | B T41.evm | B |
| 2 | Ethereum L1: Ethereum mainnet (1; tier 2); **Sepolia** (tier 1); **Hoodi** (560048; tier 1, Glamsterdam since 2026-12-15, owner 2026-12-16); Holesky unreachable | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 3 | BNB Smart Chain (56; tier 2); *testnet 97* (tier 3, not measured) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 4 | Polygon PoS (137; tier 2); *Amoy 80002* (tier 3, not measured) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 5 | *Base* (8453; tier 3); Base Sepolia (84532; tier 2) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 6 | *Gnosis* (100; *Chiado* 10200; tier 3, not measured) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 7 | *Celo* (42220; *Celo Sepolia* 11142220; tier 3; Alfajores unreachable) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 9 | *OP Mainnet* (10; *OP Sepolia* 11155420; tier 3) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 10 | *Arbitrum One* (42161; *Arbitrum Sepolia* 421614; tier 3) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 11 | Linea (59144; Linea Sepolia 59141; tier 2) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 12 | *Hedera* (295; 296; tier 3, not yet eligible) | B‡ | B | B | B | B | B | B | B T41.evm (EVM side, a `hedera_ecdsa` payer; the native side's: after the freeze (owner 2026-11-22)) | B (EVM side; native side: after the freeze (owner 2026-11-22), T41.hedera read and ed25519 sends, gRPC-web by default, `tonic` under `fam-hedera-grpc`, owner Q-R5) |
| 13 | Avalanche C-Chain (43114; tier 2); *Fuji* (43113; tier 3) | B‡ | B | B | B | B | B | B | B T41.evm | B |
| 14 | *Polkadot Hub* (EVM and Substrate sides; *Paseo*; tier 3; Westend dropped, owner 2026-11-22) | B‡ | P CA-T14 | B | B | B (`max_tx_gas`: P CA-T14) | B | B (`max_tx_gas`: P CA-T14) | P CA-T14 (its `max_tx_gas` from T13's Paseo measurement, on the owner's word) | after the freeze (owner 2026-11-22) (read B; T41.dot's sends) |
| 15 | Moonbeam (Moonbase Alpha; tier 2) | B‡ | B | B | B | B (pinned reads refused: `pinnedReads` false) | B | B (pinned reads refused: the chain profile's `pinned_reads` false, owner 2026-11-22) | B T41.evm (pinned reads refused, plain reads) | B |
| 16 | NEAR (SCaaS family) | B | B | B | B | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 17 | Algorand | B | B | B | B | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 18 | Cosmos (CosmWasm) | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 19 | Aptos | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 20 | Solana | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 21 | Soroban (Stellar; Pi) | B | B | B | B T27.soroban | B | B T30.soroban | B T28, T29.soroban | B T41.soroban | B T41.soroban |
| 22 | Sui | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 23 | TON (GRAM) | B | B | B | after the freeze (owner 2026-11-22) | B | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) | after the freeze (owner 2026-11-22) (read B) |
| 24 | native BTC (no SCaaS contract) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | after the freeze (owner 2026-11-22): T35 (sign), T36 (send; its reads B), T37 (SDK) |
| 25 | Arweave (store) | n/a | n/a | n/a | B | B | B | B | n/a | B |
| 26 | Internet Computer (ICP; no public test network) | P `ua-icp` | P `ua-icp` | P `ua-icp` | P `ua-icp` | P `ua-icp` | M family SDK slice | P `ua-icp` (chain profile, balance reads; writes: M family SDK slice) | M family SDK slice | M family SDK slice |
| 27 | *opBNB* (204; *opBNB testnet* 5611; tier 3, not measured) | n/m | n/m | n/m | n/m | n/m | n/m | n/m | n/m | n/m |
| 28 | Monad (EVM; no chain id read, no tier) | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |
| 29 | Sei (EVM side; no chain id read, no tier; its CosmWasm side belongs to row 18's family) | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |
| 30 | TRON (TVM, its own family; mainnet, Nile, Shasta) | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |


Row 8 (Ethereum Classic, 61; Mordor 63) is removed: the owner dropped ETC on 2026-11-22 (decisions CLI-SDK-0032: ETC has no
finalized block); its chain profiles are in `smartcontracts/evm/legacy/chains/`. The other rows keep their numbers.

Counts (29 rows: 1 to 30 without row 8; row 26, ICP, added 2026-12-03 as SPECIFIED; rows 27 to 30 added 2026-12-25, no cell of theirs built), by each cell's first mark: Contract B 22 (13 B‡), P 1, n/a 2, n/m 1, n/s 3. Relay B 21, P 2, n/a 2, n/m 1, n/s 3. Index B 22, P 1, n/a 2, n/m 1, n/s 3. Signing B 18, P 1, after the freeze 5, n/a 1, n/m 1, n/s 3. rpc read B 23, P 1, n/a 1, n/m 1, n/s 3. rpc write B 16, M 1, after the freeze 7, n/a 1, n/m 1, n/s 3. SDK B 16, P 1, after the freeze 7, n/a 1, n/m 1, n/s 3. Self-relay B 14, P 1, M 1, after the freeze 7, n/a 2, n/m 1, n/s 3. Native B 15, M 1, after the freeze 9, n/m 1, n/s 3.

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

### <a id="pq-confidential"></a>3.2 Post-quantum and confidential columns

Status: SPECIFIED (a status table). Read on 2026-12-26 at `dev` `7abe683cf`, each cell from the evidence named in
[§4](#4-notes-on-the-cells). `B` and `B‡` are code and tests in this tree, UNAUDITED unless an audit round's ledger covers the
code at its commit; they say nothing of what a chain carries today (no chain was read for this table). The full chain names,
ids and tiers are in §3.1.

#### <a id="pq-confidential-evm"></a>3.2.1 EVM

Status: SPECIFIED (a status table; notes in [§4.1](#notes-pq-evm)).

| # | Chain | ML-DSA | FN-DSA | SLH-DSA | Zether | Zether pool | PQZ | PQZ mode | PQZ pool |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **scaas-testnet** | B | B | B | B | B | B | `PRECOMPILE`, `OFFCHAIN` | B |
| 2 | Ethereum, **Sepolia**, **Hoodi** | B‡ fits | B‡ fits | B‡ fits | B‡ | B‡ | B‡ | `OFFCHAIN` | B‡ |
| 3 | BNB Smart Chain, *testnet* | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | `OFFCHAIN` | B‡ n/m |
| 4 | Polygon PoS, *Amoy* | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | B‡ n/m | `OFFCHAIN` | B‡ n/m |
| 5 | *Base*, Base Sepolia | disabled (Base); B‡ fits (Base Sepolia) | B‡ fits | B‡ fits | B‡ | B‡ | disabled (Base); B‡ (Base Sepolia) | `OFFCHAIN` (Base Sepolia) | disabled (Base); B‡ (Base Sepolia) |
| 6 | *Gnosis*, *Chiado* | B‡ n/m | B‡ n/m | B‡ n/m | B‡ | B‡ | B‡ n/m | `OFFCHAIN` | B‡ n/m |
| 7 | *Celo*, *Celo Sepolia* | disabled | B‡ fits | B‡ fits | B‡ | B‡ | disabled | disabled | disabled |
| 9 | *OP Mainnet*, *OP Sepolia* | disabled | B‡ fits | B‡ fits | B‡ | B‡ | disabled | disabled | disabled |
| 10 | *Arbitrum One*, *Arbitrum Sepolia* | disabled | B‡ fits | B‡ fits | B‡ | B‡ | disabled | disabled | disabled |
| 11 | Linea, Linea Sepolia | B‡ fits | B‡ fits | B‡ fits | B‡ | B‡ | B‡ | `OFFCHAIN` | B‡ |
| 12 | *Hedera* | M ARCH-POS-0018 | B‡ fits | B‡ fits | disabled | disabled | M ARCH-POS-0018 (refused in both modes) | n/a | M ARCH-POS-0018 |
| 13 | Avalanche C-Chain, *Fuji* | B‡ fits (C-Chain); disabled (Fuji) | B‡ fits | B‡ fits | disabled | disabled | B‡ (C-Chain); disabled (Fuji) | `OFFCHAIN` (C-Chain) | B‡ (C-Chain); disabled (Fuji) |
| 14 | *Polkadot Hub*, *Paseo* | P CA-T13 | P CA-T13 | P CA-T13 | disabled | disabled | P CA-T14 | `OFFCHAIN` (P CA-T14) | P CA-T14 |
| 15 | Moonbeam, Moonbase Alpha | B‡ fits | B‡ fits | B‡ fits | B‡ | B‡ | B‡ | `OFFCHAIN` | B‡ |
| 27 | *opBNB* | n/m | n/m | n/m | n/m | n/m | n/m | n/m | n/m |
| 28 | Monad | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |
| 29 | Sei (EVM side) | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |

Counts (EVM, 17 rows), by each cell's first mark (a row split between two networks counts under its first): ML-DSA B 8 (7 B‡), P 1, M 1, disabled 4, n/m 1, n/s 2. FN-DSA B 13 (12 B‡), P 1, n/m 1, n/s 2. SLH-DSA B 13 (12 B‡), P 1, n/m 1, n/s 2. Zether B 11 (10 B‡), disabled 3, n/m 1, n/s 2. Zether pool B 11 (10 B‡), disabled 3, n/m 1, n/s 2. PQZ B 8 (7 B‡), P 1, M 1, disabled 4, n/m 1, n/s 2. PQZ mode a mode named 10, disabled 3, n/a 1, n/m 1, n/s 2. PQZ pool B 8 (7 B‡), P 1, M 1, disabled 4, n/m 1, n/s 2.

#### <a id="pq-confidential-non-evm"></a>3.2.2 Non-EVM

Status: SPECIFIED (a status table; notes in [§4.2](#notes-pq-non-evm)).

| # | Chain | ML-DSA | FN-DSA | SLH-DSA | Zether | Zether pool | PQZ proof on chain | PQZ OFFCHAIN path | PQZ pool |
|---|---|---|---|---|---|---|---|---|---|
| 16 | NEAR | P `ua-near`; host fn (`mldsa65`) | P `ua-near`; n/m | P `ua-near`; n/m | M; est. | M; n/s | M; est. no fit | M; est. | M; n/s |
| 17 | Algorand | P `ua-algorand`; opcode (`mldsa44`, `mldsa65`) | P `ua-algorand`; est. | P `ua-algorand`; n/m | M; est. | M; n/s | M; est. no fit | M; est. | M; n/s |
| 18 | Cosmos (CosmWasm) | M; est. | M; est. | M; est. | M; est. | M; n/s | M; est. | M; est. | M; n/s |
| 19 | Aptos | M; n/m | M; n/m | M; est. | M; est. | M; n/s | M; n/s | M; est. | M; n/s |
| 20 | Solana | M; n/m | M; est. | M; n/m | M; est. | M; n/s | M; est. no fit | M; est. | M; n/s |
| 21 | Soroban (Stellar; Pi) | B | record (`fndsa512`); `fndsa1024` refused | record | P `zether-soroban`; est. no fit | M; n/s | M; no fit; key record | M; est. | M; n/s |
| 22 | Sui | M; est. no fit | M; est. no fit | M; est. | M; est. | M; n/s | M; n/s | M; est. | M; n/s |
| 23 | TON (GRAM) | M; n/m | M; n/m | M; n/m | M; est. | M; n/s | M; n/s | M; est. | M; n/s |
| 24 | native BTC | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| 25 | Arweave (store) | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| 26 | Internet Computer (ICP) | P `ua-icp`; n/m | P `ua-icp`; n/m | P `ua-icp`; n/m | M; n/m | M; n/s | M; est. fits | M; n/s | M; n/s |
| 30 | TRON (TVM) | n/s | n/s | n/s | n/s | n/s | n/s | n/s | n/s |

Counts (non-EVM, 12 rows), by each cell's first mark: ML-DSA B 1, P 3, M 5, n/a 2, n/s 1. FN-DSA P 3, M 5, record 1, n/a 2, n/s 1. SLH-DSA P 3, M 5, record 1, n/a 2, n/s 1. Zether P 1, M 8, n/a 2, n/s 1. Zether pool M 9, n/a 2, n/s 1. PQZ proof on chain M 9, n/a 2, n/s 1. PQZ OFFCHAIN path M 9, n/a 2, n/s 1. PQZ pool M 9, n/a 2, n/s 1.

## 4. Notes on the cells

Status: SPECIFIED.

- **EVM rows 2–15.** The contracts, the node's EVM runner and indexer, `ua-rs`'s `EvmTx` and `scaas-rpc`'s EVM reader serve every
  EVM chain by chain profile values. Base, Celo and OP charge the OP Stack L1 data fee: the node prices it (`params.l1_fee =
  "op-stack"`) and the SDK's quote adds it (SDK plan T38: the chain profile's `l1_fee = OpStack`, `GasPriceOracle.getL1Fee` over the
  unsigned transaction read at the quote's block, again at `submit` over
  as many public bytes as the signed calldata has; `FeeAboveCap` counts it); their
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
  than the job API's pull path stay blocked until its node computes the op's digest ([NET-TON-0014](ton.md#NET-TON-0014)).
- **Native BTC (row 24).** No SCaaS contract, so every column but Native is n/a (owner 2026-11-22; Relay and Index were n/a by the
  owner's rule of 2026-11-21). Its Native cell: `ua-rs` `BitcoinTx` (SDK plan T35), the `scaas-rpc` `bitcoin` module (T36: Esplora
  reads, Bitcoin Core sends and cross-checks), the SDK's balance, UTXOs, history and send (T37).
- **Native.** EVM rows: the native coin through the EVM account, `balances`' `native` and `prepare_native_send`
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
- **Self-relay.** Contracts: every family lets any account submit an operation whose `relayer` is unbound, and an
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
- **Rows 27 to 30** (networks README §1; owner 2026-12-05 for Monad, Sei and TRON). opBNB has only its identity rows in
  `smartcontracts/evm/chain-uids.json` and `chain_uid.json` (BUILT): no chain directory, no `chain-profile.json`, no probe
  sample, so every cell is `n/m`; it is an OP Stack L2, where a kind its limits do not fit stays off as on OP Mainnet and
  Base ([NET-EVM-0020](evm.md#NET-EVM-0020)). Monad and Sei are PLANNED EVM chains and TRON (TVM, not the EVM) a PLANNED family
  of its own: none is surveyed, no chain id, limit or precompile set was read. The chain-neutral EVM code of rows 2 to 15
  would serve the first three by a chain profile. The rule of §1 was stated before these rows existed; whether it counts them
  is not ruled.
- **ICP (row 26).** SPECIFIED; BUILT only the `icp` rows of `chain_uid.json` and the native kind `icp-principal`, no canister ([icp.md](icp.md)): the `ua-icp` round covers the canisters, the node's relay and index, `ua-rs` signing, `scaas-rpc` reads, the SDK's chain profile and balance reads, and every PQ kind (verified in wasm); `scaas-rpc` writes, the SDK's writes, Self-relay and the native ICP coin belong to the family's SDK slice; Zether and PQZ to `zether-icp` and `pqz-icp` (owner 2026-12-03: later rounds). On ICP the canister pays for execution, so Self-relay there means a user's own principal with cycles credit ([NET-ICP-0010](icp.md#NET-ICP-0010)).
- **Arweave (row 25).** A store: no SCaaS contract, and a client posts its signed item to a bundler and reads from gateways itself,
  so the node has nothing to relay or index; Self-relay is n/a (no SCaaS operation; the client pays for its own item); Native is
  the user's Arweave key signing and posting its own items (chains-arweave CA-T17, CA-T19, CA-T20).

### <a id="notes-pq-evm"></a>4.1 Notes on §3.2.1 (EVM)

Status: SPECIFIED.

- **PQZ mode on an EVM row** (owner 2026-12-16; SPECIFIED). `PRECOMPILE`: the chain runs the `PQZ` precompile, so a PQZ token may verify on chain and its release carries a `PqzKeyVerifier`; today only the SCaaS testnet. `OFFCHAIN`: no `PQZ` precompile, so the PQZ release takes `env.deps = [0]` and only `OFFCHAIN` tokens initialize, a verifier UA's verdict standing in for the on-chain check ([pqz-offchain-releases](evm.md#pqz-offchain-releases), [CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)). The PQZ pool (anonymity) follows its token's mode: a `PRECOMPILE` token takes it where the precompile's pool self-test (op 15) passes, an `OFFCHAIN` token under the `CUSTOM` association mode only ([PQP-0060](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0060)); the pool's contracts are in `dev` since PR #119 (`ac0d30873`; `smartcontracts/evm/src/pqz/pool/`, `test/pqz/pool/`), UNAUDITED. `disabled`: the chain profile's `disabledKinds` holds `pqz` (the PQZ cell's reason), and the pool follows its token. The Zether pool has its own column: it needs EIP-2537 and has no software path ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md)), as the Zether cell says.
- **§3.2, PQ signature kinds on EVM rows.** One `UARegistry` on every EVM chain (`smartcontracts/evm/src/ua/`): ML-DSA in
  `MlDsa.sol` and `MlDsaVerifyOnly.sol` (a chain's ML-DSA precompile where the deploy rule picks it, else Solidity on the
  cached expanded key), FN-DSA in `FnDsa.sol` (the SCaaS testnet's chain
  profile also lists Falcon precompiles, for its next reset: [NET-EVM-0015](../decisions/NET-EVM-0015.md)'s Change of
  2026-12-26), SLH-DSA in `SlhDsa.sol`; tests `test/ua/MlDsa.t.sol`, `MlDsaVerifyOnly.t.sol`,
  `FnDsa.t.sol`, `FnDsaVectors.t.sol`, `SlhDsa.t.sol`. `fits` and `disabled` are the `caps` rows of the probes' sample of
  2026-11-22 (`clients/scaas-rpc/runs/2026-11-22-evm-probes-summary.txt`) and each chain profile's `disabledKinds`
  ([evm.md §3](evm.md), the table of what each listed chain declares). Ethereum mainnet's `caps` call failed in that sample
  (HTTP 429): its `fits` is evm.md's block figure (59.9 M), and Hoodi's the block read on 2026-12-16 (187.9 M). Rows 3, 4 and 6
  have no `chain-profile.json` and no probe sample (`n/m`). evm.md records a 2^25 = 33,554,432 per-transaction cap on Polygon
  PoS, below the ML-DSA cache's largest part (41.5 M with state gas) and a PQZ operation (about 43 M), the figures that led
  to the disablement on Arbitrum's 32 M: Polygon was not checked against them and nothing is ruled for it. Hedera (row 12):
  the deploy rule enables a kind whose cap is at most 75 % of `UA_VERIFY_BUDGET_HEDERA` = 10.5 M (`script/DeployBase.sol`), so
  `fndsa512` (2.5 M), `fndsa1024` (5.25 M, provisional) and `slhdsa128s` (1.4 M) fit by calculation, as `mldsa44` and
  `mldsa65` do; `mldsa87` on the cache (8.85 M) does not, and the `mldsa44` cache step (12.76 M on an osaka anvil) was not
  measured against Hedera's 15 M per transaction ([accounts.md, CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)): the ML-DSA
  cell waits for those numbers. Nothing ran on Hedera. `fndsa512-multi` is in no column: nothing of it is built
  ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)'s Change of 2026-12-13).
- **§3.2, classical Zether and the Zether pool on EVM rows.** Zether: `src/zether/`, `test/zether/`; its pool:
  `src/zether/pool/`, `test/zether/pool/` ([zether.md §23](../contracts/zether.md#23-anonymity-pool-zetherpool)); both in
  `dev`, UNAUDITED. Both verify through EIP-2537 and have no software path
  ([ARCH-POS-0046](../decisions/ARCH-POS-0046.md), which names the pool): `disabled` on rows 12, 13 and 14, where the probe or
  the chain profile says absent; present by the probe on rows 2, 5, 7, 9, 10, 11 and 15; measured live on Gnosis and Celo on
  2026-08-30 ([evm.md](evm.md)); not probed on rows 3 and 4 (`n/m`). The pool's largest measured entry is 21.3 M regular +
  state (the first hidden `CREATOR` deposit with a delivery), and a taxed pool payment reaches 27.0 M
  (`test/vectors/sdk_gas/ZetherToken.json`): forge figures, no pool entry ran on a chain of rows 2 to 15.
- **The PQZ anonymity pool on an EVM chain** (BUILT, in `dev` since PR #119, UNAUDITED;
  [pq-zero-knowledge.md §9.9](../contracts/pq-zero-knowledge.md#pqz-pool)). A chain with the PQZ cell gets the pool
  releases of kinds 4, 5, 12, 13 by `deploy.sh evm` under one rule: the sink key stored once per chain and set, and the
  publish order of PWR-0016. A chain whose precompile answers this set's self-test publishes kinds 4 and 5 once the pool
  schedule is in force (op 15); a chain without the precompile publishes them under the env that names no
  `PqzKeyVerifier` (the software path, [ARCH-POS-0018](../decisions/ARCH-POS-0018.md)), never by dropping a verifier
  from an env. Each kind's pool creation is about 1.0 M to 1.4 M regular gas and 4.3 M to 6.5 M regular + state in
  forge (op 15 unpriced), within every chain profile's block of this table. The plan's Tasks 28 to 30 (the e2e against
  the real precompile; plan `2026-12-05-pqz-anonymity-l2`) are built and name the chain runs they still owe. The fit of the
  pool's entries on another chain's limits is not measured; the largest precompile-path row in
  `test/vectors/sdk_gas/PqzToken.json` is 33.2 M (`mtxPoolWithdrawHidden`).

### <a id="notes-pq-non-evm"></a>4.2 Notes on §3.2.2 (non-EVM)

Status: SPECIFIED.

- **§3.2, the non-EVM rows (16 to 23, 26).** Built: Soroban's ML-DSA only. `smartcontracts/soroban/contracts/ua-registry/src/verify.rs`
  calls the CAP-0087 host functions for `mldsa44`, `mldsa65` and `mldsa87` (tests `kind_mldsa87_vectors_verify`,
  `register_mldsa87_chain`, `msig_mldsa87_member`; [NET-SOR-0018](soroban.md#NET-SOR-0018)). `fndsa512`, `slhdsa128s` and
  the Zether key `0x0141` are `record` there (`lib.rs` `relayer_checked`, [NET-SOR-0027](soroban.md#NET-SOR-0027));
  `fndsa1024` is refused (`KindDisabled`) until its round. On every other family the contracts refuse each PQ kind (NEAR
  `common/src/ua.rs`, Algorand's `key_info`) or have no UA registry yet. What is known of the cells not built, nothing of it
  run on the family unless it says measured:
  - *PQ signatures.* `docs/research/pq-signatures-per-family.md` (web research, 2026-10-29) and
    [key-schemes.md §3](key-schemes.md#3-native-schemes-of-the-other-target-families) (2026-11-27). NEAR: the host function
    `ml_dsa_verify` (ML-DSA-65); the other kinds in wasm, not measured. Algorand: the opcode `mldsa_verify` (ML-DSA-44 and
    -65, AVM v14, its MainNet activation not checked) and `falcon_verify`, which is deterministic Falcon and not the `fndsa*`
    kinds' randomized signing ([algorand.md](algorand.md)): `fndsa512` only if the key signs deterministically, an inference
    without a test vector. Cosmos: pure Rust in wasm, estimated to fit. Sui: ML-DSA and Falcon in Move estimated not to fit
    5 M computation units; SLH-DSA through code not yet published. Aptos: SLH-DSA in Move plausible. Solana: a Falcon-512
    syscall is proposed (SIMD-0416), its encoding unknown. TON: nothing found. ICP: every kind verified in wasm
    ([NET-ICP-0006](icp.md#NET-ICP-0006), SPECIFIED), the cost assumed and not measured.
  - *PQZ on the chain.* Soroban, **measured** on the Protocol 30 host: one `TRANSFER` verify at `n2304-kmax4096` costs 31.4
    billion instructions, 78.5 times `tx_max_instructions`, and a split over transactions is not possible
    (`docs/research/2026-12-03-soroban-pqz-measure.md` §2); the PQZ key and proof are
    stored unproven, in state ([NET-SOR-0026](soroban.md#NET-SOR-0026)). No ruling on what follows for Soroban is recorded in
    `docs/decisions/`. Estimates from that note's §5: NEAR, a cold `TRANSFER` is 4.55 PGas against 1 PGas per call (warm 0.87
    to 0.96 PGas, at the edge); ICP, 0.138 of an update call's limit ([NET-ICP-0019](icp.md#NET-ICP-0019)); CosmWasm, 7.03 M
    SDK gas cold, the fit decided by each chain's block `max_gas`. Reasoning only, in
    `docs/research/near-algorand.md` §7: Algorand and Solana no. Aptos, Sui, TON: not surveyed.
  - *PQZ `OFFCHAIN`.* `docs/research/pqz-offchain-families.md` (a first look of 2026-11-08, figures from
    general knowledge, not measured): NEAR easiest; Cosmos, Soroban and Sui feasible; Aptos and Solana through uploads over
    several transactions; Algorand hard (no hash input above 4 KB); TON hardest (an unpaid cell is frozen, against the
    never-lose rule). ICP is not in that note. No family has an `OFFCHAIN` PQZ token.
  - *Classical Zether.* Soroban: SPECIFIED ([NET-SOR-0025](soroban.md#NET-SOR-0025)); its T0 model puts the transfer verifier
    at 536 M to 2,409 M instructions against 400 M, and the round measures first. NEAR and Algorand: near-algorand.md §7
    (reasoning only). Cosmos, Sui, Aptos, Solana, TON: the feasibility notes of [zether.md §22](../contracts/zether.md#22-keys-and-families)
    and each page's limitations. ICP: BLS12-381 in wasm, to be measured ([icp.md §12](icp.md)).
  - *The two pools.* Surveyed on no non-EVM family ([ARCH-POS-0040](../decisions/ARCH-POS-0040.md); the family tables of the
    Zether pool's ZAP-0072 and the PQZ pool's PQP-0108). One fact from the Soroban measurement (§3 of that note): the
    Protocol 30 Poseidon host functions cannot compute the PQZ pool hash.

The evidence for every cell (file and line) and the designs for the missing ones are in the SDK spec, §27
(`docs/superpowers/specs/2026-11-17-scaas-sdk.md`).
