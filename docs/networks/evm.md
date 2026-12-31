# EVM chains

Common rules for every family: [networks/README](README.md). Contracts: [contracts/](../contracts/README.md).
Status: **BUILT** on the SCaaS testnet and anvil; public chains are seeded as `draft` chain profiles.

**Contents**

1. [Chains](#1-chains)
2. [Private SCaaS testnet](#2-private-scaas-testnet)
3. [Precompiles](#3-precompiles)
4. [Deployment](#4-deployment)
5. [EIP-7702 accounts](#5-eip-7702-accounts)
6. [Limitations](#6-limitations)

## 1. Chains

<a id="chains"></a>

<a id="tiers"></a><a id="NET-EVM-0020"></a>**NET-EVM-0020** — **Every EVM chain is in one of three tiers** (owner 2026-11-26;
the classification of the chains the owner did not name is a controller call under the owner's criterion, and the owner may move
a chain; status: SPECIFIED, a classification of the facts below, no code reads it). The tier says only whether the SCaaS contract
set can deploy; it changes no rule (one rule on every chain), and a chain profile still needs the probes of [NET-EVM-0019](#NET-EVM-0019)
before `enabled`. **Convention:** wherever the tiers appear, a tier-1 chain is written in **bold**, a tier-2 chain plain, a tier-3
chain in *italics*.

1. **Tier 1: supports Glamsterdam.** The chain runs the Amsterdam fork with its code size (EIP-7954), so the contract set deploys
   today ([NET-EVM-0006](#NET-EVM-0006)).
2. Tier 2: a block gas limit large enough for every kind; deployable once the chain raises its code size (its Glamsterdam fork,
   EIP-7954). No kind is disabled for block gas; only the code size is missing.
3. *Tier 3: not yet eligible.* Anything else: kinds disabled for block gas, a per-transaction limit below EIP-7825's
   2^24 = 16,777,216, a hard runtime cap with no plan to raise it, or facts not measured.

| Tier | Chain (chain id) | Reason (repo facts; the chain profile READMEs in `smartcontracts/evm/src/chains/<key>/`) |
|---|---|---|
| 1 | **SCaaS testnet** (22779) | Amsterdam from block 1, runtime ceiling 131,072 B ([§2](#2-private-scaas-testnet), [NET-EVM-0006](#NET-EVM-0006)); owner-named |
| 1 | **Sepolia** (11155111) | Amsterdam since its fork: runtime 65,536 B, init 131,072 B measured; block 199.8 M; owner-named |
| 1 | **Hoodi** (560048) | Amsterdam since its Glamsterdam fork on 2026-12-15 (block 4,219,717): runtime 65,536 B, init 131,072 B measured; block 187.9 M read 2026-12-16, rising to the announced 200 M; owner-named (owner 2026-12-16; tier 2 from 2026-12-05, tier 3 before) |
| 2 | Ethereum mainnet (1) | block 59.9 M, every kind fits; `osaka` today, runtime 24,576 B; owner-named |
| 2 | Polygon PoS (137) | Osaka opcode set, 32,768-B contracts, a 2^25 per-transaction cap; owner-named |
| 2 | BNB Smart Chain (56) | Mendel = Osaka; runtime 24,576 B; owner-named |
| 2 | Avalanche C-Chain (43114) | block 80 M, every kind fits; Cancun, runtime 24,576 B ([NET-EVM-0016](#NET-EVM-0016)); owner-named |
| 2 | Base Sepolia (84532) | block 120 M, every kind fits; `osaka`, runtime 24,576 B |
| 2 | Linea (59144), Linea Sepolia (59141) | block 2,000 M, every kind fits; `osaka`, runtime 24,576 B |
| 2 | Moonbeam (1284), Moonbase Alpha (1287) | block 60 M, a transaction at most 52 M, every kind fits; `osaka`, runtime 24,576 B (its pinned reads are not trusted, [NET-EVM-0017](#NET-EVM-0017): a probe matter, not the tier's) |
| 3 | *Hedera* (295, 296) | a transaction at most 15 M gas (below 2^24), at least 80 % of the gas limit charged (HIP-185), runtime 24,576 B on the public testnet; Zether and PQZ refuse it ([hedera.md](hedera.md)); owner-named |
| 3 | *Celo* (42220), *Celo Sepolia* (11142220) | block 30 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled (decisions CLI-SDK-0032) |
| 3 | *Base* (8453) | block 40 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled |
| 3 | *OP Mainnet* (10), *OP Sepolia* (11155420) | block 40 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled |
| 3 | *Arbitrum One* (42161), *Arbitrum Sepolia* (421614) | a transaction at most 32 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled |
| 3 | *Avalanche Fuji* (43113) | block 32 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled |
| 3 | *Polkadot Hub* (420420419), *Paseo* (420420417) | REVM's hard 24,576-B runtime cap with no plan to raise it; its gas is no Ethereum gas ([NET-EVM-0017](#NET-EVM-0017)) |
| 3 | *Gnosis* (100), *Chiado* (10200) | block gas limit not measured |
| 3 | *BNB Smart Chain testnet* (97), *Polygon Amoy* (80002) | not measured (no `chain-profile.json`) |
| 3 | *opBNB* (204), *opBNB testnet* (5611) | not measured (no `chain-profile.json`); an OP Stack L2 like *OP Mainnet* and *Base*: a kind its limits do not fit stays off there, as on those |

**Change (owner 2026-12-05; SPECIFIED):** TRON moves out of the EVM tiers into its own non-EVM family TRON (TVM)
([networks/README.md §1.2](README.md#families-non-evm)).

Anvil (31337) is a test tool, not a tier; so are the two local chains of [NET-EVM-0022](#NET-EVM-0022). A chain moves
tier when its facts change (a fork, a new block gas limit, a measurement).

| Chain | Chain id | Foundry profile | Gas | Finality gate | Status |
|---|---|---|---|---|---|
| **SCaaS testnet** (private reference chain; tier 1) | 22779 | `scaas-testnet` (Solidity `amsterdam`, [NET-EVM-0006](#NET-EVM-0006)) | free (base fee 0) | depth 1, quorum 1 | BUILT, first target |
| `scaas-testnet-pre`; `scaas-testnet-noprecompile` (local test chains, no tier; [NET-EVM-0022](#NET-EVM-0022)) | 22780; 22781 | the SCaaS testnet's contracts and genesis parameters; the second without the plugin | free (base fee 0) | depth 1, quorum 1 | SPECIFIED |
| Anvil (tests) | 31337 (also 1337) | — | — | depth | BUILT (dev only) |
| *Gnosis Chain* (tier 3) | 100 | `gnosis` (`amsterdam`; Pectra since 2025-04-30, then Fusaka; deploy after its Glamsterdam fork) | native xDAI (stable value) | `tag finalized` (~160–240 s), quorum ≥ 2 independent RPCs | seeded `draft` until the operator gate passes |
| *Celo* (tier 3) | 42220 | `celo` (`amsterdam`; `prague` by the probe of 2026-11-22, runtime 65,536 B, block 30 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled, owner 2026-11-22, decisions CLI-SDK-0032; deploy after its Glamsterdam fork) | CELO; fee currencies optional | `l1_batch` (PLANNED) | seeded `draft` |
| BNB Smart Chain (tier 2) | 56 | `bsc` (`amsterdam`; Mendel = Osaka since 2026-04-28; deploy after its Glamsterdam fork) | BNB (~0.05 gwei) | `tag finalized` (BEP-126 fast finality, ~1 s), quorum ≥ 2 | seeded `draft` |
| Polygon PoS (tier 2) | 137 | `polygon` (`amsterdam`; runs the Osaka opcode set today; deploy after its Glamsterdam fork) | POL (~250–300 gwei) | `tag finalized` (milestones, ~3–6 s); `safe` unsupported | seeded `draft` |
| *Base* (tier 3); Base Sepolia (tier 2) | 8453; 84532 | `base` (`amsterdam`; Azul since 2026-05-28; block 40 M on mainnet: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled there, none on Base Sepolia (120 M), owner 2026-11-22, decisions CLI-SDK-0032; deploy after its Glamsterdam fork) | ETH (~0.005 gwei) + L1 data fee | `l1_batch`: `safe` ~90 s, `finalized` ~16 min | seeded `draft` |
| Avalanche C-Chain (tier 2); *Fuji* (tier 3) | 43114, 43113 | `avalanche-mainnet`, `avalanche-testnet` (`amsterdam`; Cancun today, no Amsterdam; a single contract earlier under [NET-EVM-0018](#NET-EVM-0018)) | AVAX; a transaction pays at least half its gas limit | `tag finalized` (= `safe`, the settled block, ~5 s) | seeded `draft`, [NET-EVM-0016](#NET-EVM-0016) |
| *Polkadot Hub*; *Paseo* (tier 3) | 420420419; 420420417 | `polkadot-hub-mainnet`, `polkadot-hub-testnet` (`amsterdam`; REVM, 24,576-B runtime cap; Westend Hub dropped by the owner 2026-11-22, [ARCH-POS-0020](../decisions/ARCH-POS-0020.md)) | DOT; gas folds weight and the storage deposit | `tag finalized` (GRANDPA) | seeded `draft`; `enabled` after [NET-EVM-0019](#NET-EVM-0019)'s probes and the measurement, [NET-EVM-0017](#NET-EVM-0017) |
| Moonbeam; Moonbase Alpha (tier 2) | 1284; 1287 | `moonbeam-mainnet`, `moonbeam-testnet` (second, after Polkadot Hub; pinned reads not trusted, `pinnedReads: false`, [ARCH-POS-0020](../decisions/ARCH-POS-0020.md)) | GLMR; storage-growth gas | `tag finalized` (relay-finalized) | seeded `draft`; `enabled` after [NET-EVM-0019](#NET-EVM-0019)'s probes, [NET-EVM-0017](#NET-EVM-0017) |
| Ethereum mainnet (tier 2); **Sepolia**, **Hoodi** (tier 1) | 1; 11155111; 560048 | `ethereum-mainnet`, `ethereum-testnet`, `ethereum-hoodi` (`amsterdam`; mainnet `osaka` today, Hoodi at Amsterdam since 2026-12-15 with the same caps measured, Sepolia at Amsterdam since its fork: runtime 65,536 B created and 65,537 B refused, init 131,072 B accepted and 131,073 B refused; no contract in `src/` above them, the size study `docs/research/2026-11-22-evm-size-64k.md`, decisions CLI-SDK-0032 (3)) | ETH, type 2 | `tag finalized` (gap 61–95 blocks, ~13–19 min, one sample) | seeded `draft` (SDK plan T40; probes H1–H8 first sample 2026-11-22; Hoodi seeded 2026-12-16 from RPC reads, its chain profile README) |
| *OP Mainnet*; *OP Sepolia* (tier 3) | 10; 11155420 | `op-mainnet`, `op-testnet` (`amsterdam`; `osaka` today, block 40 M; `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled, owner 2026-11-22) | ETH, type 2 + L1 data fee (`l1_fee = "op-stack"`) | `tag finalized` (gap 523–654 blocks, ~19–22 min) | seeded `draft` |
| *Arbitrum One*; *Arbitrum Sepolia* (tier 3) | 42161; 421614 | `arbitrum-mainnet`, `arbitrum-testnet` (`amsterdam`; `osaka` today; a transaction at most 32,000,000 gas, ArbGasInfo; the header's 2^50 is no block cap; `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled, owner 2026-11-22) | ETH, type 2; the L1 component inside `eth_estimateGas` | `tag finalized` (gap ~3,200 blocks, ~15–18 min) | seeded `draft` |
| Linea; Linea Sepolia (tier 2) | 59144; 59141 | `linea-mainnet`, `linea-testnet` (`amsterdam`; `osaka` today, block 2,000 M) | ETH, type 2; `linea_estimateGas` prices the L1 part | `tag finalized` from a provider that serves L1 finality (the chain's own RPC: gap ~400 blocks mainnet, ~5,700 Sepolia); other providers answered `finalized` = head (H5 FAIL) | seeded `draft` |

- **Gnosis Chain (100)** is the recommended public chain for B2B: native gas is xDAI, a stable-value coin, so gas
  costs are predictable in unit, though their size still follows the gas price (the often-quoted < $0.001/tx is not a
  measurement). Hard finality is ~160–240 s, not 12.8 min: the Gnosis beacon chain uses 16 slots × 5 s =
  80 s per epoch, and finalization takes two epochs (≈ 160 s); the chain profile records 240 s. The switch from `draft`
  to `enabled` needs a measured p99 of the `latest` → `finalized` gap over 7 days on mainnet. EIP-2537
  (BLS12-381) is live (below).
- **Celo (42220)** has been an Ethereum L2 on the OP Stack since March 2025; every older assumption (Istanbul BFT,
  5-second blocks, immediate finality) is void, and its finality figures must be measured again. Finality mode
  `l1_batch` is PLANNED. Celo's native fee abstraction (**CIP-64**, transaction type `0x7b` with a `feeCurrency`
  field; the allowed currencies are listed in the fee-currency directory of CIP-52) lets a sender pay gas in an
  allowed ERC-20; SCaaS does not depend on it (relayers pay CELO), and clients that use CIP-64 must add ≈ 50 000
  intrinsic gas for the fee currency. Foundry (`cast`/`forge`) cannot encode a `0x7b` transaction, so CIP-64 cannot
  be tested with it. Paying fees in a stablecoin does not make the cost fully predictable: the fee is paid in that
  token but still priced by the network.
- <a id="NET-EVM-0001"></a>**NET-EVM-0001** — **Celo fee-currency support (CIP-64) for relayer lanes is an open owner
  requirement.** Lanes pay native CELO; paying gas in an allowed stablecoin is a seam, not specified. Status `open`.

- **BNB Smart Chain (56), Polygon PoS (137), Base (8453)** are seeded `draft` (owner 2026-10-11) from a sourced and
  RPC-probed survey of 2026-10-11 (live `eth_call`/`eth_estimateGas` probes): EIP-2537 (`0x0b`–`0x11`), EIP-7702 and
  P-256 at `0x100` (EIP-7951) are live on all three (7702 accounts follow [§5](#5-eip-7702-accounts)), and the deterministic CREATE2 deployer `0x4e59…956c` exists on each
  mainnet and its main testnet (97, 80002, 84532). Differences that matter: **Polygon** allows 32,768-byte contracts
  (chain-specific, since Ahmedabad 2024-09-26) and a 33,554,432 per-transaction gas cap (2^25), while BSC and Base keep
  24,576 and 16,777,216 — SCaaS stays within the smaller values so CREATE2 addresses and transactions are the same
  everywhere; Polygon has no `safe` tag and its 2025 history includes milestone stalls and reorgs, so a stalled
  `finalized` pauses crediting instead of falling back to a shallow depth; **Base** has a single sequencer whose
  `latest`/Flashblocks confirmations are preconfirmations only, and its fee adds an L1 data fee that `eth_estimateGas`
  does not include (relayers budget it from calldata size); **BSC** blocks come almost entirely from two builders
  (BEP-322 PBS), so private submission goes through builder RPCs. Public RPCs that worked on 2026-10-11:
  `bsc-dataseed.bnbchain.org`, `bsc-rpc.publicnode.com`; `polygon-bor-rpc.publicnode.com`, `polygon.drpc.org`
  (`polygon-rpc.com` answered 401/403); `mainnet.base.org` (rate-limited), `base-rpc.publicnode.com`. The switch to
  `enabled` follows the same operator gate as Gnosis (measured finality p99 over 7 days, RPC quorum, a passing deployment).

- <a id="NET-EVM-0016"></a>**NET-EVM-0016** — **Avalanche C-Chain (43114) and Fuji (43113) are seeded `draft` chain profiles; their
  lanes and readers follow the chain's facts after Helicon** (owner 2026-11-21, [ARCH-POS-0019](../decisions/ARCH-POS-0019.md)
  Q1; the facts and lane rules controller calls of [ARCH-POS-0020](../decisions/ARCH-POS-0020.md), owner: no; SPECIFIED, design in the
  [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) part A). Both share the genesis `0x31ced5b9…a96b` and are told apart by the chain id
  ([NET-ALL-0025](README.md#NET-ALL-0025)). The EVM is Cancun (`libevm`) with P-256 at `0x100`; no EIP-2537, EIP-7702, EIP-7825,
  EIP-7954 or EIP-8037; runtime code is capped at 24,576 B and init code at 49,152 B. Finality is `tag finalized` (`finalized` =
  `safe` = the last settled block); logs are read at or below the final block, since `eth_getLogs` returns nothing for a block not
  yet executed; a transaction accepted but without a receipt is `Pending`, never `dead`; the gas limit is the lane's estimate with
  its margin, never a fixed padding (a transaction pays `max(gasUsed, gasLimit / 2)`, ACP-194); a lane key keeps at most 16
  transactions in flight; the per-transaction ceiling is the live block cap (the sum of gas limits), read, never a constant; real
  gas comes from receipts, since a header's `gasUsed` sums gas limits. No SCaaS contract set deploys before C-Chain has the
  Amsterdam fork ([NET-EVM-0006](#NET-EVM-0006)); a single contract may deploy earlier under [NET-EVM-0018](#NET-EVM-0018). `enabled`
  follows the operator gate of every public chain profile, the probes of [NET-EVM-0019](#NET-EVM-0019) included (after Helicon a block is
  accepted before it executes, so H7 and H8 matter here most).
- <a id="NET-EVM-0017"></a>**NET-EVM-0017** — **Polkadot Hub first, Moonbeam second: draft chain profiles, and Hub is `enabled` only after
  the probes every chain profile passes and its weight-to-gas measurement** (owner 2026-11-21, ARCH-POS-0019 Q2: the order; the
  measurement condition a controller call of ARCH-POS-0020, owner: no; SPECIFIED, the
  [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) part C). Hub (pallet-revive) runs solc bytecode on REVM
  through `eth-rpc`, with a hard 24,576-B runtime cap and `tag finalized` (GRANDPA). Before `enabled` the probes of
  [NET-EVM-0019](#NET-EVM-0019) pass, as on every EVM chain profile (H4 matters most here: `eth-rpc` maps Ethereum and Substrate hashes).
  Hub's gas folds `ref_time`, `proof_size` and the storage deposit into one figure with no Ethereum equivalent, so every line
  priced in Ethereum gas is measured again on Paseo, and the chain profile's `max_tx_gas` (Hub gas units) is the gas cap
  [CLI-RPC-0005](../clients/scaas-rpc.md#CLI-RPC-0005) and the node use there; an op that does not fit goes to the owner with
  numbers ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)). The storage deposit is part of the gas fee: nothing SCaaS writes there is
  ever cleared, so it is never refunded, and a lane's balance alert adds the existential deposit. Moonbeam (Frontier, Ethereum
  gas, EIP-2537 and P-256 present) follows with the same probes and a Moonbase check.
- <a id="NET-EVM-0019"></a>**NET-EVM-0019** — **Every EVM chain profile passes one probe set before `enabled`: block 0, reads by hash,
  head stability and finality** (controller call of 2026-11-21, [ARCH-POS-0020](../decisions/ARCH-POS-0020.md) C19, owner: no;
  one rule on every chain, never a rule for one chain kind; SPECIFIED, the
  [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) §6.2). Public reads, no spend, from at least two independent
  RPC providers: **H1** `eth_getBlockByNumber("0x0").hash` equal on both and unchanged over 7 days
  ([CLI-RPC-0003](../clients/scaas-rpc.md#CLI-RPC-0003) pins `chain_uid` to it); **H2** `eth_call`, `eth_getStorageAt`,
  `eth_getCode`, `eth_getBalance` and `eth_getTransactionCount` answer with `{blockHash, requireCanonical: true}` for a canonical
  hash and refuse a made-up one ([CLI-RPC-0005](../clients/scaas-rpc.md#CLI-RPC-0005)); **H3** `latest` sampled each block over 24 h
  and compared later with the canonical chain, replaced heads counted; **H4** a block asked by its hash returns that hash or an
  error, never another block; **H5** p99 of `latest` − `finalized` over 7 days (the operator gate); **H6** `eth_getLogs` range
  limits; **H7** the `finalized` tag is served and its number never moves back over the window; **H8** a read pinned by the hash
  of the newest head, sent as soon as the head is seen, is answered from that block's state (compared with the same read once
  the block is final) or refused, never answered from another state (on Avalanche: a block accepted and not yet executed is
  refused). A probe that fails stops `enabled` and goes to the owner: CLI-RPC-0003 or CLI-RPC-0005 cannot hold on that chain. A
  probe runs one foreground sample per invocation; the 24-h and 7-day windows are the operator's scheduler calling it, never a
  background loop.

Ethereum L1, OP Mainnet, Arbitrum One and Linea have `draft` chain profiles since SDK plan T40 (Ethereum Classic dropped by the
owner on 2026-11-22, decisions CLI-SDK-0032: it has no `finalized` block; its chain profiles in
`smartcontracts/evm/legacy/chains/`) (the rows above,
`smartcontracts/evm/src/chains/<key>/chain-profile.json`, SPECIFIED until their 7-day probe windows and a deployment pass; one
sample of each probe in `clients/scaas-rpc/runs/2026-11-22-evm-probes-summary.txt`). Any other EVM chain is **unsupported until
configured**: no chain profile, no finality gate, no tested deployment. A chain becomes supported only through a chain
profile with a measured finality gate, an RPC quorum and a passing deployment. Reference values for such a chain profile,
to be re-measured before use: Ethereum L1 12-s slots, finality = 2 epochs (~12.8 min); Arbitrum One / Base sequencer
confirmation ~1 s (soft) vs L1 batch finalization ~15 min (hard); Polygon PoS checkpoint ~25–30 min. A finality gate
is always the hard value. Gas is never assumed: Zether-sized transactions do not fit every L2 block.

## 2. Private SCaaS testnet

<a id="private-chain"></a><a id="private-7622"></a>

<a id="NET-EVM-0002"></a>**NET-EVM-0002** — **The private reference chain is chain id 22779 (`0x58fb`); its identity is the pair
(chain id 22779, genesis hash `0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d`, the genesis of
`pqz-core/nethermind/chain/scaas-testnet/genesis.json` as `pqz-core/nethermind/chain/genesis-hash.py` computes it; the
client test vectors keep the earlier `0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464` as a fixed
constant), from which its one word `chain_uid` `0x3bd22be9dbf3e28db2172bd3c14ead8428c066d503820c9c9f956cc2578cb7f5` is
derived ([NET-ALL-0022](README.md#NET-ALL-0022)), profile `scaas-testnet`.** Owner ruling 2026-10-07 (a private chain id of our own); the ids are owner ruling
2026-11-26 ([NET-EVM-0021](../decisions/NET-EVM-0021.md)): the SCaaS testnet is 22779 and the future SCaaS mainnet 22777
(`0x58f9`, `scaas-mainnet`); the name `scaas-testnet` is owner ruling 2026-10-31. Status: the repository is SPECIFIED for
22779 (chainspec, tools, chain profiles, vectors); the chain moves at the reset before the pre-freeze tag, a new genesis
([RUNBOOK](../../pqz-core/nethermind/chain/RUNBOOK.md) "Chain id 22779"). Until then the live chain answers chain id
7622 (`0x1dc6`) with genesis `0x9ae9048b…5b13` (reset 4, 2026-11-15: the RescueVault in the genesis alloc,
[NET-EVM-0014](#NET-EVM-0014); `0xf1f491ab…3164` from the 2026-10-31 reset, fs3 Task 13: the CREATE2 deployer in the genesis
alloc, EIP-7702 off; `0xa17faef4…2ac2` from 2026-10-22, genesis gas limit 200 M); before 7622 it was 9000, which is also
Evmos Testnet. Replay protection is only as good as the chain id, so every signer and node also binds `chain_uid`, the word
derived from the genesis hash and the chain id ([NET-ALL-0022](README.md#NET-ALL-0022)); the new genesis carries the unique `extraData` nonce
`keccak256("scaas-testnet:22779:2026-11-26")` ([NET-ALL-0025](README.md#NET-ALL-0025)), so its hash is not reset 4's.
Genesis hashes of the live EVM chains, two sources each (the SCaaS testnet: one, its own local RPC, after the reset; until
then the computed value), are in [`chain-uids.json`](../../smartcontracts/evm/chain-uids.json). Nodes bind the chain profile to
the genesis hash, not to the chain id alone. The chain profile, seeds, environment variable names and test vectors use
`scaas-testnet`; the chain's directory is `src/chains/scaas-testnet`. In prose the chain is "the SCaaS testnet". The
future mainnet, chain id 22777, will be `scaas-mainnet`.

<a id="NET-EVM-0003"></a>**NET-EVM-0003** — **The first target chain is the private PoA chain; public chains follow, and
CI builds the `scaas-testnet` profile.** Owner decision. Gas is free there, so gas is not a constraint for the first
deployments (confidential payments run there first), and precompile measurements need no faucet.

<a id="NET-EVM-0022"></a>**NET-EVM-0022** — **Two long-lived local chains: `scaas-testnet-pre` (22780) and
`scaas-testnet-noprecompile` (22781).** Owner ruling 2026-12-17 ([entry](../decisions/NET-EVM-0022.md)). Status:
SPECIFIED; the kit that makes and runs them is on branch `local-test-chains` (`3e4789540`, no chain started yet), and
nothing here is BUILT before it is in `dev`.

| Chain | Chain id | Node | What runs on it |
|---|---|---|---|
| `scaas-testnet-pre` | 22780 (`0x58fc`) | Nethermind with the PQZ and pool plugin | the dry run before a reset of the SCaaS testnet; the `PRECOMPILE` runs |
| `scaas-testnet-noprecompile` | 22781 (`0x58fd`) | the stock pinned Nethermind, no plugin | the software path of [ARCH-POS-0018](../decisions/ARCH-POS-0018.md); `OFFCHAIN` tokens; the node and the verifier service together |

- **Long-lived.** A chain's data stays between runs, on the machine's home volume and outside every work tree. A run
  ends by stopping the chain, never by wiping it.
- **Agents may reset them.** They are not the live SCaaS testnet stack, which no agent touches. A reset is the restore
  of a kept state: the chain is stopped and put back to the copy taken after its first start (`clean`), with the same
  genesis, chain id and `chain_uid`. That is enough: test signatures of an earlier run may replay after it, and no
  value stands on these chains. A new genesis is a new chain ([NET-ALL-0025](README.md#NET-ALL-0025)): a new
  `extraData` nonce and a new row.
- **Own chain ids.** Nothing signed for one of them replays on the SCaaS testnet, on the SCaaS mainnet or on the other
  one; `chain_uid` binds each besides ([NET-ALL-0022](README.md#NET-ALL-0022)). 22780 and 22781 were free on
  chainid.network on 2026-12-27.
- **They replace the throwaway copies.** A run that built a copy of the SCaaS testnet and removed it (a copy keeps the
  SCaaS testnet's chain id and differs in its genesis hash only) uses one of the two instead.
- **Test chains only**, like every chain today: no value, public test keys as signers and deployers, never exposed.
  Neither is a tier, a deploy target of a release or a row of the support table. Each is a test row of
  [`chain-uids.json`](../../smartcontracts/evm/chain-uids.json) (`network` `testnet`, `private`), so its genesis and
  its `chain_uid` are the same on every machine.
- **The SCaaS testnet's genesis, two differences.** Each genesis is the SCaaS testnet's next reset's with its own
  name, chain ids, signer and `extraData` nonce; `scaas-testnet-noprecompile` also leaves out the PQZ engine. So both
  carry the `RescueVault` of the genesis `alloc` ([NET-EVM-0014](#NET-EVM-0014): admin test key 1, rescuer test key
  2), and both are `amsterdam` without a chain profile file, as the SCaaS testnet is.
- **Precompiles.** The row of `scaas-testnet-pre` lists the SCaaS testnet's own precompiles at the same addresses. The
  row of `scaas-testnet-noprecompile` lists none: every PQ verify kind takes its software path and a PQZ token is
  `OFFCHAIN`; a `PRECOMPILE` run is refused there by name.
- **Memory.** A run against one of the two broadcasts in a 3 GB scope (`MATRIX_REMOTE_MEM`), because the pool's
  provers run in it; every other remote target keeps 1 GB. One chain at a time beside builds.

<a id="NET-EVM-0004"></a>**NET-EVM-0004** — **A single-signer PoA chain is named honestly.** With one Clique signer the
chain is not a decentralized blockchain in any sense — it is a hashed, signed database: fine for demos and internal
operation, but product material never calls it decentralized, the threat model lists the single signer (one point
of censorship and of failure), and partners running real B2B on it are told who controls the signer. Owner decision.

Parameters:

| Parameter | Value |
|---|---|
| Client | Nethermind 2.2.0 |
| Consensus | Clique PoA, one signer, `period` 5 s, `epoch` 30000 |
| Forks | live through Fusaka + BPO2, and Amsterdam from block 1 on Nethermind 2.2.0 ([NET-EVM-0006](#NET-EVM-0006)); at the next reset (prepared, not executed; the controller's) Amsterdam from block 1 with EIP-7954 left out (NET-EVM-0006's Change, [CTR-GOV-0019](../decisions/CTR-GOV-0019.md)); Fusaka: EIP-2537 (BLS12-381), EIP-7951 P-256 at `0x100`, EIP-7825 per-transaction gas cap 16,777,216, EIP-7623, EIP-7934 |
| Base fee | 0 (gas free; `MinGasPrice` 0) |
| Contract code size | 64 KiB (`maxCodeSize` `0x10000`, `maxCodeSizeTransition` 6432) since 2026-10-11, owner, ahead of Glamsterdam (cf. EIP-7954); 24,576 before. Probed at block 6434: 65,536 B code deploys (13.27 M gas), 65,537 B is refused, a 50,005 B init code is accepted (the init-code limit follows `maxCodeSize`). Public chains keep 24,576. **Since reset 1 (2026-11-04, executed:** `pqz-core/nethermind/chain/RUNBOOK.md` "Code size 128 KiB on the SCaaS testnet: reset 1", `patch-chainspec.py --testnet-reset`; governance T16): `maxCodeSize` `0x20000` (131,072 B) with EIP-7954 left out, since with EIP-7954 active the limit is 65,536 B whatever `maxCodeSize` says. Measured on throwaway copies (`pqz-core/nethermind/runs/2026-11-03-code-size-probe.txt`, arms C and D; governance T0 `687afdb3`, T0b `dc14ebbe`): 131,072 B deploys, 131,073 B is refused; the init code limit is 262,144 B (2 × `maxCodeSize`), and about 261,768 B is the largest init that fits under the calldata floor [est.]; the largest `.init` row of `size-baseline/` is 74,825 B (`WrappedPqzToken`) |
| Block gas limit | 200,000,000 from genesis (`0xbebc200`, reset 2026-10-22, owner; `TargetBlockGasLimit` 200 M); 16,777,216 before. Per tx: regular gas ≤ 2^24 (EIP-7825), node `max_gas_per_tx` 64 M (owner 2026-10-22) |
| Finality | depth 1, quorum 1 (single-provider trust, reported as such) |
| Classical Zether | open (EIP-2537 live, [CTR-ZTH-0052](../contracts/zether.md#CTR-ZTH-0052), owner ruling 2026-10-31); **deployed 2026-10-31** with `DEPLOY_ZETHER=1` as part of the salt-v2 set (`DEPLOY_SALT` = `keccak256("scaas.deploy.v2")`: UA registry with `zether-bls12381`, OpenFactory with `NORMAL_ZETHER` / `WRAPPED_ZETHER` enabled), e2e passed; addresses and re-run steps in the [RUNBOOK](../../pqz-core/nethermind/chain/RUNBOOK.md#zether-on-the-scaas-testnet-executed-2026-10-31). The phase C set of the same day (salt v1, registry without `zether-bls12381`) is superseded, kept on chain |
| PQZ | Since reset 4 (2026-11-15): the main factory carries the PQZ releases 4, 5, 12, 13 (`DEPLOY_PQZ=1`) and the gen-1 registry `pqz-mlwe` 0x0142 and `mldsa87` 0x0134 on the verifiers `deploy.sh evm`'s first step built on the chain. `PRECOMPILE` tokens: the only chain with the `PQZ`, `MLDSA44` and `MLDSA65` precompiles, from the plugin `Nethermind.Pqz`, chainspec `engine.Pqz` (addresses and image: [CTR-PQZ-0010](../contracts/pq-zero-knowledge.md#CTR-PQZ-0010), [chain integration](../contracts/pq-zero-knowledge.md#chain-integration), [§3](#precompiles)). `OFFCHAIN` tokens ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)) need no precompile and run here as on any EVM chain |

Operator trap, measured on the earlier chain: **a Nethermind chainspec silently ignores Geth-style keys.** With
`pragueBlock: 0` (and `londonBlock`, `cancunBlock`) in Geth form, the chain ran pre-London without a warning: the
BLS12-381 precompiles `0x0b`/`0x0c`/`0x0f`/`0x10` were empty while `alt_bn128` `0x06`/`0x07` answered; headers had no
`baseFeePerGas` (no EIP-1559), no `withdrawalsRoot` (no Shanghai), no `blobGasUsed`/`excessBlobGas` (no Cancun).
Forks must be written with Nethermind's own keys (`eip1559TransitionTimestamp`, `eip2537TransitionTimestamp`, …),
and changing them changes the genesis hash (chain reset). The only detection is to inspect a block header or call
the precompile — the deployment checklist does both, and for classical Zether it adds the two subgroup vectors of
[§3](#3-precompiles). The chainspec was fixed on 2026-08-31 before the reset to
the SCaaS testnet. The earlier 16,777,216 block gas limit admitted only ~5 classical confidential transfers per block (3.33 M gas each,
measured); the 2026-10-22 reset starts at 200 M ([CTR-PQZ-0011](../contracts/pq-zero-knowledge.md#CTR-PQZ-0011)).

Further operator traps, found on the P6f copy of the SCaaS testnet (2026-10-15, `pqz-core/nethermind/runs/2026-10-15-copy-*.txt`):
**no follower could sync the SCaaS testnet's chainspec as it was** — `eip4844TransitionTimestamp` 0 without
`eip4895TransitionTimestamp` makes a syncing peer reject every block (`InvalidWithdrawalsRoot`: the header has no
`withdrawalsRoot`, its wire slot is a zero hash), and without `maximumExtraDataSize` (default 32 B) it rejects every
Clique header (97 B `extraData`; Nethermind's own Clique chainspecs set `0xffff`). A single signer never validates
its own blocks that way, so the live node never showed it. **Zero gas price does not stick:** after the first block
above the EIP-1559 target the base fee is 1 wei for good (the decrease rounds to 0), and the config key
`Mining.MinGasPrice` is not a Nethermind key (reported as an invalid setting; `Blocks.MinGasPrice` is, default 1 wei),
so a transaction priced at 1 wei is never mined; clients price at least `baseFee + 1`.

## 3. Precompiles

<a id="precompiles"></a>

- **EIP-2537 (BLS12-381) is live on Gnosis and Celo.** Measured 2026-08-30 with real `eth_call` to public RPCs,
  all-zero inputs valid under EIP-2537 (G1ADD 256 B, G1MSM 160 B, PAIRING 384 B, MAP_FP 64 B), control `alt_bn128
  ecAdd` (`0x06`) returning 64 B on both:

  | Precompile | Address | Gnosis | Celo |
  |---|---|---|---|
  | `BLS12_G1ADD` | `0x0b` | live (128 B) | live (128 B) |
  | `BLS12_G1MSM` | `0x0c` | live (128 B) | live (128 B) |
  | `BLS12_PAIRING_CHECK` | `0x0f` | live (32 B) | live (32 B) |
  | `BLS12_MAP_FP_TO_G1` | `0x10` | live (128 B) | live (128 B) |

  A missing precompile returns empty `0x`; an input-length error (`invalid input length` on Celo, `PrecompileError`
  on Gnosis) also proves the code exists. Live is not cheap: measured costs are in
  [contracts/zether](../contracts/zether.md).
- **`BLS12_G1MSM` must check the subgroup, and presence does not show it** ([CTR-ZTH-0053](../contracts/zether.md#CTR-ZTH-0053)).
  The merged Zether check rests on it, and the official EIP-2537 vectors pin neither a zero scalar nor `k = 1` on a point
  outside the subgroup. With `T` = `(0, 2)`, a point of order 3, encoded `be64(0) ‖ be64(2)`, both of these `eth_call`s to `0x0c`
  must **fail** before a chain runs classical Zether:

  | Input | A chain that skips the check answers |
  |---|---|
  | `T ‖ be32(1)` | `T` |
  | `G ‖ be32(1) ‖ T ‖ be32(0)` | `G` |

  `G1ADD` takes `T`, which is correct: it has no subgroup check. A failure counts only if the same shape succeeds: `G ‖
  be32(2)` must answer `[2]G` and `G ‖ be32(1) ‖ G ‖ be32(0)` must answer `G`, under the same gas, or the failure may be out of
  gas. `isSupportedOnThisChain()` runs all four under a cap of 100,000 gas each (EIP-2537 prices them at 12,000 and 21,312), so
  a token's `initialize` refuses such a chain, and one pricing G1MSM above the cap. The SCaaS testnet's Nethermind 2.2.0 answers
  all four as required at that gas, the two failures as subgroup errors (read-only `eth_call`, 2026-11-01).
- **PQ precompiles on the SCaaS testnet** (P6f, plugin `Nethermind.Pqz`, [CTR-PQZ-0010](../contracts/pq-zero-knowledge.md#CTR-PQZ-0010)):
  `PQZ` `0x000000000000000000000000000000005caa0f01` (PQZL and PQZH proofs, per-row gas 1.721–6.242 M + 3 per word,
  calibrated 2026-10-31), `MLDSA44` `0x000000000000000000000000000000005caa0012` (59,000 + 6 per message word, calibrated 2026-11-15; the SCaaS
  testnet's chainspec of reset 1 carries 49,000 until reset 4), `MLDSA65`
  `0x000000000000000000000000000000005caa0013` (100,000 + 6 per word, calibrated 2026-11-15, TODO 3zg; the SCaaS testnet's chainspec carries 68,000 until reset 5) and `MLDSA87` `0x000000000000000000000000000000005caa0014`
  (135,000 + 6 per word, calibrated 2026-11-15; the SCaaS testnet's chainspec of reset 1 of 2026-11-04 carries the provisional
  102,000 until reset 4; active only under a schedule that carries `mldsa87Gas`, on the SCaaS testnet from the second schedule, [CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039)), EIP-8355
  layout, empty context; prices frozen in the chainspec's `engine.Pqz`
  ([CTR-PQZ-0011](../contracts/pq-zero-knowledge.md#CTR-PQZ-0011); the rows: the plugin README,
  [Prices](../../pqz-core/nethermind/README.md#prices-calibrated-2026-10-31)). Image `2.2.0-pqz7`; images up to
  `2.2.0-pqz3` served P6f D3's `0x5caa5000…0f01` / `…0012` / `…0013`. A stock Nethermind image ignores
  that section and the addresses stay empty accounts (shown on the copy), so contracts self-test and nodes probe.
  Runbook: `pqz-core/nethermind/chain/RUNBOOK.md`.
- **The tree's schedule after the run of 2026-12-13** (branch `pqz-anonymity-build`; BUILT in the plugin and in
  `pqz-core/nethermind/chain/engine-pqz.json`, UNAUDITED; no live chain runs it before the owner's next reset). The
  genesis schedule carries the ML-DSA prices 111,712 / 151,712 / 203,712, each + 6 per message word
  ([CTR-PQZ-0011](../decisions/CTR-PQZ-0011.md#calibration-raise)). Schedule 1 adds the PQZ pool's rows (ops 8 to 12
  and 14, 2,439,000 to 11,004,000 + 3 per word), the taxed payments' (ops 16 and 17, 4,836,000 to 11,105,000 + 3 per
  word, calibrated 2026-12-26: [CTR-PQZ-0011](../decisions/CTR-PQZ-0011.md#tax-calibration)), `poolSelftestGas`, the Merkle hash op 13's four fixed prices (71,000
  to 90,000) and two Falcon precompiles: `FNDSA512` `0x000000000000000000000000000000005caa0015` (18,000 + 64 per
  message word) and `FNDSA1024` `0x000000000000000000000000000000005caa0016` (21,904 + 64 per message word), input
  `pk ‖ sig ‖ msg` with the round-3 padded signature, always a 32-byte word
  ([pq-zero-knowledge.md §9.2](../contracts/pq-zero-knowledge.md#fndsa-precompiles)).
  The deploy side is BUILT on branch `pqz-pool-l2-u`, UNAUDITED
  ([accounts.md](../contracts/accounts.md#fndsa-precompile-path)): a verifier calls a Falcon precompile only where the
  chain profile lists it as active. In `chain-uids.json` the SCaaS testnet's row alone lists the two Falcon addresses, for
  the genesis of its next reset; until that reset the path has run on a local copy of the chain only
  (`runs/2026-12-05-pqz-pool-l2-U5-copy.txt`). Not measured: lower caps on the precompile path (kept at the Solidity
  caps) and the per-chain gas rows of a Falcon verify by precompile.
- <a id="NET-EVM-0015"></a>**NET-EVM-0015** — **The SCaaS chains keep their PQ precompiles in the `0x…5caa` range; a Draft EIP's
  address is never taken.** The SCaaS testnet and mainnet 22777 serve `PQZ`, `MLDSA44`, `MLDSA65`, `MLDSA87` at the
  `0x000000000000000000000000000000005caa….` addresses above, not at a Draft EIP's (EIP-8355's `0x12` / `0x13` / `0x14`,
  claimed by EIP-8051 and EIP-7932 too): a Draft's address may end up assigned to another function, and a contract
  written for Ethereum would then call a different function on our chain. Once an EIP is Final, the SCaaS chains add its
  precompile at the Final address by a fork, with the same verify, and keep the `0x…5caa` address, so verifiers already
  deployed keep working. Contracts never assume an address: verifiers take it by probe at deploy
  ([accounts.md](../contracts/accounts.md), MD-6). Status: current rule (owner 2026-11-19).
  **Change (owner 2026-12-08, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md)):** the range gains `FNDSA512` at
  `0x…5caa0015` and `FNDSA1024` at `0x…5caa0016`; EIP-8052's addresses are not taken and are never candidates (its
  two-call interface differs). **The keep commitment is enforced by the node** (BUILT in the plugin and
  `chain/add-schedule.py`; tests `Nethermind.Pqz.Test/ScheduleRulesTests.cs`): a later schedule never drops
  `mldsa87Gas`, `fndsa512Gas` or `fndsa1024Gas` once a schedule carries it (`PQ_KEY_DROPPED`) and never raises one of
  the five PQ verify prices (`PQ_PRICE_RAISED`); a genesis allocation at one of these addresses is refused
  (`PQ_ALLOC_RESERVED`).
  **The chain profile's fields and the two deploy flags** (BUILT on branch `pqz-pool-l2-u`, `2f6699397`; UNAUDITED;
  [Falcon precompile spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) FP-9). A row of
  `smartcontracts/evm/chain-uids.json` says whether the chain keeps its own PQ precompiles, `keepsOwnPrecompiles`
  (a boolean), and lists each one under `ownPrecompiles.<kind>` (`mldsa44`, `mldsa65`, `mldsa87`, `fndsa512`, `fndsa1024`)
  as `{address, activation}`: the kind's own `0x…5caa` address and the timestamp of the chain-spec schedule that first
  carries its gas key (0: from genesis). The SCaaS testnet's row: `keepsOwnPrecompiles: true`; `mldsa44`, `mldsa65` and
  `mldsa87` at activation 0; `fndsa512` and `fndsa1024` at 1797164400 (its chain spec's second schedule). A listed,
  active entry is the kind's deploy candidate ([CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069)); a kind without one
  verifies in Solidity. The two flags are `MLDSA_PRECOMPILE` (the three ML-DSA kinds) and `FNDSA_PRECOMPILE` (the two
  Falcon kinds), each `on|off`, default `on`, read once in `DeployBase`
  ([CTR-UA-0023](../contracts/accounts.md#fndsa-precompile-path)'s Change). Checks: `script/deploybook.py` refuses a
  malformed entry, `CHAIN_ROW_PRECOMPILES` (`script/test_deploybook.py` `own_precompiles_checked`);
  `test/ua/UADeploy.t.sol` `test_profile_matches_testnet_chainspec` compares the testnet row's addresses and activations
  with `pqz-core/nethermind/chain/scaas-testnet/genesis.json`, an absent key included; `test_flag_value_refused`,
  `test_one_flag_off_is_solidity_for_its_kinds`.
  <a id="pq-paths"></a>**Change (owner 2026-12-21, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md)'s Change of that
  day; BUILT on branch `pq-kind-path`: the field and its validation `f91727968` (`test_deploybook.py`), the readers of
  the table `87ad291f4` (`test_pq_paths_readers.py`, scaas-rpc's `evm_chain_profiles.rs`), the run-time chain profile in
  the chain step `81975228d` and in `DeployBase` `c0d2877e8`; UNAUDITED;
  [spec](../superpowers/specs/2026-12-21-pq-kind-path.md)): a row may declare the path of each PQ verify kind,
  `pqPaths`.** Some chains serve only some PQ precompiles, each at an address of that chain's
  own. A row of `smartcontracts/evm/chain-uids.json` may hold `pqPaths`, an object with exactly the five kinds as
  keys (`mldsa44`, `mldsa65`, `mldsa87`, `fndsa512`, `fndsa1024`). A kind's value is an object: `path` `precompile`
  with `address` (20 bytes, not zero: where this chain serves the kind) and `source` (where the chain specifies the
  precompile: a pointer for the reviewer, read by no code and no evidence; the deploy runs its own checks); or the kind's software path with no address, `path` `cache` for an ML-DSA kind (the
  registry's check over the cached expanded key) and `solidity` for a Falcon kind. What a declared path leads to is
  the deploy rule of [accounts.md](../contracts/accounts.md#pq-kind-path).
  - **Complete or absent.** A row without `pqPaths` keeps the fields and the two flags above. A row with it declares
    all five kinds and holds neither `keepsOwnPrecompiles` nor `ownPrecompiles`, so a kind never has two sources.
  - **Validation** (`script/deploybook.py`, where `CHAIN_ROW_PRECOMPILES` is checked; refused by name,
    `CHAIN_ROW_PQ_PATHS`): a field that is not an object; a kind missing or a key that is no kind; a `path` that is
    not one of the kind's two; a `precompile` without its address or its `source`; a software path with an address;
    two kinds at one address; `pqPaths` beside `keepsOwnPrecompiles` or `ownPrecompiles`; a key repeated in the
    text, `pqPaths` itself on the row or any key within it (the JSON reader keeps the last silently, so this case is
    the Python check's alone: `deploy.sh` runs it before forge, whose reader cannot see it). A declared address that
    equals a Draft EIP's number (EIP-8355's `0x12`, `0x13`, `0x14`) is not refused: the chain profile states where that
    chain serves the kind, and the deploy's checks (no code, the edge rows) hold for it as for any address
    ([CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069)'s Change of 2026-12-21, owner).
  - **A run-time test chain profile** takes the same field under the confinement of
    [CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069), and the same validation: it never passes through the table,
    so the sender applies the table's check to it and `DeployBase` refuses the same cases on the chain profile it reads.
    `deploy.sh` and the chain step also refuse, before any send, a non-empty chain profile text that is no JSON object,
    `PQ_PROFILE_JSON`, and a `genesisHash` that is not 32 bytes of hex, `PQ_PROFILE_GENESIS` (such a chain profile
    matches no chain and would be dropped silently, the flags deciding); `DeployBase` refuses the second by the same
    name, so a bare forge run does too (review A-4, D-4, D-5).
  - **Other precompiles.** The same shape for every other primitive with a precompile is PLANNED, each in its own
    round (the spec's §9); until then the `PQZ` self-test, the P-256 probe and `eip2537` decide as built.
  - **What each listed chain declares today** (BUILT data, read at `b4a7b17ca`; `eip2537` and `disabledKinds` are in
    `src/chains/<key>/chain-profile.json`). No row declares `pqPaths`; `scaas-testnet`'s alone lists the Falcon
    precompiles (2026-12-26, with the genesis of its next reset). The rows of the two local chains come with their kit
    ([NET-EVM-0022](#NET-EVM-0022)): `scaas-testnet-pre` lists what `scaas-testnet` lists,
    `scaas-testnet-noprecompile` nothing.

    | Chains | PQ verify kinds: the row | Path of each kind, the rule's result | `eip2537` (a record; no deploy code reads it) |
    |---|---|---|---|
    | `scaas-testnet` | `keepsOwnPrecompiles`; `ownPrecompiles`: `mldsa44`, `mldsa65`, `mldsa87` (activation 0) at `0x…5caa0012` / `13` / `14`, `fndsa512`, `fndsa1024` (1797164400) at `0x…5caa0015` / `16` | ML-DSA: the precompile under `MLDSA_PRECOMPILE=on` (set `mldsa-on`), the cache under `off` (set `mldsa-off`); Falcon: the precompile under `FNDSA_PRECOMPILE=on`, Solidity under `off` | no file (`amsterdam` by [NET-EVM-0018](#NET-EVM-0018)'s exception, which carries it) |
    | `ethereum-mainnet`, `ethereum-testnet`, `ethereum-hoodi`, `base-testnet`, `linea-*`, `moonbeam-*` | nothing listed | ML-DSA: cache; Falcon: Solidity | `true` |
    | `base-mainnet`, `celo-*`, `op-*`, `arbitrum-*` | nothing listed | Falcon: Solidity; `mldsa44`, `mldsa65`, `mldsa87` in `disabledKinds` (owner 2026-11-22) | `true` |
    | `avalanche-mainnet`, `polkadot-hub-*` | nothing listed | ML-DSA: cache; Falcon: Solidity | `false` |
    | `avalanche-testnet` | nothing listed | Falcon: Solidity; the three ML-DSA kinds in `disabledKinds` | `false` |
    | `bsc-*`, `gnosis-*`, `polygon-*`, `opbnb-*`, `etc-*`, `hedera-*` | nothing listed | no `chain-profile.json` | not declared |

    The path column is what the rule gives where a deploy is taken. A chain whose chain profile says `cancun` or `osaka`,
    or that has no chain profile file, takes none ([NET-EVM-0006](#NET-EVM-0006)); every chain profile with
    `eip2537: false` is one of them. The SCaaS testnet's row stays as it is: one chain carries two deploy sets there, which a declared path per kind
    would fix to one. A `pqPaths` row for a chain that serves one ML-DSA precompile (the owner's example is BNB Smart
    Chain with ML-DSA-65) waits for that chain to serve it, for its `chain-profile.json` at `amsterdam`, and for the deploy's
    own checks to pass there; `bsc-mainnet`'s README records no precompile today.
- **P-256** (RIP-7212 / EIP-7951 at `0x100`): present on the SCaaS testnet; probed per chain (`has_p256_precompile`); without it
  OpenZeppelin's Solidity verifier costs ~200–330 k gas ([passkeys](README.md#webauthn)).

## 4. Deployment

<a id="deployments"></a>

<a id="NET-EVM-0005"></a>**NET-EVM-0005** — **SCaaS contracts are deployed through a deterministic CREATE2 deployer with
a fixed salt, with `chain_uid` read from the RPC, and the deploy gate checks every `chainUid()`.** Owner ruling
2026-10-07; status **SPECIFIED**. The deploy script reads the chain's genesis block hash from the RPC (from ≥ the
chain profile's RPC quorum), derives `chain_uid` from it and the chain id ([NET-ALL-0022](README.md#NET-ALL-0022), Change
2026-12-02, BUILT) and passes that word as the `chain_uid` constructor argument of every contract that takes one
([NET-ALL-0022](README.md#NET-ALL-0022)): the token implementations, the factory, `SmartKeyAccountFactory`, `SCaaSDex`,
the Universal Account registry, and any later contract that checks a signature. Every deployment — implementations,
factories, registry, DEX — goes through one deterministic CREATE2 deployer with a fixed per-contract salt, so an
address depends only on the init code: a contract whose constructor takes `chain_uid` (and every clone of it) has a
different address on each chain, one without a chain-specific argument the same address on every chain.

Before the
run passes, the deploy gate requires, for each deployed contract, `chainUid()` = the word derived from the RPC's genesis hash and chain id
= the chain profile's `chain_uid`; refuses a `chain_uid` already present in another chain profile, and a private chain's genesis hash
under another chain id
([NET-ALL-0025](README.md#NET-ALL-0025)); and requires the factory to have registered only implementations whose
`chainUid()` equals its own. The run writes `chain_uid` and the DEX list into `deployments/<key>.json` ([NET-EVM-0013](#NET-EVM-0013)), which seeds
the chain profiles of the node and the clients ([NET-ALL-0024](README.md#NET-ALL-0024)). Why: a CREATE address depends on
the deployer's nonce, so the same contract lands at unrelated addresses on each chain and a missed transaction shifts
every later address; with CREATE2 the address follows from what was deployed. Cost: a fixed-salt deployer must exist on
each chain before the first deployment, and a redeploy with the same init code collides with the first (a new
version needs a new salt or new code). On the SCaaS testnet the deployer is in the genesis `alloc` (owner ruling
2026-10-30 for the SCaaS testnet reset): the SCaaS testnet carries the deterministic deployment proxy's runtime code at
`0x4e59b44847b379578588920cA78FbF26c0B4956C` from its 2026-10-31 reset (its keyless pre-EIP-155 deploy transaction, a
fixed 100,000 gas, cannot pay Amsterdam's code-deposit state gas). The same alloc is proposed for mainnet 22777; the
owner decides at the 22777 launch.

**Change (2026-11-07, owner; chain-neutral releases, [CTR-TOK-0029](../contracts/token-wrappers.md#CTR-TOK-0029),
[NET-ALL-0022](README.md#NET-ALL-0022)):** the deterministic deployer is a requirement of every chain (the SCaaS mainnet's genesis
alloc included). The factory (constructor `(bytes32 admin)` only, the first admin's native id; `configureChain` writes its `chain_uid` once), its libraries,
the body modules and the releases are chain-neutral and land at the same address on every chain; only contracts with a
`chain_uid` constructor (the UA registry, the governance router, `SmartKeyAccountFactory`, mandate wallets) differ per chain.
The release list `releases.json` (`RELEASES_JSON`; `RELEASES_WRITE=true` writes it from the first chain) pins every factory,
library, module, release and the first admin (row `admin`) by address and code hash: a later chain's deploy refuses any row that differs,
and on a chain id that `chain-uids.json` lists more than once the admin's run stops after `configureChain` until the
siblings are configured. Status: **BUILT** on branch `ua-mtx-merge` (T71–T74, `test/v2/ChainNeutral.t.sol`,
`ChainNeutralFactory.t.sol`; `DeployBase` writes and checks the list).

A release with a taxed payment names it in its row (kinds 10 to 13; **BUILT**, `DeployBase._taxFields`, UNAUDITED):
`taxedEntry`, `minAmtSetter` and `proofSystemIdTax`, and with the pool `taxedPoolEntry`. A Zether kind's pool id is
`poolProofSystemIdTax`; a PQZ kind names its set (`pqzSet`), the id of a token with sealed openings
(`proofSystemIdTaxSplit`) and one pool id per hash matrix (`poolProofSystemIdTaxMds`, `poolProofSystemIdTaxP2`). The
fields are additive: every reader of the list takes a row's address and code hash, so a row without them stays valid.

<a id="NET-EVM-0014"></a>**NET-EVM-0014** — **Only test networks get the `RescueVault` in the genesis `alloc`; mainnet 22777
(`scaas-mainnet`) and every `*-mainnet` chain never do.** Owner ruling 2026-11-14; status **BUILT** (vector, patch tool and
their tests; the SCaaS testnet's reset 4 is the first chain made with it). On the SCaaS testnet the genesis carries the
`RescueVault` ([CTR-GOV-0025](../decisions/CTR-GOV-0025.md)) at `RescueLib.SCAAS_DEV_RESCUE`
`0xEA6267e8E26fee29babCD5dA1AEEdaA02168D099` (owner 2026-12-03: a new first admin, same code; was `0xf687dc5A3CdA3ac47032AD9DD07730aAeCEa0e73`, owner 2026-11-29: rebuilt with OpenZeppelin 5.7.0; before it `0xd33d17991f57BefB4CcBb3E57c477c10BdE5B465`; in the committed `pqz-core/nethermind/chain/scaas-testnet/genesis.json` since 2026-12-26, on the chain from its next reset): its runtime code exactly as the CREATE2 deploy of the committed
`rescue-vault-init.hex` leaves it (nonce 1), and the storage its constructor would write for admin = the native UA of test key
`0x…01` (slot 0) and rescuer = test key `0x…02` (slot 1, `seq` 0 in its upper bytes). The account is the vector
`smartcontracts/vectors/governance/rescue_vault_testnet_alloc.json` (`test_testnetGenesisAlloc` makes and checks it);
`pqz-core/nethermind/chain/patch-chainspec.py --testnet-reset --rescue-vault-alloc <vector>` adds it and nothing else to the
accounts. **On `scaas-mainnet` and every `*-mainnet` chain there is no alloc:** the vault comes through the public CREATE2
deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C` (`script/DeployRescueVault.s.sol`) with the real dev admin of the
committed init code, counterfactual until needed. The patch tool refuses an alloc for chain id 22777 or for an alloc file
whose chain key ends in `-mainnet` (`RESCUE_VAULT_ALLOC_MAINNET_REFUSED`, before any other check). The real dev admin never
signs a `setRescuer` or `rotateAdmin` toward a test key: the vault's signatures are chain-neutral and replay on the vault of
every chain, mainnet included. Why: the testnet matrix runs the vault's admin rows with test keys only, without the real
admin's key and without `anvil_setStorageAt`. Cost: the testnet vault is not the other chains' (its admin is a public test
key, so anyone can take it there; the testnet holds no value), and the alloc moves the testnet's genesis hash.

<a id="pqz-offchain-releases"></a>**PQZ releases for `OFFCHAIN` tokens** (group 3f; contracts and the deploy form BUILT, T44 +
T45 `2cce490d`). On a chain where `PqzKeyVerifier` cannot be deployed (no `PQZ` precompile, so its constructor self-test
fails) a PQZ release takes `env.deps = [0]`: only `OFFCHAIN` tokens initialize on it, a `PRECOMPILE` one refuses
`SelfTestFailed(address(0))` ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)). The PQZ releases are deployed by
`script/pqz/e2e.py`, whose zero-dep form is `--zero-dep` (the registry's `PqzKeyVerifier` is still deployed for the
registration proofs). The chain must still take the code and the deploy gas of the PQZ kinds and their body modules
([NET-EVM-0006](#NET-EVM-0006), the [module releases](#body-module-releases)), so a public chain runs them only after its own
Glamsterdam fork. Hedera is refused in both modes. A PQZ key rotation ([CTR-UA-0042](../contracts/accounts.md#CTR-UA-0042)) stores
the new version's proof by `storePqzPop`, which at `n2816-kmax65536` sits at the 60 M ceiling: a chain at that set with a 60 M
block cannot rotate (a 60 M chain is in practice an `n2304-kmax4096` chain).

<a id="NET-EVM-0006"></a>**NET-EVM-0006** — **Every Foundry profile compiles for the `amsterdam` EVM: every chain that runs these contracts
requires Glamsterdam, and a public chain is deployed only after its own fork.** Owner ruling 2026-10-21; status **BUILT**.
The SCaaS testnet (22779) runs Nethermind 2.2.0 with Amsterdam from block 1, and the test suite runs on Foundry 1.9.0,
which needs `experimental = true` for `evm_version = "amsterdam"`; the profiles `default`, `scaas-testnet`, `zether`,
`gnosis`, `celo`, `bsc`, `polygon` and `base` all set it, with one set of gas bounds. No contract reads `block.slotnum`
(EIP-7843): Clique has no slot, so the opcode is off on the testnet. The bytecode equals the earlier `osaka` build apart
from the metadata; the gas bounds of the tests moved with Amsterdam's prices (EIP-8037 state gas, EIP-8038 storage writes,
EIP-7976 calldata floor, EIP-2780 intrinsic), each re-pin names its EIP in the test. The flows' total gas (regular + EIP-8037
state gas) exceeds 2^24, up to about 115.7 M simulated for the largest implementation deploy (`WRAPPED_PQZ`, 121.4 M at × 1.05, table below), so the SCaaS testnet runs a 200 M block gas limit
(genesis `gasLimit` `0xbebc200`, reset 2026-10-22; `TargetBlockGasLimit` 200,000,000).

**Change (owner 2026-11-03, [CTR-GOV-0019](../decisions/CTR-GOV-0019.md)):** the SCaaS testnet runs every Amsterdam EIP but EIP-7954, by removing `eip7954TransitionTimestamp` from its chainspec, because with EIP-7954 active the code limit is 65,536 B whatever `maxCodeSize` says (`pqz-core/nethermind/runs/2026-11-03-code-size-probe.txt`). `maxCodeSize` is `0x20000` (131,072 B); the init code limit is then 262,144 B, measured. The SCaaS mainnet (22777) stays the owner's at launch. Every other chain keeps the rule above. Status: **BUILT, executed 2026-11-04** (SCaaS testnet reset 1, owner's go; `patch-chainspec.py --testnet-reset`, governance T16 `52ef7d22`, `55a97e0e`, refusing every chain but the SCaaS testnet): image `2.2.0-pqz7`, genesis unchanged `0xf1f491ab…3164`; 65,537 B and 119,800 B deploy at a 200 M block, `WrappedPqzToken` (72,160 B) is deployed; `pqz-core/nethermind/chain/RUNBOOK.md` "Code size 128 KiB on the SCaaS testnet: reset 1", `smartcontracts/evm/runs/2026-11-04-testnet-reset1-7622.txt`.

**Change (owner 2026-11-30; SPECIFIED):** every EVM chain that runs these contracts has EIP-2537 (the BLS12-381
precompiles `0x0b`–`0x11`), on top of the Glamsterdam rule above and for a contract deployed under [NET-EVM-0018](#NET-EVM-0018)
too; a chain without it is not a deployment target, so no EVM software path for BLS12-381 is built (classical Zether, its
pool, BLS multi-signatures). Glamsterdam includes it (EIP-2537 shipped in Prague). The deploy check that probes the
precompiles before a release is PLANNED (with `forkcheck.py`'s checks).
<a id="fork-live-gate"></a>**Change (owner 2026-12-21; BUILT on branch `pq-kind-path`: the gate `f287db164`
(`script/fork_live_gate.py`, `test_fork_live_gate.py`), the send sites and their completeness test `2bf2f4778`
(`send_sites.json`, `test_send_sites.py`), the senders `bf679b7a3`, `12f609223` and `b93320506`
(`test_entry_gates.py`, `test_deploy_pqchatstore.py`); passed on a Nethermind copy,
`smartcontracts/evm/runs/2026-12-22-pq-kind-path-copy.txt`; UNAUDITED;
[spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §7): every EVM deploy target runs Amsterdam, and the deploy
checks on the live chain that EIP-2537 and EIP-8037 are active; without either it is refused.**
- **The declared fork is not enough.** The built gate (`script/forkcheck.py set-gate`, `FORKCHECK_SET_FORK`) reads the
  chain profile's `evmFork` only and passes `scaas-testnet`, the two local chains of [NET-EVM-0022](#NET-EVM-0022)
  (with their kit) and `local-…-testnet` without a chain profile file. A chain can declare Amsterdam and lack one of
  its EIPs: the SCaaS testnet runs Amsterdam without EIP-7954.
- **Two live checks, before any transaction of the run**, by zero-send calls at one pinned block over the node
  list ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)). Both always run, and a refusal names each that failed.
  - EIP-2537 (BLS12-381): the BLS12-381 rows of `script/UAPrecompileProbe.sol`, by an `eth_call` with no `to`; not
    passed is `FORK_NO_EIP2537`.
  - EIP-8037 (state gas): two `eth_estimateGas` calls of one fixture creation, at 1,000 and at 4,000 runtime bytes,
    with one calldata cost. Each call names `from` and `data` only. The slope between them, in gas
    per runtime byte, must be inside 1,400 to 1,700, both ends inclusive (4,200,000 ≤ the difference ≤ 5,100,000,
    in integers; the window accepted by the owner 2026-12-21, widened only by the owner); outside, on either side, is `FORK_NO_EIP8037`. A chain with EIP-8037 charges the code deposit as state gas, 1,530 per
    byte, and its estimate holds it; a chain before it charges 200. What a chain adds to every estimate cancels in
    the slope. Both creations total far below 2^24 gas, so EIP-7825 plays no part. Measured on anvil 1.9.0: 1,530.29
    at `amsterdam`, 200.10 at `osaka` (`smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.txt`); on a
    Nethermind copy of the SCaaS testnet, E2 − E1 = 4,627,300, 1,542.43 per byte
    (`smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe-nethermind.txt`).
- **Every sender.** The gate is not `deploy.sh evm`'s alone: it binds every entry that sends a transaction creating
  one of these contracts on an EVM chain, the chain step run alone, the scripts of `script/pqz/` and
  `script/onchain/`, `deploy_pqchatstore.py`, `deploy.sh hedera` and the test harnesses that broadcast on an anvil of their own included
  (the list and its completeness test: the spec's KP-23). No sender runs on a chain before Amsterdam
  ([ARCH-POS-0033](../decisions/ARCH-POS-0033.md), which superseded [NET-EVM-0018](#NET-EVM-0018)):
  `deploy_pqchatstore.py`'s own local gate moves from `cancun` to `amsterdam`. `forkcheck.py`'s check (4) runs cases on
  a throwaway anvil at an older fork, the backup's own chain: it is no deploy target and the gate does not bind it
  (owner 2026-12-21).
- **One rule on every EVM chain.** The SCaaS testnet and the local chains get both checks; no key is exempt.
- **Fail closed.** Nodes are compared by each node's verdict, never by an estimate's number. Under failover one node
  answers the whole gate, and a gate call it refuses or fails refuses the run under the check's name: the gate does
  not move to the next node. Under `--rpc-agree` a check passes only on a strict majority of "passes" verdicts among
  the listed nodes. An entry that knows its chain passes `--chain` and `--block0`: a node reporting another chain id
  or block 0 refuses the run, `FORK_GATE_CHAIN`, before either check (another chain id at once, whatever its block-0
  read does), and under `--rpc-agree` a node whose identity read fails gives no verdict while the denominator stays
  the full list. The chain step is bound to the pair `deploy.sh` gated, which gates once per deploy
  (`pq_verifiers.deploy_sh`, imported, gates no second time; the step's command line run alone always gates): each
  node's own pair is checked in the read, and a node or a read of another pair refuses the run by the same name,
  outside failover and the vote. Before each send the step identifies every node of the send list again, then each
  node right before each of its attempts (the transport never posts a signed transaction twice; a 429 or 503 on it is
  asked again by the sender, at most five more times, `Retry-After` honoured, as `e2e.py` does): one on another pair
  refuses the run, `FORK_GATE_CHAIN`, with no further send; one whose identity read fails gets no send (no further
  attempt) and is named in the log (reviews E-8, E-10, R4-1). `deploy_pqchatstore.py` sends the same way, bound to
  the pair its gate passed on (review E-11). `e2e.py` refuses a chain read after its gate that gives another pair, by
  the same name, before it takes the chain's uid (review E-9), and identifies its RPC against the gated pair before
  every attempt of a signed transaction, retries included (review E-12). `deploy.sh evm` exports `CHAIN_UID` (the
  gated pair's word, which the simulation then requires) and reads the chain id and block 0 again before each forge
  batch, `FORK_GATE_CHAIN` on another pair, `FORK_GATE_READ` when either read fails (reviews A-11, R4-2). These reads
  do not close the window between a check and the send after it: an RPC that changes chain inside it is an untrusted
  RPC, under the rule of the spec's
  [§7](../superpowers/specs/2026-12-21-pq-kind-path.md#rpc-identity-window) (owner 2026-12-22). A missing probe
  artifact, or a failed build of it, is `FORK_GATE_PROBE_MISSING`, never a pass (review D-5).
- **Zether.** [ARCH-POS-0046](../decisions/ARCH-POS-0046.md) is the Zether-specific name of the EIP-2537 half,
  `ZETHER_NO_EIP2537`, where a forge run still meets a failing probe
  ([zether.md](../contracts/zether.md#zether-no-eip2537)). The Change of 2026-11-30 above is unchanged, and this is
  its deploy check, no longer PLANNED without a spec.
**Change (owner 2026-12-05; SPECIFIED):** Hedera has no exception: HSCS has no EIP-2537, so Hedera is not a deployment
target, like every other EVM chain without it ([networks/hedera.md](hedera.md)).
**Change (owner 2026-12-08, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md); the plugin BUILT; the deploy side BUILT on
branch `pqz-pool-l2-u`, `2f6699397`; UNAUDITED):** a Falcon verify precompile is optional on a chain, as an ML-DSA one
is. A chain without it keeps `fndsa512` and `fndsa1024` on the Solidity verifier, which fits every EVM chain whose
verify budget is at least 7,000,000 ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)); the precompile changes a cost,
never a deployment requirement ([§3](#precompiles), [NET-EVM-0015](#NET-EVM-0015)). As built, `DeployBase` installs the
Solidity verifier for each of the five PQ verify kinds whose flag is `off`, or that the chain profile does not list,
or whose listed activation is still ahead (`test/ua/UADeploy.t.sol` `test_profile_lists_none_or_keeps_none_is_solidity`,
`test_before_activation_is_solidity`, `test_one_flag_off_is_solidity_for_its_kinds`,
`test_production_chain_profile_is_solidity`).

**Change (owner 2026-12-05; SPECIFIED):** every EVM chain that runs these contracts has the standard precompiles `0x01`–`0x08` (`ecrecover`,
SHA-256, RIPEMD-160, identity, MODEXP, bn254 add, mul and pairing), which the required Glamsterdam fork carries, as
well as EIP-2537; a chain without them is not a deployment target, and no software path is built for them
([ARCH-POS-0018](../decisions/ARCH-POS-0018.md) is met by the requirement, as for EIP-2537). P256VERIFY (`0x100`) stays optional: a
software verifier exists. The deploy probes (`bn254G2` and the BLS12-381 probe of `script/UAPrecompileProbe.sol`) stay
as safety checks.

<a id="NET-EVM-0018"></a>**NET-EVM-0018** — **On a chain without the Amsterdam fork a contract deploys only when its `amsterdam`
build fits that chain** (owner 2026-11-21, ARCH-POS-0019 Q1, per contract; the five conditions a controller call of
[ARCH-POS-0020](../decisions/ARCH-POS-0020.md) C5, revised after the review; the five checks **BUILT** on branch `chains-arweave`
(plan T4: `smartcontracts/evm/script/forkcheck.py`, its test `script/test_forkcheck.py`, the fixtures `test/forkcheck/`, the gate
step `forkcheck`; their application to `PqChatStore` is SPECIFIED, plan T6). NET-EVM-0006 is unchanged: one compile
target, `amsterdam`. The deploy script checks before it sends: (1) the runtime and init code are within the chain's caps; (2)
the deploy transaction is within the chain's live block or transaction cap at the chain's own pricing; (3) an **allow-list**
scan: every byte in code position of the runtime and init code is an opcode the chain's fork defines, the code walked with each
opcode's immediate length from the compile target's table (`PUSH1`–`PUSH32` and any `amsterdam` opcode with an immediate), the
code and data boundaries taken from the compiler's output (the metadata length, the constructor arguments and the runtime
appended to the init code), never guessed; a byte the scan cannot place is a refusal; (4) the contract's tests **execute at
the chain's fork** on the `amsterdam` artifact's bytes, never a recompile: real transactions to `anvil --hardfork <the chain's
fork>`, or a forge profile whose `evm_version` is that fork and which loads the pinned artifact's bytes; the same run holds a
control that must fail, a fixture whose `amsterdam` artifact uses an opcode the fork lacks (`CLZ` for Cancun), and a run whose
control is green is void; gas figures at that fork are recorded and never compared with the Amsterdam pins; (5) every
precompile the contract calls, declared per contract in the release data, answers a known-answer `eth_call` on the chain at
deploy time. Before a mainnet deploy, the chain's testnet runs a real round trip of the contract (`anvil` is not the chain's
client). A contract that fails (3) or (5) waits and goes to the owner: a build for an older fork changes NET-EVM-0006, and a missing
precompile means [ARCH-POS-0018](../decisions/ARCH-POS-0018.md)'s software path, never a disabled kind. A whole
SCaaS set still waits for the chain's Amsterdam fork. Design: the [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) §4.5.
How it is built (controller calls, ARCH-POS-0020 Change of T4): a chain profile states its fork and caps in
`smartcontracts/evm/src/chains/<key>/chain-profile.json` (`evmFork`, `codeSizeLimit`, `initCodeSizeLimit`, `txGasCap` (null: none) and
the recorded `blockGasLimit`; a key without the file is refused by name, `FORKCHECK_PROFILE`, except the reset chain `scaas-testnet`,
the two local chains of [NET-EVM-0022](#NET-EVM-0022) (with their kit)
and a local anvil `local-…-testnet`, which are `amsterdam`; `avalanche-mainnet` and `avalanche-testnet` are `cancun`, 24,576 B and
49,152 B, no transaction cap), and `deploy.sh` refuses a whole set on any other fork (`FORKCHECK_SET_FORK`); a contract declares its precompiles in
`smartcontracts/evm/release-data/<Contract>.json` (`precompiles`: address, input, known output; a file without the list is
refused, and an empty list is refused when the code holds `CALL`, `CALLCODE`, `DELEGATECALL` or `STATICCALL` in code
position); the scan cannot see code a contract builds at run time (`SSTORE2.write` assembles its blob's init code in memory:
`PUSH2`, `DUP1`, `PUSH1`, `CODECOPY`, `RETURN`, all Cancun), which check (4) covers by running the writes; the control is red only for its missing opcode (its deploy green, its call an execution error and its receipt status 0;
else `FORKCHECK_CONTROL`), and the gate step `forkcheck` also runs it green at `osaka`, where that green run under the
Cancun expectation is void; check (4) runs only the cases of the contract under deploy (each entry's artifact its init code and runtime, at
least one case; else `FORKCHECK_CASES`); the scan places code by the compiler's source-map instruction count, then solc's `INVALID`, then the runtime (in the
init code), then the data sections the compiler's legacy assembly lists (`forge build --extra-output evm.legacyAssembly`; none
without it), then the CBOR metadata (in the runtime), and refuses anything else, a second sub-assembly (code the walk does not
reach) included; `DUPN`, `SWAPN` and `EXCHANGE`
(EIP-8024), which solc 0.8.38 does not emit, are bytes the walk cannot place; chain reads take the strict majority of the node
list on the value used, never a whole answer (a block's hash and gas limit at a number 16 below the head a strict majority
reaches, a code, a call's answer, a receipt's consensus fields; a height, an estimate or a fee is the number a strict majority
reports at least). Each refusal is named `FORKCHECK_*`.

**Minimum block gas limit per release kind (review C5-1; controller proposal, owner may override; no code-size work before
Glamsterdam).** A release is one `CREATE2` of the whole implementation in the registrar's transaction. Under EIP-8037 the
code deposit is state gas at 1,530 per byte of runtime, EIP-7825 caps only the regular gas at 2^24 = 16,777,216, and the
transaction's gas may not exceed the block gas limit, so a release needs `runtime × 1,530 + 16,777,216` of block gas limit
(the 2^24 term is the regular-gas bound, not the measured figure: `WrappedPqzToken` simulates at 4.97 M regular).
Runtime sizes are `smartcontracts/evm/size-baseline/`'s and the figures below are forge's simulated Amsterdam gas of each
release's creation as one transaction, not real receipts, measured on branch `governance` (T16, `52ef7d22`;
`smartcontracts/evm/runs/2026-11-03-governance-deploy-gas.txt`, `test/governance/GovDeploy.t.sol`
`test_releaseGasPerKind`, `test_everyKindsReleaseFitsTwoHundredMillion`): regular gas (the frame's `gasTotalUsed` × 64/63) and
EIP-8037 state gas (the code deposit at 1,530 per byte and the new account), their total, and that total × 1.05
(the explicit gas limit `deploy.sh` sends, [NET-EVM-0011](#NET-EVM-0011)), the gas the transaction asks of the block. The factory's `deployTokenImplementation`
adds its own frame and a slot or two. A kind fits when regular × 1.05 < 2^24 (EIP-7825) and total × 1.05 ≤ 200,000,000. Anvil 1.8.5's
own `gasUsed` did not charge EIP-8037, so it said nothing here (anvil 1.9.0 charges the code deposit at 1,530 per byte in
its estimate and its receipt, `smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.txt`; the releases are not measured again on it); the one run over a real client (the SCaaS testnet, Nethermind, the pre-round
sizes, `runs/2026-10-31-fs3-t13-pqz-7622-public-rpc.txt`) gave `UARegistry` 58.1 M, `NormalToken` 61.1 M, `WrappedPqzToken` 96.5 M.

| Kind (contract) | Runtime | Init | Deploy gate need | Regular | State | Total | Total × 1.05 | 200 M block |
|---|---|---|---|---|---|---|---|---|
| `NORMAL` (`NormalToken`) | 40,853 B | 43,899 B | 79.3 M | 2.88 M | 62.79 M | 65.66 M | 68.9 M | fits |
| `WRAPPED` (`WrappedToken`) | 52,297 B | 55,414 B | 96.8 M | 3.63 M | 80.30 M | 83.92 M | 88.1 M | fits |
| `NORMAL_ZETHER` (`NormalZetherToken`) | 50,547 B | 55,106 B | 94.1 M | 3.61 M | 77.62 M | 81.22 M | 85.3 M | fits |
| `WRAPPED_ZETHER` (`WrappedZetherToken`) | 62,472 B | 67,169 B | 112.4 M | 4.39 M | 95.86 M | 100.25 M | 105.3 M | fits |
| `NORMAL_PQZ` (`NormalPqzToken`) | 56,191 B | 59,900 B | 102.7 M | 3.92 M | 86.25 M | 90.17 M | 94.7 M | fits |
| `WRAPPED_PQZ` (`WrappedPqzToken`) | 72,160 B | 76,009 B | **127.2 M** | 4.97 M | 110.69 M | 115.65 M | **121.4 M** | fits; above 65,536 B: needs `CHAIN_CODE_LIMIT=131072` and a chain without EIP-7954 |
| the DEX (`SCaaSDex`) | 33,574 B | 35,928 B | 68.1 M | 2.36 M | 51.65 M | 54.01 M | 56.7 M | fits |
| `GovernanceRouter` (one per chain and UA registry, not a release) | 20,073 B | 21,126 B | none (under EIP-170) | 1.40 M | 30.90 M | 32.29 M | 33.9 M | fits |
| `UARegistry` (split; with `mldsa87` / `fndsa1024`, merge of main 9c760b4a) | 29,710 B | | 62.2 M | | | | | |
| `UARegistryLib` (linked library of the registry; likewise) | 36,192 B | | **72.2 M** | | | | | |

"Deploy gate need" is the formula `runtime × 1,530 + 2^24` applied to `size-baseline/` (`DeployBase._releaseGasNeed`,
arithmetic, not a measurement); it is the higher figure in every row, since it charges the 2^24 regular cap whole. The
largest runtime the gate admits at a 200 M block is **119,753 B**, below the 131,072 B `maxCodeSize` of the next reset. The
registry rows were not simulated in this run; the registry-split simulation (`runs/2026-11-01-typed-signing-r2-deploy.txt`,
whole transactions, at the sizes of the split) gave `UARegistry` 46.5 M and `UARegistryLib` 54.7 M. The registry has two gates
(owner ruling 2026-11-01; `_requireReleaseGas("UARegistry")` and `_requireReleaseGas("UARegistryLib")`, `require_release_gas` in
`e2e.py`, `test_registryDeployGate`): a plain stack (`Deploy.s.sol`: `NormalToken`, the DEX, the registry and its library) is held
by `NormalToken`'s 79.3 M, the full stack by `WrappedPqzToken`'s 127.2 M gate. **The gate over-refuses:** it reserves all of
2^24 for regular gas, but a deployment's regular gas is far below it (at most 4.97 M in the table), so a chain whose block limit
sits between the two refuses a stack that would deploy. The formula is the owner's and stays; this sentence records the margin. A
chain with an Ethereum-like 60 M block holds no kind at all: the `UARegistryLib` gate (72.2 M) and `NormalToken`'s (79.3 M)
refuse, and nothing is sent. Such a chain needs a raised block gas limit (no gas price or limit is assumed: the check below reads
the chain's actual value).

**Declared code limit (GD-4, CTR-GOV-0019; BUILT on branch `governance`, T2 `7edcad34`, T16 `52ef7d22`).** `DeployBase` refuses a
release whose runtime exceeds `CHAIN_CODE_LIMIT` (env, default 65,536, the value of EIP-7954), naming the contract, before
anything is sent. The limit is declared, never derived from a chain id: one rule on every chain. The SCaaS testnet's
runbook sets 131,072 after the next reset. A chain's own limit stays the last word: a deploy it refuses fails closed.

**What the block limit bounds (EIP-8037).** A transaction is included only if its `tx.gas`, which covers regular plus state gas, fits the block gas limit; EIP-7825's 2^24 caps only the regular part. The block's `gas_used` is `max(Σ regular, Σ state)` and is accounting, not an inclusion test. The sender pays `max(total, floor)` where `total` is execution plus state gas and `floor` the EIP-7976 calldata floor; below the floor the sum of the two gas columns overstates the charge. A deployment such as `storePqzPop` at `n2816-kmax65536` (60.11 M regular + state in the registry-split measurement) therefore does not fit a 60 M block.
**Deploy gate:** `DeployBase._requireReleaseGas(contract)` (called before the `UARegistry` creation and each `deployTokenImplementation` /
`deployDexImplementation`) and `script/pqz/e2e.py` read `block.gaslimit` (`eth_getBlockByNumber`) and refuse before
sending when it is below the kind's need; the sizes come from the baseline file at run time, so the figures follow the
ratchet. The deploy tests assert regular + state gas against the same budget next to the 2^24 check.

Runbook notes: (1) read the genesis hash from every configured RPC and stop if they differ; (2) on a private chain,
confirm the genesis carries its unique `extraData` nonce before deploying; (3) deploy the CREATE2 deployer once per
chain, then the implementations, the factory, the `SmartKeyAccountFactory`, the registry and the DEX; (4) run the gate;
(5) publish the chain profile update (`chain_uid`, contract addresses, DEX list) to the node's chain row and the clients'
pinned chain profiles in the same release; the node re-checks every `chainUid()` at activation and every start
([NODE-GW-0007](../node/gateway.md#NODE-GW-0007)).

Transitional (BUILT, P1e): `smartcontracts/scripts/deploy.sh evm <rpc>` runs the forge script `script/Deploy.s.sol` (reads
`PRIVATE_KEY`, `REGISTRAR`, `DEPLOY_SALT`, `CHAIN_UID`, `NOTICE_PERIOD`) through the deterministic deployer at
`0x4e59b44847b379578588920ca78fbf26c0b4956c` (`new X{salt: DEPLOY_SALT}`; default salt `keccak256("scaas.deploy.v1")`) and
the gate of `DeployBase.sol`: `chainUid()` of the factory and of each implementation equals `chain_uid` (BUILT 2026-12-02,
[NET-ALL-0022](README.md#NET-ALL-0022): the word derived from block 0's hash and the chain id, which `CHAIN_UID`, when set, must
equal). The script stops when the deployer has no code: on such a
chain, deploy it first (the keyless presigned deployment transaction of that proxy, funded by a transfer to its signer)
and re-run. `forge script … --broadcast` needs `--sender <deployer address>`, which `deploy.sh` and the e2e pass; forge
places every library the script links, through the deterministic deployer by CREATE2 (checked 2026-11-28 on a local
chain: each library's transaction is `CREATE2`, `PqChatLib` at the same address in forge's tests and on the chain),
so a release whose init code links a library has the same address on every chain; it places them on every run, whatever
the script's flags (`PqChatLib` too without `DEPLOY_PQCHAT`, about 8.5 M gas asked). It deploys `OpenFactory` (notice period `NOTICE_PERIOD`
seconds; owner ruling 2026-10-20: every mainnet — any chain outside `DeployBase._isTestChain`'s fixed list of test /
dev chains, so 22777, Hedera 295 and an unknown chain too — defaults to and may not go below 3 days; the SCaaS testnet defaults to 10
minutes, the other listed test / dev chains to 0; at most 30 days, the factory's `MAX_NOTICE_PERIOD`; `DEMO_SUPPLY`
needs 0), first the `GovernanceRouter` (CREATE2, after the UA registry and before every release, JSON `governance_router`;
every release's `Env.govRouter` names it, [CTR-GOV-0015](../decisions/CTR-GOV-0015.md)), and, when
the deployer is the factory's first admin (`REGISTRAR`, default the deployer), publishes env 1 of `NORMAL` and of the DEX (the factory, `chain_uid`, the UA registry, the
`SmartKeyAccount` implementation, Hedera, the linked libraries with their code hashes) and has the factory deploy
(plan 5g-Z2, [CTR-TOK-0003](../contracts/token-wrappers.md#release-env)) `NormalToken` as
version 1 of `NORMAL` on the UA registry (since UA-4 every token implementation carries the UA ledger and is over
EIP-170, so `deploy.sh` always passes `--disable-code-size-limit` (forge applies EIP-3860 to the script contract itself; the chain
enforces its own limit) and `--slow` (one tx per block, because forge's parallel broadcast can strand a deploy tx that doesn't fit the block's remaining gas), and the chain needs 64 KiB code;
with `DEPLOY_WRAPPED=1` also `WrappedToken` as version 1 of `WRAPPED`, gated the same way, JSON `implementation_wrapped`, governance T16, GD-12), the `SCaaSDex`
implementation as DEX version 1 (a DEX is a `createDex` clone) and `SmartKeyAccountFactory` (P4); with `DEMO_SUPPLY`, two
kind-`NORMAL` demo tokens; the v1 line left the deploy in P5 (`legacy/p5/`) ([deploy](../contracts/README.md#build-ci-and-pins)).
Since UA-3 it also deploys the UA registry generation 1 with its verifiers on every chain (first, since UA-4: the token implementations take its address; `_deployUARegistry`; budget
12 M, Hedera 10.5 M): the EIP-2537 kinds and `bls-bn254-minsig` only where `script/UAPrecompileProbe.sol`, asked
through an `eth_call` with no `to` (the node's own precompiles), passes (the Zether kind `zether-bls12381` among them, on every chain but Hedera); no chain-id lock for any kind (owner ruling 2026-10-31); the PQ signing kinds (P6c, unaudited) wherever the kind's cap is ≤ 75 % of the budget (owner 2026-11-15; 66 % by the ruling of 2026-10-31; all four at 12 M and on Hedera's 10.5 M), ML-DSA on the chain's precompile or (`MLDSA_PRECOMPILE`, [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)'s Change) in
Solidity on the registry's expanded-key cache: an ML-DSA UA's cache parts (`cacheExpandedKey`, one transaction each,
each under 2^24 regular gas, `UAKeyNotCached` otherwise) come before its `register` ([accounts.md §1.9](../contracts/accounts.md#verifiers)). `mldsa87` (0x0134) only where
an ML-DSA-87 precompile answers its EIP-8355 probe (`0x14`, or the SCaaS testnet's `0x…5caa0014`), the cap 250,000 a provisional
estimate; elsewhere, since 2026-11-15, on the registry's three-part expanded-key cache at 8,850,000 where the 75 % rule and the
parts' block check pass (every 12 M budget; not Hedera) ([CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039)'s Change; BUILT on
`3zh-mldsa`). `fndsa1024` (0x0135) on every chain whose budget holds its cap 5,250,000 at ≤ 75 % (every EVM budget ≥ 7,000,000;
pure Solidity, no precompile; [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040); BUILT on branch `mldsa87`; the cap is provisional until
T-GAS). The other families refuse `0x0135` until their own round; Algorand's `falcon_verify` is deterministic Falcon-1024 (a fixed
salt) and cannot verify this kind's randomized round-3 signatures.
Change (owner 2026-12-08, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md) items 1 and 7; BUILT on branch `pqz-pool-l2-u`,
UNAUDITED): which of the five PQ verify kinds (`mldsa44`, `mldsa65`, `mldsa87`, `fndsa512`, `fndsa1024`) runs on a
precompile is decided per kind by the deploy rule of
[CTR-UA-0023](../contracts/accounts.md#fndsa-precompile-path)'s Change, from the chain profile and the two flags. The
probe wording above (the Draft address `0x14` included) and "pure Solidity, no precompile" are the state before that Change;
the caps, the 75 % rule and the cache's block check are unchanged.

It writes
`deployments/<key>.json` ([NET-EVM-0013](#NET-EVM-0013): its header first; `token_factory`, `implementation_normal`, `implementation_wrapped` (with `DEPLOY_WRAPPED`), `dex_implementation`, `ua_registry`, `governance_router`, `chain_uid`, `smart_key_account_factory`,
`smart_key_account_implementation`, `demo_token`, `demo_token_2`; `factory`, `implementation`, `dex`, `scaas_dex` are gone with v1),
which seeds the client and the node configuration. forge writes it during the simulation, before the broadcast; `deploy.sh` puts the previous file back (or removes the new one) when the broadcast fails.
**Deploy order and the factory admin ([CTR-GOV-0023](../decisions/CTR-GOV-0023.md), NET-EVM-0005). BUILT (T10).**
`SmartKeyAccountFactory` → the relay pair (`RelayFeeRouter` and its executor) under the constant `RELAY_SALT =
keccak256("scaas.deploy.v1")`, reused when its code is there (one address on every chain and stack; `DEPLOY_SALT` moves only
the rest) → the UA registry → the router → `ComplianceRegistry(COMPLIANCE_ADMIN, router, chainUid)` with `DEPLOY_REGULATED`
(`COMPLIANCE_ADMIN` a UA id, `bytes32`, required) → `ZetherStatements` with `DEPLOY_ZETHER` → `OpenFactory(pad(admin))`, whose
address depends on none of them → `configureChain` → `setChainEntries` (the relay pair, the registry, the account factory,
`ZetherStatements`; 0 leaves an entry open), then the gate compares `directory()` with what the run deployed → envs and
releases (the admin's own deploys: its own approval) → `transferAdmin(FACTORY_ADMIN_NEXT, chainUid)` when set (optional `bytes32`;
`FACTORY_ADMIN_NEXT` accepts by its own signed `mtxAcceptAdmin`, a separate step). The book gains `factory_admin` and
`factory_pending_admin`; the gate reads `admin()` and `pendingAdmin()` against them. The sending run (`DeploySend.s.sol`)
counts a release deploy whose `CREATE2` address already has code as done and sends nothing for it (the release deploys are
open to anyone once approved, so a front-runner cannot fail the plan). Each release transaction stays at most 60 M asked
(NET-EVM-0011).

Zether (built, P3; UNAUDITED; any chain with EIP-2537, owner ruling 2026-10-31): opt in with `DEPLOY_ZETHER=1` (default off; before deploying anything the script refuses it on Hedera first, `DEPLOY_ZETHER: not on Hedera`, then where the precompile probe finds no EIP-2537 by name, `ZETHER_NO_EIP2537` ([zether.md](../contracts/zether.md#zether-no-eip2537); review D-3)). It deploys `ZetherStatements`, `ZetherDisclosure` and per curve the inner-product, transfer and burn verifiers; when the deployer is the registrar it publishes per curve an env of `NORMAL_ZETHER` and `WRAPPED_ZETHER` (the UA registry, whose Zether kinds it enables there; `deps` = transfer, burn, inner-product verifier, disclosure, [CTR-ZTH-0020](../contracts/zether.md#CTR-ZTH-0020); env 1, BLS12-381), has the factory deploy the two confidential implementations on it (BLS12-381 as version 1 of each kind; the curve is the release's `curve()`) and enables both kinds, with the keys `zether_registry` (= `ua_registry`), `zether_disclosure`, `zether_statements`, `zether_inner_product_verifier_<curve>`, `zether_verifier_<curve>` (transfer), `zether_burn_verifier_<curve>`, `implementation_normal_zether_<curve>`, `implementation_wrapped_zether_<curve>` (`<curve>` = `bls12381`; plan 5g-Z1). The implementations exceed 24,576 B and the BLS inner-product verifier's deploy (the generators) uses ~14 M gas, so each of its transactions carries an explicit gas limit ([NET-EVM-0011](#NET-EVM-0011); forge's default estimate ×1.30 exceeded the Osaka per-transaction cap of 16,777,216, EIP-7825; the largest implementation, `WrappedPqzToken`, 13,467,833 gas measured through `deployTokenImplementation` (plan 5g-Z2; 63,975 B of init code with the env), is deployed by `script/pqz/e2e.py`, which sets its own limit; at 72,160 B it needs `CHAIN_CODE_LIMIT=131072` and a chain without EIP-7954) and the anvil needs `--code-size-limit 131072` (`scripts/e2e-zether.sh`); `ZetherDeploy.t` checks each deploy fits. `scripts/e2e-zether.sh` runs the
e2e (UA-3, rewritten for UA-8; the full lifecycle since 2026-10-31): by default a fresh anvil 31337 (200 M gas: the
`WRAPPED_ZETHER` release asks about 105 M) and this deploy, or with `RPC` + `PRIVATE_KEY` a chain already deployed (the SCaaS
testnet); `script/ZetherE2E.s.sol` through `--ffi` registers six BLS12-381 Zether UAs with the clientkeys portable PoP (no
chain id, chain uid or registry in it; all attributes absent; relayed by the deployer), then on a `NORMAL_ZETHER` token
shield, roll-over, a single transfer, a multi-recipient Compact M = 4 and BUNDLE M = 2 transfer with decoys, unshield and the
disclosure view (`SENDER_S`), and on a `WRAPPED_ZETHER` token over a test ERC-20 wrap-shield and roll-over, proofs from
`zether-cli` (the Rust prover), every balance checked by decryption in the simulation and again on chain (`check()`); it
prints gasUsed per transaction from the receipts.
Integration tests use `anvil --hardfork amsterdam --gas-limit 200000000 --code-size-limit 65536` (`scaas-node/tests/e2e.rs`, `e2e_hedera.rs`: neither deploys a kind above 64 KiB) and `--code-size-limit 131072` (`scripts/e2e-zether.sh`, the limit of the SCaaS testnet's next reset), each at the SCaaS testnet's 200 M block gas limit ([NET-EVM-0006](#NET-EVM-0006)); owner 2026-10-11 — real chains keep 24,576, so a contract that only fits this anvil still cannot be deployed there.

<a id="body-module-releases"></a>**Operator note: releases with body modules** (T66b, [CTR-TOK-0030](../contracts/token-wrappers.md#CTR-TOK-0030);
BUILT on branch `ua-mtx-merge`, UNAUDITED).

- **Deploy order.** The registry trio first: `UARegistryCoreLib`, then `UARegistryAuxLib` (it links the core), then
  `UARegistry` (it names both). `OpenFactory` links `OpenFactoryLib` (its `configureChain` router checks, CTR-GOV-0033
  G-3's size split; the book's `open_factory_lib`), sent first by forge as the registry's libraries are, and the router
  is built after the factory, naming it. Then per release: its libraries, its body modules, each its own CREATE2 transaction through
  the deterministic deployer with `DEPLOY_SALT` and its own gate (a module already at its address is reused), the env with
  the modules pinned after the libraries, then the implementation through `deployTokenImplementation`; the DEX the same, its
  admin module D first, then `deployDexImplementation`. `DeployBase`, `deploy.sh evm` and `script/pqz/e2e.py` follow it.
- **`releases.json`** gets a row per module: class 0 (no factory class), the token kind (0 for the DEX's D), version 1, its
  address, the init-code hash and the hash of its constructor arguments. A module holds no chain value and has no
  `chainUid()`: it lands at the same address on every chain, and its code hash is the release's pin.
- **Gas per transaction.** Every contract deploys in one transaction of at most 60 M asked (`(regular + state) × 1.05`,
  regular × 1.05 < 2^24): the largest are `UARegistryCoreLib` 56.64 M, `SCaaSDex` 55.70 M and the module `NormalPqzRegulatedTokenQ`
  54.76 M; a token release asks 23.53–47.02 M plus the factory frame of 0.31 M (93 contracts in all, the table in
  `smartcontracts/evm/runs/2026-11-09-ua-mtx-merge-t66b-build/summary.txt`).
- **Modules by function (owner 2026-11-10, group 3p, [CTR-TOK-0030](../contracts/token-wrappers.md#CTR-TOK-0030)).** A release of
  kind 9, 11 or 13 deploys one more module (W and R, each its own CREATE2 transaction and gate); 8, 10, 12 deploy R where W
  was, 5 and 13 S where Q2 was; `releases.json` names the rows so (`WrappedPqzRegulatedTokenR`, …). Measured asked gas
  (`(regular + state) × 1.05`, `smartcontracts/evm/runs/2026-11-10-ua-mtx-3p/summary.txt`): R 20.17–20.62 M, W of 9, 11, 13
  46.07 / 47.73 / 48.05 M, S 30.95 / 32.34 M, the faces of 9, 11, 13 39.52 / 45.80 / 50.51 M plus the factory frame; every
  module of every kind within 60 M, regular × 1.05 < 2^24.
- **Kind 12 splits Q (owner 2026-11-13, [CTR-TOK-0030](../contracts/token-wrappers.md#CTR-TOK-0030)).** A release of kind 12 deploys
  one more module, S (the PQZ state, setters and views), beside Q, as kind 13 does. Measured asked gas (probe
  `smartcontracts/evm/runs/2026-11-10-ua-mtx-3p/probe/Probe3p.t.sol`): Q 40.67 M, S 32.92 M, the face 40.03 M plus the
  factory frame; regular × 1.05 < 2^24.
- <a id="NET-EVM-0011"></a>**NET-EVM-0011 — Every deploy transaction carries an explicit gas limit within the block.** `deploy.sh evm`
  simulates `Deploy.s.sol` (nothing sent), then `script/DeploySend.s.sol` sends its plan in order, each transaction's limit
  `(regular + state) × 1.05` measured on the RPC's fork and capped at the RPC's block gas limit; one that needs more refuses
  the plan by name (`TxGasOverBlockLimit`) before anything is sent. Forge's estimate × 1.05 had sent `UARegistryCoreLib` with
  61,800,392 (52,317,793 used on the SCaaS testnet), over a 60 M block; now 56,629,029, and the full deploy (104 transactions) runs on a
  60 M anvil (`smartcontracts/evm/runs/2026-11-10-ua-mtx-merge-t66b-followup-gas.txt`). Change (owner 2026-11-15): before the
  simulation, `deploy.sh evm` deploys on the real chain the verifiers whose constructors probe its own precompiles
  (`script/pq_verifiers.py`: `PqzKeyVerifier`, `MldsaVerifier(0x0134)`; by CREATE2 with `DEPLOY_SALT`, each transaction's
  limit e2e.py's estimate × 1.15 + 50,000 within the block gas limit, each release gated as NET-EVM-0006 by the declared
  `RELEASE_GAS_GATE`; under `public`, `eth_estimateGas` stands for the measured run and the regular part is bounded above by the
  estimate less the code deposit, runtime × 1,530), skipped by name where
  the precompile does not answer; `DEPLOY_PQZ=1` adds the PQZ releases 4, 5, 12, 13 to the plan
  ([gen-1 kind gate](../contracts/accounts.md#gen1-kind-gate)). Change (owner 2026-11-15, TODO 3zh; BUILT on `3zh-mldsa`):
  with `MLDSA_PRECOMPILE=on` (the default) the same step builds `MldsaVerifier` 0x0130 / 0x0131 / 0x0134 on the chain's ML-DSA
  precompiles where each probe passes (the chain's own `0x…5caa0012` / `13` / `14` and Final EIP addresses; EIP-8355's Draft
  `0x12` / `0x13` / `0x14` only under the owner-confirmed flag, [CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069), changed
  2026-11-19 from "Draft first"), each checked by
  `verify` of its `pq_kat.json` row within `cap + cap / 63` gas (the verifier's call itself held to it, by an eth_call to a
  state-override caller: the calldata floor of EIP-7623 / EIP-7976 applies to the transaction, not to the hold; reset 5 fix), and hands them over as `MLDSA44_VERIFIER` / `MLDSA65_VERIFIER`
  / `MLDSA87_VERIFIER`; `MLDSA_PRECOMPILE=off` builds none and every ML-DSA kind is on the registry's expanded-key cache. The
  cache's part transactions are gated at deploy time as this rule's inclusion check
  ([CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)'s Change, MD-5; `script/DeployGas.sol`). Every line of the run on stdout is short (`[deploy] …`, one
  per transaction); forge's output goes to a git-ignored log. Change (reset 4b, 2026-11-15): DeploySend reads a send plan
  `deploy.sh` writes from forge's dry-run file, one array per field (`from`, `to`, `value`, `input`; a CREATE's `to` the zero
  address, a missing value 0, both refused or checked by index in `DeploySend.plan`), in four cheatcode calls: `forge script`
  keeps every cheatcode call's input, and reading the dry-run file field by field per transaction held transactions × plan
  size (153 transactions, a 6.8 MB plan: past the 4 GB cap; now 377 MB peak). The scripts' own gas budget
  (`FOUNDRY_GAS_LIMIT`, default 2^36 in `deploy.sh`; not a chain figure, `block.gaslimit` stays the fork's) covers each
  transaction run twice, measured then sent: at 2^33 DeploySend ran short at the 108th transaction. Change (owner 2026-11-15,
  reset 5 prep; BUILT on `reset5`, UNAUDITED): DeploySend sends the plan **in batches** (`DEPLOY_BATCH`, default 16), one forge
  run per batch without `--slow` (`DeploySend.run(string,uint256,uint256)`, the window `[from, to)` refused by name outside the
  plan, `BatchOutOfRange`): each transaction of a batch is measured on the fork of the chain as the batches before it left it,
  then the batch is sent at once (receipts awaited up to `DEPLOY_TX_TIMEOUT`, 600 s; forge stopped and the batch failed by name past
  `DEPLOY_BATCH_LIMIT`, 1800 s, as forge keeps waiting on a receipt that never comes). After each batch `deploy.sh` reads every
  receipt (`script/deploy_batch.py check`): one short line per transaction (its address and tx hash) and `batch k/n ok`; the
  next batch starts only when every transaction forge sent maps to a plan row of the batch and has a receipt with status 1,
  else a named stop at the first failure (`FAIL <phase> tx <i>/<N> … tx <hash>`); between the lines a 30 s heartbeat counts
  the sender's nonce. The release-done check stays (a release already there: a `skip` line, nothing sent). **Mainnet gas-fee
  gate**: before every batch (and before the verifiers step) the gas fee forge signs is read (`script/onchain/fee.sh`: tip
  `ONCHAIN_TIP`, default 1 gwei; max fee `ONCHAIN_MAXFEE`, default 2 × base fee + tip) and compared with `MAX_FEE_GWEI`,
  default 0.1 gwei on a mainnet (a chain key ending `-mainnet`, NET-EVM-0013), none on a testnet unless set; above it a named
  stop before the batch (`FEE_OVER_MAX`, nothing of that batch sent); a re-run skips the releases already there. Evidence
  `smartcontracts/evm/runs/2026-11-16-reset5.txt` (anvil: 117 transactions in 8 batches; the fee stop at nonce 0; a stop at
  batch 2 with no batch 3 sent). Change (2026-12-19, BUILT, UNAUDITED; the run on a chain with the precompile owed): a release of
  kind 4 or 5 under a `PqzKeyVerifier` reads the chain's `PQZ` precompile (ops 6 and 15, the publish order of
  [PWR-0016](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0016)), which forge's EVM has not. `Deploy.s.sol` and `DeploySend`
  ask the node both words and their gas by one `eth_call` and answer them from a stub at the precompile's address in their own EVM
  (`script/pqz/PqzChainWords.sol`); a word the node does not give is refused by the guard's name, as without the stub. Forge's
  replay of a script's transactions runs without the stub and refuses the release, so `deploy.sh` passes `--skip-simulation` once
  it holds a `PQZ_KEY_VERIFIER`: `DeploySend` runs every transaction on its fork before it sends one.
  Change (owner 2026-12-08, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md) item 7; BUILT on branch `pqz-pool-l2-u`,
  `7c59037cc`; UNAUDITED): the verifiers step of the two Changes of 2026-11-15 above is now a sender for the five PQ
  verify kinds. It runs no probe of its own, checks no cap and hands over no `MLDSA44_VERIFIER` / `MLDSA65_VERIFIER` /
  `MLDSA87_VERIFIER`; `DeployBase` finds each wrapper by its address; with `UA_GEN_BOOK` the step does not run. The
  `0x0142` verifier keeps its selection, its gate and `PQZ_KEY_VERIFIER`. The steps are in the 
  [registry-line runbook](#registry-line-deploy).
- <a id="NET-EVM-0012"></a>**NET-EVM-0012 — Every contract a remote deploy leaves on a chain is source-verified on that chain's
  explorer** (owner ruling 2026-11-10; BUILT on branch `ua-mtx-merge`: `smartcontracts/evm/script/onchain/verify.sh` and
  `vcheck.py`, offline tests in `test_vcheck.py`; the Etherscan and Sourcify request shapes are tested offline only, no public
  explorer has been called). `deploy.sh evm` runs the step after a remote deploy (`VERIFY_TARGET` names the target; chain
  31337 or `VERIFY_TARGET=local` is local, not verified) and `matrix.sh` after each group of a remote target. The explorer
  comes from the environment, never from a chain id: `VERIFY_EXPLORER` `blockscout`, `etherscan` (the v2 API, the chain by
  `chainid`) or `sourcify`, `VERIFY_URL` its API, `VERIFY_RPC` the chain's RPC and `VERIFY_API_KEY_ENV`, the **name** of the
  env var that holds the API key (required for Etherscan; the key reaches forge in its environment only, never in a file or
  an argument). A remote target without an explorer fails by name, `VERIFY_NOT_CONFIGURED`; only `VERIFY=none` with a
  `VERIFY_REASON` skips the step, and the run prints the reason. Discovery: the deployment books, every broadcast of the
  chain and the getters that name a child (an EIP-1167 clone's implementation, `puller()`, `EXECUTOR()`, `modules()`, a
  factory's releases, envs and `contractsPage`); on a chain of ours (`VERIFY_SCAN=1`) also a block scan of the whole
  chain (every creation, every transaction's `to`, every log's emitter and address words). Each address with code ends
  **verified** (a full match), a **linked clone** (on Blockscout its proxy link to the verified implementation; Etherscan
  and Sourcify have no link this check can read, so there the clone's own code is the link), SSTORE2 **data** or the
  8-byte **CREATE3 proxy** of `Create3.sol`; anything else is a fail row and the step exits 1. A contract's name comes from
  the metadata hash at the end of its runtime code, matched against the artifacts of source snapshots (`git archive` of a
  commit plus the pinned `lib/`, compiled once under `scripts/capped` with the deploy's profile), never from a broadcast
  label; each `forge verify-contract` runs in its snapshot outside `capped` in a 1 GiB scope, one at a time, bounded by
  `VERIFY_TIMEOUT`, and a forge run that compiles aborts the step. The explorer's own answer decides, never forge's exit
  code: forge 1.8.5 exits 0 on Blockscout's `Fail - Unable to verify`, so such a contract is submitted once more. The SCaaS testnet's explorer and its first full run:
  [NET-EVM-0009](#NET-EVM-0009). Change (owner 2026-11-16: many transactions per block, groups in parallel; BUILT on `reset5`, UNAUDITED): on a remote
  target `matrix.sh` runs its groups in waves (`script/onchain/sched.py plan`: a group after the groups it needs, `views`
  alone after the others, a list against that order refused by name, `GROUP_ORDER`), the groups of a wave at the same time,
  each with its own key set from the testnet mnemonic file (indexes fixed by the group's name, topped up from index 0 in one
  batch; the RescueVault and wraplimits groups keep the target's own keys and never run at once), its own log, result line and
  heartbeat; a failing group stops no other and the run fails. The local target stays sequential (`MATRIX_PARALLEL=0`).
- <a id="NET-EVM-0013"></a>**NET-EVM-0013 — An EVM chain is named `<chain>-mainnet` / `<chain>-testnet`, and its deployment book
  by that name** (owner rulings 2026-11-10). **Keys (BUILT, branch `ua-mtx-3q`):** every row of
  [`chain-uids.json`](../../smartcontracts/evm/chain-uids.json) has the key `<chain>-mainnet` or `<chain>-testnet`
  (`ethereum-mainnet`, `ethereum-testnet` = Sepolia, `polygon-testnet` = Amoy, `avalanche-testnet` = Fuji, …); a second testnet
  keeps its own name (`ethereum-hoodi`); the full name stays in `name` ("Polygon Amoy"); every row carries
  `"network": "mainnet" | "testnet"`; `scaas-testnet` stays and 22777 will be `scaas-mainnet`;
  the two local chains keep that name with a suffix for what differs, `scaas-testnet-pre` and
  `scaas-testnet-noprecompile` ([NET-EVM-0022](#NET-EVM-0022)), and each has its own book `deployments/<key>.json`, a name no companion of `scaas-testnet` takes. `src/chains/<key>/` uses the
  same keys. **Books (BUILT, branch `ua-mtx-3q`):** `deployments/<key>.json` replaces `deployments/<chainid>.json`: `<key>.json` is the chain's
  book and a companion is `<key>-<what>.json` (`scaas-testnet.json`, `scaas-testnet-t66b-releases.json`,
  `scaas-testnet-zether-e2e.json`, `scaas-testnet-pqz.json`); a Hedera chain's book is its `<key>.json` too
  (`hedera-testnet.json`), written by `DeployHedera.s.sol`, its only deploy ([NET-HED-0004](hedera.md#NET-HED-0004);
  `Deploy.s.sol` refuses chain ids 295–298). The key resolved from `chain-uids.json` by `chain_uid` ([NET-ALL-0022](README.md#NET-ALL-0022), the word derived from block 0 and the chain id; BUILT 2026-12-02); a chain not in the table
  (a listed chain id with another genesis too) needs `DEPLOY_NAME` = `<name>-mainnet` | `<name>-testnet` (`[a-z0-9-]`),
  else `DEPLOY_NAME_REQUIRED`, never a chain-id fallback; `DEPLOY_NAME_INVALID`, `DEPLOY_NAME_TAKEN` (another chain's key)
  and `DEPLOY_NAME_MISMATCH` (a listed chain under another name) are named fails too. A deploy resolves the key before it
  sends anything. Every book starts with `key`, `name`, `chainId`, `chainUid` and `network`, then the rest as forge writes it
  (`vm.serialize*` sorts the keys), in the form of `json.dumps(…, indent=2)` (the header put first by hand after forge's pretty write), and a reader checks `network` against the key's suffix (a key without one, `ethereum-hoodi`: its
  table row's) and fails `BOOK_NETWORK_MISMATCH`, `BOOK_HEADER_MISSING` or `BOOK_KEY_INVALID`; a book still named by chain
  id with none by the key stops the reader with `BOOK_OLD_NAME` (rename it; no fallback). One rule in two places:
  [`script/DeployBook.sol`](../../smartcontracts/evm/script/DeployBook.sol) for the forge scripts (`Deploy`, `DeployHedera`,
  `ZetherE2E`, the `script/onchain/` groups, the release list) and
  [`script/deploybook.py`](../../smartcontracts/evm/script/deploybook.py) for Python and shell (`deploy.sh`, `matrix.sh`,
  `zether.sh`, `basebook.py`, `vcheck.py`, `zether_reg.py`, `pqz/e2e.py`); tests `script/test_deploybook.py`,
  `test/governance/DeployBook.t.sol`, `test/governance/ReleaseList.t.sol`. A local anvil is named by the script that starts
  it, `local-<chain id>-testnet` (`matrix.sh local`, `e2e-zether.sh`, the node e2e). forge's own
  `broadcast/<Script>/<chainid>/` stays. Change (owner 2026-11-16, option 2: one chain, two deploy sets; BUILT on `reset5`,
  UNAUDITED): **deploy sets.** One chain may carry two deploys of the same build, each with its own `DEPLOY_SALT` and releases
  book, named by a set label: `mldsa-off` (`MLDSA_PRECOMPILE=off`: every ML-DSA kind on the registry's expanded-key cache) and
  `mldsa-on` (`MLDSA_PRECOMPILE=on`, the shipped default: `MldsaVerifier` 0x0130 / 0x0131 / 0x0134 on the chain's
  precompiles). `deploy.sh evm` takes the label as `DEPLOY_SET` and refuses an unknown one (`DEPLOY_SET_UNKNOWN`) or one that
  is not the deploy's mode (`DEPLOY_SET_MISMATCH`) before anything is sent; the chain's one book then holds every set under
  `sets.<label>` (the set's entries, `set`, `releases_json`) and keeps the default set `mldsa-off` at its top level
  (`default_set`), so every reader without a set reads `mldsa-off`. `matrix.sh` targets `DEPLOY_SET` (default the book's
  default set; another set's book extracted by `deploybook.py set-book`; `DEPLOY_SET_MISSING` for a label the book lacks),
  `verify.sh` and `vcheck.py` read every set (`DEPLOY_SET=all`, the default) or the one named, `coverage.py table` / `note`
  print the set. Why two sets: forge's local EVM has no ML-DSA or PQZ precompile, so a forge script that registers or signs
  with an ML-DSA UA is refused in its simulation against `mldsa-on` (the verifier's precompile call returns nothing there);
  the forge matrix runs against `mldsa-off`, and `mldsa-on` is checked by real transactions only (the live checks,
  completeness, eth_calls; the port of `pqzkeys` / `pqzwallet` and of the ML-DSA rows of `tokens` / `pqchat` to real-transaction
  scripts runs against it later on the same chain). This is one rule on every chain, not a split: on / off is a deploy-time
  setting chosen by the chain's precompile availability ([NET-EVM-0011](#NET-EVM-0011)'s `pq_verifiers.py` step); a chain
  with the precompiles ships `mldsa-on`, and the second set exists for the test matrix of a test chain. Two full sets
  (owner 2026-11-16; a test-only layout): each set is a whole deploy with its own `OpenFactory`, UA registry,
  `GovernanceRouter`, releases and tokens; the one-`GovernanceRouter`-per-chain rule (owner 2026-11-04) applies per deploy
  set; a mainnet or a customer chain carries one set, chosen by the chain's precompile availability. The two sets share the
  chain, its genesis, the RescueVault genesis alloc ([NET-EVM-0014](#NET-EVM-0014)) and Blockscout, nothing else: a UA of one
  set is unknown to the other's registry.
  Change (owner 2026-12-08, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md) item 7 (e); BUILT on branch `pqz-pool-l2-u`,
  `8d338a6ad`; UNAUDITED): **a set label fixes both flags.** `mldsa-off` is `MLDSA_PRECOMPILE=off` and
  `FNDSA_PRECOMPILE=off` (every ML-DSA kind on the cache, both Falcon kinds on the Solidity verifier); `mldsa-on` is
  both `on` (each of the five kinds on the chain's precompile where the chain profile lists it as active). `deploybook.py
  set-check` and `deploy.sh evm` read both flags and refuse `DEPLOY_SET_MISMATCH` where either differs from its label's
  value; the producers set both (`mldsa_on_local.sh` both `off`, `mldsa_on_copy.sh` both `on` by the default). forge's
  EVM cannot execute a precompile-backed verifier, a Falcon one included, so the forge matrix still runs against
  `mldsa-off` and the precompile path's registrations run by real transactions on `mldsa-on`. Test
  `script/test_deploybook.py` `set_label_either_flag_other_refused`. Tests
  `script/test_deploybook.py`, `script/onchain/test_vcheck.py`, `runs/2026-11-16-scaas-testnet-reset5/prepa-anvil.sh sets`.
  Change (owner 2026-12-21, [ARCH-POS-0044](../decisions/ARCH-POS-0044.md)'s Change of that day; BUILT on branch
  `pq-kind-path`, `81975228d` and `c0d2877e8`, `test_deploybook.py`, `test_pq_verifiers.py`; UNAUDITED): the deploy sets are unchanged and are the rule of a row without `pqPaths`; a row that declares `pqPaths`
  carries no set, and a set label there is refused ([NET-EVM-0015](#pq-paths)).
- **The relayer's gas share.** A relayed op crosses more call frames (a PQZ op: clone, implementation, P, the self-call,
  clone, implementation, Q, its library, the precompile: 7 frames against 5), and each frame keeps 1/64 of the gas it passes
  on, about 10.4 % of the gas sent against 7.6 % before. A relayer that sets its limit from `eth_estimateGas` changes nothing;
  a figure hard-coded for an op grows by about 3 %. The node reads nothing from `releases.json` and filters every log by the
  configured contract addresses, so a module body run under another contract's `DELEGATECALL` (its log carries that
  contract's address) is never taken for a token's.


Every contract is a non-upgradeable clone or a fixed deployment ([CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002)):
upgradeable proxies (UUPS / ERC-1822) are not used, and a fix is a new implementation version deployed by the factory
plus a voluntary migration.

<a id="registry-line-deploy"></a>**Registry generations, PQ precompile candidates and the per-transaction cap** (BUILT
on branch `multi-gen-verify`, `d2f6b6c32`, `53d4ad79d`, `78ce41390`; the deploy of the five PQ verify kinds changed by
[ARCH-POS-0044](../decisions/ARCH-POS-0044.md), BUILT on branch `pqz-pool-l2-u`, `0a3491fc0`, `2f6699397`, `7c59037cc`,
`8d338a6ad`; UNAUDITED; the rules are [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058),
[CTR-UA-0064](../contracts/accounts.md#CTR-UA-0064), [CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069) and the deploy
rule of [CTR-UA-0023](../contracts/accounts.md#fndsa-precompile-path)'s Change; this is the chain-side runbook).

- **Chain-own precompiles and the keep commitment.** A chain profile says whether the chain keeps its own PQ precompiles
  and lists each with its address and activation ([NET-EVM-0015](#NET-EVM-0015); the SCaaS chains keep theirs:
  NET-EVM-0015 keeps the `0x…5caa` addresses when a Final address is added). A verifier deployed against a chain-own
  address relies on that commitment; where a precompile is removed anyway, a verify-only kind falls back to its holder
  ([CTR-UA-0068](../contracts/accounts.md#CTR-UA-0068)).
- **A declared path per kind** (owner 2026-12-21; BUILT on branch `pq-kind-path`, `81975228d` and `c0d2877e8`,
  `test_pq_verifiers.py` and `UADeploy.t.sol`; UNAUDITED). A row that declares `pqPaths`
  ([NET-EVM-0015](#pq-paths)) fixes each kind's path: the sender simulates and sends only the wrappers of the kinds
  declared `precompile`, at the declared addresses, and a reverted simulation refuses `PQ_PROBE_FAILED <kind>` with
  nothing sent; the remedy is to declare that kind's software path in the row. On such a row the two flags and a
  deploy-set label are refused, `PQ_FLAG_WITH_PATHS`
  ([accounts.md](../contracts/accounts.md#pq-kind-path)).
- **Draft addresses: refused.** A chain row in `smartcontracts/evm/chain-uids.json` that sets `probe_draft_precompiles`
  stops the deploy by name, `DRAFT_PROBE_UNAVAILABLE`, where `DeployBase` reads the chain profile and before any registry
  transaction; the remedy is to remove the flag. On `deploy.sh evm` the sender has run by then and may have sent a
  wrapper for a listed own candidate: that wrapper is valid, and no registry transaction follows. EIP-8355's Draft
  `0x12` / `0x13` / `0x14` are never probed and never candidates, whatever answers there. No chain sets the flag.
  Consequence on a chain whose only ML-DSA-87 precompile is a Draft address: `mldsa87` runs on the cache (8,850,000).
  Until this Change a Draft address was a candidate under the owner-confirmed flag and the fuller probe
  (`DRAFT_PROBE_UNCONFIRMED`); that code is kept, not built, in `smartcontracts/evm/legacy/fndsa-precompile/` until its
  redesign ([CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069)).
- **`txGasCap`, probed.** Every `UARegistry` (generation 1 included) takes the chain's per-transaction gas cap as a constructor
  argument (`TX_GAS_CAP`, required, no default; 0 refused by name). `deploy.sh evm` runs `script/tx_gas_cap.py` first: `eth_call`
  of a cheap call at `2^24` and `2^24 + 1` gas through the chain's node list (`TX_CAP_NODES`, default the RPC) under strict
  majority ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)), then, where `2^24 + 1` is accepted, a binary search up to the block gas
  limit; the rows and the nodes' client versions (never a URL) go to the book. No cap found below the block gas limit (a chain
  without EIP-7825) refuses `GEN_TX_CAP_UNKNOWN` until the owner sets `tx_gas_cap` in the book (`--owner-set`); a book value the
  probe contradicts refuses `GEN_TX_CAP_MISMATCH`. Nothing assumes 2^24; a chain that raises its cap later keeps the old bound
  in every deployed generation.
- **A later generation.** With `UA_GEN_BOOK` set, `deploy.sh evm` runs no chain step (it prints `pq-verifiers skipped`:
  a later generation sends no wrapper) and runs `script/DeployUAGen.s.sol` (`SMART_KEY_ACCOUNT_IMPL` the line's
  implementation): generation n + 1 over the book's latest, its own libraries, `0x0142` carried with the home's verifier
  wherever a predecessor enables it, `msig` in full, and every Falcon and ML-DSA kind a predecessor holds forwarded to
  its holder. Refused by name before anything is sent: `VERIFY_ONLY_UNAVAILABLE` (a book with a non-empty
  `gen_verify_only`, read first; remove the entries), `GEN_NOT_LATEST`, `GEN_DEPTH`, `GEN_WALK_MISMATCH <g>`,
  `GEN_TX_CAP_UNKNOWN`, `GEN_TX_CAP_MISMATCH`, `GEN_PQZ_OMITTED`; the owner's overrides (`GEN_NOT_LATEST`,
  `GEN_PQZ_OMITTED`) only as book fields with a reason. It writes `deployments/<key>-ua-gen<g>.json` with the line
  (`ua_registry_line.gen<g>`: address, generation, predecessor, code hash, libraries with code hashes, `tx_gas_cap`,
  `gen_pqz`, `verify_only`, empty). Every contract of it is verified on the explorer ([NET-EVM-0012](#NET-EVM-0012)),
  and the node's `ua_registries` lists the new generation ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)).
- **The verify-only carry and its differential probe: refused.** No kind is carried verify-only until the redesign
  ([CTR-UA-0064](../contracts/accounts.md#CTR-UA-0064)'s Change). `script/pq_verifiers.py verify-only` and
  `differential`, the refusals `GEN_KEY_FORM_IMPOSSIBLE`, `GEN_VERIFY_ONLY_NO_PRECOMPILE`, `GEN_PQZ_DEBIT_BOUND`,
  `GEN_DIFFERENTIAL_MISMATCH` and `GEN_DIFFERENTIAL_MISSING`, and the re-run of the differential after a client upgrade
  left the build; their code is kept, not built, in `smartcontracts/evm/legacy/fndsa-precompile/`. No verify-only
  generation is deployed on any chain, so no operations check is owed for one.
- **The sender: the chain step of a generation-1 deploy** (owner 2026-12-08,
  [ARCH-POS-0044](../decisions/ARCH-POS-0044.md) items 6 and 7; [Falcon precompile
  spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) FP-9; BUILT, `7c59037cc`; UNAUDITED). Before its
  simulation, `deploy.sh evm` runs `script/pq_verifiers.py` over the chain's node list (`TX_CAP_NODES`, comma-separated,
  default the RPC; `RPC_AGREE=1` asks a strict majority, [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)):
  - **What it sends.** For each of the five kinds whose flag is `on`, whose candidate the chain profile lists as active
    and whose wrapper address holds no code, it simulates the creation by `eth_call` with the transaction it would send.
    Every simulation runs before the step's first send, the `0x0142` verifier's creation included; a revert refuses
    `PQ_PROBE_FAILED <kind>` with nothing sent, never a fall back to Solidity; then the creations go out. It runs no
    probe rows of its own, checks no cap and hands nothing to `DeployBase`. It sends nothing for a kind whose flag is
    `off`, that is not listed, or whose activation is ahead.
  - **Reads.** One read takes the chain id, block zero, one pinned block (number and hash) and, at that block's hash,
    the code at each wrapper address and the simulations. By default one node answers the whole read, and a node that
    fails restarts the whole read on the next one. Under the majority option a strict majority must give the same
    complete answer at the same block hash. A read no node completes, or one without agreement, is `PQ_READ_FAILED` with
    nothing sent; `PQ_PROBE_FAILED` names only a revert a read returned. A creation is signed once and the same bytes go
    to every node.
  - **Then `DeployBase` decides.** It computes each wrapper's address itself (the sender's address function is the same,
    compared per kind by a test) and installs the wrapper, or refuses `PQ_WRAPPER_MISSING <kind>` where a listed, active
    candidate's wrapper holds no code ([CTR-UA-0023](../contracts/accounts.md#fndsa-precompile-path)'s Change). A deploy
    simulated before a listed activation keeps the Solidity verifier for that kind, a valid outcome; an operator who
    wants the precompile deploys after the activation.
  - **Environment.** `MLDSA_PRECOMPILE` and `FNDSA_PRECOMPILE` (`on|off`, default `on`; a deploy set fixes both,
    [NET-EVM-0013](#NET-EVM-0013)); `DEPLOY_SALT`; on a test chain that `chain-uids.json` does not list,
    `PQ_TEST_PROFILE` names a test chain profile ([CTR-UA-0069](../contracts/accounts.md#CTR-UA-0069)), ignored
    everywhere else. No `MLDSA44_VERIFIER` / `MLDSA65_VERIFIER` / `MLDSA87_VERIFIER`.
  - **Tests and runs.** `script/test_pq_verifiers.py` over a counting RPC stub (`revert_refused_zero_sends`,
    `no_send_when_code_present_before_activation_unlisted_or_off`, `read_failure_not_probe_failed`,
    `failover_mid_read_restarts`, `majority_compares_at_one_block_hash`, `same_signed_bytes_to_every_node`,
    `sender_runtime_profile_confined`, `kinds_only_five_no_0142`, `no_probe_of_its_own`); `test/ua/UADeploy.t.sol` with
    `--ffi` (`test_sender_address_equals_deploybase`, `test_sender_test_chain_list_equals_deploybase`); the `deploy.sh
    evm` cases of `runs/2026-12-05-pqz-pool-l2-U2-copy.sh` (a local copy of the chain) and
    `runs/2026-12-05-pqz-pool-l2-U4-local.sh` (a fresh anvil: a reverting stand-in gives `PQ_PROBE_FAILED` with the
    sender's nonce unchanged; a chain id outside the test list gives no simulation and no send).
- **The matrix and the gas rows** ([Falcon precompile spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) FP-11;
  BUILT, `8d338a6ad`; the published rows SPECIFIED; UNAUDITED). `script/onchain/verifiers.py` resolves each of the five
  verifiers by its named deploy field (`<kind>_verifier`, never by position), checks its `KIND()` and `PRECOMPILE()`
  against the deploy JSON's `<kind>_path` (`PQ_VERIFIER_MISMATCH` otherwise) and asks it on the path the deploy chose;
  its reads take the node list (`RPC_NODES` in `matrix.sh`). The opposite-mode run (`mldsaalt`) flips both flags, runs
  the sender for the five kinds with its own salt and prints a skip per kind without a wrapper; on anvil the precompile
  side is skipped by name. `script/onchain/gas_rows.py` writes the precompile path's gas row keyed by chain, registry
  address and signer kind ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)) only when the registry's
  `verifierOf(kind)`, read at one pinned block through the node list, equals the measured wrapper (`GAS_ROW_CROSSED`
  otherwise), and never from a local run (`GAS_ROW_LOCAL`); the unkeyed row stays the Solidity figure. **No keyed row is
  published:** that waits for a measurement on a chain. Tests: `python3 -I script/onchain/verifiers.py --self-check`,
  `script/onchain/test_mldsa_on.py` (`mldsaalt_flips_both_flags`, `crossed_registry_no_gas_row`).
- **Real-node runs** (`runs/2026-12-05-pqz-pool-l2-U5-copy.txt`): on a local copy of the chain with a test
  chain profile (`pqz-core/nethermind/chain/copy.sh`, `chain/e2e.py pqkinds`) the five kinds register and authorize on
  their precompile, in the opposite mode and with the listing left out; the standalone PQZ e2e (`script/pqz/e2e.py`)
  passes with the ML-DSA wrappers and **fails on the cache path**, on two known limits the owner keeps (2026-12-14,
  [accounts.md](../contracts/accounts.md#mldsa-cache-known-limits)). No live chain has run this deploy.

## 5. EIP-7702 accounts

<a id="eip7702"></a>

An EOA that delegated its code through EIP-7702 is still an EOA for SCaaS, on every path
([CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024), owner rulings D1–D5 of 2026-10-30, which supersede the 2026-10-28 ruling):
it signs by ECDSA with its own key only, never through the delegate's ERC-1271; it cannot call SCaaS contracts directly
while delegated (`CallerDelegated`; it uses relayed `mtx*` signed by its key, token fee may be 0, or clears its delegation); and
SCaaS never calls into it as a relay target or a native-coin unwrap recipient.

<a id="NET-EVM-0007"></a>**NET-EVM-0007** — **EIP-7702 is off on SCaaS's own chains** (owner ruling 2026-10-30): EIP-7702 is **off** on the SCaaS testnet from its 2026-10-31 reset (fs3 Task 13;
the chainspec `eip7702TransitionTimestamp` line is removed, and a reset must start from that chainspec, never from an older
genesis copy) and on the SCaaS mainnet (22777) from its launch. A throwaway node with the new chainspec refused a type-4
transaction (`InvalidTxType`) while legacy and EIP-1559 transfers mined (the check is the Source of NET-EVM-0007 in
[decisions.md](../decisions.md)). Customer chains (Ethereum and most L2s since Pectra, BSC,
Polygon, Base, …) keep 7702, so the contract rule above applies on every chain; the forge tests are its proof, since the
SCaaS testnet can no longer exercise 7702 after the reset. Verified on the SCaaS testnet after the 2026-10-31 reset: a type-4 transaction is refused with `-32000 InvalidTxType`.

<a id="NET-EVM-0008"></a>**NET-EVM-0008** — **The SCaaS testnet's node never signs for an RPC caller** (owner ruling 2026-10-31):
since the node split ([NET-EVM-0010](#NET-EVM-0010)) the endpoints below are on the key-less `rpc` node and the sealer
answers only on its own container loopback; before it, one node (the Clique sealer) with three JSON-RPC endpoints — public `8545` / `8546` (`Eth`, `Net`, `Web3`, `Subscribe`;
request limits `MaxBatchSize` 100, `MaxRequestBodySize` 4 MiB, `GasCap` = the block gas limit, `Timeout` 20 s,
`RequestQueueLimit` 500), the operator's `8550` bound to the node container's own loopback and not published
(`Admin`, `Clique`, `Debug`, `Trace`, `Parity`, `TxPool`, `Eth`, `Net`, `Web3`; reached from the host through a
sidecar container in the node's network namespace, so no other container reaches it), and `8547` on the Docker
network only (`Eth`, `Net`, `Web3`, `TxPool`, for the explorer; not the `scaas-node` gateway port) — `Personal` nowhere, and a calls filter that refuses `eth_sendTransaction`, `eth_sign`,
`eth_signTransaction` and `eth_signTypedData*` on every endpoint (Nethermind 2.2.0 needs the sealer account in
`UnlockAccounts` to read its key, so the wallet methods are refused instead). Layout, checks and rollback:
[RUNBOOK](../../pqz-core/nethermind/chain/RUNBOOK.md) § SCaaS testnet node layout and access. Mainnet 22777 additionally gets a
TLS reverse proxy with rate limits and keeps the sealer key out of the RPC node.

<a id="NET-EVM-0009"></a>**NET-EVM-0009** — **Blockscout runs on the SCaaS testnet, lean and capped** (owner ruling
2026-10-31): `explorer-db` 1 GiB / 1 CPU, `explorer-backend` 2 GiB / 1.5 CPU, `explorer-frontend` 512 MiB / 0.5 CPU,
`restart: unless-stopped` like every service of the stack (owner ruling 2026-10-31, [NET-EVM-0010](#NET-EVM-0010)), started
after the node; it reads the node over the Docker-network endpoint only; internal
transactions, block rewards, token-instance metadata and market data are off; pending transactions and address coin
balances are on (owner 2026-10-31: with the coin-balance fetcher disabled, Blockscout 9.0.2's live import crashes
after every block and the home-page block list stops; on the pruned node its catch-up retried old-block balances
forever, about 1.5 CPU, until a one-off cleanup of those rows, `blockscout-code-backfill.py --prune-coin-balances`,
rerun after an outage longer than the pruning window; archive mode at the sealer / RPC node split is the root fix);
the UI is published on host port 8549 and the API on 8548 (owner 2026-11-20; before: UI 8558, owner 2026-10-31 not 3000, and API
4000, then 8557 the same day);
Blockscout runs as a compose project of its own, apart from the chain's (owner 2026-11-20: the stack is one stack directory `~dockers/mba-chain-nethermind` (owner 2026-11-20): `pqz-nethermind/` (the chain: the sealer and `rpc` compose, genesis and config, keystore, data), `blockscout/` (the Blockscout compose and `sc-verifier`), `docker-compose-full.yml` (all in one) and one `.env` at the top; the stack is a standalone MIT repository meant to be public, stock Nethermind by default, the PQ precompiles opt-in); the frontend image is pinned
by digest; one-line stop in the RUNBOOK. Since the node split ([NET-EVM-0010](#NET-EVM-0010)) it reads the archive `rpc`
node, and neither the code backfill nor the coin-balance cleanup is needed. Contract verification (owner ruling 2026-10-31): a local
`smart-contract-verifier` (v1.11.1, 768 MiB since 2026-10-31: the patched 31-contract run hit 512 MiB; 1 CPU, `mba-net` only, Solidity only, solc from
binaries.soliditylang.org, never Blockscout's hosted service) backs the backend, and
every contract on the chain is verified by the step of [NET-EVM-0012](#NET-EVM-0012), `sh script/onchain/verify.sh
scaas-testnet` (this Blockscout's API `http://127.0.0.1:8548/api` and the RPC `http://127.0.0.1:8545`, both on the host's
loopback: the earlier LAN address is gone; the whole-chain scan on; the older per-broadcast `verify-blockscout.sh` stays);
a contract whose linked libraries must show on the explorer ([ARCH-POS-0029](../decisions/ARCH-POS-0029.md); `VERIFY_LIBRARIES`,
default `PqChat`, owner 2026-11-28) is verified with `--libraries <source>:<name>:<address>` (`vcheck.py` reads each
address from the deployed code at the artifact's link offset; `verify-blockscout.sh` from the broadcast), and its row
passes only when Blockscout lists every one of them in the contract's `external_libraries`. With `bytecode_hash = "none"`
no metadata hash is in the bytecode, so declaring the libraries keeps a full match: the verify request for `PqChat` (its
`--show-standard-json-input`, `settings.libraries` naming `PqChatLib`) compiles to the linked release's runtime byte
for byte (checked 2026-11-28 with solc 0.8.37); every other linked contract keeps the library transformation;
upstream v1.11.1 rejects `evmVersion` `amsterdam` (NET-EVM-0006), so the live stack uses a locally patched verifier
image (built outside the repo, `~dockers/mba-chain-nethermind/blockscout/sc-verifier/`), temporary until upstream supports
Amsterdam (owner ruling 2026-10-31 option (a)): the 31 `Deploy.s.sol` contracts and the PQZ e2e contracts verified, full match; the e2e tokens are EIP-1167 clones Blockscout links to their verified implementations (RUNBOOK § Contract verification).
First whole-chain run, 2026-11-10 (BUILT, after the T66b Step 5 deploy had only its 7 linked libraries verified): of 345
contracts with code, 255 verified (full match), 8 linked clones, 35 CREATE3 proxies, 1 genesis predeploy, plus 90 SSTORE2 data
contracts; sources from four snapshots (`6df89135`: Step 5, PqChat, the tokens harness; `11349728`: the dex harness;
`bf6f3d04`: the 2026-11-04 reset's PQZ e2e `GovernanceRouter`); **46 open, closed by the owner's rulings of 2026-11-10**
(BUILT): 43 EIP-1167 clones carrying 95–175 bytes of appended data (the chain values `IFactoryToken.ChainEnv` the factory appends;
PqChat instances), which Blockscout 9.0.2 does not link (`proxy_type` `unknown`) although each implementation is verified:
`script/onchain/vcheck.py` links them itself, state `linked (clone, appended data)`, when the first 45 bytes are exactly the
EIP-1167 proxy naming a fully verified implementation (Blockscout's own link stays `linked clone`); and the 3 tokens-group
`OnchainFwd` harness contracts, which `sc-verifier` refused (`Fail - Unable to verify`) while their init and runtime code match the
snapshot byte for byte (bar the immutable): their standard JSON was 1.72 MB, above every verified one (largest 1.26 MB), and a
flattened file was refused too, the whole `Tokens.s.sol` (1.65 MB) and the forwarder alone (1,011 B; the single-file form carries
no `experimental` setting, which Amsterdam needs: likely, not confirmed). A standard JSON of the forwarder's source alone
(1,784 B) verified all 3, a partial match (only the metadata hash differs): state `verified (partial, harness)`, a partial match
accepted only where the code's metadata hash names a `script/` artifact of a source snapshot and the explorer's name matches.
Later deploys get a full match: the forwarder is `OnchainForwarder` (`forwardCall(address,bytes)`, was `OnchainFwd.exec`) in
`script/onchain/OnchainForwarder.sol`, no imports, a 2,048 B standard JSON. Read-only pass after: 255 verified, 3 verified
(partial, harness), 8 linked clones, 43 linked (clone, appended data), 35 CREATE3 proxies, 1 genesis, 90 data, 0 unverified.
Rows: `smartcontracts/evm/runs/2026-11-10-ua-mtx-merge-t66b-step5b/verify-scaas-testnet.txt`.

<a id="NET-EVM-0010"></a>**NET-EVM-0010** — **The SCaaS testnet runs two nodes: a `sealer` and a public `rpc`** (owner
ruling 2026-10-31): in the stack's one `docker-compose.yml`, both on the PQZ image. `sealer` holds the Clique key
(keystore + `UnlockAccounts`, Mining on), stays pruned and small (1 GiB cap; 768 MiB proved too tight under the PQZ e2e), publishes no port, serves JSON-RPC only
on its container loopback (admin through a sidecar) and sits on an internal Docker network shared with `rpc` alone
(no gateway, no host address), its one static peer. `rpc` has no key and no unlocked account, Mining off, runs
archive (`Pruning.Mode` `None` on the patricia backend, `FlatDb.Enabled` false), full-syncs from `sealer`, carries
the public 8545 / 8546, the Docker-only 8547 for Blockscout and its own loopback 8550, and the P2P port 30303:
**external nodes connect to `rpc` (the sentry), never to the sealer**; both nodes have fixed node keys. The sealer runs `TxPool.AcceptTxWhenNotSynced` true: as the sole signer it has no
peer ahead of it, its sync mode turns `Disconnected` about 10 minutes after each session starts, and Nethermind then
drops every transaction gossiped by `rpc` while blocks keep flowing. Both nodes run `TxPool.MaxTxSize` 2 MiB (owner
ruling 2026-10-31: it matches the 4 MiB `MaxRequestBodySize`, which carries at most a 2 MiB raw transaction as hex);
it is harmless headroom, not a calldata enabler: on Amsterdam Nethermind 2.2.0 caps a transaction's regular gas
(intrinsic, the EIP-7976 calldata floor 15,000 + 64 per byte, execution) at 2^24, while its gasLimit may reach 2^32 − 1
within the block gas limit (200 M here) and gas above 2^24 pays only state gas, so the floor refuses more than 261,909 B of calldata at pool admission
([CTR-PQZ-0011](../contracts/pq-zero-knowledge.md#CTR-PQZ-0011); decisions CTR-PQZ-0006 Change 2026-10-21, the Amsterdam re-plan);
the largest PQZ e2e transaction is 107,268 B. Why: the key
leaves the process that answers RPC; peers and callers that misbehave reach only `rpc`; Blockscout gets the old-block
state a pruned node lacks. Topology, enodes, start / stop order and recovery: [RUNBOOK](../../pqz-core/nethermind/chain/RUNBOOK.md)
§ Node split. Every service runs `restart: unless-stopped` (owner ruling 2026-10-31): Docker restarts a node after a
`PQZ-NODE-FAULT` exit 120; a fault caused by a pooled transaction can loop on the sealer (`rpc` gossips it again), so
`watch.sh` reports `RestartCount`; after a reboot Docker starts every service at once. Live configs (no secrets):
`pqz-core/nethermind/chain/scaas-testnet/`. Mainnet 22777: the same topology is proposed; the owner decides at launch.

## 6. Limitations

<a id="limitations"></a>

- Celo `l1_batch` finality and CIP-64 lanes: PLANNED / open ([NET-EVM-0001](#NET-EVM-0001)).
- Public chain profiles stay `draft` until their finality gate is measured and an RPC quorum ≥ 2 is configured.
- The SCaaS testnet has one signer and one RPC provider (the node's quorum is 1); its threat profile is in
  [NET-EVM-0004](#NET-EVM-0004).
- **A public node's pool takes no transaction over 131,072 B by default** (geth's and BSC's `txMaxSize`, reth's
  `DEFAULT_MAX_TX_INPUT_BYTES`; the controller's reading of their sources on 2026-12-29, not measured). The SCaaS
  testnet's nodes run `TxPool.MaxTxSize` 2 MiB. **Every PQZ pool payout form is over the public figure, today's
  forms too** (198,000 to 346,000 B of transaction, measured), and so are the transfer to eight payees with both
  auditors at every set and several taxed forms: the measured table is
  `runs/2026-12-29-second-auditor-probes-summary.txt`, and which form is over which limit, with the ways studied to
  fit, is [SAU-0061](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0061). The figure is a pool default,
  not consensus: a chain's own endpoint or a builder's may take a larger transaction, and no form relies on that
  everywhere. No rule assumes our figure on another chain. A chain profile may state the largest transaction its
  nodes accept, and the SDK and the node then refuse a larger one before the proof and before a signature
  ([scaas-sdk.md](../clients/scaas-sdk.md#tx-bytes); controller call 2026-12-31; owner: no, the owner may override; SPECIFIED).
- PQZ `PRECOMPILE` tokens run only on the SCaaS testnet; `OFFCHAIN` tokens run wherever the code and deploy gas fit, under the
  trust model of [CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027).

## <a id="paymeta-relayfee"></a>Pay-meta and relay fee (metatx split)

Spec `docs/superpowers/specs/2026-10-27-metatx-split-design.md` §6.2 / §7.2; rules [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026) and [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027); decisions CTR-MTX-0026 / -0027 (commit per family below). Status BUILT unless a line says owed.

Mermaid, the relay-fee flow (`RelayFeeRouter.relay`, one transaction, all or nothing):

```mermaid
sequenceDiagram
  participant R as Relayer
  participant F as RelayFeeRouter
  participant X as RelayFeeExecutor
  participant T as Target
  participant K as Token
  R->>F: relay(target, callData, token, t, sig)
  F->>F: ref = keccak256("scaas.relayfee", chainUid, target, keccak256(callData)); t.entryRef == ref, lane == payLane(ref), nonce 0, relayer == router
  F->>X: exec(target, callData)
  X->>T: call (msg.sender = executor, no value)
  F->>K: mtxExecuteTransfer(t, sig) (payment bound to the router)
  F->>R: open mode: token.transfer(msg.sender, value)
  F-->>R: RelayFeePaid(ref, target, token, payer, payee, amount)
```

- **Pay-meta.** `mtxPayMeta` / `uaPayMeta` on every `MetaTokenBase` kind: `payId = metaPayId(salt, meta)`, `PaymentMeta(payId, meta)`
  then exactly `mtxPay` / `uaPay` (lane `payLane(payId)`, nonce 0). `meta` is hashed and logged, never parsed. Body encodings
  (schemas 1-3) and the shared vectors `smartcontracts/vectors/metatx/paymeta.json`: decisions CTR-MTX-0026 (T7 fix 1). The
  contract has no length cap; the node caps by policy (`max_pay_meta_bytes`, 2,048).
- **Relay fee.** `src/metatx/RelayFeeRouter.sol` (router) and its one-shot `RelayFeeExecutor`, deployed by `DeployBase` CREATE2;
  `relay` (address payer) and `uaRelay` (UA payer). The router refuses `t.to == EXECUTOR` (UA: `pad(EXECUTOR)`), a target with
  no code or an EIP-7702 designator (`RelayTargetNoCode`), and re-entry (a transient flag); it holds no balance after a call. `RelayFeePaid.payee` is
  `bytes32`. Clients: never pay or approve the executor; if the inner call is an mtx envelope with `MODE_RESTRICT_RELAYER`,
  its relayer is the executor or open.
- **Split.** The relayed token paths run on `MtxPipelineLib` (DELEGATECALL to a linked library, ABI and digests unchanged).
  Measured cost, execution gas, `runs/2026-10-27-metatx-split-overhead-final.txt`: +7.4 k to +7.6 k on the warm/cold
  `MetaTxGasV2` rows (+8.9 k `unwrap`; cancel 0), data-size bound 7.9-9.1 k small and 8.9-11.5 k largest envelope
  (`runs/2026-10-27-metatx-split-overhead.txt`). Node: `guard::erc1271_floor(len)` for a contract signer.
- **UA payers in the node** (BUILT, node-ua-jobs 2026-10-30): the `ua_metatx` job kind relays `uaExecute`,
  `uaExecuteTransfer` and `uaPayMeta`; `RelayFeeRouter.uaRelay` is a `call` job with its own call-table row, priced, when
  its token's rule in the fee file converts ([NODE-JOB-0037](../node/job-api.md#NODE-JOB-0037)), at its `rate` against the quote (gas limit × 2 × the first max fee per gas, + the L1 data fee on an
  OP-stack chain with `params.l1_fee = "op-stack"`, e.g. Base and Celo), and refused when its token has no `rate` with
  `convert = true` (owner 2026-12-04); the indexer reads `UAPaymentSettled` as a
  `PaymentSettled` row, a derived UA as `UA_POOL` + `from_ua` / `to_ua` ([job-api.md](../node/job-api.md#paymeta-relayfee-jobs)).
