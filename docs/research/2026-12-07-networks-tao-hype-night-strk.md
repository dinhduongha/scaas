> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Bittensor (TAO), Hyperliquid (HYPE), Midnight (NIGHT), Starknet (STRK), and an sr25519 UA kind

Research of 2026-12-07 for the owner's questions "evaluate supporting TAO, HYPE, NIGHT and STRK" and "what would adding an
sr25519 signing kind take". **No network is taken up** (owner 2026-12-07: record in research, build none). Nothing here is
specified or decided; every line is a fact gathered or a proposal, and **UNAUDITED**. Tags: **[F]** fact, with its source (a
public page read on 2026-12-07, or a repo path at `0322d69a7`); **[I]** inference; **[U]** unknown, to settle by a probe or a
spike. No chain was probed with a transaction or an RPC call for this note.

**Contents**
1. [The frame: tiers and the two hard EVM rules](#1-the-frame)
2. [TAO: Bittensor](#2-tao-bittensor)
3. [HYPE: Hyperliquid](#3-hype-hyperliquid)
4. [STRK: Starknet](#4-strk-starknet)
5. [NIGHT: Midnight](#5-night-midnight)
6. [An sr25519 UA kind](#6-an-sr25519-ua-kind)
7. [Summary and a possible order](#7-summary)
8. [Sources](#8-sources)

## 1. The frame

- [F] An EVM chain sits in one of three tiers ([NET-EVM-0020](../networks/evm.md#NET-EVM-0020)): tier 1 runs Glamsterdam with its
  code size; tier 2 has the block gas for every kind and lacks only the code size; tier 3 is anything else (a kind disabled for
  block gas, a per-transaction limit below 2^24, a hard runtime cap, or facts not measured).
- [F] Every EVM chain that runs these contracts has EIP-2537 (owner 2026-11-30) and the standard precompiles `0x01`–`0x08`
  (owner 2026-12-05); a chain without EIP-2537 is not a deployment target ([evm.md](../networks/evm.md)).
- [F] Maximal support ([ARCH-POS-0018](../decisions/ARCH-POS-0018.md)): a missing precompile or host function never disables a kind;
  the check runs in software; a hard limit it cannot fit goes to the owner with numbers.
- [F] A non-EVM chain is a family of its own ([networks/README.md](../networks/README.md)): its own contracts, node adapter, SDK
  family and vector column.

## 2. TAO: Bittensor

Subtensor is a Substrate chain with an EVM layer (Frontier / `pallet-evm`).

**EVM side**
- [F] Block gas limit 75,000,000 on every sampled block (taostats explorer): every kind fits by block gas.
- [F] Precompiles for **sr25519 verify at `0x…0403`** and **ed25519 verify at `0x…0402`**, both
  `verify(bytes32 message, bytes32 publicKey, bytes32 r, bytes32 s) → bool` (Bittensor docs).
- [I] Runtime code size: Frontier's default is 24,576 B; not confirmed for subtensor.
- [U] The EVM fork, EIP-2537, P-256 (EIP-7951), the per-transaction gas limit, the chain id: none found in the sources read.
- [I] Gas is mapped from Substrate weight, not Ethereum gas, as on Moonbeam and Polkadot Hub
  ([NET-EVM-0017](../networks/evm.md#NET-EVM-0017)).
- [I] Tier: at best tier 2 (if EIP-2537 is present and the code size can be raised), else tier 3; not a deployment target without
  EIP-2537. A chain profile needs the probes of [NET-EVM-0019](../networks/evm.md#NET-EVM-0019).

**Native side (chain-support's Native column)**
- [F] `ua-rs` already signs sr25519 and encodes SS58 for Polkadot (`clients/ua-rs/src/wallet/substrate.rs`), and the SDK reads
  Substrate `System.Account` for DOT ([networks/README.md](../networks/README.md), T41.dot).
- [I] A TAO native balance read is mostly a network profile on that code (SS58 prefix and RPC to confirm); the cheapest of the four.

## 3. HYPE: Hyperliquid

- [F] HyperEVM runs two block types on one block-number sequence: small blocks (docs give 2 M gas at 2 s; an older page and a
  third-party guide give 3 M at 1 s) and big blocks (30 M gas, about 1 minute) (Hyperliquid docs, Dwellir).
- [F] A transaction goes to big blocks only after the sender sets `usingBigBlocks` by the HyperCore action `evmUserModify`, and
  must unset it to target small blocks again (Hyperliquid docs): a deploy step outside the EVM.
- [I] A 30 M block is Celo's case: **tier 3**, with `mldsa44`, `mldsa65`, `mldsa87` and PQZ off by block gas (as
  [evm.md](../networks/evm.md) lists for Celo); disabling a kind on a chain needs the owner's explicit confirmation.
- [U] Runtime code size, EIP-2537 and the fork: not found in the sources read.
- [F] HyperCore (the L1 order book) is not a smart-contract platform; HyperEVM reaches it through read and write precompiles
  (Hyperliquid docs). [I] A HYPE native balance read would use Hyperliquid's own API, not Ethereum JSON-RPC.

## 4. STRK: Starknet

A non-EVM family: the Cairo VM, STARK proofs, `felt252` words. The EVM contracts do not carry over; a Cairo port is of the size
of the Soroban or Solana families.

**For it**
- [F] Native account abstraction: every account is a contract; SNIP-9 outside execution and paymasters exist [I] and suit the
  relayer model (every `mtx*` relayable, fee 0 too).
- [F] Syscalls for secp256k1, secp256r1, keccak and sha256 (Starknet version notes: sha256 from Cairo 2.7.0 / Sierra 1.6.0).
  [I] `secp256k1`, `p256` and `webauthn-p256` verify by syscall; an EIP-712-style digest rebuilds with keccak (Starknet's own
  typed data is SNIP-12).
- [F] Garaga gives scalar and multi-scalar multiplication on BN254, BLS12-381, SECP256R1 and ED25519, and pairings on BN254 and
  BLS12-381; one README benchmark row puts a BLS12-381 Groth16 verify at about 49.75 M Sierra gas (≈ 353,527 steps).
  [I] Classical Zether (BLS12-381) is plausible; to measure.

**Against it, or unknown**
- [F] Limits: max transaction 4,000,000 Cairo steps (limits page, may be stale); 100 Sierra gas = 1 step, Sierra gas = L2 gas
  (v0.13.4 notes); block 4 B L2 gas from v0.13.6 (docs elsewhere say 5 B); from v0.14.4 (mainnet 2026-10-05) a single-transaction
  virtual block may be proved up to 1.1 B L2 gas (≈ 11 M steps). Contract bytecode at most 81,920 felts; a class at most
  4,089,446 B.
- [U] ML-DSA, FN-DSA and PQZ (Ligero) verify in Cairo software: no figure found; the main risk. Under ARCH-POS-0018 a spike measures
  them; a kind that cannot fit goes to the owner with numbers.
- [I] ed25519 has no syscall and needs SHA-512 (Starknet has sha256): software, or Garaga's ED25519 MSM plus a SHA-512 in Cairo.
- [I] A client crate (`starknet-rs` or similar) in `ua-rs` needs the owner's OK with its size cost (the "no chain libs" rule).
- [I] New node adapter, SDK family and a Cairo vector column.

## 5. NIGHT: Midnight

- [F] A Cardano partner chain; mainnet in a federated model since March 2026; one source says open contract deployment from late
  September 2026 (single source, not corroborated). NIGHT is the governance token (24 B supply); fees are paid in DUST, generated
  by holding NIGHT and not transferable (CoinGecko, DEV, The Block).
- [F] Contracts are written in **Compact** (TypeScript-like) and run as zero-knowledge proofs; Compact 0.28.0 at mainnet launch
  (secondary source).
- [F] The Compact runtime exposes **Schnorr over JubJub** (`jubjubSchnorrVerify`); an older runtime reference (v0.7.0) describes a
  BIP-340 signature type, in conflict with the newer docs (Midnight docs). No ed25519, secp256k1, P-256, BLS pairing or ML-DSA
  verify was found for contracts.
- [I] Nearly every UA kind would be verified inside a circuit: very costly, likely beyond its limits for the PQ kinds; under
  ARCH-POS-0018 that is numbers to the owner. The whole contract set would be ported to Compact, with a new node adapter, SDK
  family and DUST fee handling in `ua-rs`. Midnight's own privacy model is unrelated to PQZ and to Zether.
- [I] The largest effort and the highest risk of the four.

## 6. An sr25519 UA kind

The owner asked what adding sr25519 (Polkadot's scheme) as a UA signing kind would take. Nothing is decided.

**Already in the repo**
- [F] `ua-rs` depends on `schnorrkel` 0.11.5 and signs sr25519 for Polkadot native keys (`clients/ua-rs/Cargo.toml`,
  `clients/ua-rs/src/wallet/sign.rs`); `clientkeys` uses `@scure/sr25519` 2.4.0 (`clients/clientkeys/src/substrate.js`); the two
  were compared byte for byte in the `ua-rs-native` plan (T8a).
- [F] `smartcontracts/evm/src/ua/Shake.sol` holds a Keccak-f[1600] `permute()` in Solidity, reusable for Merlin / STROBE;
  `smartcontracts/evm/src/common/Ed25519.sol` holds Curve25519 field arithmetic, the field of Ristretto255.

**What it would add or change**
1. **Kind and spec:** a kind in the signing range (for example 265, beside 264 `secp256k1`), name `sr25519`, tag
   `scaas.ua.sr25519.v1`, group `ristretto255`; key 32 B, signature 64 B over the 32-byte `ua_msg`; a fixed signing context;
   `member` / `memberHedera` flags. sr25519 signatures are randomised, so vectors are verify-only. A `decisions.md` entry and an
   `accounts.md` section.
2. **EVM:** a software `Sr25519Verifier.sol` (Ristretto255 decoding, the Merlin transcript, two scalar multiplications); no
   precompile exists on our chains. [I] At least several million gas; a spike measures it against EIP-7825's 2^24 and the size
   gate. `UAKinds.sol`'s table changes; the `UARegistry` constructor takes a verifier per kind and `kindEnabled` is immutable
   (CTR-UA-0005), so the kind needs a **new registry release**, not a change to a deployed one. Gas pins and `sdk_gas` rows.
   Where a chain has the precompile (Bittensor's `0x…0403`, §2), it is the fast path; elsewhere software.
3. **Other families** (Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos): one rule on every chain, so each verifies the kind.
   [I] None of their hosts was found to offer sr25519; software verify, which may not fit Solana's compute budget, TEAL, Tolk or
   Move: numbers to the owner where it does not fit.
4. **Vectors and clients:** `kinds.json` by its generator, `valid` / `invalid` rows; every UA library at once (clientkeys, `ua-rs`,
   `ua-go`, `ua-cs`, `ua-py`, `ua-dart`, `ua-c`, `ua-cxx`, `ua-dart-frb`, `ua-qt`).
5. **Node, SDK, CLI:** the node accepts the kind where it decodes UAs; the SDK signer and per-chain gas rows; regenerated bindings.
6. **Tests and audit:** mutants, negatives (non-canonical key, small-order point, non-canonical scalar), cross-language vectors; the
   new crypto code is UNAUDITED until an AI audit round covers it.

## 7. Summary

| Network | Kind | Fit | A first step, if ever taken up |
|---|---|---|---|
| TAO | EVM (Frontier) + Substrate | native side cheap; EVM tier unknown (code size, EIP-2537) | TAO native balance; probe the EVM side |
| HYPE | EVM | tier 3 (30 M block: ML-DSA and PQZ off); big-block deploy step | probes, a chain profile |
| STRK | new family (Cairo) | feasible, large; the risk is PQ and PQZ verify cost | a spike measuring ML-DSA / FN-DSA / Ligero verify in Cairo |
| NIGHT | new family (Compact, ZK) | hardest: JubJub Schnorr only, every UA kind in-circuit | research only |

[I] If any is taken up later, the cheapest order is TAO native, then the TAO EVM and HyperEVM probes, then a Starknet spike, then
Midnight research. None is scheduled.

## 8. Sources

- Bittensor: [Ed25519 Verify Precompile](https://docs.bittensor.com/evm-tutorials/ed25519-verify-precompile);
  [verify keys](https://www.bittensor.com/docs/guides/evm/verify-keys); [taostats EVM block](https://taostats.io/evm/block/7907615).
- Hyperliquid: [dual-block architecture](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/dual-block-architecture);
  [Dwellir HyperEVM guide](https://www.dwellir.com/blog/hyperevm-developer-guide).
- Starknet: [chain info](https://docs.starknet.io/resources/chain-info/);
  [limits](https://docs.starknet.io/documentation/tools/limits_and_triggers/);
  [version notes](https://docs.starknet.io/resources/version-notes/);
  [v0.13.4 notes](https://community.starknet.io/t/starknet-v0-13-4-pre-release-notes/115257);
  [v0.13.6 notes](https://community.starknet.io/t/sn-v0-13-6-pre-release-notes/115680);
  [v0.14.3 notes](https://community.starknet.io/t/starknet-0-14-3-pre-release-notes/116211);
  [v0.14.4 notes](https://community.starknet.io/t/starknet-v0-14-4-prerelease-notes/116341);
  [Garaga](https://github.com/keep-starknet-strange/garaga/).
- Midnight: [jubjubSchnorrVerify](https://docs.midnight.network/api-reference/compact-runtime/functions/jubjubSchnorrVerify);
  [cryptography](https://docs.midnight.network/concepts/network-architecture/cryptography);
  [CoinGecko guide](https://www.coingecko.com/learn/midnight-network-guide-programmable-privacy?locale=en);
  [DEV: mainnet live](https://dev.to/midnight-aliit/midnight-mainnet-is-live-the-privacy-stack-just-got-real-4d65);
  [The Block](https://theblock.co/news/ecosystems/2026-03-30-cardanos-charles-hoskinson-unveils-privacy-preserving-midnight-partner-chain-395749).
