### NET-EVM-0017 — Polkadot Hub first, Moonbeam second: draft chain profiles, probes and measurement before `enabled`
- old: — · status: current · owner: no · date: 2026-11-21 · normative: networks/evm.md#NET-EVM-0017 · superseded-by: —

**Rule.** (Summary; normative [evm.md](../networks/evm.md#NET-EVM-0017).) Hub (`polkadot-hub-mainnet` 420420419, `polkadot-hub-testnet` 420420417, `polkadot-hub-westend` 420420421) is `enabled` only after the probes of every EVM chain profile (NET-EVM-0019) and the weight-to-gas measurement on Paseo, whose `max_tx_gas` is the chain profile's gas cap; the storage deposit is a fee; Moonbeam (1284, 1287) follows with the same probes.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** Owner Q2; CLI-RPC-0003 and CLI-RPC-0005 pin `chain_uid` and blocks by hash, and Hub's gas has no Ethereum figure.
**Cost if wrong.** A pinned read answered from another block; an op priced in Ethereum gas that does not fit Hub.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) and its [plan](../superpowers/plans/2026-11-21-avax-polkadot-arweave.md); owner rulings and controller calls in [ARCH-POS-0019](ARCH-POS-0019.md) and [ARCH-POS-0020](ARCH-POS-0020.md).
Change (2026-11-21, the spec's revision 2 after Fable's review; controller call, ARCH-POS-0020 C19, C22; owner: no): the header's `owner: yes` corrected to `owner: no` (review F11; the owner's part is ARCH-POS-0019 Q2, the order); the Hub-only probe list moved to NET-EVM-0019, which every EVM chain profile passes (review F10).
