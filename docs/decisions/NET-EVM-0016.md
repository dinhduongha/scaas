### NET-EVM-0016 — Avalanche C-Chain and Fuji: draft chain profiles; lanes and readers follow the chain after Helicon
- old: — · status: current · owner: no · date: 2026-11-21 · normative: networks/evm.md#NET-EVM-0016 · superseded-by: —

**Rule.** (Summary; normative [evm.md](../networks/evm.md#NET-EVM-0016).) Seeded `draft` (`avalanche-mainnet` 43114, `avalanche-testnet` 43113, one shared genesis told apart by the chain id); `tag finalized`; logs at or below the final block; accepted without a receipt is `Pending`; gas limit = the estimate with the lane margin; at most 16 in flight per lane key; the per-transaction ceiling read live; no SCaaS set before Amsterdam, a single contract earlier under NET-EVM-0018; `enabled` after the probes of NET-EVM-0019.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** Owner Q1 (wait for Amsterdam, a draft chain profile now); the lane facts are the chain's after Helicon (ACP-194).
**Cost if wrong.** A fixed high gas limit pays half of it; a log read above the final block taken as absence; a Fuji endpoint answering for C-Chain.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) and its [plan](../superpowers/plans/2026-11-21-avax-polkadot-arweave.md); owner rulings and controller calls in [ARCH-POS-0019](ARCH-POS-0019.md) and [ARCH-POS-0020](ARCH-POS-0020.md).
Change (2026-11-21, the spec's revision 2 after Fable's review; controller call, ARCH-POS-0020 C19, C22; owner: no): the header's `owner: yes` corrected to `owner: no` (review F11: the entry holds controller calls; the owner's part is ARCH-POS-0019 Q1); `enabled` also needs NET-EVM-0019's probes (review F10).
