### NET-EVM-0019 — Every EVM chain profile passes one probe set before `enabled`
- old: — · status: current · owner: no · date: 2026-11-21 · normative: networks/evm.md#NET-EVM-0019 · superseded-by: —

**Rule.** (Summary; normative [evm.md](../networks/evm.md#NET-EVM-0019).) Before `enabled`, from two independent RPC providers: H1 block 0 hash equal and stable 7 days; H2 EIP-1898 reads by a canonical hash, a made-up hash refused; H3 `latest` reorgs over 24 h; H4 a block asked by hash is that block or an error; H5 `latest` − `finalized` p99 over 7 days; H6 `eth_getLogs` limits; H7 `finalized` served and never moving back; H8 a read pinned by the newest head's hash answered from that block's state or refused. One foreground sample per invocation; the windows are the operator's scheduler. A failed probe stops `enabled` and goes to the owner.
**Status.** SPECIFIED, nothing run. UNAUDITED.
**Why.** CLI-RPC-0003 and CLI-RPC-0005 pin `chain_uid` and every agreed read by block hash, verified so far on `anvil` and Nethermind only; a check required on one chain kind and not another splits a rule by chain (review F10; controller call C19).
**Cost if wrong.** A pinned read answered from another state on a chain already `enabled`.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) and its [plan](../superpowers/plans/2026-11-21-avax-polkadot-arweave.md); owner rulings and controller calls in [ARCH-POS-0019](ARCH-POS-0019.md) and [ARCH-POS-0020](ARCH-POS-0020.md).
