### NET-ALL-0015 — Lane state prunable, storage refunded
- old: net-aptos:L10, net-solana:L10 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0015 · superseded-by: —

**Rule.** Lane and nonce state is prunable and its storage is refunded.
**Why.** The GRAM review found lane and nonce tables that grow forever and keep charging storage; a permissionless prune that returns the storage deposit gives relayers a reason to clean up.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 46; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 50.
