### NET-ALL-0012 — Coins sent to accounts stay spendable
- old: net-aptos:L7, net-solana:L7 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0012 · superseded-by: —

**Rule.** Coins sent directly to an account or contract address stay spendable.
**Why.** The Sui, Cosmos and GRAM reviews found coins sent straight to an account or contract address that no code path could move, so they were stuck for good.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 43; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 47.
