### NET-ALL-0009 — Permanent submit refusals free the lane
- old: net-aptos:L4, net-solana:L4 · status: current · owner: no · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0009 · superseded-by: —

**Rule.** A permanent refusal at submit frees the lane at once
**Why.** The Cosmos and Hedera reviews found lanes held by submissions that could never succeed; resending the same bytes after a permanent refusal never passes, so holding the lane only blocks the jobs behind it.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 40; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 44.
