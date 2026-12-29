### NET-SUI-0008 — Indexer filters registered tokens
- old: RS7-6 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0008 · superseded-by: —

**Rule.** The Sui indexer filters by event type and by the registered tokens.
**Why.** Event type alone does not prove origin: a copy of the package emits the same event shapes, so only events carrying a registered `Registry<T>` id count, and an empty list holds the cursor instead of skipping ranges.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 277.; [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 38
