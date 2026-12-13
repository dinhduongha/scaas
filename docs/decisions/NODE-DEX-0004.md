### NODE-DEX-0004 — DEX watcher has its own cursor
- old: RS5-8 · status: current · owner: no · date: 2026-10-06 · normative: node/dex-venue.md#NODE-DEX-0004 · superseded-by: —

**Why.** The DEX watcher reads different events at a different pace; its own cursor keeps it independent of the main indexer.
**Source.** [history/specs/2026-10-03-dex-design.md](../history/specs/2026-10-03-dex-design.md) line 410.
