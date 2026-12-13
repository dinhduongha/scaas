### NET-ALL-0013 — No shared object serialises all markets
- old: net-aptos:L8, net-solana:L8 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0013 · superseded-by: —

**Rule.** No shared object serialises all markets.
**Why.** The Sui review found one shared object serialising every market. A hot shared account runs its transactions one after another, hits per-account compute caps, raises local fees and is dropped under congestion, so unrelated operations of one subject end up waiting on each other.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 44; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 48.
