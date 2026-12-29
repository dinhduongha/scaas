### NET-ALL-0006 — Indexer filters registered contracts; empty stalls
- old: net-aptos:L1, net-solana:L1 · status: current · owner: no · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0006 · superseded-by: —

**Rule.** The indexer filters by the registered contracts in the family's own address form, and an empty list never advances the cursor.
**Why.** The Cosmos, Sui and GRAM reviews found indexers reading a static or wrongly formatted contract list; an indexer that advances with an empty or mismatched list moves past ranges it never really scanned.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 37; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 41.
