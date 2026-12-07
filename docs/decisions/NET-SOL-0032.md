### NET-SOL-0032 — block_hash from last produced block
- old: RS12-18a · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0032 · superseded-by: —

**Rule.** `block_hash(s)` is the hash of the last produced block ≤ s within a 2 048-slot window; `Config` is read at `confirmed`.
**Why.** Skipped slots are normal on Solana and a 512-slot window can be empty on an idle cluster, so the window is 2,048 slots; `Config` is immutable after `initialize`, so `confirmed` is enough.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 894.
