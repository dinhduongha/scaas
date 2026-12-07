### NET-SOL-0018 — No disk journal; durable nonce suffices
- old: RS12-17 · status: current · owner: no · date: 2026-10-07 · normative: networks/solana.md#NET-SOL-0018 · superseded-by: —

**Rule.** No disk journal on Solana: the durable nonce and the shared `recover_lane` suffice.
**Why.** Each nonce value lets at most one transaction land, even a failed one, so a lane sequence equal to the nonce value makes the shared `recover_lane` correct without a disk journal.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 719.
