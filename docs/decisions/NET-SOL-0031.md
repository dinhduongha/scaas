### NET-SOL-0031 — Restart advances nonce; error classes
- old: RS12-16a · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0031 · superseded-by: —

**Rule.** On restart the Solana adapter advances each lane's nonce once, and errors are classed by instruction index.
**Why.** Advancing the nonce at restart means old bytes can never land, so `recover_lane` sees the nonce move and requeues the job at once instead of holding the lane until `valid_until`.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 892.
