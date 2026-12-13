### NET-TON-0014 — Forward GRAM capped on every path
- old: R10-12 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0014 · superseded-by: —

**Rule.** Forward GRAM is capped on every path (blocking).
**Why.** The adapter attached an uncapped amount, accepted an unsigned `extra.forward_nanoton` from job JSON, and the wallet forwards that GRAM to its owner, while the breaker counted only mined fees (NODE-LANE-0017).
**Cost if wrong.** Anyone who can place a job on a GRAM lane can drain the lane's GRAM; the review verdict was BLOCK until fixed.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 225.
