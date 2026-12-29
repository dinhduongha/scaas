### NET-COS-0006 — Post-simulation grief metered; DEX rereads nonces
- old: R9-3 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0006 · superseded-by: —

**Rule.** Subject-caused grief after simulation is metered and throttled, not excluded; the DEX re-reads both legs' nonces before settling.
**Why.** After simulation the subject can still move its own balance, and with an empty relayer field anyone can relay its op first, so the failure cannot be ruled out; before this ruling the breaker counted only mined fees and `Settle` was open.
**Cost if wrong.** Even metered, each new payer can cost the lane up to three failed transactions per 24 hours before it is throttled.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 233.
