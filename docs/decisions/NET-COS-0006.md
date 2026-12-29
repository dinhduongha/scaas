### NET-COS-0006 — Post-simulation grief metered; DEX rereads nonces
- old: R9-3 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0006 · superseded-by: —

**Rule.** Subject-caused grief after simulation is metered, and throttled where the nonce did not move, not excluded; the DEX re-reads both legs' nonces before settling.
**Why.** After simulation the subject can still move its own balance, and with an empty relayer field anyone can relay its op first, so the failure cannot be ruled out (a spent nonce is `consumed` and borne by the lane, Change of 2026-12-03); before this ruling the breaker counted only mined fees and `Settle` was open.
**Cost if wrong.** Even metered, by a balance drain each new payer can cost the lane up to three failed transactions per 24 hours before it is throttled; by a spent nonce (a `Relay` by someone else, a `revoke`) nothing is counted, and the lane's loss has no bound but the operator's gas budget, where one is set.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 233.
Change (2026-12-03, owner: yes; status: SPECIFIED): an outcome in which the nonce was spent before the lane's transaction counts nothing on the subject ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)'s Change of this date); a failure whose nonce did not move counts as before.
