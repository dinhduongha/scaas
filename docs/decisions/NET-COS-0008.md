### NET-COS-0008 — contract and valid_until from signed payload
- old: R9-5 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0008 · superseded-by: —

**Rule.** `contract` and `valid_until` come from the signed payload
**Why.** The adapter took `contract` and `valid_until` from the unsigned job JSON, `op_consumed` asked the JSON's contract and the runner held the lane until that `valid_until` plus grace (NODE-LANE-0016).
**Cost if wrong.** A job can hold a lane past any signed expiry, or be reported consumed against the wrong contract.
**Source.** [history/specs/2026-10-03-net-cosmos.md](../history/specs/2026-10-03-net-cosmos.md) line 243.
