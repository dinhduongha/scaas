### NET-SOR-0015 — Signed fields read from invocation
- old: R8-15 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0015 · superseded-by: —

**Rule.** `build` takes `valid_until` (hence `TimeBounds.max_time` and the runner's expiry) and `contract` from the signed invocation
**Why.** `build` read `valid_until` from the unsigned job JSON, so a job could carry a later expiry than the one signed (NODE-LANE-0016).
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 242.
