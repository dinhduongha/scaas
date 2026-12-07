### NODE-LANE-0023 — Simulation gate before every broadcast
- old: — · status: current · owner: no · date: 2026-10-07 · normative: node/submit-lanes.md#NODE-LANE-0023 · superseded-by: —

**Why.** Simulating before broadcast keeps predictable reverts from spending gas; a simulation that cannot run fails closed.
**Cost if wrong.** Some reverts remain (state changes between simulation and inclusion); they are measured (W3B-02).
Change (2026-12-01, controller call; Codex re-review R7 of branch `node-pool-deps`, rows R7-5, R7-7; status: SPECIFIED): a pool job's same-nonce replacement is simulated at the block whose lane count its round read and takes that simulation's gas limit, not the sent transaction's ([submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0023), [job-api.md](../node/job-api.md#pool-settlement)).
