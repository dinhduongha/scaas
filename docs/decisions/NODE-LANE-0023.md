### NODE-LANE-0023 — Simulation gate before every broadcast
- old: — · status: current · owner: no · date: 2026-10-07 · normative: node/submit-lanes.md#NODE-LANE-0023 · superseded-by: —

**Why.** Simulating before broadcast keeps predictable reverts from spending gas; a simulation that cannot run fails closed.
**Cost if wrong.** Some reverts remain (state changes between simulation and inclusion); they are measured (W3B-02).
