### NODE-LANE-0024 — Per-lane in-flight depth: tunable default 16
- old: — · status: current · owner: yes · date: 2026-10-07 · normative: node/submit-lanes.md#NODE-LANE-0024 · superseded-by: —

**Owner ruling (2026-10-07).** `max_inflight = 16` stays as a tunable default (per-chain config `[[chains]] max_inflight`), not a design constant.
**Why.** 16 is the default per-sender pending limit of common execution clients (`txpool.accountslots`); chains differ, so the depth is configuration.
**Cost if wrong.** Too high: transactions beyond the pool limit are dropped and must be replaced; too low: lane throughput is capped below what the chain allows.
