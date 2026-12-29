### NODE-LANE-0025 — Breaker per (from, selector) for self-calls
- old: — · status: current · owner: no · date: 2026-10-08 · normative: node/submit-lanes.md#NODE-LANE-0025 · superseded-by: —

**Why.** A self-call can pass simulation and fail on chain for reasons specific to one function (paused wraps during a rate change, reserve level, a confidential send counter, a signer front-running its own intent); a per-subject counter alone would also block that subject's unrelated payments.
**Cost if wrong.** Relayer gas drained by one subject repeating one failing call, or a subject's payments throttled for an unrelated wrap failure.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-6; §12 M11.

Under "Node — Gateway":
