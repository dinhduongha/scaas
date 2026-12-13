### NODE-LANE-0025 — Breaker per (from, selector) for self-calls
- old: — · status: current · owner: no · date: 2026-10-08 · normative: node/submit-lanes.md#NODE-LANE-0025 · superseded-by: —

**Why.** A self-call can pass simulation and fail on chain for reasons specific to one function (paused wraps during a rate change, reserve level, a confidential send counter); a per-subject counter alone would also block that subject's unrelated payments.
**Cost if wrong.** Relayer gas drained by one subject repeating one failing call, or a subject's payments throttled for an unrelated wrap failure.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-6; §12 M11.
Change (2026-12-03, owner: no; controller reading of NODE-LANE-0015's Change of this date, the owner may override; status: SPECIFIED): a self-call revert reported `consumed` because the subject nonce moved does not count against `(from, selector)`: sending one operation to several nodes is normal use, and two lost races must not close a pair. Normative: [submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0025).

Under "Node — Gateway":
