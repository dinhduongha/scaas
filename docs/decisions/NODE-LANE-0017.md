### NODE-LANE-0017 — Value out per job capped
- old: R345 · status: current · owner: no · date: 2026-10-07 · normative: node/submit-lanes.md#NODE-LANE-0017 · superseded-by: —

**Why.** Value out of the lane must be capped per job.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 151.

Change (2026-12-31, controller call, owner may override; owner: no; status: BUILT for GRAM, UNAUDITED, branch `ton-forward-cap`): GRAM's default is 0.1 GRAM, was 0.05, and its key `params.max_forward_nanoton` until the store's `chain.max_value_out` is read (NET-TON-0014, its Change of the same day). No other family has a native amount without a bound that a job or a signer chooses.

Change (2026-12-31, controller call after the review of `acbb3165f`, owner may override; owner: no; status: BUILT for GRAM, UNAUDITED, branch `lane-metering`): GRAM's default is 0.13 GRAM, was 0.1 (NET-TON-0014, its second Change of the same day).
