### NET-SUI-0013 — Grief after dry-run via node rules
- old: RS7-12 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0013 · superseded-by: —

**Rule.** Grief after dry-run uses the node rules, no Sui-specific mechanism.
**Why.** The Sui grief (another op drains the account or spends the nonce before the lane's transaction) has the same shape as on other families: a drain is covered by counting failed fees and lane storage per payer (NODE-LANE-0013, NODE-LANE-0015), a spent nonce is borne by the lane, bounded only by the operator's gas budget where one is set; lane storage is refunded by `prune`.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 301.
Change (2026-12-03, owner: yes; status: SPECIFIED): an outcome in which the nonce was spent before the lane's transaction counts nothing on the subject ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)'s Change of this date); a failure whose nonce did not move counts as before.
