### NODE-LANE-0004 — Never abandon an outer nonce
- old: R18 · status: current · owner: no · date: 2026-10-03 · normative: node/submit-lanes.md#NODE-LANE-0004 · superseded-by: —

**Why.** A skipped nonce blocks the lane forever.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 720.
Change (2026-12-01, controller call; Codex re-review R5 of branch `node-pool-deps`, rows R5-1, R5-3; status: SPECIFIED): at cold start a pool job changes state only at its nonce's settlement, every hash it journaled asked for its receipt ([submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0004)).
