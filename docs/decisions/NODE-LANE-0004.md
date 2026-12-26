### NODE-LANE-0004 — Never abandon an outer nonce
- old: R18 · status: current · owner: no · date: 2026-10-03 · normative: node/submit-lanes.md#NODE-LANE-0004 · superseded-by: —

**Why.** A skipped nonce blocks the lane forever.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 720.
Change (2026-12-01, controller call; Codex re-review R5 of branch `node-pool-deps`, rows R5-1, R5-3; status: SPECIFIED): at cold start a pool job changes state only at its nonce's settlement, every hash it journaled asked for its receipt ([submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0004)).

Change (2026-12-26, controller call on row M-12 of the review of the node round's part 1; the owner may override; status: BUILT on branch `node-pool-round`, UNAUDITED): at cold start a signed job at a nonce the chain does not show stays in flight beside the nonce's gap-filler, on the legacy pull path too, until a receipt at the nonce settles it; before, it went back to `queued` at once while its transaction could still land. A nonce used by a transaction the lane does not hold no longer reads as `consumed` by itself: the subject's nonce decides ([submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0004)).

Change (2026-12-26, controller call; owner: no, the owner may override; status: SPECIFIED, the code is on branch `node-generic-lane`, uncompiled): at cold start a tracked job whose payload the build cannot read ends by [NODE-LANE-0009](NODE-LANE-0009.md)'s Change of the same day on a job in flight that cannot be read: its own successful receipt `mined`, its revert or the gap-filler's receipt `consumed` with kind `unknown`, never `dead`, never back in the queue, never sent again. Its gap-filler keeps its timing (`stuck_after_secs`): an EVM transaction has no validity limit to wait for.
