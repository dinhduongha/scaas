### NODE-LANE-0014 — One retry after billed failure, attempt cap
- old: R341 · status: current · owner: no · date: 2026-10-07 · normative: node/submit-lanes.md#NODE-LANE-0014 · superseded-by: —

**Why.** A failure that cost gas is retried once; more retries are a grief vector.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 147.

Change (2026-12-26, controller call, the owner may override; review of the node round's part 1, row S-5, Opus D-2; owner: no; status: SPECIFIED, the cap is not built): an attempt is a lease that journaled a transaction (`leased → signed`), no longer every lease. A lease put back with zero sends (a refusal that may lift, a transport or read failure, a digest in flight elsewhere) is not counted, so the cap never ends a job that ABS-0012 and [NODE-LANE-0009](NODE-LANE-0009.md) keep `queued` until its `validUntil` or a spent nonce ([submit-lanes.md](../node/submit-lanes.md#NODE-LANE-0014)).

Change (2026-12-26, row S-13 of the same review; owner: no; status: SPECIFIED): stated beside the Change above: a job whose own row never reaches `signed` (a direct public-wraps job) counts none; the built store still counts every lease and takes the count back on an uncounted put-back, until the durable door's build (plan SH-1) moves the count to `leased → signed` and drops the uncounted put-back; the two lines of [NODE-LANE-0009](NODE-LANE-0009.md)'s text that named the attempt cap as an end of a waiting job name expiry alone.

Change (2026-12-26, the build of plan SH-1; owner: no; status: BUILT on branch `node-evm-door`, UNAUDITED; the cap SPECIFIED): the store counts an attempt at `leased → signed` only, and the uncounted put-back is gone.
Change (2026-12-26, controller call; owner: no, the owner may override; status: BUILT on branch `node-sui-epoch`, UNAUDITED): a requeue after a billed revert without a changed parameter happens only under the gate's limit ([submit-lanes.md](../node/submit-lanes.md#billed-revert-retry)).
