### NET-APT-0024 — Every signing client honours lane horizon
- old: RS11-24 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0024 · superseded-by: —

**Rule.** Every signing client honours the lane horizon.
**Why.** The chain cannot see when an op was signed: a client that signs two ops on one lane more than 30 days apart lets the later one run after someone prunes the lane, and a run-time check of `valid_until` does not close that gap.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 702.
