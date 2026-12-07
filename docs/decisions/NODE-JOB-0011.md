### NODE-JOB-0011 — Cancel-by-origin tombstones bounded
- old: R323 · status: current · owner: no · date: 2026-10-06 · normative: node/job-api.md#NODE-JOB-0011 · superseded-by: —

**Why.** Tombstones for jobs not yet pushed must not grow without bound.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 140.
Change (2026-11-30, controller call; Codex re-review R of branch `node-pool-deps`, rows R-7; status: SPECIFIED): a cancel by origin may name a `valid_until` up to `chain.pool_max_valid_for_secs` ahead where the namespace's token subset on the chain holds a pool token, so a pool job's origin can be cancelled before its intake; quota and purge unchanged ([job-api.md](../node/job-api.md#NODE-JOB-0011)).
