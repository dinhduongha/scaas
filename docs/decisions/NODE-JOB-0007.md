### NODE-JOB-0007 — Cancel is a node CAS
- old: R98(node) · status: current · owner: no · date: 2026-10-06 · normative: node/job-api.md#NODE-JOB-0007 · superseded-by: —

**Why.** Cancel races with leasing; a CAS in the node decides it once.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 121.
Change (2026-11-30, controller call; Codex ALL review of branch `node-pool-deps`, rows ALL-1; status: SPECIFIED): a dependent pool group is cancelled as one before its parent is journaled, and a fee-deferred parent's link is `TOO_LATE` from then on ([NODE-JOB-0032](../node/job-api.md#NODE-JOB-0032)).
Change (2026-12-01, controller call; Codex re-review R4 of branch `node-pool-deps`, row R4-2; status: SPECIFIED): a dependent pool group is not cancelled while any of its jobs is `signed` / `broadcast` ([NODE-JOB-0032](../node/job-api.md#NODE-JOB-0032)).
Change (2026-12-01, controller call; Codex re-review R5 of branch `node-pool-deps`, rows R5-5; status: SPECIFIED): a pool job's cancel, a dependent group's included, is answered by NODE-JOB-0030's table of answers by state; a group member already terminal is left as it is and blocks nothing ([job-api.md](../node/job-api.md#pool-answers)).
