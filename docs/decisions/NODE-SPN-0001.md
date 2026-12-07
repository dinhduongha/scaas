### NODE-SPN-0001 — Sponsorship policy is a node store row
- old: R189 · status: current · owner: yes · date: 2026-10-07 · normative: node/sponsorship.md#NODE-SPN-0001 · superseded-by: —

**Why.** Sponsorship is an operator choice, configured as data, matched per job.
**Source.** [history/specs/2026-10-06-tender-sponsorship-shredding.md](../history/specs/2026-10-06-tender-sponsorship-shredding.md) line 132.
Change (2026-11-30, controller call; Codex re-review R2 of branch `node-pool-deps`, row R2-8; status: SPECIFIED): the job API's intake text follows [sponsorship.md](../node/sponsorship.md#evaluation)'s `admit`: a policy's `min_valid_secs` check runs in the step-8 transaction for a new insertion only, after the idempotency lookup, so an identical retry gets its job and `uid` ([job-api.md](../node/job-api.md#intake)).
