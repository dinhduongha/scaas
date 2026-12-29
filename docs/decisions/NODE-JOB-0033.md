### NODE-JOB-0033 — The node's cache of scoped-key proof checks is keyed by the registration evidence and bound to a canonical checkpoint
- old: — · status: current · owner: no · date: 2026-11-30 · normative: node/job-api.md#NODE-JOB-0033 · superseded-by: —

**Rule.** (Summary; normative [job-api.md](../node/job-api.md#NODE-JOB-0033).) Keyed `(chain, registry, scope, ua, version, pqzKeyHash, pqzPopHash)` with its canonical checkpoint; dropped with a discarded checkpoint; the current version, both hashes and ownership read afresh at the pinned block; in memory.
**Status.** SPECIFIED.
**Why.** A replacement branch can register the same UA, scope, version and key with another, failing registration proof.
**Cost if wrong.** A warm cache passes a key the verifier refuses, and the node pays for a parent whose link gets no verdict.
**Source.** Controller call, 2026-11-30: pool spec PQP-0095 row D-N7 (Codex R4-1, R5-2), PQP-0094, §17 item 50.
Change (2026-11-30, controller call; Codex ALL review of branch `node-pool-deps`, rows ALL-3, ALL-13; status: SPECIFIED): ownership is read from state (the scope's holder list and every holder's versions, `CHECKED_NONE` included) through an index with a canonical checkpoint, rebuilt after a restart; the check runs at the parent's pre-broadcast block and again at the child's verdict-fetch block ([job-api.md](../node/job-api.md#NODE-JOB-0033)).
Change (2026-11-30, controller call; Codex re-review R of branch `node-pool-deps`, rows R-3; status: SPECIFIED): each check reads the whole holder list at the pinned block and indexes every new holder wherever it stands (an older generation's holder appears inside the list); the index keeps every `(ua, version)` per key hash ([job-api.md](../node/job-api.md#NODE-JOB-0033)).
