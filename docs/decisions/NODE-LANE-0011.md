### NODE-LANE-0011 — A batch is several jobs journaled together
- old: R321 · status: current · owner: no · date: 2026-10-08 · normative: node/submit-lanes.md#NODE-LANE-0011 · superseded-by: —

**Why.** A batch lands several jobs in one transaction; journaling them together keeps them atomic in the store.
**Cost if wrong.** Planned.
**Source.** [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 138.
Change (2026-10-08): `mtxBatchTransfer` batches `transfer` jobs and `mtxBatch` `call` jobs, never mixed. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G5, §3 GC-8.
