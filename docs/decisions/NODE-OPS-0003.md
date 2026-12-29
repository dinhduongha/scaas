### NODE-OPS-0003 — Prometheus metrics, label allowlist
- old: R230 · status: current · owner: no · date: 2026-10-06 · normative: node/ops.md#NODE-OPS-0003 · superseded-by: —

**Why.** A hand-written renderer avoids a dependency; the label allowlist keeps cardinality bounded.
**Source.** [history/specs/2026-10-06-operations-design.md](../history/specs/2026-10-06-operations-design.md) line 61.

Change (2026-12-25; the pool node specs' PQP-0136 and ZAP-0094; status: SPECIFIED in [ops.md](../node/ops.md#pool-ops)): the pool metrics, labelled by chain and token only (jobs by state and waiting reason, claims, work units, journaled pool nonces awaiting settlement, for the PQZ pool verdict requests by outcome class); the alerts on a journaled pool nonce unsettled past the chain's finality time plus `stuck_after_secs`, on a lane not leasing for an unexplained winner and on a job under `POOL_QUORUM_UNFIT`; a pool job's log lines never carry a proof or a signature.
