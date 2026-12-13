### NODE-RUN-0002 — Restore is fixed and starts paused
- old: R240 · status: current · owner: no · date: 2026-10-06 · normative: node/runbooks.md#NODE-RUN-0002 · superseded-by: —

**Why.** A restored store holds jobs cancelled after the backup; starting paused gives clients time to cancel them.
**Cost if wrong.** One manual resume per chain.
**Source.** [history/specs/2026-10-06-operations-design.md](../history/specs/2026-10-06-operations-design.md) line 137.
