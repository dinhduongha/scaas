### INT-ODOO-0006 — No idempotency addon; natural UNIQUE keys
- old: R7 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0006 · superseded-by: —

**Rule.** No `bamboo_idempotency` dependency; dedup by UNIQUE natural keys.
**Why.** An optional addon must install on its own, and the idempotency addon adds a column to every table in the database.
**Cost if wrong.** It can be added later as a dependency; the natural keys stay correct.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 682.
