### INT-ODOO-0011 — One receiving-company seam; platform company
- old: R57 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0011 · superseded-by: —

**Rule.** One receiving-company seam and one "platform company".
**Why.** Provider, receiving-wallet and staff-note lookups each resolved the receiving company on their own; one method gives a future tier one place to change, and a test turns red if the resolved company stops matching the order's. "Host" already meant the record with no company in the territory model, so it was renamed.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 530.
