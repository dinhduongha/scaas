### INT-ODOO-0012 — Late Matched after restore debits Odoo book
- old: RS5-20(odoo-book) · status: current · owner: no · date: 2026-10-07 · normative: integration-odoo-example.md#INT-ODOO-0012 · superseded-by: —

**Rule.** A late `Matched` after a restore debits the Odoo-held book.
**Why.** Without it a trade restored as failed and later settled leaves phantom liquidity in the book.
**Source.** [history/specs/2026-10-03-dex-design.md](../history/specs/2026-10-03-dex-design.md) line 449.
