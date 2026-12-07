### INT-ODOO-0010 — Portal pays confirmed orders only
- old: R19 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0010 · superseded-by: —

**Rule.** The portal pays confirmed orders only
**Why.** When a transaction completes, the sale post-processing confirms a draft or sent quotation by itself, which would skip the sales approval and the credit check.
**Cost if wrong.** Buyers cannot prepay a quotation until a separate approval flow exists.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 723.
