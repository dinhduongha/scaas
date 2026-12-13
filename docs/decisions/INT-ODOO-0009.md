### INT-ODOO-0009 — Portal pay button calls model facade
- old: R14 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0009 · superseded-by: —

**Rule.** The portal pay button is plain JS calling the model facade
**Why.** All logic lives in model methods, and the standard payment form would need its own payment-form JavaScript.
**Cost if wrong.** Website checkout has no chain button yet.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 712.
