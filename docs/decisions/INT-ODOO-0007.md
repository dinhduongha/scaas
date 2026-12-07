### INT-ODOO-0007 — Odoo addon split, no account addon
- old: R8, UD:§1:independent-addon · status: current · owner: yes · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0007 · superseded-by: —

**Rule.** The blockchain addons never depend on the DMS core; no accounting addon of their own.
**Why.** Owner ruling, repeated twice: the blockchain addons stay fully independent of the sales core; the standard `account_payment` already reconciles when a transaction is done, so a separate accounting addon has no user yet.
**Cost if wrong.** An accounting addon is added when FX or batch reconciliation is needed.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 685; [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) line 44.
