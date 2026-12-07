### INT-ODOO-0005 — Payment addon depends on account_payment
- old: R28 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0005 · superseded-by: —

**Rule.** `dms_blockchain_payment` depends on `account_payment`
**Why.** Auto-pay reads invoices and leaves reconciliation to `account_payment`.
**Cost if wrong.** The chain payment provider cannot be installed on a database without accounting.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 202.
