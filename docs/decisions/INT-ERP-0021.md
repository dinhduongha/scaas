### INT-ERP-0021 — ERP Sui verify follows lesson L9
- old: R260 · status: current · owner: no · date: 2026-10-06 · normative: integration.md#INT-ERP-0021 · superseded-by: —

**Rule.** ERP verifiers are three-valued and verify only with a key provably bound to the payer
**Why.** The ERP rejected Sui payments the chain accepts (test cases `a2_pay_sui`, `a3_pay_sui`); settlement is driven only by chain events, so `None` can never mark anything paid.
**Cost if wrong.** A valid signature from a non-member key queues one dead job per request, which needs portal access to the order.
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 188.
