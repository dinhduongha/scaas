### INT-ERP-0004 — MandateWallet deployed outside the ERP
- old: R29 · status: current · owner: no · date: 2026-10-03 · normative: integration.md#INT-ERP-0004 · superseded-by: —

**Rule.** A `MandateWallet` is deployed outside the ERP
**Why.** The ERP makes no RPC calls and holds no deploy key (NODE-STO-0003), and a CREATE2 factory would force it to compute the initcode hash.
**Cost if wrong.** Onboarding a delegated wallet needs one operational step.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 204.
