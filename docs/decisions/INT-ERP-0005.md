### INT-ERP-0005 — Outbox call jobs immutable, operator read-only
- old: CR-PD-1(a/b) · status: current · owner: no · date: 2026-10-07 · normative: integration.md#INT-ERP-0005 · superseded-by: —

**Rule.** Outbox `call` jobs are immutable and operators are read-only.
**Why.** The node had become a blind signer for ERP-built calldata: one operator session, or a stolen one, became an arbitrary transaction from a lane that holds fee income (dev deployments then also gave lanes admin roles; lane keys never hold roles, owner 2026-10-07, NODE-GEN-0001).
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 247.
