### INT-ERP-0003 — Contract wallets: ERP defers to node simulation
- old: R27 · status: current · owner: no · date: 2026-10-03 · normative: integration.md#INT-ERP-0003 · superseded-by: —

**Rule.** Contract wallets: the ERP defers to node simulation.
**Why.** A contract wallet's ERC-1271 signature cannot be checked by recovering a key, so the ERP stores it unverified and the node's simulation is the arbiter.
**Source.** [history/specs/2026-10-03-blockchain-payments-addendum-wallets.md](../history/specs/2026-10-03-blockchain-payments-addendum-wallets.md) line 200.; [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 706
