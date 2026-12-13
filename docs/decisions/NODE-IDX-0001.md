### NODE-IDX-0001 — Finality quorum over normalized event sets
- old: CR-PD-2, CR-R3-2 · status: current · owner: no · date: 2026-10-07 · normative: node/indexer-feeds.md#NODE-IDX-0001 · superseded-by: —

**Why.** Comparing one block hash cannot detect a provider that drops or invents logs; comparing the normalized event set can.
**Cost if wrong.** A lying RPC books fake payments.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 878; [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 275; [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 646.
