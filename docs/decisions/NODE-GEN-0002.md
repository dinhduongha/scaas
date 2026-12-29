### NODE-GEN-0002 — No broadcast without committed journal
- old: SCaaS:N2 · status: current · owner: no · date: 2026-10-07 · normative: node/README.md#NODE-GEN-0002 · superseded-by: —

**Why.** A transaction broadcast without a durable record can be signed twice after a crash.
**Cost if wrong.** Double spends of lane nonces.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) line 881.
