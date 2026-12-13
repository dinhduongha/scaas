### NET-APT-0020 — Aptos package immutable at deploy
- old: RS11-20 · status: current · owner: yes · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0020 · superseded-by: —

**Rule.** The Aptos package is immutable from deploy.
**Why.** Owner decision: the node's safety arguments assume fixed code, and an upgrade key can rewrite every account's rules; old Accounts stay spendable through the old package.
**Cost if wrong.** Every fix is a new deployment at a new address plus migration (owner accepted).
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 688.; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 154
