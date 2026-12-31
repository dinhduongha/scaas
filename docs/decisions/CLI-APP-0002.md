### CLI-APP-0002 — React, TanStack Query, hash routes
- old: R151 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0002 · superseded-by: —

**Why.** Server state dominates; hash routing removes SPA-fallback rules from every host and from the node.
**Cost if wrong.** deep links look like `/#/…`.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 105.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). The family SDKs, `clientkeys`, the WASM prover and the workers left with the dApp half.
