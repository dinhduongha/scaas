### NODE-STO-0003 — RPC endpoints only in node config
- old: R20, R95 · status: current · owner: yes · date: 2026-10-06 · normative: node/store.md#NODE-STO-0003 · superseded-by: —

**Why.** RPC URLs may embed keys and are dial targets; only the host's config may set them. Config authority is the node store, by the owner's rule (toml bootstraps; admin API mutations persist); the one admin-editable dial target, mesh peer URLs, is admin-only, audited and behind its own SSRF guard.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 727; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 117; [history/specs/2026-10-06-mesh-gossip-amendment.md](../history/specs/2026-10-06-mesh-gossip-amendment.md) line 1019.
