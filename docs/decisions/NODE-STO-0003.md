### NODE-STO-0003 — RPC endpoints only in node config
- old: R20, R95 · status: current · owner: yes · date: 2026-10-06 · normative: node/store.md#NODE-STO-0003 · superseded-by: —

**Why.** RPC URLs may embed keys and are dial targets; only the host's config may set them. Config authority is the node store, by the owner's rule (toml bootstraps; admin API mutations persist); the one admin-editable dial target, mesh peer URLs, is admin-only, audited and behind its own SSRF guard.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 727; [history/specs/2026-10-06-node-independence-design.md](../history/specs/2026-10-06-node-independence-design.md) line 117; [history/specs/2026-10-06-mesh-gossip-amendment.md](../history/specs/2026-10-06-mesh-gossip-amendment.md) line 1019.

Change (2026-12-25; the pool node specs' PQP-0135 and ZAP-0093; status: SPECIFIED in [store.md](../node/store.md#pool-settings)): three pool settings join the store's configuration, hot: `pool_max_valid_for_secs` (the chain's row, default 2,592,000), `pool_release_margin_blocks` (the chain's row, no default, a chain serving a PQZ pool token without it is refused at start) and `pool_work_per_minute` (the namespace's row, `~gateway`'s included, default 6). Their edit through the admin API waits for the admin API (owner 2026-12-25).
