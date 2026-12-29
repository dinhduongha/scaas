### NET-APT-0001 — Object code deployment, one address
- old: RS11-13(deploy) · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0001 · superseded-by: —

**Rule.** The Aptos package is deployed as one object code deployment: one address for calls and event types.
**Why.** Only code in the package can emit its event types, so the indexer can filter by type and drop a copy of the package deployed at another address.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 20.
