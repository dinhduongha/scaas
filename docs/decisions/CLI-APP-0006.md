### CLI-APP-0006 — App signer set and key paths
- old: R155 · status: open · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0006 · superseded-by: —

**Why.** One wallet-glue implementation; one key, one purpose.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 109.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). Open: scaas-app signs through the SDK with the user profile's keys only, so the dApp's signer list, its extension wallets among them, is not carried over. Nothing is decided; the list is in [app.md](../clients/app.md#open).
