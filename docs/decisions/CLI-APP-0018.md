### CLI-APP-0018 — Contract-held roles receive calldata
- old: R169 · status: open · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0018 · superseded-by: —

**Rule.** Contract-held roles get calldata, not transactions.
**Why.** `rateAdmin` must be a contract, so an EIP-681 link sent from an EOA would revert.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 123.

**Change 2026-12-30** (owner 2026-12-30: the end-user dApp moves to scaas-app, this repository keeps the node console). Open: scaas-app has the SDK's review and signature in place of the Safe JSON export, which serves no contract holder. Nothing is decided; the list is in [app.md](../clients/app.md#open).
