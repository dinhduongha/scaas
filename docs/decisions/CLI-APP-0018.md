### CLI-APP-0018 — Contract-held roles receive calldata
- old: R169 · status: current · owner: no · date: 2026-10-06 · normative: clients/app.md#CLI-APP-0018 · superseded-by: —

**Rule.** Contract-held roles get calldata, not transactions.
**Why.** `rateAdmin` must be a contract, so an EIP-681 link sent from an EOA would revert.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 123.
