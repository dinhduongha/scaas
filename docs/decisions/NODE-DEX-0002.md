### NODE-DEX-0002 — Failed matches attributed by evidence; (as built) fee token limited
- old: RS5-13 · status: current · owner: no · date: 2026-10-08 · normative: node/dex-venue.md#NODE-DEX-0002 · superseded-by: —

Change: attribution reads the `orderHash` in token and DEX errors of `mtxSettle`; with no separate relayer fee the fee-token limit applies to the built venue only. Source add: §3 MG-8.2, MG-8.3, §7 CTR-DEX-0006.

Change (controller call 2027-01-01; owner: no, the owner may override; status: SPECIFIED, not built): a settlement that fails for gas with no evidence against an order is no longer the taker's `400` or a `503`: a prefix of its makers settles ([NODE-DEX-0084](NODE-DEX-0084.md)). Evidence against an order is handled as before, first.
