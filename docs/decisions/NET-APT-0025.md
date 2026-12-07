### NET-APT-0025 — chainId line stays optional
- old: RS11-25 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0025 · superseded-by: —

**Rule.** The `chainId:` line stays optional.
**Why.** The digest already binds `chain_id`, so a missing line is no replay risk, and requiring it would refuse standard wallets that omit optional fields.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 704.
