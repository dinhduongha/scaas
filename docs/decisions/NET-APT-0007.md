### NET-APT-0007 — Domain = chain_id, Account, asset
- old: RS11-5 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0007 · superseded-by: —

**Rule.** The Aptos domain is the on-chain `chain_id`, the derived contract address and the explicit `asset`.
**Why.** The on-chain `chain_id` cannot be faked, and the derived contract address differs between two deployments even on two networks that share chain id 4.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 658.
