### NET-SOL-0014 — DEX settle checks both signatures
- old: RS12-12 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0014 · superseded-by: —

**Rule.** Solana `settle` verifies both signatures in the same transaction, with one `Fill` PDA per order and a fee vault per market; cancelling creates or closes the `Fill`.
**Why.** Once 4,096-byte v1 transactions reached mainnet, verifying both signatures inline replaced posting orders on chain first and gave one check path close to EVM; a cancel also creates the `Fill`, so an order that never matched can never settle later.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 712.
