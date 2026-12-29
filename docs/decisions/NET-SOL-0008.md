### NET-SOL-0008 — Lane PDA prunable, rent to rent_payer
- old: RS12-6 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0008 · superseded-by: —

**Rule.** A lane is a PDA per (account, lane), prunable by anyone after `valid_until + PRUNE_DELAY_S`, with the rent returned to the stored `rent_payer`.
**Why.** One PDA per lane means no account is shared between two operations. The ERP reissues terms on the same lane and nonce within a 30-day horizon, so the delay ensures every other signed op of that request has expired before the PDA closes; rent goes to the stored payer so a caller cannot take it.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 704.
