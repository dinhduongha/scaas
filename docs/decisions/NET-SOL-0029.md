### NET-SOL-0029 — One pair per instruction; sweep rules
- old: RS12-12a · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0029 · superseded-by: —

**Rule.** One pair per `settle` instruction; a batch is several instructions in one transaction; `sweep` is permissionless.
**Why.** One pair per instruction keeps every account a typed Anchor account instead of hand-checked `remaining_accounts`, and several instructions in one transaction still settle atomically.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 887.
