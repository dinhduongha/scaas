### NET-COS-0004 — Cosmos DEX has no Sweep
- old: CR-R3-10 · status: current · owner: no · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0004 · superseded-by: —

**Rule.** The Cosmos DEX has no `Sweep`
**Why.** The DEX never holds balances between transactions, as on EVM ("no owner, no sweep"), so an admin `Sweep` has nothing legitimate to move.
**Cost if wrong.** Tokens sent to the DEX directly are lost, as on EVM.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 708.
