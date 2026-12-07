### NET-SUI-0009 — One shared Market per pair
- old: RS7-8 · status: current · owner: no · date: 2026-10-03 · normative: networks/sui.md#NET-SUI-0009 · superseded-by: —

**Rule.** One shared `Market` per pair.
**Why.** Sui limits transactions per shared object per commit, so one object per pair keeps the settles, cancels and `min_nonce` updates of one market from throttling every other market.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 279.
