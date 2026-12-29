### NET-ALL-0010 — Crash-safe lanes never equivocate
- old: net-aptos:L5, net-solana:L5 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0010 · superseded-by: —

**Rule.** Lanes are crash-safe: no equivocation, no sequence used twice.
**Why.** The Sui review found that a restart could sign a second transaction on the same gas-coin version (equivocation); every family must show that a crash never yields two different transactions for one lane sequence.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 41; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 45.
