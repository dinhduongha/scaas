### NET-ALL-0011 — Multi-key accounts survive origin change
- old: net-aptos:L6, net-solana:L6 · status: current · owner: no · date: 2026-10-04 · normative: networks/README.md#NET-ALL-0011 · superseded-by: —

**Rule.** Multi-key accounts with origins and a guardian survive an origin change.
**Why.** The Sui review found a one-key account that was bricked when the portal origin changed; several keys, an origin list and a guardian with a delay let the owner add the new origin or recover instead.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 42; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 46.
