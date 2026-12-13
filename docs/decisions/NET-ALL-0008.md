### NET-ALL-0008 — Payer signs every amount deciding delivery
- old: net-aptos:L3, net-solana:L3 · status: current · owner: no · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0008 · superseded-by: —

**Rule.** Every amount chosen by the relayer that decides whether value arrives must be inside the payer's signature.
**Why.** The GRAM review found a relayer-chosen `forwardTon` amount that decided whether a signed payment arrived; any such amount outside the signature hands that decision to the relayer.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 39; [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 43.
