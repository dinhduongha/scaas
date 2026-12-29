### NET-APT-0006 — Lane table prunable after delay
- old: RS11-4 · status: current · owner: no · date: 2026-10-04 · normative: networks/aptos.md#NET-APT-0006 · superseded-by: —

**Rule.** The lane table is a `Table` with `valid_until`, prunable by anyone after the delay.
**Why.** A `Table` has no length counter, so two lanes are two state keys and Block-STM sees no conflict. The ERP reissues terms on the same lane and nonce, so deleting a lane right after the executed op's deadline would let a later-signed, still-valid op pay twice; the 30-day delay covers the lane horizon.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 656.
