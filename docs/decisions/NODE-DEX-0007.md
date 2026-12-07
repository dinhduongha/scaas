### NODE-DEX-0007 — Committed balance includes unsettled fills
- old: RS5-16 · status: current · owner: no · date: 2026-10-07 · normative: node/dex-venue.md#NODE-DEX-0007 · superseded-by: —

**Why.** Counting unsettled fills in the committed balance prevents over-commitment of one maker's funds.
**Cost if wrong.** Without it a maker can be matched beyond what it holds.
**Source.** [history/specs/2026-10-03-dex-design.md](../history/specs/2026-10-03-dex-design.md) line 442.
