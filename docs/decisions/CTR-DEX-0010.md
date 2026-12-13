### CTR-DEX-0010 — min_nonce capped by family word width
- old: RS5-19 · status: current · owner: no · date: 2026-10-07 · normative: contracts/dex.md#CTR-DEX-0010 · superseded-by: —

**Why.** `min_nonce` is capped by each family's word width so a maker cannot brick its own nonce space by overflow.
**Cost if wrong.** An uncapped value could wrap or exhaust the nonce space.
**Source.** `history/specs/2026-10-03-dex-design.md:448`
