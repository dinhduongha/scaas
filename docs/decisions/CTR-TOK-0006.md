### CTR-TOK-0006 — Fixed or timelocked adjustable rate at creation
- old: R135 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0006 · superseded-by: —

**Why.** The issuer chooses at creation between a fixed rate and a timelocked adjustable one; holders see the choice before they wrap.
**Cost if wrong.** A silently adjustable rate is an admin key over holders' value.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:98`
Change (2026-11-04, governance T17; owner ruling CTR-GOV-0012): `collateralValue() ≥ totalSupply()` after a rate change holds except on a hybrid (CTR-TOK-0005). Status: BUILT on branch `governance` (T9 `20620a1e`).
