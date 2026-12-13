### CTR-AS-0009 — No regulated power touches reserves, rates or legs
- old: R208 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/asset-suite.md#CTR-AS-0009 · superseded-by: —

**Why.** No regulated power touches reserves, rates or legs, so compliance cannot be used to move backing value.
**Cost if wrong.** Compliance roles over reserves would be custody.
**Source.** `history/specs/2026-10-06-asset-suite-design.md:138`
Change (2026-11-04, governance T17; owner rulings CTR-GOV-0005 with its Change, -12): `collateralValue() ≥ totalSupply()` holds on a non-hybrid; a leg with bit 6 `FORCE` or 21 `MODERATE` is refused at `_addLeg`, not by the wizard; bits 5, 7, 8, 9 on a leg stay allowed and are disclosed. Status: BUILT on branch `governance` (T8 `233b874b`, T9 `20620a1e`).
