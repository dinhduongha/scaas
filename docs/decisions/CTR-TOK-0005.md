### CTR-TOK-0005 — Internal reserve accounting and solvency invariant
- old: R134 · status: current · owner: no · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0005 · superseded-by: —

**Why.** Internal reserve accounting ignores donations and forced sends, so the solvency invariant is checkable from the contract's own state.
**Cost if wrong.** Balance-based accounting lets an attacker skew rates with a donation.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:91`
Change (2026-11-04, governance T17; owner ruling CTR-GOV-0012): on a hybrid, a wrapped token with `maxSupply ≠ 0`, the solvency invariant is not claimed: `totalSupply() ≤ maxSupply` holds instead, `balanceOf_i ≥ reserve_i` stays, a mint adds no reserve, and `executeRate` runs every check but the supply comparison. Status: BUILT on branch `governance` (T9 `20620a1e`).
