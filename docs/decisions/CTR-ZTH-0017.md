### CTR-ZTH-0017 — zetherRollOverSigned requires a new credit
- old: RS2-19 · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0017 · superseded-by: —

**Why.** `zetherRollOverSigned` requires a new credit, so it cannot be replayed to no effect.
**Cost if wrong.** Replays would burn the owner's relayer fees.
**Source.** `history/specs/2026-10-03-zether-design.md:614`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-3.
Change (2026-11-02, typed-signing CD; controller call; status: documented; built in typed-signing C3; the `main` merge commit is added when it lands): the new-credit rule is unchanged; the signed message is the typed `ZetherRollOver` (CTR-ZTH-0016); `mtxSetRollOverMode` is `ZetherSetRollOverMode`, the same way (`test_typedOpsVectors_ZetherRollOver`, `_ZetherSetRollOverMode`).
