### CTR-ZTH-0016 — zetherRollOverSigned accepts pendingSeq at least expected
- old: RS2-17 · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0016 · superseded-by: —

**Why.** `zetherRollOverSigned` (CTR-ZTH-0045; built: `rollOverSigned`) accepts `pendingSeq` at least the expected value, so a free public rollover in between does not invalidate a signed one.
**Cost if wrong.** An equality check lets anyone grief signed rollovers.
**Source.** `history/specs/2026-10-03-zether-design.md:612`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-3.
Change (2026-11-02, typed-signing CD; controller call, owner may override, TS-D19; status: documented; built in typed-signing C3; the `main` merge commit is added when it lands): `mtxRollOverSigned` is signed as the typed `ZetherRollOver(bytes32 ua,uint64 accSeq,uint64 expectedPendingSeq,uint64 validUntilBlock)` under the token's own domain (was a hand-hashed `ZETHER_ROLLOVER_V1` over chain, token and UA); `ownerSig` is a `UASig`. The `>=` rule is unchanged.
