### CTR-ZTH-0023 — Outer fee recipient equal to token reverts
- old: RS2-24 · status: current · owner: no · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0023 · superseded-by: —

**Why.** An outer fee recipient equal to the token reverts, and the base refuses every transfer to the token's own address, so fees cannot be locked in the token.
**Cost if wrong.** Fees sent to the token are stuck forever.
**Source.** `history/specs/2026-10-03-zether-design.md:675`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-1.
