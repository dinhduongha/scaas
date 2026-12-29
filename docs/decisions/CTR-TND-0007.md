### CTR-TND-0007 — Deposit token from the one factory's registered implementation
- old: R186 · status: current · owner: no · date: 2026-10-08 · normative: contracts/tender.md#CTR-TND-0007 · superseded-by: —

**Why.** The deposit token must be a tier kind of the one `OpenFactory` from a registered, non-deprecated implementation, so its transfer semantics are known and one `TokenKind` enum decodes `versionOf`.
**Cost if wrong.** An arbitrary token could block refunds or fake deposits.
**Source.** `history/specs/2026-10-06-tender-sponsorship-shredding.md:107`; `history/specs/2026-10-07-metatx-generic.md` §7 (CTR-TND-0007 row).
Change (2026-11-04, governance T17; owner ruling CTR-GOV-0018): "regulated" means flags 5–9, with `DENYLIST`. Status: documented.
