### CTR-ZTH-0026 — MAX_TOTAL_SHIELDED stays 2^54
- old: ZL:D3 · status: current · owner: yes · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0026 · superseded-by: —

**Why.** `MAX_TOTAL_SHIELDED` stays 2^54: it is the BSGS decryption bound, not a per-transfer maximum.
**Cost if wrong.** Raising it makes client decryption impractical.
**Source.** `history/specs/2026-10-05-zether-limits.md:15`
Change (2026-11-30, the Zether anonymity design, [ZAP-0014](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0014); status: BUILT on branch `zether-pool-l2`, the pool's L2 plan Tasks 18 and 27, UNAUDITED): the pool's sink `H_pool` is never debited and never proves, so "every balance ≤ `totalShielded`" excepts it; the ledger invariant `balanceOf(SHIELD_POOL) == totalShielded·shieldScale` is tested over every pool entry. Source: the Zether anonymity design's overview §2 ([spec](../superpowers/specs/2026-11-30-zether-anonymity.md)) and its L2 plan (`superpowers/plans/2026-12-05-zether-anonymity-l2.md`).
