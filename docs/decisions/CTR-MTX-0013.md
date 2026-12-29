### CTR-MTX-0013 — Public fee modes NONE, PERCENT, FIXED; 1 % cap on amount bases
- old: UD:§3.1, UD:§11:fee-denominator · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0013 · superseded-by: —

**Why.** Three fee modes cover the business cases with a 1 % cap (10 000 ppm of a 1e6 denominator) on transfer, payment and `AMOUNT` selectors; the owner narrowed the cap so that calls moving no amount pay an absolute, uncapped `FIXED` fee (CTR-MTX-0020).
**Cost if wrong.** More modes multiply audit cases; an uncapped percentage would let a signer be overcharged by a misreading; a cap on a zero basis would make wrap and cancel fee-less forever.
**Source.** `research/_USER-DECISIONS.md:107`, `research/_USER-DECISIONS.md:450`; `history/specs/2026-10-07-metatx-generic.md` §3 MG-5, §10 OQ4.
Change (2026-10-08): fees exist only where `_chargeFee` is overridden (every token); any other SCaaS contract accepts `NONE` only and the sponsor pays native gas (owner G2). Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G2, §3 GC-2.
