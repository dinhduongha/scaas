### CTR-ZTH-0007 — Outer FIXED fee uncapped; PERCENT forbidden
- old: RS2-6, UD:§3, UD:§3.2, UD:§3.4 · status: current · owner: yes · date: 2026-10-03 · normative: contracts/zether.md#CTR-ZTH-0007 · superseded-by: —

**Why.** Confidential ops take only an absolute FIXED outer fee; PERCENT would reveal the amount through the fee.
**Cost if wrong.** A percentage fee on a hidden amount is an amount oracle.
**Source.** `history/specs/2026-10-03-zether-design.md:594`, `research/_USER-DECISIONS.md:102`, `research/_USER-DECISIONS.md:124`, `research/_USER-DECISIONS.md:164`
