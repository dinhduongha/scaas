### CTR-ZTH-0019 — Configurable client BSGS plus device balance cache
- old: RS-NV64-2, ZL:D4, ZL:D5 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0019 · superseded-by: —

**Why.** Client BSGS is configurable and a device balance cache avoids repeated discrete logs.
**Cost if wrong.** A fixed BSGS table either wastes memory or fails on large balances.
**Source.** `history/specs/2026-10-03-zether-design.md:644`, `history/specs/2026-10-05-zether-limits.md:16`, `history/specs/2026-10-05-zether-limits.md:17`
