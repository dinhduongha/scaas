### CTR-ZTH-0026 — MAX_TOTAL_SHIELDED stays 2^54
- old: ZL:D3 · status: current · owner: yes · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0026 · superseded-by: —

**Why.** `MAX_TOTAL_SHIELDED` stays 2^54: it is the BSGS decryption bound, not a per-transfer maximum.
**Cost if wrong.** Raising it makes client decryption impractical.
**Source.** `history/specs/2026-10-05-zether-limits.md:15`
