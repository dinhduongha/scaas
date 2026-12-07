### CTR-ZTH-0028 — Tiered Zether fees leak the amount
- old: UD:§3.3 · status: open · owner: yes · date: 2026-08-30 · normative: contracts/zether.md#CTR-ZTH-0028 · superseded-by: —

**Why.** Open owner decision: a tiered Zether fee leaks the amount band; only flat fees are safe today.
**Cost if wrong.** A tiered fee turns the fee into an amount oracle.
**Source.** `research/_USER-DECISIONS.md:149`
