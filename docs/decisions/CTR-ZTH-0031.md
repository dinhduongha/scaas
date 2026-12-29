### CTR-ZTH-0031 — Fallback: accept stale accSeq for credits only
- old: UD:§25:fallback · status: open · owner: yes · date: 2026-09-03 · normative: contracts/zether.md#CTR-ZTH-0031 · superseded-by: —

**Why.** Open owner contingency: if rollover griefing spreads, accept a stale `accSeq` for credits only (a credit only raises the balance, so the range statement does not weaken); that is a protocol change and needs the cryptography review. The immediate escape hatch for one account is `setRollOverMode(OWNER_ONLY)`, one transaction; epochs are not the fallback.
**Cost if wrong.** Without a fallback a griefer could keep a busy account from spending.
**Source.** `research/_USER-DECISIONS.md:2688`
