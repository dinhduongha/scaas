### CTR-ZTH-0029 — Independent open-source disclosure verifier CLI
- old: UD:§12.7.5 · status: current · owner: yes · date: 2026-08-30 · normative: contracts/zether.md#CTR-ZTH-0029 · superseded-by: —

**Why.** An independent open-source disclosure verifier lets any counterparty check a disclosure without trusting SCaaS. It reads from an archive node or a signed chain export, takes `(entryRef, v, s)` and prints PASS or FAIL with every intermediate value; it is deterministic, so two examiners get the same result.
**Cost if wrong.** Disclosure checked only by SCaaS tools is trust in SCaaS.
**Source.** `research/_USER-DECISIONS.md:676`
