### NODE-GEN-0006 — Never dead because landed elsewhere
- old: SCaaS:N6 · status: current · owner: no · date: 2026-10-07 · normative: node/README.md#NODE-GEN-0006 · superseded-by: —

**Why.** An intent that landed through another relayer succeeded; reporting it dead would make clients re-ask the subject.
**Source.** [history/SCaaS-2026-10-07.md](../history/SCaaS-2026-10-07.md) line 885.
Change (2026-11-30, controller call; pool spec PQP-0095 row D-N6, Codex R7-6; status: SPECIFIED): a waiting pool step 2 whose credit another completion consumed is `consumed` by its record, never `dead` for it; `dead` only by this rule's supersession and expiry ([NODE-JOB-0031](../node/job-api.md#NODE-JOB-0031)).
