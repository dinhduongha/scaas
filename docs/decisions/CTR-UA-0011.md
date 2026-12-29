### CTR-UA-0011 — keyHash per curve group, not per kind
- old: R299 · status: current · owner: no · date: 2026-10-07 · normative: contracts/accounts.md#CTR-UA-0011 · superseded-by: —

**Why.** `keyHash` per curve group makes all kinds over one group share a namespace, so the same key cannot register under two kinds.
**Cost if wrong.** A per-kind keyHash allows the same key under two kinds.
**Source.** `history/specs/2026-10-06-universal-account-design.md:173`
