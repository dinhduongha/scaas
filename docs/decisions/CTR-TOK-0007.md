### CTR-TOK-0007 — Multi-underlying any-of with disable-only guardian
- old: R136 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/token-wrappers.md#CTR-TOK-0007 · superseded-by: —

**Why.** Multi-underlying is any-of with a disable-only guardian: holders can always exit through any enabled leg and nobody can add a leg. Rejected: a weighted basket that mints from a group of tokens at fixed proportions — it needs price oracles and rebalancing, which the immutable design forbids.
**Cost if wrong.** A basket would introduce oracle and rebalancing risk into every wrap and unwrap.
**Source.** `history/specs/2026-10-06-token-wrappers-v2.md:108`
