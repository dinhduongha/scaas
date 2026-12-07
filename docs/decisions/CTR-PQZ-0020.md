### CTR-PQZ-0020 — Classical to PQZ migration by burn then fund
- old: R289 · status: current · owner: no · date: 2026-10-07 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0020 · superseded-by: —

**Why.** Migration is `ZetherToken.burn` then `PqzToken.fund`; the amount is public once, which is acceptable because classical Zether holds no production funds.
**Cost if wrong.** No cross-system equality proof in v1.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:382`
