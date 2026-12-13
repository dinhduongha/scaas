### CTR-PQZ-0005 — Every debit re-encrypts the remaining balance
- old: R274 · status: current · owner: no · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0005 · superseded-by: —

**Why.** Every debit re-encrypts the remaining balance fresh, resetting noise and digit growth.
**Cost if wrong.** Homomorphic subtraction would accumulate noise until decryption fails.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:250`
