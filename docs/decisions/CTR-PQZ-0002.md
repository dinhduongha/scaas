### CTR-PQZ-0002 — Additive-only MLWE with BFV-style encoding
- old: R271 · status: current · owner: no · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0002 · superseded-by: —

**Why.** Additive-only MLWE with BFV-style encoding gives exactly Enc/Add/Dec with a provable decryption relation; full FHE stacks bring relinearization keys and failure probabilities.
**Cost if wrong.** A failure-prone scheme gives an attacker a key-recovery oracle.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:225`
