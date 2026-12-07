### CTR-PQZ-0016 — Direct decryption without BSGS
- old: R285 · status: current · owner: no · date: 2026-10-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0016 · superseded-by: —

**Why.** Decryption is rounding of 16 coefficients: exact and microseconds, no BSGS.
**Cost if wrong.** None found; a balance cache stays a UX convenience.
**Source.** `history/specs/2026-10-06-pq-zether-design.md:361`
Change (2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; text only): `Dec` rounds ties up, `M_i = ⌊(2·w_i + Δ)/(2Δ)⌋`, as both cores (Codex A-14).
