### CTR-PQZ-0047 — `fndsa512-multi`: the proof format and its size bound
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0047 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0047).) The proof is Aerie's per-record frame with the magic of CTR-PQZ-0046, wire version 1 and the degree byte 9. Refused: the common-salt frame, the degree byte 10, upstream's magics, a record count other than the statement's, trailing bytes. `len(proof) ≤ 27 + 40·N + MAX_BODY`, `MAX_BODY = 68,438`, derived from the wire grammar by a committed test.
**Status.** BUILT on branch `fndsa-multi-build` (`pqz-core/fndsa-multi/src/lib.rs`, `tests/max_body.rs`, `tests/verify.rs`). UNAUDITED.
**Why.** A precompile needs a length bound it can check before any work; the body holds a variable-length section, so the bound comes from the grammar, not from samples.
**Cost if wrong.** A valid proof refused as too long, or memory not bounded by the input limit.
**Source.** [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) (controller calls 4 and 6 of its §9); the build's Task 6 (the estimate 65,536 replaced). The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
**Change (owner 2026-12-15, the cap of 1,024 signers; status: SPECIFIED, not built; the code holds the figure before).** `k` is 3 to 10 (was 3 to 9) and `MAX_BODY` is 68,604 B (was 68,438 B), one figure for every `k`, derived the same way; the largest is at `k` = 10. The frame does not change. Normative: [the revision table](../contracts/pq-zero-knowledge.md#fndsa-multi-1024).
