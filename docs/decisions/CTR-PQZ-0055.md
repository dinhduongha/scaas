### CTR-PQZ-0055 — `fndsa512-multi`: the gate step, the sets, fuzzing and the review
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0055 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0055).) A step `fndsa-multi` in `pqz-core/gate.sh` in five resumable parts (locks, tests, back-ends, the entropy grid, wasm32), set-independent, with no mutant in it. The four sets apply to L1 only through the per-set `pqz-ffi` library. The full gate runs once on the final core tree as a post-check. One fuzz target through the crate's `verify`. A review round per layer with a cryptography area on CTR-PQZ-0046, then Codex.
**Status.** BUILT on branch `fndsa-multi-build` (the step, CI's `pqz` and `fndsa-multi-arm64` jobs, the fuzz target; the review of 2026-12-14 left no P0 to P2). PENDING: the full gate on the final core tree, the arm64 job, one longer fuzz run. The calibration is done (Task 17, 2026-12-15; Task 23, the eight rows, 2026-12-16).
**Why.** A green gate is not evidence of soundness; the gate must run on the tree that merges.
**Cost if wrong.** A red step found after the merge.
**Source.** [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md); [ARCH-POS-0026](ARCH-POS-0026.md), [ARCH-POS-0032](ARCH-POS-0032.md), [ARCH-POS-0043](ARCH-POS-0043.md). The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
