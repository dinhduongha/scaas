### CTR-PQZ-0054 — `fndsa512-multi`: one vector file from one generator; negatives name their refusal; the calibration corpus is generated and valid only
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0054 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0054).) `smartcontracts/vectors/fndsa-multi/` is written by one generator with a `--check` mode and read by the crate, `pqz-ffi`, the wasm32 run, the plugin and one forge test. Known answers at N = 1, 8, 9, 64. Each negative is one change to a valid row, names the refusal it must produce and sits beside its control. The calibration corpus (33 valid inputs per `k` = 3 to 9) is generated from a fixed seed and never committed.
**Status.** BUILT on branch `fndsa-multi-build` (`src/bin/fndsa-multi-vectors.rs`, `tests/vectors.rs`, `tests/corpus.rs`).
**Why.** Byte formats change everywhere at once; a negative that fails for another reason proves nothing.
**Cost if wrong.** Readers that disagree on the bytes; a price calibrated on inputs that do not sample the cost.
**Source.** [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §9 item 12. The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
**Change (owner 2026-12-15, the cap of 1,024 signers; status: SPECIFIED, not built; the code holds the figure before).** One more known answer, N = 513 (padded to 1,024); the `BAD_COUNT` row is `count` = 1,025 (was 513); the calibration corpus covers `k` = 3 to 10, 264 inputs (was 231). Normative: [the revision table](../contracts/pq-zero-knowledge.md#fndsa-multi-1024).
