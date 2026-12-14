### CTR-PQZ-0051 — `fndsa512-multi`: the `pqz-ffi` export is deterministic, bounded and set-independent
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0051 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0051).) One exported call behind the cargo feature `fndsa-multi`, with the status codes of `pqz_precompile`. One thread; the verdict does not depend on the SIMD back-end; no floating point on the path (Akita's min-entropy check is in exact integers); the clock never reaches the verdict. The input limit `FNDSA_MULTI_MAX_INPUT` (548,244 B) is exported by the library. The Akita setup is kept per `k`; the wrapper bound to the live count is built on every call. Upstream's AVX-512 selection is kept and not tested: an accepted risk.
**Status.** BUILT on branch `fndsa-multi-build` (`pqz-core/ffi/src/multi.rs`, `tests/fndsa_multi.rs`). UNAUDITED. Shown: x86-64 scalar and AVX2, wasm32 with and without `simd128`. The NEON row waits for CI's job `fndsa-multi-arm64`.
**Why.** Every validator must reach the same word on the same input.
**Cost if wrong.** A chain split between validators on different CPUs, or a node fault read as a verdict.
**Source.** [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md) §9 item 10, §10 items 6, 9 and 10 (owner 2026-12-14: exact integers, NEON on CI, AVX-512 not tested). The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
