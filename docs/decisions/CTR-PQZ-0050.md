### CTR-PQZ-0050 — `fndsa512-multi`: one crate, `verify` always and `prove` behind a feature, native and wasm32
- old: — · status: current · owner: no · date: 2026-12-13 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0050 · superseded-by: —

**Rule.** (Summary; normative [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#CTR-PQZ-0050).) `pqz-core/fndsa-multi` over the vendored Aerie. `prove` takes the message, the ordered keys and one 666-byte round-3 signature per key; it checks every signature first as `FnDsa.sol` does and refuses with the index of the first bad one; it never returns a proof that `verify` has not accepted. It builds for `wasm32-unknown-unknown` with the same accept and refuse results as native on every vector; no clock read is reached there.
**Status.** BUILT on branch `fndsa-multi-build` (`src/prove.rs`, `tests/prove.rs`, `wasm32/`, `backends.sh`). UNAUDITED. No node, SDK or app integration.
**Why.** Wallets prove in wasm32; a prover that emits a proof the verifier refuses costs its user a failed transaction.
**Cost if wrong.** A proof made in one target and refused in another.
**Source.** [spec](../superpowers/specs/2026-12-13-fndsa-multi-l01.md); owner 2026-12-13 (the 32-bit constant stays a local patch, its §10 item 5). The rule is the spec's (Fable); the owner's rulings it follows are named here and carry `owner: yes` in their own entries.
