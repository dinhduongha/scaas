### CLI-UAL-0025 — No test feature in a production artifact (library duty 6): feature bit, binding load refusal, `check_test_features.py`
- old: — · status: current · owner: no · date: 2026-11-07 · normative: clients/ua-libraries.md#CLI-UAL-0025 · superseded-by: —

**Why.** Cargo unifies features: any dependency that enables `scaas-ua/vectors` restores the raw commands in a release build (Codex C1, C7).
**Cost if wrong.** A new artifact must join the check's `ARTIFACTS` list; it has a positive control per row.
**Status.** BUILT: T15c2 `945e91d7` and one commit per binding, T15l `cdef088c` (`scaas-ct` guarded; `scaas-node`, `pqz-core/ffi/wasm` artifacts), T15m `6c6e81d0` (`ua-rs` itself), CI job `test-features`.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.8.
