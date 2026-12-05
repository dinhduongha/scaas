> **Superseded** (2026-12-02, core L0 review M5): this paragraph of [CTR-PQZ-18](../contracts/pq-zero-knowledge.md#CTR-PQZ-18)
> described a PQ prover inside `zether-prover` (feature `pq`) and a `pqz-cli` that were never built; the owner's no-oracle
> ruling [ARCH-POS-13](../decisions.md#ARCH-POS-13) (2026-11-06) removed the API shape it gives (`decrypt`,
> `rebuild_state` from logs, `balance` "decrypt from RPC logs"). The PQ prover that exists is `pqz-ffi`'s feature `prove`,
> `pqz-core/ffi/wallet-wasm/` and `ua-rs`; the current text is CTR-PQZ-18. Kept as history; not current.

# CTR-PQZ-18: the `zether-prover` (feature `pq`) paragraph as it stood until 2026-12-02

**`zether-prover` (feature `pq`).** New modules behind `--features pq` (native first; the `wasm32-unknown-unknown` build
gains `pq` next): `pq/keys.rs` (derivation), `pq/mlwe.rs` (thin Rust over the `pqz-core` C ABI via `cc` build; plus a
pure-Rust reference `Enc/Add/Dec` used only in tests to cross-check the C), `pq/statement.rs`, `pq/api.rs`
(`prove_transfer`, `prove_burn`, `prove_refresh`, `prove_register`, `prove_disclosure`, `decrypt`, `rebuild_state` from
logs), `pq/vectors.rs`. CLI `pqz-cli`: `keygen`, `register`, `balance` (decrypt from RPC logs, checks hashes), `transfer`,
`burn`, `refresh`, `rollover`, `disclose`, `vectors`; every op takes `--envelope none|v1|v3` (default `v3`): the CLI fixes
the envelope fields, reads `envelopeBinding`/`uaEnvelopeBinding` from the token as a cross-check, proves, and emits the
`metatx`/`ua_metatx` job body; the envelope signature itself comes from clientkeys or the org signer, never from
`pqz-cli`. Keys only from stdin pipes, as `zether-read-balance` (no terminal input, never leaves the machine).
`zether-read-balance` and BSGS stay for classical tokens; PQZ never uses them ([CTR-PQZ-16](../contracts/pq-zero-knowledge.md#CTR-PQZ-16)).
