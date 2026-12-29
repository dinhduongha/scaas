### CLI-PQC-0011 — The crate reproduces clientkeys' PqChat rows: the bytes that cross the SDK boundary in its tests, the secrets between in `ua-rs`'s
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqchat-core.md#CLI-PQC-0011 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0011).) `pqchat-core`'s tests read `records.json`, `topics.json`, `keys.json` and `messages.json` and check every output that leaves the SDK through its test-only vectors build; `ss`, `kek`, `ck_i`, `mk_i`, `n_i`, `k_env` are checked in `ua-rs`; every unbound field non-zero in some row; call-key rows wait for the call tasks.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Byte formats change everywhere at once; an app core that never sees a key cannot check a key's row.
**Cost if wrong.** A client that drifts from the contract's and the other clients' bytes.
**Source.** AGENTS.md (clients and vectors); controller call 2026-11-17 for the split; [spec](../superpowers/specs/2026-11-17-pqchat-core.md) §10.

Change (2026-11-17, Fable's review of `3a5ece097` applied, with the coordinator's calls; status: SPECIFIED): new: padding and canonical JSON rows checked in `ua-rs`; clientkeys writes new rows first (UTF-16 against UTF-8 key order, a control character, `2^53 − 1`, `unpad` refusals, a chain read at counter 5,000); the vectors build's release guard named (K15, K30).
