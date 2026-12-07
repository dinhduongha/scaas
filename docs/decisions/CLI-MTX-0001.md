### CLI-MTX-0001 — `scaas-matrix` depends on matrix-sdk and the trait-only crate `pqchat-transport`, never on the SDK or `pqchat-core`
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0001 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0001).) `matrix-sdk =0.19.1` without default features (`e2e-encryption`, `sqlite`, `bundled-sqlite`), rustls with `ring`, and `clients/pqchat-transport` (the transport trait, its error and value types, the conformance test; deps `serde`, `serde_json`, `async-trait`), which `pqchat-core` re-exports; no `scaas-sdk`, `pqchat-core`, `scaas-ua` or `scaas-rpc` in its normal graph (`tests/deps.rs`); deny and audit cover the tree.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED. Named exceptions (spec §3): MPL-2.0 for seven hard dependencies of matrix-sdk; RUSTSEC-2026-0459 (bundled SQLite, fixed in matrix-sdk 0.20, pin moves from 2026-12-09), RUSTSEC-2026-0319 and RUSTSEC-2026-0543 (unmaintained).
**Why.** scaas-app's default build links `scaas-matrix` and no SDK (D32, D34, relayed by the coordinator), and `pqchat-core` pulls no Matrix crate (CLI-PQC-0001); a trait-only crate is the one layout with both properties.
**Cost if wrong.** The SDK in the default app build, or a Matrix crate in `pqchat-core`.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §3; the coordinator's constraint of 2026-11-27.

Change (2026-11-29; status: BUILT on branch `deps-matrix`, 6973464db, merged into `deps-bump`): `matrix-sdk` `=0.19.1` → `=0.20.0` (with its port), `uuid` 1.29.3, the test `reqwest` 0.13. Named exceptions now: the MPL-2.0 list of seven crates, unchanged (`licenses ok` on 0.20.0); RUSTSEC-2026-0543 (chrono, unmaintained) re-dated to review 2027-02-28; RUSTSEC-2026-0459 and RUSTSEC-2026-0319 removed (ARCH-POS-0030's Change of 2026-11-29 on advisory accepts). RUSTSEC-2024-0388 (derivative, unmaintained) stays an allowed `cargo audit` warning, as on 0.19.1. matrix-sdk 0.20.0 needs `serde_json ^1.0.154`, which CLI-UAL-0067's `=1.0.154` still fits.

Change (owner 2026-11-27; owner: yes; status: BUILT on branch `scaas-matrix`): **the MPL-2.0 licence is accepted for exactly seven crates
that matrix-sdk 0.19.1 pulls**, `as_variant`, `eyeball`, `eyeball-im`, `imbl`, `imbl-sized-chunks`, `readlock` and `readlock-tokio`, used
unmodified from crates.io. MPL-2.0 stays off the general licence allow list: `clients/scaas-matrix/deny.toml` names each crate, and any
other MPL crate fails the check until it is named. A modified MPL-2.0 file would have its changes published under MPL-2.0 (the licence's
file-level terms). Source: owner ruling 2026-11-27, relayed by the controller.
