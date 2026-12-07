<a id="CLI-PQC-0020"></a>
### CLI-PQC-0020 — `scaas-matrix`: one Matrix client crate in this repository, one client per open user profile
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-PQC-0020.md#CLI-PQC-0020 · superseded-by: —

**Rule.** scaas-app's planned `app-matrix` (not built) moves into this repository as its own crate `clients/scaas-matrix`
(working name). It runs the matrix-rust-sdk client: login, sync, Matrix end-to-end encryption and device verification, and the
privacy defaults of [CLI-PQC-0019](CLI-PQC-0019.md) (G2 to G4). It implements `pqchat-core`'s transport trait (`MatrixTransport`,
`src/matrix.rs`) and passes its conformance test (`tests/matrix_conformance.rs`). `pqchat-core` still pulls no Matrix crate
into its normal dependency graph (`tests/deps.rs` stands); it uses `scaas-matrix` in its e2e only. `scaas-matrix` is not part of
`scaas-sdk`, which names no chat ([CLI-SDK-0014](../clients/scaas-sdk.md#CLI-SDK-0014)). scaas-app's four front-ends, `scaas-tui` and
`pqchat-core`'s e2e all use it, so this repository never depends on scaas-app. CI builds it only where it is needed; cargo-deny,
cargo audit and the licence allow-list cover its dependency tree.
**Each user profile has its own Matrix:** its own Matrix login or logins, session, store, crypto keys and device id, sealed in
that profile (the store key [CLI-UPR-0029](CLI-UPR-0029.md)); nothing Matrix-side is shared between profiles. There is one
`scaas-matrix` client per open profile, not per app, and a profile switch closes the current profile's client before the other
opens ([CLI-UPR-0007](../clients/scaas-sdk.md#CLI-UPR-0007)).
**Status.** PLANNED, nothing built; it replaces scaas-app's `app-matrix` (its contract §11, plan M1 to M7) as the Matrix client
those apps link.
**Why.** The TUI and `pqchat-core`'s e2e need a real Matrix client inside this repository without depending on scaas-app; one
crate keeps one Matrix stack for every front-end. A profile's Matrix identity is part of that profile's local identity, as its
seeds are (CLI-UPR-0003, CLI-UPR-0004).
**Cost if wrong.** Two Matrix stacks that drift, or a dependency into the app repository; one profile's Matrix account or keys
reachable from another profile.
**Source.** Owner rulings 2026-11-27: G6 replaced: `app-matrix` moves into this repository as its own crate `clients/scaas-matrix`, one matrix-rust-sdk client and one login per app, implementing `pqchat-core`'s transport trait, not part of the SDK, used by scaas-app's four front-ends, `scaas-tui` and `pqchat-core`'s e2e, built only where needed in CI; then, the same day: each user profile has its own Matrix, one `scaas-matrix` client per open profile, not per app, switching closes the current profile's client first; [chat UI note](../research/2026-11-27-matrix-chat-ui.md) §9.5, §10.
