# PQZ anonymity: app cores, CLI, bindings and clients (frames)

**Status:** SPECIFIED as frames: each rule says what exists and what it calls; a build plan of these layers writes the
rest. One layer of the PQZ anonymity design, split by layer (owner 2026-12-01); the overview,
[2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings, privacy (§13) and the vectors. Rule ids and
section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-22's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → app cores → CLI, bindings, clients; the node a side
service.

- **Consumes (the layer below):** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls, note states, quotes and events
  (PQP-116 … PQP-118) and its client behaviour (§20); the signing display of
  [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md) (PQP-114).
- **Offers:** the user's screens and commands.
- **Build when:** the SDK layer is merged (PQP-107).

## 28. Frames (SPECIFIED as frames)

<a id="PQP-121"></a>**PQP-121 — App cores.** No app core holds the design's state or keys: notes, deposits and
obligations are the SDK's records (PQP-117), and an app core reaches them only through the SDK
([CLI-SDK-19](../../clients/scaas-sdk.md#CLI-SDK-19)). `pqvault-core` and `pqchat-core` gain nothing in this design. A
payment request carried as a PqChat message or a QR payload is a later spec (PLANNED: the request's named fields are
PQP-92's; its transport kinds are not specified here).

<a id="PQP-122"></a>**PQP-122 — The CLI.** One command per SDK call of PQP-116, named after it, its options the call's
named inputs, its `--json` the SDK's API ([CLI-CMD-02](../../clients/scaas-cli.md#CLI-CMD-02)), every refusal a named
code and a fixed exit code ([CLI-CMD-01](../../clients/scaas-cli.md#CLI-CMD-01)); no secret on the command line; a
call the CLI does not offer is listed in its excluded list, as for every SDK call
([CLI-SDK-17](../../clients/scaas-cli.md#CLI-SDK-17)).

<a id="PQP-123"></a>**PQP-123 — Bindings and clients.** Every call of PQP-116 is bound by the SDK's generated bindings
(`flutter_rust_bridge` for Dart, UniFFI for Python, Kotlin, Swift, Go, C#, Java; `wasm-bindgen` for the browser;
[CLI-SDK-12](../../clients/scaas-sdk.md#CLI-SDK-12)) or named in `clients/scaas-sdk/tests/binding.rs`'s Rust-only list,
which that test enforces. Clients show PQP-114's terms on their signing screens
([CLI-TUI-02](../../clients/scaas-tui.md#CLI-TUI-02) for the TUI), the deposit availability on the token's view and the
deposit screen (§10), and the note states of PQP-117 (a revocable note never as settled money, PQP-93). scaas-app's
default build has no SCaaS and so no design; its `scaas` flag adds it through the SDK. The browser build is PLANNED with
[CLI-SDK-37](../../decisions.md#CLI-SDK-37).
