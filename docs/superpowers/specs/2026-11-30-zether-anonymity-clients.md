# Zether anonymity: app cores, CLI, bindings and clients (frames)

**Status:** SPECIFIED as frames: each rule says what exists and what it calls; a build plan of these layers writes the
rest. One layer of the Zether anonymity design, split by layer (owner 2026-12-01); the overview,
[2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings, privacy (§12) and the vectors. Rule
ids and section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01, correcting ARCH-POS-22's list: the mathematics is below the contract): L0 core
→ L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → app cores → CLI, bindings, clients; the node a side
service.

- **Consumes (the layer below):** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls, note states, quotes and events
  (ZAP-77, ZAP-78); the signing display of [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md) (ZAP-75).
- **Offers:** the user's screens and commands.
- **Build when:** the SDK layer is merged (ZAP-71).

## 23. Frames (SPECIFIED as frames)

<a id="ZAP-81"></a>**ZAP-81 — App cores.** No app core holds the design's state or keys: notes and labels are the SDK's
records (ZAP-78), reached only through the SDK ([CLI-SDK-19](../../clients/scaas-sdk.md#CLI-SDK-19)). `pqvault-core` and
`pqchat-core` gain nothing in this design. A payment request carried as a PqChat message or a QR payload is a later spec
(PLANNED, ZAP-55: the request's named fields are fixed; its transport kinds are not).

<a id="ZAP-82"></a>**ZAP-82 — The CLI.** One command per SDK call of ZAP-77, named after it, its options the call's named
inputs, its `--json` the SDK's API ([CLI-CMD-02](../../clients/scaas-cli.md#CLI-CMD-02)), every refusal a named code and a
fixed exit code ([CLI-CMD-01](../../clients/scaas-cli.md#CLI-CMD-01)); no secret on the command line; a call the CLI does
not offer is listed in its excluded list ([CLI-SDK-17](../../clients/scaas-cli.md#CLI-SDK-17)).

<a id="ZAP-83"></a>**ZAP-83 — Bindings and clients.** Every call of ZAP-77 is bound by the SDK's generated bindings
([CLI-SDK-12](../../clients/scaas-sdk.md#CLI-SDK-12)) or named in `clients/scaas-sdk/tests/binding.rs`'s Rust-only list,
which that test enforces. Clients show ZAP-75's terms on their signing screens
([CLI-TUI-02](../../clients/scaas-tui.md#CLI-TUI-02) for the TUI) and the note states of ZAP-78 (a revocable note never as
settled money, ZAP-59). scaas-app's default build has no SCaaS and so no design; its `scaas` flag adds it through the
SDK. The browser build is PLANNED with [CLI-SDK-37](../../decisions.md#CLI-SDK-37).
