# PQZ anonymity: L7, clients

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** L6's bindings and CLI; the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s note states (PQP-117); the signing display of [`ua-rs`](2026-11-30-pqz-anonymity-ua-rs.md) (PQP-114).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (PQP-107).

## 28. Clients (part of §28; FRAME)

<a id="PQP-123"></a>**PQP-123 — Clients.** Clients show PQP-114's terms on their signing screens
([CLI-TUI-02](../../clients/scaas-tui.md#CLI-TUI-02) for the TUI), the deposit availability on the token's view and the
deposit screen (§10), and the note states of PQP-117 (a revocable note never as settled money, PQP-93). scaas-app's
default build has no SCaaS and so no design; its `scaas` flag adds it through the SDK. The browser build is PLANNED with
[CLI-SDK-37](../../decisions.md#CLI-SDK-37).
