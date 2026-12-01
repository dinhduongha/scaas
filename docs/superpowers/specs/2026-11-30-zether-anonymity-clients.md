# Zether anonymity: L7, clients

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** L6's bindings and CLI; the [SDK](2026-11-30-zether-anonymity-sdk.md)'s note states (ZAP-78); the signing display of [`ua-rs`](2026-11-30-zether-anonymity-ua-rs.md) (ZAP-75).
- **Offers above:** the user's screens (scaas-app, the TUI).
- **Build when:** L6 is merged (ZAP-71).

## 23. Clients (part of §23; FRAME)

<a id="ZAP-83"></a>**ZAP-83 — Clients.** Clients show ZAP-75's terms on their signing screens
([CLI-TUI-02](../../clients/scaas-tui.md#CLI-TUI-02) for the TUI) and the note states of ZAP-78 (a revocable note never as
settled money, ZAP-59). scaas-app's default build has no SCaaS and so no design; its `scaas` flag adds it through the
SDK. The browser build is PLANNED with [CLI-SDK-37](../../decisions.md#CLI-SDK-37).
