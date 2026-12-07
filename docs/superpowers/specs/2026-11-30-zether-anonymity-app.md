# Zether anonymity: L5, app cores

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls, records and events (ZAP-0077, ZAP-0078) through its app-core surface.
- **Offers above:** nothing new to the layers above: no app core holds this design's state.
- **Build when:** L4, the SDK layer, is merged (ZAP-0071).

## 23. App cores (part of §23; FRAME)

<a id="ZAP-0081"></a>**ZAP-0081 — App cores.** No app core holds the design's state or keys: notes and labels are the SDK's
records (ZAP-0078), reached only through the SDK ([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)). `pqvault-core` and
`pqchat-core` gain nothing in this design. A payment request carried as a PqChat message or a QR payload is a later spec
(PLANNED, ZAP-0055: the request's named fields are fixed; its transport kinds are not).
