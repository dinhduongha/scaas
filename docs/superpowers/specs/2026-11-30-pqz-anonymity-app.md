# PQZ anonymity: L5, app cores

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls, records and events (PQP-0116, PQP-0117) through its app-core surface.
- **Offers above:** nothing new to the layers above: no app core holds this design's state.
- **Build when:** L4, the SDK layer, is merged (PQP-0107).

## 28. App cores (part of §28; FRAME)

<a id="PQP-0121"></a>**PQP-0121 — App cores.** No app core holds the design's state or keys: notes, deposits and
obligations are the SDK's records (PQP-0117), and an app core reaches them only through the SDK
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)). `pqvault-core` and `pqchat-core` gain nothing in this design. A
payment request carried as a PqChat message or a QR payload is a later spec (PLANNED: the request's named fields are
PQP-0092's; its transport kinds are not specified here).
