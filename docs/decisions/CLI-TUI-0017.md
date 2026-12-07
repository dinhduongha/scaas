### CLI-TUI-0017 — The build and the process hold the TUI to the SDK's surface
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0017 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0017).) A crate dependency, its own one Rust library; no cryptography, transport, signer or byte format; `native-networks`, `raw-native`, `opaque-calls` never enabled and refused at start by `Sdk::features()`; not the CLI; one data directory, activity re-read on focus.
**Status.** SPECIFIED. UNAUDITED.
**Why.** The controller's means for the owner's rule of a thin layer with no separate code path; moved out of CLI-TUI-0001 (Fable U14). The start-time check is exact where a dependency-tree test is indirect (U25); another process may change the SDK's state with no event to the TUI (I2).
**Cost if wrong.** A second implementation beside the SDK; a raw signing path reachable from a screen.
**Source.** CLI-SDK-0012, CLI-SDK-0017; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §3, §18.
