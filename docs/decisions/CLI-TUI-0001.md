### CLI-TUI-0001 — The TUI is a thin front-end over `scaas-sdk`, for SCaaS only
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0001 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0001).) One binary, local and over SSH, a thin layer over the same library API as the CLI and the app with no code path of its own; over `scaas-sdk`; the view-model contract's fourth front-end; SCaaS only, no native-chain app core, no Trust Wallet Core; links the app cores `pqchat-core` and `pqvault-core` (owner 2026-11-24).
**Status.** SPECIFIED (plan `2026-11-17-scaas-tui`). UNAUDITED.
**Why.** Owner 2026-11-09 (TODO 11, as recommended) and 2026-11-17 (TODO 8b). The 2026-11-09 "linked directly" to `ua-rs` is replaced by "over `scaas-sdk`".
**Cost if wrong.** The TUI and the app show or sign different things for one operation.
**Source.** TODO 8b, 11; owner 2026-11-09 (as recommended), 2026-11-17: as proposed, write the TUI after the SDK; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §1–§3; owner 2026-11-24: Q-T2, whether the TUI links pqchat-core and pqvault-core: yes (spec §1 O8, §16 Q-T2).

Change (owner 2026-11-24, the answer to spec §16 Q-T2, on the Source line; owner: yes; status: SPECIFIED): old, whether the TUI links app cores was open. New: **the TUI links `pqchat-core` and `pqvault-core`**, each as a crate behind its own feature (`pqchat`, `pqvault`), so it has chat and vault screens (spec §5.10); their rules hold unchanged: every signature and key operation through the SDK, key handles only in the app core, no key byte in it or in the TUI (CLI-PQC-0003, CLI-PQC-0004, CLI-PQV-0012). Plan T14 (vault part A, chat part B) moves from PLANNED to a scheduled task of the plan; the chat part waits for scaas-app's `app-matrix` to be linkable by revision (the one Matrix stack). Nothing built. UNAUDITED.
