### CLI-TUI-0007 — Every screen works by keyboard alone, without colour and on a plain terminal
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0007 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0007).) No colour-only meaning; `NO_COLOR` and monochrome; ASCII mode; every action a key in the footer, keys commands outside a field and input inside; no mouse; below 80 × 24 a message only.
**Status.** BUILT on branch `scaas-tui` (plan T2 `4a6b06021`). UNAUDITED.
**Why.** Controller call: a terminal over SSH may have no colour, no UTF-8 and no mouse; a modal key map keeps a typed `q` from quitting a form (Fable U23).
**Cost if wrong.** An in-flight operation read as landed on a monochrome terminal.
**Source.** [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §12.
