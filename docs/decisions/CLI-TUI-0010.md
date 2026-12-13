### CLI-TUI-0010 — A panic, or `Internal` from the SDK, ends the process after the terminal is restored
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0010 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0010).) The hook restores, clears, prints the location only and aborts; `Internal` locks all, restores, clears and exits; never drawing or reading input after the mode was restored.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Fable U3: the SDK catches a worker panic as `Internal` and the process lives on after the hook restored echo, so the next passphrase would be echoed into scrollback.
**Cost if wrong.** A passphrase echoed on the normal screen.
**Source.** CLI-SDK-0012; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §8, §18.
