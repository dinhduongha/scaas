### CLI-TUI-0012 — Fee and gas caps come from the build, may be lowered and never raised, and are shown on the quote
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0012 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0012).) `Limits` compiled per profile; the config may lower, never raise; never from an endpoint; the caps on the quote.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Fable U4: the caps are the defence against a lying endpoint under failover (CLI-RPC-0005, SDK §13.3) and were configured nowhere.
**Cost if wrong.** A huge fee quoted by an endpoint and confirmed.
**Source.** CLI-SDK-0009, CLI-RPC-0005; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §10, §18.
