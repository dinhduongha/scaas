### CLI-TUI-0012 — Fee and gas caps come from the build, may be lowered and never raised, and are shown on the quote
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0012 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0012).) `Limits` compiled per profile; the config may lower, never raise; never from an endpoint; the caps on the quote.
**Status.** BUILT on branch `scaas-tui` (plan T1 `9b28552a4`, T5, T6) except caps per profile (the SDK holds one `Limits` per `Sdk`; the T1 paragraph below). UNAUDITED.
**Why.** Fable U4: the caps are the defence against a lying endpoint under failover (CLI-RPC-0005, SDK §13.3) and were configured nowhere.
**Cost if wrong.** A huge fee quoted by an endpoint and confirmed.
**Source.** CLI-SDK-0009, CLI-RPC-0005; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §10, §18.

Change (controller call of scaas-tui plan T1; owner: no; status: BUILT on branch `scaas-tui` (`9b28552a4`), UNAUDITED): the SDK holds one `Limits` per `Sdk`, not one per profile, so the lower caps of `tui.toml` are one `[caps]` table (`max_fee_per_gas`, `max_gas`, `max_cost`) applied to every profile, each checked against the build's (`Limits::default()`); per-profile caps wait for per-profile limits in the SDK.

Change (controller calls of scaas-tui plan T6; owner: no; status: BUILT on branch `scaas-tui` (`51bd54718`), UNAUDITED): the settings screen shows the session's `tui.toml` as read at start (idle lock, colour, ASCII, key map, clipboard, default profile) and each cap in force beside the build's, marked "lowered" where it is lower; nothing is edited from the screen (test `settings_shown`).
