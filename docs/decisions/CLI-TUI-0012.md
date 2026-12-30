### CLI-TUI-0012 — Fee and gas caps come from the build, may be lowered and never raised, and are shown on the quote
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0012 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0012).) `Limits` compiled per profile; the config may lower, never raise; never from an endpoint; the caps on the quote.
**Status.** BUILT on branch `scaas-tui` (plan T1 `9b28552a4`, T5, T6) except caps per profile (the SDK holds one `Limits` per `Sdk`; the T1 paragraph below). UNAUDITED.
**Why.** Fable U4: the caps are the defence against a lying endpoint under failover (CLI-RPC-0005, SDK §13.3) and were configured nowhere.
**Cost if wrong.** A huge fee quoted by an endpoint and confirmed.
**Source.** CLI-SDK-0009, CLI-RPC-0005; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §10, §18.

Change (controller call of scaas-tui plan T1; owner: no; status: BUILT on branch `scaas-tui` (`9b28552a4`), UNAUDITED): the SDK holds one `Limits` per `Sdk`, not one per profile, so the lower caps of `tui.toml` are one `[caps]` table (`max_fee_per_gas`, `max_gas`, `max_cost`) applied to every profile, each checked against the build's (`Limits::default()`); per-profile caps wait for per-profile limits in the SDK.

Change (controller calls of scaas-tui plan T6; owner: no; status: BUILT on branch `scaas-tui` (`51bd54718`), UNAUDITED): the settings screen shows the session's `tui.toml` as read at start (idle lock, colour, ASCII, key map, clipboard, default profile) and each cap in force beside the build's, marked "lowered" where it is lower; nothing is edited from the screen (test `settings_shown`).

Change (controller call 2026-12-30; owner: no, the owner may override; status: SPECIFIED, its code on branch `scaas-tui` not yet changed to it, UNAUDITED): **beside a protected user profile `tui.toml` only strengthens.** Old (plan S8, T15, as first written): `tui.toml` and the user profile's settings both held, and an idle lock absent from the user profile's settings left `tui.toml`'s whatever its length. New: the lower caps and the shorter idle lock are in force; where the user profile's settings name no idle lock, `tui.toml`'s holds up to the build's default and no longer. Why: lengthening the idle lock needs the user profile's passphrase typed ([CLI-UPR-0026](../clients/scaas-sdk.md#CLI-UPR-0026)) and `tui.toml` is a plain file. Beside an unprotected user profile `tui.toml` holds as before. The text, its tests and mutants: [scaas-tui.md](../clients/scaas-tui.md#tui-user-profile). The user-profiles spec's §5 row and its line on this rule say `tui.toml` stays, strengthening only.
