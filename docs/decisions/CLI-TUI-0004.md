### CLI-TUI-0004 — No secret on screen, in scrollback, on the clipboard or in a log
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0004 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0004).) A passphrase, imported words or a key never drawn, kept in scrollback, put on the clipboard or logged; a new seed's words shown once (CLI-SDK-0004, CLI-SGN-0011) under CLI-TUI-0015; the means in CLI-TUI-0016.
**Status.** BUILT on branch `scaas-tui` (plan T3 `df50a6e41`, T6, T8, T11) except the manual checks on xterm, VTE, GNU `screen` and mosh (the T1 verify record's rows 4, 5b, 7). UNAUDITED.
**Why.** Owner 2026-11-09: no secret on screen, in scrollback, the clipboard or a log. The one reveal is CLI-SGN-0011's.
**Cost if wrong.** Words or a passphrase left in a terminal's history or a crash file.
**Source.** TODO 11; CLI-SDK-0002, CLI-SDK-0004, CLI-SGN-0011; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §8.

**Change (controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; SPECIFIED: its code is written on branch `scaas-tui-fixes` and not yet merged, its suites not yet reported; UNAUDITED).** The screens say, before Generate and at the reveal gate, that a new seed's words are shown once and that leaving before they are written down means making a new seed. "Shown once" is unchanged; the warning is now part of the rule. The text: [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0004).
