### CLI-TUI-0015 — A seed's words are revealed only after the user types `reveal`, with a warning where the screen may be recorded
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0015 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0015).) Typed `reveal` always; a warning when SSH or a multiplexer is seen or the alternate screen is not confirmed, as hints.
**Status.** BUILT on branch `scaas-tui` (plan T3 `df50a6e41`) except the alternate screen's confirmation checked by hand on xterm, VTE, GNU `screen` and mosh (the T1 verify record's rows 5b, 7). UNAUDITED.
**Why.** Fable U8, U21: the SSH check is a heuristic and a multiplexer without the alternate screen keeps the words in history, so the typed gate is always on and the hints only add a warning. Moved out of CLI-TUI-0004 (U14).
**Cost if wrong.** Words revealed into a pane's history without a warning.
**Source.** [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §5.3, §8, §16 Q-T7; owner 2026-11-24: Q-T7 correct (spec §1 O8).

Change (owner 2026-11-24, the answer to spec §16 Q-T7, on the Source line; owner: yes; status: BUILT on branch `scaas-tui` (plan T3 `df50a6e41`), UNAUDITED): old, a proposal awaiting the owner. New: agreed as recommended (Q-T7 (c)): the typed `reveal` always; SSH, a multiplexer or an unconfirmed alternate screen add a warning, as hints. Built since, UNAUDITED.
