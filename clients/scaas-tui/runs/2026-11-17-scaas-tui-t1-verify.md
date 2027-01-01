# scaas-tui plan T1: verify at T1

The claims the spec marks **verify at T1** (spec header; Fable U7, U8, I5), checked against the pinned crates and the terminals
this machine has, before code relies on them. Pins: `ratatui` 0.30.2 (`ratatui-core` 0.1.2, `ratatui-widgets` 0.3.2),
`crossterm` 0.29.0 (its rustix backend), `vt100` 0.18.1, `vte` 0.15.0; tmux 3.4. xterm, VTE, GNU `screen` and mosh are not
installed here and need a display or a remote host: their rows say **not checked here: manual check pending** and what the
manual check must show; none is counted as passed. UNAUDITED.

How: a probe test kept in the suite (`tests/text.rs` `ratatui_drops_controls_keeps_format_in_spans`), the pinned crate sources
(the files named), and the probe script `runs/2026-11-17-scaas-tui-t1-probe.py` (a private tmux server on its own socket,
detached; its output in the git-ignored `runs/2026-11-17-scaas-tui-t1-probe.log`, quoted below).

| # | Claim (spec) | Version | Checked by | Result | What the spec changes |
|---|---|---|---|---|---|
| 1 | U7: `Buffer::set_stringn` drops graphemes with control characters (§9) | ratatui-core 0.1.2 | source `src/buffer/buffer.rs` `set_stringn`; probe test | **Holds, and more:** it drops a grapheme holding a control character (`char::is_control`: C0, DEL, C1) **and a grapheme of width 0** (U+202E, U+061C, U+200B on their own). A `Span` rendered as a widget (`src/text/span.rs`) also drops control graphemes but **keeps** zero-width ones, appended to the cell before (`"a\u{202E}"` in one cell): they reach the terminal | §9's "classes ratatui passes (U+202E, U+061C, a zero-width character)" holds for `Span` / `Line` / `Paragraph`, not for `set_stringn`. The design does not change (every outside string is escaped by `Inert` before ratatui sees it); the frame tests assert that the escape `\u{202E}` **is drawn**, never only that a character is absent |
| 2 | crossterm reports bracketed paste (§6 (4)) | crossterm 0.29.0 | source `src/event/sys/unix/parse.rs` (`parse_csi_bracketed_paste`, feature `bracketed-paste`) | **Holds:** after `EnableBracketedPaste` (`CSI ? 2004 h`), `CSI 200 ~ … CSI 201 ~` is one `Event::Paste(String)`; the paste's text is kept raw, escape sequences inside it included (the crate's own test: `"o\x1B[2D"`), and an unterminated paste yields no event until `CSI 201 ~` | None to the rule. For T3 / T5: a `Paste`'s text is outside text (raw escapes): into a secret field as bytes, never drawn; into a text field through the field's own filter. Whether a terminal sends the brackets is the terminal's: rows 4 and 6 |
| 3 | crossterm reports key-event kinds, `KeyEventKind::Repeat` (§6 (5)) | crossterm 0.29.0 | source `parse.rs` (`parse_key_event_kind`, `parse_csi_u_encoded_key_code`); `src/event.rs` `PushKeyboardEnhancementFlags` | **Holds only under the kitty keyboard protocol:** `Repeat` / `Release` come from the event-type field of a `CSI … u` key, which a terminal sends only after `PushKeyboardEnhancementFlags(REPORT_EVENT_TYPES)` and only if it implements the protocol; every legacy key sequence is `Press`. `supports_keyboard_enhancement()` asks the terminal (`CSI ? u` then DA1) | None to the rule: §6 (5)'s fallback (a second `Ctrl-Y` inside the settle interval ignored) is the path on every terminal without the protocol, and must be built as the main path, not an edge case. T5 pushes `REPORT_EVENT_TYPES` only where `supports_keyboard_enhancement()` says so, and pops it on every restore |
| 4 | bracketed paste and event kinds on the gated terminals (§6 (4), (5)) | xterm, VTE, tmux 3.4, `screen` | — | **Not checked here: manual check pending.** A manual check must show, per terminal: a paste arrives as one `Event::Paste` (the brackets sent); whether `supports_keyboard_enhancement()` is true; with it, a held key arrives as `Repeat` | None until checked |
| 5 | DECRQM for mode 1049 (§5.3): which terminals answer | tmux 3.4 | probe: `CSI ? 1049 $ p` in raw mode, the answer read for 1.5 s, DA1 first as the reader's positive control | tmux 3.4: **no answer** (DA1 answered: `ESC [ ? 1 ; 2 ; 4 c`); DECRQM 2004 likewise unanswered | §5.3 stands: an unanswered query means "not confirmed" (inside tmux the warning shows anyway, `TMUX` set). For T3: no fixed timeout is needed: send DECRQM then DA1; DA1's answer arriving first without a DECRQM answer means "not confirmed" |
| 5b | the same in xterm, VTE, `screen` | — | — | **Not checked here: manual check pending.** A manual check must show the answer `CSI ? 1049 ; Ps $ y` (Ps 1 or 2 confirms, 0 or 4 does not) or none before DA1's | None until checked |
| 6 | U8: in tmux with `alternate-screen off`, an erase-display moves the visible lines into history (§8) | tmux 3.4 | probe: 30 lines, `CSI ? 1049 h`, a canary, the clear, `CSI ? 1049 l`, then `capture-pane -S -` | **Holds, under `scroll-on-clear` (on by default):** `alternate-screen off, scroll-on-clear on, erase-display: canary in history`; `overwrite with spaces + home: canary gone`. With `scroll-on-clear off` or the alternate screen on, both clears leave nothing in history | §8's means stand as written: the cells overwritten with spaces, the cursor homed, never only an erase-display. No change |
| 7 | I5: mosh's local echo prediction stays hidden for input the server never echoes (§8) | mosh | — | **Not checked here: manual check pending** (no mosh here). A manual check must show, over mosh to a host running the TUI: typing into a secret field draws no predicted character (no underlined echo), at `--predict=adaptive` and `--predict=always` | "works over SSH" for mosh is not written BUILT until checked (spec §8 as written) |

Probe output (`runs/2026-11-17-scaas-tui-t1-probe.log`):

```
tmux 3.4
control DA1 in tmux: answer b'\x1b[?1;2;4c'
DECRQM 1049 in tmux: no answer within 1.5 s
DECRQM 2004 in tmux: no answer within 1.5 s
alternate-screen on, scroll-on-clear on, erase-display: canary gone
alternate-screen on, scroll-on-clear on, overwrite with spaces + home: canary gone
alternate-screen on, scroll-on-clear off, erase-display: canary gone
alternate-screen on, scroll-on-clear off, overwrite with spaces + home: canary gone
alternate-screen off, scroll-on-clear on, erase-display: canary in history
alternate-screen off, scroll-on-clear on, overwrite with spaces + home: canary gone
alternate-screen off, scroll-on-clear off, erase-display: canary gone
alternate-screen off, scroll-on-clear off, overwrite with spaces + home: canary gone
```

No result contradicts a rule of the spec. Row 1 narrows §9's sentence on which ratatui path passes zero-width characters (the
tests already assert on drawn escapes); rows 2, 3 and 5 add means for T3 / T5 within the rules as written.
