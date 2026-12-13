### CLI-TUI-0016 — The means that keep secrets off the terminal
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0016 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0016).) Fixed placeholder, fixed-capacity buffers into `SecretBytes`; a modal field; alternate screen, cells overwritten and two full frames after a secret screen; purge only where the alternate screen is unconfirmed, after a reveal, with consent; restore and clear on every exit path the process handles, `SIGTSTP` locks; idle deadline on a clock that runs across suspend; view models forget a locked seed's values; core dumps and ptrace off; no title from data; `--log` `0600`, append, no symlink; residuals stated.
**Status.** SPECIFIED; the terminal behaviours it rests on are verified at plan T1 against the pinned versions. UNAUDITED.
**Why.** The controller's means for CLI-TUI-0004, after Fable U8 (a clear can push the words into a multiplexer's history; a purge at exit is late and destroys the user's scrollback), U9 (not every exit runs a hook; a tick counter stops during suspend), U17 (view models outlive the lock), U19 (core handlers, ptrace), U20 (growing buffers), U22 (log file), U23 (keys in fields).
**Cost if wrong.** Words in a pane's history; seeds unlocked across a night; decrypted amounts redrawn after a lock.
**Source.** CLI-SDK-0002; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §8, §18.
