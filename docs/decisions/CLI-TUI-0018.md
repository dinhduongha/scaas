### CLI-TUI-0018 — Two key maps, `basic` by default and `vim` as an option; no prefix keys
- old: — · status: current · owner: yes · date: 2026-11-24 · normative: clients/scaas-tui.md#CLI-TUI-0018 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0018).)
- A modeless `basic` map is the default: arrows, `Tab`, `Enter`, `Esc`, `/`, `Ctrl-P`, `?`.
- An optional `vim` map adds `h j k l`, `gg` / `G`, `Ctrl-D` / `Ctrl-U` and `:`.
- Text fields, secret fields and the `Ctrl-Y` confirm are identical under both maps.
- The footer lists the keys under either map.
- No tmux-style prefix keys. `Ctrl-B`, `Ctrl-A`, `Ctrl-S` / `Ctrl-Q` and `Ctrl-\` are never bound.
- `Alt` and function keys are never the only key for an action.

**Status.** BUILT on branch `scaas-tui` (plan T2 `4a6b06021`, T4, T6). UNAUDITED.
**Why.**
- The TUI often runs inside tmux or screen over SSH, where a prefix collides.
- Modal keys invite actions typed by mistake in a wallet, and the surveyed Vim-only client (iamb) assumes the user knows Vim.
- A key-hint footer (nchat) serves users new to terminals, while Vim users keep an opt-in map (nostui, iamb).

**Cost if wrong.** A key that quits or confirms by mistake; a TUI unusable inside tmux.
**Source.** Owner 2026-11-24: agreed to the controller's proposal (no tmux keys, Vim as an option, a basic modeless map by default); the [chat TUI survey](../research/2026-11-24-chat-tui-survey.md).

Change (controller calls of scaas-tui plan T4; owner: no; status: BUILT on branch `scaas-tui` (`f519b0b42`), UNAUDITED): `/` is bound on the accounts list (the list screen this task builds): typed into like a field (`[field]` in the footer), it keeps the rows whose drawn, inert text (name, kind, id) holds the query, so an escape is found as drawn; Enter keeps the filter, Esc clears it; the selection stays on its row's id. The seed list (plan T2, T3) gets the same search with the command palette in plan T6, so its goldens move once. `r` (receive) and `c` (next chain) are added to both maps.

Change (controller calls of scaas-tui plan T6; owner: no; status: BUILT on branch `scaas-tui` (`51bd54718`), UNAUDITED): (a) **The palette**: `Ctrl-P` under both maps and `:` under `vim` open a text field (`[field]`: every printable key is its query) over the current screen's actions, the footer's list less the palette itself, each by its CLI-style name: the CLI subcommand where the action runs one (`vault generate`, `vault lock-all`, `wallet prepare-transfer`, `op resend`, ...), else the action's word (`next-screen`, `search`); `Tab` / `Shift-Tab` choose, `Enter` runs, `Esc` closes. It is not offered on a dialog, the confirm screen, help or a field. (b) **`/` on the seed list** as on the accounts list (the drawn, inert label; Enter keeps the filter, Esc clears it; the selection by id); the seed goldens moved once. (c) `e` (a node refusal's detail) and `y` (copy, when on) join the basic map; help draws two columns when a screen has more than ten actions, so its rules fit at 80 x 24. Test `palette_runs_screen_actions`, `seed_search_filters_inert_text` (`clients/scaas-tui/tests/render.rs`).
