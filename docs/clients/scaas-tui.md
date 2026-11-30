# `scaas-tui`: the terminal front-end over `scaas-sdk`

`scaas-tui` is an interactive terminal program for SCaaS accounts, tokens, confidential tokens, the DEX and governance. It is a
front-end only: every call goes to `scaas-sdk` ([CLI-SDK-01](scaas-sdk.md#CLI-SDK-01)), which signs through `ua-rs` and talks through
`scaas-rpc`. It implements the screens of scaas-app's view-model contract as that contract's fourth front-end, beside Qt, Flutter and
the Rust UI. Status: **BUILT in part**, UNAUDITED, on branch `scaas-tui` (plan T0 to T11, T14 parts A and C; the last code commit
`f75335d3a`; T14 part B1 to `60114c6a0`): each rule below carries its own tag, BUILT only where its code and tests exist, with what
is not built named; of the chat screens (plan T14 part B), the Matrix screens of part B1 and the PqChat sessions of `groupMode` 0 (part B2's
first slice) are built, `groupMode` 1 (TreeKEM) is not. Spec `docs/superpowers/specs/2026-11-17-scaas-tui.md` (reviewed by Fable on
2026-11-17 with every finding applied, its §18); plan `docs/superpowers/plans/2026-11-17-scaas-tui.md`; gate rows
`clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt`. The spec is a frame: parts that depend on SDK sections not yet settled
are marked there, and what the TUI asks of the SDK is one list in its §15 (D9, D10). Path: `clients/scaas-tui`. The secret
rules are claimed only on the platforms the plan gates (Linux, then macOS). UNAUDITED.

These rules live in their own doc, not in [scaas-sdk.md](scaas-sdk.md) or [app.md](app.md): the SDK doc holds the rules every app
inherits, `app.md` the browser console and dApp; what a terminal adds (the screen, scrollback, escape sequences, SSH) belongs to this
one program. Rules marked owner below carry the owner's words only; every means and every proposal is in a rule of its own.

**Contents**

1. [Scope](#1-scope)
2. [Review and operations](#2-review-and-operations)
3. [The terminal](#3-the-terminal)
4. [Endpoints, chain profiles and limits](#4-endpoints-chain-profiles-and-limits)
5. [Accessibility](#5-accessibility)
6. [Keys, clipboard and reveal](#6-keys-clipboard-and-reveal)
7. [View models the contract lacks (Q-T3)](#7-view-models-the-contract-lacks-q-t3)

## 1. Scope

<a id="CLI-TUI-01"></a>**CLI-TUI-01** — **The TUI is a thin front-end over `scaas-sdk`, for SCaaS only** (owner 2026-11-09, 2026-11-17;
BUILT except the PqChat sessions of `groupMode` 1 (plan T14 part B2's next slice) and "over SSH" by mosh (the T1 verify record's manual check, row 7),
UNAUDITED: `tests/feature_tree.rs`, `tests/pty.rs`, `tests/vault.rs` (plan T14 part A), `tests/topics.rs` (part C), `tests/chat.rs` (part B1), `tests/sessions.rs` (part B2), `tests/e2e_vault.rs` (the vault on anvil)). One binary, working locally and over SSH, a thin layer over the
same library API as the CLI and the app, with no code path of its own: it calls `scaas-sdk` and nothing below it. It is the fourth
front-end of scaas-app's view-model contract (`app-common/viewmodel/`). SCaaS only: no native-chain app core and no Trust Wallet Core.
It links the app cores `pqchat-core` and `pqvault-core` (owner 2026-11-24, spec §16 Q-T2), each as a crate behind its own feature, so
it has chat and vault screens; chat covers sessions of `groupMode` 0 and 1 and the public topics, read and write (owner 2026-11-26,
[CLI-TUI-31](../decisions.md#CLI-TUI-31)); their own rules hold in the TUI as in any app: every signature and key operation goes
through the SDK, and no key reaches an app core ([CLI-PQC-03](pqchat-core.md#CLI-PQC-03), [CLI-PQC-04](pqchat-core.md#CLI-PQC-04),
[CLI-PQV-12](pqvault-core.md#CLI-PQV-12)).

**Chat over Matrix and PqChat** (owner 2026-11-27; BUILT for the Matrix rooms, UNAUDITED: plan T14 part B1, `tests/chat.rs`
(the login with the password in a secret field, the room list with pending PqChat sessions first, a room's timeline and compose,
the device verification by SAS, the recovery key in a secret field; their Synapse end-to-end run is part B3, whose multi-PTY harness is BUILT, UNAUDITED: part B3a, `tests/group.rs` over `tests/support/group.rs`, two instances signed in to one Synapse on one anvil, both byte streams scanned, gate `tui-group`); BUILT for the PqChat
sessions of `groupMode` 0, UNAUDITED: part B2, `tests/sessions.rs` (found from state, previewed, accepted or declined, opened,
written, created, rekeyed, a member removed, left, the wraps left sent), [decisions.md](../decisions.md) §42, the B2 calls; BUILT for `groupMode` 1 in the view, its forms and the `Topics` layer, UNAUDITED: part B2c, `tests/chat.rs` (tree rows offer tree actions only, the compromise warning drawn on preview and open), every commit with its path (decisions §42, the B2c calls); its anvil run, `tests/group.rs` `tree_session`, is red on anvil 1.9.0 at the first PqChat write until the gas round's SDK): the TUI chats over plain Matrix too, its list holding Matrix rooms and
PqChat sessions as two row kinds that never mix ([CLI-PQC-19](../decisions.md#CLI-PQC-19)). Its Matrix client is the crate
`scaas-matrix` of this repository ([scaas-matrix.md](scaas-matrix.md), [CLI-PQC-20](../decisions.md#CLI-PQC-20)), under the feature `pqchat` (one Matrix stack, [decisions.md](../decisions.md) §42, the B1 calls (g)), with Matrix end-to-end encryption, device
verification and recovery, every secret in a secret field; it replaces the spec's dependency on scaas-app's `app-matrix`. Each user
profile has its own Matrix: one `scaas-matrix` client per open profile, closed at a profile switch before the other opens.

**The view-model link** (owner 2026-11-27; SPECIFIED): the TUI pins a scaas-app commit of the view-model contract and replays its
flow fixtures in its tests, with no dependency on scaas-app: [CLI-TUI-19](../decisions.md#CLI-TUI-19).

**The PTY acceptance, part B3** (owner 2026-11-28, [CLI-TUI-32](../decisions.md#CLI-TUI-32)): the real binary on
pseudo-terminals over local nodes, every byte stream scanned. BUILT, UNAUDITED, for the seed lifecycle across two instances
(`tests/pty.rs` `seed_lifecycle`), the node list (a dead endpoint failed over, a strict majority over two disagreeing nodes
refused by name) with a chain-profile switch while running (`tests/group.rs` `b3_node_list`) and a PQ UA's registration through
the TUI (`b3_register`: FN-DSA-512 with its KEM key, the second ask refused by name), gate `tui-b3-chain`, and a Normal token's
admin and holder sides through the admin forms (`b3_tokens`: mint to a UA, a holder's mint refused at the payer's simulation, a
role granted and revoked, a mint, a burn and a transfer on ids by a native admin; gate `tui-b3-tokens`, feature `admin`);
SPECIFIED for the rest (decisions §42, the B3 Changes: what waits, and on what; the router's creation and a PQ UA's own token
writes wait for the SDK's gas rows, Change (j)).

<a id="CLI-TUI-17"></a>**CLI-TUI-17** — **The build and the process hold the TUI to the SDK's surface** (controller call; BUILT,
UNAUDITED: `tests/feature_tree.rs`, `start_refuses_feature_bits` in `tests/term.rs` and `tests/pty.rs`, `activity_reread_on_focus`).
The TUI links `scaas-sdk` as a crate and is its own one Rust library ([CLI-SDK-12](scaas-sdk.md#CLI-SDK-12)). It holds no cryptography,
transport, signer or byte format: everything it shows comes from an SDK call or event, everything it does is one. Its build enables
none of the SDK features `native-networks`, `raw-native`, `opaque-calls`, and at start it refuses to run when `Sdk::features()` reports
any of them. It is not the CLI `scaas` ([CLI-SDK-17](scaas-cli.md#CLI-SDK-17)): the CLI runs one call per command for scripts and
tests; the TUI is a session that follows events. Both use one data directory under the keystore's lock; the TUI re-reads its activity
list when that screen gains focus, since another process may change the SDK's state.

## 2. Review and operations

<a id="CLI-TUI-02"></a>**CLI-TUI-02** — **The signing screen shows every named field before anything is signed** (owner 2026-11-09;
BUILT for every operation the TUI offers, UNAUDITED: `tests/review.rs` (`review_shows_every_field`, `review_complete_both_ways`, one
`review_complete_<entry>` per entry), `tests/admin.rs`, `tests/e2e.rs` on `anvil`; the SDK entries not offered are named in
[decisions.md](../decisions.md) §42 under CLI-TUI-02). For every operation the TUI shows each field of the SDK's review
([CLI-SDK-08](scaas-sdk.md#CLI-SDK-08)) by name with its decoded value (`payNo` as UUID, `save`, and every other field), and the quote
([CLI-SDK-09](scaas-sdk.md#CLI-SDK-09)), before it signs. A test holds that every field appears on screen. How the screen proves the
user saw them is [CLI-TUI-08](#CLI-TUI-08).

<a id="CLI-TUI-08"></a>**CLI-TUI-08** — **Confirm is a deliberate key at a settled prompt, after every line of this review and this
quote was drawn** (controller call; BUILT except the manual check of (4) and (5) on xterm, VTE and GNU `screen` (the T1 verify record,
row 4), UNAUDITED: `tests/review.rs`, `paste_never_confirms`, `repeat_never_confirms`, `resize_kills_confirm` in `tests/pty.rs`,
`tests/e2e.rs`). (1) What was seen is a set of rendered lines, counted only when drawn in a completed
frame, keyed to the `Prepared::id()` and the quote shown; a new quote, a new path or a new prepared value voids it. (2) The review
scrolls by line or page only, never jumps to the end; a field taller than the view scrolls in sub-pages and is never unrenderable.
(3) On entering review, quote and confirm the input queue is drained; a confirm key counts only when it arrives after the frame that
drew the last unseen line, the quote and the confirm prompt, and after a settle interval (500 ms). (4) A paste never acts as keys; an
unbracketed burst of keys is taken as a paste in forms, and no newline inside it submits. (5) The confirm key is one no form uses;
auto-repeat never confirms. (6) Confirm is dead while anything covers the prompt (help, a node-detail popup, an error line, the
too-small message) or the last completed frame did not show it. (7) Events change models, never focus; a list selection follows the
row's id, not its index. (8) Values are drawn whole (no ellipsis in an address, id, amount or hash), string values through the
value filter of [CLI-TUI-05](#CLI-TUI-05); for every token or market an operation touches the review shows its address whole and its
`unlisted` mark. The TUI has no input that signs a digest, raw bytes or an undecoded call.

<a id="CLI-TUI-03"></a>**CLI-TUI-03** — **Every write starts from a user action; operation states and their ends are the SDK's**
(follows [CLI-SDK-18](scaas-sdk.md#CLI-SDK-18); BUILT, UNAUDITED, except the resend of a row read from the SDK's state (no quote of a
stored operation in the SDK: refused, wait and cancel offered): `tests/activity.rs`, `native_send_ends`,
`no_action_from_a_decrypted_value`). Two classes, each with its own ends: a relayed operation ends only
`Landed`, `Consumed` or `Expired`, and a failed or replaced self-relay transaction for it stays in flight with the SDK's detail; an EVM
native send ends on its transaction's own terminal facts (`Final`, `Replaced` from a decisive read). The TUI never shows an operation
as failed or dead while it may still land. Resend (the same signed bytes, shown with the stored operation's fields beside the new
quote) and cancel (a new operation on the lane, reviewed like any other) are the user's actions only. Nothing is sent, resent, rolled
over or cancelled by a timer, an event or a decrypted value; the only automatic action is locking.

<a id="CLI-TUI-09"></a>**CLI-TUI-09** — **After confirm there are two outcomes only: nothing signed, or an activity row; a second
operation on a busy lane or `payNo` is blocked** (controller call; BUILT, UNAUDITED: `tests/activity.rs`, `nothing_signed_says_so` and
`send_failure_is_a_row` in `tests/review.rs`, `quit_waits_for_sent` in `tests/pty.rs`). An error before the SDK wrote the operation's
row returns to the review with the words "nothing was signed". Once a row exists the result is that row in the activity list, in flight
whatever the send did; no error dialog is drawn for it. The form shows the in-flight operations of its lane and refuses a second one
with the same `payNo` or on the same lane while one is in flight, offering wait, resend or cancel. Quit and hang-up wait, bounded (30
s) and said on screen, for every signed row to reach `sent`, then lock and exit; on start the rows the SDK sent at open are listed
first.

<a id="CLI-TUI-10"></a>**CLI-TUI-10** — **A panic, or `Internal` from the SDK, ends the process after the terminal is restored**
(controller call; BUILT, UNAUDITED: `panic_aborts`, `guard_restores_on_handled_exits`, `error_never_exits`; the runtime's
threads 8 MiB stacks). The panic hook restores the terminal, clears it, prints only the panic's location and aborts the process
(no unwind, no further drawing); the SDK's rows survive by its write ahead. An `Internal` error from any SDK call or task makes the TUI
lock all seeds, restore and clear the terminal, and exit. The TUI never draws or reads input after the terminal mode was restored.

## 3. The terminal

<a id="CLI-TUI-04"></a>**CLI-TUI-04** — **No secret on screen, in scrollback, on the clipboard or in a log** (owner 2026-11-09; BUILT
except the manual checks on xterm, VTE, GNU `screen` and mosh (the T1 verify record, rows 4, 5b, 7), UNAUDITED: `secret_scan`,
`reveal_shown_only_in_reveal` in `tests/pty.rs`, the canary scan of `tests/e2e.rs`, `secret_never_copied`,
`decrypted_balance_not_logged`). A passphrase, imported words or a key is never drawn, never kept in a terminal's scrollback, never put
on the clipboard and never written to a log. The one exception is a new seed's words, shown once
([CLI-SDK-04](scaas-sdk.md#CLI-SDK-04), [CLI-SGN-11](signers-clientkeys.md#CLI-SGN-11)), under [CLI-TUI-15](#CLI-TUI-15). The means are
[CLI-TUI-16](#CLI-TUI-16).

<a id="CLI-TUI-16"></a>**CLI-TUI-16** — **The means that keep secrets off the terminal** (controller call; BUILT on Linux except the
manual checks of the T1 verify record (rows 4, 5b and 7: xterm, VTE, GNU `screen`, mosh) and macOS (`PT_DENY_ATTACH` comes with the
macOS gate), UNAUDITED: `tests/seeds.rs`, `tests/pty.rs`, `core_dumps_off`, `decrypted_forgotten_at_lock`). A secret field draws a
fixed placeholder that does not change with input (no characters, no mask, no length) and reads into a fixed-capacity zeroed buffer,
then the SDK's `SecretBytes` ([CLI-SDK-02](scaas-sdk.md#CLI-SDK-02)); never argv, the environment or the config. In a text or secret
field every printable key is input; only `Esc`, `Tab` and `Enter` leave it, and the footer names the mode. Drawing is in the alternate
screen; leaving a secret screen overwrites its cells, homes the cursor and draws two full frames. A scrollback purge runs only where
the alternate screen is not confirmed, right after a reveal and with the user's consent, never at exit when it worked. Every exit path
the process handles (quit, `SIGHUP`, `SIGTERM`, panic) restores and clears the terminal; `SIGTSTP` locks all seeds and clears before
stopping. The idle lock is a deadline on a clock that keeps running across suspend, checked at each tick and at `SIGCONT`. On
`SeedLocked` the view models drop that seed's decrypted values, forms, prepared values and quotes before the next frame. Core dumps off
(`RLIMIT_CORE` 0; on Linux `PR_SET_DUMPABLE` 0, on macOS `PT_DENY_ATTACH`). The window title is never set from data. Logs only with
`--log`, a file created `0600`, appended, no symlink followed, carrying no form value. Not covered, stated: `SIGKILL`, `SIGSTOP`, a
stack overflow or an abort in a dependency (the screen and the tty mode stay as they were), recorders of the byte stream and typed
input, the draw path's own copies of the reveal.

<a id="CLI-TUI-05"></a>**CLI-TUI-05** — **Text the TUI did not write is drawn through an allow-list, typed so no screen can skip it**
(controller call; BUILT, UNAUDITED: `tests/text.rs`, `hidden_characters_escaped`, `errors_by_code`, `dex_read_text_inert`,
`confidential_view_inert`). Outside text (from a chain, a node, a chain profile, the keystore's labels) has its own type, and render
functions take no other string from outside. Names and symbols from a chain or a node pass printable ASCII only; anything else is
drawn as a visible escape (`\u{202E}`). Seed and account labels may keep letters, numbers, punctuation, symbols and spaces of known
width, no format characters. Every such text is bounded (64 bytes for a name, 256 for a node's `detail`). A review or quote value is
never bounded or stripped: a character the filter would drop is drawn as an escape and the row is marked "contains hidden
characters". `://` in outside text is drawn broken so no terminal links it. Marks (`unlisted`, `unverified`) are drawn before the
outside string at a fixed column. A node `code` is shown only when it matches `[A-Za-z0-9_]{1,64}`, else `<invalid code>`. Errors are
shown by the SDK's `code` with the TUI's own message ([CLI-SDK-13](scaas-sdk.md#CLI-SDK-13)); a node's `detail` only on request,
marked as raw text from the node. Text printed outside the screen (start-up refusals) goes through the same filter.

## 4. Endpoints, chain profiles and limits

<a id="CLI-TUI-11"></a>**CLI-TUI-11** — **Release chain profiles are integrity-pinned; a chain profile file from the command line exists only in a
development build, under a banner** (controller call; BUILT, UNAUDITED: `profiles_pinned`). The release's chain profiles
([CLI-SDK-15](scaas-sdk.md#CLI-SDK-15)) are compiled into the binary, or shipped beside it with a digest the binary pins; a chain profile
that does not match is refused. The option `--chain-profiles <file>` exists only in a build with the feature `dev-chain-profiles`; such a session
draws a fixed banner with the file's digest on every screen and on the review.

<a id="CLI-TUI-12"></a>**CLI-TUI-12** — **Fee and gas caps come from the build, may be lowered and never raised, and are shown on the
quote** (controller call; BUILT except per-chain-profile caps (the SDK holds one `Limits` per `Sdk`: one `[caps]` table for every chain profile),
UNAUDITED: `caps_lower_only`, `quote_shown_whole`, `settings_shown`). The SDK's `Limits` (`max_fee_per_gas`, `max_gas`, `max_cost`) are
compiled defaults per chain profile; the TUI's config may lower each, never raise it, and never takes one from an endpoint. The quote shows
the caps that apply beside the quoted values; above them the SDK refuses (`FeeAboveCap`). Forward note (SPECIFIED, with user profiles,
[CLI-UPR-11](scaas-sdk.md#CLI-UPR-11)): the lowered caps live in the profile's settings, not `tui.toml`.

<a id="CLI-TUI-06"></a>**CLI-TUI-06** — **The user may add named endpoints; the TUI discovers none and shows no full URL** (follows
[ARCH-POS-15](../decisions.md#ARCH-POS-15); the no-discovery narrowing is a proposal, owner may override; BUILT except the health
counts (answers, failovers, the gateway lists' health: the SDK has no `EndpointDropped` event or counters) and the one overlay file for
the CLI and the TUI (Q-T8 open: the TUI reads its own), UNAUDITED: `tests/endpoints.rs`, `config_refuses`). A local overlay, one file
for the CLI and the TUI (spec Q-T8), holds separate RPC and gateway lists of `named` endpoints, appended to a chain profile's list unless an
endpoint is marked `first`, which the endpoints screen shows as "decides" ([CLI-RPC-04](scaas-rpc.md#CLI-RPC-04)). The overlay may
strengthen a chain profile's policy (`failover` to `strict_majority`, [CLI-RPC-05](scaas-rpc.md#CLI-RPC-05)), never weaken it, and cannot
remove a pinned endpoint, change a contract or `chain_uid`, or add a token, DEX or verifier. Fan-out to gateways is the chain profile's
value, shown on the quote. The TUI finds no endpoint at run time, which narrows ARCH-POS-15's three classes to `named` and `default`.
An endpoint is shown by its index, label, class and host (userinfo dropped, an IDN as punycode, or the label only), never its full URL
([CLI-RPC-11](scaas-rpc.md#CLI-RPC-11)). A credential is named by a file (preferred; refused when group- or world-readable) or an
environment variable, never written as a value, never stored in the keystore or the SDK's state. Forward
note (SPECIFIED, when user profiles are built: [CLI-UPR-11](scaas-sdk.md#CLI-UPR-11)): the overlay becomes the profile's sealed
settings, one per user profile, under these rules unchanged.

## 5. Accessibility

<a id="CLI-TUI-07"></a>**CLI-TUI-07** — **Every screen works by keyboard alone, without colour and on a plain terminal**
(controller call; BUILT, UNAUDITED: `no_colour_only_meaning`, `too_small`, `footer_lists_the_keys`, the goldens of
`tests/render.rs`). No meaning is carried by colour alone: every state also has a word or a symbol. `NO_COLOR` and a
monochrome setting turn colour off; an ASCII setting replaces box-drawing and symbol characters. Every action has a key shown in the
footer; outside a text field keys are commands, inside one they are input (CLI-TUI-16). No mouse is needed. Below 80 × 24 the TUI
shows only a message asking for a larger terminal.

<a id="CLI-TUI-18"></a>**CLI-TUI-18** — **Two key maps, `basic` by default and `vim` as an option; no prefix keys** (owner 2026-11-24;
BUILT, UNAUDITED: `tests/keymap.rs`, `palette_runs_screen_actions`, `seed_search_filters_inert_text`, `suspend_locks`).
- **`keymap = "basic"`, the default, is modeless:**
  - movement: the arrows, `Tab` / `Shift-Tab`, `PgUp` / `PgDn`, `Home` / `End`;
  - `Enter` opens and `Esc` goes back;
  - `/` searches, `Ctrl-P` opens the command palette, `?` opens help.
- **`keymap = "vim"`, chosen in the config, adds:** `h j k l`, `gg` / `G`, `Ctrl-D` / `Ctrl-U` and `:` commands.
- **The same under both maps:**
  - inside a text field every printable key is input (CLI-TUI-07, CLI-TUI-16), so there is no modal editing in fields;
  - a secret field and the confirm screen behave alike;
  - the confirm key is `Ctrl-Y` on the confirm screen only (CLI-TUI-08).
- **Footer:** it lists the current screen's keys under either map.
- **Never bound:**
  - prefix sequences in the manner of tmux;
  - `Ctrl-B` (tmux) and `Ctrl-A` (screen);
  - `Ctrl-S` / `Ctrl-Q` (flow control) and `Ctrl-\`.
- **Never needed** (each may be a second key, never the only one): `Alt` combinations and function keys, which break over SSH and
  on macOS terminals.
- **`Ctrl-Z`** locks the secret screens before the process suspends (CLI-TUI-16).

## 6. Keys, clipboard and reveal

No proposal awaits the owner here: Q-T5, Q-T6 and Q-T7 were agreed on 2026-11-24 and Q-T2 answered yes the same day (spec §16).

<a id="CLI-TUI-13"></a>**CLI-TUI-13** — **The one native key is an EVM payer key, through the SDK** (owner 2026-11-24, spec Q-T5;
BUILT, UNAUDITED: `payer_row`, `native_send_ends`, the payer row of `tests/e2e.rs`). The TUI shows the EVM payer key the SDK's
self-relay needs (its address, balance, the "linked on chain to the subject" line) and offers the SDK's EVM native send; no other
native network. The native send stays out of the build until the SDK reports its ends in `OpState` as CLI-TUI-03's second class.

**The payer picker** (owner 2026-11-28, [decisions.md](../decisions.md) §42 under CLI-TUI-13; BUILT, UNAUDITED:
`payer_picker_default`, `payer_below_max_cost`, `payer_change_rereview`, `payer_imported_keys`; PqChat's paid writes with plan T14 part B2): wherever a
write may be self-relayed (the send and pay forms, the account operations with a payer field, vault writes, topic writes by `p`),
the `payer` field is a list of the open seed's native EVM account rows (the SDK's `native` rows of that seed, then its EVM imports open in this session by `Vault::imported_keys`, owner 2026-11-30; a key-locked import not open is listed and never chosen until unlocked), each with its native balance on the
write's chain read through the SDK under [ARCH-POS-15](../decisions.md#ARCH-POS-15)'s node-list rules; a balance not read is shown
as not read, never as 0. The default is the first account whose balance is above 0; one whose balance is below the last quote's
`max_cost` is marked; the user may pick another (`←` / `→` on the payer field). The choice goes through review and confirm, and a
payer changed after the review is a new review (CLI-PQV-18 / `within_review` for the app writes). No external address without a
key in the vault.

<a id="CLI-TUI-14"></a>**CLI-TUI-14** — **The clipboard holds public values only, and only when the user turns it on** (owner
2026-11-24, spec Q-T6; BUILT, UNAUDITED: `secret_never_copied` and the compile-fail test of `vm::Public`; the operation id is copied,
not the digest, [decisions.md](../decisions.md) §42 under CLI-TUI-14). Off by default. When turned on in the config, a key copies one
public value (a UA id, an address, an operation's digest) by OSC 52; no other value can be copied. Forward note (SPECIFIED, with user profiles,
[CLI-UPR-16](scaas-sdk.md#CLI-UPR-16)): the opt-in lives in the profile's settings, and a value the TUI copied is cleared when the
user profile locks or switches.

<a id="CLI-TUI-15"></a>**CLI-TUI-15** — **A seed's words are revealed only after the user types `reveal`, with a warning where the
screen may be recorded** (owner 2026-11-24, spec Q-T7; BUILT except the alternate screen's confirmation on xterm, VTE and GNU `screen`
and mosh (the T1 verify record, rows 5b, 7: manual checks pending), UNAUDITED: `reveal_needs_typed_word`,
`purge_only_when_unconfirmed`). The reveal screen always asks for the typed word `reveal`. It adds a warning when the session looks
remote or multiplexed (`SSH_CONNECTION`, `SSH_TTY`, `TMUX`, `STY`) or the terminal does not confirm the alternate screen; these are
hints, not a guarantee. Leaving the reveal follows [CLI-TUI-16](#CLI-TUI-16).

## 7. View models the contract lacks (Q-T3)

BUILT on branch `scaas-tui` (plan T5 to T10, T14 parts A and C), UNAUDITED. scaas-app's view-model contract (`app-common/viewmodel/`, its task B10) has
no screen for the parts below. Per spec §16 Q-T3 (b) this list is handed to scaas-app's owner as additions to the contract (for the
`scaas` build), the signing-safety state with them, so every front-end gates signing alike; nothing in scaas-app is edited from here,
and the TUI keeps them local (`clients/scaas-tui/src/vm/`) until the contract takes or declines them. Names are the TUI's
(provisional); each action is the SDK call it runs, by the CLI's name.

- **Signing safety** (`vm/review.rs`; CLI-TUI-02, CLI-TUI-08, CLI-TUI-09). Model `Review`: the prepared value as shown (`Shown`: id,
  chain, entry, every `ReviewField` with its source, signer, expiry, an opaque flag), the path, the quote, a `serial` moved by each
  new quote or path, the seen set (document lines drawn in completed frames, keyed to the serial and the width), `since` (first
  completed frame: earlier keys drained), `ready` (the frame from which the gate was open), `busy`, a `note`, a split registration's
  `step` and later writes, the payer's balance, an order flag (no quote) and a creation's CREATE3 preview. Roles: field name, decoded
  value, value as signed where it differs, the "contains hidden characters" mark, token address and `listed <symbol>` / `unlisted`.
  Actions: scroll by line or page, `p` (another path: re-quote), confirm (`Ctrl-Y`), back (to the form, fields kept). Flow states:
  reading the quote, unseen lines left, gate open, submitting, then one of two outcomes: `Note::NothingSigned(code)` ("nothing was
  signed") or an activity row; `Note::Quote(code)`, `Note::NothingSent(code)`; `PreparedStale` back to the form; a busy lane or
  `payNo` as `Blocked` (wait, resend, cancel). In-flight wording: `vm::activity::word` ("in flight: signed / sent / ..." until an end;
  `TxFinalFailed` and `TxReplaced` as "its transaction reverted / replaced, it may still land"; ends `landed`, `consumed`, `expired`
  with their fact). Marks: seeds' lock, backup and warning slots, accounts' `unverified`, `delegated`, `unlisted`, each a word
  (`no_colour_only_meaning`).
- **Activity** (`vm/activity.rs`; CLI-TUI-03, CLI-TUI-09). Rows by op id: chain, entry, the SDK's `OpState`, the stored state, the
  signer's subject, lane (`batch`) and `payNo` when known, the shown review and the request (for resend), `sent at open`. Actions:
  `op resend`, cancel (a reviewed `UACancelNonce`), move, copy the op id. Flow: re-read on focus, `StateChanged`, `Lagged`; followed
  every 15 s while in flight; the quit wait (30 s, said on screen).
- **Confidential** (`vm/confidential.rs`, `View::Confidential`; features `zether`, `pqz`). A view of a UA account row per family:
  the decrypted balance (`Decrypted`: account, family, token, amount, block; kept per seed, dropped at lock; `Debug` prints the block
  only). Actions: balance read (Zether: token, pending; PQZ: token, key version), shield, transfer, unshield, roll over (each a form,
  review, confirm, activity row). Flow: form, proving (no key: a proof cannot be cancelled), review; `VerdictRefused` and
  `PqzSetMismatch` by code (the set by name). No action follows a decrypted value.
- **DEX** (`vm/dex.rs`, `View::Dex`; feature `dex`). Model `Dex`: account, chain, the markets, ticker, depth, trades and open
  orders as `path: value` lines (filtered), the pairs, the listed tokens (`None`: every pair token `unlisted`), the selection, the
  last placement's note. Actions: `dex markets|ticker|depth|trades|orders` reads, trade order (`dex prepare-trade-order`, a review
  with no quote, then `dex place`), cancel order, wrap order, cancel wrap (operations). Flow: reading, ready, a refused read by code;
  a placement's hash or code ("a gateway may hold it").
- **Admin** (`vm/admin.rs`; feature `admin`). One table of the GovernanceRouter's 63 entries (struct, entry point, row, CLI name,
  fields with their type class); one generic form per entry; a creation's review waits for its CREATE3 preview (salt word, proxy,
  instance). Actions: each entry's prepare, then the ordinary review.
- **Endpoints** (`vm/endpoints.rs`; CLI-TUI-06). Per profile: key, name, chain id, policy and what it tolerates, the RPC and gateway
  lists of `Endpoint` (index, label, class, host or label only, "decides" at index 0, the last failure the SDK's errors named).
  Actions: scroll. No URL in the model.
- **Settings** (`vm/settings.rs`; CLI-TUI-12). Read only: idle lock, look (colour, ASCII), key map, clipboard, default profile, each
  cap in force beside the build's ("lowered").
- **Vault** (`vm/vault.rs`, `View::Vault`; feature `pqvault`, plan T14 part A; CLI-PQV-04, CLI-PQV-08, CLI-PQV-11). A view of a UA
  account row. Model `Vault`: account, seed, key, chain, the instance (`At`: chain, chain id, contract, from the catalogue or
  `tui.toml`), the rows (`Row`: vault id, chain, creator, admins, members with their key ids, pending, verified, passphrase, admin),
  the selection by vault id, the unlocked vault's items (`Open`: items, selection by item id, the item shown, its selected field),
  a note, the scroll. `Item`: item id, version, type (none: unsupported, never acted on), title, fields of `pqvault-core`'s kinds (no table of
  the TUI's: a `Secret` one the crate's `Arc<SecretBytes>`, drawn as the placeholder until its reveal; a `Plain` one as inert
  text; each custom field as it declares itself; an `Opaque` one marked, never decoded; `Debug` silent), unreadable, the reveal
  and its 30 s. Actions: `pqvault instance`,
  `pqvault list`, unlock (the passphrase in a secret field), accept and decline (pending: nothing else), a new login or note, edit
  (a newer version on chain: the merge, reviewed again after the confirm), delete (a tombstone: "the bytes stay"), share, remove (the exposure, a passphrase change next), leave
  (not for the only member), change passphrase; each write the review of `pqvault-core`'s unsigned record and its quote
  (CLI-SDK-36), signed on the confirm, sent on it only within that quote, else after a second review of the fresh one
  (CLI-PQV-18). Flow: reading, listed, unlocked, an item, a revealed
  field; locked with the seed, at the idle deadline, hang-up and suspend.
- **Public topics** (`vm/topics.rs`, `View::Topics`; feature `pqchat`, plan T14 part C; CLI-TUI-31). A view of a UA account row.
  Model `Topics`: account, seed, key, UA, chain, the instance (`At`: chain, the newest PqChat instance the factory lists), the first
  level and the levels opened over it (`Step`: a `Level`, the selection by id, the scroll); `Level::List(Paged)` (every topic, an
  owner's, an author's entries, a topic's writers), `Level::Topic` (its posts and the replies opened under them, by parent),
  `Level::Entry` (its versions by page); `Paged`: the crate's list, its cursor (`start`), the page read; what was read by id
  (topics, entries, versions, scores with the user's vote, `ref` standings). Roles: an entry's author, depth, version count, its
  posted time and its latest edit's (UTC, ISO 8601, never localised) with an `edited` mark, each version's time (an edit marked), its
  `ref` standing (`unverified` until `resolve_ref` answers, the fault by name, a pinned content's version by number), its score (up
  and down, never combined), a body as inert text. Actions: `pqchat topic-page` next and previous, replies opened or closed, an
  entry opened, create and update a topic, set a writer, post, reply, edit, vote up, down, withdraw: each `pqchat-core`'s
  `Prepared`, reviewed unsigned, signed on `Ctrl-Y` (`pqchat confirm`) and relayed by the chain's gateways by default; `p` on the
  review chooses the payer's own transaction, sent on that confirm only within the reviewed quote, else after a second review
  ([CLI-PQC-21](pqchat-core.md#CLI-PQC-21); plan T14 part B1). Flow: reading the instance, a list, a topic, an entry; a level
  returned to read again.
- **Errors and palette** (`vm/mod.rs`): `NodeRefusal` (node code by pattern, detail on request, "raw text from the node"); the
  command palette over the screen's actions by CLI-style name; `Public` (the one copyable value: an account id or an op id).
