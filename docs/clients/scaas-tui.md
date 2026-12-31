# `scaas-tui`: the terminal front-end over `scaas-sdk`

`scaas-tui` is an interactive terminal program for SCaaS accounts, tokens, confidential tokens, the DEX and governance. It is a
front-end only: every call goes to `scaas-sdk` ([CLI-SDK-0001](scaas-sdk.md#CLI-SDK-0001)), which signs through `ua-rs` and talks through
`scaas-rpc`. It implements the screens of scaas-app's view-model contract as that contract's fourth front-end, beside Qt, Flutter and
the Rust UI. Status: **SPECIFIED**, nothing built (spec `docs/superpowers/specs/2026-11-17-scaas-tui.md`, reviewed by Fable on
2026-11-17 with every finding applied, its §18; plan `docs/superpowers/plans/2026-11-17-scaas-tui.md`; branch `scaas-tui`). The spec
is a frame: parts that depend on SDK sections not yet settled are marked there. Path when built: `clients/scaas-tui`. The secret
rules are claimed only on the platforms the plan gates (Linux, then macOS). UNAUDITED.

These rules live in their own doc, not in [scaas-sdk.md](scaas-sdk.md) or [app.md](app.md): the SDK doc holds the rules every app
inherits, `app.md` the browser console of a node; what a terminal adds (the screen, scrollback, escape sequences, SSH) belongs to this
one program. Rules marked owner below carry the owner's words only; every means and every proposal is in a rule of its own.

**Contents**

1. [Scope](#1-scope)
2. [Review and operations](#2-review-and-operations)
3. [The terminal](#3-the-terminal)
4. [Endpoints, profiles and limits](#4-endpoints-profiles-and-limits)
5. [Accessibility](#5-accessibility)
6. [Keys, clipboard and reveal](#6-keys-clipboard-and-reveal)

## 1. Scope

<a id="CLI-TUI-0001"></a>**CLI-TUI-0001** — **The TUI is a thin front-end over `scaas-sdk`, for SCaaS only** (owner 2026-11-09,
2026-11-17; SPECIFIED). One binary, working locally and over SSH, a thin layer over the same library API as the CLI and the app,
with no code path of its own: it calls `scaas-sdk` and nothing below it. It is the fourth front-end of scaas-app's view-model contract
(`app-common/viewmodel/`). SCaaS only: no native-chain app core and no Trust Wallet Core. It links the app cores `pqchat-core`
and `pqvault-core` (owner 2026-11-24, spec §16 Q-T2), each as a crate behind its own feature, so it has chat and vault screens; their
own rules hold in the TUI as in any app: every signature and key operation goes through the SDK, and no key reaches an app core
([CLI-PQC-0003](pqchat-core.md#CLI-PQC-0003), [CLI-PQC-0004](pqchat-core.md#CLI-PQC-0004), [CLI-PQV-0012](pqvault-core.md#CLI-PQV-0012)).

**Chat over Matrix and PqChat** (owner 2026-11-27; SPECIFIED): the TUI chats over plain Matrix too, its list holding Matrix rooms and
PqChat sessions as two row kinds that never mix ([CLI-PQC-0019](../decisions/CLI-PQC-0019.md)). Its Matrix client is the crate
`scaas-matrix` of this repository (PLANNED, [CLI-PQC-0020](../decisions/CLI-PQC-0020.md)), with Matrix end-to-end encryption, device
verification and recovery, every secret in a secret field; it replaces the spec's dependency on scaas-app's `app-matrix`. Each user
profile has its own Matrix: one `scaas-matrix` client per open profile, closed at a profile switch before the other opens.

**The view-model link** (owner 2026-11-27; SPECIFIED): the TUI pins a scaas-app commit of the view-model contract and replays its
flow fixtures in its tests, with no dependency on scaas-app: [CLI-TUI-0019](../decisions/CLI-TUI-0019.md).

<a id="CLI-TUI-0017"></a>**CLI-TUI-0017** — **The build and the process hold the TUI to the SDK's surface** (controller call; SPECIFIED).
The TUI links `scaas-sdk` as a crate and is its own one Rust library ([CLI-SDK-0012](scaas-sdk.md#CLI-SDK-0012)). It holds no
cryptography, transport, signer or byte format: everything it shows comes from an SDK call or event, everything it does is one. Its
build enables none of the SDK features `native-networks`, `raw-native`, `opaque-calls`, and at start it refuses to run when
`Sdk::features()` reports any of them. It is not the CLI `scaas` ([CLI-SDK-0017](scaas-cli.md#CLI-SDK-0017)): the CLI runs one call per
command for scripts and tests; the TUI is a session that follows events. Both use one data directory under the keystore's lock; the
TUI re-reads its activity list when that screen gains focus, since another process may change the SDK's state.

## 2. Review and operations

<a id="CLI-TUI-0002"></a>**CLI-TUI-0002** — **The signing screen shows every named field before anything is signed** (owner 2026-11-09;
SPECIFIED). For every operation the TUI shows each field of the SDK's review ([CLI-SDK-0008](scaas-sdk.md#CLI-SDK-0008)) by name with its
decoded value (`payNo` as UUID, `save`, and every other field), and the quote ([CLI-SDK-0009](scaas-sdk.md#CLI-SDK-0009)), before it
signs. A test holds that every field appears on screen. How the screen proves the user saw them is
[CLI-TUI-0008](#CLI-TUI-0008).

<a id="CLI-TUI-0008"></a>**CLI-TUI-0008** — **Confirm is a deliberate key at a settled prompt, after every line of this review and this
quote was drawn** (controller call; SPECIFIED). (1) What was seen is a set of rendered lines, counted only when drawn in a completed
frame, keyed to the `Prepared::id()` and the quote shown; a new quote, a new path or a new prepared value voids it. (2) The review
scrolls by line or page only, never jumps to the end; a field taller than the view scrolls in sub-pages and is never unrenderable.
(3) On entering review, quote and confirm the input queue is drained; a confirm key counts only when it arrives after the frame that
drew the last unseen line, the quote and the confirm prompt, and after a settle interval (500 ms). (4) A paste never acts as keys; an
unbracketed burst of keys is taken as a paste in forms, and no newline inside it submits. (5) The confirm key is one no form uses;
auto-repeat never confirms. (6) Confirm is dead while anything covers the prompt (help, a node-detail popup, an error line, the
too-small message) or the last completed frame did not show it. (7) Events change models, never focus; a list selection follows the
row's id, not its index. (8) Values are drawn whole (no ellipsis in an address, id, amount or hash), string values through the
value filter of [CLI-TUI-0005](#CLI-TUI-0005); for every token or market an operation touches the review shows its address whole and its
`unlisted` mark. The TUI has no input that signs a digest, raw bytes or an undecoded call.

<a id="CLI-TUI-0003"></a>**CLI-TUI-0003** — **Every write starts from a user action; operation states and their ends are the SDK's**
(follows [CLI-SDK-0018](scaas-sdk.md#CLI-SDK-0018); SPECIFIED). Two classes, each with its own ends: a relayed operation ends only
`Landed`, `Consumed` or `Expired`, and a failed or replaced self-relay transaction for it stays in flight with the SDK's detail; an EVM
native send ends on its transaction's own terminal facts (`Final`, `Replaced` from a decisive read). The TUI never shows an operation
as failed or dead while it may still land. Resend (the same signed bytes, shown with the stored operation's fields beside the new
quote) and cancel (a new operation on the lane, reviewed like any other) are the user's actions only. Nothing is sent, resent, rolled
over or cancelled by a timer, an event or a decrypted value; the only automatic action is locking.

<a id="CLI-TUI-0009"></a>**CLI-TUI-0009** — **After confirm a payment has two outcomes only, nothing signed or an activity row, and a UA registration the further ones of the Changes below; a second
operation on a busy lane or `payNo` is blocked** (controller call; SPECIFIED). An error before the SDK wrote the operation's row
returns to the review with the words "nothing was signed". Once a row exists the result is that row in the activity list, in flight
whatever the send did; no error dialog is drawn for it. The form shows the in-flight operations of its lane and refuses a second one
with the same `payNo` or on the same lane while one is in flight, offering wait, resend or cancel. Quit and hang-up wait, bounded
(30 s) and said on screen, for every signed row to reach `sent`, then lock and exit; on start the rows the SDK sent at open are listed
first.

**Change (controller call 2026-12-13, the owner may override; follows the owner's ruling of 2026-12-13 that a registration is reviewed with its quote, then signed, then sent write by write; SPECIFIED).** A UA registration has a third outcome. `prepare_register` signs on the device after the review's confirm and before any operation row exists, and each write is then quoted and confirmed on its own. A cancel or an error after those signatures and before a write's row returns to the review with the signatures made (the registration's PoP and the number of payment KEM records, "no payment KEM record was signed" when none was carried), the writes already sent as their activity rows, and the words "signed on this device, not sent" for the writes dropped, which holds because no signed calldata leaves the device before a write's own confirm ([CLI-SDK-0030](../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13); "nothing was signed" only where the registration's writes carried no signature (a UA that misses only a cache part, its stored proof or its KEM fill). Before `prepare_register` the first outcome holds unchanged.

**Change (2026-12-29, two readings of the Change above confirmed against the SDK; SPECIFIED).** (1) `prepare_register` that ends in `AuthenticatorRefused` or `WalletLocked` part-way through its signatures is neither "nothing was signed" nor "signed on this device, not sent": a signature may have been made and is dropped with the call. The review says "not signed whole: no signature is kept and nothing was sent". That holds because the SDK returns no partly signed value (the reviewed value stays and is signed again from the start, `prepare_register`), and no request before a write's own confirm carries a signature byte ([CLI-SDK-0030](../decisions/CLI-SDK-0030.md)). (2) A later write's quote is asked only once the write before it has landed: its unsigned check and its estimate revert before that (`quote_registry_write`), so the TUI shows a later write as waiting and asks no quote for it until then.

<a id="CLI-TUI-0010"></a>**CLI-TUI-0010** — **A panic, or `Internal` from the SDK, ends the process after the terminal is restored**
(controller call; SPECIFIED). The panic hook restores the terminal, clears it, prints only the panic's location and aborts the process
(no unwind, no further drawing); the SDK's rows survive by its write ahead. An `Internal` error from any SDK call or task makes the TUI
lock all seeds, restore and clear the terminal, and exit. The TUI never draws or reads input after the terminal mode was restored.

## 3. The terminal

<a id="CLI-TUI-0004"></a>**CLI-TUI-0004** — **No secret on screen, in scrollback, on the clipboard or in a log** (owner 2026-11-09;
SPECIFIED). A passphrase, imported words or a key is never drawn, never kept in a terminal's scrollback, never put on the clipboard
and never written to a log. The one exception is a new seed's words, shown once ([CLI-SDK-0004](scaas-sdk.md#CLI-SDK-0004),
[CLI-SGN-0011](signers-clientkeys.md#CLI-SGN-0011)), under [CLI-TUI-0015](#CLI-TUI-0015). The means are [CLI-TUI-0016](#CLI-TUI-0016).

<a id="CLI-TUI-0016"></a>**CLI-TUI-0016** — **The means that keep secrets off the terminal** (controller call; SPECIFIED). A secret field
draws a fixed placeholder that does not change with input (no characters, no mask, no length) and reads into a fixed-capacity zeroed
buffer, then the SDK's `SecretBytes` ([CLI-SDK-0002](scaas-sdk.md#CLI-SDK-0002)); never argv, the environment or the config. In a text or
secret field every printable key is input; only `Esc`, `Tab` and `Enter` leave it, and the footer names the mode. Drawing is in the
alternate screen; leaving a secret screen overwrites its cells, homes the cursor and draws two full frames. A scrollback purge runs
only where the alternate screen is not confirmed, right after a reveal and with the user's consent, never at exit when it worked. Every
exit path the process handles (quit, `SIGHUP`, `SIGTERM`, panic) restores and clears the terminal; `SIGTSTP` locks all seeds and clears
before stopping. The idle lock is a deadline on a clock that keeps running across suspend, checked at each tick and at `SIGCONT`. On
`SeedLocked` the view models drop that seed's decrypted values, forms, prepared values and quotes before the next frame. Core dumps
off (`RLIMIT_CORE` 0; on Linux `PR_SET_DUMPABLE` 0, on macOS `PT_DENY_ATTACH`). The window title is never set from data. Logs only with
`--log`, a file created `0600`, appended, no symlink followed, carrying no form value. Not covered, stated: `SIGKILL`, `SIGSTOP`, a
stack overflow or an abort in a dependency (the screen and the tty mode stay as they were), recorders of the byte stream and typed
input, the draw path's own copies of the reveal.

<a id="CLI-TUI-0005"></a>**CLI-TUI-0005** — **Text the TUI did not write is drawn through an allow-list, typed so no screen can skip it**
(controller call; SPECIFIED). Outside text (from a chain, a node, a profile, the keystore's labels) has its own type, and render
functions take no other string from outside. Names and symbols from a chain or a node pass printable ASCII only; anything else is
drawn as a visible escape (`\u{202E}`). Seed and account labels may keep letters, numbers, punctuation, symbols and spaces of known
width, no format characters. Every such text is bounded (64 bytes for a name, 256 for a node's `detail`). A review or quote value is
never bounded or stripped: a character the filter would drop is drawn as an escape and the row is marked "contains hidden
characters". `://` in outside text is drawn broken so no terminal links it. Marks (`unlisted`, `unverified`) are drawn before the
outside string at a fixed column. A node `code` is shown only when it matches `[A-Za-z0-9_]{1,64}`, else `<invalid code>`. Errors are
shown by the SDK's `code` with the TUI's own message ([CLI-SDK-0013](scaas-sdk.md#CLI-SDK-0013)); a node's `detail` only on request,
marked as raw text from the node. Text printed outside the screen (start-up refusals) goes through the same filter.

## 4. Endpoints, profiles and limits

<a id="CLI-TUI-0011"></a>**CLI-TUI-0011** — **Release profiles are integrity-pinned; a profile file from the command line exists only in
a development build, under a banner** (controller call; SPECIFIED). The release's chain profiles ([CLI-SDK-0015](scaas-sdk.md#CLI-SDK-0015))
are compiled into the binary, or shipped beside it with a digest the binary pins; a profile that does not match is refused. The
option `--profiles <file>` exists only in a build with the feature `dev-profiles`; such a session draws a fixed banner with the file's
digest on every screen and on the review.

<a id="CLI-TUI-0012"></a>**CLI-TUI-0012** — **Fee and gas caps come from the build, may be lowered and never raised, and are shown on the
quote** (controller call; SPECIFIED). The SDK's `Limits` (`max_fee_per_gas`, `max_gas`, `max_regular_gas`, `max_cost`) are compiled defaults per
profile; the TUI's config may lower each, never raise it, and never takes one from an endpoint. The quote shows the caps that apply
beside the quoted values; above them the SDK refuses (`FeeAboveCap`; a gas cap `GasAboveTxCap`). Forward note (SPECIFIED, with user profiles,
[CLI-UPR-0011](scaas-sdk.md#CLI-UPR-0011)): the lowered caps live in the profile's settings, not `tui.toml`.

<a id="CLI-TUI-0006"></a>**CLI-TUI-0006** — **The user may add named endpoints; the TUI discovers none and shows no full URL** (follows
[ARCH-POS-0015](../decisions/ARCH-POS-0015.md); the no-discovery narrowing is a proposal, owner may override; SPECIFIED). A local overlay,
one file for the CLI and the TUI (spec Q-T8), holds separate RPC and gateway lists of `named` endpoints, appended to a profile's list
unless an endpoint is marked `first`, which the endpoints screen shows as "decides" ([CLI-RPC-0004](scaas-rpc.md#CLI-RPC-0004)). The
overlay may strengthen a profile's policy (`failover` to `strict_majority`, [CLI-RPC-0005](scaas-rpc.md#CLI-RPC-0005)), never weaken it,
and cannot remove a pinned endpoint, change a contract or `chain_uid`, or add a token, DEX or verifier. Fan-out to gateways is the
profile's value, shown on the quote. The TUI finds no endpoint at run time, which narrows ARCH-POS-0015's three classes to `named` and
`default`. An endpoint is shown by its index, label, class and host (userinfo dropped, an IDN as punycode, or the label only), never
its full URL ([CLI-RPC-0011](scaas-rpc.md#CLI-RPC-0011)). A credential is named by a file (preferred; refused when group- or
world-readable) or an environment variable, never written as a value, never stored in the keystore or the SDK's state. Forward
note (SPECIFIED, when user profiles are built: [CLI-UPR-0011](scaas-sdk.md#CLI-UPR-0011)): the overlay becomes the profile's sealed
settings, one per user profile, under these rules unchanged.

## 5. Accessibility

<a id="CLI-TUI-0007"></a>**CLI-TUI-0007** — **Every screen works by keyboard alone, without colour and on a plain terminal**
(controller call; SPECIFIED). No meaning is carried by colour alone: every state also has a word or a symbol. `NO_COLOR` and a
monochrome setting turn colour off; an ASCII setting replaces box-drawing and symbol characters. Every action has a key shown in the
footer; outside a text field keys are commands, inside one they are input (CLI-TUI-0016). No mouse is needed. Below 80 × 24 the TUI
shows only a message asking for a larger terminal.

<a id="CLI-TUI-0018"></a>**CLI-TUI-0018** — **Two key maps, `basic` by default and `vim` as an option; no prefix keys** (owner 2026-11-24;
SPECIFIED).
- **`keymap = "basic"`, the default, is modeless:**
  - movement: the arrows, `Tab` / `Shift-Tab`, `PgUp` / `PgDn`, `Home` / `End`;
  - `Enter` opens and `Esc` goes back;
  - `/` searches, `Ctrl-P` opens the command palette, `?` opens help.
- **`keymap = "vim"`, chosen in the config, adds:** `h j k l`, `gg` / `G`, `Ctrl-D` / `Ctrl-U` and `:` commands.
- **The same under both maps:**
  - inside a text field every printable key is input (CLI-TUI-0007, CLI-TUI-0016), so there is no modal editing in fields;
  - a secret field and the confirm screen behave alike;
  - the confirm key is `Ctrl-Y` on the confirm screen only (CLI-TUI-0008).
- **Footer:** it lists the current screen's keys under either map.
- **Never bound:**
  - prefix sequences in the manner of tmux;
  - `Ctrl-B` (tmux) and `Ctrl-A` (screen);
  - `Ctrl-S` / `Ctrl-Q` (flow control) and `Ctrl-\`.
- **Never needed** (each may be a second key, never the only one): `Alt` combinations and function keys, which break over SSH and
  on macOS terminals.
- **`Ctrl-Z`** locks the secret screens before the process suspends (CLI-TUI-0016).

## 6. Keys, clipboard and reveal

No proposal awaits the owner here: Q-T5, Q-T6 and Q-T7 were agreed on 2026-11-24 and Q-T2 answered yes the same day (spec §16).

<a id="CLI-TUI-0013"></a>**CLI-TUI-0013** — **The one native key is an EVM payer key, through the SDK** (owner 2026-11-24, spec Q-T5;
SPECIFIED). The TUI shows the EVM payer key the SDK's self-relay needs (its address, balance, the "linked on chain to the subject" line)
and offers the SDK's EVM native send; no other native network. The native send stays out of the build until the SDK reports its ends
in `OpState` as CLI-TUI-0003's second class.

<a id="CLI-TUI-0014"></a>**CLI-TUI-0014** — **The clipboard holds public values only, and only when the user turns it on** (owner
2026-11-24, spec Q-T6; SPECIFIED). Off by default. When turned on in the config, a key copies one public value (a UA id, an address, an
operation's digest) by OSC 52; no other value can be copied. Forward note (SPECIFIED, with user profiles,
[CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016)): the opt-in lives in the profile's settings, and a value the TUI copied is cleared when the
profile locks or switches.

<a id="CLI-TUI-0015"></a>**CLI-TUI-0015** — **A seed's words are revealed only after the user types `reveal`, with a warning where the
screen may be recorded** (owner 2026-11-24, spec Q-T7; SPECIFIED). The reveal screen always asks for the typed word `reveal`. It adds a warning
when the session looks remote or multiplexed (`SSH_CONNECTION`, `SSH_TTY`, `TMUX`, `STY`) or the terminal does not confirm the
alternate screen; these are hints, not a guarantee. Leaving the reveal follows [CLI-TUI-0016](#CLI-TUI-0016).
