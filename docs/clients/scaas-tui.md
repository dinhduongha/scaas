# `scaas-tui`: the terminal front-end over `scaas-sdk`

`scaas-tui` is an interactive terminal program for SCaaS accounts, tokens, confidential tokens, the DEX and governance. It is a
front-end only: every call goes to `scaas-sdk` ([CLI-SDK-0001](scaas-sdk.md#CLI-SDK-0001)), which signs through `ua-rs` and talks through
`scaas-rpc`. It implements the screens of scaas-app's view-model contract as that contract's fourth front-end, beside Qt, Flutter and
the Rust UI. Status: **BUILT in part**, UNAUDITED (plan T0 to T11, T14, T15; S1 to S8 of
`docs/superpowers/plans/2026-12-28-scaas-tui-onto-dev.md`): each rule below carries its own tag, BUILT only where its code and tests exist, with what
is not built named; of the chat screens (plan T14 part B), the Matrix rooms and the PqChat sessions of `groupMode` 0 and 1 (TreeKEM)
are built. Spec `docs/superpowers/specs/2026-11-17-scaas-tui.md` (reviewed by Fable on
2026-11-17 with every finding applied, its §18); plan `docs/superpowers/plans/2026-11-17-scaas-tui.md`; gate rows
`clients/scaas-tui/runs/2026-11-17-scaas-tui-summary.txt`. The spec is a frame: parts that depend on SDK sections not yet settled
are marked there, and what the TUI asks of the SDK is one list in its §15 (D9, D10). Path: `clients/scaas-tui`. The secret
rules are claimed only on the platforms the plan gates (Linux, then macOS). UNAUDITED.

These rules live in their own doc, not in [scaas-sdk.md](scaas-sdk.md) or [app.md](app.md): the SDK doc holds the rules every app
inherits, `app.md` the browser console of a node; what a terminal adds (the screen, scrollback, escape sequences, SSH) belongs to this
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

<a id="CLI-TUI-0001"></a>**CLI-TUI-0001** — **The TUI is a thin front-end over `scaas-sdk`, for SCaaS only** (owner 2026-11-09, 2026-11-17;
BUILT except "over SSH" by mosh (the T1 verify record's manual check, row 7),
UNAUDITED: `tests/feature_tree.rs`, `tests/pty.rs`, `tests/vault.rs` (plan T14 part A), `tests/topics.rs` (part C), `tests/chat.rs` (part B1), `tests/sessions.rs` (part B2), `tests/e2e_vault.rs` (the vault on anvil)). One binary, working locally and over SSH, a thin layer over the
same library API as the CLI and the app, with no code path of its own: it calls `scaas-sdk` and nothing below it. It is the fourth
front-end of scaas-app's view-model contract (`app-common/viewmodel/`). SCaaS only: no native-chain app core and no Trust Wallet Core.
It links the app cores `pqchat-core` and `pqvault-core` (owner 2026-11-24, spec §16 Q-T2), each as a crate behind its own feature, so
it has chat and vault screens; chat covers sessions of `groupMode` 0 and 1 and the public topics, read and write (owner 2026-11-26,
[CLI-TUI-0031](../decisions/CLI-TUI-0031.md)); their own rules hold in the TUI as in any app: every signature and key operation goes
through the SDK, and no key reaches an app core ([CLI-PQC-0003](pqchat-core.md#CLI-PQC-0003), [CLI-PQC-0004](pqchat-core.md#CLI-PQC-0004),
[CLI-PQV-0012](pqvault-core.md#CLI-PQV-0012)).

**Chat over Matrix and PqChat** (owner 2026-11-27; BUILT for the Matrix rooms, UNAUDITED: plan T14 part B1, `tests/chat.rs`
(the login with the password in a secret field, the room list with pending PqChat sessions first, a room's timeline and compose,
the device verification by SAS, the recovery key in a secret field; their Synapse end-to-end run is part B3, whose multi-PTY harness is BUILT, UNAUDITED: part B3a, `tests/group.rs` over `tests/support/group.rs`, two instances signed in to one Synapse on one anvil, both byte streams scanned, gate `tui-group`); BUILT for the PqChat
sessions of `groupMode` 0, UNAUDITED: part B2, `tests/sessions.rs` (found from state, previewed, accepted or declined, opened,
written, created, rekeyed, a member removed, left, the wraps left sent), [decisions.md](../decisions.md) §42, the B2 calls; BUILT for `groupMode` 1 in the view, its forms and the `Topics` layer, UNAUDITED: part B2c, `tests/chat.rs` (tree rows offer tree actions only, the compromise warning drawn on preview and open), every commit with its path (decisions §42, the B2c calls); its anvil run, `tests/group.rs` `tree_session`, gate `tui-tree-chain`, green at `f9c87acc7`): the TUI chats over plain Matrix too, its list holding Matrix rooms and
PqChat sessions as two row kinds that never mix ([CLI-PQC-0019](../decisions/CLI-PQC-0019.md)). Its Matrix client is the crate
`scaas-matrix` of this repository ([scaas-matrix.md](scaas-matrix.md), [CLI-PQC-0020](../decisions/CLI-PQC-0020.md)), under the feature `pqchat` (one Matrix stack, [decisions.md](../decisions.md) §42, the B1 calls (g)), with Matrix end-to-end encryption, device
verification and recovery, every secret in a secret field; it replaces the spec's dependency on scaas-app's `app-matrix`. Each user
profile has its own Matrix: one `scaas-matrix` client per open profile, closed at a profile switch before the other opens.

**The view-model link** (owner 2026-11-27; SPECIFIED): the TUI pins a scaas-app commit of the view-model contract and replays its
flow fixtures in its tests, with no dependency on scaas-app: [CLI-TUI-0019](../decisions/CLI-TUI-0019.md).

**The PTY acceptance, part B3** (owner 2026-11-28, [CLI-TUI-0032](../decisions/CLI-TUI-0032.md)): the real binary on
pseudo-terminals over local nodes, every byte stream scanned. BUILT, UNAUDITED, for the seed lifecycle across two instances
(`tests/pty.rs` `seed_lifecycle`), the node list (a dead endpoint failed over, a strict majority over two disagreeing nodes
refused by name) with a chain-profile switch while running (`tests/group.rs` `b3_node_list`) and a PQ UA's registration through
the TUI (`b3_register`: FN-DSA-512 with its KEM key, the second ask refused by name), gate `tui-b3-chain`, and a Normal token's
admin and holder sides through the admin forms (`b3_tokens`: mint to a UA, a holder's mint refused at the payer's simulation, a
role granted and revoked, a mint, a burn and a transfer on ids by a native admin; gate `tui-b3-tokens`, feature `admin`; green at `79bc152cf`, with `mtxRevokeRole`'s gas row measured again on a holder);
SPECIFIED for the rest (decisions §42, the B3 Changes: what waits, and on what; the router's creation and a PQ UA's own token
writes wait for the SDK's gas rows, Change (j)).

<a id="CLI-TUI-0017"></a>**CLI-TUI-0017** — **The build and the process hold the TUI to the SDK's surface** (controller call; BUILT,
UNAUDITED: `tests/feature_tree.rs`, `start_refuses_feature_bits` in `tests/term.rs` and `tests/pty.rs`, `activity_reread_on_focus`).
The TUI links `scaas-sdk` as a crate and is its own one Rust library ([CLI-SDK-0012](scaas-sdk.md#CLI-SDK-0012)). It holds no cryptography,
transport, signer or byte format: everything it shows comes from an SDK call or event, everything it does is one. Its build enables
none of the SDK features `native-networks`, `raw-native`, `opaque-calls`, and at start it refuses to run when `Sdk::features()` reports
any of them. It is not the CLI `scaas` ([CLI-SDK-0017](scaas-cli.md#CLI-SDK-0017)): the CLI runs one call per command for scripts and
tests; the TUI is a session that follows events. Both use one data directory under the keystore's lock; the TUI re-reads its activity
list when that screen gains focus, since another process may change the SDK's state.

## 2. Review and operations

<a id="CLI-TUI-0002"></a>**CLI-TUI-0002** — **The signing screen shows every named field before anything is signed** (owner 2026-11-09;
BUILT for every operation the TUI offers, UNAUDITED: `tests/review.rs` (`review_shows_every_field`, `review_complete_both_ways`, one
`review_complete_<entry>` per entry), `tests/admin.rs`, `tests/e2e.rs` on `anvil`; the SDK entries not offered are named in
[decisions.md](../decisions.md) §42 under CLI-TUI-0002). For every operation the TUI shows each field of the SDK's review
([CLI-SDK-0008](scaas-sdk.md#CLI-SDK-0008)) by name with its decoded value (`payNo` as UUID, `save`, and every other field), and the quote
([CLI-SDK-0009](scaas-sdk.md#CLI-SDK-0009)), before it signs. A test holds that every field appears on screen. How the screen proves the
user saw them is [CLI-TUI-0008](#CLI-TUI-0008).

<a id="CLI-TUI-0008"></a>**CLI-TUI-0008** — **Confirm is a deliberate key at a settled prompt, after every line of this review and this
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
value filter of [CLI-TUI-0005](#CLI-TUI-0005); for every token or market an operation touches the review shows its address whole and its
`unlisted` mark. The TUI has no input that signs a digest, raw bytes or an undecoded call.

<a id="CLI-TUI-0003"></a>**CLI-TUI-0003** — **Every write starts from a user action; operation states and their ends are the SDK's**
(follows [CLI-SDK-0018](scaas-sdk.md#CLI-SDK-0018); BUILT, UNAUDITED, except the resend of a row read from the SDK's state (no quote of a
stored operation in the SDK: refused, wait and cancel offered): `tests/activity.rs`, `native_send_ends`,
`no_action_from_a_decrypted_value`). Two classes, each with its own ends: a relayed operation ends only
`Landed`, `Consumed` or `Expired`, and a failed or replaced self-relay transaction for it stays in flight with the SDK's detail; an EVM
native send ends on its transaction's own terminal facts (`Final`, `Replaced` from a decisive read). The TUI never shows an operation
as failed or dead while it may still land. Resend (the same signed bytes, shown with the stored operation's fields beside the new
quote) and cancel (a new operation on the lane, reviewed like any other) are the user's actions only. Nothing is sent, resent, rolled
over or cancelled by a timer, an event or a decrypted value; the only automatic action is locking.

**Asked of the SDK, PLANNED** (noted 2026-12-31 with the review's fixes; no promise of this round, nothing built): an operation's lane and nonce stand in the SDK's own row and are not public (`OpItem` gives the id, the entry, the stored state and the landed block). A public read of them would end the "lane not known" case for the rows of this device; a public read of a lane's next nonce would let a cancel's review always name the nonce. Until then the TUI says what it cannot tell ([the cancel's review](#cancel-way-out)).

<a id="CLI-TUI-0009"></a>**CLI-TUI-0009** — **After confirm a payment has two outcomes only, nothing signed or an activity row, and a UA registration the further ones of the Changes below; a second
operation on a busy lane or `payNo` is blocked** (controller call; BUILT, UNAUDITED: `tests/activity.rs`, `nothing_signed_says_so` and
`send_failure_is_a_row` in `tests/review.rs`, `quit_waits_for_sent` in `tests/pty.rs`). An error before the SDK wrote the operation's
row returns to the review with the words "nothing was signed". Once a row exists the result is that row in the activity list, in flight
whatever the send did; no error dialog is drawn for it. The form shows the in-flight operations of its lane and refuses a second one
with the same `payNo` or on the same lane while one is in flight, offering wait, resend or cancel. Quit and hang-up wait, bounded (30
s) and said on screen, for every signed row to reach `sent`, then lock and exit; on start the rows the SDK sent at open are listed
first.

**Change (controller call 2026-12-13, the owner may override; follows the owner's ruling of 2026-12-13 that a registration is reviewed with its quote, then signed, then sent write by write; BUILT on branch `scaas-tui` (`5f982688e`), UNAUDITED: `tests/review.rs` `registration_reviewed_then_signed`, `registration_third_outcome`, `registration_nothing_signed_only_when_true`, `registration_stored_meanwhile`).** A UA registration has a third outcome. `prepare_register` signs on the device after the review's confirm and before any operation row exists, and each write is then quoted and confirmed on its own. A cancel or an error after those signatures and before a write's row returns to the review with the signatures made (the registration's PoP and the number of payment KEM records, "no payment KEM record was signed" when none was carried), the writes already sent as their activity rows, and the words "signed on this device, not sent" for the writes dropped, which holds because no signed calldata leaves the device before a write's own confirm ([CLI-SDK-0030](../decisions/CLI-SDK-0030.md)'s Change of 2026-12-13); "nothing was signed" only where the registration's writes carried no signature (a UA that misses only a cache part, its stored proof or its KEM fill). Before `prepare_register` the first outcome holds unchanged.

**Change (2026-12-29, two readings of the Change above confirmed against the SDK; BUILT with it, UNAUDITED, the same tests).** (1) `prepare_register` that ends in `AuthenticatorRefused` or `WalletLocked` part-way through its signatures is neither "nothing was signed" nor "signed on this device, not sent": a signature may have been made and is dropped with the call. The review says "not signed whole: no signature is kept and nothing was sent". That holds because the SDK returns no partly signed value (the reviewed value stays and is signed again from the start, `prepare_register`), and no request before a write's own confirm carries a signature byte ([CLI-SDK-0030](../decisions/CLI-SDK-0030.md)). (2) A later write's quote is asked only once the write before it has landed: its unsigned check and its estimate revert before that (`quote_registry_write`), so the TUI shows a later write as waiting and asks no quote for it until then.

<a id="cancel-way-out"></a>**Change (controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; BUILT, UNAUDITED).** **A row that is not known does not block a lane's cancel, and a cancel's review says what it cancels.** Old (plan T5, second half): a row whose chain, account or lane is not known blocked every lane of its account, and a cancel's own lane was checked like any other operation's; so with such a row in flight the cancel, the one way out, was refused by it, against [CLI-TUI-0003](#CLI-TUI-0003)'s "wait and cancel stay". New: such a row still blocks every other operation of its account (fail closed), and does not block a lane's cancel (`mtxCancelNonce`, `mtxCancelNonceFor`): a cancel moves no token, and at the nonce it spends only one of the two lands. A cancel on a lane where an operation is known to be in flight is refused as before, with wait, resend and that operation's own cancel offered. The cancel's review names the lane it raises; the nonce, where an operation known in flight on that lane tells it, else the words "its next nonce, not known on this device"; that every operation signed on this lane and not landed is cancelled with it; and the operations known in flight there. Tests (required): an unknown row in flight, a pay refused and a cancel reviewed (the control: a known row on the cancel's lane refuses it); the review's four statements, with and without a known nonce. Mutants: the unknown row blocking the cancel; a known busy lane letting the cancel through; the review without "every operation signed on this lane".

<a id="CLI-TUI-0010"></a>**CLI-TUI-0010** — **A panic, or `Internal` from the SDK, ends the process after the terminal is restored**
(controller call; BUILT, UNAUDITED: `panic_aborts`, `guard_restores_on_handled_exits`, `error_never_exits`; the runtime's
threads 8 MiB stacks). The panic hook restores the terminal, clears it, prints only the panic's location and aborts the process
(no unwind, no further drawing); the SDK's rows survive by its write ahead. An `Internal` error from any SDK call or task makes the TUI
lock all seeds, restore and clear the terminal, and exit. The TUI never draws or reads input after the terminal mode was restored.

## 3. The terminal

<a id="CLI-TUI-0004"></a>**CLI-TUI-0004** — **No secret on screen, in scrollback, on the clipboard or in a log** (owner 2026-11-09; BUILT
except the manual checks on xterm, VTE, GNU `screen` and mosh (the T1 verify record, rows 4, 5b, 7), UNAUDITED: `secret_scan`,
`reveal_shown_only_in_reveal` in `tests/pty.rs`, the canary scan of `tests/e2e.rs`, `secret_never_copied`,
`decrypted_balance_not_logged`). A passphrase, imported words or a key is never drawn, never kept in a terminal's scrollback, never put
on the clipboard and never written to a log. The one exception is a new seed's words, shown once
([CLI-SDK-0004](scaas-sdk.md#CLI-SDK-0004), [CLI-SGN-0011](signers-clientkeys.md#CLI-SGN-0011)), under [CLI-TUI-0015](#CLI-TUI-0015). The means are
[CLI-TUI-0016](#CLI-TUI-0016). **The user is told before the words are made** (controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; BUILT, UNAUDITED): the screen says, before Generate and again at the reveal gate, that the words are shown once and that leaving before they are written down means making a new seed; a seed left before its check passed says so too. The rule "shown once" is unchanged.

<a id="CLI-TUI-0016"></a>**CLI-TUI-0016** — **The means that keep secrets off the terminal** (controller call; BUILT on Linux except the
manual checks of the T1 verify record (rows 4, 5b and 7: xterm, VTE, GNU `screen`, mosh) and macOS (`PT_DENY_ATTACH` comes with the
macOS gate), UNAUDITED: `tests/seeds.rs`, `tests/pty.rs`, `core_dumps_off`, `decrypted_forgotten_at_lock`). A secret field draws its
state in one word, in parentheses, and nothing of what it holds (no characters, no mask, no length): `(empty)` or `(filled)`, and where a stored secret is
edited `(unchanged)`, `(replaced)` or `(will be erased)`. It reads into a fixed-capacity zeroed buffer,
then the SDK's `SecretBytes` ([CLI-SDK-0002](scaas-sdk.md#CLI-SDK-0002)); never argv, the environment or the config. A form that
comes back to take keys (from its review, after a refusal, or refused on itself) has every passphrase, hidden name and other secret
field wiped, with the focus on the first one; its plain fields stay, and so do the words of a seed import, which stay drawn as `filled` and are wiped when the form closes. A lock of any seed closes an open
seed import form and wipes its words. The idle lock, `Ctrl-Z` and `SIGTSTP` close every open form, one of no seed yet included and with no seed unlocked;
one seed's own lock closes that seed's forms and a seed import's, and of any other open form it wipes the secret fields and leaves the form open (`a_lock_wipes_every_open_form`).
What is typed is never added to a secret that is not seen: a stored secret is not copied into its field (controller calls 2027-01-02, the
review of plan slice S9a; owner: no, the owner may override; BUILT, UNAUDITED: `a_form_that_comes_back_holds_no_secret`,
`an_edit_replaces_keeps_or_erases_a_secret`, `a_title_edit_keeps_the_password`). In a text or secret
field every printable key is input; only `Esc`, `Tab` and `Enter` leave it, and the footer names the mode. Drawing is in the alternate
screen; leaving a secret screen overwrites its cells, homes the cursor and draws two full frames. A scrollback purge runs only where
the alternate screen is not confirmed, right after a reveal and with the user's consent, never at exit when it worked. Every exit path
the process handles (quit, `SIGHUP`, `SIGTERM`, panic) restores and clears the terminal; `SIGTSTP` locks all seeds and clears before
stopping; `Ctrl-Z` too (in raw mode it is a key and no signal, so the TUI raises `SIGTSTP` itself on it, and no screen binds it). Every lock of a seed also drops the entropy held for that new seed's backup, so its words are not shown again (both: controller call 2026-12-31, the review of `scaas-tui` of that day; owner: no, the owner may override; BUILT, UNAUDITED). The idle lock is a deadline on a clock that keeps running across suspend, checked at each tick and at `SIGCONT`. On
`SeedLocked` the view models drop that seed's decrypted values, forms, prepared values and quotes before the next frame. Core dumps off
(`RLIMIT_CORE` 0; on Linux `PR_SET_DUMPABLE` 0, on macOS `PT_DENY_ATTACH`). The window title is never set from data. Logs only with
`--log`, a file created `0600`, appended, no symlink followed, carrying no form value. Not covered, stated: `SIGKILL`, `SIGSTOP`, a
stack overflow or an abort in a dependency (the screen and the tty mode stay as they were), recorders of the byte stream and typed
input, the draw path's own copies of the reveal.

<a id="CLI-TUI-0005"></a>**CLI-TUI-0005** — **Text the TUI did not write is drawn through an allow-list, typed so no screen can skip it**
(controller call; BUILT, UNAUDITED: `tests/text.rs`, `hidden_characters_escaped`, `errors_by_code`, `dex_read_text_inert`,
`confidential_view_inert`). Outside text (from a chain, a node, a chain profile, the keystore's labels) has its own type, and render
functions take no other string from outside. Names and symbols from a chain or a node pass printable ASCII only; anything else is
drawn as a visible escape (`\u{202E}`). Seed and account labels may keep letters, numbers, punctuation, symbols and spaces of known
width, no format characters. Every such text is bounded (64 bytes for a name, 256 for a node's `detail`). A review or quote value is
never bounded or stripped: a character the filter would drop is drawn as an escape and the row is marked "contains hidden
characters". `://` in outside text is drawn broken so no terminal links it. Marks (`unlisted`, `unverified`) are drawn before the
outside string at a fixed column. A node `code` is shown only when it matches `[A-Za-z0-9_]{1,64}`, else `<invalid code>`; an answer that holds no code at all is drawn "it gave no code (HTTP n)", with its HTTP status (controller call 2027-01-01; BUILT, UNAUDITED). Errors are
shown by the SDK's `code` with the TUI's own message ([CLI-SDK-0013](scaas-sdk.md#CLI-SDK-0013)); a node's `detail` only on request,
marked as raw text from the node. Text printed outside the screen (start-up refusals) goes through the same filter.

## 4. Endpoints, chain profiles and limits

<a id="CLI-TUI-0011"></a>**CLI-TUI-0011** — **Release chain profiles are integrity-pinned; a chain profile file from the command line exists only in a
development build, under a banner** (controller call; BUILT, UNAUDITED: `profiles_pinned`). The release's chain profiles
([CLI-SDK-0015](scaas-sdk.md#CLI-SDK-0015)) are compiled into the binary, or shipped beside it with a digest the binary pins; a chain profile
that does not match is refused. The option `--chain-profiles <file>` exists only in a build with the feature `dev-chain-profiles`; such a session
draws a fixed banner with the file's digest on every screen and on the review.

<a id="CLI-TUI-0012"></a>**CLI-TUI-0012** — **Fee and gas caps come from the build, may be lowered and never raised, and are shown on the
quote** (controller call; BUILT except per-chain-profile caps (the SDK holds one `Limits` per `Sdk`: one `[caps]` table for every chain profile),
UNAUDITED: `caps_lower_only`, `quote_shown_whole`, `settings_shown`). The SDK's `Limits` (`max_fee_per_gas`, `max_gas`, `max_regular_gas`,
`max_cost`) are compiled defaults per chain profile; the TUI's config may lower each, never raise it, and never takes one from an endpoint. The
quote shows the caps that apply beside the quoted values; above them the SDK refuses (`FeeAboveCap`; a gas cap `GasAboveTxCap`). With user profiles
([CLI-UPR-0011](scaas-sdk.md#CLI-UPR-0011); BUILT (`63efb8450`), UNAUDITED): the open user profile's
settings lower the caps too, beside `tui.toml`, the lower in force; the settings screen shows the caps of the open `Sdk`. The idle
lock and the clipboard of the two homes: [the user-profile paragraph](#tui-user-profile).

<a id="CLI-TUI-0006"></a>**CLI-TUI-0006** — **The user may add named endpoints; the TUI discovers none and shows no full URL** (follows
[ARCH-POS-0015](../decisions/ARCH-POS-0015.md); the no-discovery narrowing is a proposal, owner may override; BUILT except the health
counts (answers, failovers, the gateway lists' health: the SDK has no `EndpointDropped` event or counters) and the one overlay file for
the CLI and the TUI (Q-T8 open: the TUI reads its own), UNAUDITED: `tests/endpoints.rs`, `config_refuses`). A local overlay, one file
for the CLI and the TUI (spec Q-T8), holds separate RPC and gateway lists of `named` endpoints, appended to a chain profile's list unless an
endpoint is marked `first`, which the endpoints screen shows as "decides" ([CLI-RPC-0004](scaas-rpc.md#CLI-RPC-0004)). The overlay may
strengthen a chain profile's policy (`failover` to `strict_majority`, [CLI-RPC-0005](scaas-rpc.md#CLI-RPC-0005)), never weaken it, and cannot
remove a pinned endpoint, change a contract or `chain_uid`, or add a token, DEX or verifier. Fan-out to gateways is the chain profile's
value, shown on the quote. The TUI finds no endpoint at run time, which narrows ARCH-POS-0015's three classes to `named` and `default`.
An endpoint is shown by its index, label, class and host (userinfo dropped, an IDN as punycode, or the label only), never its full URL
([CLI-RPC-0011](scaas-rpc.md#CLI-RPC-0011)). A credential is named by a file (preferred; refused when group- or world-readable) or an
environment variable, never written as a value, never stored in the keystore or the SDK's state. With
user profiles ([CLI-UPR-0011](scaas-sdk.md#CLI-UPR-0011); BUILT (`63efb8450`), UNAUDITED): the open
user profile's settings hold named endpoints and a stronger policy under these rules unchanged; the SDK applies them over the chain
profiles, the TUI's overlay among them, and the endpoints screen draws the lists as the SDK placed them.

## 5. Accessibility

<a id="CLI-TUI-0007"></a>**CLI-TUI-0007** — **Every screen works by keyboard alone, without colour and on a plain terminal**
(controller call; BUILT, UNAUDITED: `no_colour_only_meaning`, `too_small`, `footer_lists_the_keys`, the goldens of
`tests/render.rs`). No meaning is carried by colour alone: every state also has a word or a symbol. `NO_COLOR` and a
monochrome setting turn colour off; an ASCII setting replaces box-drawing and symbol characters. Every action has a key shown in the
footer; outside a text field keys are commands, inside one they are input (CLI-TUI-0016). No mouse is needed. Below 80 × 24 the TUI
shows only a message asking for a larger terminal.

<a id="CLI-TUI-0018"></a>**CLI-TUI-0018** — **Two key maps, `basic` by default and `vim` as an option; no prefix keys** (owner 2026-11-24;
BUILT, UNAUDITED: `tests/keymap.rs`, `palette_runs_screen_actions`, `seed_search_filters_inert_text`, `suspend_locks`).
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
BUILT, UNAUDITED: `payer_row`, `native_send_ends`, the payer row of `tests/e2e.rs`). The TUI shows the EVM payer key the SDK's
self-relay needs (its address, balance, the "linked on chain to the subject" line) and offers the SDK's EVM native send; no other
native network. The native send stays out of the build until the SDK reports its ends in `OpState` as CLI-TUI-0003's second class.

**The payer picker** (owner 2026-11-28, [decisions.md](../decisions.md) §42 under CLI-TUI-0013; BUILT, UNAUDITED:
`payer_picker_default`, `payer_below_max_cost`, `payer_change_rereview`, `payer_imported_keys`; PqChat's paid writes with plan T14 part B2): wherever a
write may be self-relayed (the send and pay forms, the account operations with a payer field, vault writes, topic writes by `p`),
the `payer` field is a list of the open seed's native EVM account rows (the SDK's `native` rows of that seed, then its EVM imports open in this session by `Vault::imported_keys`, owner 2026-11-30; a key-locked import not open is listed and never chosen until unlocked), each with its native balance on the
write's chain read through the SDK under [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)'s node-list rules; a balance not read is shown
as not read, never as 0. The default is the first account whose balance is above 0; one whose balance is below the last quote's
`max_cost` is marked; the user may pick another (`←` / `→` on the payer field). The choice goes through review and confirm, and a
payer changed after the review is a new review (CLI-PQV-0018 / `within_review` for the app writes). No external address without a
key in the vault.

<a id="CLI-TUI-0014"></a>**CLI-TUI-0014** — **The clipboard holds public values only, and only when the user turns it on** (owner
2026-11-24, spec Q-T6; BUILT, UNAUDITED: `secret_never_copied` and the compile-fail test of `vm::Public`; the operation id is copied,
not the digest, [decisions.md](../decisions.md) §42 under CLI-TUI-0014). Off by default. When turned on in the config, a key copies one
public value (a UA id, an address, an operation's digest) by OSC 52; no other value can be copied. With user profiles
([CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016); BUILT (`63efb8450`), UNAUDITED: `opened_over_the_store`): a protected
user profile's sealed settings alone turn it on and `tui.toml`'s line is not taken beside one; beside an unprotected user profile
`tui.toml` decides and the user profile's word is not taken (controller call 2026-12-30; owner: no, the owner may override; BUILT with it, UNAUDITED; [the user-profile paragraph](#tui-user-profile)). A value
the TUI copied is cleared when the user profile locks or switches and at the exit.

<a id="CLI-TUI-0015"></a>**CLI-TUI-0015** — **A seed's words are revealed only after the user types `reveal`, with a warning where the
screen may be recorded** (owner 2026-11-24, spec Q-T7; BUILT except the alternate screen's confirmation on xterm, VTE and GNU `screen`
and mosh (the T1 verify record, rows 5b, 7: manual checks pending), UNAUDITED: `reveal_needs_typed_word`,
`purge_only_when_unconfirmed`). The reveal screen always asks for the typed word `reveal`. It adds a warning when the session looks
remote or multiplexed (`SSH_CONNECTION`, `SSH_TTY`, `TMUX`, `STY`) or the terminal does not confirm the alternate screen; these are
hints, not a guarantee. Leaving the reveal follows [CLI-TUI-0016](#CLI-TUI-0016).

## 7. View models the contract lacks (Q-T3)

BUILT (plan T5 to T10, T14 parts A and C), UNAUDITED. scaas-app's view-model contract (`app-common/viewmodel/`, its task B10) has
no screen for the parts below. Per spec §16 Q-T3 (b) this list is handed to scaas-app's owner as additions to the contract (for the
`scaas` build), the signing-safety state with them, so every front-end gates signing alike; nothing in scaas-app is edited from here,
and the TUI keeps them local (`clients/scaas-tui/src/vm/`) until the contract takes or declines them. Names are the TUI's
(provisional); each action is the SDK call it runs, by the CLI's name.

What a view's last action came to (its `note`) stays above the text that scrolls, whatever row is selected (controller call
2027-01-02, the owner may override; BUILT, UNAUDITED: `a_long_note_leaves_the_text_its_half` and the tests `..._note_is_on_the_frame`).
The view's label and the note take half the view at most; a longer note is cut, says so, and opens the scrolled text in
full. A page key does not clear a note. A selected row longer than the view shows its start, and the view stays where it was
under a dialog.

- **Signing safety** (`vm/review.rs`; CLI-TUI-0002, CLI-TUI-0008, CLI-TUI-0009). Model `Review`: the prepared value as shown (`Shown`: id,
  chain, entry, every `ReviewField` with its source, signer, expiry, an opaque flag), the path, the quote, a `serial` moved by each
  new quote or path, the seen set (document lines drawn in completed frames, keyed to the serial and the width), `since` (first
  completed frame: earlier keys drained), `ready` (the frame from which the gate was open), `busy`, a `note`, a registration's
  writes (`vm/registration.rs`: each with its gas, cost and signatures; the stage: the whole review, a write's own, ended; which were
  sent, stored meanwhile or dropped), the payer's balance, an order flag (no quote) and a creation's CREATE3 preview. Roles: field name, decoded
  value, value as signed where it differs, the "contains hidden characters" mark, token address and `listed <symbol>` / `unlisted`.
  Actions: scroll by line or page, `p` (another path: re-quote), confirm (`Ctrl-Y`), back (to the form, its plain fields kept, its secret ones wiped: CLI-TUI-0016). Flow states:
  reading the quote, unseen lines left, gate open, submitting, then one of two outcomes: `Note::NothingSigned(code)` ("nothing was
  signed") or an activity row; `Note::Quote(code)`, `Note::NothingSent(code)`; `PreparedStale` back to the form; a busy lane or
  `payNo` as `Blocked` (wait, resend, cancel). In-flight wording: `vm::activity::word` ("in flight: signed / sent / ..." until an end;
  `TxFinalFailed` and `TxReplaced` as "its transaction reverted / replaced, it may still land"; ends `landed`, `consumed`, `expired`
  with their fact). Marks: seeds' lock, backup and warning slots, accounts' `unverified`, `delegated`, `unlisted`, each a word
  (`no_colour_only_meaning`).
- **Activity** (`vm/activity.rs`; CLI-TUI-0003, CLI-TUI-0009). Rows by op id: chain, entry, the SDK's `OpState`, the stored state, the
  signer's subject, lane (`batch`) and `payNo` when known, the shown review and the request (for resend), `sent at open`. Actions:
  `op resend`, cancel (a reviewed `UACancelNonce`), move, copy the op id. Flow: re-read on focus, `StateChanged`, `Lagged`; followed
  every 15 s while in flight; the quit wait (30 s, said on screen).
- **Confidential** (`vm/confidential.rs`, `View::Confidential`; features `zether`, `pqz`). A view of a UA account row per family:
  the decrypted balances of the chosen chain (`Decrypted`: account, chain, family, token, part (Zether: spendable, or received and not
  rolled over; PQZ: the key version), amount in smallest units, block; kept per seed, dropped at lock; `Debug` prints the block
  only). Actions: scroll, balance read (Zether: token, pending; PQZ: token, key version), shield, transfer, unshield, roll over (each a form,
  review, confirm, activity row). Flow: form, proving (no key: a proof cannot be cancelled), review; `VerdictRefused` and
  `PqzSetMismatch` by code (the set by name). No action follows a decrypted value.
- **DEX** (`vm/dex.rs`, `View::Dex`; feature `dex`). Model `Dex`: account, chain, the markets, ticker, depth, trades and open
  orders as `path: value` lines (filtered), the pairs, the listed tokens (`None`: every pair token `unlisted`), the selection, the
  last placement's note. Actions: `dex markets|ticker|depth|trades|orders` reads, trade order (`dex prepare-trade-order`, a review
  with no quote, then `dex place`), cancel order, wrap order, cancel wrap (operations). Flow: reading, ready, a refused read by code;
  a placement's hash or code ("a gateway may hold it"). An open order is known by the venue's `order_hash`: the selection stays on it
  after a partial fill, and a cancel's form takes every term of it, the sell token (`sell_token`) among them. An order
  without a hash of its own (none, one that is not 32 bytes, one given to two orders) is drawn and not picked for a cancel. The venue
  lists trade orders only, so a wrap order's cancel takes the signer alone. **The terms and the hash are the venue's word.** The contract
  closes the order whose hash the signed terms make and refuses no unknown one, so the SDK computes that hash from the terms, and a
  cancel of a listed order whose hash differs from the row's `order_hash` is refused before its review, nothing signed. The review
  shows the hash (`cancels.order`), and so does the activity row. A venue that lies about the terms and the hash alike passes this check: only the
  person who compares `cancels.order` with the hash shown when the order was placed (`placed: order ...`) sees it. The view's note stays until the
  next key that is no page key.
- **Admin** (`vm/admin.rs`; feature `admin`). One table of the GovernanceRouter's 75 entries (struct, entry point, row, CLI name,
  fields with their type class, an optional field left empty not given); one generic form per entry; a creation's review waits for its CREATE3 preview (salt word, proxy,
  instance). Actions: each entry's prepare, then the ordinary review.
- **Endpoints** (`vm/endpoints.rs`; CLI-TUI-0006). Per profile: key, name, chain id, policy and what it tolerates, the RPC and gateway
  lists of `Endpoint` (index, label, class, host or label only, "decides" at index 0, the last failure the SDK's errors named).
  Actions: scroll. No URL in the model.
- **Settings** (`vm/settings.rs`; CLI-TUI-0012). Read only: idle lock, look (colour, ASCII), key map, clipboard, default profile, each
  cap in force beside the build's ("lowered").
<a id="tui-user-profile"></a>
- **User profile** (`user_profile.rs` in `src/`, `src/vm`, `src/app` and `src/ui`; every build; plan T15; CLI-UPR-0002,
  CLI-UPR-0010, CLI-UPR-0016, CLI-UPR-0029; BUILT (`63efb8450`), UNAUDITED, its mutants not run yet; one part unproven: that a received message is drawn while the seed is locked,
  where the test (`the_idle_lock_leaves_the_client_open`) holds only that the client stays open; the six
  points marked "2026-12-30" below are controller calls of that day, owner: no, the owner may override, and this paragraph is their one
  place: the register's entries link here). The start shows
  a picker: `--profile <name>` picks a visible user profile, `--profile-hidden` asks a hidden one's name and passphrase in two secret
  fields, with neither the one visible user profile opens, else the user chooses. A name no user profile has is `ProfileUnknown`, two with
  it `ProfileNameTaken`, and neither asks a passphrase. The frame shows the visible name or "Hidden profile", never a hidden name. The SDK
  holds every rule: the crate calls `user_profile` and has no profile code of its own. The action `profile` (key `U`) on every screen
  waits for the signed operations as a quit does, then locks the user profile and returns to the picker with a new `App` and new
  channels, so no view model and no late answer of the locked one is kept.
  - **One root, one move** (2026-12-30; [CLI-UPR-0011](scaas-sdk.md#CLI-UPR-0011)). The TUI's root is the CLI's. The SDK moves the older
    single keystore and the CLI's overlay into "default" once. A user profile without a passphrase asks for one before its first
    secret. A migrated one first shows the seeds being moved, by count and label; the user confirms that count
    (the rule's `ConfirmMigratedSeeds`), and only then is the passphrase set that seals them. Typing the passphrase is not the confirm.
  - **Made, exported, imported** (plan slice S9a; CLI-UPR-0013, CLI-UPR-0027; BUILT, UNAUDITED: `tests/user_profile.rs`, gate
    `tui-b3-user-profiles`, mutant list `s9a`). In the picker `N` makes a user profile (its name; no passphrase before its first secret), `A` a hidden
    one (its name and its passphrase in secret fields, each typed twice; it opens at once) and `I` imports a file (its path and its
    passphrase: opened in memory, nothing written; then `yes`, `no` or nothing beside each setting that asks a confirm, another
    name, the new passphrase twice). In an open protected one `E`, on the seeds screen, exports it (its name typed again, its passphrase,
    the file's own passphrase twice, a new file). Each of the four ends in a review on this device, read to its
    end, then `Ctrl-Y`; an import's first step, which only opens the file, has none. The review says what the file holds and does not, the absolute path, that a hidden one is not deniable, every setting under
    `Kept without your word`, `Kept on your word` or `Left out`. Every name from a file is quoted, an endpoint's label stands after its real host,
    and plain `http` is said. A path with a control character is refused on the form; a file that exists, one that does not, a
    wrong passphrase and a wrong name have words of their own. While one of these calls runs the picker starts no other; its answer closes
    or marks only the dialog that asked, and is said in the list's line where that dialog is gone.
  - **Chat lives in the user profile** (2026-12-30; [CLI-UPR-0029](../decisions/CLI-UPR-0029.md#CLI-UPR-0029),
    [CLI-UPR-0022](scaas-sdk.md#CLI-UPR-0022)). The chat core's store is the user profile's sealed part `pqchat`, so an accepted
    session is accepted after a restart. The Matrix client's store is the user profile's Matrix store (`matrix_store()`), a directory a
    UA under its one sealed key, and that client's close is registered with the user profile's lock (`on_lock`). An unprotected user
    profile has no chat: both are sealed only. The idle lock locks the seeds, not the user profile (owner 2026-11-27, Q-UP6), so past
    the idle deadline the Matrix client and the part `pqchat` stay open and received messages are still read and drawn; every
    signature waits for the seed. Before T15 the store key opened only with the seed, so this is a change, stated here.
  - **The older Matrix data** (2026-12-30). Until T15 each UA's Matrix store lay in `tui-matrix/<UA>/` under the data directory, under
    a key that opens with the seed, not with the user profile. It is never read and never moved: the user signs in again. It is not
    left unsaid either: the directory's name is a UA in clear, outside every sealed part, and stays so when the user profile is
    later hidden; and the device of that older login stays signed in at the homeserver. At the first start with a user profile that
    finds the directory, the TUI names it, says both facts, and removes it only on the user's yes. A no leaves it, and the settings
    screen keeps the line and the offer. Nothing is removed without the yes, and nothing outside `tui-matrix/`.
  - **Settings of two homes** (2026-12-30; [CLI-TUI-0012](#CLI-TUI-0012), [CLI-TUI-0014](#CLI-TUI-0014),
    [CLI-UPR-0026](scaas-sdk.md#CLI-UPR-0026)). `tui.toml` stays, and beside a protected user profile it only strengthens. Caps: the lower
    of the two is in force. Idle lock: a sealed value is the user's own choice, made with the passphrase where it
    lengthens, and only a shorter value written in `tui.toml` beats it; the default of a `tui.toml` that names none beats nothing,
    and a longer one is not taken. Where the sealed settings name none, `tui.toml`'s written value holds up to the build's default
    (300 s) and no longer, and with neither the default holds. The TUI has no idle lock "off" in either home (`tui.toml`'s is
    `IdleZero`), so a sealed "off" is read as none named; the SDK's settings hold one value for "off" and "not set" today, and
    telling them apart is its task ([CLI-UPR-0026](../decisions/CLI-UPR-0026.md)'s Change of 2026-12-30). Clipboard: a protected user profile's sealed
    settings alone turn it on, and `tui.toml`'s `clipboard` is not taken beside one (its "off" is its default and cannot be told from
    silence, so it is no veto either). Why: turning the clipboard on and lengthening the idle lock each need the user profile's
    passphrase typed (CLI-UPR-0026), `tui.toml` is a plain file, and one file an OS account holds would otherwise decide for every
    user profile, a hidden one included. Beside an unprotected user profile `tui.toml` holds as before T15 and the user profile's
    clipboard word is not taken (its settings are a plain file too). The chain profile a session starts on is the user profile's,
    protected or not: picking it weakens nothing and asks no passphrase (CLI-UPR-0026); it is taken only when this build holds
    that chain profile, and its name is drawn inert.
  - **Several hidden matches** (2026-12-30; [CLI-UPR-0016](scaas-sdk.md#CLI-UPR-0016)). `ProfileHiddenAmbiguous` is shown by its
    code and nothing is opened: never a silent pick. The TUI does not yet draw the choice the SDK gives (`hidden_matches`,
    `open_hidden_match`; owner 2026-11-28); until it does, the screen names the CLI's `profile hidden-matches` as the way.
  - **Tests** (required properties; the build names them). `tui.toml` with the clipboard on beside a protected user profile whose
    settings are silent: the copy key is not bound (control: the user profile's settings on, it is bound; an unprotected user profile
    with `tui.toml` on, it is bound). `tui.toml` with an idle lock longer than the default beside a protected user profile that names
    none: the default is in force (control: a shorter one in either home is in force). A sealed idle lock longer than the default
    with `tui.toml` naming none: the sealed one is in force (control: `tui.toml` writes a shorter one, and that is in force). An
    unprotected user profile's chain profile is the one the session starts on. A migrated "default" whose seeds were not
    confirmed is not sealed (`ConfirmationMissing`, nothing written). The older Matrix directory is still there after a no and gone
    after a yes, and no file of it is opened in either case. Past the idle deadline a received message is drawn and a send asks for
    the seed. Mutants: the clipboard taken from either home; the idle lock taken from `tui.toml` unbounded; a sealed idle lock beaten by `tui.toml`'s default; the directory removed
    without the yes; the confirm skipped. Built so far: `tests/user_profile.rs`, `tests/pty.rs` `user_profile_pty`; mutants: the
    list `profile`.
- **Vault** (`vm/vault.rs`, `View::Vault`; feature `pqvault`, plan T14 part A; CLI-PQV-0004, CLI-PQV-0008, CLI-PQV-0011). A view of a UA
  account row. Model `Vault`: account, seed, key, chain, the instance (`At`: chain, chain id, contract, from the catalogue or
  `tui.toml`), the rows (`Row`: vault id, chain, creator, admins, members with their key ids, pending, verified, passphrase, admin),
  the selection by vault id, the unlocked vault's items (`Open`: items, selection by item id, the item shown, its selected field),
  a note, the scroll. `Item`: item id, version, type (none: unsupported, never acted on), title, fields of `pqvault-core`'s kinds (no table of
  the TUI's: a `Secret` one the crate's `Arc<SecretBytes>`, drawn as `(secret)` until its reveal; a `Plain` one as inert
  text; each custom field as it declares itself; an `Opaque` one marked, never decoded; `Debug` silent), unreadable, the reveal
  and its 30 s. Actions: `pqvault instance`,
  `pqvault list`, unlock (the passphrase in a secret field), accept and decline (pending: nothing else), a new login or note, edit
  (a newer version on chain: the merge, reviewed again after the confirm; a secret field left `unchanged` keeps the stored bytes, what
  is typed replaces them, `Bksp` with nothing typed erases them, `Esc` takes that back, and so does typing, which then replaces them; the review names an erase `secret erased`),
  delete (a tombstone: "the bytes stay"), share, remove (the exposure, a passphrase change next), leave
  (not for the only member), change passphrase; each write the review of `pqvault-core`'s unsigned record and its quote
  (CLI-SDK-0036), signed on the confirm, sent on it only within that quote, else after a second review of the fresh one
  (CLI-PQV-0018). **A share and a passphrase change take their lists from the core's `kept`**
  ([the rule](pqvault-core.md#rekey-kept); controller calls 2027-01-01, the owner may override; BUILT, UNAUDITED): a
  share with a UA removed in this epoch is refused before the review, "removed in this epoch: add it again after the
  next passphrase change"; a share with a UA that left shows the row `member` with "this UA had left the vault; this
  share adds it again", and every other UA that had left shows one saying that it is not in the new epoch. A vault read
  at a copy is marked in the list with its home; it is read there, and a write is refused before its form opens, naming
  the home (`NotHome`). `OtherEpoch` reads "the vault has a newer epoch: open it again, then repeat this". A vault
  opened again without a passphrase reuses the one unlocked before only if its state equals the one just listed;
  else it is unlocked anew. Gate `tui-b3-vault`: `b3_vault` (a removal) and `b3_vault_left` (a leave), two seeds on
  two terminals over anvil with `DEPLOY_PQVAULT`. Flow: reading, listed, unlocked, an item, a revealed
  field; locked with the seed, at the idle deadline, hang-up and suspend.
- **Public topics** (`vm/topics.rs`, `View::Topics`; feature `pqchat`, plan T14 part C; CLI-TUI-0031). A view of a UA account row.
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
  ([CLI-PQC-0021](pqchat-core.md#CLI-PQC-0021); plan T14 part B1). Flow: reading the instance, a list, a topic, an entry; a level
  returned to read again.
- **Errors and palette** (`vm/mod.rs`): `NodeRefusal` (node code by pattern, detail on request, "raw text from the node"); the
  command palette over the screen's actions by CLI-style name; `Public` (the one copyable value: an account id or an op id).
